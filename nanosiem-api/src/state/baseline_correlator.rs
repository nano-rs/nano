// SPDX-License-Identifier: AGPL-3.0-or-later

//! Leader-only scheduled Episode Correlator worker (`2.7.3-rc.1` WS-D).
//!
//! Reads materialized single-source behavioral deviations (`dataset="deviations"`,
//! `class_uid = 2099`) from `nano/spool` via [`SearchService`], correlates them
//! through [`EpisodeCorrelator`] (non-transitive original-anchor matching,
//! rolling multi-day hub-degree defense, unconditional `DimScope::Actor`
//! self-merge, max 32 exemplar UIDs, max 16,384 open episodes), evaluates the
//! 5 deterministic server-verified benign checks, and upserts compact episode
//! metadata + `exemplar_event_uids` into PostgreSQL `baseline_episodes`
//! (**ZERO raw log copies / PII payloads persisted in Postgres**).
//!
//! Uses per-source ingest-time watermarks (`baseline_correlator_watermarks`) with:
//! - a **bounded safety overlap** (`BACKLOG_SAFETY_OVERLAP_SECS` = 5m, or
//!   `MAX_BACKLOG_OVERLAP_PAGES * MAX_DEVIATIONS_PER_POLL` = 10,000 rows, whichever is
//!   reached first) swept descending behind the forward cursor on both steady-state
//!   and backlog ticks to absorb cross-pod publish / flush visibility skew idempotently;
//! - a **7-day event-time envelope** (`LATE_DEVIATION_EVENT_TIME_LOOKBACK_DAYS`)
//!   while filtering by monotonic `ingest_time_ms`, so delayed CloudTrail / Okta /
//!   pull-connector deviations are never pruned; and
//! - independent per-source lagging catch-up (`LATE_ARRIVAL_OVERLAP_SECS`) for
//!   sparse sources silent for >1 hour (`SPARSE_SOURCE_LAG_SECS`).
//!
//! Strictly `nano/spool`-only: cleanly parks on legacy ClickHouse deployments.

use futures::stream::{self, StreamExt};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, TimeZone, Utc};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use nanosiem_core::auth::{ScopeSet, INVALID_TENANT_SENTINEL, UNRESOLVED_SOURCE_SENTINEL};
#[cfg(feature = "enterprise")]
use nanosiem_behavior::episodes::is_privileged_or_sensitive_measurement;
use nanosiem_behavior::episodes::{
    evaluate_server_benign_checks_for_measurements, is_measurement_rank_privileged,
    FusedRuleSignal, MAX_FUSED_SIGNALS_PER_EPISODE, MAX_MEASUREMENTS_PER_EPISODE,
};
use nanosiem_behavior::{
    analyze_edr_process_chain, analyze_web_ssrf_callbacks, attribute_web_front_door,
    canonicalize_hostname_shape, derive_subject_cohort, format_behavior_scope_token,
    format_npl_quoted_literal, is_privileged_or_sensitive_relation, match_prior_ruling_behaviors,
    normalize_privileged_group_name, AnchorKey, BaselineMeasurementRecord, BenignCheckInputs,
    CorrelatedEpisode, DeviationInput, EdrBreachKind, EdrDnsQueryEvent, EdrOutboundNetEvent,
    EdrProcessEvent, EpisodeCorrelator, FrontDoorAttribution, FrontDoorStatus, LbHopEvent,
    PersistedCrossSourceDecision, WebFrontDoorEvent, DEFAULT_HUB_DEGREE_THRESHOLD,
    LATE_ARRIVAL_OVERLAP_SECS, MAX_OPEN_EPISODES,
};
use nanosiem_core::db::pg_text::{pg_safe_json, pg_safe_str, pg_safe_strings};
use nanosiem_core::db::DualPool;
use nanosiem_core::nanostore_control_plane::{
    is_undefined_column_error, is_undefined_table_error,
};
use nanosiem_rules::risk::signal_emit::{
    apply_entity_risk_to_baseline_episode, build_baseline_risk_signal_spec,
    lookup_live_entity_risk_context, BaselineEpisodeRiskInput,
    RISK_SHADOW_PROMOTE_MIN_SURPRISE_BITS,
};
use nanosiem_core::search::external_executor::with_gdpr_tenant;
use nanosiem_core::search::{SearchRequest, TimeRangeInput};
use nanosiem_search::nano_ocsf::backend::NanoMetadataSnapshot;
use nanosiem_search::NanoOcsfBackend;

use super::AppState;

/// Canonical sentinel UUID reserved for AI-authored rows (never counted as human
/// rulings). Matches `nanosiem_enterprise::cases::SYSTEM_AI_USER_ID` (verified in tests).
const SYSTEM_AI_USER_ID: Uuid = uuid::uuid!("00000000-0000-0000-0000-000000000099");

const CORRELATOR_POLL_SECS: u64 = 60;
const INITIAL_LOOKBACK_SECS: i64 = 2 * 3600;
const MAX_DEVIATIONS_PER_POLL: usize = 5_000;
const MAX_PAGES_PER_TICK: usize = 4;
const MAX_BACKLOG_OVERLAP_PAGES: usize = 2;
const MAX_PEER_ROLLOUT_CHECKS_PER_EPISODE: usize = 3;
const MAX_ENRICHED_EPISODES_PER_PAGE: usize = 48;
const EPISODE_PERSIST_CONCURRENCY: usize = 8;
/// Bounded per-search wall-clock timeout for best-effort episode enrichment queries
/// (`check_tenured_peer_rollout`, `evaluate_web_edr_front_door`) so a slow scan cannot
/// pin `QueryLane::Background` for minutes (`NAN-6196`).
const CORRELATOR_ENRICH_SEARCH_TIMEOUT_SECS: u64 = 10;
/// Per-tick wall-clock budget for optional episode search enrichments so every correlator
/// tick finishes cleanly inside the 60s poll interval while still persisting 100% of episodes
/// to Postgres (`NAN-6196`).
const CORRELATOR_ENRICH_TICK_BUDGET_SECS: u64 = 30;
/// Maximum consecutive correlator ticks executed inside a single wake cycle when one or more
/// tenants still have unread deviation backlog (`NAN-6246`).
///
/// Allows Day-1 empty-baseline bursts (hundreds of thousands of deviations) to drain up to
/// `10 × 20,000 = 200,000` forward rows per wake instead of sleeping 60s after 20,000 rows,
/// while still yielding cleanly for retention sweeps and scheduler fairness.
const CORRELATOR_MAX_CATCHUP_ITERATIONS: usize = 10;
/// Maximum wall-clock budget in seconds for a single correlator wake cycle's catch-up loop
/// (`NAN-6246`), strictly below [`CORRELATOR_POLL_SECS`] (60s) across all clouds & self-hosted
/// deployments.
const CORRELATOR_CATCHUP_WALL_BUDGET_SECS: u64 = 45;

/// Compare two `(ingest_time_ms, optional_deviation_uid)` forward cursors using the same
/// strict monotonic total order as [`advance_ingest_page_cursor`] (`NAN-6246`).
pub(crate) fn cursor_strictly_advanced(
    prev: &(i64, Option<String>),
    next: &(i64, Option<String>),
) -> bool {
    match next.0.cmp(&prev.0) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => {
            let prev_uid = prev.1.as_deref().map(str::trim).filter(|u| !u.is_empty());
            let next_uid = next.1.as_deref().map(str::trim).filter(|u| !u.is_empty());
            match (prev_uid, next_uid) {
                (None, Some(_)) => true,
                (Some(p), Some(n)) => n > p,
                _ => false,
            }
        }
    }
}

/// Per-tenant forward cursor and backlog progress snapshot returned by a correlator tick
/// (`NAN-6246`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TenantBacklogProgress {
    pub tenant_id: String,
    /// True when this tenant entered the tick resuming an existing persisted backlog cursor.
    pub resuming_backlog: bool,
    /// True when this tenant hit its per-tick forward scan cap and persisted a cursor to resume.
    pub has_remaining_backlog: bool,
    /// Forward cursor `(ingest_time_ms, deviation_uid)` at the start of this tick.
    pub start_cursor: (i64, Option<String>),
    /// Persisted forward cursor `(ingest_time_ms, deviation_uid)` at the end of this tick when
    /// `has_remaining_backlog == true`.
    pub next_cursor: Option<(i64, Option<String>)>,
    pub lag_secs: i64,
}

/// Aggregate outcome of a single [`run_correlator_tick`] execution (`NAN-6246`).
#[derive(Debug, Clone, Default)]
pub(crate) struct CorrelatorTickOutcome {
    pub persisted: usize,
    pub max_lag_secs: i64,
    pub tenant_progress: Vec<TenantBacklogProgress>,
    /// Per-tenant non-fatal tick errors `(tenant_id, error_msg)` isolated so healthy tenants with
    /// backlog can continue catching up without being blocked by one failing tenant (`P1-4`).
    pub tenant_errors: Vec<(String, String)>,
}

impl CorrelatorTickOutcome {
    pub(crate) fn has_remaining_backlog(&self) -> bool {
        self.tenant_progress.iter().any(|t| t.has_remaining_backlog)
    }
}

/// Reason a bounded backlog catch-up wake cycle stopped (`NAN-6246`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CorrelatorCatchupStopReason {
    CaughtUp,
    MaxIterationsReached,
    WallBudgetExhausted,
    NoForwardProgress,
    ShutdownRequested,
    LostLeadership,
    TickError,
}

/// Summary of a single wake cycle executed via [`run_correlator_catchup_cycle`] (`NAN-6246`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CorrelatorCatchupSummary {
    pub iterations: usize,
    pub total_persisted: usize,
    pub last_max_lag_secs: i64,
    /// `true` iff at least one tenant tick succeeded during this wake cycle (`R2 P2-2`).
    /// Prevents total search outages from clobbering `nanosiem_baseline_correlator_lag_seconds`
    /// to `0.0`.
    pub has_lag_sample: bool,
    pub stop_reason: CorrelatorCatchupStopReason,
}

/// Decide whether [`run_correlator_tick`] should stop before starting the next tenant in
/// `active_tenants` (`NAN-6246` R2 P1-1):
/// - Always stops immediately on graceful shutdown.
/// - On `iter_idx == 0` (the primary full-fleet pass), NEVER breaks on `wake_deadline` so a
///   slow alphabetically-earlier tenant can never starve later tenants indefinitely
///   (`run_tenant_correlator_tick` already bounds every tenant to 1 overlap + 1 forward page and
///   skips lagging-source catch-up once past `wake_deadline`).
/// - On catch-up iterations (`iter_idx > 0`), strictly enforces `now >= wake_deadline`.
#[inline]
pub(crate) fn should_stop_between_correlator_tenants(
    shutdown_cancelled: bool,
    iter_idx: usize,
    now: std::time::Instant,
    wake_deadline: std::time::Instant,
) -> bool {
    shutdown_cancelled || (iter_idx > 0 && now >= wake_deadline)
}

/// Rotate `active_tenants` by `wake_seq % tenants.len()` on `iter_idx == 0` so no tenant
/// permanently sits at index 0 under sustained multi-tenant load (`NAN-6246` R2 P1-1).
#[inline]
pub(crate) fn rotate_correlator_tenants(tenants: &mut [String], wake_seq: usize) {
    let len = tenants.len();
    if len > 1 {
        tenants.rotate_left(wake_seq % len);
    }
}

static CORRELATOR_TENANT_ROTATION_SEQ: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Parameters passed to each iteration of [`CorrelatorCatchupDriver::run_tick`] (`P1-4`).
#[derive(Debug, Clone)]
pub(crate) struct CorrelatorTickPass {
    pub iter_idx: usize,
    pub remaining_wake_budget: StdDuration,
    pub wake_deadline: std::time::Instant,
    /// `None` on `iter_idx == 0` (scan all discovered active tenants); `Some(tenants)` on catch-up
    /// iterations `iter_idx > 0` restricting scans strictly to tenants that had remaining backlog
    /// AND strictly advanced their cursor on the prior iteration.
    pub target_tenants: Option<Vec<String>>,
    /// True on catch-up iterations (`iter_idx > 0`) to skip redundant Phase 1 descending overlap
    /// scans that already ran on `iter_idx == 0`.
    pub skip_overlap: bool,
}

/// Driver interface for [`run_correlator_catchup_cycle`] allowing mutable state borrowing
/// (`EpisodeCorrelator`, caches) across back-to-back catch-up ticks without heap-allocating
/// boxed futures (`NAN-6246`).
pub(crate) trait CorrelatorCatchupDriver {
    fn is_still_leader(&mut self) -> impl std::future::Future<Output = bool> + Send;
    fn run_tick(
        &mut self,
        pass: CorrelatorTickPass,
    ) -> impl std::future::Future<Output = Result<CorrelatorTickOutcome, String>> + Send;
}

struct LiveCorrelatorCatchupDriver<'a> {
    fence: &'a nanosiem_core::leader::LeaderFence,
    shutdown: &'a nanosiem_core::shutdown::ShutdownToken,
    pool: &'a PgPool,
    search_service: &'a nanosiem_core::SearchService,
    nano_ocsf: Option<&'a NanoOcsfBackend>,
    risk_rt: &'a CorrelatorRiskRuntime,
    enrich_max_concurrent: usize,
    correlator: &'a mut EpisodeCorrelator,
    seen_cache: &'a mut SeenDeviationCache,
    tier0_cache: &'a mut Tier0AssetCache,
    noisy_tracker: &'a mut NoisySubjectTracker,
}

impl CorrelatorCatchupDriver for LiveCorrelatorCatchupDriver<'_> {
    fn is_still_leader(&mut self) -> impl std::future::Future<Output = bool> + Send {
        let fence = self.fence;
        let pool = self.pool;
        async move { fence.still_leader(pool).await }
    }

    fn run_tick(
        &mut self,
        pass: CorrelatorTickPass,
    ) -> impl std::future::Future<Output = Result<CorrelatorTickOutcome, String>> + Send {
        async move {
            run_correlator_tick(
                self.pool,
                self.search_service,
                self.nano_ocsf,
                self.risk_rt,
                self.enrich_max_concurrent,
                self.shutdown,
                pass,
                self.correlator,
                self.seen_cache,
                self.tier0_cache,
                self.noisy_tracker,
            )
            .await
        }
    }
}

/// Execute one correlator wake cycle, running bounded back-to-back catch-up ticks whenever any
/// tenant hits its per-tick scan cap (`has_remaining_backlog == true`) AND strictly advances its
/// forward watermark/cursor (`NAN-6246`).
///
/// Safety invariants:
/// 1. Hard iteration cap (`max_iterations.max(1)`).
/// 2. Hard wall-clock budget (`wall_budget`), propagated as `wake_deadline` into every tenant/page.
/// 3. Strict forward-progress guard across BOTH single-tick (`start_cursor -> next_cursor`) AND
///    cross-iteration (`best_cursor_by_tenant -> next_cursor`) to prevent spin loops.
/// 4. Multi-tenant isolation (`P1-4`): on `iter_idx > 0`, restrict scans strictly to tenants that
///    had remaining backlog AND strictly advanced on the previous iteration (never re-scanning
///    caught-up, stalled, or errored tenants 10×), skip redundant Phase 1 overlap, and allow
///    healthy tenants to continue catching up even if another tenant errored.
/// 5. Shutdown cancellation and leader-fencing re-checks before every catch-up iteration.
pub(crate) async fn run_correlator_catchup_cycle<D: CorrelatorCatchupDriver>(
    shutdown: &nanosiem_core::shutdown::ShutdownToken,
    max_iterations: usize,
    wall_budget: StdDuration,
    driver: &mut D,
) -> CorrelatorCatchupSummary {
    let max_iters = max_iterations.max(1);
    let cycle_started = std::time::Instant::now();
    let wake_deadline = cycle_started + wall_budget;
    let mut best_cursor_by_tenant: HashMap<String, (i64, Option<String>)> = HashMap::new();
    let mut lag_by_tenant: HashMap<String, i64> = HashMap::new();
    let mut target_tenants: Option<Vec<String>> = None;
    let mut iterations = 0usize;
    let mut total_persisted = 0usize;
    let mut last_max_lag_secs = 0i64;
    let mut has_lag_sample = false;

    for iter_idx in 0..max_iters {
        if shutdown.is_cancelled() {
            return CorrelatorCatchupSummary {
                iterations,
                total_persisted,
                last_max_lag_secs,
                has_lag_sample,
                stop_reason: CorrelatorCatchupStopReason::ShutdownRequested,
            };
        }
        if iter_idx > 0 {
            if !driver.is_still_leader().await {
                return CorrelatorCatchupSummary {
                    iterations,
                    total_persisted,
                    last_max_lag_secs,
                    has_lag_sample,
                    stop_reason: CorrelatorCatchupStopReason::LostLeadership,
                };
            }
            let Some(remaining) = wall_budget.checked_sub(cycle_started.elapsed()) else {
                return CorrelatorCatchupSummary {
                    iterations,
                    total_persisted,
                    last_max_lag_secs,
                    has_lag_sample,
                    stop_reason: CorrelatorCatchupStopReason::WallBudgetExhausted,
                };
            };
            if remaining.is_zero() {
                return CorrelatorCatchupSummary {
                    iterations,
                    total_persisted,
                    last_max_lag_secs,
                    has_lag_sample,
                    stop_reason: CorrelatorCatchupStopReason::WallBudgetExhausted,
                };
            }
        }

        let remaining_budget = wall_budget.saturating_sub(cycle_started.elapsed());
        let pass = CorrelatorTickPass {
            iter_idx,
            remaining_wake_budget: remaining_budget,
            wake_deadline,
            target_tenants: target_tenants.clone(),
            skip_overlap: iter_idx > 0,
        };
        match driver.run_tick(pass).await {
            Err(err) => {
                tracing::warn!(
                    iteration = iter_idx + 1,
                    error = %err,
                    "Baseline episode correlator tick failed"
                );
                return CorrelatorCatchupSummary {
                    iterations,
                    total_persisted,
                    last_max_lag_secs,
                    has_lag_sample,
                    stop_reason: CorrelatorCatchupStopReason::TickError,
                };
            }
            Ok(outcome) => {
                iterations += 1;
                total_persisted += outcome.persisted;
                // R2 P2-2: Maintain per-tenant lag across iterations so a fast tenant catching up
                // on `iter > 0` never overwrites a stalled/unscanned tenant's worst-case lag, and
                // total outages (`lag_by_tenant.is_empty()`) never clobber the gauge to `0.0`.
                for tenant in &outcome.tenant_progress {
                    lag_by_tenant.insert(tenant.tenant_id.clone(), tenant.lag_secs);
                }
                if !lag_by_tenant.is_empty() {
                    has_lag_sample = true;
                    last_max_lag_secs = lag_by_tenant.values().copied().max().unwrap_or(0);
                }

                if outcome.tenant_progress.is_empty() && !outcome.tenant_errors.is_empty() {
                    return CorrelatorCatchupSummary {
                        iterations,
                        total_persisted,
                        last_max_lag_secs,
                        has_lag_sample,
                        stop_reason: CorrelatorCatchupStopReason::TickError,
                    };
                }

                if !outcome.has_remaining_backlog() {
                    return CorrelatorCatchupSummary {
                        iterations,
                        total_persisted,
                        last_max_lag_secs,
                        has_lag_sample,
                        stop_reason: CorrelatorCatchupStopReason::CaughtUp,
                    };
                }

                // Collect ONLY tenants that still have remaining backlog AND strictly advanced
                // their forward cursor (both within this tick and relative to the best cursor
                // seen in earlier iterations), isolating stalled/errored/caught-up tenants (`P1-4`).
                let mut next_targets: Vec<String> = Vec::new();
                for tenant in &outcome.tenant_progress {
                    if !tenant.has_remaining_backlog {
                        continue;
                    }
                    let Some(ref next_cursor) = tenant.next_cursor else {
                        continue;
                    };
                    let single_tick_advanced =
                        cursor_strictly_advanced(&tenant.start_cursor, next_cursor);
                    let cross_iter_advanced = best_cursor_by_tenant
                        .get(&tenant.tenant_id)
                        .is_none_or(|prev_best| cursor_strictly_advanced(prev_best, next_cursor));
                    if single_tick_advanced && cross_iter_advanced {
                        best_cursor_by_tenant
                            .insert(tenant.tenant_id.clone(), next_cursor.clone());
                        next_targets.push(tenant.tenant_id.clone());
                    }
                }
                if next_targets.is_empty() {
                    return CorrelatorCatchupSummary {
                        iterations,
                        total_persisted,
                        last_max_lag_secs,
                        has_lag_sample,
                        stop_reason: CorrelatorCatchupStopReason::NoForwardProgress,
                    };
                }
                target_tenants = Some(next_targets);

                if iter_idx + 1 >= max_iters {
                    return CorrelatorCatchupSummary {
                        iterations,
                        total_persisted,
                        last_max_lag_secs,
                        has_lag_sample,
                        stop_reason: CorrelatorCatchupStopReason::MaxIterationsReached,
                    };
                }
                if shutdown.is_cancelled() {
                    return CorrelatorCatchupSummary {
                        iterations,
                        total_persisted,
                        last_max_lag_secs,
                        has_lag_sample,
                        stop_reason: CorrelatorCatchupStopReason::ShutdownRequested,
                    };
                }
                if cycle_started.elapsed() >= wall_budget {
                    return CorrelatorCatchupSummary {
                        iterations,
                        total_persisted,
                        last_max_lag_secs,
                        has_lag_sample,
                        stop_reason: CorrelatorCatchupStopReason::WallBudgetExhausted,
                    };
                }
            }
        }
    }

    CorrelatorCatchupSummary {
        iterations,
        total_persisted,
        last_max_lag_secs,
        has_lag_sample,
        stop_reason: CorrelatorCatchupStopReason::MaxIterationsReached,
    }
}

/// Compute the bounded concurrent search-enrichment ceiling for `baseline_correlator`
/// given the active `QueryLane::Background` lane capacity (`NAN-6196`).
///
/// Mirrors `ShadowInvestigationService` (`bg_cap - 1`, clamped `1..=3`) so on small
/// `<= 4–5 GiB` containers (`bg_cap == 2`), correlator enrichments hold at most 1 Background
/// slot at a time and leave >= 1 slot free for sibling workers (`hunts_agent`,
/// `shadow_investigation`, scheduled reports) instead of stampeding 8-wide into 2 slots.
pub(crate) fn correlator_enrich_concurrency_for(background_lane_capacity: Option<usize>) -> usize {
    match background_lane_capacity {
        Some(bg_cap) => bg_cap.saturating_sub(1).clamp(1, 3),
        None => 2,
    }
}

/// Shared concurrency + per-tick wall-clock pacer for optional episode enrichment searches.
/// Pure Postgres episode upserts continue at full `EPISODE_PERSIST_CONCURRENCY`, while
/// `QueryLane::Background` searches are strictly bounded by both `semaphore` and `deadline`.
#[derive(Clone)]
struct CorrelatorEnrichPacer {
    semaphore: Arc<tokio::sync::Semaphore>,
    deadline: std::time::Instant,
}

impl CorrelatorEnrichPacer {
    fn new(max_concurrent: usize, tick_budget: StdDuration) -> Self {
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(max_concurrent.max(1))),
            deadline: std::time::Instant::now() + tick_budget,
        }
    }

    fn has_budget(&self) -> bool {
        std::time::Instant::now() < self.deadline
    }

    fn remaining_search_timeout(&self, per_search_cap: StdDuration) -> Option<StdDuration> {
        let rem = self
            .deadline
            .checked_duration_since(std::time::Instant::now())?;
        if rem.is_zero() {
            None
        } else {
            Some(rem.min(per_search_cap))
        }
    }
}

/// OCSF `class_uid` for materialized `dataset="deviations"` segments in `nano/spool`.
const DEVIATION_CLASS_UID: u32 = 2099;

/// Bounded safety overlap (5 minutes) ALWAYS preserved even in backlog catch-up mode
/// so rows published slightly out-of-order across ingest nodes or concurrent flushes
/// behind the forward backlog cursor are NEVER skipped!
pub(crate) const BACKLOG_SAFETY_OVERLAP_SECS: i64 = 5 * 60;

/// Maximum `(ingest_time_ms, tenant_id, deviation_uid)` keys held in the in-memory
/// correlator deduplication cache (~6 MiB worst-case ceiling).
const MAX_SEEN_DEVIATION_KEYS: usize = 100_000;

/// Reserved legacy global tenant key in `baseline_correlator_watermarks` (kept for
/// N-1 / single-tenant upgrade compatibility; new cursors are stored per-tenant under
/// `(tenant_id, CORRELATOR_BACKLOG_SOURCE)`).
const CORRELATOR_BACKLOG_TENANT: &str = "__global__";
const CORRELATOR_BACKLOG_SOURCE: &str = "__correlator_scan_cursor__";

/// Sources whose watermark lags more than 1 hour behind the active frontier are
/// decoupled from the global scan and caught up independently per-source so one
/// sparse/quiet source (e.g. silent for 20 hours) can NEVER pin busy sources!
const SPARSE_SOURCE_LAG_SECS: i64 = 3600;
const MAX_LAGGING_SOURCES_PER_TICK: usize = 8;

/// Wide event-time envelope (days) passed in `SearchRequest.time_range` while filtering
/// strictly by monotonic `ingest_time_ms` in nPL, so late-arriving deviations from delayed
/// connectors (CloudTrail, Okta polling, batch uploads >30m or even days late) are NEVER
/// pruned out by `event_time_ms` segment pruning!
const LATE_DEVIATION_EVENT_TIME_LOOKBACK_DAYS: i64 = 7;

/// Bounded 90-day Postgres retention sweep cadence (once per hour, 500 rows/batch).
const RETENTION_SWEEP_INTERVAL_SECS: i64 = 3600;
const RETENTION_BATCH_LIMIT: i64 = 500;

/// Tier-0 crown-jewel & cohort registry cache TTL (5 minutes), error retry backoff (30s),
/// global entry cap, and per-tenant priority cap so cohort tags never crowd out Tier-0 assets.
const TIER0_CACHE_TTL_SECS: i64 = 5 * 60;
const TIER0_CACHE_RETRY_BACKOFF_SECS: i64 = 30;
const TIER0_CACHE_MAX_ENTRIES: usize = 10_000;
const TIER0_PER_TENANT_TAG_CAP: usize = 2_000;
#[cfg(feature = "enterprise")]
const TIER0_WATCHLIST_MEMBER_LIMIT: usize = 2_000;
#[cfg(feature = "enterprise")]
const DEDICATED_WATCHLIST_TENANT_UUID: &str = "00000000-0000-0000-0000-000000000100";

/// Tier-0 priority query on `baseline_entity_tags`: loads ONLY `tier = 'tier0'` rows FIRST
/// with a per-tenant `ROW_NUMBER()` cap and `ORDER BY rn ASC` round-robin interleaving so
/// cohort-only tags (and noisy tenants) can NEVER crowd out Tier-0 crown jewels!
pub(crate) const TIER0_ENTITY_TAGS_SQL: &str = "\
    SELECT tenant_id, entity_kind, entity_value, tier, cohort \
      FROM ( \
          SELECT tenant_id, entity_kind, entity_value, tier, cohort, \
                 ROW_NUMBER() OVER ( \
                     PARTITION BY tenant_id \
                     ORDER BY updated_at DESC, id ASC \
                 ) AS rn \
            FROM baseline_entity_tags \
           WHERE tier = 'tier0' \
      ) sub \
     WHERE rn <= $1 \
     ORDER BY rn ASC, tenant_id ASC \
     LIMIT $2";

/// Secondary query on `baseline_entity_tags`: loads `tier1` and cohort-only tags strictly
/// AFTER all Tier-0 sources with per-tenant `ROW_NUMBER()` fairness and `tier1` priority.
pub(crate) const TIER1_COHORT_ENTITY_TAGS_SQL: &str = "\
    SELECT tenant_id, entity_kind, entity_value, tier, cohort \
      FROM ( \
          SELECT tenant_id, entity_kind, entity_value, tier, cohort, \
                 CASE tier WHEN 'tier1' THEN 0 ELSE 1 END AS prio, \
                 ROW_NUMBER() OVER ( \
                     PARTITION BY tenant_id \
                     ORDER BY CASE tier WHEN 'tier1' THEN 0 ELSE 1 END ASC, updated_at DESC, id ASC \
                 ) AS rn \
            FROM baseline_entity_tags \
           WHERE tier = 'tier1' \
              OR (tier <> 'tier0' AND cohort IS NOT NULL AND btrim(cohort) <> '') \
      ) sub \
     WHERE rn <= $1 \
     ORDER BY prio ASC, rn ASC, tenant_id ASC \
     LIMIT $2";

/// Rolling 24h noisy-subject throttling bounds (capped at 8,192 keys).
const MAX_NOISY_SUBJECT_KEYS: usize = 8_192;
const NOISY_SUBJECT_WINDOW_SECS: i64 = 24 * 3600;
const NOISY_SUBJECT_OPEN_THRESHOLD: usize = 6;
const NOISY_SUBJECT_DAMPING_FACTOR: f64 = 0.5;

/// Bounded weak-signal detection fusion search parameters (`class_uid = 2004`, `severity_id <= 3`).
const WEAK_SIGNAL_FUSION_TIMEOUT_SECS: u64 = 4;
const WEAK_SIGNAL_FUSION_LIMIT: usize = 20;
const MAX_FUSED_EXEMPLAR_UIDS: usize = 4;

/// Schema compatibility tier for N-1 rolling upgrades on `baseline_episodes`:
/// - [`Self::Current`]: migration 444+ (`cross_source_evidence_json`, `fused_signals_json`,
///   `asset_tier`, `entity_cohort`).
/// - [`Self::Pre444`]: migrations 441..=443 (`fused_signals_json`, `asset_tier`,
///   `entity_cohort`; lacks `cross_source_evidence_json`).
/// - [`Self::Legacy`]: pre-441 (migration 440; lacks `fused_signals_json`, `asset_tier`,
///   `entity_cohort`, `cross_source_evidence_json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EpisodeSchemaTier {
    Current,
    Pre444,
    Legacy,
}

impl EpisodeSchemaTier {
    const fn error_context(self) -> &'static str {
        match self {
            Self::Current => "upsert baseline_episodes",
            Self::Pre444 => "upsert baseline_episodes (pre-444)",
            Self::Legacy => "upsert baseline_episodes (legacy)",
        }
    }
}

/// Maximum `SELECT ... FOR NO KEY UPDATE` / `INSERT ... ON CONFLICT DO NOTHING` attempts
/// per episode upsert transaction (absorbs concurrent first-inserter races cleanly).
const MAX_EPISODE_UPSERT_ATTEMPTS: usize = 3;

/// Maximum exemplar event UIDs persisted per episode.
const MAX_EXEMPLAR_EVENT_UIDS: usize = 32;

// ---------------------------------------------------------------------------
// Compact (< 1 KB) transactional SQL for `baseline_episodes` upserts (NAN-6184)
//
// All measurement dedup/top-64 ranking, fused-signal provenance union/top-16,
// positive-provenance exemplar filtering, reopen policy, CAS cross-source
// staleness guarding, and no-op change detection run in pure Rust inside a
// `SELECT ... FOR NO KEY UPDATE` transaction rather than macro-exploded SQL.
// `FOR NO KEY UPDATE` matches `ON CONFLICT DO UPDATE` lock strength so child
// FK `FOR KEY SHARE` locks (`baseline_episode_rulings`, `baseline_triage_trips`)
// are never blocked (`UPDATE_EPISODE_*_SQL` never modifies key columns).
// ZERO `jsonb_array_elements`, ZERO `CROSS JOIN LATERAL`, ZERO `WITH` CTEs,
// keeping PostgreSQL backend planner memory O(KB) instead of ~250 MB/conn.
// ---------------------------------------------------------------------------

pub(crate) const SELECT_EPISODE_FOR_UPDATE_CURRENT_SQL: &str = "\
    SELECT families, relations, deviation_count, max_surprise_bits, priority_score, \
           coverage, active_days, shadow, privileged, revision, status, triaged_at, \
           origin_source_types, exemplar_event_uids, first_seen, last_seen, \
           measurements_json, front_door_attribution_json, fused_signals_json, \
           asset_tier, entity_cohort, cross_source_evidence_json IS NOT NULL \
      FROM baseline_episodes \
     WHERE tenant_id = $1 AND fingerprint = $2 \
       FOR NO KEY UPDATE";

pub(crate) const SELECT_EPISODE_FOR_UPDATE_PRE_444_SQL: &str = "\
    SELECT families, relations, deviation_count, max_surprise_bits, priority_score, \
           coverage, active_days, shadow, privileged, revision, status, triaged_at, \
           origin_source_types, exemplar_event_uids, first_seen, last_seen, \
           measurements_json, front_door_attribution_json, fused_signals_json, \
           asset_tier, entity_cohort \
      FROM baseline_episodes \
     WHERE tenant_id = $1 AND fingerprint = $2 \
       FOR NO KEY UPDATE";

pub(crate) const SELECT_EPISODE_FOR_UPDATE_LEGACY_SQL: &str = "\
    SELECT families, relations, deviation_count, max_surprise_bits, priority_score, \
           coverage, active_days, shadow, privileged, revision, status, triaged_at, \
           origin_source_types, exemplar_event_uids, first_seen, last_seen, \
           measurements_json, front_door_attribution_json \
      FROM baseline_episodes \
     WHERE tenant_id = $1 AND fingerprint = $2 \
       FOR NO KEY UPDATE";

pub(crate) const INSERT_EPISODE_CURRENT_SQL: &str = "\
    INSERT INTO baseline_episodes ( \
        id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, \
        families, relations, deviation_count, max_surprise_bits, priority_score, \
        coverage, active_days, shadow, privileged, status, origin_source_types, \
        exemplar_event_uids, first_seen, last_seen, measurements_json, benign_checks_json, \
        baseline_version, front_door_attribution_json, fused_signals_json, asset_tier, \
        entity_cohort, cross_source_evidence_json, updated_at \
    ) VALUES ( \
        $1, $2, $3, $4, $5, $6, \
        $7, $8, $9, $10, $11, \
        $12, $13, $14, $15, 'open', $16, \
        $17, $18, $19, $20, $21, \
        $22, $23, $24, $25, \
        $26, $27, NOW() \
    ) \
    ON CONFLICT (tenant_id, fingerprint) DO NOTHING";

pub(crate) const INSERT_EPISODE_PRE_444_SQL: &str = "\
    INSERT INTO baseline_episodes ( \
        id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, \
        families, relations, deviation_count, max_surprise_bits, priority_score, \
        coverage, active_days, shadow, privileged, status, origin_source_types, \
        exemplar_event_uids, first_seen, last_seen, measurements_json, benign_checks_json, \
        baseline_version, front_door_attribution_json, fused_signals_json, asset_tier, \
        entity_cohort, updated_at \
    ) VALUES ( \
        $1, $2, $3, $4, $5, $6, \
        $7, $8, $9, $10, $11, \
        $12, $13, $14, $15, 'open', $16, \
        $17, $18, $19, $20, $21, \
        $22, $23, $24, $25, \
        $26, NOW() \
    ) \
    ON CONFLICT (tenant_id, fingerprint) DO NOTHING";

pub(crate) const INSERT_EPISODE_LEGACY_SQL: &str = "\
    INSERT INTO baseline_episodes ( \
        id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, \
        families, relations, deviation_count, max_surprise_bits, priority_score, \
        coverage, active_days, shadow, privileged, status, origin_source_types, \
        exemplar_event_uids, first_seen, last_seen, measurements_json, benign_checks_json, \
        baseline_version, front_door_attribution_json, updated_at \
    ) VALUES ( \
        $1, $2, $3, $4, $5, $6, \
        $7, $8, $9, $10, $11, \
        $12, $13, $14, $15, 'open', $16, \
        $17, $18, $19, $20, $21, \
        $22, $23, NOW() \
    ) \
    ON CONFLICT (tenant_id, fingerprint) DO NOTHING";

pub(crate) const UPDATE_EPISODE_CURRENT_SQL: &str = "\
    UPDATE baseline_episodes \
       SET title = $3, \
           families = $4, \
           relations = $5, \
           deviation_count = $6, \
           max_surprise_bits = $7, \
           priority_score = $8, \
           coverage = $9, \
           active_days = $10, \
           shadow = $11, \
           privileged = $12, \
           revision = $13, \
           status = $14, \
           triaged_at = $15, \
           origin_source_types = $16, \
           exemplar_event_uids = $17, \
           first_seen = $18, \
           last_seen = $19, \
           measurements_json = $20, \
           benign_checks_json = $21, \
           front_door_attribution_json = $22, \
           fused_signals_json = $23, \
           asset_tier = $24, \
           entity_cohort = $25, \
           cross_source_evidence_json = $26, \
           updated_at = NOW() \
     WHERE tenant_id = $1 AND fingerprint = $2";

pub(crate) const UPDATE_EPISODE_PRE_444_SQL: &str = "\
    UPDATE baseline_episodes \
       SET title = $3, \
           families = $4, \
           relations = $5, \
           deviation_count = $6, \
           max_surprise_bits = $7, \
           priority_score = $8, \
           coverage = $9, \
           active_days = $10, \
           shadow = $11, \
           privileged = $12, \
           revision = $13, \
           status = $14, \
           triaged_at = $15, \
           origin_source_types = $16, \
           exemplar_event_uids = $17, \
           first_seen = $18, \
           last_seen = $19, \
           measurements_json = $20, \
           benign_checks_json = $21, \
           front_door_attribution_json = $22, \
           fused_signals_json = $23, \
           asset_tier = $24, \
           entity_cohort = $25, \
           updated_at = NOW() \
     WHERE tenant_id = $1 AND fingerprint = $2";

pub(crate) const UPDATE_EPISODE_LEGACY_SQL: &str = "\
    UPDATE baseline_episodes \
       SET title = $3, \
           families = $4, \
           relations = $5, \
           deviation_count = $6, \
           max_surprise_bits = $7, \
           priority_score = $8, \
           coverage = $9, \
           active_days = $10, \
           shadow = $11, \
           privileged = $12, \
           revision = $13, \
           status = $14, \
           triaged_at = $15, \
           origin_source_types = $16, \
           exemplar_event_uids = $17, \
           first_seen = $18, \
           last_seen = $19, \
           measurements_json = $20, \
           benign_checks_json = $21, \
           front_door_attribution_json = $22, \
           updated_at = NOW() \
     WHERE tenant_id = $1 AND fingerprint = $2";

#[cfg(test)]
pub(crate) const ALL_EPISODE_UPSERT_SQL_STATEMENTS: &[(&str, &str)] = &[
    ("SELECT_EPISODE_FOR_UPDATE_CURRENT_SQL", SELECT_EPISODE_FOR_UPDATE_CURRENT_SQL),
    ("SELECT_EPISODE_FOR_UPDATE_PRE_444_SQL", SELECT_EPISODE_FOR_UPDATE_PRE_444_SQL),
    ("SELECT_EPISODE_FOR_UPDATE_LEGACY_SQL", SELECT_EPISODE_FOR_UPDATE_LEGACY_SQL),
    ("INSERT_EPISODE_CURRENT_SQL", INSERT_EPISODE_CURRENT_SQL),
    ("INSERT_EPISODE_PRE_444_SQL", INSERT_EPISODE_PRE_444_SQL),
    ("INSERT_EPISODE_LEGACY_SQL", INSERT_EPISODE_LEGACY_SQL),
    ("UPDATE_EPISODE_CURRENT_SQL", UPDATE_EPISODE_CURRENT_SQL),
    ("UPDATE_EPISODE_PRE_444_SQL", UPDATE_EPISODE_PRE_444_SQL),
    ("UPDATE_EPISODE_LEGACY_SQL", UPDATE_EPISODE_LEGACY_SQL),
];

/// Locked existing row loaded via `SELECT ... FOR UPDATE` inside an episode upsert transaction.
#[derive(Debug, Clone)]
pub(crate) struct ExistingEpisodeRow {
    pub families: Vec<String>,
    pub relations: Vec<String>,
    pub deviation_count: i32,
    pub max_surprise_bits: f64,
    pub priority_score: f64,
    pub coverage: String,
    pub active_days: i32,
    pub shadow: bool,
    pub privileged: bool,
    pub revision: i64,
    pub status: String,
    pub triaged_at: Option<DateTime<Utc>>,
    pub origin_source_types: Vec<String>,
    pub exemplar_event_uids: Vec<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub measurements_json: serde_json::Value,
    pub front_door_attribution_json: Option<serde_json::Value>,
    pub fused_signals_json: serde_json::Value,
    pub asset_tier: Option<String>,
    pub entity_cohort: Option<String>,
}

/// Sanitized canonical values computed in pure Rust before executing `INSERT ... ON CONFLICT DO NOTHING`.
#[derive(Debug, Clone)]
pub(crate) struct PreparedEpisodeInsert {
    pub exemplar_event_uids: Vec<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub measurements_json: serde_json::Value,
    pub fused_signals_json: serde_json::Value,
    pub cross_source_evidence_json: Option<serde_json::Value>,
}

/// Canonical merged column values computed in pure Rust before executing `UPDATE baseline_episodes`.
#[derive(Debug, Clone)]
pub(crate) struct MergedEpisodeUpdate {
    pub title: String,
    pub families: Vec<String>,
    pub relations: Vec<String>,
    pub deviation_count: i32,
    pub max_surprise_bits: f64,
    pub priority_score: f64,
    pub coverage: String,
    pub active_days: i32,
    pub shadow: bool,
    pub privileged: bool,
    pub revision: i64,
    pub status: String,
    pub triaged_at: Option<DateTime<Utc>>,
    pub origin_source_types: Vec<String>,
    pub exemplar_event_uids: Vec<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub measurements_json: serde_json::Value,
    pub benign_checks_json: serde_json::Value,
    pub front_door_attribution_json: Option<serde_json::Value>,
    pub fused_signals_json: serde_json::Value,
    pub asset_tier: Option<String>,
    pub entity_cohort: Option<String>,
    pub cross_source_evidence_json: Option<serde_json::Value>,
}

/// Normalize a `DateTime<Utc>` to PostgreSQL `TIMESTAMPTZ` microsecond precision
/// identically to `sqlx`'s binary wire encoder (`(dt - 2000-01-01).num_microseconds()`),
/// preventing sub-microsecond nanosecond noise from causing false replay deltas.
#[inline]
pub(crate) fn pg_timestamptz_micros(dt: DateTime<Utc>) -> DateTime<Utc> {
    let pg_epoch = Utc
        .with_ymd_and_hms(2000, 1, 1, 0, 0, 0)
        .single()
        .expect("valid PG epoch");
    match (dt - pg_epoch).num_microseconds() {
        Some(micros) => pg_epoch + Duration::microseconds(micros),
        None => dt,
    }
}

/// Deterministic canonical JSON serialization with recursively sorted object keys.
fn canonical_json_text(val: &serde_json::Value) -> String {
    fn canonicalize(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(canonicalize).collect())
            }
            serde_json::Value::Object(map) => {
                let mut sorted: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
                for (k, val) in map {
                    sorted.insert(k.as_str(), canonicalize(val));
                }
                let mut out = serde_json::Map::with_capacity(sorted.len());
                for (k, val) in sorted {
                    out.insert(k.to_string(), val);
                }
                serde_json::Value::Object(out)
            }
            other => other.clone(),
        }
    }
    serde_json::to_string(&canonicalize(val)).unwrap_or_default()
}

/// Mirror PostgreSQL JSONB `->>` / `jsonb_array_elements_text` scalar conversion:
/// `null` -> `None`, string -> unquoted text, bool/number -> text, container -> canonical JSON.
fn pg_json_elem_text(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => Some(canonical_json_text(val)),
    }
}

/// Mirror PostgreSQL `elem->>'key'` extraction on a JSONB value.
fn pg_json_field_text(elem: &serde_json::Value, key: &str) -> Option<String> {
    elem.as_object()
        .and_then(|obj| obj.get(key))
        .and_then(pg_json_elem_text)
}

/// Mirror PostgreSQL `jsonb` numeric equality (e.g. `5` equals `5.0`, exact `i128` for integers).
fn jsonb_numbers_equal(a: &serde_json::Number, b: &serde_json::Number) -> bool {
    if a == b {
        return true;
    }
    let a_int = a.as_i64().map(i128::from).or_else(|| a.as_u64().map(i128::from));
    let b_int = b.as_i64().map(i128::from).or_else(|| b.as_u64().map(i128::from));
    if let (Some(ai), Some(bi)) = (a_int, b_int) {
        return ai == bi;
    }
    const MAX_EXACT_F64_INT: f64 = 9_007_199_254_740_992.0; // 2^53
    if let (Some(ai), Some(bf)) = (a_int, b.as_f64()) {
        return bf.is_finite()
            && bf.fract() == 0.0
            && bf.abs() < MAX_EXACT_F64_INT
            && (bf as i128) == ai;
    }
    if let (Some(af), Some(bi)) = (a.as_f64(), b_int) {
        return af.is_finite()
            && af.fract() == 0.0
            && af.abs() < MAX_EXACT_F64_INT
            && (af as i128) == bi;
    }
    match (a.as_f64(), b.as_f64()) {
        (Some(af), Some(bf)) => af == bf,
        _ => false,
    }
}

/// Mirror PostgreSQL `jsonb = jsonb` equality (unordered object keys, ordered arrays, numeric parity).
pub(crate) fn jsonb_values_equal(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    match (a, b) {
        (serde_json::Value::Null, serde_json::Value::Null) => true,
        (serde_json::Value::Bool(x), serde_json::Value::Bool(y)) => x == y,
        (serde_json::Value::Number(x), serde_json::Value::Number(y)) => jsonb_numbers_equal(x, y),
        (serde_json::Value::String(x), serde_json::Value::String(y)) => x == y,
        (serde_json::Value::Array(xs), serde_json::Value::Array(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| jsonb_values_equal(x, y))
        }
        (serde_json::Value::Object(xm), serde_json::Value::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| jsonb_values_equal(xv, yv)))
        }
        _ => false,
    }
}

/// Compute the deduplication key for a measurement JSON element:
/// `COALESCE(elem->>'deviationUid', elem::text)`.
fn measurement_dev_key(elem: &serde_json::Value) -> String {
    pg_json_field_text(elem, "deviationUid").unwrap_or_else(|| canonical_json_text(elem))
}

/// Authoritative privileged/sensitive ranking predicate for a JSON measurement element,
/// delegating directly to [`nanosiem_behavior::episodes::is_measurement_rank_privileged`]
/// (single source of truth; handles `privileged: bool`, `privilegedBudget30d: i64 > 0`
/// including `u32::MAX` and stringified integers, and all canonical relation/object rules).
pub(crate) fn measurement_rank_privileged_json(elem: &serde_json::Value) -> bool {
    let priv_flag = match elem.get("privileged") {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "true" | "t" | "yes" | "y" | "1" | "on"
        ),
        _ => false,
    };
    if priv_flag {
        return true;
    }
    let priv_budget_pos = match elem.get("privilegedBudget30d") {
        Some(serde_json::Value::Number(n)) => {
            n.as_i64().is_some_and(|v| v > 0) || n.as_u64().is_some_and(|v| v > 0)
        }
        Some(serde_json::Value::String(s)) => s.trim().parse::<i64>().is_ok_and(|v| v > 0),
        _ => false,
    };
    if priv_budget_pos {
        return true;
    }
    let relation = pg_json_field_text(elem, "relation").unwrap_or_default();
    let object = pg_json_field_text(elem, "object").unwrap_or_default();
    let probe = BaselineMeasurementRecord {
        deviation_uid: String::new(),
        relation,
        family: String::new(),
        subject: String::new(),
        object,
        observed: 0.0,
        expected: 0.0,
        peer_expected: 0.0,
        surprise_bits: 0.0,
        active_days: 0,
        coverage: String::new(),
        baseline_version: 0,
        shadow: false,
        privileged: false,
        origin_source_type: String::new(),
        parser_quarantined: false,
        fast_lane_ewma: 0.0,
        lexical_perplexity_bits: 0.0,
        privileged_budget_30d: 0,
        event_time: DateTime::<Utc>::UNIX_EPOCH,
        exemplar_event_uids: Vec::new(),
    };
    is_measurement_rank_privileged(&probe)
}

fn measurement_surprise_bits_json(elem: &serde_json::Value) -> f64 {
    let v = match elem.get("surpriseBits") {
        Some(serde_json::Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(serde_json::Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    };
    // Normalize `-0.0` to `+0.0` so `f64::total_cmp` ties `-0.0` and `0.0`
    // identically to PostgreSQL `double precision` `ORDER BY`.
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

/// Canonical merged top-64 `measurements_json` array + surviving `dev_key` list:
/// - Dedup by `dev_key = COALESCE(elem->>'deviationUid', elem::text)`, picking winner by
///   `(m_priv DESC, m_surprise DESC, src_ord ASC, elem_ord ASC, elem_text C-ASC)`.
/// - Top-64 selection ordered by
///   `(m_priv DESC, m_surprise DESC, dev_key C-ASC, src_ord ASC, elem_ord ASC, elem_text C-ASC)`.
/// - Final array ordered by `(m_priv DESC, m_surprise DESC, dev_key C-ASC, elem_text C-ASC)`.
pub(crate) fn merge_measurements_json(
    existing: &serde_json::Value,
    incoming: &serde_json::Value,
) -> (serde_json::Value, Vec<String>) {
    struct Candidate<'a> {
        src_ord: u8,
        elem_ord: usize,
        elem: &'a serde_json::Value,
        elem_text: String,
        dev_key: String,
        m_priv: bool,
        m_surprise: f64,
    }

    let mut deduped: HashMap<String, Candidate<'_>> = HashMap::new();
    for (src_ord, src_val) in [(0u8, existing), (1u8, incoming)] {
        let Some(arr) = src_val.as_array() else {
            continue;
        };
        for (elem_ord, elem) in arr.iter().enumerate() {
            let elem_text = canonical_json_text(elem);
            let dev_key =
                pg_json_field_text(elem, "deviationUid").unwrap_or_else(|| elem_text.clone());
            let m_priv = measurement_rank_privileged_json(elem);
            let m_surprise = measurement_surprise_bits_json(elem);
            let cand = Candidate {
                src_ord,
                elem_ord,
                elem,
                elem_text,
                dev_key: dev_key.clone(),
                m_priv,
                m_surprise,
            };
            match deduped.entry(dev_key) {
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(cand);
                }
                std::collections::hash_map::Entry::Occupied(mut o) => {
                    let cur = o.get();
                    let cmp = cand
                        .m_priv
                        .cmp(&cur.m_priv)
                        .reverse()
                        .then_with(|| cur.m_surprise.total_cmp(&cand.m_surprise))
                        .then_with(|| cand.src_ord.cmp(&cur.src_ord))
                        .then_with(|| cand.elem_ord.cmp(&cur.elem_ord))
                        .then_with(|| cand.elem_text.cmp(&cur.elem_text));
                    if cmp == std::cmp::Ordering::Less {
                        o.insert(cand);
                    }
                }
            }
        }
    }

    let mut ranked: Vec<Candidate<'_>> = deduped.into_values().collect();
    ranked.sort_by(|a, b| {
        b.m_priv
            .cmp(&a.m_priv)
            .then_with(|| b.m_surprise.total_cmp(&a.m_surprise))
            .then_with(|| a.dev_key.cmp(&b.dev_key))
            .then_with(|| a.src_ord.cmp(&b.src_ord))
            .then_with(|| a.elem_ord.cmp(&b.elem_ord))
            .then_with(|| a.elem_text.cmp(&b.elem_text))
    });
    ranked.truncate(MAX_MEASUREMENTS_PER_EPISODE);
    ranked.sort_by(|a, b| {
        b.m_priv
            .cmp(&a.m_priv)
            .then_with(|| b.m_surprise.total_cmp(&a.m_surprise))
            .then_with(|| a.dev_key.cmp(&b.dev_key))
            .then_with(|| a.elem_text.cmp(&b.elem_text))
    });

    let keys: Vec<String> = ranked.iter().map(|c| c.dev_key.clone()).collect();
    let elems: Vec<serde_json::Value> = ranked.into_iter().map(|c| c.elem.clone()).collect();
    (serde_json::Value::Array(elems), keys)
}

/// Extract effective normalized provenance sources for ONE individual JSON fused signal
/// object BEFORE grouping by `rule_key` (`Fable R8 P0`).
///
/// Emits [`UNRESOLVED_SOURCE_SENTINEL`] (`"__nano:unresolved_source__"`) whenever:
/// - the signal has zero valid non-empty source strings, OR
/// - any scalar provenance field (`sourceType`/`source_type`/`originSourceType`/`origin_source_type`)
///   is present, non-null, and non-string or blank, OR
/// - any array provenance field (`contributingSources`/`contributing_sources`) is present and
///   not an array, or contains any non-string/blank element, OR
/// - any source equals `"unknown"` or `"__nano:unresolved_source__"`.
pub(crate) fn signal_effective_sources(sig: &serde_json::Value) -> BTreeSet<String> {
    let mut valid: BTreeSet<String> = BTreeSet::new();
    let Some(obj) = sig.as_object() else {
        valid.insert(UNRESOLVED_SOURCE_SENTINEL.to_string());
        return valid;
    };

    let mut is_unresolved = false;

    for key in [
        "sourceType",
        "source_type",
        "originSourceType",
        "origin_source_type",
    ] {
        if let Some(val) = obj.get(key) {
            if !val.is_null() {
                match val.as_str() {
                    Some(s) => {
                        let trimmed = s.trim();
                        if trimmed.is_empty() {
                            is_unresolved = true;
                        } else {
                            valid.insert(trimmed.to_lowercase());
                        }
                    }
                    None => {
                        is_unresolved = true;
                    }
                }
            }
        }
    }

    for key in ["contributingSources", "contributing_sources"] {
        if let Some(val) = obj.get(key) {
            match val.as_array() {
                Some(arr) => {
                    for elem in arr {
                        match elem.as_str() {
                            Some(s) => {
                                let trimmed = s.trim();
                                if trimmed.is_empty() {
                                    is_unresolved = true;
                                } else {
                                    valid.insert(trimmed.to_lowercase());
                                }
                            }
                            None => {
                                is_unresolved = true;
                            }
                        }
                    }
                }
                None => {
                    is_unresolved = true;
                }
            }
        }
    }

    if valid.is_empty()
        || valid.contains("unknown")
        || valid.contains(UNRESOLVED_SOURCE_SENTINEL)
    {
        is_unresolved = true;
    }
    if is_unresolved {
        valid.insert(UNRESOLVED_SOURCE_SENTINEL.to_string());
    }
    valid
}

/// Canonical merged `<= 16` `fused_signals_json` array (`Fable R8 P0`):
/// - Retains only JSON object elements.
/// - Keys by `lower(COALESCE(NULLIF(trim(ruleId), ''), NULLIF(trim(ruleName), ''), elem::text))`.
/// - Keeps the first base object per `rule_key` by `(src_ord ASC, elem_ord ASC)`.
/// - Unions per-signal [`signal_effective_sources`] across all copies of `rule_key`.
/// - Caps at 16 ordered by `(src_ord ASC, elem_ord ASC, rule_key ASC)`.
/// - Removes legacy `contributing_sources` and stamps canonical `contributingSources`.
pub(crate) fn merge_fused_signals_json(
    existing: &serde_json::Value,
    incoming: &serde_json::Value,
) -> serde_json::Value {
    struct RuleGroup<'a> {
        src_ord: u8,
        elem_ord: usize,
        rule_key: String,
        base_sig: &'a serde_json::Value,
        merged_sources: BTreeSet<String>,
    }

    let mut groups: HashMap<String, RuleGroup<'_>> = HashMap::new();
    for (src_ord, src_val) in [(0u8, existing), (1u8, incoming)] {
        let Some(arr) = src_val.as_array() else {
            continue;
        };
        for (elem_ord, elem) in arr.iter().enumerate() {
            if !elem.is_object() {
                continue;
            }
            let rule_key = pg_json_field_text(elem, "ruleId")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    pg_json_field_text(elem, "ruleName")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| canonical_json_text(elem))
                .to_lowercase();
            let eff_sources = signal_effective_sources(elem);
            match groups.entry(rule_key.clone()) {
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(RuleGroup {
                        src_ord,
                        elem_ord,
                        rule_key,
                        base_sig: elem,
                        merged_sources: eff_sources,
                    });
                }
                std::collections::hash_map::Entry::Occupied(mut o) => {
                    o.get_mut().merged_sources.extend(eff_sources);
                }
            }
        }
    }

    let mut surviving: Vec<RuleGroup<'_>> = groups.into_values().collect();
    surviving.sort_by(|a, b| {
        a.src_ord
            .cmp(&b.src_ord)
            .then_with(|| a.elem_ord.cmp(&b.elem_ord))
            .then_with(|| a.rule_key.cmp(&b.rule_key))
    });
    surviving.truncate(MAX_FUSED_SIGNALS_PER_EPISODE);

    let out: Vec<serde_json::Value> = surviving
        .into_iter()
        .map(|g| {
            let mut obj = g.base_sig.as_object().cloned().unwrap_or_default();
            let had_legacy_snake = obj.remove("contributing_sources").is_some();
            // Rolling-upgrade collation stability: if an existing pre-upgrade row wrote the
            // exact same deduplicated normalized `contributingSources` set in a non-C Postgres
            // collation order (e.g. `en_US.UTF-8`), preserve its existing array order so
            // identical replays remain true 0-row no-ops instead of flip-flopping revisions.
            let preserve_existing_order = g.src_ord == 0
                && !had_legacy_snake
                && !g.merged_sources.is_empty()
                && obj
                    .get("contributingSources")
                    .and_then(|v| v.as_array())
                    .is_some_and(|arr| {
                        arr.len() == g.merged_sources.len()
                            && arr.iter().all(|elem| {
                                elem.as_str()
                                    .is_some_and(|s| g.merged_sources.contains(s))
                            })
                            && {
                                let distinct: HashSet<&str> =
                                    arr.iter().filter_map(|e| e.as_str()).collect();
                                distinct.len() == g.merged_sources.len()
                            }
                    });
            if !preserve_existing_order {
                let sources_arr: Vec<serde_json::Value> = if g.merged_sources.is_empty() {
                    vec![serde_json::Value::String(
                        UNRESOLVED_SOURCE_SENTINEL.to_string(),
                    )]
                } else {
                    g.merged_sources
                        .into_iter()
                        .filter(|s| !s.is_empty())
                        .map(serde_json::Value::String)
                        .collect()
                };
                obj.insert(
                    "contributingSources".to_string(),
                    serde_json::Value::Array(sources_arr),
                );
            }
            serde_json::Value::Object(obj)
        })
        .collect();
    serde_json::Value::Array(out)
}

/// Canonical positive-provenance retained `exemplar_event_uids` array (capped at 32)
/// across surviving `<= 16` fused signals, surviving top-64 measurements, and effective
/// front-door attribution (`Fable R8 P1 #1 & #2`, `Fable R9 P1 #1`).
pub(crate) fn compute_effective_exemplar_uids(
    existing_uids: &[String],
    incoming_uids: &[String],
    merged_fused: &serde_json::Value,
    merged_measurements: &serde_json::Value,
    effective_front_door: Option<&serde_json::Value>,
) -> Vec<String> {
    let mut authorized: HashSet<String> = HashSet::new();

    if let Some(arr) = merged_fused.as_array() {
        for sig in arr.iter().take(MAX_FUSED_SIGNALS_PER_EPISODE) {
            let uid = pg_json_field_text(sig, "eventUid")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    pg_json_field_text(sig, "event_uid")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                });
            if let Some(u) = uid {
                authorized.insert(u);
            }
        }
    }

    if let Some(arr) = merged_measurements.as_array() {
        for m in arr {
            for field in ["exemplarEventUids", "exemplar_event_uids"] {
                if let Some(uids) = m.get(field).and_then(|v| v.as_array()) {
                    for u in uids {
                        if let Some(text) = pg_json_elem_text(u) {
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                authorized.insert(trimmed.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(fd) = effective_front_door {
        for field in ["triggerEventUids", "trigger_event_uids"] {
            if let Some(uids) = fd.get(field).and_then(|v| v.as_array()) {
                for u in uids {
                    if let Some(text) = pg_json_elem_text(u) {
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            authorized.insert(trimmed.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::with_capacity(
        existing_uids
            .len()
            .saturating_add(incoming_uids.len())
            .min(MAX_EXEMPLAR_EVENT_UIDS),
    );
    let mut seen: HashSet<String> = HashSet::new();
    for raw_uid in existing_uids.iter().chain(incoming_uids.iter()) {
        let trimmed = raw_uid.trim();
        if !trimmed.is_empty() && authorized.contains(trimmed) && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
            if out.len() >= MAX_EXEMPLAR_EVENT_UIDS {
                break;
            }
        }
    }
    out
}

fn stamp_episode_revision(val: &serde_json::Value, revision: i64) -> serde_json::Value {
    let mut out = val.clone();
    if let Some(obj) = out.as_object_mut() {
        obj.insert("episodeRevision".to_string(), serde_json::json!(revision));
    }
    out
}

fn is_str_subset(incoming: &[String], existing: &[String]) -> bool {
    if incoming.is_empty() {
        return true;
    }
    let set: HashSet<&str> = existing.iter().map(String::as_str).collect();
    incoming.iter().all(|item| set.contains(item.as_str()))
}

fn sorted_distinct_union(existing: &[String], incoming: &[String]) -> Vec<String> {
    let mut set: BTreeSet<&str> = BTreeSet::new();
    for s in existing.iter().chain(incoming.iter()) {
        set.insert(s.as_str());
    }
    set.into_iter().map(str::to_string).collect()
}

fn has_new_measurement_relation_object_pair(
    existing_meas: &serde_json::Value,
    incoming_meas: &serde_json::Value,
) -> bool {
    let Some(in_arr) = incoming_meas.as_array() else {
        return false;
    };
    let existing_pairs: HashSet<(String, String)> = existing_meas
        .as_array()
        .into_iter()
        .flatten()
        .map(|om| {
            let rel = pg_json_field_text(om, "relation")
                .unwrap_or_default()
                .trim()
                .to_lowercase();
            let obj = pg_json_field_text(om, "object")
                .unwrap_or_default()
                .trim()
                .to_lowercase();
            (rel, obj)
        })
        .collect();

    for nm in in_arr {
        let obj = pg_json_field_text(nm, "object").unwrap_or_default();
        let obj_trim = obj.trim();
        if obj_trim.is_empty() {
            continue;
        }
        let rel_norm = pg_json_field_text(nm, "relation")
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let obj_norm = obj_trim.to_lowercase();
        if !existing_pairs.contains(&(rel_norm, obj_norm)) {
            return true;
        }
    }
    false
}

/// Evaluate the P1-13 CAS + strict monotonic progress + canonical rank-retention guard for
/// `cross_source_evidence_json` on conflict updates (`Current` tier only).
fn evaluate_cross_source_update(
    existing: &ExistingEpisodeRow,
    p: &EpisodeUpsertBindParams<'_>,
    existing_last_seen: DateTime<Utc>,
    incoming_last_seen: DateTime<Utc>,
    next_revision: i64,
) -> Option<serde_json::Value> {
    let cs = p.cross_source_json.as_ref()?;
    if p.persisted_revision != Some(existing.revision) {
        return None;
    }
    let strict_progress = (incoming_last_seen > existing_last_seen
        && p.deviation_count >= existing.deviation_count)
        || (incoming_last_seen == existing_last_seen
            && p.deviation_count > existing.deviation_count);
    let delta = i64::from(p.deviation_count) - i64::from(existing.deviation_count);
    if !strict_progress || delta >= (MAX_MEASUREMENTS_PER_EPISODE as i64) {
        return None;
    }

    let mut existing_ranked: Vec<(bool, f64, String)> = existing
        .measurements_json
        .as_array()
        .into_iter()
        .flatten()
        .map(|elem| {
            (
                measurement_rank_privileged_json(elem),
                measurement_surprise_bits_json(elem),
                measurement_dev_key(elem),
            )
        })
        .collect();
    existing_ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let stored_len = existing_ranked.len() as i64;
    let cap = MAX_MEASUREMENTS_PER_EPISODE as i64;
    let max_evicted = (stored_len + delta.max(0) - cap).max(0);
    let must_preserve = (stored_len - max_evicted).max(0) as usize;

    let incoming_keys: HashSet<String> = p
        .measurements_json
        .as_array()
        .into_iter()
        .flatten()
        .map(measurement_dev_key)
        .collect();

    let all_preserved = existing_ranked
        .iter()
        .take(must_preserve)
        .all(|(_, _, om_uid)| incoming_keys.contains(om_uid));
    if !all_preserved {
        return None;
    }

    Some(stamp_episode_revision(cs, next_revision))
}

/// Compute sanitized canonical initial-insert values in pure Rust before executing
/// `INSERT INTO baseline_episodes ... ON CONFLICT (tenant_id, fingerprint) DO NOTHING`.
pub(crate) fn prepare_initial_episode_insert(
    p: &EpisodeUpsertBindParams<'_>,
    tier: EpisodeSchemaTier,
) -> PreparedEpisodeInsert {
    let empty_arr = serde_json::Value::Array(Vec::new());
    let (merged_meas, _) = merge_measurements_json(&empty_arr, p.measurements_json);
    let merged_fused = match tier {
        EpisodeSchemaTier::Current | EpisodeSchemaTier::Pre444 => {
            merge_fused_signals_json(&empty_arr, p.fused_signals_json)
        }
        EpisodeSchemaTier::Legacy => serde_json::Value::Array(Vec::new()),
    };
    let incoming_uids = match tier {
        EpisodeSchemaTier::Current | EpisodeSchemaTier::Pre444 => p.safe_exemplar_uids,
        EpisodeSchemaTier::Legacy => p.safe_legacy_exemplar_uids,
    };
    let exemplar_event_uids = compute_effective_exemplar_uids(
        &[],
        incoming_uids,
        &merged_fused,
        &merged_meas,
        p.front_door_json.as_ref(),
    );
    let cross_source_evidence_json = match tier {
        EpisodeSchemaTier::Current => p
            .cross_source_json
            .as_ref()
            .map(|cs| stamp_episode_revision(cs, 1)),
        EpisodeSchemaTier::Pre444 | EpisodeSchemaTier::Legacy => None,
    };
    PreparedEpisodeInsert {
        exemplar_event_uids,
        first_seen: pg_timestamptz_micros(p.first_seen),
        last_seen: pg_timestamptz_micros(p.last_seen),
        measurements_json: merged_meas,
        fused_signals_json: merged_fused,
        cross_source_evidence_json,
    }
}

/// Pure-Rust merge engine for an existing locked `baseline_episodes` row.
/// Returns `None` when the incoming payload produces zero effective change (strict no-op:
/// `revision`, `updated_at`, and `triaged_at` remain untouched).
pub(crate) fn merge_existing_episode(
    existing: &ExistingEpisodeRow,
    p: &EpisodeUpsertBindParams<'_>,
    tier: EpisodeSchemaTier,
) -> Option<MergedEpisodeUpdate> {
    let existing_first = pg_timestamptz_micros(existing.first_seen);
    let existing_last = pg_timestamptz_micros(existing.last_seen);
    let incoming_first = pg_timestamptz_micros(p.first_seen);
    let incoming_last = pg_timestamptz_micros(p.last_seen);

    let (merged_meas, merged_meas_keys) =
        merge_measurements_json(&existing.measurements_json, p.measurements_json);
    let existing_meas_keys: HashSet<String> = existing
        .measurements_json
        .as_array()
        .into_iter()
        .flatten()
        .map(measurement_dev_key)
        .collect();
    let new_surviving_meas_count = merged_meas_keys
        .iter()
        .filter(|k| !existing_meas_keys.contains(*k))
        .count();

    let merged_fused = match tier {
        EpisodeSchemaTier::Current | EpisodeSchemaTier::Pre444 => {
            merge_fused_signals_json(&existing.fused_signals_json, p.fused_signals_json)
        }
        EpisodeSchemaTier::Legacy => serde_json::Value::Array(Vec::new()),
    };

    let effective_front_door = p
        .front_door_json
        .clone()
        .or_else(|| existing.front_door_attribution_json.clone());

    let incoming_uids = match tier {
        EpisodeSchemaTier::Current | EpisodeSchemaTier::Pre444 => p.safe_exemplar_uids,
        EpisodeSchemaTier::Legacy => p.safe_legacy_exemplar_uids,
    };
    let effective_exemplars = compute_effective_exemplar_uids(
        &existing.exemplar_event_uids,
        incoming_uids,
        &merged_fused,
        &merged_meas,
        effective_front_door.as_ref(),
    );

    let families_changed = !is_str_subset(p.families, &existing.families);
    let relations_changed = !is_str_subset(p.relations, &existing.relations);
    let origins_changed = !is_str_subset(p.origin_source_types, &existing.origin_source_types);
    let exemplars_changed = effective_exemplars != existing.exemplar_event_uids;
    let surprise_raised = p.max_surprise_bits > existing.max_surprise_bits;
    let priority_raised = p.priority_score > existing.priority_score;
    let active_days_raised = p.active_days > existing.active_days;
    let shadow_promoted = existing.shadow && !p.shadow;
    let priv_escalated = !existing.privileged && p.privileged;
    let first_seen_earlier = incoming_first < existing_first;
    let last_seen_later = incoming_last > existing_last;
    let front_door_added =
        existing.front_door_attribution_json.is_none() && p.front_door_json.is_some();
    let incoming_meas_non_empty = p
        .measurements_json
        .as_array()
        .is_some_and(|arr| !arr.is_empty());
    let meas_changed = new_surviving_meas_count > 0
        || (incoming_meas_non_empty
            && !jsonb_values_equal(&merged_meas, &existing.measurements_json));

    let tier_441_changed = match tier {
        EpisodeSchemaTier::Current | EpisodeSchemaTier::Pre444 => {
            let asset_tier_changed = p.asset_tier.is_some()
                && p.asset_tier != existing.asset_tier.as_deref()
                && existing.asset_tier.as_deref() != Some("tier0");
            let cohort_changed =
                p.entity_cohort.is_some() && p.entity_cohort != existing.entity_cohort.as_deref();
            let incoming_fused_non_empty = p
                .fused_signals_json
                .as_array()
                .is_some_and(|arr| !arr.is_empty());
            let fused_changed = incoming_fused_non_empty
                && !jsonb_values_equal(&merged_fused, &existing.fused_signals_json);
            asset_tier_changed || cohort_changed || fused_changed
        }
        EpisodeSchemaTier::Legacy => false,
    };

    let has_change = families_changed
        || relations_changed
        || origins_changed
        || exemplars_changed
        || surprise_raised
        || priority_raised
        || active_days_raised
        || shadow_promoted
        || priv_escalated
        || first_seen_earlier
        || last_seen_later
        || front_door_added
        || meas_changed
        || tier_441_changed;

    if !has_change {
        return None;
    }

    let families = sorted_distinct_union(&existing.families, p.families);
    let relations = sorted_distinct_union(&existing.relations, p.relations);
    let origin_source_types =
        sorted_distinct_union(&existing.origin_source_types, p.origin_source_types);
    let deviation_count = existing
        .deviation_count
        .saturating_add(i32::try_from(new_surviving_meas_count).unwrap_or(i32::MAX));
    let max_surprise_bits = existing.max_surprise_bits.max(p.max_surprise_bits);
    let priority_score = existing.priority_score.max(p.priority_score);
    let coverage = if p.active_days >= existing.active_days {
        p.coverage.to_string()
    } else {
        existing.coverage.clone()
    };
    let active_days = existing.active_days.max(p.active_days);
    let shadow = existing.shadow && p.shadow;
    let privileged = existing.privileged || p.privileged;
    let revision = existing.revision.saturating_add(1);

    let reopen_eligible = matches!(
        existing.status.as_str(),
        "dismissed" | "resolved" | "annotated"
    ) || (existing.status == "open" && existing.triaged_at.is_some());
    let should_reopen = reopen_eligible
        && (priv_escalated
            || families_changed
            || relations_changed
            || p.max_surprise_bits >= existing.max_surprise_bits + 4.0
            || (existing.status == "open"
                && existing.triaged_at.is_some()
                && existing.max_surprise_bits < 8.0
                && p.max_surprise_bits >= 8.0)
            || front_door_added
            || has_new_measurement_relation_object_pair(
                &existing.measurements_json,
                p.measurements_json,
            ));
    let (status, triaged_at) = if should_reopen {
        ("open".to_string(), None)
    } else {
        (existing.status.clone(), existing.triaged_at)
    };

    let first_seen = existing_first.min(incoming_first);
    let last_seen = existing_last.max(incoming_last);
    let asset_tier = if p.asset_tier == Some("tier0")
        || existing.asset_tier.as_deref() == Some("tier0")
    {
        Some("tier0".to_string())
    } else {
        p.asset_tier
            .map(str::to_string)
            .or_else(|| existing.asset_tier.clone())
    };
    let entity_cohort = p
        .entity_cohort
        .map(str::to_string)
        .or_else(|| existing.entity_cohort.clone());

    let cross_source_evidence_json = match tier {
        EpisodeSchemaTier::Current => evaluate_cross_source_update(
            existing,
            p,
            existing_last,
            incoming_last,
            revision,
        ),
        EpisodeSchemaTier::Pre444 | EpisodeSchemaTier::Legacy => None,
    };

    Some(MergedEpisodeUpdate {
        title: p.title.to_string(),
        families,
        relations,
        deviation_count,
        max_surprise_bits,
        priority_score,
        coverage,
        active_days,
        shadow,
        privileged,
        revision,
        status,
        triaged_at,
        origin_source_types,
        exemplar_event_uids: effective_exemplars,
        first_seen,
        last_seen,
        measurements_json: merged_meas,
        benign_checks_json: p.benign_checks_json.clone(),
        front_door_attribution_json: effective_front_door,
        fused_signals_json: merged_fused,
        asset_tier,
        entity_cohort,
        cross_source_evidence_json,
    })
}

/// Active scheduled maintenance / deploy change windows lookup SQL (migration 441).
/// Requires FULL containment (`starts_at <= ep.first_seen AND ends_at >= ep.last_seen`) —
/// NEVER partial overlap — and returns `(id, window_kind, scope_kind, scope_value, starts_at, ends_at)`
/// so relation-scoped windows cover ONLY matching relations!
pub(crate) const ACTIVE_CHANGE_WINDOWS_SQL: &str = "\
    SELECT id, window_kind, scope_kind, scope_value, starts_at, ends_at \
      FROM baseline_change_windows \
     WHERE tenant_id = $1 \
       AND cancelled_at IS NULL \
       AND created_by <> $7 \
       AND starts_at <= $2 \
       AND ends_at >= $3 \
       AND ( \
             (scope_kind = 'tenant' AND lower(btrim(scope_value)) IN ('*', lower(btrim($1)))) \
          OR (scope_kind = 'cohort' AND cardinality($4::text[]) > 0 AND lower(btrim(scope_value)) = ANY($4::text[])) \
          OR (scope_kind = 'entity' AND cardinality($5::text[]) > 0 AND lower(btrim(scope_value)) = ANY($5::text[])) \
          OR (scope_kind = 'relation' AND cardinality($6::text[]) > 0 AND lower(btrim(scope_value)) = ANY($6::text[])) \
       ) \
     ORDER BY CASE scope_kind \
                  WHEN 'entity' THEN 1 \
                  WHEN 'cohort' THEN 2 \
                  WHEN 'tenant' THEN 3 \
                  ELSE 4 \
              END, \
              created_at DESC \
     LIMIT 16";

/// Enterprise-only active AI-authored suppression lookup in unified `hunt_suppressions`
/// (migration 9000203). Fail-closed on tenant fingerprint, provenance `source_types <@`,
/// non-revoked/non-lapsed/unexpired bounds, and exact `suppressed_behaviors_json` tokens.
#[cfg(feature = "enterprise")]
pub(crate) const ACTIVE_AGENT_SUPPRESSION_SQL: &str = "\
    SELECT id, suppressed_behaviors_json \
      FROM hunt_suppressions \
     WHERE origin = 'agent' \
       AND origin_episode_id IS NOT NULL \
       AND created_by IS NULL \
       AND revoked_at IS NULL \
       AND lapsed_at IS NULL \
       AND expires_at IS NOT NULL \
       AND expires_at > NOW() \
       AND suppressed_behaviors_json IS NOT NULL \
       AND source_types_complete = TRUE \
       AND cardinality(source_types) > 0 \
       AND NOT (source_types @> ARRAY['__nano:unresolved_source__']::text[]) \
       AND source_types <@ $3::text[] \
       AND lower(entity_value) = lower($2) \
       AND ( \
             starts_with(COALESCE(fingerprint, ''), 'baseline_noise:t:' || $1 || ':') \
          OR ( \
                 $1 = 'default' \
             AND starts_with(COALESCE(fingerprint, ''), 'baseline_noise:') \
             AND NOT starts_with(COALESCE(fingerprint, ''), 'baseline_noise:t:') \
             ) \
       ) \
     ORDER BY created_at DESC \
     LIMIT 16";

/// Prior human ruling lookup SQL: strictly scoped to the last 90 days and
/// human authors (`ruled_by <> SYSTEM_AI_USER_ID`), preferring the immutable
/// `r.ruled_behaviors_json` snapshot recorded at ruling time (migration 440)
/// and falling back to `prev.measurements_json` only for legacy pre-440 rows.
pub(crate) const PRIOR_HUMAN_RULING_SQL: &str = "\
    SELECT r.verdict, r.id, r.reason, r.fingerprint, r.ruled_behaviors_json, prev.measurements_json \
      FROM baseline_episode_rulings r \
      LEFT JOIN baseline_episodes prev ON prev.id = r.episode_id \
     WHERE r.tenant_id = $1 \
       AND r.ruled_by <> $4 \
       AND r.ruled_at >= NOW() - INTERVAL '90 days' \
       AND (r.fingerprint = $2 OR r.primary_subject = $3) \
     ORDER BY (r.fingerprint = $2) DESC, r.ruled_at DESC \
     LIMIT 32";

/// N-1 rolling-upgrade fallback when `r.ruled_behaviors_json` is not yet present (`42703`).
const PRIOR_HUMAN_RULING_LEGACY_SQL: &str = "\
    SELECT r.verdict, r.id, r.reason, r.fingerprint, NULL::jsonb, prev.measurements_json \
      FROM baseline_episode_rulings r \
      JOIN baseline_episodes prev ON prev.id = r.episode_id \
     WHERE r.tenant_id = $1 \
       AND r.ruled_by <> $4 \
       AND r.ruled_at >= NOW() - INTERVAL '90 days' \
       AND (r.fingerprint = $2 OR r.primary_subject = $3) \
     ORDER BY (r.fingerprint = $2) DESC, r.ruled_at DESC \
     LIMIT 32";

/// Extract the exact `(relation::object)` scope tokens covered by a prior human ruling.
/// Prefers the immutable `ruled_behaviors_json` snapshot taken when the analyst recorded
/// the ruling so subsequent merges into that historical episode can NEVER retroactively
/// expand what the human approved as benign. Falls back to `prev_measurements_json` ONLY
/// for legacy pre-440 ruling rows where `ruled_behaviors_json` is `NULL`.
pub(crate) fn extract_prior_ruling_tokens(
    ruled_behaviors_json: Option<&serde_json::Value>,
    prev_measurements_json: Option<&serde_json::Value>,
) -> Vec<String> {
    if let Some(serde_json::Value::Array(arr)) = ruled_behaviors_json {
        return arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|t| t.contains("::"))
            .collect();
    }
    let Some(serde_json::Value::Array(arr)) = prev_measurements_json else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|elem| {
            let rel = elem.get("relation").and_then(|v| v.as_str())?;
            let obj = elem.get("object").and_then(|v| v.as_str())?;
            let tok = format_behavior_scope_token(rel, obj);
            tok.contains("::").then_some(tok)
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Partition of a tenant's per-source watermarks at the start of a correlator tick (`NAN-6268`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TenantWatermarkPartition {
    /// Minimum `last_ingest_time_ms` across active in-frontier sources (within
    /// [`SPARSE_SOURCE_LAG_SECS`] of `frontier_max`), or fallback active watermark when all
    /// sources are older than 24h.
    pub frontier_wm_ms: Option<i64>,
    /// Active in-frontier `source_type` names (`ms >= lag_cutoff_ms`, excluding
    /// `CORRELATOR_BACKLOG_SOURCE`) that are exhaustively covered by a full tenant-wide
    /// forward scan through `window_end_ms`.
    pub in_frontier_sources: BTreeSet<String>,
    /// ALL active lagging `source_type` names (`now - 24h <= ms < lag_cutoff_ms`, BEFORE
    /// `MAX_LAGGING_SOURCES_PER_TICK` truncation) so frontier advancement NEVER advances a
    /// lagging sparse source ahead of its independent per-source catch-up scan.
    pub all_lagging_sources: BTreeSet<String>,
    /// Oldest up to [`MAX_LAGGING_SOURCES_PER_TICK`] lagging `(tenant, source_type, wm_ms)` rows
    /// scanned independently per-source once the frontier catches up.
    pub lagging_sources: Vec<(String, String, i64)>,
}

/// Partition per-`(tenant_id, source_type)` watermarks into active in-frontier sources,
/// lagging sparse sources (>1h behind `frontier_max`, within 24h), and the effective
/// `frontier_wm_ms` (`NAN-6268`).
pub(crate) fn partition_tenant_watermarks(
    rows: &[(String, String, i64)],
    now: DateTime<Utc>,
) -> TenantWatermarkPartition {
    let cutoff_24h_ms = (now - Duration::hours(24)).timestamp_millis();
    let non_cursor: Vec<&(String, String, i64)> = rows
        .iter()
        .filter(|(_, src, ms)| *ms > 0 && src != CORRELATOR_BACKLOG_SOURCE)
        .collect();

    let max_active = non_cursor
        .iter()
        .map(|(_, _, ms)| *ms)
        .filter(|&ms| ms >= cutoff_24h_ms)
        .max();

    let Some(frontier_max) = max_active else {
        let all_wms: Vec<i64> = non_cursor.iter().map(|(_, _, ms)| *ms).collect();
        return TenantWatermarkPartition {
            frontier_wm_ms: select_active_watermark_ms(&all_wms, now),
            in_frontier_sources: BTreeSet::new(),
            all_lagging_sources: BTreeSet::new(),
            lagging_sources: Vec::new(),
        };
    };

    let lag_cutoff_ms = frontier_max
        .saturating_sub(SPARSE_SOURCE_LAG_SECS * 1_000)
        .max(cutoff_24h_ms);
    let mut frontier_min: Option<i64> = None;
    let mut in_frontier_sources: BTreeSet<String> = BTreeSet::new();
    let mut all_lagging_sources: BTreeSet<String> = BTreeSet::new();
    let mut lagging_sources: Vec<(String, String, i64)> = Vec::new();

    for (tenant, src, ms) in non_cursor {
        let ms = *ms;
        if ms >= lag_cutoff_ms {
            frontier_min = Some(match frontier_min {
                Some(prev) => prev.min(ms),
                None => ms,
            });
            in_frontier_sources.insert(src.clone());
        } else if ms >= cutoff_24h_ms {
            all_lagging_sources.insert(src.clone());
            lagging_sources.push((tenant.clone(), src.clone(), ms));
        }
    }

    // If legacy rows with different `tenant_id` casing/whitespace normalized onto the same
    // tenant and placed the same `source_type` in both sets, keep it lagging so frontier
    // advancement can never skip past its older watermark.
    for lag_src in &all_lagging_sources {
        in_frontier_sources.remove(lag_src);
    }

    lagging_sources.sort_by_key(|(_, _, ms)| *ms);
    lagging_sources.truncate(MAX_LAGGING_SOURCES_PER_TICK);
    TenantWatermarkPartition {
        frontier_wm_ms: frontier_min.or(Some(frontier_max)),
        in_frontier_sources,
        all_lagging_sources,
        lagging_sources,
    }
}

/// Partition per-`(tenant_id, source_type)` watermarks into:
/// - `frontier_wm`: the `MIN(wm)` across active frontier sources (within
///   [`SPARSE_SOURCE_LAG_SECS`] of the newest active source), so a sparse source
///   quiet for 20 hours NEVER pins busy sources back 20h!
/// - `lagging_sources`: sources active within the last 24h that lag > 1h behind
///   the frontier, scanned independently per-source and advanced even when empty.
#[cfg(test)]
pub(crate) fn partition_frontier_and_lagging_watermarks(
    rows: &[(String, String, i64)],
    now: DateTime<Utc>,
) -> (Option<i64>, Vec<(String, String, i64)>) {
    let part = partition_tenant_watermarks(rows, now);
    (part.frontier_wm_ms, part.lagging_sources)
}

/// Select the exact `source_type` names whose `last_ingest_time_ms` may safely advance to
/// `frontier_advance_ms` after a tenant-wide forward scan completes (`NAN-6268`).
///
/// Safety invariants:
/// - Returns empty unless `caught_up && frontier_proven && !overlap_aborted && frontier_advance_ms > 0`.
/// - Includes every active in-frontier source (`partition.in_frontier_sources`) AND every source
///   observed during this tick (`seen_sources_this_tick`), so quiet (<1h) sources and newly
///   discovered sources from earlier catch-up pages cannot pin the next tick's frontier backwards.
/// - Strictly excludes `CORRELATOR_BACKLOG_SOURCE` and ALL lagging sparse sources
///   (`partition.all_lagging_sources`, including sources beyond `MAX_LAGGING_SOURCES_PER_TICK`).
pub(crate) fn select_frontier_advance_sources(
    partition: &TenantWatermarkPartition,
    seen_sources_this_tick: &BTreeSet<String>,
    caught_up: bool,
    frontier_proven: bool,
    overlap_aborted: bool,
    frontier_advance_ms: i64,
) -> Vec<String> {
    if !caught_up || !frontier_proven || overlap_aborted || frontier_advance_ms <= 0 {
        return Vec::new();
    }
    partition
        .in_frontier_sources
        .iter()
        .chain(seen_sources_this_tick.iter())
        .filter(|src| {
            !src.is_empty()
                && src.as_str() != CORRELATOR_BACKLOG_SOURCE
                && !partition.all_lagging_sources.contains(src.as_str())
        })
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Scan plan for one tenant's correlator tick.
///
/// NEVER drops the overlap window to zero — in BOTH steady-state frontier mode and backlog
/// catch-up mode, preserves a bounded safety window (`BACKLOG_SAFETY_OVERLAP_SECS` = 5m, or
/// `MAX_BACKLOG_OVERLAP_PAGES * MAX_DEVIATIONS_PER_POLL` = 10,000 rows, whichever is reached
/// first) behind `forward_cursor` while advancing Phase 2 strictly monotonically forward from
/// `forward_cursor` so ticks neither skip late-published/out-of-order rows nor re-scan 30 minutes
/// of already-seen deviations on every 60-second poll (`NAN-6268`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CorrelatorScanPlan {
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub resuming_backlog: bool,
    pub forward_cursor: Option<(i64, Option<String>)>,
}

/// Build the held [`TenantBacklogProgress`] returned immediately when Phase 1 safety overlap
/// aborts early (`overlap_aborted == true`), ensuring Phase 2 never runs and neither
/// `upsert_correlator_watermark` nor `set_backlog_cursor` / `advance_frontier_watermarks` can
/// advance past `plan.forward_cursor` (`NAN-6268`).
pub(crate) fn build_aborted_overlap_progress(
    tenant_id: &str,
    plan: &CorrelatorScanPlan,
    window_end_ms: i64,
) -> TenantBacklogProgress {
    let held_start = plan
        .forward_cursor
        .clone()
        .unwrap_or((plan.window_start.timestamp_millis(), None));
    let lag_secs = (window_end_ms.saturating_sub(held_start.0)).max(0) / 1_000;
    TenantBacklogProgress {
        tenant_id: tenant_id.to_string(),
        resuming_backlog: plan.resuming_backlog,
        has_remaining_backlog: false,
        start_cursor: held_start,
        next_cursor: None,
        lag_secs,
    }
}

/// Post-scan reconciliation decision when Phase 2 exits with `caught_up == true` (`NAN-6268`).
/// Prevents reporting a false `0s` lag sample, clearing the backlog cursor, or running
/// `lagging_sources` catch-up when the frontier scan was unproven or had watermark write failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CaughtUpPostScanDecision {
    pub frontier_clean: bool,
    pub can_clear_backlog_cursor: bool,
    pub can_scan_lagging_sources: bool,
    pub reported_lag_secs: i64,
}

pub(crate) fn decide_caught_up_post_scan(
    frontier_proven: bool,
    watermark_upsert_failed: bool,
    overlap_aborted: bool,
    window_end_ms: i64,
    cursor_ingest_ms: i64,
) -> CaughtUpPostScanDecision {
    let frontier_clean = frontier_proven && !watermark_upsert_failed;
    let clean_for_commit = frontier_clean && !overlap_aborted;
    let reported_lag_secs = if clean_for_commit {
        0
    } else {
        (window_end_ms.saturating_sub(cursor_ingest_ms)).max(0) / 1_000
    };
    CaughtUpPostScanDecision {
        frontier_clean,
        can_clear_backlog_cursor: clean_for_commit,
        can_scan_lagging_sources: clean_for_commit,
        reported_lag_secs,
    }
}

/// Compute the full [`CorrelatorScanPlan`] for a tenant tick.
///
/// - Backlog catch-up mode (`backlog_cursor = Some((cursor_ms, cursor_uid))` with
///   `0 < cursor_ms <= now_ms`): preserves a bounded safety overlap
///   `[cursor_ms - BACKLOG_SAFETY_OVERLAP_SECS, cursor_ms]` (clamped at `now - 24h`, capped at
///   `MAX_BACKLOG_OVERLAP_PAGES * MAX_DEVIATIONS_PER_POLL` = 10,000 rows, whichever is reached
///   first) for out-of-order/late-published rows while keeping
///   `forward_cursor = Some((effective_cursor_ms, effective_cursor_uid))` so forward pagination
///   advances strictly monotonically without stalling or looping infinitely.
/// - Steady-state frontier mode (`backlog_cursor = None`, `frontier_wm_ms = Some(wm_ms)` with
///   `wm_ms > 0`): uses the same two-phase split (`NAN-6268`) with `resuming_backlog = false`,
///   sweeping `[effective_wm - BACKLOG_SAFETY_OVERLAP_SECS, effective_wm]` descending in Phase 1
///   (up to 5m or `MAX_BACKLOG_OVERLAP_PAGES * MAX_DEVIATIONS_PER_POLL` = 10,000 rows, whichever
///   is reached first) and scanning strictly incrementally from
///   `forward_cursor = Some((effective_wm_ms, None))` in Phase 2. Late-arriving pull-connector
///   events (CloudTrail/Okta) arrive with `ingest_time_ms = publish_now >= effective_wm_ms`
///   inside the 7-day `event_time` envelope, so high-volume steady-state ticks scan only the
///   incremental ~60s delta without tripping `MAX_PAGES_PER_TICK` every minute.
/// - Cold-boot mode (`backlog_cursor = None`, `frontier_wm_ms = None`): scans
///   `[now - INITIAL_LOOKBACK_SECS, now]` with `forward_cursor = None`.
pub(crate) fn compute_tick_scan_plan(
    frontier_wm_ms: Option<i64>,
    backlog_cursor: Option<(i64, Option<String>)>,
    now: DateTime<Utc>,
) -> CorrelatorScanPlan {
    let now_ms = now.timestamp_millis();
    // Accept `*ms <= now_ms` so fast back-to-back catch-up ticks sharing the same millisecond
    // (or a small backward NTP step) keep resuming backlog instead of falling back to normal mode (`P2-5`).
    if let Some((cursor_ms, cursor_uid)) = backlog_cursor.filter(|(ms, _)| *ms > 0 && *ms <= now_ms)
    {
        let floor = now - Duration::hours(24);
        let cursor_dt = Utc
            .timestamp_millis_opt(cursor_ms)
            .single()
            .unwrap_or(floor)
            .max(floor);
        let effective_cursor_ms = cursor_dt.timestamp_millis();
        let effective_cursor_uid = if effective_cursor_ms == cursor_ms {
            cursor_uid
        } else {
            None
        };
        let overlap_start =
            (cursor_dt - Duration::seconds(BACKLOG_SAFETY_OVERLAP_SECS)).max(floor);
        let end = if now <= cursor_dt {
            cursor_dt + Duration::seconds(1)
        } else {
            now
        };
        return CorrelatorScanPlan {
            window_start: overlap_start,
            window_end: end,
            resuming_backlog: true,
            forward_cursor: Some((effective_cursor_ms, effective_cursor_uid)),
        };
    }
    if let Some(wm_ms) = frontier_wm_ms.filter(|&ms| ms > 0) {
        let floor = now - Duration::hours(24);
        let wm_dt = Utc
            .timestamp_millis_opt(wm_ms)
            .single()
            .unwrap_or(floor)
            .clamp(floor, now);
        let effective_wm_ms = wm_dt.timestamp_millis();
        let overlap_start =
            (wm_dt - Duration::seconds(BACKLOG_SAFETY_OVERLAP_SECS)).max(floor);
        let end = if now <= overlap_start {
            overlap_start + Duration::seconds(1)
        } else {
            now
        };
        return CorrelatorScanPlan {
            window_start: overlap_start,
            window_end: end,
            resuming_backlog: false,
            forward_cursor: Some((effective_wm_ms, None)),
        };
    }
    let (start, end) = compute_correlator_scan_window(None, now);
    CorrelatorScanPlan {
        window_start: start,
        window_end: end,
        resuming_backlog: false,
        forward_cursor: None,
    }
}

/// Compute `(window_start, window_end, resuming_backlog)` for a correlator tick.
/// Always preserves a bounded safety overlap buffer (`BACKLOG_SAFETY_OVERLAP_SECS` whenever a
/// frontier watermark or backlog cursor is active — NEVER zero!).
#[cfg(test)]
pub(crate) fn compute_tick_scan_window(
    frontier_wm_ms: Option<i64>,
    backlog_cursor_ms: Option<i64>,
    now: DateTime<Utc>,
) -> (DateTime<Utc>, DateTime<Utc>, bool) {
    let plan = compute_tick_scan_plan(
        frontier_wm_ms,
        backlog_cursor_ms.map(|ms| (ms, None)),
        now,
    );
    (plan.window_start, plan.window_end, plan.resuming_backlog)
}

/// Bounded in-memory deduplication cache keyed by exact
/// `(ingest_time_ms, tenant_id, deviation_uid)`.
///
/// Guarantees:
/// - Distinct UIDs sharing the exact same `ingest_time_ms` NEVER collide.
/// - Re-scanned rows in normal 30m overlap or backlog safety overlap windows are
///   skipped in O(log N) without re-triggering correlation or Postgres writes.
/// - Keys are committed ONLY after persistence succeeds (rolled-back failed episodes
///   are never marked seen).
#[derive(Debug, Clone)]
pub(crate) struct SeenDeviationCache {
    max_entries: usize,
    entries: BTreeSet<(i64, String, String)>,
}

impl Default for SeenDeviationCache {
    fn default() -> Self {
        Self::new(MAX_SEEN_DEVIATION_KEYS)
    }
}

impl SeenDeviationCache {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: BTreeSet::new(),
        }
    }

    pub(crate) fn contains(&self, tenant_id: &str, ingest_time_ms: i64, deviation_uid: &str) -> bool {
        self.entries.contains(&(
            ingest_time_ms,
            tenant_id.trim().to_ascii_lowercase(),
            deviation_uid.to_string(),
        ))
    }

    pub(crate) fn insert(&mut self, tenant_id: &str, ingest_time_ms: i64, deviation_uid: &str) -> bool {
        let key = (
            ingest_time_ms,
            tenant_id.trim().to_ascii_lowercase(),
            deviation_uid.to_string(),
        );
        let inserted = self.entries.insert(key);
        while self.entries.len() > self.max_entries {
            self.entries.pop_first();
        }
        inserted
    }

    pub(crate) fn prune_before(&mut self, min_ingest_ms: i64) {
        while let Some(first) = self.entries.first() {
            if first.0 < min_ingest_ms {
                self.entries.pop_first();
            } else {
                break;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Format a strict exact-match nPL literal that fails closed (`None`) on empty strings,
/// control characters, unrepresentable quote combinations, AND nPL wildcard metacharacters
/// (`*` and `?`), which nPL base-search field equality treats as wildcard globs with no
/// literal escape (so an attacker object `"*"` can NEVER match arbitrary fleet peers!).
pub(crate) fn format_npl_exact_literal(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('*') || trimmed.contains('?') {
        return None;
    }
    format_npl_quoted_literal(trimmed)
}

/// Build an injection- and wildcard-safe nPL query filtering
/// `class_uid=<uid> device.hostname=<lit> | head <limit>`.
/// Returns `None` if `host` contains wildcards (`*`/`?`), unrepresentable quotes, or control chars.
pub(crate) fn build_host_class_query(class_uid: u32, host: &str, limit: usize) -> Option<String> {
    build_host_class_query_with_raw(class_uid, host, None, limit)
}

/// Build an injection- and wildcard-safe nPL query filtering `class_uid=<uid>` on
/// `device.hostname=<host>` and (when distinct, e.g. a pre-folded Kubernetes pod name)
/// `device.hostname=<raw_host>`.
pub(crate) fn build_host_class_query_with_raw(
    class_uid: u32,
    host: &str,
    raw_host: Option<&str>,
    limit: usize,
) -> Option<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    let lit = format_npl_exact_literal(trimmed)?;
    let raw_lit = raw_host
        .map(str::trim)
        .filter(|r| !r.is_empty() && r.len() <= 256 && !r.eq_ignore_ascii_case(trimmed))
        .and_then(format_npl_exact_literal);
    match raw_lit {
        Some(rl) => Some(format!(
            "class_uid={class_uid} (device.hostname={lit} OR device.hostname={rl}) | head {limit}"
        )),
        None => Some(format!(
            "class_uid={class_uid} device.hostname={lit} | head {limit}"
        )),
    }
}

/// Normalize an entity kind label across `baseline_entity_tags`, `CorrelatedEpisode`,
/// `lookup_assets`, `user_registry`, and enterprise `risk_watchlist_members`.
fn normalize_asset_entity_kind(kind: &str) -> &'static str {
    match kind.trim().to_ascii_lowercase().as_str() {
        "host" | "hostname" | "device" => "host",
        "user" | "account" | "email" => "user",
        "ip" | "src_ip" | "dst_ip" => "ip",
        "service" => "service",
        "principal" => "principal",
        "domain" => "domain",
        "app" | "route" => "app",
        _ => "entity",
    }
}

/// Extract the lowercase short hostname label (prefix before the first `.`) when
/// `norm_kind` is `"host"` or `"entity"` and `value_lower` looks like a hostname FQDN.
/// Strictly NEVER splits emails containing `@`, IPv4/IPv6 addresses, domains, or
/// user/principal/service identifiers!
pub(crate) fn host_short_label<'a>(norm_kind: &str, value_lower: &'a str) -> Option<&'a str> {
    let trimmed = value_lower.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains(':')
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return None;
    }
    if !matches!(norm_kind, "host" | "entity") {
        return None;
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let (short, rest) = trimmed.split_once('.')?;
    if short.is_empty() || rest.is_empty() {
        return None;
    }
    let valid_host = short
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && trimmed.chars().any(|c| c.is_ascii_alphabetic());
    valid_host.then_some(short)
}

/// Immutable read-only snapshot of cached Tier-0 crown-jewel assets & cohort overrides
/// shared across concurrent episode persistence tasks (lock-free, `Arc`-shared).
#[derive(Debug, Clone, Default)]
pub(crate) struct Tier0AssetSnapshot {
    /// True ONLY after at least one clean DB load succeeded without transient errors.
    /// When `false`, callers MUST fail closed (treat Tier-0 status as unknown and block
    /// automated suppression, peer-rollout closure, deploy closure, and noisy damping).
    pub(crate) loaded_successfully: bool,
    /// Tenant-scoped Tier-0 tags: `(tenant_lower, norm_kind, value_lower)`.
    tier0_tenant: HashSet<(String, String, String)>,
    /// Tenant-scoped Tier-1 tags: `(tenant_lower, norm_kind, value_lower)`.
    tier1_tenant: HashSet<(String, String, String)>,
    /// Tenant-scoped cohort overrides from `baseline_entity_tags`:
    /// `(tenant_lower, norm_kind, value_lower) -> cohort`.
    cohort_overrides: HashMap<(String, String, String), String>,
    /// Global Tier-0 entries loaded from `public.lookup_assets`, `public.user_registry`,
    /// and (enterprise) dedicated-tenant `risk_watchlists`: `(norm_kind, value_lower)`.
    tier0_global: HashSet<(String, String)>,
}

impl Tier0AssetSnapshot {
    pub(crate) fn is_tier0_status_known(&self) -> bool {
        self.loaded_successfully
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn total_entries(&self) -> usize {
        self.tier0_tenant.len()
            + self.tier1_tenant.len()
            + self.cohort_overrides.len()
            + self.tier0_global.len()
    }

    pub(crate) fn insert_tenant_tier0(&mut self, tenant: &str, kind: &str, value: &str) {
        let t = tenant.trim().to_ascii_lowercase();
        let k = normalize_asset_entity_kind(kind).to_string();
        let v = value.trim().to_ascii_lowercase();
        if t.is_empty() || v.is_empty() {
            return;
        }
        if let Some(short) = host_short_label(&k, &v).map(str::to_string) {
            self.tier0_tenant.insert((t.clone(), k.clone(), short));
        }
        self.tier0_tenant.insert((t, k, v));
    }

    pub(crate) fn insert_tenant_tier1(&mut self, tenant: &str, kind: &str, value: &str) {
        let t = tenant.trim().to_ascii_lowercase();
        let k = normalize_asset_entity_kind(kind).to_string();
        let v = value.trim().to_ascii_lowercase();
        if t.is_empty() || v.is_empty() {
            return;
        }
        if let Some(short) = host_short_label(&k, &v).map(str::to_string) {
            self.tier1_tenant.insert((t.clone(), k.clone(), short));
        }
        self.tier1_tenant.insert((t, k, v));
    }

    pub(crate) fn insert_cohort_override(
        &mut self,
        tenant: &str,
        kind: &str,
        value: &str,
        cohort: &str,
    ) {
        let t = tenant.trim().to_ascii_lowercase();
        let k = normalize_asset_entity_kind(kind).to_string();
        let v = value.trim().to_ascii_lowercase();
        let c = cohort.trim();
        if t.is_empty() || v.is_empty() || c.is_empty() {
            return;
        }
        if let Some(short) = host_short_label(&k, &v).map(str::to_string) {
            self.cohort_overrides
                .entry((t.clone(), k.clone(), short))
                .or_insert_with(|| c.to_string());
        }
        self.cohort_overrides.insert((t, k, v), c.to_string());
    }

    pub(crate) fn insert_global_tier0(&mut self, kind: &str, value: &str) {
        let k = normalize_asset_entity_kind(kind).to_string();
        let v = value.trim().to_ascii_lowercase();
        if v.is_empty() {
            return;
        }
        if let Some(short) = host_short_label(&k, &v).map(str::to_string) {
            self.tier0_global.insert((k.clone(), short));
        }
        self.tier0_global.insert((k, v));
    }

    fn candidate_kinds(subject_kind: &str) -> &'static [&'static str] {
        match normalize_asset_entity_kind(subject_kind) {
            "host" => &["host"],
            "user" => &["user", "principal"],
            "principal" => &["principal", "user", "service"],
            "ip" => &["ip"],
            "service" => &["service", "principal"],
            "domain" => &["domain"],
            "app" => &["app"],
            _ => &["entity", "host", "user", "principal", "ip", "service", "domain", "app"],
        }
    }

    fn candidate_values(subject: &str, subject_kind: &str, raw_hostnames: &BTreeSet<String>) -> Vec<String> {
        let norm_kind = normalize_asset_entity_kind(subject_kind);
        let mut out = Vec::new();
        let mut push_norm = |raw: &str| {
            let norm = raw.trim().to_ascii_lowercase();
            if norm.is_empty() {
                return;
            }
            if !out.contains(&norm) {
                out.push(norm.clone());
            }
            if let Some(short) = host_short_label(norm_kind, &norm) {
                if !out.iter().any(|v| v == short) {
                    out.push(short.to_string());
                }
            }
        };
        push_norm(subject);
        if norm_kind == "host" {
            for raw in raw_hostnames {
                push_norm(raw);
            }
        }
        out
    }

    pub(crate) fn is_tier0(
        &self,
        tenant_id: &str,
        subject_kind: &str,
        subject: &str,
        raw_hostnames: &BTreeSet<String>,
    ) -> bool {
        let norm_tenant = tenant_id.trim().to_ascii_lowercase();
        let kinds = Self::candidate_kinds(subject_kind);
        let values = Self::candidate_values(subject, subject_kind, raw_hostnames);
        for val in &values {
            for &kind in kinds {
                if self
                    .tier0_tenant
                    .contains(&(norm_tenant.clone(), kind.to_string(), val.clone()))
                {
                    return true;
                }
                if self.tier0_global.contains(&(kind.to_string(), val.clone())) {
                    return true;
                }
            }
        }
        false
    }

    pub(crate) fn asset_tier_for(
        &self,
        tenant_id: &str,
        subject_kind: &str,
        subject: &str,
        raw_hostnames: &BTreeSet<String>,
    ) -> Option<&'static str> {
        if self.is_tier0(tenant_id, subject_kind, subject, raw_hostnames) {
            return Some("tier0");
        }
        let norm_tenant = tenant_id.trim().to_ascii_lowercase();
        let kinds = Self::candidate_kinds(subject_kind);
        let values = Self::candidate_values(subject, subject_kind, raw_hostnames);
        for val in &values {
            for &kind in kinds {
                if self
                    .tier1_tenant
                    .contains(&(norm_tenant.clone(), kind.to_string(), val.clone()))
                {
                    return Some("tier1");
                }
            }
        }
        None
    }

    pub(crate) fn cohort_override(
        &self,
        tenant_id: &str,
        subject_kind: &str,
        subject: &str,
        raw_hostnames: &BTreeSet<String>,
    ) -> Option<&str> {
        let norm_tenant = tenant_id.trim().to_ascii_lowercase();
        let kinds = Self::candidate_kinds(subject_kind);
        let values = Self::candidate_values(subject, subject_kind, raw_hostnames);
        for val in &values {
            for &kind in kinds {
                if let Some(cohort) =
                    self.cohort_overrides
                        .get(&(norm_tenant.clone(), kind.to_string(), val.clone()))
                {
                    return Some(cohort.as_str());
                }
            }
        }
        None
    }
}

/// Bounded (10,000 entries, 5m TTL, 30s error retry backoff) Tier-0 crown-jewel & cohort cache
/// loaded from open-core tables (`baseline_entity_tags`, `public.lookup_assets`,
/// `public.user_registry`) and (under `#[cfg(feature = "enterprise")]`) enabled
/// `risk_watchlists` + `risk_watchlist_members`.
///
/// Fail-closed durability:
/// - On DB error, logs at `warn!`, NEVER overwrites an existing last-good snapshot, and retries
///   after [`TIER0_CACHE_RETRY_BACKOFF_SECS`] (30s) instead of waiting 5 minutes.
/// - Until at least one clean load completes, `is_tier0_status_known()` is `false` so callers
///   fail closed and block automated suppression / peer-rollout / deploy closure / damping.
#[derive(Debug, Clone)]
pub(crate) struct Tier0AssetCache {
    snapshot: Arc<Tier0AssetSnapshot>,
    refreshed_at: Option<DateTime<Utc>>,
    next_refresh_at: Option<DateTime<Utc>>,
    loaded_successfully: bool,
    max_entries: usize,
}

impl Default for Tier0AssetCache {
    fn default() -> Self {
        Self {
            snapshot: Arc::new(Tier0AssetSnapshot::default()),
            refreshed_at: None,
            next_refresh_at: None,
            loaded_successfully: false,
            max_entries: TIER0_CACHE_MAX_ENTRIES,
        }
    }
}

impl Tier0AssetCache {
    pub(crate) fn snapshot(&self) -> Arc<Tier0AssetSnapshot> {
        Arc::clone(&self.snapshot)
    }

    pub(crate) fn is_tier0_status_known(&self) -> bool {
        self.loaded_successfully && self.snapshot.is_tier0_status_known()
    }

    pub(crate) fn is_refresh_due(&self, now: DateTime<Utc>) -> bool {
        self.next_refresh_at.is_none_or(|next| now >= next)
    }

    pub(crate) fn apply_refresh_result(
        &mut self,
        res: Result<Tier0AssetSnapshot, String>,
        now: DateTime<Utc>,
    ) {
        match res {
            Ok(mut fresh) => {
                fresh.loaded_successfully = true;
                self.snapshot = Arc::new(fresh);
                self.refreshed_at = Some(now);
                self.next_refresh_at = Some(now + Duration::seconds(TIER0_CACHE_TTL_SECS));
                self.loaded_successfully = true;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    preserving_last_good_snapshot = self.loaded_successfully,
                    retry_backoff_secs = TIER0_CACHE_RETRY_BACKOFF_SECS,
                    "baseline_correlator: Tier-0 asset cache refresh failed; preserving prior snapshot and scheduling short retry"
                );
                // NEVER overwrite `self.snapshot` on DB error! Keep last-good snapshot (or
                // remain `loaded_successfully = false` fail-closed if no clean load has occurred).
                self.next_refresh_at =
                    Some(now + Duration::seconds(TIER0_CACHE_RETRY_BACKOFF_SECS));
            }
        }
    }

    pub(crate) async fn refresh_if_stale(&mut self, pool: &PgPool, now: DateTime<Utc>) {
        if !self.is_refresh_due(now) {
            return;
        }
        let res = load_tier0_asset_snapshot(pool, self.max_entries).await;
        self.apply_refresh_result(res, now);
    }
}

async fn load_tier0_asset_snapshot(
    pool: &PgPool,
    max_entries: usize,
) -> Result<Tier0AssetSnapshot, String> {
    let mut snap = Tier0AssetSnapshot::default();
    let cap = max_entries.max(1);
    let per_tenant_cap = i64::try_from(TIER0_PER_TENANT_TAG_CAP.min(cap)).unwrap_or(2_000);
    let mut loaded_rows = 0usize;

    // 1. PRIORITY 1: Open-core `baseline_entity_tags` Tier-0 tags ONLY (per-tenant cap,
    //    interleaved by `rn ASC` so neither cohort-only tags nor another tenant can EVER
    //    crowd out Tier-0 crown jewels!).
    let tier0_rows: Result<Vec<(String, String, String, String, Option<String>)>, sqlx::Error> =
        sqlx::query_as(TIER0_ENTITY_TAGS_SQL)
            .bind(per_tenant_cap)
            .bind(i64::try_from(cap).unwrap_or(10_000))
            .fetch_all(pool)
            .await;
    match tier0_rows {
        Ok(rows) => {
            for (tenant_id, entity_kind, entity_value, _tier, cohort) in rows {
                if loaded_rows >= cap {
                    break;
                }
                snap.insert_tenant_tier0(&tenant_id, &entity_kind, &entity_value);
                if let Some(c) = cohort.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    snap.insert_cohort_override(&tenant_id, &entity_kind, &entity_value, c);
                }
                loaded_rows += 1;
            }
        }
        Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {}
        Err(err) => {
            tracing::warn!(error = %err, "baseline_correlator: baseline_entity_tags (tier0) cache load failed");
            return Err(format!("baseline_entity_tags (tier0): {err}"));
        }
    }

    // 2. PRIORITY 2: Open-core `public.lookup_assets` (`criticality IN ('critical','tier0','high')`).
    if loaded_rows < cap {
        let remaining = cap.saturating_sub(loaded_rows);
        let asset_rows: Result<Vec<(String, String)>, sqlx::Error> = sqlx::query_as(
            "SELECT COALESCE(hostname, ''), COALESCE(ip, '') \
               FROM public.lookup_assets \
              WHERE lower(btrim(criticality)) IN ('critical', 'tier0', 'high') \
              ORDER BY CASE lower(btrim(criticality)) \
                           WHEN 'tier0' THEN 0 \
                           WHEN 'critical' THEN 1 \
                           ELSE 2 \
                       END, \
                       COALESCE(hostname, ''), COALESCE(ip, '') \
              LIMIT $1",
        )
        .bind(i64::try_from(remaining).unwrap_or(10_000))
        .fetch_all(pool)
        .await;
        match asset_rows {
            Ok(rows) => {
                for (hostname, ip) in rows {
                    if loaded_rows >= cap {
                        break;
                    }
                    let h = hostname.trim();
                    let ip_norm = ip.trim();
                    if !h.is_empty() {
                        snap.insert_global_tier0("host", h);
                    }
                    if !ip_norm.is_empty() {
                        snap.insert_global_tier0("ip", ip_norm);
                    }
                    if !h.is_empty() || !ip_norm.is_empty() {
                        loaded_rows += 1;
                    }
                }
            }
            Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {}
            Err(err) => {
                tracing::warn!(error = %err, "baseline_correlator: public.lookup_assets cache load failed");
                return Err(format!("public.lookup_assets: {err}"));
            }
        }
    }

    // 3. PRIORITY 3: Open-core `public.user_registry` (privileged administrative groups).
    if loaded_rows < cap {
        let remaining = cap.saturating_sub(loaded_rows);
        let user_rows: Result<Vec<(String, String, String, Vec<String>)>, sqlx::Error> =
            sqlx::query_as(
                "SELECT COALESCE(username, ''), COALESCE(upn, ''), COALESCE(email, ''), \
                        COALESCE(groups, '{}'::text[]) \
                   FROM public.user_registry \
                  WHERE COALESCE(account_enabled, TRUE) = TRUE \
                    AND COALESCE(cardinality(groups), 0) > 0 \
                    AND lower(array_to_string(groups, ',')) ~ '(admin|owner|sudo|wheel)' \
                  ORDER BY COALESCE(username, ''), COALESCE(upn, ''), COALESCE(email, '') \
                  LIMIT $1",
            )
            .bind(i64::try_from(remaining).unwrap_or(10_000))
            .fetch_all(pool)
            .await;
        match user_rows {
            Ok(rows) => {
                for (username, upn, email, groups) in rows {
                    if loaded_rows >= cap {
                        break;
                    }
                    if !groups.iter().any(|g| normalize_privileged_group_name(g).is_some()) {
                        continue;
                    }
                    let mut inserted_any = false;
                    for raw_id in [username, upn, email] {
                        let norm = raw_id.trim();
                        if !norm.is_empty() {
                            snap.insert_global_tier0("user", norm);
                            inserted_any = true;
                        }
                    }
                    if inserted_any {
                        loaded_rows += 1;
                    }
                }
            }
            Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {}
            Err(err) => {
                tracing::warn!(error = %err, "baseline_correlator: public.user_registry cache load failed");
                return Err(format!("public.user_registry: {err}"));
            }
        }
    }

    // 4. PRIORITY 4 (Enterprise): `risk_watchlists` + `risk_watchlist_members`
    //    (`enabled = TRUE`, `weight >= 0.50`, per-tenant capped, interleaved by `rn ASC`).
    #[cfg(feature = "enterprise")]
    if loaded_rows < cap {
        let remaining = cap
            .saturating_sub(loaded_rows)
            .min(TIER0_WATCHLIST_MEMBER_LIMIT);
        let wl_per_tenant = i64::try_from(TIER0_PER_TENANT_TAG_CAP.min(remaining.max(1))).unwrap_or(2_000);
        let wl_rows: Result<Vec<(String, String, String)>, sqlx::Error> = sqlx::query_as(
            "SELECT tenant_id, entity_type, entity_value \
               FROM ( \
                   SELECT m.tenant_id::text AS tenant_id, m.entity_type, m.entity_value, \
                          ROW_NUMBER() OVER ( \
                              PARTITION BY m.tenant_id \
                              ORDER BY w.weight DESC, m.entity_value ASC \
                          ) AS rn \
                     FROM risk_watchlist_members m \
                     JOIN risk_watchlists w \
                       ON w.tenant_id = m.tenant_id AND w.id = m.watchlist_id \
                    WHERE w.enabled = TRUE \
                      AND w.weight >= 0.50 \
               ) sub \
              WHERE rn <= $1 \
              ORDER BY rn ASC, tenant_id ASC \
              LIMIT $2",
        )
        .bind(wl_per_tenant)
        .bind(i64::try_from(remaining).unwrap_or(2_000))
        .fetch_all(pool)
        .await;
        match wl_rows {
            Ok(rows) => {
                for (wl_tenant, entity_type, entity_value) in rows {
                    if loaded_rows >= cap {
                        break;
                    }
                    let v = entity_value.trim();
                    if v.is_empty() {
                        continue;
                    }
                    let t_norm = wl_tenant.trim().to_ascii_lowercase();
                    if t_norm.is_empty() || t_norm == DEDICATED_WATCHLIST_TENANT_UUID {
                        snap.insert_global_tier0(&entity_type, v);
                    } else {
                        snap.insert_tenant_tier0(&t_norm, &entity_type, v);
                    }
                    loaded_rows += 1;
                }
            }
            Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {}
            Err(err) => {
                tracing::warn!(error = %err, "baseline_correlator: risk_watchlists cache load failed");
                return Err(format!("risk_watchlists: {err}"));
            }
        }
    }

    // 5. LOWEST PRIORITY: `tier1` and cohort-only rows from `baseline_entity_tags`,
    //    loaded strictly AFTER all Tier-0 sources with per-tenant `ROW_NUMBER()` fairness so
    //    cohort-only tags can NEVER displace Tier-0 tags!
    if loaded_rows < cap {
        let remaining = cap.saturating_sub(loaded_rows);
        let secondary_rows: Result<Vec<(String, String, String, String, Option<String>)>, sqlx::Error> =
            sqlx::query_as(TIER1_COHORT_ENTITY_TAGS_SQL)
                .bind(per_tenant_cap)
                .bind(i64::try_from(remaining).unwrap_or(10_000))
                .fetch_all(pool)
                .await;
        match secondary_rows {
            Ok(rows) => {
                for (tenant_id, entity_kind, entity_value, tier, cohort) in rows {
                    if loaded_rows >= cap {
                        break;
                    }
                    if tier.trim().eq_ignore_ascii_case("tier1") {
                        snap.insert_tenant_tier1(&tenant_id, &entity_kind, &entity_value);
                    }
                    if let Some(c) = cohort.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        snap.insert_cohort_override(&tenant_id, &entity_kind, &entity_value, c);
                    }
                    loaded_rows += 1;
                }
            }
            Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {}
            Err(err) => {
                tracing::warn!(error = %err, "baseline_correlator: baseline_entity_tags (tier1/cohort) cache load failed");
                return Err(format!("baseline_entity_tags (tier1/cohort): {err}"));
            }
        }
    }

    snap.loaded_successfully = true;
    Ok(snap)
}

/// Apply Tier-0 crown-jewel priority boost (`1.5x`) and shadow promotion (`max_surprise_bits >= 6.0`).
pub(crate) fn apply_tier0_promotion(
    priority_score: &mut f64,
    shadow: &mut bool,
    max_surprise_bits: f64,
    is_tier0: bool,
) {
    if !is_tier0 {
        return;
    }
    if priority_score.is_finite() {
        *priority_score = ((*priority_score * 1.5) * 100.0).round() / 100.0;
    }
    if max_surprise_bits.is_finite() && max_surprise_bits >= 6.0 {
        *shadow = false;
    }
}

/// Bounded rolling 24h episode-open tracker per `(tenant_id, subject)` (capped at 8,192 keys).
/// Non-privileged, non-Tier-0 subjects with `>= 6` episode opens in 24h receive
/// `noisy_subject_damping = 0.5`, sorting after normal episodes so noisy hosts never
/// starve `MAX_ENRICHED_EPISODES_PER_PAGE`.
#[derive(Debug, Clone)]
pub(crate) struct NoisySubjectTracker {
    max_keys: usize,
    threshold: usize,
    opens: HashMap<(String, String), VecDeque<i64>>,
}

impl Default for NoisySubjectTracker {
    fn default() -> Self {
        Self::new(MAX_NOISY_SUBJECT_KEYS, NOISY_SUBJECT_OPEN_THRESHOLD)
    }
}

impl NoisySubjectTracker {
    pub(crate) fn new(max_keys: usize, threshold: usize) -> Self {
        Self {
            max_keys: max_keys.max(1),
            threshold: threshold.max(1),
            opens: HashMap::new(),
        }
    }

    pub(crate) fn prune(&mut self, now: DateTime<Utc>) {
        let cutoff = now.timestamp() - NOISY_SUBJECT_WINDOW_SECS;
        self.opens.retain(|_, q| {
            while let Some(&front) = q.front() {
                if front < cutoff {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }

    pub(crate) fn record_open(&mut self, tenant_id: &str, subject: &str, now: DateTime<Utc>) -> usize {
        let t = tenant_id.trim().to_ascii_lowercase();
        let s = subject.trim().to_ascii_lowercase();
        if t.is_empty() || s.is_empty() {
            return 0;
        }
        let now_secs = now.timestamp();
        let cutoff = now_secs - NOISY_SUBJECT_WINDOW_SECS;
        let key = (t, s);
        if !self.opens.contains_key(&key) && self.opens.len() >= self.max_keys {
            self.prune(now);
            if self.opens.len() >= self.max_keys {
                if let Some(victim) = self
                    .opens
                    .iter()
                    .min_by_key(|(_, q)| (q.len(), q.back().copied().unwrap_or(i64::MIN)))
                    .map(|(k, _)| k.clone())
                {
                    self.opens.remove(&victim);
                }
            }
        }
        let max_q = self.threshold.saturating_mul(4).max(32);
        let q = self.opens.entry(key).or_default();
        while let Some(&front) = q.front() {
            if front < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back(now_secs);
        while q.len() > max_q {
            q.pop_front();
        }
        q.len()
    }

    pub(crate) fn recent_open_count(
        &self,
        tenant_id: &str,
        subject: &str,
        now: DateTime<Utc>,
    ) -> usize {
        let key = (
            tenant_id.trim().to_ascii_lowercase(),
            subject.trim().to_ascii_lowercase(),
        );
        let cutoff = now.timestamp() - NOISY_SUBJECT_WINDOW_SECS;
        self.opens
            .get(&key)
            .map(|q| q.iter().filter(|&&ts| ts >= cutoff).count())
            .unwrap_or(0)
    }

    pub(crate) fn damping_for(
        &self,
        tenant_id: &str,
        subject: &str,
        privileged: bool,
        tier0_asset: bool,
        now: DateTime<Utc>,
    ) -> f64 {
        if privileged || tier0_asset {
            return 1.0;
        }
        if self.recent_open_count(tenant_id, subject, now) >= self.threshold {
            NOISY_SUBJECT_DAMPING_FACTOR
        } else {
            1.0
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.opens.len()
    }
}

/// Sort touched episodes before enrichment/persistence so urgent normal episodes ALWAYS
/// precede noisy-subject damped episodes and never lose `MAX_ENRICHED_EPISODES_PER_PAGE`
/// budget to chattering non-privileged boxes.
pub(crate) fn sort_touched_episodes_for_persistence(touched_eps: &mut [CorrelatedEpisode]) {
    touched_eps.sort_by(|a, b| {
        let a_urgent = !a.shadow
            || (a.tier0_asset && a.max_surprise_bits >= 6.0)
            || (a.families.contains("network") && a.max_surprise_bits >= 8.0);
        let b_urgent = !b.shadow
            || (b.tier0_asset && b.max_surprise_bits >= 6.0)
            || (b.families.contains("network") && b.max_surprise_bits >= 8.0);
        let a_normal = a.noisy_subject_damping >= 1.0;
        let b_normal = b.noisy_subject_damping >= 1.0;
        b_urgent
            .cmp(&a_urgent)
            .then_with(|| b_normal.cmp(&a_normal))
            .then_with(|| b.priority_score.total_cmp(&a.priority_score))
    });
}

/// Build a bounded nPL query searching low-severity detection findings
/// (`class_uid = 2004`, `severity_id <= 3`) matching `primary_subject` (and optional
/// distinct raw hostname for folded hosts). Fails closed (`None`) on unsafe literals.
pub(crate) fn build_weak_signal_fusion_query(
    subject_kind: &str,
    primary_subject: &str,
    raw_hostname: Option<&str>,
) -> Option<String> {
    let subj_lit = format_npl_exact_literal(primary_subject)?;
    let kind = subject_kind.trim().to_ascii_lowercase();
    let entity_clause = match kind.as_str() {
        "host" => {
            let raw_extra = raw_hostname
                .map(str::trim)
                .filter(|h| !h.is_empty() && !h.eq_ignore_ascii_case(primary_subject.trim()))
                .and_then(format_npl_exact_literal);
            match raw_extra {
                Some(raw_lit) => format!(
                    "(device.hostname={subj_lit} OR device.hostname={raw_lit} OR resources.name={subj_lit} OR resources.name={raw_lit} OR observables.value={subj_lit} OR observables.value={raw_lit})"
                ),
                None => format!(
                    "(device.hostname={subj_lit} OR resources.name={subj_lit} OR observables.value={subj_lit})"
                ),
            }
        }
        "user" | "principal" => format!(
            "(actor.user.name={subj_lit} OR user.name={subj_lit} OR resources.name={subj_lit} OR observables.value={subj_lit})"
        ),
        "src_ip" | "ip" => format!(
            "(src_endpoint.ip={subj_lit} OR resources.name={subj_lit} OR observables.value={subj_lit})"
        ),
        _ => return None,
    };
    Some(format!(
        "class_uid=2004 severity_id<=3 {entity_clause} | head {WEAK_SIGNAL_FUSION_LIMIT}"
    ))
}

fn collect_finding_row_origin_sources(row: &serde_json::Value) -> Vec<String> {
    let mut sources = BTreeSet::new();
    let mut push_val = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => {
            let norm = s.trim().to_lowercase();
            if !norm.is_empty() {
                sources.insert(norm);
            }
        }
        serde_json::Value::Array(arr) => {
            for elem in arr {
                if let Some(s) = elem.as_str() {
                    let norm = s.trim().to_lowercase();
                    if !norm.is_empty() {
                        sources.insert(norm);
                    }
                }
            }
        }
        _ => {}
    };

    for (dot_key, path) in [
        ("finding_info.data_sources", &["finding_info", "data_sources"][..]),
        ("unmapped.origin_source_types", &["unmapped", "origin_source_types"][..]),
        ("origin_source_types", &["origin_source_types"][..]),
        ("origin_source_type", &["origin_source_type"][..]),
        ("metadata.log_source", &["metadata", "log_source"][..]),
        ("_source_type", &["_source_type"][..]),
        ("source_type", &["source_type"][..]),
    ] {
        if let Some(v) = row.get(dot_key) {
            push_val(v);
        }
        let mut cur = Some(row);
        for seg in path {
            cur = cur.and_then(|obj| obj.get(*seg));
        }
        if let Some(v) = cur {
            push_val(v);
        }
    }

    sources.into_iter().collect()
}

/// Anti-feedback-loop guard for weak-signal detection fusion (P1-2):
/// NEVER fuse `class_uid = 2004` findings emitted by baseline/deviation rules
/// OR derived risk signals (`baseline_episode` / `hunt_lead`, `"Baseline: "` /
/// `"Hunt: "` prefixes) or `class_uid = 2099` / `dataset="deviations"` rows
/// back into baseline episodes!
pub(crate) fn is_baseline_or_deviation_finding(
    row: &serde_json::Value,
    rule_id: &str,
    rule_name: &str,
    row_sources: &[String],
) -> bool {
    if json_i64_at(row, "class_uid", &["class_uid"]) == Some(i64::from(DEVIATION_CLASS_UID)) {
        return true;
    }
    let mentions_baseline_or_deviation = |raw: &str| -> bool {
        let lower = raw.trim().to_ascii_lowercase();
        lower.contains("baseline") || lower.contains("deviation") || lower.contains("class_uid=2099")
    };
    let is_derived_signal_kind = |raw: &str| -> bool {
        let lower = raw.trim().to_ascii_lowercase();
        matches!(lower.as_str(), "baseline_episode" | "hunt_lead")
            || lower.starts_with("risk_signal_")
    };
    let has_derived_rule_prefix = |raw: &str| -> bool {
        let lower = raw.trim().to_ascii_lowercase();
        lower.starts_with("baseline:") || lower.starts_with("hunt:")
    };
    if mentions_baseline_or_deviation(rule_id)
        || mentions_baseline_or_deviation(rule_name)
        || has_derived_rule_prefix(rule_name)
    {
        return true;
    }
    if row_sources.iter().any(|s| {
        let norm = s.trim().to_ascii_lowercase();
        norm == "deviations" || norm == "baseline" || norm == "baselines"
    }) {
        return true;
    }
    for (dot_key, path) in [
        ("finding_info.analytic.category", &["finding_info", "analytic", "category"][..]),
        ("finding_info.analytic.type", &["finding_info", "analytic", "type"][..]),
        ("finding_info.analytic.algorithm", &["finding_info", "analytic", "algorithm"][..]),
        ("finding_info.analytic.name", &["finding_info", "analytic", "name"][..]),
        ("finding_info.title", &["finding_info", "title"][..]),
        ("signal_type", &["signal_type"][..]),
        ("unmapped.signal_type", &["unmapped", "signal_type"][..]),
        ("detection_path", &["detection_path"][..]),
        ("unmapped.detection_path", &["unmapped", "detection_path"][..]),
        ("unmapped.rule_name", &["unmapped", "rule_name"][..]),
        ("unmapped.rule_type", &["unmapped", "rule_type"][..]),
        ("unmapped.rule_category", &["unmapped", "rule_category"][..]),
        ("unmapped.dataset", &["unmapped", "dataset"][..]),
        ("unmapped.query", &["unmapped", "query"][..]),
        ("unmapped.rule_query", &["unmapped", "rule_query"][..]),
        ("rule_query", &["rule_query"][..]),
        ("dataset", &["dataset"][..]),
    ] {
        let val = json_str_at(row, dot_key, path);
        if !val.is_empty()
            && (mentions_baseline_or_deviation(&val)
                || is_derived_signal_kind(&val)
                || has_derived_rule_prefix(&val)
                || val.trim().to_ascii_lowercase().starts_with("risk_signal:"))
        {
            return true;
        }
    }
    // Also check `finding_info.types` array/string (canonical OCSF 1.10.0 signal_type home,
    // e.g. `["baseline_episode"]` or `["hunt_lead"]`) so derived 2004 findings NEVER loop back in.
    for types_val in [
        row.get("finding_info.types"),
        row.pointer("/finding_info/types"),
    ]
    .into_iter()
    .flatten()
    {
        match types_val {
            serde_json::Value::String(s)
                if mentions_baseline_or_deviation(s) || is_derived_signal_kind(s) =>
            {
                return true;
            }
            serde_json::Value::Array(arr)
                if arr
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .any(|s| mentions_baseline_or_deviation(s) || is_derived_signal_kind(s)) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Parse matched low-severity OCSF `class_uid = 2004` rows and apply weak-signal fusion boosts:
/// - Populates `fused_signals` (capped at 16, deduplicated by `rule_id`), preserving each
///   finding's exact `source_type` (or `UNRESOLVED_SOURCE_SENTINEL` when unattributed) on the
///   `FusedRuleSignal` itself so API & triage layers filter per-viewer against `denied_sources`
///   WITHOUT mutating `episode.origin_source_types` (preventing restricted analysts from losing
///   visibility into episodes whose own baseline source they are allowed to view!).
/// - Enforces the anti-feedback-loop guard (never fuses `baseline` / `deviation` rules!).
/// - Adds `"detection_signal"` to `families_set`.
/// - Boosts `priority_score += 4.0 * distinct_rules.min(3)`.
/// - Promotes `shadow = false` when `max_surprise_bits >= 5.0`.
/// - Appends up to 4 finding UIDs to `exemplar_uids` (capped at 32 total).
#[allow(clippy::too_many_arguments)]
pub(crate) fn fuse_weak_detection_signals(
    rows: &[serde_json::Value],
    existing_signals: &[FusedRuleSignal],
    families_set: &mut BTreeSet<String>,
    exemplar_uids: &mut Vec<String>,
    priority_score: &mut f64,
    shadow: &mut bool,
    max_surprise_bits: f64,
) -> Vec<FusedRuleSignal> {
    let mut fused: Vec<FusedRuleSignal> = existing_signals
        .iter()
        .take(MAX_FUSED_SIGNALS_PER_EPISODE)
        .cloned()
        .collect();
    let mut rule_index: HashMap<String, usize> = HashMap::with_capacity(fused.len());
    for (idx, sig) in fused.iter().enumerate() {
        let key = if !sig.rule_id.trim().is_empty() {
            sig.rule_id.trim().to_ascii_lowercase()
        } else {
            sig.rule_name.trim().to_ascii_lowercase()
        };
        if !key.is_empty() {
            rule_index.entry(key).or_insert(idx);
        }
    }

    let mut matched_rule_keys: HashSet<String> = HashSet::new();
    let mut appended_exemplars = 0usize;

    for row in rows {
        if let Some(sev_id) = json_i64_at(row, "severity_id", &["severity_id"]) {
            if sev_id > 3 {
                continue;
            }
        }

        let rule_id = {
            let candidates = [
                json_str_at(row, "finding_info.analytic.uid", &["finding_info", "analytic", "uid"]),
                json_str_at(row, "finding_info.uid", &["finding_info", "uid"]),
                json_str_at(row, "unmapped.rule_id", &["unmapped", "rule_id"]),
                json_str_at(row, "metadata.uid", &["metadata", "uid"]),
            ];
            candidates
                .into_iter()
                .map(|s| s.trim().to_string())
                .find(|s| !s.is_empty())
                .unwrap_or_default()
        };
        let rule_name = {
            let candidates = [
                json_str_at(row, "finding_info.analytic.name", &["finding_info", "analytic", "name"]),
                json_str_at(row, "finding_info.title", &["finding_info", "title"]),
                json_str_at(row, "unmapped.rule_name", &["unmapped", "rule_name"]),
            ];
            candidates
                .into_iter()
                .map(|s| s.trim().to_string())
                .find(|s| !s.is_empty())
                .unwrap_or_else(|| rule_id.clone())
        };
        if rule_id.is_empty() && rule_name.is_empty() {
            continue;
        }

        let row_sources = collect_finding_row_origin_sources(row);
        if is_baseline_or_deviation_finding(row, &rule_id, &rule_name, &row_sources) {
            continue;
        }

        let rule_key = if !rule_id.is_empty() {
            rule_id.to_ascii_lowercase()
        } else {
            rule_name.to_ascii_lowercase()
        };
        matched_rule_keys.insert(rule_key.clone());

        // Populate `FusedRuleSignal.source_type` AND the complete Unicode-normalized
        // `contributing_sources` set (or `[UNRESOLVED_SOURCE_SENTINEL]` when unattributed)
        // so read-time API & triage RBAC filters fail closed whenever ANY originating
        // source of a multi-source finding is restricted (`Fable P0-2`) WITHOUT mutating
        // `episode.origin_source_types`!
        let primary_source = row_sources
            .iter()
            .find(|s| s.as_str() != "signals" && s.as_str() != "findings")
            .or_else(|| row_sources.first())
            .cloned()
            .or_else(|| Some(UNRESOLVED_SOURCE_SENTINEL.to_string()));
        let contributing_sources = if row_sources.is_empty() {
            vec![UNRESOLVED_SOURCE_SENTINEL.to_string()]
        } else {
            row_sources
        };

        let event_uid = {
            let uid = json_str_at(row, "metadata.uid", &["metadata", "uid"]);
            if !uid.trim().is_empty() {
                Some(uid.trim().to_string())
            } else {
                let id = json_str_at(row, "id", &["id"]);
                (!id.trim().is_empty()).then(|| id.trim().to_string())
            }
        };

        let severity = {
            let raw_sev = json_str_at(row, "severity", &["severity"]);
            if !raw_sev.trim().is_empty() {
                raw_sev.trim().to_ascii_lowercase()
            } else {
                match json_i64_at(row, "severity_id", &["severity_id"]) {
                    Some(1) => "informational".to_string(),
                    Some(2) => "low".to_string(),
                    Some(3) => "medium".to_string(),
                    _ => "unknown".to_string(),
                }
            }
        };
        let matched_at =
            extract_event_time_ms(row).and_then(|ms| Utc.timestamp_millis_opt(ms).single());

        // Atomic fused exemplar + provenance admission (`Fable P0-2`):
        // - Duplicate rule: merge ALL originating sources from this match into the existing
        //   `FusedRuleSignal.contributing_sources` (preserving any legacy `source_type`); ONLY
        //   attach `event_uid` if the existing signal had `event_uid = None` so every fused
        //   exemplar UID in `exemplar_uids` maps 1:1 to a retained signal's provenance!
        // - New rule below ceiling: insert `FusedRuleSignal` AND append its `event_uid` atomically.
        // - Saturated ceiling: drop both signal AND `event_uid` (never leak an unmapped UID!).
        if let Some(&existing_idx) = rule_index.get(&rule_key) {
            let existing = &mut fused[existing_idx];
            let mut merged: BTreeSet<String> = existing
                .contributing_sources
                .iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(ref ps) = existing.source_type {
                let norm = ps.trim().to_lowercase();
                if !norm.is_empty() {
                    merged.insert(norm);
                }
            }
            for src in contributing_sources {
                let norm = src.trim().to_lowercase();
                if !norm.is_empty() {
                    merged.insert(norm);
                }
            }
            existing.contributing_sources = merged.into_iter().collect();
            if existing.event_uid.is_none() {
                if let Some(ref uid) = event_uid {
                    existing.event_uid = Some(uid.clone());
                    if appended_exemplars < MAX_FUSED_EXEMPLAR_UIDS
                        && exemplar_uids.len() < 32
                        && !exemplar_uids.contains(uid)
                    {
                        exemplar_uids.push(uid.clone());
                        appended_exemplars += 1;
                    }
                }
            }
        } else if fused.len() < MAX_FUSED_SIGNALS_PER_EPISODE {
            if let Some(ref uid) = event_uid {
                if appended_exemplars < MAX_FUSED_EXEMPLAR_UIDS
                    && exemplar_uids.len() < 32
                    && !exemplar_uids.contains(uid)
                {
                    exemplar_uids.push(uid.clone());
                    appended_exemplars += 1;
                }
            }
            let idx = fused.len();
            fused.push(FusedRuleSignal {
                rule_id: if rule_id.is_empty() {
                    rule_name.clone()
                } else {
                    rule_id
                },
                rule_name,
                severity,
                event_uid,
                source_type: primary_source,
                contributing_sources,
                matched_at,
            });
            rule_index.insert(rule_key, idx);
        }
    }

    let distinct_rules = matched_rule_keys.len();
    if distinct_rules >= 1 {
        families_set.insert("detection_signal".to_string());
        if priority_score.is_finite() {
            let boost = 4.0 * (distinct_rules.min(3) as f64);
            *priority_score = ((*priority_score + boost) * 100.0).round() / 100.0;
        }
        if max_surprise_bits.is_finite() && max_surprise_bits >= 5.0 {
            *shadow = false;
        }
    }

    fused
}

/// Reconcile an episode's exemplar UID list against ONLY positive authoritative provenance
/// (surviving baseline measurements, front-door attribution trigger UIDs, and surviving fused
/// weak-signal `event_uid`s), preserving arrival order and capping at 32 (`Fable R9 P1 #1`).
pub(crate) fn reconcile_positive_exemplar_uids(
    exemplar_uids: &[String],
    measurements: &[BaselineMeasurementRecord],
    front_door_uids: &[String],
    fused_signals: &[FusedRuleSignal],
) -> Vec<String> {
    let mut authorized: HashSet<&str> = HashSet::new();
    for m in measurements {
        for uid in &m.exemplar_event_uids {
            let trimmed = uid.trim();
            if !trimmed.is_empty() {
                authorized.insert(trimmed);
            }
        }
    }
    for uid in front_door_uids {
        let trimmed = uid.trim();
        if !trimmed.is_empty() {
            authorized.insert(trimmed);
        }
    }
    for sig in fused_signals {
        if let Some(uid) = sig.event_uid.as_deref() {
            let trimmed = uid.trim();
            if !trimmed.is_empty() {
                authorized.insert(trimmed);
            }
        }
    }
    let mut out = Vec::with_capacity(exemplar_uids.len().min(32));
    let mut seen: HashSet<&str> = HashSet::new();
    for uid in exemplar_uids {
        if out.len() >= 32 {
            break;
        }
        let trimmed = uid.trim();
        if !trimmed.is_empty() && authorized.contains(trimmed) && seen.insert(trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Strip fused weak-signal `event_uid`s from an episode's exemplar UID list when
/// falling back to a pre-441 legacy schema that cannot store `fused_signals_json`
/// provenance (`Fable P0-2`).
pub(crate) fn exclude_fused_exemplar_uids(
    exemplar_uids: &[String],
    fused_signals: &[FusedRuleSignal],
) -> Vec<String> {
    if fused_signals.is_empty() {
        return exemplar_uids.to_vec();
    }
    let fused_uids: HashSet<&str> = fused_signals
        .iter()
        .filter_map(|s| s.event_uid.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if fused_uids.is_empty() {
        return exemplar_uids.to_vec();
    }
    exemplar_uids
        .iter()
        .filter(|uid| !fused_uids.contains(uid.trim()))
        .cloned()
        .collect()
}

/// Derive the host peer-rollout cohort filter when `primary_subject_kind == "host"`.
/// Uses explicit `entity_cohort` override if structured, else `canonicalize_hostname_shape`.
/// Returns `None` for non-host subjects or unstructured `single:*` hostnames.
pub(crate) fn resolve_host_rollout_cohort(
    primary_subject: &str,
    primary_subject_kind: &str,
    entity_cohort: Option<&str>,
) -> Option<String> {
    if !primary_subject_kind.eq_ignore_ascii_case("host") {
        return None;
    }
    if let Some(c) = entity_cohort.map(str::trim).filter(|s| !s.is_empty()) {
        let norm = c.to_ascii_lowercase();
        let stripped = norm.strip_prefix("host:").unwrap_or(&norm);
        if !stripped.is_empty()
            && !stripped.starts_with("single:")
            && stripped != "default"
            && stripped != "unstructured"
            && stripped != "unknown"
        {
            return Some(norm);
        }
    }
    let shape = canonicalize_hostname_shape(primary_subject).to_ascii_lowercase();
    if !shape.is_empty() && !shape.starts_with("single:") {
        Some(shape)
    } else {
        None
    }
}

/// True when a candidate tenured peer belongs to `required_cohort` (either by explicit
/// cohort tag/row field, derived `canonicalize_hostname_shape`, or `derive_subject_cohort`).
pub(crate) fn peer_matches_host_cohort(
    required_cohort: &str,
    peer_subject: &str,
    peer_row_cohort: Option<&str>,
    peer_tag_cohort: Option<&str>,
) -> bool {
    let req = required_cohort.trim().to_ascii_lowercase();
    if req.is_empty() {
        return true;
    }
    let req_stripped = req.strip_prefix("host:").unwrap_or(&req);
    for explicit in [peer_tag_cohort, peer_row_cohort].into_iter().flatten() {
        let norm = explicit.trim().to_ascii_lowercase();
        let stripped = norm.strip_prefix("host:").unwrap_or(&norm);
        if !norm.is_empty() && (norm == req || stripped == req_stripped) {
            return true;
        }
    }
    let peer_shape = canonicalize_hostname_shape(peer_subject).to_ascii_lowercase();
    if !peer_shape.is_empty()
        && !peer_shape.starts_with("single:")
        && (peer_shape == req || peer_shape == req_stripped)
    {
        return true;
    }
    let derived = derive_subject_cohort(peer_subject, "host").to_ascii_lowercase();
    let derived_stripped = derived.strip_prefix("host:").unwrap_or(&derived);
    !derived_stripped.is_empty()
        && !derived_stripped.starts_with("single:")
        && derived_stripped != "default"
        && (derived == req || derived_stripped == req_stripped)
}

/// Anti-worm peer rollout evidence: requires BOTH `>= 3` distinct tenured peers AND
/// observations across `>= 2` distinct relative 24h prior-day buckets strictly before
/// `episode_first_seen` (guaranteeing at least 2 full days of prior history and blocking
/// a worm that waits 24 hours or straddles UTC midnight!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RolloutPeerEvidence {
    pub distinct_peers: u32,
    pub distinct_prior_days: u32,
}

impl RolloutPeerEvidence {
    pub(crate) fn qualifies(&self) -> bool {
        self.distinct_peers >= 3 && self.distinct_prior_days >= 2
    }
}

/// Evaluate cohort-scoped, multi-day tenured peer rollout evidence strictly prior to
/// `episode_first_seen`. Every qualifying row MUST:
/// - match `tenant_id`, exclude `primary_subject`, and match `required_cohort` (if `Some`),
/// - carry a valid event timestamp at least 24 hours BEFORE `episode_first_seen`
///   (`ev_ts <= episode_first_seen - 24h`), bucketed by relative 24h prior-day offset
///   `(episode_first_seen - ev_ts).num_hours() / 24` (`>= 1`) so UTC midnight tricks cannot
///   masquerade as two distinct prior days!
pub(crate) fn evaluate_qualifying_rollout_peers(
    rows: &[serde_json::Value],
    tenant_id: &str,
    primary_subject: &str,
    required_cohort: Option<&str>,
    tier0_snap: &Tier0AssetSnapshot,
    episode_first_seen: DateTime<Utc>,
) -> RolloutPeerEvidence {
    let empty_raw = BTreeSet::new();
    let cutoff = episode_first_seen - Duration::hours(24);
    let mut distinct_peers: HashSet<String> = HashSet::new();
    let mut distinct_prior_day_buckets: HashSet<i64> = HashSet::new();

    for row in rows {
        if !row_matches_tenant(row, tenant_id) {
            continue;
        }
        let Some(subj) = row
            .get("deviation.subject")
            .or_else(|| row.get("deviation").and_then(|d| d.get("subject")))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
        else {
            continue;
        };
        if subj.is_empty() || subj.eq_ignore_ascii_case(primary_subject) {
            continue;
        }
        if let Some(req_cohort) = required_cohort {
            let row_cohort = row
                .get("deviation.cohort_id")
                .or_else(|| row.get("deviation").and_then(|d| d.get("cohort_id")))
                .or_else(|| row.get("deviation.entity_cohort"))
                .or_else(|| row.get("deviation").and_then(|d| d.get("entity_cohort")))
                .and_then(|v| v.as_str());
            let tag_cohort = tier0_snap.cohort_override(tenant_id, "host", &subj, &empty_raw);
            if !peer_matches_host_cohort(req_cohort, &subj, row_cohort, tag_cohort) {
                continue;
            }
        }
        let Some(ev_ms) = extract_event_time_ms(row) else {
            continue;
        };
        let Some(ev_ts) = Utc.timestamp_millis_opt(ev_ms).single() else {
            continue;
        };
        if ev_ts > cutoff {
            continue;
        }
        let age_hours = (episode_first_seen - ev_ts).num_hours();
        if age_hours < 24 {
            continue;
        }
        let prior_day_bucket = age_hours / 24;
        distinct_peers.insert(subj);
        distinct_prior_day_buckets.insert(prior_day_bucket);
    }

    RolloutPeerEvidence {
        distinct_peers: u32::try_from(distinct_peers.len()).unwrap_or(u32::MAX),
        distinct_prior_days: u32::try_from(distinct_prior_day_buckets.len()).unwrap_or(u32::MAX),
    }
}

/// Count distinct tenured peer subjects matching `tenant_id`, distinct from `primary_subject`,
/// and (when `required_cohort` is `Some`) matching the host's behavioral cohort.
#[cfg(test)]
pub(crate) fn count_qualifying_rollout_peers(
    rows: &[serde_json::Value],
    tenant_id: &str,
    primary_subject: &str,
    required_cohort: Option<&str>,
    tier0_snap: &Tier0AssetSnapshot,
) -> u32 {
    let empty_raw = BTreeSet::new();
    let distinct_peers: HashSet<String> = rows
        .iter()
        .filter(|row| row_matches_tenant(row, tenant_id))
        .filter_map(|row| {
            let subj = row
                .get("deviation.subject")
                .or_else(|| row.get("deviation").and_then(|d| d.get("subject")))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())?;
            if subj.is_empty() || subj.eq_ignore_ascii_case(primary_subject) {
                return None;
            }
            if let Some(req_cohort) = required_cohort {
                let row_cohort = row
                    .get("deviation.cohort_id")
                    .or_else(|| row.get("deviation").and_then(|d| d.get("cohort_id")))
                    .or_else(|| row.get("deviation.entity_cohort"))
                    .or_else(|| row.get("deviation").and_then(|d| d.get("entity_cohort")))
                    .and_then(|v| v.as_str());
                let tag_cohort = tier0_snap.cohort_override(tenant_id, "host", &subj, &empty_raw);
                if !peer_matches_host_cohort(req_cohort, &subj, row_cohort, tag_cohort) {
                    return None;
                }
            }
            Some(subj)
        })
        .collect();
    u32::try_from(distinct_peers.len()).unwrap_or(u32::MAX)
}

/// Build an injection- and wildcard-safe nPL query scanning `dataset="deviations"` by monotonic
/// `ingest_time_ms` with an optional `(ingest_time_ms, metadata.uid)` same-millisecond tiebreaker
/// so late-arriving deviations (>30m / hours / days behind `now`) AND >5,000 rows arriving in the
/// same millisecond are ALWAYS fetched in deterministic order without skipping rows.
///
/// Aliases `ingest_time_ms` onto `_correlator_ingest_ms` in Gear-1 before final UI stripping so
/// the correlator reads the true spool ingest arrival timestamp from every returned row.
pub(crate) fn build_deviations_scan_query(
    min_ingest_ms: i64,
    last_uid: Option<&str>,
    source_type: Option<&str>,
    tenant_id: Option<&str>,
) -> Option<String> {
    let mut clauses = vec!["class_uid=2099".to_string()];

    if let Some(uid) = last_uid.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(uid_lit) = format_npl_exact_literal(uid) {
            clauses.push(format!(
                "(ingest_time_ms>{min_ingest_ms} OR (ingest_time_ms={min_ingest_ms} AND metadata.uid>{uid_lit}))"
            ));
        } else {
            clauses.push(format!("ingest_time_ms>={min_ingest_ms}"));
        }
    } else {
        clauses.push(format!("ingest_time_ms>={min_ingest_ms}"));
    }

    if let Some(src) = source_type.map(str::trim).filter(|s| !s.is_empty()) {
        if src.len() > 128 {
            return None;
        }
        let lit = format_npl_exact_literal(src)?;
        clauses.push(format!("deviation.origin_source_type={lit}"));
    }

    if let Some(tenant) = tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
        if tenant.len() > 128 {
            return None;
        }
        let lit = format_npl_exact_literal(&tenant.to_ascii_lowercase())?;
        clauses.push(format!("deviation.tenant_id={lit}"));
    }

    Some(format!(
        "{} | eval _correlator_ingest_ms=ingest_time_ms | sort +ingest_time_ms, +metadata.uid",
        clauses.join(" ")
    ))
}

/// Build a bounded descending overlap nPL query over `[min_ingest_ms, max_ingest_ms]`
/// (with optional `(max_ingest_ms, upper_uid)` descending pagination tiebreaker) used in
/// backlog catch-up mode so late-published rows landing behind the forward cursor are
/// caught cleanly without regressing forward progress.
pub(crate) fn build_deviations_overlap_query(
    min_ingest_ms: i64,
    max_ingest_ms: i64,
    upper_uid: Option<&str>,
    source_type: Option<&str>,
    tenant_id: Option<&str>,
) -> Option<String> {
    if min_ingest_ms > max_ingest_ms {
        return None;
    }
    let mut clauses = vec![
        "class_uid=2099".to_string(),
        format!("ingest_time_ms>={min_ingest_ms}"),
    ];

    if let Some(uid) = upper_uid.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(uid_lit) = format_npl_exact_literal(uid) {
            clauses.push(format!(
                "(ingest_time_ms<{max_ingest_ms} OR (ingest_time_ms={max_ingest_ms} AND metadata.uid<{uid_lit}))"
            ));
        } else {
            clauses.push(format!("ingest_time_ms<={max_ingest_ms}"));
        }
    } else {
        clauses.push(format!("ingest_time_ms<={max_ingest_ms}"));
    }

    if let Some(src) = source_type.map(str::trim).filter(|s| !s.is_empty()) {
        if src.len() > 128 {
            return None;
        }
        let lit = format_npl_exact_literal(src)?;
        clauses.push(format!("deviation.origin_source_type={lit}"));
    }

    if let Some(tenant) = tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
        if tenant.len() > 128 {
            return None;
        }
        let lit = format_npl_exact_literal(&tenant.to_ascii_lowercase())?;
        clauses.push(format!("deviation.tenant_id={lit}"));
    }

    Some(format!(
        "{} | eval _correlator_ingest_ms=ingest_time_ms | sort -ingest_time_ms, -metadata.uid",
        clauses.join(" ")
    ))
}

/// Retreat a descending `(ingest_time_ms, deviation_uid)` overlap page cursor strictly
/// downward toward `min_ingest_ms` without looping on same-ms ties. Returns `None` once
/// the overlap floor `min_ingest_ms` has been passed.
pub(crate) fn retreat_ingest_page_cursor(
    min_ingest_ms: i64,
    prev_ms: i64,
    prev_uid: Option<&str>,
    page_min_ingest_ms: i64,
    page_min_uid: Option<&str>,
) -> Option<(i64, Option<String>)> {
    let clean_uid = page_min_uid
        .map(str::trim)
        .filter(|u| !u.is_empty() && format_npl_exact_literal(u).is_some())
        .map(str::to_string);
    let prev_uid_norm = prev_uid.map(str::trim).filter(|u| !u.is_empty());

    if let Some(ref uid) = clean_uid {
        let strictly_retreated = page_min_ingest_ms < prev_ms
            || (page_min_ingest_ms == prev_ms
                && prev_uid_norm.is_none_or(|pu| uid.as_str() < pu));
        if strictly_retreated && page_min_ingest_ms >= min_ingest_ms {
            return Some((page_min_ingest_ms, Some(uid.clone())));
        }
    }

    let next_ms = page_min_ingest_ms.min(prev_ms).saturating_sub(1);
    (next_ms >= min_ingest_ms).then_some((next_ms, None))
}

/// Build an injection- and wildcard-safe nPL query for per-source lagging watermark catchup.
pub(crate) fn build_source_catchup_query(
    source_type: &str,
    tenant_id: &str,
    min_ingest_ms: i64,
) -> Option<String> {
    build_deviations_scan_query(min_ingest_ms, None, Some(source_type), Some(tenant_id))
}

/// Build an injection-, wildcard-, and tenant-safe nPL query for `check_tenured_peer_rollout`.
/// Returns `None` when `tenant_id`, `relation`, or `object` contains `*`/`?` wildcards,
/// unrepresentable quotes, or control chars (fail closed!).
pub(crate) fn build_peer_rollout_query(
    tenant_id: &str,
    relation: &str,
    object: &str,
) -> Option<String> {
    let tenant_lit = format_npl_exact_literal(&tenant_id.trim().to_ascii_lowercase())?;
    let rel_lit = format_npl_exact_literal(relation)?;
    let obj_lit = format_npl_exact_literal(object)?;
    Some(format!(
        "deviation.tenant_id={tenant_lit} deviation.relation={rel_lit} deviation.object={obj_lit} deviation.active_days>=14"
    ))
}

/// Advance the `(ingest_time_ms, deviation_uid)` page cursor monotonically after a full page.
/// Preserves the exact millisecond and advances via `deviation_uid` tiebreaker whenever a valid
/// UID is available and strictly progresses past `(prev_ms, prev_uid)`; only falls back to
/// `max_ms + 1` if UIDs are absent or did not advance, preventing both same-ms row skips and
/// infinite pagination loops.
pub(crate) fn advance_ingest_page_cursor(
    prev_ms: i64,
    prev_uid: Option<&str>,
    page_max_ingest_ms: i64,
    page_max_uid: Option<&str>,
) -> (i64, Option<String>) {
    let clean_uid = page_max_uid
        .map(str::trim)
        .filter(|u| !u.is_empty() && format_npl_exact_literal(u).is_some())
        .map(str::to_string);
    let prev_uid_norm = prev_uid.map(str::trim).filter(|u| !u.is_empty());

    if let Some(ref uid) = clean_uid {
        let strictly_advanced = page_max_ingest_ms > prev_ms
            || (page_max_ingest_ms == prev_ms
                && prev_uid_norm.is_none_or(|pu| uid.as_str() > pu));
        if strictly_advanced {
            return (page_max_ingest_ms, Some(uid.clone()));
        }
    }

    (page_max_ingest_ms.max(prev_ms).saturating_add(1), None)
}

/// Build a tightened HTTP front-door nPL query scoped to `inferred_vhosts` when
/// available so busy 100+ RPS CDNs don't push the exploit out of `head 600`.
pub(crate) fn build_front_door_http_query(inferred_vhosts: &[String]) -> Option<String> {
    let mut clauses = Vec::new();
    for raw in inferred_vhosts.iter().take(6) {
        let safe_hint: String = raw
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .take(64)
            .collect();
        if safe_hint.len() < 3 {
            continue;
        }
        let pat = format!("*{safe_hint}*");
        if let Some(lit) = format_npl_quoted_literal(&pat) {
            clauses.push(format!(
                "(dst_endpoint.hostname={lit} OR http_request.url.hostname={lit})"
            ));
        }
    }
    if clauses.is_empty() {
        return None;
    }
    Some(format!("class_uid=4002 ({}) | head 600", clauses.join(" OR ")))
}

/// Relations that MUST NEVER self-excuse via `check_tenured_peer_rollout`
/// (privileged/sensitive, lateral movement, C2 egress, port/NXDOMAIN/spray probes).
pub(crate) fn is_peer_rollout_ineligible_relation(relation: &str, scoped_token: &str) -> bool {
    if is_privileged_or_sensitive_relation(relation)
        || is_privileged_or_sensitive_relation(scoped_token)
    {
        return true;
    }
    let rel = relation.trim().to_ascii_lowercase();
    matches!(
        rel.as_str(),
        "network.host_internal_lateral"
            | "network.process_destination"
            | "network.host_external_port"
            | "dns.host_nxdomain_novel"
            | "dns.host_rare_query_type"
            | "auth.password_spray"
            | "auth.nonexistent_user_probe"
            | "auth.nonstandard_device_name"
    ) || rel.contains("lateral")
        || rel.contains("beacon")
        || rel.contains("spray")
        || rel.contains("stuffing")
        || rel.contains("exfil")
        || rel.contains("persistence")
        || rel.contains("tamper")
}

/// Select the effective scan watermark across all per-source watermarks for a
/// tenant without letting a dead/decommissioned source pin the scan window to
/// `now - 24h` forever:
/// - Prefer `MIN(wm)` across sources active within the last 24h so lagging
///   live sources keep full overlap coverage.
/// - If NO source was active in the last 24h, fall back to `MAX(wm)` (which
///   `compute_correlator_scan_window` then bounds to `now - 24h`).
pub(crate) fn select_active_watermark_ms(watermarks: &[i64], now: DateTime<Utc>) -> Option<i64> {
    let cutoff_ms = (now - Duration::hours(24)).timestamp_millis();
    let active_min = watermarks
        .iter()
        .copied()
        .filter(|&ms| ms >= cutoff_ms)
        .min();
    active_min.or_else(|| watermarks.iter().copied().filter(|&ms| ms > 0).max())
}

/// Compute the scan start timestamp given the earliest stored active watermark
/// (`last_event_time_ms`) and the mandatory 30-minute late-arrival overlap buffer.
pub(crate) fn compute_correlator_scan_window(
    min_watermark_ms: Option<i64>,
    now: DateTime<Utc>,
) -> (DateTime<Utc>, DateTime<Utc>) {
    let start = match min_watermark_ms.filter(|&ms| ms > 0) {
        Some(ms) => {
            let wm = Utc.timestamp_millis_opt(ms).single().unwrap_or(now);
            let overlapped = wm - Duration::seconds(LATE_ARRIVAL_OVERLAP_SECS);
            // Cap maximum single-tick catchup to 24h so a long sleep never OOMs.
            overlapped.max(now - Duration::hours(24))
        }
        None => now - Duration::seconds(INITIAL_LOOKBACK_SECS),
    };
    let end = if now <= start {
        start + Duration::seconds(1)
    } else {
        now
    };
    (start, end)
}

impl AppState {
    /// Start the leader-only Continuous Baseline Episode Correlator loop.
    ///
    /// Active ONLY when `nano/spool` (`self.nano_ocsf.is_some()` or
    /// `self.search_service.supports_deviations_dataset()`) is enabled; cleanly
    /// parked on ClickHouse deployments until graceful shutdown.
    pub(crate) fn start_baseline_episode_correlator(&self) -> tokio::task::JoinHandle<()> {
        let shutdown = self.shutdown_token();
        if self.nano_ocsf.is_none() && !self.user_search_service.supports_deviations_dataset() {
            tracing::info!(
                "Baseline episode correlator parked (requires nano/spool storage engine)"
            );
            return tokio::spawn(async move {
                shutdown.cancelled().await;
            });
        }

        let pool = self.pool.clone();
        let dual_pool = self.dual_pool.clone();
        // NAN-6196 + NAN-6531: Use `user_search_service` (`allow_priority0 = false`) instead of the
        // `HeavyLongHaul` internal spine (`self.search_service`), so `priority: "background"`
        // correlator queries route to `(QueryLane::Background, SearchLane::Background)` with
        // bounded admission wait and isolated background DuckDB permits rather than unbounded
        // `timeout = None` HeavyLongHaul queues or Interactive DuckDB permits.
        let search_service = self.user_search_service.clone();
        let nano_ocsf = self.nano_ocsf.clone();
        let has_nano_ocsf = nano_ocsf.is_some();
        let enrich_max_concurrent = correlator_enrich_concurrency_for(
            nano_ocsf
                .as_ref()
                .map(|b| b.lane_controller().config().background_max_concurrent),
        );
        #[cfg(feature = "enterprise")]
        let melod_service = Arc::clone(&self.melod_service);
        let fence = self.leader_fence.clone();
        let node_id = self.node_id.clone();

        tokio::spawn(async move {
            let mut correlator =
                EpisodeCorrelator::new(MAX_OPEN_EPISODES, DEFAULT_HUB_DEGREE_THRESHOLD);
            let mut seen_cache = SeenDeviationCache::default();
            let mut tier0_cache = Tier0AssetCache::default();
            let mut noisy_tracker = NoisySubjectTracker::default();
            let mut rehydrated = false;
            let mut was_leader = false;
            let mut interval =
                tokio::time::interval(StdDuration::from_secs(CORRELATOR_POLL_SECS));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_retention_sweep: Option<DateTime<Utc>> = None;

            tracing::info!(
                node_id = %node_id,
                poll_secs = CORRELATOR_POLL_SECS,
                enrich_max_concurrent,
                enrich_tick_budget_secs = CORRELATOR_ENRICH_TICK_BUDGET_SECS,
                max_catchup_iterations = CORRELATOR_MAX_CATCHUP_ITERATIONS,
                catchup_wall_budget_secs = CORRELATOR_CATCHUP_WALL_BUDGET_SECS,
                late_arrival_overlap_secs = LATE_ARRIVAL_OVERLAP_SECS,
                backlog_safety_overlap_secs = BACKLOG_SAFETY_OVERLAP_SECS,
                "Continuous baseline episode correlator started (leader-only, nano/spool)"
            );

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = interval.tick() => {}
                }
                if !fence.still_leader(&pool).await {
                    was_leader = false;
                    continue;
                }
                if !was_leader {
                    // Fresh leadership acquisition / failover: reset stale in-memory state
                    // and rehydrate recently-updated episodes from Postgres so overlap scans
                    // never re-form existing episodes or thrash `revision`.
                    correlator =
                        EpisodeCorrelator::new(MAX_OPEN_EPISODES, DEFAULT_HUB_DEGREE_THRESHOLD);
                    seen_cache = SeenDeviationCache::default();
                    tier0_cache = Tier0AssetCache::default();
                    noisy_tracker = NoisySubjectTracker::default();
                    rehydrated = false;
                    was_leader = true;
                }
                if !rehydrated {
                    match rehydrate_recent_episodes_from_pg(&pool, &mut correlator).await {
                        Ok(count) => {
                            rehydrated = true;
                            if count > 0 {
                                tracing::info!(
                                    rehydrated_episodes = count,
                                    "Rehydrated recent baseline episodes into correlator cache"
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "Failed to rehydrate baseline episodes on startup; will retry next tick"
                            );
                        }
                    }
                }
                #[cfg(feature = "enterprise")]
                let ai_triage_active = melod_service.read().await.is_some();
                #[cfg(not(feature = "enterprise"))]
                let ai_triage_active = false;
                let risk_rt = CorrelatorRiskRuntime {
                    dual_pool: dual_pool.clone(),
                    has_nano_ocsf,
                    ai_triage_active,
                };
                let mut driver = LiveCorrelatorCatchupDriver {
                    fence: &fence,
                    shutdown: &shutdown,
                    pool: &pool,
                    search_service: &search_service,
                    nano_ocsf: nano_ocsf.as_deref(),
                    risk_rt: &risk_rt,
                    enrich_max_concurrent,
                    correlator: &mut correlator,
                    seen_cache: &mut seen_cache,
                    tier0_cache: &mut tier0_cache,
                    noisy_tracker: &mut noisy_tracker,
                };
                let catchup_summary = run_correlator_catchup_cycle(
                    &shutdown,
                    CORRELATOR_MAX_CATCHUP_ITERATIONS,
                    StdDuration::from_secs(CORRELATOR_CATCHUP_WALL_BUDGET_SECS),
                    &mut driver,
                )
                .await;

                if catchup_summary.has_lag_sample {
                    metrics::gauge!("nanosiem_baseline_correlator_lag_seconds")
                        .set(catchup_summary.last_max_lag_secs as f64);
                }

                if catchup_summary.iterations > 1 {
                    metrics::counter!("nanosiem_baseline_correlator_catchup_iterations_total")
                        .increment((catchup_summary.iterations - 1) as u64);
                    tracing::info!(
                        iterations = catchup_summary.iterations,
                        catchup_iterations = catchup_summary.iterations - 1,
                        total_persisted = catchup_summary.total_persisted,
                        max_lag_secs = catchup_summary.last_max_lag_secs,
                        stop_reason = ?catchup_summary.stop_reason,
                        "Baseline episode correlator completed bounded backlog catch-up cycle"
                    );
                }
                match catchup_summary.stop_reason {
                    CorrelatorCatchupStopReason::LostLeadership => {
                        was_leader = false;
                        continue;
                    }
                    CorrelatorCatchupStopReason::ShutdownRequested => break,
                    CorrelatorCatchupStopReason::NoForwardProgress => {
                        tracing::warn!(
                            iterations = catchup_summary.iterations,
                            max_lag_secs = catchup_summary.last_max_lag_secs,
                            "Baseline episode correlator stopped backlog catch-up cycle because forward cursor did not advance; yielding until next poll"
                        );
                    }
                    CorrelatorCatchupStopReason::CaughtUp
                    | CorrelatorCatchupStopReason::MaxIterationsReached
                    | CorrelatorCatchupStopReason::WallBudgetExhausted
                    | CorrelatorCatchupStopReason::TickError => {}
                }

                // Leader-only bounded 90-day retention sweep (once per hour, 500 rows/batch).
                // Re-verify shutdown & leader fencing before mutating Postgres (`P2-5`).
                let now = Utc::now();
                let retention_due = last_retention_sweep.is_none_or(|prev| {
                    (now - prev).num_seconds() >= RETENTION_SWEEP_INTERVAL_SECS
                });
                if retention_due {
                    if shutdown.is_cancelled() {
                        break;
                    }
                    if !fence.still_leader(&pool).await {
                        was_leader = false;
                        continue;
                    }
                    last_retention_sweep = Some(now);
                    match run_baseline_retention_sweep(&pool).await {
                        Ok((eps_del, rulings_del)) if eps_del > 0 || rulings_del > 0 => {
                            tracing::info!(
                                episodes_deleted = eps_del,
                                rulings_deleted = rulings_del,
                                "Baseline 90-day retention sweep removed expired rows"
                            );
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "Baseline 90-day retention sweep failed"
                            );
                        }
                    }
                }
            }
        })
    }
}

async fn run_baseline_retention_sweep(pool: &PgPool) -> Result<(u64, u64), String> {
    // A case packet from an older release names its tenant only through its
    // episode. Write the tenant down before the episode goes away.
    nanosiem_core::gdpr::stamp_case_packet_owners(pool)
        .await
        .map_err(|e| format!("retention stamp case packets: {e}"))?;

    let episodes_deleted = sqlx::query(
        "DELETE FROM baseline_episodes \
          WHERE id IN ( \
              SELECT id FROM baseline_episodes \
               WHERE last_seen < NOW() - INTERVAL '90 days' \
               ORDER BY last_seen ASC \
               LIMIT $1 \
          )",
    )
    .bind(RETENTION_BATCH_LIMIT)
    .execute(pool)
    .await
    .map_err(|e| format!("retention delete baseline_episodes: {e}"))?
    .rows_affected();

    let rulings_deleted = sqlx::query(
        "DELETE FROM baseline_episode_rulings \
          WHERE id IN ( \
              SELECT id FROM baseline_episode_rulings \
               WHERE ruled_at < NOW() - INTERVAL '90 days' \
               ORDER BY ruled_at ASC \
               LIMIT $1 \
          )",
    )
    .bind(RETENTION_BATCH_LIMIT)
    .execute(pool)
    .await
    .map_err(|e| format!("retention delete baseline_episode_rulings: {e}"))?
    .rows_affected();

    Ok((episodes_deleted, rulings_deleted))
}

/// SQL used by [`upsert_correlator_watermark`] to advance per-source event/ingest watermarks
/// monotonically while skipping no-op `ON CONFLICT DO UPDATE` writes (preventing dead PG tuples
/// on steady-state Phase 1 overlap passes where watermarks did not advance).
pub(crate) const UPSERT_CORRELATOR_WATERMARK_SQL: &str = "\
INSERT INTO baseline_correlator_watermarks \
    (tenant_id, source_type, last_event_time_ms, last_ingest_time_ms, updated_at) \
VALUES ($1, $2, $3, $4, NOW()) \
ON CONFLICT (tenant_id, source_type) DO UPDATE SET \
    last_event_time_ms = GREATEST(baseline_correlator_watermarks.last_event_time_ms, EXCLUDED.last_event_time_ms), \
    last_ingest_time_ms = GREATEST(baseline_correlator_watermarks.last_ingest_time_ms, EXCLUDED.last_ingest_time_ms), \
    updated_at = NOW() \
WHERE baseline_correlator_watermarks.last_ingest_time_ms < EXCLUDED.last_ingest_time_ms \
   OR baseline_correlator_watermarks.last_event_time_ms < EXCLUDED.last_event_time_ms";

async fn upsert_correlator_watermark(
    pool: &PgPool,
    tenant_id: &str,
    source_type: &str,
    ev_ms: i64,
    ing_ms: i64,
) -> Result<(), String> {
    let safe_tenant = pg_safe_str(tenant_id);
    let safe_source = pg_safe_str(source_type);
    sqlx::query(UPSERT_CORRELATOR_WATERMARK_SQL)
        .bind(safe_tenant.as_ref())
        .bind(safe_source.as_ref())
        .bind(ev_ms)
        .bind(ing_ms)
        .execute(pool)
        .await
        .map_err(|e| format!("advance correlator watermark: {e}"))?;
    Ok(())
}

/// SQL used by [`advance_frontier_watermarks`] to monotonically advance all proven in-frontier
/// sources for a tenant up to `frontier_advance_ms` after a complete `CaughtUp` forward scan
/// (`NAN-6268`). Never creates synthetic sentinel rows, never regresses existing watermarks,
/// leaves `last_event_time_ms` untouched, and skips rows already at or past `frontier_advance_ms`.
pub(crate) const ADVANCE_FRONTIER_WATERMARKS_SQL: &str = "\
UPDATE baseline_correlator_watermarks \
   SET last_ingest_time_ms = GREATEST(last_ingest_time_ms, $3), \
       updated_at = NOW() \
 WHERE LOWER(BTRIM(tenant_id)) = $1 \
   AND source_type = ANY($2) \
   AND source_type <> '__correlator_scan_cursor__' \
   AND last_ingest_time_ms < $3";

async fn advance_frontier_watermarks(
    pool: &PgPool,
    tenant_id: &str,
    source_types: &[String],
    frontier_advance_ms: i64,
) -> Result<u64, String> {
    let norm_tenant = tenant_id.trim().to_ascii_lowercase();
    if norm_tenant.is_empty() || source_types.is_empty() || frontier_advance_ms <= 0 {
        return Ok(0);
    }
    let safe_tenant = pg_safe_str(&norm_tenant);
    let safe_sources: Vec<String> = pg_safe_strings(source_types).into_owned();
    let rows_affected = sqlx::query(ADVANCE_FRONTIER_WATERMARKS_SQL)
        .bind(safe_tenant.as_ref())
        .bind(&safe_sources)
        .bind(frontier_advance_ms)
        .execute(pool)
        .await
        .map_err(|e| format!("advance frontier correlator watermarks: {e}"))?
        .rows_affected();
    Ok(rows_affected)
}

/// SQL used by [`set_backlog_cursor`] when persisting a non-zero forward backlog cursor (`P2-5`).
/// Enforces monotonic `(last_ingest_time_ms, last_deviation_uid)` advancement so an NTP backward
/// clock step or stale retry can NEVER regress an existing non-zero cursor backwards.
const SET_BACKLOG_CURSOR_MONOTONIC_SQL: &str = "\
INSERT INTO baseline_correlator_watermarks \
    (tenant_id, source_type, last_event_time_ms, last_ingest_time_ms, last_deviation_uid, updated_at) \
VALUES ($1, $2, $3, $4, $5, NOW()) \
ON CONFLICT (tenant_id, source_type) DO UPDATE SET \
    last_event_time_ms = CASE \
        WHEN EXCLUDED.last_ingest_time_ms > baseline_correlator_watermarks.last_ingest_time_ms \
          OR (EXCLUDED.last_ingest_time_ms = baseline_correlator_watermarks.last_ingest_time_ms \
              AND EXCLUDED.last_deviation_uid > COALESCE(baseline_correlator_watermarks.last_deviation_uid, '')) \
        THEN EXCLUDED.last_event_time_ms \
        ELSE baseline_correlator_watermarks.last_event_time_ms \
    END, \
    last_ingest_time_ms = GREATEST(baseline_correlator_watermarks.last_ingest_time_ms, EXCLUDED.last_ingest_time_ms), \
    last_deviation_uid = CASE \
        WHEN EXCLUDED.last_ingest_time_ms > baseline_correlator_watermarks.last_ingest_time_ms \
        THEN EXCLUDED.last_deviation_uid \
        WHEN EXCLUDED.last_ingest_time_ms = baseline_correlator_watermarks.last_ingest_time_ms \
         AND EXCLUDED.last_deviation_uid > COALESCE(baseline_correlator_watermarks.last_deviation_uid, '') \
        THEN EXCLUDED.last_deviation_uid \
        ELSE baseline_correlator_watermarks.last_deviation_uid \
    END, \
    updated_at = NOW()";

const CLEAR_BACKLOG_CURSOR_SQL: &str = "\
INSERT INTO baseline_correlator_watermarks \
    (tenant_id, source_type, last_event_time_ms, last_ingest_time_ms, last_deviation_uid, updated_at) \
VALUES ($1, $2, 0, 0, '', NOW()) \
ON CONFLICT (tenant_id, source_type) DO UPDATE SET \
    last_event_time_ms = 0, \
    last_ingest_time_ms = 0, \
    last_deviation_uid = '', \
    updated_at = NOW()";

async fn set_backlog_cursor(
    pool: &PgPool,
    tenant_id: &str,
    cursor_ingest_ms: i64,
    cursor_uid: Option<&str>,
) -> Result<(), String> {
    let safe_tenant = pg_safe_str(tenant_id);
    let safe_uid = pg_safe_str(cursor_uid.unwrap_or(""));
    let is_clear = cursor_ingest_ms <= 0;
    let res = if is_clear {
        sqlx::query(CLEAR_BACKLOG_CURSOR_SQL)
            .bind(safe_tenant.as_ref())
            .bind(CORRELATOR_BACKLOG_SOURCE)
            .execute(pool)
            .await
    } else {
        sqlx::query(SET_BACKLOG_CURSOR_MONOTONIC_SQL)
            .bind(safe_tenant.as_ref())
            .bind(CORRELATOR_BACKLOG_SOURCE)
            .bind(cursor_ingest_ms)
            .bind(cursor_ingest_ms)
            .bind(safe_uid.as_ref())
            .execute(pool)
            .await
    };

    match res {
        Ok(_) => Ok(()),
        Err(err) if is_undefined_column_error(&err) => {
            // N-1 rolling upgrade before migration 440 adds `last_deviation_uid`.
            let legacy_sql = if is_clear {
                "INSERT INTO baseline_correlator_watermarks \
                     (tenant_id, source_type, last_event_time_ms, last_ingest_time_ms, updated_at) \
                 VALUES ($1, $2, 0, 0, NOW()) \
                 ON CONFLICT (tenant_id, source_type) DO UPDATE SET \
                     last_event_time_ms = 0, \
                     last_ingest_time_ms = 0, \
                     updated_at = NOW()"
            } else {
                "INSERT INTO baseline_correlator_watermarks \
                     (tenant_id, source_type, last_event_time_ms, last_ingest_time_ms, updated_at) \
                 VALUES ($1, $2, $3, $4, NOW()) \
                 ON CONFLICT (tenant_id, source_type) DO UPDATE SET \
                     last_event_time_ms = GREATEST(baseline_correlator_watermarks.last_event_time_ms, EXCLUDED.last_event_time_ms), \
                     last_ingest_time_ms = GREATEST(baseline_correlator_watermarks.last_ingest_time_ms, EXCLUDED.last_ingest_time_ms), \
                     updated_at = NOW()"
            };
            let q = sqlx::query(legacy_sql)
                .bind(safe_tenant.as_ref())
                .bind(CORRELATOR_BACKLOG_SOURCE);
            let q = if is_clear {
                q
            } else {
                q.bind(cursor_ingest_ms).bind(cursor_ingest_ms)
            };
            q.execute(pool)
                .await
                .map_err(|e| format!("persist correlator backlog cursor (legacy): {e}"))?;
            Ok(())
        }
        Err(err) => Err(format!("persist correlator backlog cursor: {err}")),
    }
}

/// Normalize a correlator tenant identifier, rejecting empty strings and reserved
/// internal sentinels (`__global__`, `INVALID_TENANT_SENTINEL`).
pub(crate) fn normalize_correlator_tenant(raw: &str) -> Option<String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty()
        || norm == CORRELATOR_BACKLOG_TENANT
        || norm == INVALID_TENANT_SENTINEL
    {
        return None;
    }
    Some(norm)
}

/// Extract every active tenant owning `dataset="deviations"` (`class_uid = 2099`) hot or
/// cold segments directly from an in-memory [`NanoMetadataSnapshot`] (zero `.seg` footer reads).
pub(crate) fn collect_deviation_tenants_from_metadata_snapshot(
    meta_snap: &NanoMetadataSnapshot,
) -> BTreeSet<String> {
    let mut tenants = BTreeSet::new();
    for seg in &meta_snap.hot_segments {
        if seg.class_uid != DEVIATION_CLASS_UID {
            continue;
        }
        if let Some(t) = normalize_correlator_tenant(&seg.tenant_id) {
            tenants.insert(t);
        }
        for raw in &seg.tenant_ids {
            if let Some(t) = normalize_correlator_tenant(raw) {
                tenants.insert(t);
            }
        }
    }
    for cold in &meta_snap.cold_segments {
        if cold.class_uid != DEVIATION_CLASS_UID {
            continue;
        }
        for raw in &cold.tenant_ids {
            if let Some(t) = normalize_correlator_tenant(raw) {
                tenants.insert(t);
            }
        }
    }
    tenants
}

/// Resolve the active backlog cursor for `tenant_id`, seamlessly inheriting a legacy
/// pre-multi-tenant `(__global__, __correlator_scan_cursor__)` cursor on `default_tenant`
/// during single-tenant rolling upgrades.
pub(crate) fn resolve_tenant_backlog_cursor(
    tenant_id: &str,
    default_tenant: &str,
    backlog_cursors: &HashMap<String, (i64, Option<String>)>,
) -> (Option<(i64, Option<String>)>, bool) {
    let norm = tenant_id.trim().to_ascii_lowercase();
    if let Some(cur) = backlog_cursors.get(&norm) {
        return (Some(cur.clone()), false);
    }
    if norm == default_tenant.trim().to_ascii_lowercase() {
        if let Some(legacy) = backlog_cursors.get(CORRELATOR_BACKLOG_TENANT) {
            return (Some(legacy.clone()), true);
        }
    }
    (None, false)
}

/// Discover all active tenants to correlate on this tick:
/// 1. Always includes `default_tenant` (preserving seamless single-tenant behavior).
/// 2. Live `nano/spool` `class_uid = 2099` hot/cold segment tenants from `metadata_snapshot()`.
/// 3. Existing watermark, definition, and episode tenants from PostgreSQL (N-1 safe).
async fn discover_active_correlator_tenants(
    pool: &PgPool,
    nano_ocsf: Option<&NanoOcsfBackend>,
    all_watermarks: &[(String, String, i64)],
    default_tenant: &str,
) -> Vec<String> {
    let mut tenants = BTreeSet::new();
    if let Some(def) = normalize_correlator_tenant(default_tenant) {
        tenants.insert(def);
    } else {
        tenants.insert("default".to_string());
    }

    if let Some(nano) = nano_ocsf {
        match nano.metadata_snapshot() {
            Ok(snap) => {
                tenants.extend(collect_deviation_tenants_from_metadata_snapshot(&snap));
            }
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "baseline_correlator: metadata_snapshot unavailable for tenant discovery; using Postgres/default tenants"
                );
            }
        }
    }

    for (t, _, _) in all_watermarks {
        if let Some(norm) = normalize_correlator_tenant(t) {
            tenants.insert(norm);
        }
    }

    for sql in [
        "SELECT DISTINCT tenant_id FROM baseline_definitions",
        "SELECT DISTINCT tenant_id FROM baseline_episodes",
    ] {
        match sqlx::query_scalar::<_, String>(sql).fetch_all(pool).await {
            Ok(rows) => {
                for raw in rows {
                    if let Some(norm) = normalize_correlator_tenant(&raw) {
                        tenants.insert(norm);
                    }
                }
            }
            Err(err) if is_undefined_table_error(&err) => {}
            Err(err) => {
                tracing::debug!(error = %err, sql, "baseline_correlator: optional tenant discovery query failed");
            }
        }
    }

    tenants.into_iter().collect()
}

/// Load all per-`(tenant_id, source_type)` watermarks AND per-tenant backlog cursors
/// (`source_type = CORRELATOR_BACKLOG_SOURCE`) from `baseline_correlator_watermarks`.
async fn load_correlator_watermarks(
    pool: &PgPool,
) -> Result<
    (
        Vec<(String, String, i64)>,
        HashMap<String, (i64, Option<String>)>,
    ),
    String,
> {
    let rows_with_uid: Result<Vec<(String, String, i64, String)>, sqlx::Error> = sqlx::query_as(
        "SELECT tenant_id, source_type, \
                COALESCE(NULLIF(last_ingest_time_ms, 0), last_event_time_ms), \
                COALESCE(last_deviation_uid, '') \
           FROM baseline_correlator_watermarks",
    )
    .fetch_all(pool)
    .await;

    let rows: Vec<(String, String, i64, String)> = match rows_with_uid {
        Ok(r) => r,
        Err(err) if is_undefined_column_error(&err) => {
            let legacy: Vec<(String, String, i64)> = sqlx::query_as(
                "SELECT tenant_id, source_type, \
                        COALESCE(NULLIF(last_ingest_time_ms, 0), last_event_time_ms) \
                   FROM baseline_correlator_watermarks",
            )
            .fetch_all(pool)
            .await
            .map_err(|e| format!("read correlator watermarks (legacy): {e}"))?;
            legacy
                .into_iter()
                .map(|(t, s, ms)| (t, s, ms, String::new()))
                .collect()
        }
        Err(err) => return Err(format!("read correlator watermarks: {err}")),
    };

    let mut backlog_cursors: HashMap<String, (i64, Option<String>)> = HashMap::new();
    let mut watermark_triples: Vec<(String, String, i64)> = Vec::with_capacity(rows.len());

    for (t, s, ms, uid) in rows {
        let norm_t = t.trim().to_ascii_lowercase();
        if s == CORRELATOR_BACKLOG_SOURCE {
            if ms > 0 {
                let uid_opt = (!uid.trim().is_empty()).then(|| uid.trim().to_string());
                backlog_cursors.insert(norm_t, (ms, uid_opt));
            }
        } else {
            watermark_triples.push((norm_t, s, ms));
        }
    }

    Ok((watermark_triples, backlog_cursors))
}

#[derive(sqlx::FromRow)]
struct RehydrateEpisodeRow {
    id: Uuid,
    tenant_id: String,
    fingerprint: String,
    title: String,
    primary_subject: String,
    primary_subject_kind: String,
    families: Vec<String>,
    relations: Vec<String>,
    deviation_count: i32,
    max_surprise_bits: f64,
    priority_score: f64,
    coverage: String,
    active_days: i32,
    shadow: bool,
    privileged: bool,
    origin_source_types: Vec<String>,
    exemplar_event_uids: Vec<String>,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    measurements_json: serde_json::Value,
    baseline_version: i32,
    updated_at: DateTime<Utc>,
    fused_signals_json: serde_json::Value,
    asset_tier: Option<String>,
    entity_cohort: Option<String>,
    revision: i64,
    cross_source_evidence_json: Option<serde_json::Value>,
}

/// Rehydrate recently-updated episodes (last 3 hours) from Postgres into the in-memory
/// [`EpisodeCorrelator`] on startup or leadership acquisition so overlap scans do not
/// re-form already-persisted episodes or thrash `revision`.
async fn rehydrate_recent_episodes_from_pg(
    pool: &PgPool,
    correlator: &mut EpisodeCorrelator,
) -> Result<usize, String> {
    let limit = i64::try_from(MAX_OPEN_EPISODES).unwrap_or(16_384);
    let rows_res: Result<Vec<RehydrateEpisodeRow>, sqlx::Error> = sqlx::query_as(
        "SELECT id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, \
                families, relations, deviation_count, max_surprise_bits, priority_score, \
                coverage, active_days, shadow, privileged, origin_source_types, \
                exemplar_event_uids, first_seen, last_seen, measurements_json, \
                baseline_version, updated_at, \
                COALESCE(fused_signals_json, '[]'::jsonb) AS fused_signals_json, \
                asset_tier, entity_cohort, \
                COALESCE(revision, 1) AS revision, \
                cross_source_evidence_json \
           FROM baseline_episodes \
          WHERE updated_at >= NOW() - INTERVAL '3 hours' \
          ORDER BY updated_at DESC \
          LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await;

    let rows: Vec<RehydrateEpisodeRow> = match rows_res {
        Ok(r) => r,
        Err(err) if is_undefined_column_error(&err) => {
            let pre_444: Result<Vec<RehydrateEpisodeRow>, sqlx::Error> = sqlx::query_as(
                "SELECT id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, \
                        families, relations, deviation_count, max_surprise_bits, priority_score, \
                        coverage, active_days, shadow, privileged, origin_source_types, \
                        exemplar_event_uids, first_seen, last_seen, measurements_json, \
                        baseline_version, updated_at, \
                        COALESCE(fused_signals_json, '[]'::jsonb) AS fused_signals_json, \
                        asset_tier, entity_cohort, \
                        COALESCE(revision, 1) AS revision, \
                        NULL::jsonb AS cross_source_evidence_json \
                   FROM baseline_episodes \
                  WHERE updated_at >= NOW() - INTERVAL '3 hours' \
                  ORDER BY updated_at DESC \
                  LIMIT $1",
            )
            .bind(limit)
            .fetch_all(pool)
            .await;
            match pre_444 {
                Ok(r) => r,
                Err(err2) if is_undefined_column_error(&err2) => sqlx::query_as(
                    "SELECT id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, \
                            families, relations, deviation_count, max_surprise_bits, priority_score, \
                            coverage, active_days, shadow, privileged, origin_source_types, \
                            exemplar_event_uids, first_seen, last_seen, measurements_json, \
                            baseline_version, updated_at, \
                            '[]'::jsonb AS fused_signals_json, \
                            NULL::text AS asset_tier, \
                            NULL::text AS entity_cohort, \
                            1::bigint AS revision, \
                            NULL::jsonb AS cross_source_evidence_json \
                       FROM baseline_episodes \
                      WHERE updated_at >= NOW() - INTERVAL '3 hours' \
                      ORDER BY updated_at DESC \
                      LIMIT $1",
                )
                .bind(limit)
                .fetch_all(pool)
                .await
                .map_err(|e| format!("rehydrate baseline_episodes (legacy): {e}"))?,
                Err(e) => return Err(format!("rehydrate baseline_episodes (pre-444): {e}")),
            }
        }
        Err(err) => return Err(format!("rehydrate baseline_episodes: {err}")),
    };

    let mut inserted = 0usize;
    for row in rows {
        let mut measurements: Vec<BaselineMeasurementRecord> =
            serde_json::from_value(row.measurements_json).unwrap_or_default();
        let fused_signals: Vec<FusedRuleSignal> =
            serde_json::from_value(row.fused_signals_json).unwrap_or_default();
        let mut seen_deviation_uids = BTreeSet::new();
        let mut privileged_measurement_uids = BTreeSet::new();
        let mut max_fast_lane_ewma = 0.0f64;
        let mut max_priv_budget_30d = 0u32;
        for m in &measurements {
            if !m.deviation_uid.trim().is_empty() {
                seen_deviation_uids.insert(m.deviation_uid.clone());
            }
            if m.fast_lane_ewma.is_finite() && m.fast_lane_ewma > max_fast_lane_ewma {
                max_fast_lane_ewma = m.fast_lane_ewma;
            }
            if m.privileged_budget_30d > max_priv_budget_30d {
                max_priv_budget_30d = m.privileged_budget_30d;
            }
        }
        CorrelatedEpisode::sort_and_truncate_measurements(
            &mut measurements,
            &mut privileged_measurement_uids,
        );
        let mut anchor_keys = BTreeSet::new();
        anchor_keys.insert(AnchorKey::actor(
            &row.primary_subject_kind,
            &row.primary_subject,
        ));
        let persisted_cs = row
            .cross_source_evidence_json
            .and_then(|v| serde_json::from_value::<PersistedCrossSourceDecision>(v).ok());
        // Fail closed (`None, false`) when `episode_revision != row.revision` (e.g., an N-1
        // v2.7.3 writer mutated `measurements_json` and bumped `revision` without updating
        // `cross_source_evidence_json`) so rehydration re-evaluates cleanly (`P1-13`).
        let (cross_source_evidence, cross_source_evaluated) = match persisted_cs {
            Some(d) if d.is_fresh_for_revision(row.revision) => (d.evidence, d.evaluated),
            _ => (None, false),
        };
        let ep = CorrelatedEpisode {
            id: row.id,
            tenant_id: row.tenant_id.trim().to_ascii_lowercase(),
            fingerprint: row.fingerprint,
            title: row.title,
            primary_subject: row.primary_subject,
            primary_subject_kind: row.primary_subject_kind,
            anchor_keys,
            families: row.families.into_iter().collect(),
            relations: row.relations.into_iter().collect(),
            origin_source_types: row.origin_source_types.into_iter().collect(),
            exemplar_event_uids: row.exemplar_event_uids,
            seen_deviation_uids,
            measurements,
            privileged_measurement_uids,
            deviation_count: row.deviation_count,
            max_surprise_bits: row.max_surprise_bits,
            max_fast_lane_ewma,
            max_priv_budget_30d,
            priority_score: row.priority_score,
            coverage: row.coverage,
            active_days: row.active_days,
            shadow: row.shadow,
            privileged: row.privileged,
            first_seen: row.first_seen,
            last_seen: row.last_seen,
            last_touched_ms: row.updated_at.timestamp_millis(),
            baseline_version: row.baseline_version,
            raw_hostnames: BTreeSet::new(),
            tier0_asset: row
                .asset_tier
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("tier0")),
            entity_cohort: row.entity_cohort,
            fused_signals,
            noisy_subject_damping: 1.0,
            cross_source_evidence,
            cross_source_evaluated,
            persisted_revision: Some(row.revision),
        };
        if correlator.rehydrate_episode(ep) {
            inserted += 1;
        }
    }
    Ok(inserted)
}

/// Structural classification of episode persistence failures (Blocker #8 / P1-25).
///
/// Strictly allowlists genuine permanent per-episode data/constraint/serialization
/// corruption as [`PersistErrorClass::Poison`]; treats EVERY transient DB/pool/IO/
/// contention/resource error AND any unclassified/unknown error as
/// [`PersistErrorClass::Transient`] (fail-safe!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PersistErrorClass {
    /// Permanent single-episode data poison (SQLSTATE `22*` data exception,
    /// `23502`/`23503`/`23514`/`23P01` constraint violation, encode/serde failure).
    /// Quarantined so healthy episodes and watermarks proceed cleanly.
    Poison,
    /// Transient DB/pool/IO/lock/serialization/resource OR unknown error (fail-safe).
    /// Holds watermarks & backlog cursors so the next tick retries cleanly.
    Transient,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EpisodePersistError {
    pub class: PersistErrorClass,
    pub sqlstate: Option<String>,
    pub message: String,
}

impl std::fmt::Display for EpisodePersistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(ref code) = self.sqlstate {
            write!(f, "[{:?} sqlstate={code}] {}", self.class, self.message)
        } else {
            write!(f, "[{:?}] {}", self.class, self.message)
        }
    }
}

/// Classify a PostgreSQL SQLSTATE code structurally:
/// - `Poison`: ONLY `22*` (data exception, e.g. `22021` invalid UTF-8 byte sequence,
///   `22001` string truncation, `22003` numeric out of range, `22P02` invalid text
///   representation) and explicit integrity constraints (`23502` NOT NULL, `23503` FK,
///   `23514` CHECK, `23P01` EXCLUSION).
/// - `Transient`: ALL contention/availability/resource codes (`40001`, `40P01`, `55P03`,
///   `53*`, `08*`, `57*`, `25006`, etc.) AND `None` or ANY unrecognized SQLSTATE (fail-safe!).
pub(crate) fn classify_sqlstate(code: Option<&str>) -> PersistErrorClass {
    let Some(c) = code.map(str::trim).filter(|s| !s.is_empty()) else {
        return PersistErrorClass::Transient;
    };
    if c.starts_with("22") || matches!(c, "23502" | "23503" | "23514" | "23P01") {
        PersistErrorClass::Poison
    } else {
        PersistErrorClass::Transient
    }
}

impl EpisodePersistError {
    pub(crate) fn from_sqlx(context: &str, err: sqlx::Error) -> Self {
        match &err {
            sqlx::Error::Database(db_err) => {
                let code = db_err.code().map(|c| c.into_owned());
                let class = classify_sqlstate(code.as_deref());
                Self {
                    class,
                    sqlstate: code,
                    message: format!("{context}: {err}"),
                }
            }
            sqlx::Error::Encode(_) => Self {
                class: PersistErrorClass::Poison,
                sqlstate: None,
                message: format!("{context}: {err}"),
            },
            // PoolTimedOut, PoolClosed, Io, Tls, Protocol, WorkerCrashed, Decode,
            // Configuration, and any other unclassified sqlx::Error fail-safe -> Transient!
            _ => Self {
                class: PersistErrorClass::Transient,
                sqlstate: None,
                message: format!("{context}: {err}"),
            },
        }
    }

    pub(crate) fn serialization(context: &str, err: serde_json::Error) -> Self {
        Self {
            class: PersistErrorClass::Poison,
            sqlstate: None,
            message: format!("{context}: {err}"),
        }
    }
}

/// Outcome of reconciling per-episode persistence results for a page.
#[derive(Debug, Default)]
pub(crate) struct EpisodePersistReconciliation {
    pub persisted_ok: usize,
    pub poison_failed: usize,
    pub transient_failed: usize,
    pub failed_episode_ids: BTreeSet<Uuid>,
    pub first_transient_err: Option<String>,
}

impl EpisodePersistReconciliation {
    /// Fail-safe cursor guard: hold watermark & backlog cursor whenever ANY episode
    /// failed with a transient/unclassified error (even when other episodes succeeded!).
    pub(crate) fn should_hold_cursor(&self) -> bool {
        self.transient_failed > 0
    }
}

/// Reconcile per-episode persistence results with structural poison-row isolation:
/// - Healthy episodes stay committed in `correlator`.
/// - Failed episodes are individually rolled back in `correlator`, logged with structured
///   `tracing::error!` (including `error_class` and `sqlstate`), and counted in
///   `nanosiem_baseline_correlator_persist_failures_total`.
/// - Genuine `Poison` failures quarantine only the poison episode so healthy episodes and
///   watermarks advance; ANY `Transient` (or unclassified) failure sets
///   `should_hold_cursor() == true` so watermarks and backlog cursors NEVER skip past it!
pub(crate) fn reconcile_episode_persist_results(
    correlator: &mut EpisodeCorrelator,
    undo_map: &mut HashMap<Uuid, Option<CorrelatedEpisode>>,
    results: Vec<(Uuid, Result<(), EpisodePersistError>)>,
) -> EpisodePersistReconciliation {
    let mut rec = EpisodePersistReconciliation::default();

    for (ep_id, r) in results {
        match r {
            Ok(()) => {
                rec.persisted_ok += 1;
            }
            Err(err) => {
                rec.failed_episode_ids.insert(ep_id);
                // Roll back ONLY the failed episode's state in `correlator` so its deviations
                // are not left permanently deduplicated while healthy episodes proceed cleanly.
                let prev = undo_map.remove(&ep_id).flatten();
                correlator.rollback_episode(ep_id, prev);
                metrics::counter!("nanosiem_baseline_correlator_persist_failures_total")
                    .increment(1);
                match err.class {
                    PersistErrorClass::Poison => {
                        rec.poison_failed += 1;
                        metrics::counter!(
                            "nanosiem_baseline_correlator_poison_quarantined_total"
                        )
                        .increment(1);
                        tracing::error!(
                            episode_id = %ep_id,
                            error_class = "poison",
                            sqlstate = err.sqlstate.as_deref().unwrap_or(""),
                            error = %err,
                            "Quarantined poison baseline episode; rolled back and continuing healthy episodes"
                        );
                    }
                    PersistErrorClass::Transient => {
                        rec.transient_failed += 1;
                        tracing::error!(
                            episode_id = %ep_id,
                            error_class = "transient",
                            sqlstate = err.sqlstate.as_deref().unwrap_or(""),
                            error = %err,
                            "Transient baseline episode persistence failure; holding watermark/cursor for retry"
                        );
                        if rec.first_transient_err.is_none() {
                            rec.first_transient_err = Some(err.to_string());
                        }
                    }
                }
            }
        }
    }

    rec
}

/// Record newly opened episodes in `noisy_tracker` strictly AFTER `persist_episode`
/// succeeds and strictly for non-`shadow` episodes (never on failed writes, merges, or shadow opens).
pub(crate) fn record_persisted_episode_opens(
    noisy_tracker: &mut NoisySubjectTracker,
    opened_ids: &BTreeSet<Uuid>,
    persisted_episodes: &[(Uuid, String, String, bool)],
    failed_episode_ids: &BTreeSet<Uuid>,
    now: DateTime<Utc>,
) {
    for (ep_id, tenant_id, subject, shadow) in persisted_episodes {
        if !*shadow && opened_ids.contains(ep_id) && !failed_episode_ids.contains(ep_id) {
            noisy_tracker.record_open(tenant_id, subject, now);
        }
    }
}

/// Shared dual-backend risk emission context threaded through correlator ticks.
#[derive(Clone)]
struct CorrelatorRiskRuntime {
    dual_pool: DualPool,
    has_nano_ocsf: bool,
    /// When `false` (open-core or enterprise without an active AI provider),
    /// non-shadow escalated episodes emit bounded correlator risk (`20..=35`).
    /// When `true`, `baseline_trips` owns post-triage emission so AI-suppressed
    /// episodes never receive speculative risk points.
    ai_triage_active: bool,
}

#[allow(clippy::too_many_arguments)]
async fn ingest_and_persist_deviations_page(
    pool: &PgPool,
    search_service: &nanosiem_core::SearchService,
    risk_rt: &CorrelatorRiskRuntime,
    enrich_pacer: &CorrelatorEnrichPacer,
    correlator: &mut EpisodeCorrelator,
    seen_cache: &mut SeenDeviationCache,
    tier0_snap: &Arc<Tier0AssetSnapshot>,
    noisy_tracker: &mut NoisySubjectTracker,
    parsed: Vec<DeviationInput>,
    now: DateTime<Utc>,
) -> Result<(usize, BTreeMap<(String, String), (i64, i64)>), String> {
    let mut per_source_max: BTreeMap<(String, String), (i64, i64)> = BTreeMap::new();
    let mut touched_ids: BTreeSet<Uuid> = BTreeSet::new();
    let mut opened_ids: BTreeSet<Uuid> = BTreeSet::new();
    let mut undo_map: HashMap<Uuid, Option<CorrelatedEpisode>> = HashMap::new();
    let mut dev_seen_candidates: Vec<((String, i64, String), Uuid)> = Vec::with_capacity(parsed.len());

    for dev in parsed {
        let key = (dev.tenant_id.clone(), dev.origin_source_type.clone());
        let ev_ms = dev.event_time.timestamp_millis();
        let ing_ms = dev.ingest_time.timestamp_millis();
        per_source_max
            .entry(key)
            .and_modify(|(max_ev, max_ing)| {
                if ev_ms > *max_ev {
                    *max_ev = ev_ms;
                }
                if ing_ms > *max_ing {
                    *max_ing = ing_ms;
                }
            })
            .or_insert((ev_ms, ing_ms));

        if seen_cache.contains(&dev.tenant_id, ing_ms, &dev.deviation_uid) {
            continue;
        }

        let seen_key = (dev.tenant_id.clone(), ing_ms, dev.deviation_uid.clone());
        match correlator.ingest_tracking_undo_at(dev, now, &mut undo_map) {
            nanosiem_behavior::CorrelateOutcome::Opened(id) => {
                opened_ids.insert(id);
                touched_ids.insert(id);
                dev_seen_candidates.push((seen_key, id));
            }
            nanosiem_behavior::CorrelateOutcome::Merged(id) => {
                touched_ids.insert(id);
                dev_seen_candidates.push((seen_key, id));
            }
            nanosiem_behavior::CorrelateOutcome::Duplicate(id) => {
                dev_seen_candidates.push((seen_key, id));
            }
        }
    }

    if touched_ids.is_empty() {
        for ((tenant, ing_ms, uid), _) in dev_seen_candidates {
            seen_cache.insert(&tenant, ing_ms, &uid);
        }
        return Ok((0, per_source_max));
    }

    // Prioritize non-shadow, Tier-0, and high-surprise SSRF/web-breach candidates for expensive
    // search enrichments while damping noisy non-privileged, non-Tier-0 subjects so noisy boxes
    // never starve `MAX_ENRICHED_EPISODES_PER_PAGE`. When Tier-0 cache status is unknown,
    // fail closed and never damp potential crown jewels!
    let tier0_unknown = !tier0_snap.is_tier0_status_known();
    let mut touched_eps: Vec<CorrelatedEpisode> = touched_ids
        .into_iter()
        .filter_map(|ep_id| correlator.episode_by_id(ep_id).cloned())
        .map(|mut ep| {
            let is_tier0 = ep.tier0_asset
                || tier0_snap.is_tier0(
                    &ep.tenant_id,
                    &ep.primary_subject_kind,
                    &ep.primary_subject,
                    &ep.raw_hostnames,
                );
            ep.tier0_asset = is_tier0;
            let damping = noisy_tracker.damping_for(
                &ep.tenant_id,
                &ep.primary_subject,
                ep.privileged,
                is_tier0 || tier0_unknown,
                now,
            );
            ep.apply_noisy_subject_damping(damping);
            ep
        })
        .collect();
    sort_touched_episodes_for_persistence(&mut touched_eps);

    let persist_items: Vec<(CorrelatedEpisode, bool)> = touched_eps
        .into_iter()
        .enumerate()
        .map(|(idx, ep)| {
            let eligible_for_enrich = idx < MAX_ENRICHED_EPISODES_PER_PAGE
                && (!ep.shadow
                    || ep.max_surprise_bits >= RISK_SHADOW_PROMOTE_MIN_SURPRISE_BITS
                    || (ep.tier0_asset && ep.max_surprise_bits >= 6.0)
                    || (ep.families.contains("network") && ep.max_surprise_bits >= 8.0));
            (ep, eligible_for_enrich)
        })
        .collect();

    let persist_outcomes: Vec<(
        Uuid,
        String,
        String,
        bool,
        Option<i64>,
        Result<(), EpisodePersistError>,
    )> = stream::iter(persist_items)
        .map(|(mut ep, enrich_searches)| {
            let tier0 = Arc::clone(tier0_snap);
            let risk_rt = risk_rt.clone();
            let enrich_pacer = enrich_pacer.clone();
            async move {
                let id = ep.id;
                let res = persist_episode(
                    pool,
                    search_service,
                    &risk_rt,
                    &enrich_pacer,
                    &mut ep,
                    &tier0,
                    now,
                    enrich_searches,
                )
                .await;
                (
                    id,
                    ep.tenant_id,
                    ep.primary_subject,
                    ep.shadow,
                    ep.persisted_revision,
                    res,
                )
            }
        })
        .buffer_unordered(EPISODE_PERSIST_CONCURRENCY)
        .collect()
        .await;

    let mut persisted_meta: Vec<(Uuid, String, String, bool)> =
        Vec::with_capacity(persist_outcomes.len());
    let mut persisted_revs: Vec<(Uuid, Option<i64>)> = Vec::with_capacity(persist_outcomes.len());
    let mut results: Vec<(Uuid, Result<(), EpisodePersistError>)> =
        Vec::with_capacity(persist_outcomes.len());
    for (id, tenant_id, subject, shadow, persisted_rev, res) in persist_outcomes {
        persisted_meta.push((id, tenant_id, subject, shadow));
        if res.is_ok() {
            persisted_revs.push((id, persisted_rev));
        }
        results.push((id, res));
    }

    let rec = reconcile_episode_persist_results(correlator, &mut undo_map, results);
    for (id, rev) in persisted_revs {
        correlator.set_episode_persisted_revision(id, rev);
    }

    // Count newly opened non-shadow episodes ONLY after persistence succeeds!
    record_persisted_episode_opens(
        noisy_tracker,
        &opened_ids,
        &persisted_meta,
        &rec.failed_episode_ids,
        now,
    );

    // Commit ONLY deviations whose episode did NOT fail persistence into `seen_cache`.
    for ((tenant, ing_ms, uid), ep_id) in dev_seen_candidates {
        if !rec.failed_episode_ids.contains(&ep_id) {
            seen_cache.insert(&tenant, ing_ms, &uid);
        }
    }

    // Fail-safe cursor guard (Blocker #8 / P1-25): if ANY episode in the page failed
    // with a transient or unclassified error (even when other episodes succeeded!),
    // abort and HOLD watermarks + backlog cursor so the next tick retries cleanly.
    if rec.should_hold_cursor() {
        return Err(rec
            .first_transient_err
            .unwrap_or_else(|| "transient baseline episode persistence failure".to_string()));
    }

    Ok((rec.persisted_ok, per_source_max))
}

#[allow(clippy::too_many_arguments)]
async fn run_tenant_correlator_tick(
    pool: &PgPool,
    search_service: &nanosiem_core::SearchService,
    risk_rt: &CorrelatorRiskRuntime,
    enrich_pacer: &CorrelatorEnrichPacer,
    shutdown: &nanosiem_core::shutdown::ShutdownToken,
    wake_deadline: std::time::Instant,
    skip_overlap: bool,
    correlator: &mut EpisodeCorrelator,
    seen_cache: &mut SeenDeviationCache,
    tier0_snap: &Arc<Tier0AssetSnapshot>,
    noisy_tracker: &mut NoisySubjectTracker,
    tenant_id: &str,
    default_tenant: &str,
    tenant_watermarks: &[(String, String, i64)],
    backlog_cursors: &HashMap<String, (i64, Option<String>)>,
    now: DateTime<Utc>,
) -> Result<(usize, TenantBacklogProgress), String> {
    let now_ms = now.timestamp_millis();
    let wm_partition = partition_tenant_watermarks(tenant_watermarks, now);
    let (tenant_backlog_cursor, inherited_legacy_cursor) =
        resolve_tenant_backlog_cursor(tenant_id, default_tenant, backlog_cursors);
    let plan = compute_tick_scan_plan(
        wm_partition.frontier_wm_ms,
        tenant_backlog_cursor.clone(),
        now,
    );
    let window_end_ms = plan.window_end.timestamp_millis();
    // Wide event_time envelope so segments holding late-arriving CloudTrail/Okta/batch
    // deviations (older event_time, recent ingest_time_ms) are NEVER pruned!
    let envelope_end = now + Duration::minutes(5);

    let mut total_persisted = 0usize;
    let mut total_rows_scanned = 0usize;
    let mut overlap_aborted = false;
    let mut seen_sources_this_tick: BTreeSet<String> = BTreeSet::new();
    let mut watermark_upsert_failed = false;

    // Phase 1 (Safety Overlap Pass): on the initial iteration (`!skip_overlap`) whenever a
    // `forward_cursor` is active (both steady-state frontier ticks and backlog catch-up ticks),
    // ALWAYS sweep the bounded safety overlap window `[window_start, forward_cursor_ms]` behind
    // `forward_cursor` descending (deduplicated via `seen_cache`) so rows published slightly
    // out-of-order across nodes or concurrent flushes are NEVER skipped!
    // Back-to-back catch-up iterations (`skip_overlap == true`) skip this redundant pass (`P1-4`).
    if !skip_overlap {
        if let Some((fwd_ms, ref fwd_uid)) = plan.forward_cursor {
            let overlap_start_ms = plan.window_start.timestamp_millis();
            // Skip redundant overlap query when `overlap_start_ms == fwd_ms` and `fwd_uid` is
            // absent (e.g. watermark clamped to 24h floor), since Phase 2 queries `>= fwd_ms`.
            if overlap_start_ms < fwd_ms || fwd_uid.is_some() {
                let mut upper_ms = fwd_ms;
                let mut upper_uid: Option<String> = None;

                for overlap_page in 0..MAX_BACKLOG_OVERLAP_PAGES {
                    if shutdown.is_cancelled()
                        || (overlap_page > 0 && std::time::Instant::now() >= wake_deadline)
                    {
                        overlap_aborted = true;
                        break;
                    }
                    let Some(query) = build_deviations_overlap_query(
                        overlap_start_ms,
                        upper_ms,
                        upper_uid.as_deref(),
                        None,
                        None,
                    ) else {
                        overlap_aborted = true;
                        break;
                    };
                    let env_start =
                        plan.window_start - Duration::days(LATE_DEVIATION_EVENT_TIME_LOOKBACK_DAYS);
                    let req = SearchRequest {
                        query,
                        time_range: TimeRangeInput::new(env_start, envelope_end),
                        limit: Some(MAX_DEVIATIONS_PER_POLL),
                        offset: Some(0),
                        include_sql: Some(false),
                        skip_histogram: true,
                        skip_field_stats: true,
                        use_cache: false,
                        table_view: false,
                        request_id: None,
                        async_mode: false,
                        priority: Some("background".to_string()),
                        dataset: Some("deviations".to_string()),
                        deep_scan: None,
                    };
                    let rows = search_for_tenant(search_service, tenant_id, req)
                        .await
                        .map_err(|e| {
                            format!("search dataset=deviations overlap (tenant={tenant_id}): {e}")
                        })?;
                    if rows.is_empty() {
                        break;
                    }
                    let raw_count = rows.len();
                    total_rows_scanned += raw_count;

                    let mut parsed: Vec<DeviationInput> = rows
                        .iter()
                        .filter_map(|row| parse_deviation_row_with_ingest_time(row, tenant_id))
                        .filter(|d| d.tenant_id.eq_ignore_ascii_case(tenant_id))
                        .collect();
                    let page_min_ingest: Option<(i64, String)> = parsed
                        .iter()
                        .map(|d| (d.ingest_time.timestamp_millis(), d.deviation_uid.clone()))
                        .min();
                    parsed.sort_by_key(|d| d.event_time);

                    let (overlap_persisted, overlap_source_max) =
                        ingest_and_persist_deviations_page(
                            pool,
                            search_service,
                            risk_rt,
                            enrich_pacer,
                            correlator,
                            seen_cache,
                            tier0_snap,
                            noisy_tracker,
                            parsed,
                            now,
                        )
                        .await?;
                    total_persisted += overlap_persisted;
                    for ((row_tenant, source_type), (ev_ms, ing_ms)) in overlap_source_max {
                        if row_tenant.eq_ignore_ascii_case(tenant_id) {
                            seen_sources_this_tick.insert(source_type.clone());
                        }
                        if let Err(err) = upsert_correlator_watermark(
                            pool,
                            &row_tenant,
                            &source_type,
                            ev_ms,
                            ing_ms,
                        )
                        .await
                        {
                            watermark_upsert_failed = true;
                            tracing::error!(
                                tenant_id = %row_tenant,
                                source_type = %source_type,
                                error = %err,
                                "Failed to advance per-source correlator watermark from overlap pass; continuing"
                            );
                        }
                    }

                    if raw_count < MAX_DEVIATIONS_PER_POLL {
                        break;
                    }
                    let Some((min_ing_ms, min_uid)) = page_min_ingest else {
                        overlap_aborted = true;
                        tracing::warn!(
                            tenant_id,
                            raw_count,
                            upper_ms,
                            "Baseline episode correlator received full overlap page with zero parseable deviations; holding frontier"
                        );
                        break;
                    };
                    let Some((next_upper_ms, next_upper_uid)) = retreat_ingest_page_cursor(
                        overlap_start_ms,
                        upper_ms,
                        upper_uid.as_deref(),
                        min_ing_ms,
                        Some(min_uid.as_str()),
                    ) else {
                        break;
                    };
                    if overlap_page + 1 == MAX_BACKLOG_OVERLAP_PAGES {
                        let uncovered_ms = next_upper_ms.saturating_sub(overlap_start_ms);
                        metrics::counter!("nanosiem_baseline_correlator_overlap_truncated_total")
                            .increment(1);
                        tracing::warn!(
                            tenant_id,
                            overlap_start_ms,
                            next_upper_ms,
                            uncovered_ms,
                            max_overlap_pages = MAX_BACKLOG_OVERLAP_PAGES,
                            "Baseline episode correlator safety overlap hit per-tick page cap before reaching overlap_start_ms"
                        );
                        break;
                    }
                    upper_ms = next_upper_ms;
                    upper_uid = next_upper_uid;
                }
            }
        }
    }

    // NAN-6268 (Fable R1 P1): If Phase 1 safety overlap aborted early (shutdown, wake_deadline,
    // invalid overlap query, or unparseable full overlap page), stop immediately BEFORE Phase 2
    // so neither `upsert_correlator_watermark` nor `set_backlog_cursor` / `advance_frontier_watermarks`
    // can advance past `fwd_ms`.
    if overlap_aborted {
        let progress = build_aborted_overlap_progress(tenant_id, &plan, window_end_ms);
        if total_persisted > 0 {
            tracing::info!(
                tenant_id,
                persisted = total_persisted,
                pages_scanned = 0usize,
                window_end = %plan.window_end,
                caught_up = false,
                "Baseline episode correlator persisted episodes before aborted overlap pass"
            );
        }
        return Ok((total_persisted, progress));
    }

    // Phase 2 (Monotonic Forward Pass): strictly bound to `tenant_id` via `search_for_tenant`
    // (`with_gdpr_tenant`), starting from `forward_cursor` in steady-state frontier & backlog
    // modes (guaranteeing strict incremental forward progress without re-scanning overlap pages!)
    // or `window_start` on cold boot.
    let start_cursor = match plan.forward_cursor {
        Some((ms, uid)) => (ms, uid),
        None => (plan.window_start.timestamp_millis(), None),
    };
    let (mut cursor_ingest_ms, mut cursor_uid) = start_cursor.clone();

    let mut caught_up = true;
    let mut frontier_proven = true;
    let mut next_backlog_cursor: Option<(i64, Option<String>)> = None;
    let mut pages_scanned = 0usize;

    for page in 0..MAX_PAGES_PER_TICK {
        if shutdown.is_cancelled() || (page > 0 && std::time::Instant::now() >= wake_deadline) {
            caught_up = false;
            frontier_proven = false;
            if page > 0 {
                // Persist partial forward progress made on pages `0..page` without wiping cursor.
                next_backlog_cursor = Some((cursor_ingest_ms, cursor_uid.clone()));
            }
            break;
        }
        let Some(query) =
            build_deviations_scan_query(cursor_ingest_ms, cursor_uid.as_deref(), None, None)
        else {
            frontier_proven = false;
            break;
        };
        let cursor_dt = Utc
            .timestamp_millis_opt(cursor_ingest_ms)
            .single()
            .unwrap_or(plan.window_start);
        let envelope_start = cursor_dt - Duration::days(LATE_DEVIATION_EVENT_TIME_LOOKBACK_DAYS);

        let req = SearchRequest {
            query,
            time_range: TimeRangeInput::new(envelope_start, envelope_end),
            limit: Some(MAX_DEVIATIONS_PER_POLL),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("background".to_string()),
            dataset: Some("deviations".to_string()),
            deep_scan: None,
        };

        let rows = search_for_tenant(search_service, tenant_id, req)
            .await
            .map_err(|e| format!("search dataset=deviations (tenant={tenant_id}): {e}"))?;
        pages_scanned = page + 1;

        if rows.is_empty() {
            break;
        }
        let raw_count = rows.len();
        total_rows_scanned += raw_count;

        let mut parsed: Vec<DeviationInput> = rows
            .iter()
            .filter_map(|row| parse_deviation_row_with_ingest_time(row, tenant_id))
            .filter(|d| d.tenant_id.eq_ignore_ascii_case(tenant_id))
            .collect();

        // Capture the page's monotonic `(ingest_time_ms, deviation_uid)` high-water mark
        // BEFORE sorting by `event_time` for anchor correlation!
        let page_max_ingest: Option<(i64, String)> = parsed
            .iter()
            .map(|d| (d.ingest_time.timestamp_millis(), d.deviation_uid.clone()))
            .max();

        // Sort chronologically by event_time so non-transitive anchors open cleanly.
        parsed.sort_by_key(|d| d.event_time);

        let (page_persisted, per_source_max) = ingest_and_persist_deviations_page(
            pool,
            search_service,
            risk_rt,
            enrich_pacer,
            correlator,
            seen_cache,
            tier0_snap,
            noisy_tracker,
            parsed,
            now,
        )
        .await?;
        total_persisted += page_persisted;

        for ((row_tenant, source_type), (ev_ms, ing_ms)) in per_source_max {
            if row_tenant.eq_ignore_ascii_case(tenant_id) {
                seen_sources_this_tick.insert(source_type.clone());
            }
            if let Err(err) =
                upsert_correlator_watermark(pool, &row_tenant, &source_type, ev_ms, ing_ms).await
            {
                watermark_upsert_failed = true;
                tracing::error!(
                    tenant_id = %row_tenant,
                    source_type = %source_type,
                    error = %err,
                    "Failed to advance per-source correlator watermark; continuing"
                );
            }
        }

        if raw_count < MAX_DEVIATIONS_PER_POLL {
            break;
        }

        let Some((max_ing_ms, max_uid)) = page_max_ingest else {
            frontier_proven = false;
            tracing::warn!(
                tenant_id,
                raw_count,
                cursor_ingest_ms,
                "Baseline episode correlator received full page with zero parseable deviations; stopping tick"
            );
            break;
        };
        let (next_ms, next_uid) = advance_ingest_page_cursor(
            cursor_ingest_ms,
            cursor_uid.as_deref(),
            max_ing_ms,
            Some(max_uid.as_str()),
        );

        if next_ms > window_end_ms {
            break;
        }
        if page + 1 == MAX_PAGES_PER_TICK {
            caught_up = false;
            frontier_proven = false;
            next_backlog_cursor = Some((next_ms, next_uid));
            break;
        }
        cursor_ingest_ms = next_ms;
        cursor_uid = next_uid;
    }

    let mut tenant_lag_secs = 0i64;
    if !caught_up {
        if let Some((cursor_ms, ref uid_opt)) = next_backlog_cursor {
            set_backlog_cursor(pool, tenant_id, cursor_ms, uid_opt.as_deref()).await?;
            if inherited_legacy_cursor {
                let _ = set_backlog_cursor(pool, CORRELATOR_BACKLOG_TENANT, 0, None).await;
            }
            let lag_secs = (window_end_ms.saturating_sub(cursor_ms)).max(0) / 1_000;
            tenant_lag_secs = lag_secs;
            metrics::counter!("nanosiem_baseline_correlator_cap_hits_total").increment(1);
            tracing::warn!(
                tenant_id,
                pages_scanned,
                rows_scanned = total_rows_scanned,
                cursor_ingest_time_ms = cursor_ms,
                cursor_uid = uid_opt.as_deref().unwrap_or(""),
                lag_secs,
                resuming_backlog = plan.resuming_backlog,
                "Baseline episode correlator hit per-tick scan cap; persisted forward ingest cursor to resume on next tick"
            );
        }
    } else {
        // NAN-6268: Only after proving we exhaustively scanned all in-frontier sources through
        // `frontier_advance_ms` without shutdown abort, wake-deadline truncation, unparseable
        // full-page stop, or transient watermark/episode errors, advance all active in-frontier
        // (and newly-seen non-lagging) sources' ingest watermarks BEFORE clearing the backlog
        // cursor so quiet (<1h) sources can NEVER pin the next tick's frontier backwards!
        let frontier_advance_ms = window_end_ms.min(now_ms);
        let post = decide_caught_up_post_scan(
            frontier_proven,
            watermark_upsert_failed,
            overlap_aborted,
            window_end_ms,
            cursor_ingest_ms,
        );
        tenant_lag_secs = post.reported_lag_secs;
        let frontier_sources = select_frontier_advance_sources(
            &wm_partition,
            &seen_sources_this_tick,
            caught_up,
            post.frontier_clean,
            overlap_aborted,
            frontier_advance_ms,
        );
        if !frontier_sources.is_empty() {
            advance_frontier_watermarks(pool, tenant_id, &frontier_sources, frontier_advance_ms)
                .await?;
        }
        if tenant_backlog_cursor.is_some() && post.can_clear_backlog_cursor {
            set_backlog_cursor(pool, tenant_id, 0, None).await?;
            if inherited_legacy_cursor {
                let _ = set_backlog_cursor(pool, CORRELATOR_BACKLOG_TENANT, 0, None).await;
            }
        }

        // Scan lagging sparse sources independently (tenant-scoped, ingest-time ordered,
        // wide 7d event-time envelope) and advance each source's watermark even when empty!
        if post.can_scan_lagging_sources {
            for (lag_tenant, lag_source, lag_wm_ms) in wm_partition.lagging_sources {
                if shutdown.is_cancelled() || std::time::Instant::now() >= wake_deadline {
                    break;
                }
                let (src_start, _) = compute_correlator_scan_window(Some(lag_wm_ms), now);
                let src_start_ms = src_start.timestamp_millis();
                let Some(query) = build_source_catchup_query(&lag_source, &lag_tenant, src_start_ms)
                else {
                    upsert_correlator_watermark(
                        pool,
                        &lag_tenant,
                        &lag_source,
                        window_end_ms,
                        now_ms,
                    )
                    .await?;
                    continue;
                };
                let src_env_start =
                    src_start - Duration::days(LATE_DEVIATION_EVENT_TIME_LOOKBACK_DAYS);
                let req = SearchRequest {
                    query,
                    time_range: TimeRangeInput::new(src_env_start, envelope_end),
                    limit: Some(MAX_DEVIATIONS_PER_POLL),
                    offset: Some(0),
                    include_sql: Some(false),
                    skip_histogram: true,
                    skip_field_stats: true,
                    use_cache: false,
                    table_view: false,
                    request_id: None,
                    async_mode: false,
                    priority: Some("background".to_string()),
                    dataset: Some("deviations".to_string()),
                    deep_scan: None,
                };
                let Ok(rows) = search_for_tenant(search_service, &lag_tenant, req).await else {
                    continue;
                };
                let raw_count = rows.len();
                if raw_count == 0 {
                    upsert_correlator_watermark(
                        pool,
                        &lag_tenant,
                        &lag_source,
                        window_end_ms,
                        now_ms,
                    )
                    .await?;
                    continue;
                }
                let mut parsed: Vec<DeviationInput> = rows
                    .iter()
                    .filter_map(|row| parse_deviation_row_with_ingest_time(row, &lag_tenant))
                    .filter(|d| d.tenant_id.eq_ignore_ascii_case(&lag_tenant))
                    .collect();
                let page_max_ing_ms = parsed
                    .iter()
                    .map(|d| d.ingest_time.timestamp_millis())
                    .max();
                let page_max_ev_ms = parsed
                    .iter()
                    .map(|d| d.event_time.timestamp_millis())
                    .max()
                    .unwrap_or(window_end_ms);
                parsed.sort_by_key(|d| d.event_time);
                if !parsed.is_empty() {
                    let (persisted, _) = ingest_and_persist_deviations_page(
                        pool,
                        search_service,
                        risk_rt,
                        enrich_pacer,
                        correlator,
                        seen_cache,
                        tier0_snap,
                        noisy_tracker,
                        parsed,
                        now,
                    )
                    .await?;
                    total_persisted += persisted;
                }
                let new_ing_wm = if raw_count < MAX_DEVIATIONS_PER_POLL {
                    now_ms
                } else if let Some(m) = page_max_ing_ms {
                    m.max(lag_wm_ms).saturating_add(1).min(now_ms)
                } else {
                    lag_wm_ms
                };
                upsert_correlator_watermark(
                    pool,
                    &lag_tenant,
                    &lag_source,
                    page_max_ev_ms,
                    new_ing_wm,
                )
                .await?;
            }
        }
    }

    if total_persisted > 0 {
        tracing::info!(
            tenant_id,
            persisted = total_persisted,
            pages_scanned,
            window_end = %plan.window_end,
            caught_up,
            "Baseline episode correlator persisted episodes"
        );
    }

    Ok((
        total_persisted,
        TenantBacklogProgress {
            tenant_id: tenant_id.to_string(),
            resuming_backlog: plan.resuming_backlog,
            has_remaining_backlog: !caught_up && next_backlog_cursor.is_some(),
            start_cursor,
            next_cursor: if !caught_up {
                next_backlog_cursor
            } else {
                None
            },
            lag_secs: tenant_lag_secs,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
async fn run_correlator_tick(
    pool: &PgPool,
    search_service: &nanosiem_core::SearchService,
    nano_ocsf: Option<&NanoOcsfBackend>,
    risk_rt: &CorrelatorRiskRuntime,
    enrich_max_concurrent: usize,
    shutdown: &nanosiem_core::shutdown::ShutdownToken,
    pass: CorrelatorTickPass,
    correlator: &mut EpisodeCorrelator,
    seen_cache: &mut SeenDeviationCache,
    tier0_cache: &mut Tier0AssetCache,
    noisy_tracker: &mut NoisySubjectTracker,
) -> Result<CorrelatorTickOutcome, String> {
    let default_tenant = nanosiem_core::search::external_executor::current_gdpr_tenant()
        .unwrap_or_else(nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id)
        .trim()
        .to_ascii_lowercase();

    let now = Utc::now();
    let enrich_budget = StdDuration::from_secs(CORRELATOR_ENRICH_TICK_BUDGET_SECS)
        .min(pass.remaining_wake_budget);
    let enrich_pacer = CorrelatorEnrichPacer::new(enrich_max_concurrent, enrich_budget);
    correlator.prune_expired(now);
    seen_cache.prune_before((now - Duration::hours(24)).timestamp_millis());
    noisy_tracker.prune(now);
    tier0_cache.refresh_if_stale(pool, now).await;
    let tier0_snap = tier0_cache.snapshot();

    // Load ALL per-(tenant_id, source_type) ingest-time watermarks & per-tenant backlog cursors.
    let (all_watermarks, backlog_cursors) = load_correlator_watermarks(pool).await?;
    // P1-4: On catch-up iterations (`target_tenants = Some(targets)`), scan ONLY the tenants that
    // still had backlog AND strictly advanced their cursor on the prior iteration!
    let mut active_tenants = match pass.target_tenants {
        Some(targets) => targets,
        None => {
            let mut discovered = discover_active_correlator_tenants(
                pool,
                nano_ocsf,
                &all_watermarks,
                &default_tenant,
            )
            .await;
            let wake_seq =
                CORRELATOR_TENANT_ROTATION_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            rotate_correlator_tenants(&mut discovered, wake_seq);
            discovered
        }
    };

    let mut total_persisted = 0usize;
    let mut max_lag_secs = 0i64;
    let mut tenant_progress: Vec<TenantBacklogProgress> = Vec::with_capacity(active_tenants.len());
    let mut tenant_errors: Vec<(String, String)> = Vec::new();

    for tenant_id in active_tenants.drain(..) {
        if should_stop_between_correlator_tenants(
            shutdown.is_cancelled(),
            pass.iter_idx,
            std::time::Instant::now(),
            pass.wake_deadline,
        ) {
            break;
        }
        let tenant_wms: Vec<(String, String, i64)> = all_watermarks
            .iter()
            .filter(|(t, _, _)| t.eq_ignore_ascii_case(&tenant_id))
            .cloned()
            .collect();
        match run_tenant_correlator_tick(
            pool,
            search_service,
            risk_rt,
            &enrich_pacer,
            shutdown,
            pass.wake_deadline,
            pass.skip_overlap,
            correlator,
            seen_cache,
            &tier0_snap,
            noisy_tracker,
            &tenant_id,
            &default_tenant,
            &tenant_wms,
            &backlog_cursors,
            now,
        )
        .await
        {
            Ok((persisted, progress)) => {
                total_persisted += persisted;
                if progress.lag_secs > max_lag_secs {
                    max_lag_secs = progress.lag_secs;
                }
                tenant_progress.push(progress);
            }
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    error = %err,
                    "Baseline episode correlator tick failed for tenant; cursor held for retry"
                );
                tenant_errors.push((tenant_id, err));
            }
        }
    }

    Ok(CorrelatorTickOutcome {
        persisted: total_persisted,
        max_lag_secs,
        tenant_progress,
        tenant_errors,
    })
}

/// Row returned by [`ACTIVE_CHANGE_WINDOWS_SQL`].
#[derive(Debug, Clone)]
pub(crate) struct ActiveChangeWindowRow {
    pub id: Uuid,
    pub window_kind: String,
    pub scope_kind: String,
    pub scope_value: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
}

/// Strictly check full containment: the episode's `[ep_first_seen, ep_last_seen]` MUST
/// lie completely inside `[window_starts_at, window_ends_at]` (never partial overlap!).
pub(crate) fn change_window_contains_episode(
    window_starts_at: DateTime<Utc>,
    window_ends_at: DateTime<Utc>,
    ep_first_seen: DateTime<Utc>,
    ep_last_seen: DateTime<Utc>,
) -> bool {
    ep_first_seen <= ep_last_seen
        && ep_first_seen >= window_starts_at
        && ep_last_seen <= window_ends_at
}

/// Select cleanly scoped `(active_analyst_window_ref, deploy_marker_ref)` from candidate
/// change windows:
/// - Rejects any window that does NOT fully contain `[ep_first_seen, ep_last_seen]`.
/// - For each window kind (`change` / `deploy`), if a broader `entity`/`cohort`/`tenant`
///   window contains the episode, emits `change_window:<id>` / `deploy_window:<id>`.
/// - If ONLY `relation`-scoped window(s) contain the episode, encodes the exact relation
///   scope suffix (`change_window:<id>|relation:<rel1>,<rel2>`) so `episodes.rs` covers ONLY
///   matching relations and NEVER grants a blanket check to unrelated relations!
pub(crate) fn select_active_change_window_refs(
    rows: &[ActiveChangeWindowRow],
    ep_first_seen: DateTime<Utc>,
    ep_last_seen: DateTime<Utc>,
) -> (Option<String>, Option<String>) {
    let mut broad_change_id: Option<Uuid> = None;
    let mut broad_deploy_id: Option<Uuid> = None;
    let mut rel_change_id: Option<Uuid> = None;
    let mut rel_change_scopes: BTreeSet<String> = BTreeSet::new();
    let mut rel_deploy_id: Option<Uuid> = None;
    let mut rel_deploy_scopes: BTreeSet<String> = BTreeSet::new();

    for row in rows {
        if !change_window_contains_episode(row.starts_at, row.ends_at, ep_first_seen, ep_last_seen) {
            continue;
        }
        let kind = row.window_kind.trim().to_ascii_lowercase();
        let scope_kind = row.scope_kind.trim().to_ascii_lowercase();
        let clean_scope_val = row
            .scope_value
            .trim()
            .to_ascii_lowercase()
            .replace(['|', ','], "");

        match (kind.as_str(), scope_kind.as_str()) {
            ("change", "entity" | "cohort" | "tenant") => {
                if broad_change_id.is_none() {
                    broad_change_id = Some(row.id);
                }
            }
            ("change", "relation") => {
                if !clean_scope_val.is_empty() {
                    if rel_change_id.is_none() {
                        rel_change_id = Some(row.id);
                    }
                    rel_change_scopes.insert(clean_scope_val);
                }
            }
            ("deploy", "entity" | "cohort" | "tenant") => {
                if broad_deploy_id.is_none() {
                    broad_deploy_id = Some(row.id);
                }
            }
            ("deploy", "relation") => {
                if !clean_scope_val.is_empty() {
                    if rel_deploy_id.is_none() {
                        rel_deploy_id = Some(row.id);
                    }
                    rel_deploy_scopes.insert(clean_scope_val);
                }
            }
            _ => {}
        }
    }

    let change_ref = if let Some(id) = broad_change_id {
        Some(format!("change_window:{id}"))
    } else if let Some(id) = rel_change_id {
        let rels: Vec<String> = rel_change_scopes.into_iter().collect();
        (!rels.is_empty()).then(|| format!("change_window:{id}|relation:{}", rels.join(",")))
    } else {
        None
    };

    let deploy_ref = if let Some(id) = broad_deploy_id {
        Some(format!("deploy_window:{id}"))
    } else if let Some(id) = rel_deploy_id {
        let rels: Vec<String> = rel_deploy_scopes.into_iter().collect();
        (!rels.is_empty()).then(|| format!("deploy_window:{id}|relation:{}", rels.join(",")))
    } else {
        None
    };

    (change_ref, deploy_ref)
}

async fn lookup_active_change_windows(
    pool: &PgPool,
    tenant_id: &str,
    ep: &CorrelatedEpisode,
    resolved_cohort: Option<&str>,
) -> (Option<String>, Option<String>) {
    let mut cohort_candidates: BTreeSet<String> = BTreeSet::new();
    if let Some(c) = resolved_cohort.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = c.to_ascii_lowercase();
        cohort_candidates.insert(lower.clone());
        if let Some(stripped) = lower.strip_prefix("host:") {
            if !stripped.is_empty() {
                cohort_candidates.insert(stripped.to_string());
            }
        }
    }
    if ep.primary_subject_kind.eq_ignore_ascii_case("host") {
        let shape = canonicalize_hostname_shape(&ep.primary_subject).to_ascii_lowercase();
        if !shape.is_empty() && !shape.starts_with("single:") {
            cohort_candidates.insert(shape);
        }
    }
    let cohort_vec: Vec<String> = cohort_candidates.into_iter().collect();

    let entity_candidates = Tier0AssetSnapshot::candidate_values(
        &ep.primary_subject,
        &ep.primary_subject_kind,
        &ep.raw_hostnames,
    );

    let mut relation_candidates: BTreeSet<String> = ep
        .relations
        .iter()
        .map(|r| r.trim().to_ascii_lowercase())
        .filter(|r| !r.is_empty())
        .collect();
    for m in &ep.measurements {
        let rel = m.relation.trim().to_ascii_lowercase();
        if !rel.is_empty() {
            relation_candidates.insert(rel);
        }
        let tok = format_behavior_scope_token(&m.relation, &m.object);
        if !tok.is_empty() {
            relation_candidates.insert(tok);
        }
    }
    let relations_vec: Vec<String> = relation_candidates.into_iter().collect();

    let safe_tenant = pg_safe_str(tenant_id);
    let safe_entities: Vec<String> = pg_safe_strings(&entity_candidates).into_owned();
    let safe_cohorts: Vec<String> = pg_safe_strings(&cohort_vec).into_owned();
    let safe_relations: Vec<String> = pg_safe_strings(&relations_vec).into_owned();

    let rows: Result<
        Vec<(Uuid, String, String, String, DateTime<Utc>, DateTime<Utc>)>,
        sqlx::Error,
    > = sqlx::query_as(ACTIVE_CHANGE_WINDOWS_SQL)
        .bind(safe_tenant.as_ref())
        .bind(ep.first_seen)
        .bind(ep.last_seen)
        .bind(&safe_cohorts)
        .bind(&safe_entities)
        .bind(&safe_relations)
        .bind(SYSTEM_AI_USER_ID)
        .fetch_all(pool)
        .await;

    let rows = match rows {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {
            return (None, None);
        }
        Err(err) => {
            tracing::warn!(error = %err, "baseline_correlator: baseline_change_windows lookup failed (fail closed)");
            return (None, None);
        }
    };

    let parsed: Vec<ActiveChangeWindowRow> = rows
        .into_iter()
        .map(
            |(id, window_kind, scope_kind, scope_value, starts_at, ends_at)| ActiveChangeWindowRow {
                id,
                window_kind,
                scope_kind,
                scope_value,
                starts_at,
                ends_at,
            },
        )
        .collect();
    select_active_change_window_refs(&parsed, ep.first_seen, ep.last_seen)
}

#[cfg(feature = "enterprise")]
async fn lookup_active_agent_suppression(
    pool: &PgPool,
    ep: &CorrelatedEpisode,
    is_tier0: bool,
    behavior_tokens: &[String],
    ep_sources: &[String],
) -> Option<String> {
    if ep.privileged
        || is_tier0
        || ep.measurements.iter().any(is_privileged_or_sensitive_measurement)
        || behavior_tokens.is_empty()
        || ep_sources.is_empty()
    {
        return None;
    }

    let norm_tenant = {
        let t = ep.tenant_id.trim().to_ascii_lowercase();
        if t.is_empty() {
            "default".to_string()
        } else {
            t
        }
    };
    let safe_tenant = pg_safe_str(&norm_tenant);
    let safe_subject = pg_safe_str(&ep.primary_subject);
    let safe_sources: Vec<String> = pg_safe_strings(ep_sources).into_owned();

    let rows: Result<Vec<(Uuid, serde_json::Value)>, sqlx::Error> =
        sqlx::query_as(ACTIVE_AGENT_SUPPRESSION_SQL)
            .bind(safe_tenant.as_ref())
            .bind(safe_subject.as_ref())
            .bind(&safe_sources)
            .fetch_all(pool)
            .await;

    let candidates = match rows {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {
            return None;
        }
        Err(err) => {
            tracing::debug!(error = %err, "baseline_correlator: hunt_suppressions agent lookup failed (fail closed)");
            return None;
        }
    };

    for (supp_id, suppressed_behaviors_json) in candidates {
        let supp_tokens = extract_prior_ruling_tokens(Some(&suppressed_behaviors_json), None);
        let matched = match_prior_ruling_behaviors(behavior_tokens, &supp_tokens, false);
        if !matched.is_empty() {
            if let Err(err) = sqlx::query(
                "UPDATE hunt_suppressions \
                    SET match_count = match_count + 1, \
                        last_matched_at = NOW() \
                  WHERE id = $1 \
                    AND revoked_at IS NULL \
                    AND lapsed_at IS NULL \
                    AND expires_at > NOW()",
            )
            .bind(supp_id)
            .execute(pool)
            .await
            {
                if !is_undefined_table_error(&err) && !is_undefined_column_error(&err) {
                    tracing::debug!(
                        suppression_id = %supp_id,
                        error = %err,
                        "baseline_correlator: failed to increment hunt_suppressions.match_count"
                    );
                }
            }
            return Some(supp_id.to_string());
        }
    }

    None
}

#[cfg(not(feature = "enterprise"))]
async fn lookup_active_agent_suppression(
    _pool: &PgPool,
    _ep: &CorrelatedEpisode,
    _is_tier0: bool,
    _behavior_tokens: &[String],
    _ep_sources: &[String],
) -> Option<String> {
    None
}

async fn search_weak_detection_signals(
    search_service: &nanosiem_core::SearchService,
    enrich_pacer: &CorrelatorEnrichPacer,
    ep: &CorrelatedEpisode,
) -> Vec<serde_json::Value> {
    let raw_host = ep
        .raw_hostnames
        .iter()
        .map(String::as_str)
        .find(|h| !h.trim().is_empty() && !h.trim().eq_ignore_ascii_case(ep.primary_subject.trim()));
    let Some(query) =
        build_weak_signal_fusion_query(&ep.primary_subject_kind, &ep.primary_subject, raw_host)
    else {
        return Vec::new();
    };
    let req = SearchRequest {
        query,
        time_range: TimeRangeInput::new(
            ep.first_seen - Duration::minutes(15),
            ep.last_seen + Duration::minutes(15),
        ),
        limit: Some(WEAK_SIGNAL_FUSION_LIMIT),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: Some("background".to_string()),
        // Leave `dataset: None` so unrestricted correlator search covers BOTH internal
        // nano `class_uid=2004` signals AND external vendor `class_uid=2004` findings!
        dataset: None,
        deep_scan: None,
    };
    match search_for_tenant_paced(
        search_service,
        enrich_pacer,
        StdDuration::from_secs(WEAK_SIGNAL_FUSION_TIMEOUT_SECS),
        &ep.tenant_id,
        req,
    )
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::debug!(
                episode_id = %ep.id,
                error = %err,
                "baseline_correlator: weak-signal 2004 fusion search failed/timed out; continuing"
            );
            Vec::new()
        }
    }
}

pub(crate) struct EpisodeUpsertBindParams<'a> {
    pub id: Uuid,
    pub tenant_id: &'a str,
    pub fingerprint: &'a str,
    pub title: &'a str,
    pub primary_subject: &'a str,
    pub primary_subject_kind: &'a str,
    pub families: &'a [String],
    pub relations: &'a [String],
    pub deviation_count: i32,
    pub max_surprise_bits: f64,
    pub priority_score: f64,
    pub coverage: &'a str,
    pub active_days: i32,
    pub shadow: bool,
    pub privileged: bool,
    pub origin_source_types: &'a [String],
    pub safe_exemplar_uids: &'a [String],
    pub safe_legacy_exemplar_uids: &'a [String],
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub measurements_json: &'a serde_json::Value,
    pub benign_checks_json: &'a serde_json::Value,
    pub baseline_version: i32,
    pub front_door_json: &'a Option<serde_json::Value>,
    pub fused_signals_json: &'a serde_json::Value,
    pub asset_tier: Option<&'a str>,
    pub entity_cohort: Option<&'a str>,
    pub cross_source_json: &'a Option<serde_json::Value>,
    pub persisted_revision: Option<i64>,
}

fn decode_existing_episode_row(
    row: &sqlx::postgres::PgRow,
    tier: EpisodeSchemaTier,
) -> Result<ExistingEpisodeRow, sqlx::Error> {
    let (fused_signals_json, asset_tier, entity_cohort) = match tier {
        EpisodeSchemaTier::Current | EpisodeSchemaTier::Pre444 => (
            row.try_get("fused_signals_json")?,
            row.try_get("asset_tier")?,
            row.try_get("entity_cohort")?,
        ),
        EpisodeSchemaTier::Legacy => (serde_json::Value::Array(Vec::new()), None, None),
    };
    Ok(ExistingEpisodeRow {
        families: row.try_get("families")?,
        relations: row.try_get("relations")?,
        deviation_count: row.try_get("deviation_count")?,
        max_surprise_bits: row.try_get("max_surprise_bits")?,
        priority_score: row.try_get("priority_score")?,
        coverage: row.try_get("coverage")?,
        active_days: row.try_get("active_days")?,
        shadow: row.try_get("shadow")?,
        privileged: row.try_get("privileged")?,
        revision: row.try_get("revision")?,
        status: row.try_get("status")?,
        triaged_at: row.try_get("triaged_at")?,
        origin_source_types: row.try_get("origin_source_types")?,
        exemplar_event_uids: row.try_get("exemplar_event_uids")?,
        first_seen: row.try_get("first_seen")?,
        last_seen: row.try_get("last_seen")?,
        measurements_json: row.try_get("measurements_json")?,
        front_door_attribution_json: row.try_get("front_door_attribution_json")?,
        fused_signals_json,
        asset_tier,
        entity_cohort,
    })
}

async fn try_upsert_episode_tier(
    pool: &PgPool,
    p: &EpisodeUpsertBindParams<'_>,
    tier: EpisodeSchemaTier,
) -> Result<Option<u64>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let select_sql = match tier {
        EpisodeSchemaTier::Current => SELECT_EPISODE_FOR_UPDATE_CURRENT_SQL,
        EpisodeSchemaTier::Pre444 => SELECT_EPISODE_FOR_UPDATE_PRE_444_SQL,
        EpisodeSchemaTier::Legacy => SELECT_EPISODE_FOR_UPDATE_LEGACY_SQL,
    };

    for _attempt in 0..MAX_EPISODE_UPSERT_ATTEMPTS {
        let maybe_row = match sqlx::query(select_sql)
            .bind(p.tenant_id)
            .bind(p.fingerprint)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(row) => row,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };

        if let Some(row) = maybe_row {
            let existing = match decode_existing_episode_row(&row, tier) {
                Ok(existing) => existing,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err);
                }
            };
            let Some(merged) = merge_existing_episode(&existing, p, tier) else {
                tx.commit().await?;
                return Ok(Some(0));
            };

            let update_res = match tier {
                EpisodeSchemaTier::Current => sqlx::query(UPDATE_EPISODE_CURRENT_SQL)
                    .bind(p.tenant_id)
                    .bind(p.fingerprint)
                    .bind(&merged.title)
                    .bind(&merged.families)
                    .bind(&merged.relations)
                    .bind(merged.deviation_count)
                    .bind(merged.max_surprise_bits)
                    .bind(merged.priority_score)
                    .bind(&merged.coverage)
                    .bind(merged.active_days)
                    .bind(merged.shadow)
                    .bind(merged.privileged)
                    .bind(merged.revision)
                    .bind(&merged.status)
                    .bind(merged.triaged_at)
                    .bind(&merged.origin_source_types)
                    .bind(&merged.exemplar_event_uids)
                    .bind(merged.first_seen)
                    .bind(merged.last_seen)
                    .bind(&merged.measurements_json)
                    .bind(&merged.benign_checks_json)
                    .bind(&merged.front_door_attribution_json)
                    .bind(&merged.fused_signals_json)
                    .bind(&merged.asset_tier)
                    .bind(&merged.entity_cohort)
                    .bind(&merged.cross_source_evidence_json)
                    .execute(&mut *tx)
                    .await,
                EpisodeSchemaTier::Pre444 => sqlx::query(UPDATE_EPISODE_PRE_444_SQL)
                    .bind(p.tenant_id)
                    .bind(p.fingerprint)
                    .bind(&merged.title)
                    .bind(&merged.families)
                    .bind(&merged.relations)
                    .bind(merged.deviation_count)
                    .bind(merged.max_surprise_bits)
                    .bind(merged.priority_score)
                    .bind(&merged.coverage)
                    .bind(merged.active_days)
                    .bind(merged.shadow)
                    .bind(merged.privileged)
                    .bind(merged.revision)
                    .bind(&merged.status)
                    .bind(merged.triaged_at)
                    .bind(&merged.origin_source_types)
                    .bind(&merged.exemplar_event_uids)
                    .bind(merged.first_seen)
                    .bind(merged.last_seen)
                    .bind(&merged.measurements_json)
                    .bind(&merged.benign_checks_json)
                    .bind(&merged.front_door_attribution_json)
                    .bind(&merged.fused_signals_json)
                    .bind(&merged.asset_tier)
                    .bind(&merged.entity_cohort)
                    .execute(&mut *tx)
                    .await,
                EpisodeSchemaTier::Legacy => sqlx::query(UPDATE_EPISODE_LEGACY_SQL)
                    .bind(p.tenant_id)
                    .bind(p.fingerprint)
                    .bind(&merged.title)
                    .bind(&merged.families)
                    .bind(&merged.relations)
                    .bind(merged.deviation_count)
                    .bind(merged.max_surprise_bits)
                    .bind(merged.priority_score)
                    .bind(&merged.coverage)
                    .bind(merged.active_days)
                    .bind(merged.shadow)
                    .bind(merged.privileged)
                    .bind(merged.revision)
                    .bind(&merged.status)
                    .bind(merged.triaged_at)
                    .bind(&merged.origin_source_types)
                    .bind(&merged.exemplar_event_uids)
                    .bind(merged.first_seen)
                    .bind(merged.last_seen)
                    .bind(&merged.measurements_json)
                    .bind(&merged.benign_checks_json)
                    .bind(&merged.front_door_attribution_json)
                    .execute(&mut *tx)
                    .await,
            };
            let done = match update_res {
                Ok(done) => done,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err);
                }
            };
            tx.commit().await?;
            return Ok(Some(done.rows_affected()));
        }

        // No row exists yet: race-safe initial `INSERT ... ON CONFLICT DO NOTHING`.
        let prepared = prepare_initial_episode_insert(p, tier);
        let insert_res = match tier {
            EpisodeSchemaTier::Current => sqlx::query(INSERT_EPISODE_CURRENT_SQL)
                .bind(p.id)
                .bind(p.tenant_id)
                .bind(p.fingerprint)
                .bind(p.title)
                .bind(p.primary_subject)
                .bind(p.primary_subject_kind)
                .bind(p.families)
                .bind(p.relations)
                .bind(p.deviation_count)
                .bind(p.max_surprise_bits)
                .bind(p.priority_score)
                .bind(p.coverage)
                .bind(p.active_days)
                .bind(p.shadow)
                .bind(p.privileged)
                .bind(p.origin_source_types)
                .bind(&prepared.exemplar_event_uids)
                .bind(prepared.first_seen)
                .bind(prepared.last_seen)
                .bind(&prepared.measurements_json)
                .bind(p.benign_checks_json)
                .bind(p.baseline_version)
                .bind(p.front_door_json)
                .bind(&prepared.fused_signals_json)
                .bind(p.asset_tier)
                .bind(p.entity_cohort)
                .bind(&prepared.cross_source_evidence_json)
                .execute(&mut *tx)
                .await,
            EpisodeSchemaTier::Pre444 => sqlx::query(INSERT_EPISODE_PRE_444_SQL)
                .bind(p.id)
                .bind(p.tenant_id)
                .bind(p.fingerprint)
                .bind(p.title)
                .bind(p.primary_subject)
                .bind(p.primary_subject_kind)
                .bind(p.families)
                .bind(p.relations)
                .bind(p.deviation_count)
                .bind(p.max_surprise_bits)
                .bind(p.priority_score)
                .bind(p.coverage)
                .bind(p.active_days)
                .bind(p.shadow)
                .bind(p.privileged)
                .bind(p.origin_source_types)
                .bind(&prepared.exemplar_event_uids)
                .bind(prepared.first_seen)
                .bind(prepared.last_seen)
                .bind(&prepared.measurements_json)
                .bind(p.benign_checks_json)
                .bind(p.baseline_version)
                .bind(p.front_door_json)
                .bind(&prepared.fused_signals_json)
                .bind(p.asset_tier)
                .bind(p.entity_cohort)
                .execute(&mut *tx)
                .await,
            EpisodeSchemaTier::Legacy => sqlx::query(INSERT_EPISODE_LEGACY_SQL)
                .bind(p.id)
                .bind(p.tenant_id)
                .bind(p.fingerprint)
                .bind(p.title)
                .bind(p.primary_subject)
                .bind(p.primary_subject_kind)
                .bind(p.families)
                .bind(p.relations)
                .bind(p.deviation_count)
                .bind(p.max_surprise_bits)
                .bind(p.priority_score)
                .bind(p.coverage)
                .bind(p.active_days)
                .bind(p.shadow)
                .bind(p.privileged)
                .bind(p.origin_source_types)
                .bind(&prepared.exemplar_event_uids)
                .bind(prepared.first_seen)
                .bind(prepared.last_seen)
                .bind(&prepared.measurements_json)
                .bind(p.benign_checks_json)
                .bind(p.baseline_version)
                .bind(p.front_door_json)
                .execute(&mut *tx)
                .await,
        };
        let done = match insert_res {
            Ok(done) => done,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        if done.rows_affected() == 1 {
            tx.commit().await?;
            return Ok(Some(1));
        }
        // Concurrent first-inserter committed first: loop to `SELECT ... FOR UPDATE` and merge.
    }

    let _ = tx.rollback().await;
    Ok(None)
}

#[cfg(test)]
pub(crate) async fn execute_episode_upsert_tier(
    pool: &PgPool,
    p: EpisodeUpsertBindParams<'_>,
    tier: EpisodeSchemaTier,
) -> Result<u64, EpisodePersistError> {
    match try_upsert_episode_tier(pool, &p, tier).await {
        Ok(Some(rows)) => Ok(rows),
        Ok(None) => Err(EpisodePersistError {
            class: PersistErrorClass::Transient,
            sqlstate: None,
            message: format!(
                "{}: exhausted {MAX_EPISODE_UPSERT_ATTEMPTS} concurrent insert/lock attempts",
                tier.error_context()
            ),
        }),
        Err(err) => Err(EpisodePersistError::from_sqlx(tier.error_context(), err)),
    }
}

/// Execute the 3-tier N-1 rolling-upgrade episode upsert (`Current` -> `Pre444` -> `Legacy`)
/// using compact transactional `SELECT ... FOR UPDATE` + pure-Rust merge + `INSERT`/`UPDATE`.
///
/// - `Current` (444+): returns `Ok(Some(rows_affected))` (`1` on insert/update, `0` on no-op).
/// - `Pre444` (441..=443) and `Legacy` (pre-441): return `Ok(None)` so `persisted_revision`
///   remains fail-closed until migration 444 lands.
/// - `Current` and `Pre444` persist `fused_signals_json` and use `safe_exemplar_uids`;
///   `Legacy` lacks `fused_signals_json` and uses `safe_legacy_exemplar_uids` (`Fable P1-1`).
pub(crate) async fn execute_episode_upsert_with_fallback(
    pool: &PgPool,
    p: EpisodeUpsertBindParams<'_>,
) -> Result<Option<u64>, EpisodePersistError> {
    match try_upsert_episode_tier(pool, &p, EpisodeSchemaTier::Current).await {
        Ok(Some(rows)) => Ok(Some(rows)),
        Ok(None) => Err(EpisodePersistError {
            class: PersistErrorClass::Transient,
            sqlstate: None,
            message: format!(
                "{}: exhausted {MAX_EPISODE_UPSERT_ATTEMPTS} concurrent insert/lock attempts",
                EpisodeSchemaTier::Current.error_context()
            ),
        }),
        Err(err) if is_undefined_column_error(&err) => {
            match try_upsert_episode_tier(pool, &p, EpisodeSchemaTier::Pre444).await {
                Ok(Some(_)) => Ok(None),
                Ok(None) => Err(EpisodePersistError {
                    class: PersistErrorClass::Transient,
                    sqlstate: None,
                    message: format!(
                        "{}: exhausted {MAX_EPISODE_UPSERT_ATTEMPTS} concurrent insert/lock attempts",
                        EpisodeSchemaTier::Pre444.error_context()
                    ),
                }),
                Err(err2) if is_undefined_column_error(&err2) => {
                    match try_upsert_episode_tier(pool, &p, EpisodeSchemaTier::Legacy).await {
                        Ok(Some(_)) => Ok(None),
                        Ok(None) => Err(EpisodePersistError {
                            class: PersistErrorClass::Transient,
                            sqlstate: None,
                            message: format!(
                                "{}: exhausted {MAX_EPISODE_UPSERT_ATTEMPTS} concurrent insert/lock attempts",
                                EpisodeSchemaTier::Legacy.error_context()
                            ),
                        }),
                        Err(err3) => Err(EpisodePersistError::from_sqlx(
                            EpisodeSchemaTier::Legacy.error_context(),
                            err3,
                        )),
                    }
                }
                Err(err2) => Err(EpisodePersistError::from_sqlx(
                    EpisodeSchemaTier::Pre444.error_context(),
                    err2,
                )),
            }
        }
        Err(err) => Err(EpisodePersistError::from_sqlx(
            EpisodeSchemaTier::Current.error_context(),
            err,
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn persist_episode(
    pool: &PgPool,
    search_service: &nanosiem_core::SearchService,
    risk_rt: &CorrelatorRiskRuntime,
    enrich_pacer: &CorrelatorEnrichPacer,
    ep: &mut CorrelatedEpisode,
    tier0_snap: &Tier0AssetSnapshot,
    now: DateTime<Utc>,
    enrich_searches: bool,
) -> Result<(), EpisodePersistError> {
    let relations: Vec<String> = ep.relations.iter().cloned().collect();
    let behavior_tokens: Vec<String> = if !ep.measurements.is_empty() {
        ep.measurements
            .iter()
            .map(|m| format_behavior_scope_token(&m.relation, &m.object))
            .filter(|t| !t.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    } else {
        relations.clone()
    };

    // 0. Resolve Tier-0 crown-jewel classification & behavioral cohort from cache + subject derivation.
    //    Fail-closed guard: when NO Tier-0 snapshot has ever loaded cleanly, `tier0_guard_active`
    //    blocks automated suppression, peer-rollout closure, and deploy-marker closure while
    //    avoiding false `asset_tier = 'tier0'` stamping or score inflation!
    let asset_tier_opt = tier0_snap.asset_tier_for(
        &ep.tenant_id,
        &ep.primary_subject_kind,
        &ep.primary_subject,
        &ep.raw_hostnames,
    );
    let is_tier0 = ep.tier0_asset || asset_tier_opt == Some("tier0");
    let tier0_guard_active = is_tier0 || !tier0_snap.is_tier0_status_known();
    let effective_asset_tier: Option<&'static str> = if is_tier0 {
        Some("tier0")
    } else {
        asset_tier_opt
    };
    let explicit_cohort_override = tier0_snap
        .cohort_override(
            &ep.tenant_id,
            &ep.primary_subject_kind,
            &ep.primary_subject,
            &ep.raw_hostnames,
        )
        .map(str::to_string);
    let resolved_cohort: Option<String> = explicit_cohort_override
        .clone()
        .or_else(|| ep.entity_cohort.clone())
        .or_else(|| {
            let derived = derive_subject_cohort(&ep.primary_subject, &ep.primary_subject_kind);
            let trimmed = derived.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });
    ep.tier0_asset = is_tier0;
    ep.entity_cohort = resolved_cohort.clone();

    let mut families_set: BTreeSet<String> = ep.families.iter().cloned().collect();
    let mut origin_sources_set: BTreeSet<String> = ep
        .origin_source_types
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut exemplar_uids: Vec<String> = ep.exemplar_event_uids.clone();
    let mut title = ep.title.clone();
    let mut priority_score = ep.priority_score;
    let mut privileged = ep.privileged;
    let mut shadow = ep.shadow;

    apply_tier0_promotion(&mut priority_score, &mut shadow, ep.max_surprise_bits, is_tier0);

    // 0b. Risk -> Baselines: check live entity accumulated non-derived risk (bounded timeout,
    //     fail-open). Hot entities (`score_24h >= 50 || score_7d >= 100` from real detection rules)
    //     receive a bounded priority boost (`+4.0` medium-high, `+8.0` high/critical) and
    //     non-trivial shadow deviations (`max_surprise_bits >= 5.0`) promote out of passive shadow.
    //     Capture pre-boost values so the no-AI Tier-3 risk emission bar below is evaluated on the
    //     episode's own merits and can never self-amplify solely from entity risk boost (P1-1).
    let shadow_before_risk_boost = shadow;
    let entity_risk_context = if enrich_searches {
        if let Some(wait_budget) = enrich_pacer.remaining_search_timeout(StdDuration::from_secs(2)) {
            if let Ok(Ok(_permit)) = tokio::time::timeout(
                wait_budget,
                Arc::clone(&enrich_pacer.semaphore).acquire_owned(),
            )
            .await
            {
                if let Some(exec_timeout) =
                    enrich_pacer.remaining_search_timeout(StdDuration::from_secs(2))
                {
                    lookup_live_entity_risk_context(
                        search_service,
                        pool,
                        &ep.tenant_id,
                        &ep.primary_subject,
                        None,
                        exec_timeout,
                    )
                    .await
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    let applied_risk_priority_boost = if let Some(ref risk_ctx) = entity_risk_context {
        apply_entity_risk_to_baseline_episode(
            risk_ctx,
            &mut priority_score,
            &mut shadow,
            ep.max_surprise_bits,
        )
    } else {
        0.0
    };

    // 1. Human-only prior ruling check (`ruled_by != SYSTEM_AI_USER_ID`, strictly
    //    within last 90 days). Matches ONLY exact `fingerprint` OR exact
    //    `(primary_subject, covered_behaviors)` where every `(relation::object)`
    //    behavior token of the new episode was explicitly covered by the immutable
    //    `ruled_behaviors_json` snapshot taken at ruling time (NEVER bare `relations`!).
    let safe_tenant = pg_safe_str(&ep.tenant_id);
    let safe_fp = pg_safe_str(&ep.fingerprint);
    let safe_subject = pg_safe_str(&ep.primary_subject);
    let ruling_candidates: Vec<(
        String,
        Uuid,
        Option<String>,
        String,
        Option<serde_json::Value>,
        Option<serde_json::Value>,
    )> = match sqlx::query_as(PRIOR_HUMAN_RULING_SQL)
        .bind(safe_tenant.as_ref())
        .bind(safe_fp.as_ref())
        .bind(safe_subject.as_ref())
        .bind(SYSTEM_AI_USER_ID)
        .fetch_all(pool)
        .await
    {
        Ok(rows) => rows,
        Err(err) if is_undefined_column_error(&err) => sqlx::query_as(PRIOR_HUMAN_RULING_LEGACY_SQL)
            .bind(safe_tenant.as_ref())
            .bind(safe_fp.as_ref())
            .bind(safe_subject.as_ref())
            .bind(SYSTEM_AI_USER_ID)
            .fetch_all(pool)
            .await
            .map_err(|e| EpisodePersistError::from_sqlx("query baseline_episode_rulings (legacy)", e))?,
        Err(err) => return Err(EpisodePersistError::from_sqlx("query baseline_episode_rulings", err)),
    };

    let mut prior_human_ruling: Option<(String, Uuid, Option<String>)> = None;
    let mut prior_ruling_matched_behaviors: Vec<String> = Vec::new();
    for (verdict, ruling_id, reason, r_fingerprint, ruled_behaviors_val, prev_measurements_val) in
        ruling_candidates
    {
        let prev_tokens =
            extract_prior_ruling_tokens(ruled_behaviors_val.as_ref(), prev_measurements_val.as_ref());
        let exact_fp = r_fingerprint == ep.fingerprint;
        let matched = match_prior_ruling_behaviors(&behavior_tokens, &prev_tokens, exact_fp);
        if !matched.is_empty() {
            prior_human_ruling = Some((verdict, ruling_id, reason));
            prior_ruling_matched_behaviors = matched;
            break;
        }
    }

    // 2. Active scheduled change / deploy windows (migration 441, N-1 safe on pre-441 DBs).
    let (active_analyst_window_ref, deploy_marker_ref) =
        lookup_active_change_windows(pool, &ep.tenant_id, ep, resolved_cohort.as_deref()).await;

    // 2b. Unified AI-authored suppression lookup in `hunt_suppressions` (enterprise-only,
    //     fail-closed on tenant, provenance, non-privileged, non-Tier-0/unknown-Tier-0, and exact behaviors).
    let base_ep_sources: Vec<String> = origin_sources_set.iter().cloned().collect();
    let active_agent_suppression_ref = lookup_active_agent_suppression(
        pool,
        ep,
        tier0_guard_active,
        &behavior_tokens,
        &base_ep_sources,
    )
    .await;

    // 3. Cohort-scoped multi-day tenured peer rollout check (>= 3 tenured peers with
    //    active_days >= 14 across >= 2 distinct prior days strictly before `ep.first_seen`).
    //    Skipped on Tier-0 crown jewels or when Tier-0 cache status is unknown (fail closed!).
    // Strictly scopes `verified_behaviors` ONLY to the exact non-privileged,
    // non-lateral `(relation::object)` pairs queried and confirmed.
    let (tenured_peer_rollout_count, tenured_peer_rollout_verified_behaviors) =
        if enrich_searches && enrich_pacer.has_budget() && !shadow && !tier0_guard_active {
            check_tenured_peer_rollout(
                search_service,
                enrich_pacer,
                ep,
                explicit_cohort_override
                    .as_deref()
                    .or(ep.entity_cohort.as_deref()),
                tier0_snap,
                now,
            )
            .await
        } else {
            (None, Vec::new())
        };

    let check_inputs = BenignCheckInputs {
        episode_subject: ep.primary_subject.clone(),
        resource_scope: format!("tenant:{}/subject:{}", ep.tenant_id, ep.primary_subject),
        first_seen: ep.first_seen,
        last_seen: ep.last_seen,
        coverage: ep.coverage.clone(),
        active_days: u32::try_from(ep.active_days.max(0)).unwrap_or(0),
        relations: behavior_tokens,
        prior_human_ruling,
        tenured_peer_rollout_count,
        tenured_peer_rollout_verified_behaviors,
        active_analyst_window_ref,
        deploy_marker_ref,
        checked_at: now,
        is_tier0_asset: tier0_guard_active,
        active_agent_suppression_ref,
    };
    let (ui_checks, _) = evaluate_server_benign_checks_for_measurements(
        &check_inputs,
        &ep.measurements,
        Some(&prior_ruling_matched_behaviors),
    );

    // 4. Hard-mode Web-to-EDR process-tree breach chain & reverse front-door attribution
    //    for eligible host process/network episodes (works with zero LB logs, zero trace IDs, zero CMDB!).
    let (front_door_attr, front_door_observed_sources) =
        if enrich_searches && enrich_pacer.has_budget() {
            match evaluate_web_edr_front_door(pool, search_service, enrich_pacer, ep).await {
                Some((attr, sources)) => (Some(attr), sources),
                None => (None, BTreeSet::new()),
            }
        } else {
            (None, BTreeSet::new())
        };

    if let Some(ref attr) = front_door_attr {
        // Append the actual source types of any attributed WAF/LB/EDR rows into
        // `origin_source_types` so source-scoped RBAC never leaks denied-source
        // vhost/process info!
        for src in attr
            .trigger_sources
            .iter()
            .chain(front_door_observed_sources.iter())
        {
            let norm = src.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                origin_sources_set.insert(norm);
            }
        }
        if attr.status == FrontDoorStatus::Attributed {
            families_set.insert("web_api".to_string());
            privileged = true;
            shadow = false;
            priority_score = priority_score.max(46.0);
            for uid in &attr.trigger_event_uids {
                if exemplar_uids.len() >= 32 {
                    break;
                }
                if !uid.is_empty() && !exemplar_uids.contains(uid) {
                    exemplar_uids.push(uid.clone());
                }
            }
            if let (Some(vh), Some(rt)) = (attr.vhost.as_deref(), attr.route.as_deref()) {
                let kind_label = if attr
                    .process_chain
                    .iter()
                    .any(|s| s.process.starts_with("dns_callback:") || s.process.starts_with("ssrf_egress:"))
                {
                    "Web-to-Host SSRF/OOB"
                } else {
                    "Web-to-EDR RCE"
                };
                title = format!("{kind_label} on {} <- {}{}", ep.primary_subject, vh, rt)
                    .chars()
                    .take(240)
                    .collect();
            }
        }
    }

    // 5. Weak-signal fusion with low-severity detections (`class_uid = 2004`, `severity_id <= 3`).
    //    Does NOT mutate `origin_sources_set`: each `FusedRuleSignal` retains its own `source_type`
    //    and complete `contributing_sources` so API & triage layers filter fused signals per-viewer
    //    against `denied_sources` without hiding the baseline episode itself from restricted analysts!
    //    Snapshot pre-fusion baseline exemplar UIDs so the pre-441 legacy fallback NEVER writes
    //    fused exemplar UIDs without their corresponding `fused_signals_json` provenance (`Fable P0-2`).
    let pre_fusion_exemplar_uids = exemplar_uids.clone();
    let fused_signals = if enrich_searches && enrich_pacer.has_budget() {
        let finding_rows = search_weak_detection_signals(search_service, enrich_pacer, ep).await;
        fuse_weak_detection_signals(
            &finding_rows,
            &ep.fused_signals,
            &mut families_set,
            &mut exemplar_uids,
            &mut priority_score,
            &mut shadow,
            ep.max_surprise_bits,
        )
    } else {
        ep.fused_signals.clone()
    };
    ep.fused_signals = fused_signals.clone();
    ep.shadow = shadow;

    let families_vec: Vec<String> = families_set.into_iter().collect();
    let families: Vec<String> = pg_safe_strings(&families_vec).into_owned();
    let safe_relations: Vec<String> = pg_safe_strings(&relations).into_owned();
    let origin_sources_vec: Vec<String> = origin_sources_set.into_iter().collect();
    let origin_source_types: Vec<String> = pg_safe_strings(&origin_sources_vec).into_owned();
    let front_door_uids: &[String] = front_door_attr
        .as_ref()
        .map(|a| a.trigger_event_uids.as_slice())
        .unwrap_or(&[]);
    let reconciled_exemplars = reconcile_positive_exemplar_uids(
        &exemplar_uids,
        &ep.measurements,
        front_door_uids,
        &fused_signals,
    );
    ep.exemplar_event_uids = reconciled_exemplars.clone();
    let safe_exemplar_uids: Vec<String> = pg_safe_strings(&reconciled_exemplars).into_owned();
    let legacy_non_fused_uids = reconcile_positive_exemplar_uids(
        &exclude_fused_exemplar_uids(&pre_fusion_exemplar_uids, &fused_signals),
        &ep.measurements,
        front_door_uids,
        &[],
    );
    let safe_legacy_exemplar_uids: Vec<String> =
        pg_safe_strings(&legacy_non_fused_uids).into_owned();
    let safe_title = pg_safe_str(&title);
    let safe_subject_kind = pg_safe_str(&ep.primary_subject_kind);
    let safe_coverage = pg_safe_str(&ep.coverage);
    let raw_measurements_json = serde_json::to_value(&ep.measurements)
        .map_err(|e| EpisodePersistError::serialization("serialize episode measurements", e))?;
    let measurements_json = pg_safe_json(&raw_measurements_json).into_owned();
    let raw_benign_checks_json = serde_json::to_value(&ui_checks)
        .map_err(|e| EpisodePersistError::serialization("serialize benign checks", e))?;
    let benign_checks_json = pg_safe_json(&raw_benign_checks_json).into_owned();
    let front_door_json: Option<serde_json::Value> = front_door_attr
        .as_ref()
        .map(|a| {
            serde_json::to_value(a)
                .map(|val| pg_safe_json(&val).into_owned())
                .map_err(|e| {
                    EpisodePersistError::serialization("serialize front door attribution", e)
                })
        })
        .transpose()?;
    let raw_fused_signals_json = serde_json::to_value(&fused_signals)
        .map_err(|e| EpisodePersistError::serialization("serialize fused signals", e))?;
    let fused_signals_json = pg_safe_json(&raw_fused_signals_json).into_owned();
    let safe_asset_tier: Option<String> =
        effective_asset_tier.map(|t| pg_safe_str(t).into_owned());
    let safe_entity_cohort: Option<String> = resolved_cohort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|c| pg_safe_str(c).into_owned());

    // Build the authoritative cross-source correlation decision (including explicit routine
    // plane-pair suppression `evidence: None`) to persist ATOMICALLY inside the episode upsert
    // stamped with `episodeRevision = revision` (`P1-13`).
    let cross_source_json: Option<serde_json::Value> = if ep.cross_source_evaluated {
        let decision = PersistedCrossSourceDecision {
            evaluated: true,
            episode_revision: None,
            evidence: ep.cross_source_evidence.clone(),
        };
        let raw_cs = serde_json::to_value(&decision)
            .map_err(|e| EpisodePersistError::serialization("serialize cross-source decision", e))?;
        Some(pg_safe_json(&raw_cs).into_owned())
    } else {
        None
    };

    // Persist ONLY compact measurement stats + exemplar UID refs + structured attribution +
    // atomic revision-stamped cross-source decision (ZERO raw event bodies, NUL-byte sanitized
    // for Postgres UTF-8 safety, 2-tier N-1 fallback: pre-444 -> pre-441!).
    let upsert_rows_affected = execute_episode_upsert_with_fallback(
        pool,
        EpisodeUpsertBindParams {
            id: ep.id,
            tenant_id: safe_tenant.as_ref(),
            fingerprint: safe_fp.as_ref(),
            title: safe_title.as_ref(),
            primary_subject: safe_subject.as_ref(),
            primary_subject_kind: safe_subject_kind.as_ref(),
            families: &families,
            relations: &safe_relations,
            deviation_count: ep.deviation_count,
            max_surprise_bits: ep.max_surprise_bits,
            priority_score,
            coverage: safe_coverage.as_ref(),
            active_days: ep.active_days,
            shadow,
            privileged,
            origin_source_types: &origin_source_types,
            safe_exemplar_uids: &safe_exemplar_uids,
            safe_legacy_exemplar_uids: &safe_legacy_exemplar_uids,
            first_seen: ep.first_seen,
            last_seen: ep.last_seen,
            measurements_json: &measurements_json,
            benign_checks_json: &benign_checks_json,
            baseline_version: ep.baseline_version,
            front_door_json: &front_door_json,
            fused_signals_json: &fused_signals_json,
            asset_tier: safe_asset_tier.as_deref(),
            entity_cohort: safe_entity_cohort.as_deref(),
            cross_source_json: &cross_source_json,
            persisted_revision: ep.persisted_revision,
        },
    )
    .await?;

    // Resolve the authoritative stored episode row (handles ON CONFLICT fingerprint merges) and
    // advance `ep.persisted_revision` ONLY on confirmed uncontested linear progression so any
    // concurrent writer forces subsequent ticks to stay fail-closed (`P1-13`).
    let stored_row: Option<(Uuid, String, Option<i64>)> = match sqlx::query_as::<_, (Uuid, String, i64)>(
        "SELECT id, status, COALESCE(revision, 1) FROM baseline_episodes WHERE tenant_id = $1 AND fingerprint = $2",
    )
    .bind(safe_tenant.as_ref())
    .bind(safe_fp.as_ref())
    .fetch_optional(pool)
    .await
    {
        Ok(opt) => opt.map(|(id, st, rev)| (id, st, Some(rev))),
        Err(e) if is_undefined_column_error(&e) => sqlx::query_as::<_, (Uuid, String)>(
            "SELECT id, status FROM baseline_episodes WHERE tenant_id = $1 AND fingerprint = $2",
        )
        .bind(safe_tenant.as_ref())
        .bind(safe_fp.as_ref())
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .map(|(id, st)| (id, st, None)),
        Err(_) => None,
    };
    let (stored_ep_id, stored_status, stored_rev) =
        stored_row.unwrap_or((ep.id, "open".to_string(), None));
    ep.persisted_revision = match (ep.persisted_revision, upsert_rows_affected, stored_rev) {
        (None, Some(1), Some(1)) => Some(1),
        (Some(prev), Some(1), Some(cur)) if cur == prev + 1 => Some(cur),
        (Some(prev), Some(0), Some(cur)) if cur == prev => Some(cur),
        _ => None,
    };

    // Persist compact live `entity_risk_context` AND `sequence_signal_explanations`
    // (`NAN-6168`) in ONE combined non-destructive `triage_packet_json` patch, logging
    // any write error explicitly (never silently discarding!).
    let mut packet_patch = serde_json::Map::new();
    if let Some(ref risk_ctx) = entity_risk_context {
        if let Ok(risk_val) = serde_json::to_value(risk_ctx) {
            packet_patch.insert(
                "entity_risk_context".to_string(),
                pg_safe_json(&risk_val).into_owned(),
            );
        }
    }
    let seq_explanations =
        nanosiem_behavior::collect_episode_sequence_explanations(&ep.measurements);
    if !seq_explanations.is_empty() {
        if let Ok(seq_val) = serde_json::to_value(&seq_explanations) {
            packet_patch.insert(
                "sequence_signal_explanations".to_string(),
                pg_safe_json(&seq_val).into_owned(),
            );
        }
    }
    if !packet_patch.is_empty() {
        let patch_json = serde_json::Value::Object(packet_patch);
        if let Err(err) = sqlx::query(
            "UPDATE baseline_episodes \
                SET triage_packet_json = COALESCE(triage_packet_json, '{}'::jsonb) || $2::jsonb, \
                    updated_at = NOW() \
              WHERE id = $1",
        )
        .bind(stored_ep_id)
        .bind(&patch_json)
        .execute(pool)
        .await
        {
            tracing::warn!(
                episode_id = %stored_ep_id,
                error = %err,
                "failed to merge entity_risk_context/sequence_signal_explanations into triage_packet_json"
            );
        }
    }

    // Baselines -> Risk (open-core / no-AI fallback): when AI triage is inactive,
    // emit a bounded (`20..=35`) idempotent `2004` risk finding (via durable
    // `risk_signal_outbox`) ONLY for episodes that cross the correlator escalation
    // bar on their own merits (excluding risk-boost shadow un-shadowing and
    // risk-boost priority points so entity risk can never self-amplify, P1-1).
    let has_confirmed_benign = ui_checks
        .iter()
        .any(|c| c.outcome.eq_ignore_ascii_case("confirmed"));
    let own_merit_shadow = shadow || (shadow_before_risk_boost && applied_risk_priority_boost > 0.0 && !privileged && fused_signals.is_empty());
    let own_merit_priority = (priority_score - applied_risk_priority_boost).max(0.0);
    if !risk_rt.ai_triage_active
        && !own_merit_shadow
        && !has_confirmed_benign
        && stored_status != "dismissed"
    {
        let score_input = BaselineEpisodeRiskInput {
            shadow: own_merit_shadow,
            status: &stored_status,
            triage_verdict: None,
            human_verdict: None,
            priority_score: own_merit_priority,
            privileged,
            max_surprise_bits: ep.max_surprise_bits,
            distinct_families: families.len(),
            correlator_escalated: true,
        };
        if let Some(spec) = build_baseline_risk_signal_spec(
            stored_ep_id,
            Some(safe_tenant.as_ref()),
            safe_subject.as_ref(),
            safe_subject_kind.as_ref(),
            safe_title.as_ref(),
            &safe_relations,
            &families,
            &origin_source_types,
            ep.deviation_count,
            ep.last_seen,
            &score_input,
        ) {
            if let Err(err) = crate::state::risk_signals::emit_baseline_episode_risk_idempotent(
                pool,
                &risk_rt.dual_pool,
                risk_rt.has_nano_ocsf,
                spec,
            )
            .await
            {
                tracing::warn!(
                    episode_id = %stored_ep_id,
                    subject = %ep.primary_subject,
                    error = %err,
                    "baseline_correlator: failed emitting open-core/no-AI baseline risk finding"
                );
            }
        }
    }

    Ok(())
}

fn json_str_at<'a>(row: &'a serde_json::Value, dot_key: &str, path: &[&str]) -> String {
    if let Some(s) = row.get(dot_key).and_then(|v| v.as_str()) {
        if !s.trim().is_empty() {
            return s.to_string();
        }
    }
    let mut cur = Some(row);
    for seg in path {
        cur = cur.and_then(|v| v.get(*seg));
    }
    cur.and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_default()
}

fn json_i64_at(row: &serde_json::Value, dot_key: &str, path: &[&str]) -> Option<i64> {
    if let Some(v) = row.get(dot_key) {
        if let Some(n) = v.as_i64() {
            return Some(n);
        }
        if let Some(u) = v.as_u64() {
            return i64::try_from(u).ok();
        }
        if let Some(s) = v.as_str() {
            if let Ok(n) = s.trim().parse::<i64>() {
                return Some(n);
            }
        }
    }
    let mut cur = Some(row);
    for seg in path {
        cur = cur.and_then(|v| v.get(*seg));
    }
    cur.and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })
}

fn extract_event_time_ms(row: &serde_json::Value) -> Option<i64> {
    if let Some(ms) = json_i64_at(row, "time", &["time"]) {
        if ms > 1_000_000_000_000 {
            return Some(ms);
        }
        if ms > 1_000_000_000 {
            return Some(ms * 1_000);
        }
    }
    for key in ["timestamp", "@timestamp", "time"] {
        if let Some(s) = row.get(key).and_then(|v| v.as_str()) {
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
                return Some(dt.timestamp_millis());
            }
        }
    }
    None
}

/// Extract the authoritative spool ingest arrival timestamp from a `dataset="deviations"`
/// search row (populated via `| eval _correlator_ingest_ms=ingest_time_ms`, or raw
/// `ingest_time_ms` / `_ingest_time_ms` / `metadata.logged_time`).
pub(crate) fn extract_row_ingest_time(row: &serde_json::Value) -> Option<DateTime<Utc>> {
    for (dot_key, path) in [
        ("_correlator_ingest_ms", &["_correlator_ingest_ms"][..]),
        ("ingest_time_ms", &["ingest_time_ms"][..]),
        ("_ingest_time_ms", &["_ingest_time_ms"][..]),
        ("metadata.logged_time", &["metadata", "logged_time"][..]),
    ] {
        if let Some(raw) = json_i64_at(row, dot_key, path) {
            let ms = if raw > 1_000_000_000_000 {
                raw
            } else if raw > 1_000_000_000 {
                raw * 1_000
            } else {
                continue;
            };
            if let Some(dt) = Utc.timestamp_millis_opt(ms).single() {
                return Some(dt);
            }
        }
        let s = json_str_at(row, dot_key, path);
        if !s.trim().is_empty() {
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s.trim()) {
                return Some(dt.with_timezone(&Utc));
            }
        }
    }
    None
}

/// Parse a `dataset="deviations"` search row and stamp its real spool `ingest_time`
/// (falling back to `event_time` only if absent — NEVER stamping `Utc::now()`).
pub(crate) fn parse_deviation_row_with_ingest_time(
    row: &serde_json::Value,
    default_tenant: &str,
) -> Option<DeviationInput> {
    let mut dev = DeviationInput::from_search_row(row, default_tenant)?;
    dev.ingest_time = extract_row_ingest_time(row).unwrap_or(dev.event_time);
    Some(dev)
}

/// Defense-in-depth row tenant check: returns `false` if a search result row explicitly carries
/// a tenant identifier belonging to a different tenant.
pub(crate) fn row_matches_tenant(row: &serde_json::Value, expected_tenant: &str) -> bool {
    let expected = expected_tenant.trim().to_ascii_lowercase();
    if expected.is_empty() {
        return true;
    }
    let row_tenant = row
        .get("deviation.tenant_id")
        .or_else(|| row.get("deviation").and_then(|d| d.get("tenant_id")))
        .or_else(|| row.get("_tenant_id"))
        .or_else(|| row.get("tenant_id"))
        .or_else(|| row.get("metadata.tenant_uid"))
        .or_else(|| row.get("metadata").and_then(|m| m.get("tenant_uid")))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    row_tenant.is_none_or(|t| t == expected)
}

/// Execute an internal correlator enrichment search strictly scoped to `tenant_id` via the
/// task-local tenant boundary (`with_gdpr_tenant` -> `NanoOcsfBackend::for_tenant`) plus a
/// defense-in-depth row post-filter so multi-tenant deployments never cross-read another
/// tenant's logs or deviations.
async fn search_for_tenant(
    search_service: &nanosiem_core::SearchService,
    tenant_id: &str,
    req: SearchRequest,
) -> Result<Vec<serde_json::Value>, String> {
    let norm_tenant = {
        let t = tenant_id.trim().to_ascii_lowercase();
        if t.is_empty() {
            nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id()
                .trim()
                .to_ascii_lowercase()
        } else {
            t
        }
    };
    let resp = with_gdpr_tenant(norm_tenant.clone(), async move {
        search_service.search(req, &ScopeSet::unrestricted()).await
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(resp
        .results
        .into_iter()
        .filter(|row| row_matches_tenant(row, &norm_tenant))
        .collect())
}

/// Paced, bounded-timeout wrapper around [`search_for_tenant`] for optional episode
/// enrichment queries (`check_tenured_peer_rollout`, `evaluate_web_edr_front_door`,
/// `search_weak_detection_signals`) so correlator enrichments stay strictly within
/// `correlator_enrich_concurrency_for(bg_cap)` concurrent Background slots and the
/// per-tick enrichment wall-clock budget (`NAN-6196`).
async fn search_for_tenant_paced(
    search_service: &nanosiem_core::SearchService,
    enrich_pacer: &CorrelatorEnrichPacer,
    per_search_timeout: StdDuration,
    tenant_id: &str,
    req: SearchRequest,
) -> Result<Vec<serde_json::Value>, String> {
    let Some(wait_budget) = enrich_pacer.remaining_search_timeout(per_search_timeout) else {
        return Err("correlator tick enrichment budget exhausted".to_string());
    };
    let _permit = match tokio::time::timeout(
        wait_budget,
        Arc::clone(&enrich_pacer.semaphore).acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(_)) => return Err("correlator enrichment semaphore closed".to_string()),
        Err(_) => return Err("correlator enrichment semaphore wait timed out".to_string()),
    };
    let Some(exec_timeout) = enrich_pacer.remaining_search_timeout(per_search_timeout) else {
        return Err("correlator tick enrichment budget exhausted".to_string());
    };
    match tokio::time::timeout(exec_timeout, search_for_tenant(search_service, tenant_id, req))
        .await
    {
        Ok(res) => res,
        Err(_) => Err(format!(
            "correlator enrichment search timed out after {}ms",
            exec_timeout.as_millis()
        )),
    }
}

/// Derive `(is_novel_domain, fleet_prevalence_hosts)` for an OCSF 4003 DNS query row from
/// real episode deviation measurements and/or OCSF prevalence fields (NEVER hard-coding
/// novelty = `true` / prevalence = `Some(1)` on routine corporate DNS traffic!).
pub(crate) fn derive_dns_novelty_and_prevalence(
    query_hostname: &str,
    row: &serde_json::Value,
    measurements: &[BaselineMeasurementRecord],
) -> (bool, Option<u32>) {
    let q = query_hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let row_prev = json_i64_at(row, "prevalence_domain", &["prevalence_domain"])
        .or_else(|| {
            json_i64_at(
                row,
                "unmapped.prevalence_domain",
                &["unmapped", "prevalence_domain"],
            )
        })
        .or_else(|| {
            json_i64_at(
                row,
                "unmapped.fleet_prevalence_hosts",
                &["unmapped", "fleet_prevalence_hosts"],
            )
        })
        .and_then(|v| u32::try_from(v).ok());

    let mut matched_measurement: Option<&BaselineMeasurementRecord> = None;
    if !q.is_empty() {
        for m in measurements {
            let rel = m.relation.trim().to_ascii_lowercase();
            if !(rel.starts_with("dns.") || rel.starts_with("network.")) {
                continue;
            }
            let obj = m.object.trim().trim_end_matches('.').to_ascii_lowercase();
            if obj.is_empty() {
                continue;
            }
            let domain_match = q == obj
                || (obj.contains('.') && q.ends_with(&format!(".{obj}")))
                || (q.contains('.') && obj.ends_with(&format!(".{q}")));
            if domain_match {
                matched_measurement = Some(m);
                break;
            }
        }
    }

    if let Some(m) = matched_measurement {
        let inferred_prev = row_prev.or_else(|| {
            if m.peer_expected > 0.0 {
                Some(m.peer_expected.round().clamp(1.0, u32::MAX as f64) as u32)
            } else if m.surprise_bits >= 6.0 {
                Some(1)
            } else {
                None
            }
        });
        return (true, inferred_prev);
    }

    if let Some(prev) = row_prev {
        return (prev <= 1, Some(prev));
    }

    (false, None)
}

/// Derive `is_novel` for an OCSF 4001 outbound network row from real episode network
/// deviation measurements and/or OCSF destination prevalence fields (NEVER hard-coding
/// `is_novel = true` on habitual corporate connections!).
pub(crate) fn derive_outbound_net_novelty(
    dst_ip: &str,
    dst_port: u16,
    row: &serde_json::Value,
    measurements: &[BaselineMeasurementRecord],
) -> bool {
    let ip = dst_ip.trim().to_ascii_lowercase();
    if ip.is_empty() {
        return false;
    }
    let ip_port = if dst_port > 0 {
        format!("{ip}:{dst_port}")
    } else {
        ip.clone()
    };
    for m in measurements {
        let rel = m.relation.trim().to_ascii_lowercase();
        if !rel.starts_with("network.") {
            continue;
        }
        let obj = m.object.trim().to_ascii_lowercase();
        if obj.is_empty() {
            continue;
        }
        if obj == ip
            || obj == ip_port
            || obj.ends_with(&format!(":{ip}"))
            || obj.ends_with(&format!(":{ip_port}"))
            || obj.starts_with(&format!("{ip}:"))
            || obj.contains(&format!(":{ip}:"))
        {
            return true;
        }
    }
    json_i64_at(row, "prevalence_dst_ip", &["prevalence_dst_ip"])
        .or_else(|| {
            json_i64_at(
                row,
                "unmapped.prevalence_dst_ip",
                &["unmapped", "prevalence_dst_ip"],
            )
        })
        .is_some_and(|v| v >= 0 && v <= 1)
}

fn build_background_logs_search_request(
    query: String,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: usize,
) -> SearchRequest {
    SearchRequest {
        query,
        time_range: TimeRangeInput::new(start, end),
        limit: Some(limit),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: Some("background".to_string()),
        dataset: Some("logs".to_string()),
        deep_scan: None,
    }
}

/// Query `nano-spool` `/internal/baseline/routes` for up to 8 distinct vhosts
/// observed in the web window so `WebFrontDoorEvent.route_admitted` reflects the
/// true ledger admission state (never blindly defaulting admitted routes like
/// `POST /login` to `false`!).
async fn fetch_admitted_routes_for_vhosts(
    pool: &PgPool,
    tenant: &str,
    vhosts: &BTreeSet<String>,
) -> std::collections::HashSet<(String, String)> {
    let mut admitted = std::collections::HashSet::new();
    if vhosts.is_empty() {
        return admitted;
    }
    let endpoints =
        crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(pool).await;
    let Some(base) = endpoints.first() else {
        return admitted;
    };
    let Ok(client) = crate::handlers::parsers_forge::nanostore_client_builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
    else {
        return admitted;
    };
    let token = crate::handlers::parsers_forge::resolve_internal_control_token();

    for vhost in vhosts.iter().take(8) {
        let Ok(mut url) = reqwest::Url::parse(&format!(
            "{}/internal/baseline/routes",
            base.trim_end_matches('/')
        )) else {
            continue;
        };
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("tenant", tenant);
            qp.append_pair("host", vhost);
        }
        let mut req = client.get(url);
        if let Some(ref tok) = token {
            req = req.header(
                crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER,
                tok,
            );
        }
        let Ok(resp) = req.send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.json::<serde_json::Value>().await else {
            continue;
        };
        if let Some(routes) = body.get("routes").and_then(|v| v.as_array()) {
            for r in routes {
                if r.get("admitted").and_then(|v| v.as_bool()) == Some(true) {
                    if let Some(tmpl) = r.get("route_template").and_then(|v| v.as_str()) {
                        let t_norm = tmpl.trim().to_ascii_lowercase();
                        if !t_norm.is_empty() {
                            admitted.insert((vhost.clone(), t_norm));
                        }
                    }
                }
            }
        }
    }
    admitted
}

fn extract_row_source_type(row: &serde_json::Value) -> Option<String> {
    for (dot_key, path) in [
        ("metadata.log_source", &["metadata", "log_source"][..]),
        ("_source_type", &["_source_type"][..]),
        ("source_type", &["source_type"][..]),
    ] {
        let s = json_str_at(row, dot_key, path);
        let norm = s.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            return Some(norm);
        }
    }
    None
}

async fn evaluate_web_edr_front_door(
    pool: &PgPool,
    search_service: &nanosiem_core::SearchService,
    enrich_pacer: &CorrelatorEnrichPacer,
    ep: &CorrelatedEpisode,
) -> Option<(FrontDoorAttribution, BTreeSet<String>)> {
    let is_host_proc_or_net = (ep.families.contains("process")
        || ep.families.contains("network")
        || ep.families.contains("file")
        || ep.families.contains("registry"))
        && ep.primary_subject_kind.eq_ignore_ascii_case("host");
    if !is_host_proc_or_net {
        return None;
    }
    let host = ep.primary_subject.trim();
    let raw_host = ep
        .raw_hostnames
        .iter()
        .map(String::as_str)
        .find(|h| !h.trim().is_empty() && !h.trim().eq_ignore_ascii_case(host));
    let proc_query = build_host_class_query_with_raw(1007, host, raw_host, 200)?;
    let proc_start = ep.first_seen - Duration::minutes(2);
    let proc_end = ep.last_seen + Duration::seconds(30);
    let mut observed_sources: BTreeSet<String> = BTreeSet::new();
    let search_timeout = StdDuration::from_secs(CORRELATOR_ENRICH_SEARCH_TIMEOUT_SECS);

    // 1. Fetch bounded recent OCSF 1007 process events for this host from nano/spool (tenant-scoped!).
    let proc_req = build_background_logs_search_request(proc_query, proc_start, proc_end, 200);
    let proc_rows = search_for_tenant_paced(
        search_service,
        enrich_pacer,
        search_timeout,
        &ep.tenant_id,
        proc_req,
    )
    .await
    .unwrap_or_default();

    // Determine per-relation novelty from the ledger measurements so habitual legacy
    // web commands (e.g. `w3wp.exe -> cmd.exe /c pdfgen.bat`) stay `is_novel_cmd = false`
    // even when an attacker runs `w3wp.exe -> cmd.exe /c whoami` on the same worker!
    let mut novel_pairs: BTreeSet<String> = BTreeSet::new();
    let mut novel_procs: BTreeSet<String> = BTreeSet::new();
    let mut novel_cmd_skeletons: BTreeSet<String> = BTreeSet::new();
    let mut has_any_proc_measurement = false;
    for m in &ep.measurements {
        let obj = m.object.trim().to_ascii_lowercase();
        if obj.is_empty() {
            continue;
        }
        match m.relation.trim() {
            "process.host_parent_child" => {
                has_any_proc_measurement = true;
                novel_pairs.insert(obj);
            }
            "process.host_process" | "process.user_process" => {
                has_any_proc_measurement = true;
                novel_procs.insert(obj);
            }
            "process.host_cmdline_skeleton" => {
                has_any_proc_measurement = true;
                novel_cmd_skeletons.insert(obj);
            }
            _ => {}
        }
    }

    let mut edr_events: Vec<EdrProcessEvent> = Vec::with_capacity(proc_rows.len());
    for (idx, row) in proc_rows.iter().enumerate() {
        let ts_ms = match extract_event_time_ms(row) {
            Some(t) => t,
            None => continue,
        };
        let pname = json_str_at(row, "process.name", &["process", "name"]);
        if pname.is_empty() {
            continue;
        }
        if let Some(src) = extract_row_source_type(row) {
            observed_sources.insert(src);
        }
        let parent_name = json_str_at(
            row,
            "process.parent_process.name",
            &["process", "parent_process", "name"],
        );
        let parent_cmd_line = json_str_at(
            row,
            "process.parent_process.cmd_line",
            &["process", "parent_process", "cmd_line"],
        );
        let cmd = json_str_at(row, "process.cmd_line", &["process", "cmd_line"]);
        let user = {
            let u = json_str_at(row, "actor.user.name", &["actor", "user", "name"]);
            if u.is_empty() {
                json_str_at(row, "user.name", &["user", "name"])
            } else {
                u
            }
        };
        let pid = json_i64_at(row, "process.pid", &["process", "pid"])
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or((10_000 + idx) as u32);
        let ppid = json_i64_at(
            row,
            "process.parent_process.pid",
            &["process", "parent_process", "pid"],
        )
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
        let uid = json_str_at(row, "metadata.uid", &["metadata", "uid"]);

        let pname_l = pname.to_ascii_lowercase();
        let parent_l = parent_name.to_ascii_lowercase();
        let pair_tok = format!("{parent_l}->{pname_l}");
        let cmd_skel = nanosiem_behavior::canon::skeletonize_cmdline(&cmd).to_ascii_lowercase();

        let (is_novel_pair, is_novel_cmd) = if !has_any_proc_measurement {
            (true, true)
        } else {
            let pair_hit = novel_pairs.contains(&pair_tok) || novel_procs.contains(&pname_l);
            let cmd_hit = !cmd_skel.is_empty() && novel_cmd_skeletons.contains(&cmd_skel);
            (pair_hit, cmd_hit)
        };

        edr_events.push(EdrProcessEvent {
            event_uid: uid,
            event_time_ms: ts_ms,
            host: host.to_string(),
            pid,
            ppid,
            name: pname,
            parent_name,
            cmd_line: cmd,
            parent_cmd_line,
            user,
            is_novel_pair,
            is_novel_cmd,
        });
    }

    let parse_outbound_net = |rows: &[serde_json::Value]| -> Vec<EdrOutboundNetEvent> {
        let mut out = Vec::new();
        for row in rows {
            let Some(ts_ms) = extract_event_time_ms(row) else {
                continue;
            };
            let dst_ip = json_str_at(row, "dst_endpoint.ip", &["dst_endpoint", "ip"]);
            if dst_ip.is_empty() {
                continue;
            }
            let dst_port = json_i64_at(row, "dst_endpoint.port", &["dst_endpoint", "port"])
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0);
            let dst_asn = json_i64_at(
                row,
                "dst_endpoint.autonomous_system.number",
                &["dst_endpoint", "autonomous_system", "number"],
            )
            .and_then(|v| u32::try_from(v).ok());
            let proc_name = json_str_at(row, "actor.process.name", &["actor", "process", "name"]);
            let pid = json_i64_at(row, "actor.process.pid", &["actor", "process", "pid"])
                .and_then(|v| u32::try_from(v).ok());
            let is_novel = derive_outbound_net_novelty(&dst_ip, dst_port, row, &ep.measurements);
            out.push(EdrOutboundNetEvent {
                event_time_ms: ts_ms,
                host: host.to_string(),
                dst_ip,
                dst_port,
                dst_asn,
                process_name: proc_name,
                pid,
                is_novel,
            });
        }
        out
    };

    let mut cached_outbound_net: Option<Vec<EdrOutboundNetEvent>> = None;
    let mut chain = analyze_edr_process_chain(&edr_events);
    if chain.kind == EdrBreachKind::BenignEnterpriseNoise {
        // Fallback: check for shell-less blind SSRF / strange OAST DNS (`4003`) & IMDS/JNDI (`4001`) callbacks!
        let dns_query = build_host_class_query_with_raw(4003, host, raw_host, 150)?;
        let dns_req = build_background_logs_search_request(dns_query, proc_start, proc_end, 150);
        let dns_rows = search_for_tenant_paced(
            search_service,
            enrich_pacer,
            search_timeout,
            &ep.tenant_id,
            dns_req,
        )
        .await
        .unwrap_or_default();
        let mut dns_events = Vec::new();
        for row in &dns_rows {
            if let Some(src) = extract_row_source_type(row) {
                observed_sources.insert(src);
            }
            let Some(ts_ms) = extract_event_time_ms(row) else {
                continue;
            };
            let q = json_str_at(row, "query.hostname", &["query", "hostname"]);
            if q.is_empty() {
                continue;
            }
            let uid = json_str_at(row, "metadata.uid", &["metadata", "uid"]);
            let pname = json_str_at(row, "actor.process.name", &["actor", "process", "name"]);
            let (is_novel_domain, fleet_prevalence_hosts) =
                derive_dns_novelty_and_prevalence(&q, row, &ep.measurements);
            dns_events.push(EdrDnsQueryEvent {
                event_uid: uid,
                event_time_ms: ts_ms,
                host: host.to_string(),
                query_hostname: q,
                process_name: pname,
                is_novel_domain,
                fleet_prevalence_hosts,
            });
        }

        let ssrf_net_query = build_host_class_query_with_raw(4001, host, raw_host, 100)?;
        let ssrf_net_req =
            build_background_logs_search_request(ssrf_net_query, proc_start, proc_end, 100);
        let ssrf_net_rows = search_for_tenant_paced(
            search_service,
            enrich_pacer,
            search_timeout,
            &ep.tenant_id,
            ssrf_net_req,
        )
        .await
        .unwrap_or_default();
        for row in &ssrf_net_rows {
            if let Some(src) = extract_row_source_type(row) {
                observed_sources.insert(src);
            }
        }
        let ssrf_net_events = parse_outbound_net(&ssrf_net_rows);
        let ssrf_chain = analyze_web_ssrf_callbacks(
            host,
            &dns_events,
            &ssrf_net_events,
            chain.inferred_vhosts.clone(),
        );
        if ssrf_chain.kind != EdrBreachKind::SsrfOobCallback {
            return None;
        }
        cached_outbound_net = Some(ssrf_net_events);
        chain = ssrf_chain;
    }

    if chain.kind == EdrBreachKind::NonWebBreach {
        return Some((
            attribute_web_front_door(host, &chain, &[], &[], &[]),
            observed_sources,
        ));
    }

    // 2. WebWorkerRce or SsrfOobCallback confirmed! Tighten HTTP (`4002`) query around
    //    `[t0 - 15s, t_last + 2s]` (`[t0 - 15s, t0 + 2s]` for single-shot!) filtered by
    //    `chain.inferred_vhosts` first so 100+ RPS CDNs never push the exploit out of `head 600`.
    let t0_ms = chain
        .shell_spawns
        .first()
        .map(|s| s.event_time_ms)
        .unwrap_or_else(|| ep.first_seen.timestamp_millis());
    let t_last_ms = chain
        .shell_spawns
        .last()
        .map(|s| s.event_time_ms)
        .unwrap_or(t0_ms)
        .min(t0_ms.saturating_add(60_000));
    let web_start = Utc
        .timestamp_millis_opt(t0_ms - 15_000)
        .single()
        .unwrap_or(proc_start);
    let web_end = Utc
        .timestamp_millis_opt(t_last_ms + 2_000)
        .single()
        .unwrap_or(proc_end);

    let (mut web_rows, filtered_failed) =
        if let Some(filtered_q) = build_front_door_http_query(&chain.inferred_vhosts) {
            let filtered_req =
                build_background_logs_search_request(filtered_q, web_start, web_end, 600);
            match search_for_tenant_paced(
                search_service,
                enrich_pacer,
                search_timeout,
                &ep.tenant_id,
                filtered_req,
            )
            .await
            {
                Ok(rows) => (rows, false),
                Err(_) => (Vec::new(), true),
            }
        } else {
            (Vec::new(), false)
        };
    if web_rows.is_empty() && !filtered_failed && enrich_pacer.has_budget() {
        let web_req = build_background_logs_search_request(
            "class_uid=4002 | head 600".to_string(),
            web_start,
            web_end,
            600,
        );
        web_rows = search_for_tenant_paced(
            search_service,
            enrich_pacer,
            search_timeout,
            &ep.tenant_id,
            web_req,
        )
        .await
        .unwrap_or_default();
    }

    let mut web_events: Vec<WebFrontDoorEvent> = Vec::new();
    let mut lb_events: Vec<LbHopEvent> = Vec::new();
    for row in &web_rows {
        let Some(ts_ms) = extract_event_time_ms(row) else {
            continue;
        };
        let src_type = {
            let s = json_str_at(row, "metadata.log_source", &["metadata", "log_source"]);
            if s.is_empty() {
                json_str_at(row, "_source_type", &["_source_type"])
            } else {
                s
            }
        };
        let vhost = {
            let h = json_str_at(row, "dst_endpoint.hostname", &["dst_endpoint", "hostname"]);
            if h.is_empty() {
                json_str_at(
                    row,
                    "http_request.url.hostname",
                    &["http_request", "url", "hostname"],
                )
            } else {
                h
            }
        };
        let method = {
            let m = json_str_at(
                row,
                "http_request.http_method",
                &["http_request", "http_method"],
            );
            if m.is_empty() {
                "GET".to_string()
            } else {
                m.to_ascii_uppercase()
            }
        };
        let path = {
            let p = json_str_at(row, "http_request.url.path", &["http_request", "url", "path"]);
            if p.is_empty() {
                "/".to_string()
            } else {
                p
            }
        };
        let query_string = json_str_at(
            row,
            "http_request.url.query_string",
            &["http_request", "url", "query_string"],
        );
        let client_ip = json_str_at(row, "src_endpoint.ip", &["src_endpoint", "ip"]);
        let status_code = json_i64_at(row, "http_response.code", &["http_response", "code"])
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(200);
        let trace_id = {
            let t = json_str_at(row, "unmapped.trace_id", &["unmapped", "trace_id"]);
            if !t.is_empty() {
                Some(t)
            } else {
                let c = json_str_at(
                    row,
                    "metadata.correlation_uid",
                    &["metadata", "correlation_uid"],
                );
                if !c.is_empty() {
                    Some(c)
                } else {
                    let r = json_str_at(row, "unmapped.RayID", &["unmapped", "RayID"]);
                    if !r.is_empty() {
                        Some(r)
                    } else {
                        let r_lower = json_str_at(row, "unmapped.rayid", &["unmapped", "rayid"]);
                        if !r_lower.is_empty() {
                            Some(r_lower)
                        } else {
                            None
                        }
                    }
                }
            }
        };
        let upstream_host = json_str_at(
            row,
            "unmapped.upstream_host",
            &["unmapped", "upstream_host"],
        );
        if !upstream_host.is_empty() {
            lb_events.push(LbHopEvent {
                event_time_ms: ts_ms,
                source_type: src_type,
                upstream_host,
                vhost,
                xff_ip: client_ip,
                method,
                path,
                status_code,
                trace_id,
            });
            continue;
        }
        if client_ip.is_empty() {
            continue;
        }
        let disp_id = json_i64_at(row, "disposition_id", &["disposition_id"])
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(1);
        let duration_ms = json_i64_at(row, "unmapped.duration_ms", &["unmapped", "duration_ms"])
            .or_else(|| json_i64_at(row, "duration", &["duration"]))
            .or_else(|| {
                json_i64_at(
                    row,
                    "unmapped.OriginResponseDurationMs",
                    &["unmapped", "OriginResponseDurationMs"],
                )
            })
            .or_else(|| {
                json_i64_at(
                    row,
                    "unmapped.originresponsedurationms",
                    &["unmapped", "originresponsedurationms"],
                )
            })
            .or_else(|| {
                json_i64_at(
                    row,
                    "unmapped.origin_response_time_ns",
                    &["unmapped", "origin_response_time_ns"],
                )
                .map(|ns| ns / 1_000_000)
            })
            .and_then(|v| u64::try_from(v).ok());
        let bot_score = json_i64_at(row, "unmapped.BotScore", &["unmapped", "BotScore"])
            .or_else(|| json_i64_at(row, "unmapped.bot_score", &["unmapped", "bot_score"]))
            .and_then(|v| u8::try_from(v).ok());
        let client_asn = json_i64_at(
            row,
            "src_endpoint.autonomous_system.number",
            &["src_endpoint", "autonomous_system", "number"],
        )
        .and_then(|v| u32::try_from(v).ok());
        let uid = json_str_at(row, "metadata.uid", &["metadata", "uid"]);

        web_events.push(WebFrontDoorEvent {
            event_uid: uid,
            event_time_ms: ts_ms,
            source_type: if src_type.is_empty() {
                "http_edge".to_string()
            } else {
                src_type
            },
            vhost,
            method,
            path,
            query_string,
            client_ip,
            client_asn,
            status_code,
            disposition_id: disp_id,
            duration_ms,
            bot_score,
            trace_id,
            route_admitted: false,
        });
    }

    // Populate real `route_admitted` from nano/spool host-route baselines so busy
    // admitted endpoints (e.g. `POST /login`) get full single-shot abstention protection.
    if !web_events.is_empty() {
        let vhosts: BTreeSet<String> = web_events
            .iter()
            .map(|w| w.vhost.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let admitted_routes = fetch_admitted_routes_for_vhosts(pool, &ep.tenant_id, &vhosts).await;
        if !admitted_routes.is_empty() {
            for w in &mut web_events {
                let vh = w.vhost.trim().to_ascii_lowercase();
                let tmpl = nanosiem_behavior::canon::route_template(&w.path)
                    .template
                    .to_ascii_lowercase();
                if admitted_routes.contains(&(vh, tmpl)) {
                    w.route_admitted = true;
                }
            }
        }
    }

    // 3. Query bounded outbound `4001` network events from the victim host for single-shot C2 overlap.
    let outbound_net = if let Some(net) = cached_outbound_net {
        net
    } else if let Some(net_query) = build_host_class_query_with_raw(4001, host, raw_host, 100) {
        let net_start = Utc
            .timestamp_millis_opt(t0_ms - 15_000)
            .single()
            .unwrap_or(web_start);
        let net_end = Utc
            .timestamp_millis_opt(t0_ms + 30_000)
            .single()
            .unwrap_or(web_end);
        let net_req = build_background_logs_search_request(net_query, net_start, net_end, 100);
        let net_rows = search_for_tenant_paced(
            search_service,
            enrich_pacer,
            search_timeout,
            &ep.tenant_id,
            net_req,
        )
        .await
        .unwrap_or_default();
        for row in &net_rows {
            if let Some(src) = extract_row_source_type(row) {
                observed_sources.insert(src);
            }
        }
        parse_outbound_net(&net_rows)
    } else {
        Vec::new()
    };

    let attr = attribute_web_front_door(
        host,
        &chain,
        &web_events,
        &lb_events,
        &outbound_net,
    );
    // Include attributed WAF/LB sources alongside EDR/Net/DNS sources!
    for src in &attr.trigger_sources {
        let norm = src.trim().to_lowercase();
        if !norm.is_empty() {
            observed_sources.insert(norm);
        }
    }
    Some((attr, observed_sources))
}

async fn check_tenured_peer_rollout(
    search_service: &nanosiem_core::SearchService,
    enrich_pacer: &CorrelatorEnrichPacer,
    ep: &CorrelatedEpisode,
    effective_cohort: Option<&str>,
    tier0_snap: &Tier0AssetSnapshot,
    now: DateTime<Utc>,
) -> (Option<u32>, Vec<String>) {
    let mut seen_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut candidates: Vec<(&str, &str, String)> = Vec::new();
    for m in &ep.measurements {
        let token = format_behavior_scope_token(&m.relation, &m.object);
        if m.object.trim().is_empty()
            || is_peer_rollout_ineligible_relation(&m.relation, &token)
        {
            continue;
        }
        let key = (
            m.relation.trim().to_ascii_lowercase(),
            m.object.trim().to_ascii_lowercase(),
        );
        if seen_pairs.insert(key) {
            candidates.push((m.relation.as_str(), m.object.as_str(), token));
            if candidates.len() >= MAX_PEER_ROLLOUT_CHECKS_PER_EPISODE {
                break;
            }
        }
    }
    if candidates.is_empty() {
        return (None, Vec::new());
    }

    let required_cohort = resolve_host_rollout_cohort(
        &ep.primary_subject,
        &ep.primary_subject_kind,
        effective_cohort,
    );

    let mut verified_behaviors: Vec<String> = Vec::new();
    let mut min_verified_count: Option<u32> = None;
    let mut max_unverified_count: Option<u32> = None;

    let anchor = ep.first_seen.min(now);

    for (relation, object, token) in candidates {
        let Some(query) = build_peer_rollout_query(&ep.tenant_id, relation, object) else {
            continue;
        };
        let req = SearchRequest {
            query,
            // Require >= 3 tenured peers across >= 2 distinct relative prior days strictly
            // BEFORE `ep.first_seen` (`[anchor - 7d, anchor - 24h]`) so neither a fast worm
            // nor a 24h-delayed / UTC-midnight-straddling worm can self-excuse as a rollout!
            time_range: TimeRangeInput::new(anchor - Duration::days(7), anchor - Duration::hours(24)),
            limit: Some(500),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("background".to_string()),
            dataset: Some("deviations".to_string()),
            deep_scan: None,
        };
        let Ok(rows) = search_for_tenant_paced(
            search_service,
            enrich_pacer,
            StdDuration::from_secs(CORRELATOR_ENRICH_SEARCH_TIMEOUT_SECS),
            &ep.tenant_id,
            req,
        )
        .await
        else {
            continue;
        };
        let evidence = evaluate_qualifying_rollout_peers(
            &rows,
            &ep.tenant_id,
            &ep.primary_subject,
            required_cohort.as_deref(),
            tier0_snap,
            anchor,
        );
        if evidence.qualifies() {
            verified_behaviors.push(token);
            min_verified_count = Some(match min_verified_count {
                Some(prev) => prev.min(evidence.distinct_peers),
                None => evidence.distinct_peers,
            });
        } else {
            max_unverified_count = Some(match max_unverified_count {
                Some(prev) => prev.max(evidence.distinct_peers),
                None => evidence.distinct_peers,
            });
        }
    }

    if !verified_behaviors.is_empty() {
        (min_verified_count, verified_behaviors)
    } else {
        (max_unverified_count, Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A migrated throwaway database and a pool on it, or `None` when no test
    /// Postgres is configured. Keep the database alive for the whole test.
    async fn migrated_test_db(max: u32) -> Option<(nanosiem_test_db::PgDatabase, PgPool)> {
        let db = nanosiem_test_db::PgDatabase::create("correlator").await.ok()?;
        let pool = db.pool(max).await;
        nanosiem_core::db::run_postgres_migrations(&pool).await.expect("apply open migrations");
        Some((db, pool))
    }

    #[test]
    fn active_watermark_selection_ignores_dead_sources_while_preserving_live_lag() {
        let now = Utc::now();
        let dead_10d = (now - Duration::days(10)).timestamp_millis();
        let live_2h = (now - Duration::hours(2)).timestamp_millis();
        let live_5m = (now - Duration::minutes(5)).timestamp_millis();

        // Dead source 10 days ago MUST NOT pin the scan window behind live sources!
        let selected = select_active_watermark_ms(&[dead_10d, live_2h, live_5m], now);
        assert_eq!(selected, Some(live_2h));

        // When ALL sources are dead > 24h, fall back to MAX (bounded to 24h by compute_correlator_scan_window).
        let dead_2d = (now - Duration::days(2)).timestamp_millis();
        let all_dead = select_active_watermark_ms(&[dead_10d, dead_2d], now);
        assert_eq!(all_dead, Some(dead_2d));
        let (start, end) = compute_correlator_scan_window(all_dead, now);
        assert_eq!((end - start).num_hours(), 24);

        // Ascending scan query parses cleanly so `MAX_DEVIATIONS_PER_POLL` advances monotonically.
        assert!(nanosiem_core::query::parse_query("class_uid=2099 | sort +time").is_ok());
    }

    #[test]
    fn correlator_scan_window_applies_30m_late_arrival_overlap_and_24h_cap() {
        let now = Utc::now();

        // First boot (no watermark): scans initial 2h lookback.
        let (start, end) = compute_correlator_scan_window(None, now);
        assert_eq!((end - start).num_seconds(), INITIAL_LOOKBACK_SECS);

        // Watermark 10m ago -> re-scans from 40m ago (30m late-arrival buffer!).
        let wm = (now - Duration::minutes(10)).timestamp_millis();
        let (start2, end2) = compute_correlator_scan_window(Some(wm), now);
        assert!((end2 - start2).num_seconds() >= 39 * 60);
        assert!((end2 - start2).num_seconds() <= 41 * 60);

        // Stale watermark 5 days ago -> capped safely to 24h catchup!
        let old_wm = (now - Duration::days(5)).timestamp_millis();
        let (start3, end3) = compute_correlator_scan_window(Some(old_wm), now);
        assert_eq!((end3 - start3).num_hours(), 24);

        #[cfg(feature = "enterprise")]
        assert_eq!(
            SYSTEM_AI_USER_ID,
            nanosiem_enterprise::cases::SYSTEM_AI_USER_ID
        );
    }

    #[test]
    fn enterprise_v2_scoped_sensitive_behaviors_blocked_from_peer_rollout_closure() {
        // Scoped sensitive behaviors (IMDS, lateral fan-out, SSO bypass, persistence, sensitive file)
        // must never qualify for tenured peer rollout auto-closure.
        for (rel, obj) in [
            ("network.host_internal_lateral", "imds:169.254.169.254:80"),
            ("network.host_internal_lateral", "lateral_fanout:6hosts"),
            ("auth.user_auth_path", "servicenow|local_password"),
            ("auth.src_ip_saas_fanout", "apps:servicenow,splunk|users:alice,bob"),
            ("auth.user_spn_fanout", "kerberoast_rc4:5spns"),
            ("auth.privileged_group_change", "domain admins"),
            ("cloud.principal_src_ip", "185.220.101.44"),
            ("file.host_sensitive_or_burst", "sensitive:/etc/shadow"),
            ("registry.host_persistence", r"reg:\currentversion\run\evil"),
        ] {
            let tok = format_behavior_scope_token(rel, obj);
            assert!(
                is_privileged_or_sensitive_relation(&tok),
                "expected {tok} to be blocked from benign peer rollout auto-closure"
            );
        }
        // Ordinary non-sensitive lateral/process edges:
        // Note: lateral movement is skipped by `is_peer_rollout_ineligible_relation`,
        // while ordinary non-sensitive process executions remain checkable!
        assert!(is_peer_rollout_ineligible_relation(
            "network.host_internal_lateral",
            &format_behavior_scope_token("network.host_internal_lateral", "10.0.5.20:445")
        ));
        assert!(!is_peer_rollout_ineligible_relation(
            "process.host_process",
            &format_behavior_scope_token("process.host_process", "curl")
        ));
    }

    #[test]
    fn npl_injection_from_attacker_object_or_host_is_prevented_in_correlator_queries() {
        use nanosiem_core::query::{Query, SearchExpr};

        fn has_or_or_class_uid(expr: &SearchExpr) -> bool {
            match expr {
                SearchExpr::Or(_, _) => true,
                SearchExpr::FieldFilter { field, .. } => field == "class_uid",
                SearchExpr::And(l, r) => has_or_or_class_uid(l) || has_or_or_class_uid(r),
                SearchExpr::Not(inner) | SearchExpr::Group(inner) => has_or_or_class_uid(inner),
                _ => false,
            }
        }

        // 1. Double-quote breakout attempt `" OR class_uid=1007` MUST parse as ONE literal
        //    string filter on `deviation.object` with ZERO `OR` or `class_uid` AST nodes!
        let hostile_obj = r#"curl" OR class_uid=1007"#;
        let q = build_peer_rollout_query("tenant-a", "process.host_process", hostile_obj)
            .expect("double-quote-only object safely single-quoted");
        assert!(
            q.contains("deviation.tenant_id=\"tenant-a\""),
            "peer rollout query must include explicit tenant scope: {q}"
        );
        let parsed = nanosiem_core::query::parse_query(&q).expect("valid nPL query");
        match parsed {
            Query::Search(ref expr) => {
                assert!(
                    !has_or_or_class_uid(expr),
                    "attacker object injected OR/class_uid into AST: query={q}, ast={expr:?}"
                );
            }
            other => panic!("unexpected piped AST from injected object: {other:?}"),
        }

        // 2. Mixed single + double quotes, newlines, AND nPL wildcards (`*` / `?`) MUST fail closed!
        assert!(
            build_peer_rollout_query("tenant-a", "process.host_process", "a\" ' OR class_uid=1007")
                .is_none()
        );
        assert!(
            build_peer_rollout_query("tenant-a", "process.host_process", "curl\n| output evil")
                .is_none()
        );
        assert!(
            build_peer_rollout_query("tenant-a", "process.host_process", "*").is_none(),
            "wildcard `*` object MUST fail closed and NEVER confirm tenured_peer_rollout"
        );
        assert!(
            build_peer_rollout_query("tenant-a", "process.host_process", "evil?bin").is_none(),
            "wildcard `?` object MUST fail closed"
        );
        assert!(build_peer_rollout_query("tenant*", "process.host_process", "curl").is_none());
        assert!(build_host_class_query(1007, "web-01\" ' OR 1=1", 200).is_none());
        assert!(build_host_class_query(1007, "web-01\n| head 1", 200).is_none());
        assert!(build_host_class_query(1007, "*", 200).is_none());
        assert!(build_host_class_query(1007, "web-0?", 200).is_none());

        // 3. Host containing `"` without `'` safely single-quotes and stays a single filter!
        let host_q = build_host_class_query(1007, r#"web-01" OR user.name="root"#, 200)
            .expect("host safely single-quoted");
        let parsed_host = nanosiem_core::query::parse_query(&host_q).expect("valid host query");
        if let Query::Piped { source, .. } = parsed_host {
            if let Query::Search(SearchExpr::And(_, right)) = *source {
                assert!(
                    !matches!(*right, SearchExpr::Or(_, _)),
                    "host quote breakout injected OR node: {right:?}"
                );
            } else {
                panic!("unexpected host search AST: {source:?}");
            }
        } else {
            panic!("expected piped head query: {parsed_host:?}");
        }
    }

    #[test]
    fn sparse_source_does_not_pin_busy_frontier_and_backlog_cursor_resumes_forward() {
        let now = Utc::now();
        let busy_1m = (now - Duration::minutes(1)).timestamp_millis();
        let live_10m = (now - Duration::minutes(10)).timestamp_millis();
        let sparse_20h = (now - Duration::hours(20)).timestamp_millis();

        let rows = vec![
            ("tenant_a".into(), "cloudflare_http".into(), busy_1m),
            ("tenant_b".into(), "okta".into(), live_10m),
            ("tenant_a".into(), "aws_cloudtrail".into(), sparse_20h),
            (
                CORRELATOR_BACKLOG_TENANT.into(),
                CORRELATOR_BACKLOG_SOURCE.into(),
                (now - Duration::hours(3)).timestamp_millis(),
            ),
        ];

        // Sparse source silent for 20h MUST NOT pin frontier below `live_10m`!
        let (frontier_wm, lagging) = partition_frontier_and_lagging_watermarks(&rows, now);
        assert_eq!(frontier_wm, Some(live_10m));
        assert_eq!(lagging.len(), 1);
        assert_eq!(lagging[0].0, "tenant_a");
        assert_eq!(lagging[0].1, "aws_cloudtrail");

        // When a backlog cursor is persisted at `now - 3h`, the next tick MUST preserve the
        // bounded safety overlap (`BACKLOG_SAFETY_OVERLAP_SECS`, NEVER zero!) behind `cursor_ms`
        // while keeping `forward_cursor = Some((cursor_ms, uid))` so forward progress drains
        // monotonically without skipping late-published rows or livelocking!
        let cursor_ms = (now - Duration::hours(3)).timestamp_millis();
        let plan = compute_tick_scan_plan(
            frontier_wm,
            Some((cursor_ms, Some("u-5000".into()))),
            now,
        );
        assert!(plan.resuming_backlog);
        assert_eq!(
            plan.window_start.timestamp_millis(),
            cursor_ms - BACKLOG_SAFETY_OVERLAP_SECS * 1_000,
            "backlog mode MUST preserve bounded safety overlap behind cursor_ms"
        );
        assert_eq!(plan.forward_cursor, Some((cursor_ms, Some("u-5000".into()))));
        assert_eq!(plan.window_end, now);

        let (start, end, resuming) = compute_tick_scan_window(frontier_wm, Some(cursor_ms), now);
        assert!(resuming);
        assert_eq!(
            start.timestamp_millis(),
            cursor_ms - BACKLOG_SAFETY_OVERLAP_SECS * 1_000
        );
        assert_eq!(end, now);

        // When caught up (`backlog_cursor_ms = None`), steady-state mode preserves the bounded
        // 5-minute safety overlap (`BACKLOG_SAFETY_OVERLAP_SECS`, NEVER zero!) behind the
        // frontier while Phase 2 scans incrementally from `frontier_wm` (`NAN-6268`).
        let (norm_start, _, norm_resuming) = compute_tick_scan_window(frontier_wm, None, now);
        assert!(!norm_resuming);
        assert_eq!(
            norm_start.timestamp_millis(),
            live_10m - BACKLOG_SAFETY_OVERLAP_SECS * 1_000
        );
    }

    #[test]
    fn upsert_and_prior_ruling_sql_enforce_reopen_top64_merge_and_90d_expiry() {
        // Permanent NAN-6184 planner-OOM guard: EVERY episode upsert SQL statement MUST be
        // compact (< 2 KB) with ZERO `jsonb_array_elements`, ZERO `CROSS JOIN LATERAL`,
        // ZERO `WITH ` CTEs, and ZERO regex operators (` ~ `)!
        for (name, sql) in ALL_EPISODE_UPSERT_SQL_STATEMENTS {
            assert!(
                sql.len() < 2048,
                "{name} is {} bytes (must remain < 2048 bytes to prevent Postgres planner OOM)",
                sql.len()
            );
            assert!(
                !sql.contains("jsonb_array_elements"),
                "{name} must not contain jsonb_array_elements"
            );
            assert!(
                !sql.contains("CROSS JOIN LATERAL"),
                "{name} must not contain CROSS JOIN LATERAL"
            );
            assert!(
                !sql.contains("WITH "),
                "{name} must not contain WITH CTEs"
            );
            assert!(
                !sql.contains(" ~ "),
                "{name} must not contain regex operators"
            );
        }

        // Pure-Rust merge engine invariants: reopen from dismissed/resolved/annotated,
        // privilege escalation, new relation, +4.0 surprise jump, new (relation, object) pair,
        // top-64 measurement cap, and monotonic revision increment.
        let t0 = pg_timestamptz_micros(Utc::now() - Duration::hours(2));
        let empty_arr = serde_json::json!([]);
        let mk_meas = |uid: &str, rel: &str, obj: &str, surp: f64, priv_flag: bool| {
            serde_json::json!({
                "deviationUid": uid,
                "relation": rel,
                "family": "process",
                "subject": "alice",
                "object": obj,
                "surpriseBits": surp,
                "privileged": priv_flag,
                "privilegedBudget30d": 0,
                "exemplarEventUids": [format!("evt-{uid}")]
            })
        };
        let base_existing = |status: &str, triaged_at: Option<DateTime<Utc>>| ExistingEpisodeRow {
            families: vec!["process".into()],
            relations: vec!["process.host_process".into()],
            deviation_count: 1,
            max_surprise_bits: 5.0,
            priority_score: 5.0,
            coverage: "established".into(),
            active_days: 14,
            shadow: false,
            privileged: false,
            revision: 3,
            status: status.into(),
            triaged_at,
            origin_source_types: vec!["sysmon".into()],
            exemplar_event_uids: vec!["evt-m1".into()],
            first_seen: t0,
            last_seen: t0,
            measurements_json: serde_json::Value::Array(vec![mk_meas(
                "m1",
                "process.host_process",
                "curl",
                5.0,
                false,
            )]),
            front_door_attribution_json: None,
            fused_signals_json: serde_json::json!([]),
            asset_tier: None,
            entity_cohort: None,
        };
        let fam = vec!["process".to_string()];
        let rel = vec!["process.host_process".to_string()];
        let orig = vec!["sysmon".to_string()];
        let ex_m1 = vec!["evt-m1".to_string()];

        // Reopen from each closed status (`dismissed`, `resolved`, `annotated`) on new (relation, object).
        for st in ["dismissed", "resolved", "annotated"] {
            let ex = base_existing(st, Some(t0));
            let new_m = serde_json::Value::Array(vec![mk_meas(
                "m2",
                "process.host_process",
                "xmrig",
                5.0,
                false,
            )]);
            let p = EpisodeUpsertBindParams {
                id: Uuid::now_v7(),
                tenant_id: "acme",
                fingerprint: "fp-1",
                title: "t",
                primary_subject: "alice",
                primary_subject_kind: "host",
                families: &fam,
                relations: &rel,
                deviation_count: 1,
                max_surprise_bits: 5.0,
                priority_score: 5.0,
                coverage: "established",
                active_days: 14,
                shadow: false,
                privileged: false,
                origin_source_types: &orig,
                safe_exemplar_uids: &["evt-m2".to_string()],
                safe_legacy_exemplar_uids: &["evt-m2".to_string()],
                first_seen: t0,
                last_seen: t0,
                measurements_json: &new_m,
                benign_checks_json: &empty_arr,
                baseline_version: 1,
                front_door_json: &None,
                fused_signals_json: &empty_arr,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &None,
                persisted_revision: Some(3),
            };
            let merged = merge_existing_episode(&ex, &p, EpisodeSchemaTier::Current)
                .expect("new (relation, object) must trigger update");
            assert_eq!(merged.status, "open", "{st} must reopen on new (relation, object)");
            assert!(merged.triaged_at.is_none(), "{st} reopen must clear triaged_at");
            assert_eq!(merged.revision, 4);
            assert_eq!(merged.deviation_count, 2);
        }

        // Reopen on +4.0 surprise jump and privilege escalation and new relation.
        {
            let ex = base_existing("dismissed", Some(t0));
            let m1_arr = serde_json::Value::Array(vec![mk_meas(
                "m1",
                "process.host_process",
                "curl",
                9.0,
                false,
            )]);
            let p = EpisodeUpsertBindParams {
                id: Uuid::now_v7(),
                tenant_id: "acme",
                fingerprint: "fp-1",
                title: "t",
                primary_subject: "alice",
                primary_subject_kind: "host",
                families: &fam,
                relations: &rel,
                deviation_count: 1,
                max_surprise_bits: 9.0,
                priority_score: 5.0,
                coverage: "established",
                active_days: 14,
                shadow: false,
                privileged: false,
                origin_source_types: &orig,
                safe_exemplar_uids: &ex_m1,
                safe_legacy_exemplar_uids: &ex_m1,
                first_seen: t0,
                last_seen: t0,
                measurements_json: &m1_arr,
                benign_checks_json: &empty_arr,
                baseline_version: 1,
                front_door_json: &None,
                fused_signals_json: &empty_arr,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &None,
                persisted_revision: Some(3),
            };
            let merged = merge_existing_episode(&ex, &p, EpisodeSchemaTier::Current).unwrap();
            assert_eq!(merged.status, "open");
            assert!(merged.triaged_at.is_none());
        }

        // Top-64 measurement cap retains strongest 64.
        let many: Vec<serde_json::Value> = (0..80)
            .map(|i| mk_meas(&format!("dev-{i:02}"), "process.host_process", "bin", i as f64, false))
            .collect();
        let (capped, keys) = merge_measurements_json(&empty_arr, &serde_json::Value::Array(many));
        assert_eq!(capped.as_array().unwrap().len(), MAX_MEASUREMENTS_PER_EPISODE);
        assert_eq!(keys.len(), MAX_MEASUREMENTS_PER_EPISODE);
        assert_eq!(keys[0], "dev-79");
        assert_eq!(keys[63], "dev-16");

        assert!(PRIOR_HUMAN_RULING_SQL.contains("INTERVAL '90 days'"));
        assert!(PRIOR_HUMAN_RULING_SQL.contains("r.ruled_behaviors_json"));
        assert!(PRIOR_HUMAN_RULING_SQL.contains("prev.measurements_json"));
        assert!(!PRIOR_HUMAN_RULING_SQL.contains("prev.relations ="));

        let vhost_q = build_front_door_http_query(&["shop".into(), "bad\"host".into()]).unwrap();
        assert!(vhost_q.contains("dst_endpoint.hostname=\"*shop*\""));
        assert!(nanosiem_core::query::parse_query(&vhost_q).is_ok());
    }

    #[test]
    fn ingest_time_scan_query_parses_and_advances_same_millisecond_uid_tiebreaker() {
        // Initial ingest scan query without UID tiebreaker parses cleanly.
        let q1 = build_deviations_scan_query(1_735_000_000_000, None, None, None).unwrap();
        assert!(q1.contains("ingest_time_ms>=1735000000000"));
        assert!(q1.contains("eval _correlator_ingest_ms=ingest_time_ms"));
        assert!(q1.contains("sort +ingest_time_ms, +metadata.uid"));
        assert!(nanosiem_core::query::parse_query(&q1).is_ok(), "q1 failed to parse: {q1}");

        // Same-millisecond tiebreaker query for >5,000 rows in 1ms parses cleanly.
        let q2 = build_deviations_scan_query(
            1_735_000_000_000,
            Some("00000000000000000000000000004999"),
            None,
            None,
        )
        .unwrap();
        assert!(q2.contains("ingest_time_ms>1735000000000 OR (ingest_time_ms=1735000000000 AND metadata.uid>\"00000000000000000000000000004999\")"));
        assert!(nanosiem_core::query::parse_query(&q2).is_ok(), "q2 failed to parse: {q2}");

        // Lagging source catchup query includes tenant + origin_source_type + ingest_time_ms.
        let q3 = build_source_catchup_query("aws_cloudtrail", "tenant-a", 1_735_000_000_000).unwrap();
        assert!(q3.contains("deviation.origin_source_type=\"aws_cloudtrail\""));
        assert!(q3.contains("deviation.tenant_id=\"tenant-a\""));
        assert!(nanosiem_core::query::parse_query(&q3).is_ok(), "q3 failed to parse: {q3}");

        // Same-millisecond cursor advancement keeps the millisecond and advances UID!
        let (next_ms, next_uid) = advance_ingest_page_cursor(
            1_735_000_000_000,
            Some("0001"),
            1_735_000_000_000,
            Some("5000"),
        );
        assert_eq!(next_ms, 1_735_000_000_000);
        assert_eq!(next_uid.as_deref(), Some("5000"));

        // Stalled same-ms UID falls back to ms + 1 so pagination can never livelock.
        let (fallback_ms, fallback_uid) = advance_ingest_page_cursor(
            1_735_000_000_000,
            Some("5000"),
            1_735_000_000_000,
            Some("5000"),
        );
        assert_eq!(fallback_ms, 1_735_000_000_001);
        assert_eq!(fallback_uid, None);

        // Late-arriving deviation (event_time 3 hours ago, ingest_time now) preserves real ingest_time!
        let event_ts = Utc::now() - Duration::hours(3);
        let ingest_ts = Utc::now();
        let row = serde_json::json!({
            "time": event_ts.timestamp_millis(),
            "_correlator_ingest_ms": ingest_ts.timestamp_millis(),
            "metadata.uid": "dev-late-cloudtrail-1",
            "deviation.tenant_id": "acme",
            "deviation.origin_source_type": "aws_cloudtrail",
            "deviation.relation": "cloud.principal_action",
            "deviation.family": "cloud_iam",
            "deviation.subject": "arn:aws:iam::123:user/alice",
            "deviation.object": "iam:CreateAccessKey",
            "deviation.surprise_bits": 11.5,
            "deviation.active_days": 20,
            "deviation.coverage": "established",
            "deviation.privileged": true
        });
        let dev = parse_deviation_row_with_ingest_time(&row, "default").unwrap();
        assert_eq!(dev.event_time.timestamp_millis(), event_ts.timestamp_millis());
        assert_eq!(dev.ingest_time.timestamp_millis(), ingest_ts.timestamp_millis());
    }

    #[test]
    fn poison_row_isolation_rolls_back_only_failed_episode_and_preserves_healthy_ones() {
        let mut correlator = EpisodeCorrelator::new(128, DEFAULT_HUB_DEGREE_THRESHOLD);
        let mut undo_map: HashMap<Uuid, Option<CorrelatedEpisode>> = HashMap::new();
        let now = Utc::now();

        let mk_dev = |uid: &str, tenant: &str, subject: &str, obj: &str| DeviationInput {
            deviation_uid: uid.to_string(),
            tenant_id: tenant.to_string(),
            event_time: now,
            ingest_time: now,
            relation: "process.host_process".to_string(),
            family: "process".to_string(),
            subject: subject.to_string(),
            subject_kind: "host".to_string(),
            object: obj.to_string(),
            observed: 1.0,
            expected: 0.0,
            peer_expected: 0.0,
            surprise_bits: 9.0,
            active_days: 15,
            coverage: "established".to_string(),
            baseline_version: 1,
            shadow: false,
            privileged: false,
            origin_source_type: "sysmon".to_string(),
            exemplar_event_uids: vec![format!("ex-{uid}")],
            link_keys: vec![("host".to_string(), subject.to_string())],
            privileged_budget_30d: 0,
            parser_quarantined: false,
            fast_lane_ewma: 0.0,
            lexical_perplexity_bits: 0.0,
            raw_device_hostname: None,
            cohort_id: None,
        };

        let healthy_id = match correlator.ingest_tracking_undo(
            mk_dev("dev-healthy", "tenant-a", "host-good", "curl"),
            &mut undo_map,
        ) {
            nanosiem_behavior::CorrelateOutcome::Opened(id) => id,
            other => panic!("expected Opened, got {other:?}"),
        };
        let poison_id = match correlator.ingest_tracking_undo(
            mk_dev("dev-poison", "tenant-b", "host-bad\0nul", "evil\0bin"),
            &mut undo_map,
        ) {
            nanosiem_behavior::CorrelateOutcome::Opened(id) => id,
            other => panic!("expected Opened, got {other:?}"),
        };

        let rec = reconcile_episode_persist_results(
            &mut correlator,
            &mut undo_map,
            vec![
                (healthy_id, Ok(())),
                (
                    poison_id,
                    Err(EpisodePersistError {
                        class: classify_sqlstate(Some("22021")),
                        sqlstate: Some("22021".into()),
                        message: "upsert baseline_episodes: invalid byte sequence for encoding UTF8: 0x00".into(),
                    }),
                ),
            ],
        );
        assert_eq!(rec.persisted_ok, 1);
        assert_eq!(rec.poison_failed, 1);
        assert_eq!(rec.transient_failed, 0);
        assert!(!rec.should_hold_cursor());
        assert!(rec.first_transient_err.is_none());
        // Healthy episode remains committed in correlator; poison episode is rolled back!
        assert!(correlator.episode_by_id(healthy_id).is_some());
        assert!(correlator.episode_by_id(poison_id).is_none());

        // NUL-byte sanitization strips `\0` cleanly before Postgres bind.
        assert!(!pg_safe_str("host-bad\0nul").contains('\0'));
        let dirty_json = serde_json::json!({"obj": "evil\0bin"});
        assert!(!pg_safe_json(&dirty_json)["obj"]
            .as_str()
            .unwrap()
            .contains('\0'));
    }

    #[test]
    fn prior_ruling_tokens_prefer_immutable_snapshot_over_later_episode_merges() {
        let snapshot = serde_json::json!(["process.host_process::curl"]);
        let later_merged_measurements = serde_json::json!([
            {
                "deviationUid": "d1",
                "relation": "process.host_process",
                "family": "process",
                "subject": "web-01",
                "object": "curl",
                "observed": 1.0,
                "expected": 0.0,
                "peerExpected": 0.0,
                "surpriseBits": 8.0,
                "activeDays": 15,
                "coverage": "established"
            },
            {
                "deviationUid": "d2",
                "relation": "process.host_process",
                "family": "process",
                "subject": "web-01",
                "object": "xmrig",
                "observed": 1.0,
                "expected": 0.0,
                "peerExpected": 0.0,
                "surpriseBits": 14.0,
                "activeDays": 15,
                "coverage": "established"
            }
        ]);

        // Snapshot freezes ruled tokens to `curl` only; later merged `xmrig` MUST NOT match!
        let tokens = extract_prior_ruling_tokens(Some(&snapshot), Some(&later_merged_measurements));
        assert_eq!(tokens, vec!["process.host_process::curl"]);

        // Legacy pre-440 ruling (`ruled_behaviors_json = None`) falls back cleanly.
        let legacy_tokens = extract_prior_ruling_tokens(None, Some(&later_merged_measurements));
        assert_eq!(legacy_tokens.len(), 2);
    }

    #[test]
    fn ssrf_novelty_derived_from_measurements_and_prevalence_instead_of_hardcoded() {
        let empty_row = serde_json::json!({});
        let routine_measurements: Vec<BaselineMeasurementRecord> = Vec::new();

        // Routine high-entropy CDN domain with NO deviation measurement -> NOT novel!
        let (is_novel, prev) = derive_dns_novelty_and_prevalence(
            "a9f3e2d1c4b8.cloudfront.net",
            &empty_row,
            &routine_measurements,
        );
        assert!(!is_novel);
        assert_eq!(prev, None);

        // Outbound net connection with NO network deviation measurement -> NOT novel!
        assert!(!derive_outbound_net_novelty(
            "10.0.1.50",
            443,
            &empty_row,
            &routine_measurements
        ));

        // Matching DNS & network deviation measurements -> derived novelty = true!
        let now = Utc::now();
        let measurements = vec![
            BaselineMeasurementRecord {
                deviation_uid: "d-dns".into(),
                relation: "dns.host_domain".into(),
                family: "network".into(),
                subject: "web-01".into(),
                object: "evil-c2.example".into(),
                observed: 1.0,
                expected: 0.0,
                peer_expected: 0.0,
                surprise_bits: 10.5,
                active_days: 20,
                coverage: "established".into(),
                baseline_version: 1,
                shadow: false,
                privileged: false,
                origin_source_type: "zeek_dns".into(),
                parser_quarantined: false,
                privileged_budget_30d: 0,
                fast_lane_ewma: 0.0,
                lexical_perplexity_bits: 0.0,
                event_time: now,
                exemplar_event_uids: Vec::new(),
            },
            BaselineMeasurementRecord {
                deviation_uid: "d-net".into(),
                relation: "network.host_destination".into(),
                family: "network".into(),
                subject: "web-01".into(),
                object: "198.51.100.99:1389".into(),
                observed: 1.0,
                expected: 0.0,
                peer_expected: 0.0,
                surprise_bits: 12.0,
                active_days: 20,
                coverage: "established".into(),
                baseline_version: 1,
                shadow: false,
                privileged: false,
                origin_source_type: "sysmon".into(),
                parser_quarantined: false,
                privileged_budget_30d: 0,
                fast_lane_ewma: 0.0,
                lexical_perplexity_bits: 0.0,
                event_time: now,
                exemplar_event_uids: Vec::new(),
            },
        ];
        let (dns_novel, dns_prev) = derive_dns_novelty_and_prevalence(
            "tok1234567890.evil-c2.example",
            &empty_row,
            &measurements,
        );
        assert!(dns_novel);
        assert_eq!(dns_prev, Some(1));
        assert!(derive_outbound_net_novelty(
            "198.51.100.99",
            1389,
            &empty_row,
            &measurements
        ));

        // Tenant post-filter drops rows explicitly belonging to another tenant.
        assert!(row_matches_tenant(&serde_json::json!({"_tenant_id": "acme"}), "acme"));
        assert!(!row_matches_tenant(&serde_json::json!({"_tenant_id": "globex"}), "acme"));
        assert!(!row_matches_tenant(
            &serde_json::json!({"deviation.tenant_id": "globex"}),
            "acme"
        ));
    }

    #[derive(Debug)]
    struct MockSqlxDbError {
        code: Option<String>,
        message: String,
    }

    impl std::fmt::Display for MockSqlxDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.message)
        }
    }

    impl std::error::Error for MockSqlxDbError {}

    impl sqlx::error::DatabaseError for MockSqlxDbError {
        fn message(&self) -> &str {
            &self.message
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            self.code.as_deref().map(std::borrow::Cow::Borrowed)
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn mock_db_sqlx_err(code: Option<&str>, msg: &str) -> sqlx::Error {
        sqlx::Error::Database(Box::new(MockSqlxDbError {
            code: code.map(str::to_string),
            message: msg.to_string(),
        }))
    }

    #[test]
    fn blocker2_and_blocker6_upsert_sql_reopens_triaged_open_and_guards_noop_reupserts() {
        // Blocker #2 + #6 pure-Rust merge engine verification:
        // - Identical replay (including sub-microsecond DateTime noise, JSONB int vs float `5` vs `5.0`,
        //   or inflated raw `deviation_count` with no new surviving measurement) MUST return `None`
        //   (0-row no-op, leaving `revision` and `triaged_at` untouched!).
        // - Crossing `< 8.0 -> >= 8.0` surprise on an already-triaged `open` episode MUST clear
        //   `triaged_at = None` and bump `revision` even when delta < +4.0!
        let t0 = Utc.with_ymd_and_hms(2026, 5, 1, 12, 0, 0).unwrap();
        let t0_with_sub_micro = t0 + Duration::nanoseconds(789);
        let stored_meas = serde_json::json!([{
            "deviationUid": "dev-1",
            "relation": "process.host_process",
            "object": "curl",
            "surpriseBits": 5,
            "privileged": false,
            "exemplarEventUids": ["evt-1"]
        }]);
        let replay_meas_float = serde_json::json!([{
            "deviationUid": "dev-1",
            "relation": "process.host_process",
            "object": "curl",
            "surpriseBits": 5.0,
            "privileged": false,
            "exemplarEventUids": ["evt-1"]
        }]);
        let empty_arr = serde_json::json!([]);
        let existing = ExistingEpisodeRow {
            families: vec!["process".into()],
            relations: vec!["process.host_process".into()],
            deviation_count: 1,
            max_surprise_bits: 5.0,
            priority_score: 5.0,
            coverage: "established".into(),
            active_days: 20,
            shadow: false,
            privileged: false,
            revision: 1,
            status: "open".into(),
            triaged_at: Some(t0),
            origin_source_types: vec!["sysmon".into()],
            exemplar_event_uids: vec!["evt-1".into()],
            first_seen: t0,
            last_seen: t0,
            measurements_json: stored_meas,
            front_door_attribution_json: None,
            fused_signals_json: serde_json::json!([]),
            asset_tier: None,
            entity_cohort: None,
        };
        let fam = vec!["process".to_string()];
        let rel = vec!["process.host_process".to_string()];
        let orig = vec!["sysmon".to_string()];
        let ex = vec!["evt-1".to_string()];

        // No-op replay with sub-microsecond noise, int/float parity, and inflated raw deviation_count.
        let noop_params = EpisodeUpsertBindParams {
            id: Uuid::now_v7(),
            tenant_id: "acme",
            fingerprint: "fp-b2",
            title: "t",
            primary_subject: "alice",
            primary_subject_kind: "host",
            families: &fam,
            relations: &rel,
            deviation_count: 99,
            max_surprise_bits: 5.0,
            priority_score: 5.0,
            coverage: "established",
            active_days: 20,
            shadow: false,
            privileged: false,
            origin_source_types: &orig,
            safe_exemplar_uids: &ex,
            safe_legacy_exemplar_uids: &ex,
            first_seen: t0_with_sub_micro,
            last_seen: t0_with_sub_micro,
            measurements_json: &replay_meas_float,
            benign_checks_json: &empty_arr,
            baseline_version: 1,
            front_door_json: &None,
            fused_signals_json: &empty_arr,
            asset_tier: None,
            entity_cohort: None,
            cross_source_json: &None,
            persisted_revision: Some(1),
        };
        assert!(
            merge_existing_episode(&existing, &noop_params, EpisodeSchemaTier::Current).is_none(),
            "identical replay with sub-microsecond noise / float-int parity / raw count inflation MUST be a strict no-op"
        );

        // Open+triaged crossing 8.0 bar (`5.0 -> 8.0`, delta = 3.0 < 4.0) clears `triaged_at`!
        let mut cross_8 = noop_params;
        cross_8.max_surprise_bits = 8.0;
        let merged = merge_existing_episode(&existing, &cross_8, EpisodeSchemaTier::Current)
            .expect("surprise 5.0 -> 8.0 must trigger update");
        assert_eq!(merged.status, "open");
        assert!(
            merged.triaged_at.is_none(),
            "open+triaged episode crossing < 8.0 -> >= 8.0 MUST clear triaged_at to NULL"
        );
        assert_eq!(merged.revision, 2);
    }

    #[tokio::test]
    async fn blocker2_and_blocker6_live_pg_upsert_if_configured() {
        let Some((_test_db, pool)) = migrated_test_db(10).await else {
            return;
        };
        let tenant = format!("t_fable_r2_{}", Uuid::now_v7().simple());
        let fp = format!("fp_{}", Uuid::now_v7().simple());
        let ep_id = Uuid::now_v7();
        let t0 = Utc::now() - Duration::hours(6);
        let m1 = serde_json::json!([{
            "deviationUid": "dev-1",
            "relation": "process.host_process",
            "family": "process",
            "subject": "alice",
            "object": "curl",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 5.0,
            "activeDays": 20,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": false,
            "originSourceType": "sysmon",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 0,
            "eventTime": t0.to_rfc3339(),
            "exemplarEventUids": ["evt-1"]
        }]);
        let checks = serde_json::json!([]);
        let empty_fused = serde_json::json!([]);
        let fam1 = vec!["process".to_string()];
        let rel1 = vec!["process.host_process".to_string()];
        let orig1 = vec!["sysmon".to_string()];
        let ex1 = vec!["evt-1".to_string()];

        // 1. Insert initial episode (revision = 1, status = 'open', triaged_at = NULL).
        let ins_rows = execute_episode_upsert_with_fallback(
            &pool,
            EpisodeUpsertBindParams {
                id: ep_id,
                tenant_id: &tenant,
                fingerprint: &fp,
                title: "process deviation on alice",
                primary_subject: "alice",
                primary_subject_kind: "host",
                families: &fam1,
                relations: &rel1,
                deviation_count: 1,
                max_surprise_bits: 5.0,
                priority_score: 5.0,
                coverage: "established",
                active_days: 20,
                shadow: false,
                privileged: false,
                origin_source_types: &orig1,
                safe_exemplar_uids: &ex1,
                safe_legacy_exemplar_uids: &ex1,
                first_seen: t0,
                last_seen: t0,
                measurements_json: &m1,
                benign_checks_json: &checks,
                baseline_version: 1,
                front_door_json: &None,
                fused_signals_json: &empty_fused,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &None,
                persisted_revision: None,
            },
        )
        .await
        .expect("initial insert");
        assert_eq!(ins_rows, Some(1));

        // Mark triaged leaving `status = 'open'` and `triaged_at = NOW()` (P1-1 state!).
        sqlx::query(
            "UPDATE baseline_episodes SET status = 'open', triage_verdict = 'needs_review', triaged_at = NOW() WHERE id = $1",
        )
        .bind(ep_id)
        .execute(&pool)
        .await
        .expect("mark open triaged");

        // 2. Re-upsert identical deviation 30 times -> 0 revision bumps, triaged_at stays SET!
        for _ in 0..30 {
            let res = execute_episode_upsert_with_fallback(
                &pool,
                EpisodeUpsertBindParams {
                    id: Uuid::now_v7(),
                    tenant_id: &tenant,
                    fingerprint: &fp,
                    title: "process deviation on alice",
                    primary_subject: "alice",
                    primary_subject_kind: "host",
                    families: &fam1,
                    relations: &rel1,
                    deviation_count: 1,
                    max_surprise_bits: 5.0,
                    priority_score: 5.0,
                    coverage: "established",
                    active_days: 20,
                    shadow: false,
                    privileged: false,
                    origin_source_types: &orig1,
                    safe_exemplar_uids: &ex1,
                    safe_legacy_exemplar_uids: &ex1,
                    first_seen: t0,
                    last_seen: t0,
                    measurements_json: &m1,
                    benign_checks_json: &checks,
                    baseline_version: 1,
                    front_door_json: &None,
                    fused_signals_json: &empty_fused,
                    asset_tier: None,
                    entity_cohort: None,
                    cross_source_json: &None,
                    persisted_revision: Some(1),
                },
            )
            .await
            .expect("noop re-upsert");
            assert_eq!(res, Some(0), "no-op re-upsert must not update row");
        }
        let (rev_after_noop, status_noop, triaged_noop): (i64, String, Option<DateTime<Utc>>) =
            sqlx::query_as("SELECT revision, status, triaged_at FROM baseline_episodes WHERE id = $1")
                .bind(ep_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(rev_after_noop, 1);
        assert_eq!(status_noop, "open");
        assert!(triaged_noop.is_some());

        // 3. Merge a privileged deviation into that open+triaged episode ->
        //    revision increments to 2, status stays 'open', triaged_at resets to NULL!
        let m2 = serde_json::json!([{
            "deviationUid": "dev-priv-2",
            "relation": "cloud.privileged_op",
            "family": "cloud_iam",
            "subject": "alice",
            "object": "iam:CreateAccessKey",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 14.0,
            "activeDays": 20,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": true,
            "originSourceType": "aws_cloudtrail",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 1,
            "eventTime": (t0 + Duration::minutes(2)).to_rfc3339(),
            "exemplarEventUids": ["evt-2"]
        }]);
        let fam2 = vec!["cloud_iam".to_string()];
        let rel2 = vec!["cloud.privileged_op".to_string()];
        let orig2 = vec!["aws_cloudtrail".to_string()];
        let ex2 = vec!["evt-2".to_string()];
        let priv_rows = execute_episode_upsert_with_fallback(
            &pool,
            EpisodeUpsertBindParams {
                id: Uuid::now_v7(),
                tenant_id: &tenant,
                fingerprint: &fp,
                title: "Privileged process + cloud_iam deviation on alice",
                primary_subject: "alice",
                primary_subject_kind: "host",
                families: &fam2,
                relations: &rel2,
                deviation_count: 1,
                max_surprise_bits: 14.0,
                priority_score: 18.0,
                coverage: "established",
                active_days: 20,
                shadow: false,
                privileged: true,
                origin_source_types: &orig2,
                safe_exemplar_uids: &ex2,
                safe_legacy_exemplar_uids: &ex2,
                first_seen: t0 + Duration::minutes(2),
                last_seen: t0 + Duration::minutes(2),
                measurements_json: &m2,
                benign_checks_json: &checks,
                baseline_version: 1,
                front_door_json: &None,
                fused_signals_json: &empty_fused,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &None,
                persisted_revision: Some(1),
            },
        )
        .await
        .expect("privileged merge");
        assert_eq!(priv_rows, Some(1));

        let (rev_priv, status_priv, triaged_priv, is_priv, dev_cnt): (
            i64,
            String,
            Option<DateTime<Utc>>,
            bool,
            i32,
        ) = sqlx::query_as(
            "SELECT revision, status, triaged_at, privileged, deviation_count FROM baseline_episodes WHERE id = $1",
        )
        .bind(ep_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(rev_priv, 2);
        assert_eq!(status_priv, "open");
        assert!(
            triaged_priv.is_none(),
            "privileged merge into triaged open episode MUST clear triaged_at to NULL"
        );
        assert!(is_priv);
        assert_eq!(dev_cnt, 2);

        let _ = sqlx::query("DELETE FROM baseline_episodes WHERE id = $1")
            .bind(ep_id)
            .execute(&pool)
            .await;
    }

    /// Real live PostgreSQL 17 integration test for Fable Round-6 `P1-13`:
    /// exercises `execute_episode_upsert_with_fallback` against actual Rust `EpisodeCorrelator` output on
    /// (1) 64 measurements with tied strength (`u63` & `u64` both strength 5, incoming `u65` strength 10),
    /// (2) sensitive relation (`file.host_sensitive_or_burst` with `privileged: false` and low surprise),
    /// (3) unsorted legacy N-1 stored tie order (`u64` stored before `u63`), AND
    /// (4) stale-CAS / divergent writer rejection (`cross_source_evidence_json -> NULL`)!
    #[tokio::test]
    async fn fable_r6_p1_13_live_pg_tied_strength_and_sensitive_eviction_if_configured() {
        let Some((_test_db, pool)) = migrated_test_db(10).await else {
            return;
        };
        let tenant = format!("t_fable_r6_{}", Uuid::now_v7().simple());
        let fp = format!("fp_r6_{}", Uuid::now_v7().simple());
        let t0 = Utc::now() - Duration::hours(2);
        let checks = serde_json::json!([]);
        let empty_fused = serde_json::json!([]);

        let mk_dev = |uid: &str, rel: &str, obj: &str, src: &str, surp: f64, priv_flag: bool, sec: i64| {
            let (family, subject_kind, _) =
                nanosiem_behavior::episodes::classify_deviation_relation(rel, "alice", obj);
            DeviationInput {
                deviation_uid: uid.to_string(),
                tenant_id: tenant.clone(),
                family: family.to_string(),
                relation: rel.to_string(),
                subject: "alice".to_string(),
                subject_kind: subject_kind.to_string(),
                object: obj.to_string(),
                observed: 1.0,
                expected: 0.0,
                peer_expected: 0.0,
                surprise_bits: surp,
                active_days: 20,
                coverage: "established".to_string(),
                baseline_version: 1,
                shadow: false,
                privileged: priv_flag,
                origin_source_type: src.to_string(),
                parser_quarantined: false,
                fast_lane_ewma: 0.0,
                lexical_perplexity_bits: 0.0,
                privileged_budget_30d: 0,
                event_time: t0 + Duration::seconds(sec),
                ingest_time: t0 + Duration::seconds(sec),
                exemplar_event_uids: vec![format!("evt-{uid}")],
                link_keys: vec![],
                raw_device_hostname: None,
                cohort_id: None,
            }
        };

        // 1. Build an episode with 64 measurements in Rust `EpisodeCorrelator`:
        //    - `u01`..=`u59`: process.host_process, surprise 12.0
        //    - `u60`: LEGACY privileged-object measurement `cloud.operation` + `iam:policy_write` (`privileged=false`, surprise 1.0)!
        //    - `u61`: SCOPED `::object` relation `auth.user_auth_path::local_password` (`privileged=false`, surprise 1.0)!
        //    - `u62`: SENSITIVE relation `file.host_sensitive_or_burst` (`privileged=false`, surprise 1.0)!
        //    - `u63`, `u64`: TIED non-sensitive `process.host_process`, surprise 5.0!
        let mut corr = EpisodeCorrelator::default();
        let mut ep_id = None;
        for i in 1..=64u32 {
            let dev = if i == 60 {
                mk_dev("u60", "cloud.operation", "iam:policy_write", "aws_cloudtrail", 1.0, false, i as i64)
            } else if i == 61 {
                mk_dev("u61", "auth.user_auth_path::local_password", "", "okta", 1.0, false, i as i64)
            } else if i == 62 {
                mk_dev("u62", "file.host_sensitive_or_burst", "sensitive:/etc/shadow", "edr_agent", 1.0, false, i as i64)
            } else if i <= 59 {
                mk_dev(&format!("u{i:02}"), "process.host_process", &format!("bin_{i:02}"), "sysmon", 12.0, false, i as i64)
            } else {
                mk_dev(&format!("u{i:02}"), "process.host_process", &format!("bin_{i:02}"), "sysmon", 5.0, false, i as i64)
            };
            ep_id = Some(corr.ingest(dev).episode_id());
        }
        let ep_id = ep_id.unwrap();
        let ep_v1 = corr.episode_by_id(ep_id).unwrap().clone();
        assert_eq!(ep_v1.measurements.len(), 64);
        assert_eq!(
            &ep_v1.measurements[0..3]
                .iter()
                .map(|m| m.deviation_uid.as_str())
                .collect::<Vec<_>>(),
            &vec!["u60", "u61", "u62"],
            "Rust must rank legacy privileged-object u60, scoped-relation u61, and sensitive u62 in top 3"
        );
        assert_eq!(ep_v1.measurements[62].deviation_uid, "u63");
        assert_eq!(ep_v1.measurements[63].deviation_uid, "u64");

        // Deliberately swap `u63` and `u64` in initial DB row to also test legacy unsorted N-1 rows!
        let mut stored_v1_meas = ep_v1.measurements.clone();
        stored_v1_meas.swap(62, 63);
        let cs_v1 = Some(serde_json::json!({"evaluated": true, "episodeRevision": 0, "evidence": {"sources": ["edr_agent", "sysmon"]}}));
        let v1_fams: Vec<String> = ep_v1.families.iter().cloned().collect();
        let v1_rels: Vec<String> = ep_v1.relations.iter().cloned().collect();
        let v1_origs: Vec<String> = ep_v1.origin_source_types.iter().cloned().collect();
        let v1_meas_val = serde_json::to_value(&stored_v1_meas).unwrap();

        execute_episode_upsert_with_fallback(
            &pool,
            EpisodeUpsertBindParams {
                id: ep_id,
                tenant_id: &tenant,
                fingerprint: &fp,
                title: &ep_v1.title,
                primary_subject: &ep_v1.primary_subject,
                primary_subject_kind: &ep_v1.primary_subject_kind,
                families: &v1_fams,
                relations: &v1_rels,
                deviation_count: ep_v1.deviation_count,
                max_surprise_bits: ep_v1.max_surprise_bits,
                priority_score: ep_v1.priority_score,
                coverage: &ep_v1.coverage,
                active_days: ep_v1.active_days,
                shadow: ep_v1.shadow,
                privileged: ep_v1.privileged,
                origin_source_types: &v1_origs,
                safe_exemplar_uids: &ep_v1.exemplar_event_uids,
                safe_legacy_exemplar_uids: &ep_v1.exemplar_event_uids,
                first_seen: ep_v1.first_seen,
                last_seen: ep_v1.last_seen,
                measurements_json: &v1_meas_val,
                benign_checks_json: &checks,
                baseline_version: ep_v1.baseline_version,
                front_door_json: &None,
                fused_signals_json: &empty_fused,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &cs_v1,
                persisted_revision: None,
            },
        )
        .await
        .expect("insert 64-cap episode");

        // 2. Authoritative writer absorbs `u65` (strength 10.0) in Rust -> Rust evicts `u64` (keeps `u62` & `u63`!).
        let _ = corr.ingest(mk_dev("u65", "process.host_process", "bin_65", "okta", 10.0, false, 70));
        let ep_v2 = corr.episode_by_id(ep_id).unwrap().clone();
        assert_eq!(ep_v2.deviation_count, 65);
        assert!(ep_v2.measurements.iter().any(|m| m.deviation_uid == "u62"));
        assert!(ep_v2.measurements.iter().any(|m| m.deviation_uid == "u63"));
        assert!(!ep_v2.measurements.iter().any(|m| m.deviation_uid == "u64"));
        assert!(ep_v2.measurements.iter().any(|m| m.deviation_uid == "u65"));

        let cs_v2 = Some(serde_json::json!({"evaluated": true, "episodeRevision": 0, "evidence": {"sources": ["edr_agent", "okta", "sysmon"]}}));
        let v2_fams: Vec<String> = ep_v2.families.iter().cloned().collect();
        let v2_rels: Vec<String> = ep_v2.relations.iter().cloned().collect();
        let v2_origs: Vec<String> = ep_v2.origin_source_types.iter().cloned().collect();
        let v2_meas_val = serde_json::to_value(&ep_v2.measurements).unwrap();
        execute_episode_upsert_with_fallback(
            &pool,
            EpisodeUpsertBindParams {
                id: ep_id,
                tenant_id: &tenant,
                fingerprint: &fp,
                title: &ep_v2.title,
                primary_subject: &ep_v2.primary_subject,
                primary_subject_kind: &ep_v2.primary_subject_kind,
                families: &v2_fams,
                relations: &v2_rels,
                deviation_count: ep_v2.deviation_count,
                max_surprise_bits: ep_v2.max_surprise_bits,
                priority_score: ep_v2.priority_score,
                coverage: &ep_v2.coverage,
                active_days: ep_v2.active_days,
                shadow: ep_v2.shadow,
                privileged: ep_v2.privileged,
                origin_source_types: &v2_origs,
                safe_exemplar_uids: &ep_v2.exemplar_event_uids,
                safe_legacy_exemplar_uids: &ep_v2.exemplar_event_uids,
                first_seen: ep_v2.first_seen,
                last_seen: ep_v2.last_seen,
                measurements_json: &v2_meas_val,
                benign_checks_json: &checks,
                baseline_version: ep_v2.baseline_version,
                front_door_json: &None,
                fused_signals_json: &empty_fused,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &cs_v2,
                persisted_revision: Some(1), // authoritative CAS matching DB revision 1!
            },
        )
        .await
        .expect("authoritative tied-strength + sensitive upsert");

        let (rev2, cs_stored_v2, meas_stored_v2): (i64, Option<serde_json::Value>, serde_json::Value) =
            sqlx::query_as(
                "SELECT revision, cross_source_evidence_json, measurements_json FROM baseline_episodes WHERE id = $1",
            )
            .bind(ep_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rev2, 2);
        let cs2 = cs_stored_v2.expect(
            "authoritative Rev 1 -> Rev 2 tied-strength + sensitive upsert MUST preserve cross_source_evidence_json!",
        );
        assert_eq!(cs2.get("episodeRevision").and_then(|v| v.as_i64()), Some(2));
        let stored_uids_v2: Vec<String> = serde_json::from_value::<Vec<BaselineMeasurementRecord>>(meas_stored_v2)
            .unwrap()
            .into_iter()
            .map(|m| m.deviation_uid)
            .collect();
        assert_eq!(stored_uids_v2.len(), 64);
        assert_eq!(
            &stored_uids_v2[0..3],
            &["u60".to_string(), "u61".to_string(), "u62".to_string()],
            "PG must agree 1:1 with Rust on legacy privileged-object (u60), scoped ::object (u61), and sensitive relation (u62)"
        );
        assert!(stored_uids_v2.contains(&"u63".to_string()));
        assert!(!stored_uids_v2.contains(&"u64".to_string()), "PG must agree with Rust and evict u64");
        assert!(stored_uids_v2.contains(&"u65".to_string()));

        // Differential Rust-vs-PostgreSQL-17 parity check across 32 edge-case measurements
        // (including repeated `::` delimiters, non-space ASCII/Unicode whitespace, and Unicode
        // case-folding edge cases like Kelvin sign U+212A vs ASCII uppercase!):
        let diff_cases: &[(&str, &str, bool, u32, bool)] = &[
            ("cloud.operation", "iam:policy_write", false, 0, true),
            ("cloud.operation", "\t\niam:policy_write\r\n", false, 0, true),
            ("cloud.operation", "KMS:KEY_ADMIN", false, 0, true),
            ("cloud.operation", "audit:tamper", false, 0, true),
            ("cloud.operation", "secret:read", false, 0, true),
            ("cloud.operation", "compute:exec", false, 0, true),
            ("auth.user_auth_path::local_password", "", false, 0, true),
            ("  \tauth.user_auth_path::local_password\n ", "", false, 0, true),
            ("network.host_internal_lateral::imds:169.254.169.254", "", false, 0, true),
            ("file.host_sensitive_or_burst", "sensitive:/etc/shadow", false, 0, true),
            ("registry.host_persistence", "HKLM\\Run", false, 0, true),
            ("cloud.principal_op", "s3:list", false, 0, true),
            ("process.host_process", "curl", true, 0, true),
            ("process.host_process", "curl", false, 1, true),
            ("cloud.operation", "\u{212A}ms:key_admin", false, 0, false),
            ("cloud.operation::iam:policy_write::extra", "", false, 0, false),
            ("\u{00A0}auth.user_auth_path", "", false, 0, false),
            ("process.host_process", "curl", false, 0, false),
            ("cloud.operation", "s3:get_object", false, 0, false),
            ("custom.private_diamond", "ordinary_app", false, 0, false),
            // P1-2: `sequence.rare_op_transition` / `rare_op_transition` destination-op parity
            // across Rust and PostgreSQL 17 ICU `en-US` (exact, service-prefixed, scoped `::`,
            // tail match, `full_exact`, k8s pod create, trailing dot, Kelvin sign, and NBSP!).
            ("sequence.rare_op_transition", "ListBuckets->CreateAccessKey", false, 0, true),
            ("sequence.rare_op_transition", "iam:ListRoles->iam:CreateAccessKey", false, 0, true),
            ("sequence.rare_op_transition", "ListBuckets->GetObject", false, 0, false),
            ("sequence.rare_op_transition", "ListBuckets->KMS:Decrypt", false, 0, true),
            ("sequence.rare_op_transition", "ListBuckets->\u{212A}ms:Decrypt", false, 0, false),
            ("sequence.rare_op_transition::ListBuckets->CreateAccessKey", "", false, 0, true),
            ("sequence.rare_op_transition::iam:ListRoles->iam:CreateAccessKey", "", false, 0, true),
            ("rare_op_transition", "a->b->google.iam.admin.v1.CreateServiceAccountKey", false, 0, true),
            ("sequence.rare_op_transition", "ListBuckets->eks:GetToken", false, 0, true),
            ("sequence.rare_op_transition", "ListBuckets->pods/create:privileged", false, 0, true),
            ("sequence.rare_op_transition", "ListBuckets->\u{00A0}CreateAccessKey", false, 0, false),
            ("sequence.rare_op_transition", "ListBuckets->CreateAccessKey.", false, 0, true),
        ];
        let mut diff_meas: Vec<BaselineMeasurementRecord> = diff_cases
            .iter()
            .enumerate()
            .map(|(idx, &(rel, obj, pf, pb, expected))| {
                let mut d = mk_dev(&format!("diff_{idx:02}"), rel, obj, "sysmon", 0.1, pf, idx as i64);
                d.privileged_budget_30d = pb;
                let m = d.to_measurement_record();
                assert_eq!(
                    nanosiem_behavior::episodes::is_measurement_rank_privileged(&m),
                    expected,
                    "Rust classification mismatch for ({rel:?}, {obj:?}, pf={pf}, pb={pb})"
                );
                m
            })
            .collect();
        let diff_expected_priv_uids: Vec<String> = diff_cases
            .iter()
            .enumerate()
            .filter(|(_, c)| c.4)
            .map(|(idx, _)| format!("diff_{idx:02}"))
            .collect();
        let num_ordinary_pad = 64 - diff_cases.len();
        for i in 0..num_ordinary_pad as u32 {
            diff_meas.push(
                mk_dev(&format!("ord_{i:02}"), "process.host_process", "cat", "sysmon", 10.0, false, 100 + i as i64)
                    .to_measurement_record(),
            );
        }
        let diff_ep_id = Uuid::now_v7();
        let diff_fp = format!("fp_diff_{}", Uuid::now_v7().simple());
        let diff_fams = vec!["process".to_string()];
        let diff_rels = vec!["process.host_process".to_string()];
        let diff_origs = vec!["sysmon".to_string()];
        let diff_ex1 = vec!["e1".to_string()];
        let diff_meas_val = serde_json::to_value(&diff_meas).unwrap();
        execute_episode_upsert_with_fallback(
            &pool,
            EpisodeUpsertBindParams {
                id: diff_ep_id,
                tenant_id: &tenant,
                fingerprint: &diff_fp,
                title: "differential parity",
                primary_subject: "alice",
                primary_subject_kind: "host",
                families: &diff_fams,
                relations: &diff_rels,
                deviation_count: 64,
                max_surprise_bits: 10.0,
                priority_score: 10.0,
                coverage: "established",
                active_days: 20,
                shadow: false,
                privileged: false,
                origin_source_types: &diff_origs,
                safe_exemplar_uids: &diff_ex1,
                safe_legacy_exemplar_uids: &diff_ex1,
                first_seen: t0,
                last_seen: t0 + Duration::seconds(150),
                measurements_json: &diff_meas_val,
                benign_checks_json: &checks,
                baseline_version: 1,
                front_door_json: &None,
                fused_signals_json: &empty_fused,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &None,
                persisted_revision: None,
            },
        )
        .await
        .expect("insert diff episode");
        // Merge stronger ordinary measurements (surprise 15.0) to force eviction of all non-privileged
        // 0.1-surprise diff cases while retaining all privileged 0.1-surprise diff cases at top!
        let num_non_priv = diff_cases.iter().filter(|c| !c.4).count();
        let push_n: Vec<BaselineMeasurementRecord> = (0..num_non_priv as u32)
            .map(|k| {
                mk_dev(&format!("push_{k}"), "process.host_process", "bash", "sysmon", 15.0, false, 200 + k as i64)
                    .to_measurement_record()
            })
            .collect();
        let diff_ex2 = vec!["e2".to_string()];
        let push_n_val = serde_json::to_value(&push_n).unwrap();
        execute_episode_upsert_with_fallback(
            &pool,
            EpisodeUpsertBindParams {
                id: diff_ep_id,
                tenant_id: &tenant,
                fingerprint: &diff_fp,
                title: "differential parity",
                primary_subject: "alice",
                primary_subject_kind: "host",
                families: &diff_fams,
                relations: &diff_rels,
                deviation_count: (64 + num_non_priv) as i32,
                max_surprise_bits: 15.0,
                priority_score: 15.0,
                coverage: "established",
                active_days: 20,
                shadow: false,
                privileged: false,
                origin_source_types: &diff_origs,
                safe_exemplar_uids: &diff_ex2,
                safe_legacy_exemplar_uids: &diff_ex2,
                first_seen: t0,
                last_seen: t0 + Duration::seconds(205),
                measurements_json: &push_n_val,
                benign_checks_json: &checks,
                baseline_version: 1,
                front_door_json: &None,
                fused_signals_json: &empty_fused,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &None,
                persisted_revision: Some(1),
            },
        )
        .await
        .expect("merge push3 for differential check");
        let (diff_stored_json,): (serde_json::Value,) =
            sqlx::query_as("SELECT measurements_json FROM baseline_episodes WHERE id = $1")
                .bind(diff_ep_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let diff_stored_uids: Vec<String> =
            serde_json::from_value::<Vec<BaselineMeasurementRecord>>(diff_stored_json)
                .unwrap()
                .into_iter()
                .map(|m| m.deviation_uid)
                .collect();
        assert_eq!(
            &diff_stored_uids[0..diff_expected_priv_uids.len()],
            diff_expected_priv_uids.as_slice(),
            "PostgreSQL 17 ranking MUST match Rust is_measurement_rank_privileged on all {} differential cases",
            diff_cases.len()
        );
        for (idx, c) in diff_cases.iter().enumerate() {
            if !c.4 {
                assert!(
                    !diff_stored_uids.contains(&format!("diff_{idx:02}")),
                    "non-privileged low-surprise case diff_{idx:02} ({}, {}) must be evicted by PG",
                    c.0,
                    c.1
                );
            }
        }
        let _ = sqlx::query("DELETE FROM baseline_episodes WHERE id = $1")
            .bind(diff_ep_id)
            .execute(&pool)
            .await;

        // 3. Divergent stale-revision writer (CAS=1 while DB is at Rev 2!) submitting count=66 ->
        //    PG MUST reject and clear `cross_source_evidence_json = NULL`!
        let _ = corr.ingest(mk_dev("u66", "process.host_process", "bin_66", "aws_cloudtrail", 11.0, false, 80));
        let ep_v3 = corr.episode_by_id(ep_id).unwrap().clone();
        let cs_stale = Some(serde_json::json!({"evaluated": true, "episodeRevision": 0, "evidence": {"sources": ["stale"]}}));
        let v3_fams: Vec<String> = ep_v3.families.iter().cloned().collect();
        let v3_rels: Vec<String> = ep_v3.relations.iter().cloned().collect();
        let v3_origs: Vec<String> = ep_v3.origin_source_types.iter().cloned().collect();
        let v3_meas_val = serde_json::to_value(&ep_v3.measurements).unwrap();
        execute_episode_upsert_with_fallback(
            &pool,
            EpisodeUpsertBindParams {
                id: ep_id,
                tenant_id: &tenant,
                fingerprint: &fp,
                title: &ep_v3.title,
                primary_subject: &ep_v3.primary_subject,
                primary_subject_kind: &ep_v3.primary_subject_kind,
                families: &v3_fams,
                relations: &v3_rels,
                deviation_count: ep_v3.deviation_count,
                max_surprise_bits: ep_v3.max_surprise_bits,
                priority_score: ep_v3.priority_score,
                coverage: &ep_v3.coverage,
                active_days: ep_v3.active_days,
                shadow: ep_v3.shadow,
                privileged: ep_v3.privileged,
                origin_source_types: &v3_origs,
                safe_exemplar_uids: &ep_v3.exemplar_event_uids,
                safe_legacy_exemplar_uids: &ep_v3.exemplar_event_uids,
                first_seen: ep_v3.first_seen,
                last_seen: ep_v3.last_seen,
                measurements_json: &v3_meas_val,
                benign_checks_json: &checks,
                baseline_version: ep_v3.baseline_version,
                front_door_json: &None,
                fused_signals_json: &empty_fused,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &cs_stale,
                persisted_revision: Some(1), // STALE CAS (DB is at 2)!
            },
        )
        .await
        .expect("stale CAS upsert");

        let (rev3, cs_stored_v3): (i64, Option<serde_json::Value>) = sqlx::query_as(
            "SELECT revision, cross_source_evidence_json FROM baseline_episodes WHERE id = $1",
        )
        .bind(ep_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(rev3, 3);
        assert!(
            cs_stored_v3.is_none(),
            "stale CAS writer at 64-cap MUST fail closed and clear cross_source_evidence_json to NULL"
        );

        let _ = sqlx::query("DELETE FROM baseline_episodes WHERE id = $1")
            .bind(ep_id)
            .execute(&pool)
            .await;
    }

    #[test]
    fn blocker5_backlog_preserves_overlap_and_dedups_exact_ingest_ms_uid_pairs() {
        let now = Utc::now();
        let frontier_wm = (now - Duration::minutes(10)).timestamp_millis();

        // 1. Steady-state frontier mode (`NAN-6268`) preserves the full bounded safety overlap
        //    (`BACKLOG_SAFETY_OVERLAP_SECS`) for Phase 1 while setting `forward_cursor` to the
        //    frontier watermark so Phase 2 scans only incremental new deviations!
        let norm_plan = compute_tick_scan_plan(Some(frontier_wm), None, now);
        assert!(!norm_plan.resuming_backlog);
        assert_eq!(norm_plan.forward_cursor, Some((frontier_wm, None)));
        assert_eq!(
            norm_plan.window_start.timestamp_millis(),
            frontier_wm - BACKLOG_SAFETY_OVERLAP_SECS * 1_000
        );

        // 2. Backlog catch-up mode NEVER drops overlap to zero!
        let cursor_ms = (now - Duration::hours(2)).timestamp_millis();
        let backlog_plan =
            compute_tick_scan_plan(Some(frontier_wm), Some((cursor_ms, Some("uid-5000".into()))), now);
        assert!(backlog_plan.resuming_backlog);
        assert_eq!(
            backlog_plan.window_start.timestamp_millis(),
            cursor_ms - BACKLOG_SAFETY_OVERLAP_SECS * 1_000
        );
        assert!(
            backlog_plan.window_start.timestamp_millis() < cursor_ms,
            "backlog overlap start must be strictly before forward cursor"
        );
        assert_eq!(
            backlog_plan.forward_cursor,
            Some((cursor_ms, Some("uid-5000".into())))
        );

        // 3. Descending overlap query parses cleanly & retreats monotonically without looping!
        let overlap_min = backlog_plan.window_start.timestamp_millis();
        let oq1 = build_deviations_overlap_query(overlap_min, cursor_ms, None, None, None).unwrap();
        assert!(oq1.contains(&format!("ingest_time_ms>={overlap_min}")));
        assert!(oq1.contains(&format!("ingest_time_ms<={cursor_ms}")));
        assert!(oq1.contains("sort -ingest_time_ms, -metadata.uid"));
        assert!(nanosiem_core::query::parse_query(&oq1).is_ok(), "oq1 failed: {oq1}");

        let oq2 = build_deviations_overlap_query(
            overlap_min,
            cursor_ms,
            Some("uid-2500"),
            None,
            None,
        )
        .unwrap();
        assert!(oq2.contains("metadata.uid<\"uid-2500\""));
        assert!(nanosiem_core::query::parse_query(&oq2).is_ok(), "oq2 failed: {oq2}");

        assert_eq!(
            retreat_ingest_page_cursor(overlap_min, cursor_ms, Some("uid-2500"), cursor_ms, Some("uid-1000")),
            Some((cursor_ms, Some("uid-1000".into())))
        );
        assert_eq!(
            retreat_ingest_page_cursor(overlap_min, cursor_ms, Some("uid-1000"), cursor_ms, Some("uid-1000")),
            Some((cursor_ms - 1, None))
        );
        assert_eq!(
            retreat_ingest_page_cursor(overlap_min, overlap_min, Some("uid-0001"), overlap_min, Some("uid-0001")),
            None
        );

        // 4. Exact `(ingest_time_ms, tenant_id, uid)` dedup preserves distinct same-ms UIDs
        //    and catches late-published rows landing behind the backlog cursor!
        let mut seen = SeenDeviationCache::new(100);
        let same_ms = cursor_ms - 15_000;
        assert!(!seen.contains("tenant-a", same_ms, "uid-aaa"));
        assert!(seen.insert("tenant-a", same_ms, "uid-aaa"));
        // Exact duplicate is skipped:
        assert!(seen.contains("tenant-a", same_ms, "uid-aaa"));
        // Distinct UID at the EXACT SAME millisecond is NOT dropped:
        assert!(!seen.contains("tenant-a", same_ms, "uid-bbb"));
        assert!(seen.insert("tenant-a", same_ms, "uid-bbb"));
        // Same UID in a different tenant is NOT dropped:
        assert!(!seen.contains("tenant-b", same_ms, "uid-aaa"));
        assert!(seen.insert("tenant-b", same_ms, "uid-aaa"));
        // Late-published row at `cursor_ms - 60_000` (inside backlog overlap) is NOT in seen:
        let late_ms = cursor_ms - 60_000;
        assert!(!seen.contains("tenant-a", late_ms, "uid-late-published"));
        assert_eq!(seen.len(), 3);
    }

    #[test]
    fn blocker8_structural_sqlstate_classification_and_failsafe_cursor_hold() {
        // 1. Structural SQLSTATE classification:
        //    ONLY permanent data-poison codes (`22*`, `23502`, `23503`, `23514`, `23P01`) -> Poison.
        for poison_code in ["22021", "22001", "22003", "22P02", "23502", "23503", "23514", "23P01"]
        {
            assert_eq!(
                classify_sqlstate(Some(poison_code)),
                PersistErrorClass::Poison,
                "SQLSTATE {poison_code} must classify as Poison"
            );
            let e = EpisodePersistError::from_sqlx("upsert", mock_db_sqlx_err(Some(poison_code), "bad data"));
            assert_eq!(e.class, PersistErrorClass::Poison);
            assert_eq!(e.sqlstate.as_deref(), Some(poison_code));
        }

        //    ALL transient DB/contention/resource codes AND unknown/missing codes -> Transient (fail-safe!).
        for transient_code in [
            Some("40001"), // serialization_failure
            Some("40P01"), // deadlock_detected
            Some("55P03"), // lock_not_available
            Some("53100"), // disk_full
            Some("53200"), // out_of_memory
            Some("53300"), // too_many_connections
            Some("57P01"), // admin_shutdown
            Some("08006"), // connection_failure
            Some("25006"), // read_only_sql_transaction
            Some("99XYZ"), // unlisted/unknown SQLSTATE -> fail-safe Transient!
            None,          // missing SQLSTATE -> fail-safe Transient!
        ] {
            assert_eq!(
                classify_sqlstate(transient_code),
                PersistErrorClass::Transient,
                "SQLSTATE {transient_code:?} must fail-safe to Transient"
            );
            let e = EpisodePersistError::from_sqlx(
                "upsert",
                mock_db_sqlx_err(transient_code, "some unlisted postgres failure"),
            );
            assert_eq!(e.class, PersistErrorClass::Transient);
        }

        //    Non-database sqlx pool/IO errors -> Transient; serde/Encode -> Poison.
        assert_eq!(
            EpisodePersistError::from_sqlx("upsert", sqlx::Error::PoolTimedOut).class,
            PersistErrorClass::Transient
        );
        assert_eq!(
            EpisodePersistError::from_sqlx("upsert", sqlx::Error::PoolClosed).class,
            PersistErrorClass::Transient
        );
        let serde_err = serde_json::from_str::<serde_json::Value>("{invalid").unwrap_err();
        assert_eq!(
            EpisodePersistError::serialization("serialize", serde_err).class,
            PersistErrorClass::Poison
        );

        // 2. Cursor-hold semantics:
        let now = Utc::now();
        let mk_dev = |uid: &str, subject: &str| DeviationInput {
            deviation_uid: uid.to_string(),
            tenant_id: "default".to_string(),
            event_time: now,
            ingest_time: now,
            relation: "process.host_process".to_string(),
            family: "process".to_string(),
            subject: subject.to_string(),
            subject_kind: "host".to_string(),
            object: "curl".to_string(),
            observed: 1.0,
            expected: 0.0,
            peer_expected: 0.0,
            surprise_bits: 9.0,
            active_days: 15,
            coverage: "established".to_string(),
            baseline_version: 1,
            shadow: false,
            privileged: false,
            origin_source_type: "sysmon".to_string(),
            exemplar_event_uids: vec![],
            link_keys: vec![],
            privileged_budget_30d: 0,
            parser_quarantined: false,
            fast_lane_ewma: 0.0,
            lexical_perplexity_bits: 0.0,
            raw_device_hostname: None,
            cohort_id: None,
        };

        // (a) 1 succeeded + 1 transient failure MUST HOLD CURSOR (should_hold_cursor() == true)!
        let mut corr_a = EpisodeCorrelator::new(64, DEFAULT_HUB_DEGREE_THRESHOLD);
        let mut undo_a = HashMap::new();
        let ok_id = corr_a
            .ingest_tracking_undo_at(mk_dev("d-ok", "host-1"), now, &mut undo_a)
            .episode_id();
        let deadlock_id = corr_a
            .ingest_tracking_undo_at(mk_dev("d-dl", "host-2"), now, &mut undo_a)
            .episode_id();
        let rec_a = reconcile_episode_persist_results(
            &mut corr_a,
            &mut undo_a,
            vec![
                (ok_id, Ok(())),
                (
                    deadlock_id,
                    Err(EpisodePersistError::from_sqlx(
                        "upsert",
                        mock_db_sqlx_err(Some("40P01"), "deadlock detected"),
                    )),
                ),
            ],
        );
        assert_eq!(rec_a.persisted_ok, 1);
        assert_eq!(rec_a.transient_failed, 1);
        assert!(
            rec_a.should_hold_cursor(),
            "1 ok + 1 transient failure MUST hold watermark/backlog cursor"
        );
        assert!(corr_a.episode_by_id(ok_id).is_some());
        assert!(corr_a.episode_by_id(deadlock_id).is_none());

        // (b) 1 succeeded + 1 unlisted/unknown DB error MUST HOLD CURSOR!
        let mut corr_b = EpisodeCorrelator::new(64, DEFAULT_HUB_DEGREE_THRESHOLD);
        let mut undo_b = HashMap::new();
        let ok_id_b = corr_b
            .ingest_tracking_undo_at(mk_dev("d-ok-b", "host-1"), now, &mut undo_b)
            .episode_id();
        let unknown_id = corr_b
            .ingest_tracking_undo_at(mk_dev("d-unk", "host-2"), now, &mut undo_b)
            .episode_id();
        let rec_b = reconcile_episode_persist_results(
            &mut corr_b,
            &mut undo_b,
            vec![
                (ok_id_b, Ok(())),
                (
                    unknown_id,
                    Err(EpisodePersistError::from_sqlx(
                        "upsert",
                        mock_db_sqlx_err(Some("XX000"), "unlisted internal backend error"),
                    )),
                ),
            ],
        );
        assert!(
            rec_b.should_hold_cursor(),
            "unlisted/unknown DB error MUST fail-safe and hold cursor"
        );

        // (c) 1 succeeded + 1 genuine poison SQLSTATE 22021 quarantines poison & allows cursor advance!
        let mut corr_c = EpisodeCorrelator::new(64, DEFAULT_HUB_DEGREE_THRESHOLD);
        let mut undo_c = HashMap::new();
        let ok_id_c = corr_c
            .ingest_tracking_undo_at(mk_dev("d-ok-c", "host-1"), now, &mut undo_c)
            .episode_id();
        let poison_id = corr_c
            .ingest_tracking_undo_at(mk_dev("d-poison", "host-2"), now, &mut undo_c)
            .episode_id();
        let rec_c = reconcile_episode_persist_results(
            &mut corr_c,
            &mut undo_c,
            vec![
                (ok_id_c, Ok(())),
                (
                    poison_id,
                    Err(EpisodePersistError::from_sqlx(
                        "upsert",
                        mock_db_sqlx_err(Some("22021"), "invalid byte sequence for encoding UTF8"),
                    )),
                ),
            ],
        );
        assert_eq!(rec_c.persisted_ok, 1);
        assert_eq!(rec_c.poison_failed, 1);
        assert_eq!(rec_c.transient_failed, 0);
        assert!(
            !rec_c.should_hold_cursor(),
            "genuine SQLSTATE 22021 poison error must quarantine poison episode and allow cursor advance"
        );
        assert!(corr_c.episode_by_id(ok_id_c).is_some());
        assert!(corr_c.episode_by_id(poison_id).is_none());
    }

    #[tokio::test]
    async fn multi_tenant_frontier_scan_discovers_and_scans_each_tenant_with_own_binding() {
        use std::sync::Arc;
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::{DualPool, SearchService};

        let dir = tempfile::tempdir().expect("tempdir");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let stid = deterministic_source_type_id("aws_cloudtrail");

        let mk_dev_rec = |tenant: &str, subject: &str, obj: &str, seq: u64, offset_ms: i64| {
            let ts_ms = now_ms - offset_ms;
            let id = mint_uuidv8(ts_ms, DEVIATION_CLASS_UID, stid, seq);
            let uid = Uuid::from_bytes(id).to_string();
            let payload = serde_json::json!({
                "class_uid": DEVIATION_CLASS_UID,
                "category_uid": 2,
                "activity_id": 1,
                "type_uid": 209901,
                "severity_id": 3,
                "time": ts_ms,
                "metadata": {
                    "version": "1.10.0",
                    "uid": uid,
                    "log_source": "aws_cloudtrail"
                },
                "deviation": {
                    "tenant_id": tenant,
                    "relation": "cloud.privileged_op",
                    "family": "cloud_iam",
                    "subject": subject,
                    "object": obj,
                    "surprise_bits": 14.0,
                    "active_days": 20,
                    "coverage": "established",
                    "privileged": true,
                    "shadow": false,
                    "origin_source_type": "aws_cloudtrail"
                }
            });
            OcsfRecord {
                id,
                event_time_ms: ts_ms,
                ingest_time_ms: ts_ms + 5,
                class_uid: DEVIATION_CLASS_UID,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "aws_cloudtrail".to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };

        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        for (seg_name, tenant, subject, obj, seq) in [
            ("dev_tenant_alpha", "tenant-alpha", "alice@alpha", "iam:CreateAccessKey", 1),
            ("dev_tenant_beta", "tenant-beta", "bob@beta", "sts:AssumeRole", 2),
        ] {
            let rec = mk_dev_rec(tenant, subject, obj, seq, 5_000);
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.path().join(format!("{seg_name}.seg")),
                vec![rec],
                WriterConfig {
                    segment_id: seg_name.to_string(),
                    tenant_id: tenant.to_string(),
                    ..Default::default()
                },
            )
            .expect("write deviation segment");
            coord
                .commit_segment(
                    ManifestSegmentEntry::from_meta(&meta, format!("{seg_name}.seg"), "l0"),
                    None,
                )
                .expect("commit deviation segment");
        }

        let backend = Arc::new(NanoOcsfBackend::open(dir.path()).expect("open nano-ocsf"));

        // 1. Metadata snapshot discovery finds BOTH non-default tenants!
        let snap = backend.metadata_snapshot().expect("metadata snapshot");
        let discovered = collect_deviation_tenants_from_metadata_snapshot(&snap);
        assert!(discovered.contains("tenant-alpha"));
        assert!(discovered.contains("tenant-beta"));

        let executor = Arc::new(crate::state::nano_search_executor::NanoOcsfCoreSearchExecutor::new(
            Arc::clone(&backend),
        ));
        let dual = DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/unused")
            .expect("lazy dual pool");
        let search_service = SearchService::with_dual_pool(&dual).with_external_executor(executor);

        let min_ingest_ms = now_ms - 60_000;
        let mk_req = || SearchRequest {
            query: build_deviations_scan_query(min_ingest_ms, None, None, None).unwrap(),
            time_range: TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(5)),
            limit: Some(100),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("background".to_string()),
            dataset: Some("deviations".to_string()),
            deep_scan: None,
        };

        // 2. Unbound search collapses to default tenant and sees 0 rows from alpha/beta.
        let unbound = search_service
            .search(mk_req(), &ScopeSet::unrestricted())
            .await
            .expect("unbound search");
        assert!(
            unbound.results.is_empty(),
            "unbound search must fail closed to default tenant and not see non-default tenants"
        );

        // 3. Scanning each discovered tenant via `search_for_tenant` retrieves ONLY that
        //    tenant's deviation and correlates BOTH tenants cleanly!
        let alpha_rows = search_for_tenant(&search_service, "tenant-alpha", mk_req())
            .await
            .expect("alpha scan");
        assert_eq!(alpha_rows.len(), 1);
        let alpha_dev =
            parse_deviation_row_with_ingest_time(&alpha_rows[0], "tenant-alpha").unwrap();
        assert_eq!(alpha_dev.tenant_id, "tenant-alpha");
        assert_eq!(alpha_dev.subject, "alice@alpha");

        let beta_rows = search_for_tenant(&search_service, "tenant-beta", mk_req())
            .await
            .expect("beta scan");
        assert_eq!(beta_rows.len(), 1);
        let beta_dev = parse_deviation_row_with_ingest_time(&beta_rows[0], "tenant-beta").unwrap();
        assert_eq!(beta_dev.tenant_id, "tenant-beta");
        assert_eq!(beta_dev.subject, "bob@beta");

        // 3b. Verify descending backlog overlap query executes cleanly against real NanoOcsfBackend
        //     and retrieves a row published inside `[cursor - 5m, cursor]` for tenant-alpha!
        let fwd_cursor_ms = now_ms - 1_000;
        let overlap_min_ms = fwd_cursor_ms - BACKLOG_SAFETY_OVERLAP_SECS * 1_000;
        let overlap_req = SearchRequest {
            query: build_deviations_overlap_query(overlap_min_ms, fwd_cursor_ms, None, None, None)
                .unwrap(),
            time_range: TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(5)),
            limit: Some(100),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("background".to_string()),
            dataset: Some("deviations".to_string()),
            deep_scan: None,
        };
        let overlap_rows = search_for_tenant(&search_service, "tenant-alpha", overlap_req)
            .await
            .expect("alpha overlap scan");
        assert_eq!(
            overlap_rows.len(),
            1,
            "backlog safety overlap query must retrieve late-published row behind forward cursor"
        );
        let overlap_dev =
            parse_deviation_row_with_ingest_time(&overlap_rows[0], "tenant-alpha").unwrap();
        assert_eq!(overlap_dev.subject, "alice@alpha");

        // 4. Per-tenant backlog cursor resolution keeps tenants isolated while preserving
        //    single-tenant fallback from legacy `__global__` cursor on `default`.
        let mut cursors: HashMap<String, (i64, Option<String>)> = HashMap::new();
        cursors.insert(
            CORRELATOR_BACKLOG_TENANT.to_string(),
            (1_735_000_000_000, Some("legacy-u".into())),
        );
        cursors.insert(
            "tenant-alpha".to_string(),
            (1_735_000_123_000, Some("alpha-u".into())),
        );
        assert_eq!(
            resolve_tenant_backlog_cursor("default", "default", &cursors),
            (Some((1_735_000_000_000, Some("legacy-u".into()))), true)
        );
        assert_eq!(
            resolve_tenant_backlog_cursor("tenant-alpha", "default", &cursors),
            (Some((1_735_000_123_000, Some("alpha-u".into()))), false)
        );
        assert_eq!(
            resolve_tenant_backlog_cursor("tenant-beta", "default", &cursors),
            (None, false)
        );
    }

    #[test]
    fn rc5_cohort_scoped_peer_rollout_filters_cross_cohort_peers_and_honors_tag_overrides() {
        let snap = Tier0AssetSnapshot::default();

        // Structured workstation hostname `ws-fin-412` requires matching `ws-<A>-<N>` peers;
        // 4 database servers (`srv-db-01..04`) MUST NOT auto-excuse a finance workstation!
        let req_cohort = resolve_host_rollout_cohort("ws-fin-412", "host", None);
        assert_eq!(req_cohort.as_deref(), Some("ws-<a>-<n>"));

        let cross_cohort_rows = vec![
            serde_json::json!({"deviation": {"subject": "srv-db-01", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "srv-db-02", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "srv-db-03", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "ws-fin-412", "tenant_id": "default"}}),
        ];
        assert_eq!(
            count_qualifying_rollout_peers(
                &cross_cohort_rows,
                "default",
                "ws-fin-412",
                req_cohort.as_deref(),
                &snap,
            ),
            0,
            "server-cohort peers must NOT count toward workstation peer rollout"
        );

        let same_cohort_rows = vec![
            serde_json::json!({"deviation": {"subject": "ws-eng-101", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "ws-hr-202", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "ws-fin-303", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "srv-db-01", "tenant_id": "default"}}),
        ];
        assert_eq!(
            count_qualifying_rollout_peers(
                &same_cohort_rows,
                "default",
                "ws-fin-412",
                req_cohort.as_deref(),
                &snap,
            ),
            3
        );

        // Explicit cohort tag override groups mixed hostname shapes cleanly.
        let mut tagged_snap = Tier0AssetSnapshot::default();
        for h in ["lt-fin-01", "mac-cfo", "ws-fin-999"] {
            tagged_snap.cohort_overrides.insert(
                ("default".into(), "host".into(), h.into()),
                "finance-endpoints".into(),
            );
        }
        let tagged_cohort =
            resolve_host_rollout_cohort("ws-fin-412", "host", Some("finance-endpoints"));
        assert_eq!(tagged_cohort.as_deref(), Some("finance-endpoints"));
        let mixed_rows = vec![
            serde_json::json!({"deviation": {"subject": "lt-fin-01", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "mac-cfo", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "ws-fin-999", "tenant_id": "default"}}),
            serde_json::json!({"deviation": {"subject": "ws-eng-101", "tenant_id": "default"}}),
        ];
        assert_eq!(
            count_qualifying_rollout_peers(
                &mixed_rows,
                "default",
                "ws-fin-412",
                tagged_cohort.as_deref(),
                &tagged_snap,
            ),
            3
        );

        // Unstructured single-label hostnames (`single:<A>`) and non-host subjects return `None`.
        assert_eq!(resolve_host_rollout_cohort("zzblah", "host", None), None);
        assert_eq!(resolve_host_rollout_cohort("alice", "user", None), None);
    }

    #[test]
    fn rc5_noisy_subject_throttling_damps_chattering_boxes_without_starving_normal_or_tier0() {
        let now = Utc::now();
        let mut tracker = NoisySubjectTracker::new(4, 6);

        // 5 opens in 24h -> not yet damped (1.0).
        for i in 0..5 {
            tracker.record_open("default", "noisy-box-01", now - Duration::minutes(i * 10));
        }
        assert_eq!(
            tracker.damping_for("default", "noisy-box-01", false, false, now),
            1.0
        );

        // 6th open in 24h -> non-privileged, non-Tier-0 gets damped to 0.5!
        tracker.record_open("default", "noisy-box-01", now);
        assert_eq!(
            tracker.damping_for("default", "noisy-box-01", false, false, now),
            0.5
        );
        // Privileged OR Tier-0 subjects are NEVER damped even past threshold!
        assert_eq!(
            tracker.damping_for("default", "noisy-box-01", true, false, now),
            1.0
        );
        assert_eq!(
            tracker.damping_for("default", "noisy-box-01", false, true, now),
            1.0
        );

        // Capacity bound (`max_keys = 4`) is strictly enforced.
        for i in 0..10 {
            tracker.record_open("default", &format!("box-{i}"), now);
        }
        assert!(tracker.len() <= 4);

        // Sorting places normal urgent episodes STRICTLY ahead of noisy damped episodes
        // even if the noisy box had a higher raw score before damping!
        let mut corr = EpisodeCorrelator::new(64, DEFAULT_HUB_DEGREE_THRESHOLD);
        let mk = |uid: &str, subject: &str, surprise: f64| DeviationInput {
            deviation_uid: uid.into(),
            tenant_id: "default".into(),
            relation: "process.host_process".into(),
            family: "process".into(),
            subject: subject.into(),
            subject_kind: "host".into(),
            object: "curl".into(),
            observed: 1.0,
            expected: 0.0,
            peer_expected: 0.0,
            surprise_bits: surprise,
            active_days: 20,
            coverage: "established".into(),
            baseline_version: 1,
            shadow: false,
            privileged: false,
            origin_source_type: "sysmon".into(),
            parser_quarantined: false,
            fast_lane_ewma: 0.0,
            lexical_perplexity_bits: 0.0,
            privileged_budget_30d: 0,
            event_time: now,
            ingest_time: now,
            exemplar_event_uids: vec![],
            link_keys: vec![],
            raw_device_hostname: None,
            cohort_id: None,
        };
        let noisy_id = corr.ingest(mk("n1", "noisy-box-01", 20.0)).episode_id();
        let normal_id = corr.ingest(mk("ok1", "quiet-box-02", 7.0)).episode_id();
        let mut noisy_ep = corr.episode_by_id(noisy_id).unwrap().clone();
        let normal_ep = corr.episode_by_id(normal_id).unwrap().clone();
        noisy_ep.apply_noisy_subject_damping(0.5);
        assert!(noisy_ep.priority_score > normal_ep.priority_score);

        let mut eps = vec![noisy_ep, normal_ep];
        sort_touched_episodes_for_persistence(&mut eps);
        assert_eq!(
            eps[0].primary_subject, "quiet-box-02",
            "normal episode must sort ahead of noisy damped episode to protect enrichment budget"
        );
        assert_eq!(eps[1].primary_subject, "noisy-box-01");
    }

    #[test]
    fn rc5_tier0_cache_lookup_and_promotion_rules() {
        let mut snap = Tier0AssetSnapshot::default();
        snap.tier0_tenant
            .insert(("acme".into(), "host".into(), "dc01.corp.local".into()));
        snap.tier1_tenant
            .insert(("acme".into(), "host".into(), "app-01".into()));
        snap.cohort_overrides.insert(
            ("acme".into(), "host".into(), "dc01.corp.local".into()),
            "domain-controllers".into(),
        );
        snap.tier0_global
            .insert(("user".into(), "alice@corp.local".into()));

        let raw_pods: BTreeSet<String> = ["dc01.corp.local".to_string()].into_iter().collect();
        assert!(snap.is_tier0("acme", "host", "dc01", &raw_pods));
        assert_eq!(snap.asset_tier_for("acme", "host", "dc01", &raw_pods), Some("tier0"));
        assert_eq!(
            snap.cohort_override("acme", "host", "dc01", &raw_pods),
            Some("domain-controllers")
        );
        // Tenant isolation: `globex` does NOT inherit `acme`'s tenant-scoped Tier-0 tag!
        assert!(!snap.is_tier0("globex", "host", "dc01", &raw_pods));
        assert_eq!(
            snap.asset_tier_for("acme", "host", "app-01", &BTreeSet::new()),
            Some("tier1")
        );
        // Global `user_registry` privileged user matches both `user` and `principal`!
        assert!(snap.is_tier0("globex", "principal", "alice@corp.local", &BTreeSet::new()));

        // Tier-0 promotion multiplies priority_score by 1.5 and promotes shadow when surprise >= 6.0.
        let mut score = 10.0;
        let mut shadow = true;
        apply_tier0_promotion(&mut score, &mut shadow, 6.0, true);
        assert_eq!(score, 15.0);
        assert!(!shadow, "Tier-0 shadow episode with surprise >= 6.0 must promote to shadow=false");

        // Below 6.0 bits, score still boosts 1.5x while shadow stays true.
        let mut low_score = 8.0;
        let mut low_shadow = true;
        apply_tier0_promotion(&mut low_score, &mut low_shadow, 5.5, true);
        assert_eq!(low_score, 12.0);
        assert!(low_shadow);
    }

    #[test]
    fn rc5_weak_signal_fusion_rbac_source_union_boost_and_raw_hostname_queries() {
        // 1. Weak-signal fusion query parses cleanly for host (with raw K8s pod), user, and IP,
        //    and fails closed on wildcard injection!
        let host_q = build_weak_signal_fusion_query(
            "host",
            "checkout-api",
            Some("checkout-api-6d8f9b7c4-x9k2p"),
        )
        .expect("host fusion query");
        assert!(host_q.contains("class_uid=2004 severity_id<=3"));
        assert!(host_q.contains("device.hostname=\"checkout-api\""));
        assert!(host_q.contains("device.hostname=\"checkout-api-6d8f9b7c4-x9k2p\""));
        assert!(host_q.ends_with("| head 20"));
        assert!(nanosiem_core::query::parse_query(&host_q).is_ok());

        let user_q = build_weak_signal_fusion_query("user", "alice", None).expect("user fusion query");
        assert!(user_q.contains("actor.user.name=\"alice\" OR user.name=\"alice\""));
        assert!(nanosiem_core::query::parse_query(&user_q).is_ok());

        let ip_q = build_weak_signal_fusion_query("src_ip", "198.51.100.77", None).expect("ip fusion query");
        assert!(ip_q.contains("src_endpoint.ip=\"198.51.100.77\""));
        assert!(nanosiem_core::query::parse_query(&ip_q).is_ok());

        assert!(build_weak_signal_fusion_query("host", "web*", None).is_none());

        // 2. Raw hostname front-door query includes both folded and raw pod hostnames safely.
        let fd_q = build_host_class_query_with_raw(
            1007,
            "checkout-api",
            Some("checkout-api-6d8f9b7c4-x9k2p"),
            200,
        )
        .expect("front-door raw host query");
        assert!(fd_q.contains("device.hostname=\"checkout-api\" OR device.hostname=\"checkout-api-6d8f9b7c4-x9k2p\""));
        assert!(nanosiem_core::query::parse_query(&fd_q).is_ok());

        // 3. Weak-signal fusion RBAC source union, priority boost (capped at 3*4=12), shadow promotion,
        //    exemplar UID append cap (4), and high-severity (>3) exclusion!
        let now_ms = Utc::now().timestamp_millis();
        let rows = vec![
            serde_json::json!({
                "time": now_ms,
                "class_uid": 2004,
                "severity_id": 2,
                "severity": "Low",
                "metadata": { "uid": "find-1", "log_source": "signals" },
                "finding_info": {
                    "uid": "f1",
                    "title": "Suspicious Recon Tool",
                    "data_sources": ["hr_audit", "linux_auditd"],
                    "analytic": { "uid": "rule-recon", "name": "Suspicious Recon Tool" }
                }
            }),
            serde_json::json!({
                "time": now_ms + 1_000,
                "class_uid": 2004,
                "severity_id": 3,
                "severity": "Medium",
                "metadata": { "uid": "find-2", "log_source": "aws_guardduty" },
                "finding_info": {
                    "uid": "rule-gd",
                    "title": "Recon:EC2/PortProbe"
                }
            }),
            serde_json::json!({
                "time": now_ms + 2_000,
                "class_uid": 2004,
                "severity_id": 1,
                "metadata": { "uid": "find-3" },
                "unmapped": {
                    "rule_id": "rule-info-3",
                    "rule_name": "Info Signal 3",
                    "origin_source_types": ["restricted_finance_logs"]
                }
            }),
            serde_json::json!({
                "time": now_ms + 3_000,
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "find-4", "log_source": "zeek" },
                "finding_info": { "uid": "rule-4", "title": "Rule 4" }
            }),
            serde_json::json!({
                "time": now_ms + 4_000,
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "find-5", "log_source": "zeek" },
                "finding_info": { "uid": "rule-5", "title": "Rule 5" }
            }),
            // Severity 4 (High) must be skipped by weak-signal fusion!
            serde_json::json!({
                "time": now_ms + 5_000,
                "class_uid": 2004,
                "severity_id": 4,
                "metadata": { "uid": "find-high-skip", "log_source": "should_not_leak" },
                "finding_info": { "uid": "rule-high", "title": "High Rule" }
            }),
        ];

        let mut families: BTreeSet<String> = ["process".to_string()].into_iter().collect();
        let mut exemplars: Vec<String> = vec!["evt-base".to_string()];
        let mut score = 6.0;
        let mut shadow = true;

        let fused = fuse_weak_detection_signals(
            &rows,
            &[],
            &mut families,
            &mut exemplars,
            &mut score,
            &mut shadow,
            5.5,
        );

        assert_eq!(fused.len(), 5);
        assert!(families.contains("detection_signal"));
        // 5 distinct rules -> capped at 3 * 4.0 = +12.0 => 6.0 + 12.0 = 18.0!
        assert_eq!(score, 18.0);
        // max_surprise_bits = 5.5 >= 5.0 -> promoted out of shadow!
        assert!(!shadow);
        // Up to 4 finding UIDs appended (+ 1 existing = 5 total).
        assert_eq!(exemplars.len(), 5);
        assert!(!exemplars.contains(&"find-5".to_string()));
        assert!(!exemplars.contains(&"find-high-skip".to_string()));

        // Each `FusedRuleSignal` retains its own `source_type` so API & triage layers filter
        // per-viewer without polluting `episode.origin_source_types`!
        assert_eq!(fused[0].source_type.as_deref(), Some("hr_audit"));
        assert_eq!(fused[1].source_type.as_deref(), Some("aws_guardduty"));
        assert_eq!(fused[2].source_type.as_deref(), Some("restricted_finance_logs"));
        assert_eq!(fused[3].source_type.as_deref(), Some("zeek"));

        // Unattributed finding row without any source type stamps UNRESOLVED_SOURCE_SENTINEL
        // on the signal itself (fail closed for restricted viewers, without hiding the episode!).
        let unattr = vec![serde_json::json!({
            "class_uid": 2004,
            "severity_id": 2,
            "finding_info": { "uid": "r-unattr", "title": "Unattributed" }
        })];
        let unattr_fused = fuse_weak_detection_signals(
            &unattr,
            &[],
            &mut BTreeSet::new(),
            &mut Vec::new(),
            &mut 5.0,
            &mut false,
            6.0,
        );
        assert_eq!(unattr_fused.len(), 1);
        assert_eq!(
            unattr_fused[0].source_type.as_deref(),
            Some(UNRESOLVED_SOURCE_SENTINEL)
        );

        // Anti-feedback-loop guard: baseline/deviation rules MUST NEVER be fused back in!
        let feedback_rows = vec![
            serde_json::json!({
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "fb-1", "log_source": "signals" },
                "finding_info": {
                    "uid": "baseline_anomaly_01",
                    "title": "Baseline Process Deviation",
                    "analytic": { "uid": "rule-baseline-1", "name": "Baseline Deviation Alert" }
                }
            }),
            serde_json::json!({
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "fb-2", "log_source": "deviations" },
                "finding_info": { "uid": "rule-custom-1", "title": "Custom Alert" }
            }),
            serde_json::json!({
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "fb-3", "log_source": "signals" },
                "unmapped": { "rule_id": "rule-3", "rule_name": "Normal Name", "dataset": "deviations" }
            }),
        ];
        let mut fb_families = BTreeSet::new();
        let mut fb_score = 5.0;
        let mut fb_shadow = true;
        let fb_fused = fuse_weak_detection_signals(
            &feedback_rows,
            &[],
            &mut fb_families,
            &mut Vec::new(),
            &mut fb_score,
            &mut fb_shadow,
            6.0,
        );
        assert!(fb_fused.is_empty(), "baseline/deviation rules must never be fused: {fb_fused:?}");
        assert!(!fb_families.contains("detection_signal"));
        assert_eq!(fb_score, 5.0);
        assert!(fb_shadow);

        // Verify compact N-1 schema SQL contracts for migrations 441 + 444 + 9000203 (`P1-13`, `NAN-6184`).
        assert!(SELECT_EPISODE_FOR_UPDATE_CURRENT_SQL.contains("cross_source_evidence_json"));
        assert!(INSERT_EPISODE_CURRENT_SQL.contains("fused_signals_json"));
        assert!(INSERT_EPISODE_CURRENT_SQL.contains("asset_tier"));
        assert!(INSERT_EPISODE_CURRENT_SQL.contains("entity_cohort"));
        assert!(INSERT_EPISODE_CURRENT_SQL.contains("cross_source_evidence_json"));
        assert!(UPDATE_EPISODE_CURRENT_SQL.contains("cross_source_evidence_json"));
        assert!(SELECT_EPISODE_FOR_UPDATE_PRE_444_SQL.contains("fused_signals_json"));
        assert!(!SELECT_EPISODE_FOR_UPDATE_PRE_444_SQL.contains("cross_source_evidence_json"));
        assert!(INSERT_EPISODE_PRE_444_SQL.contains("fused_signals_json"));
        assert!(!INSERT_EPISODE_PRE_444_SQL.contains("cross_source_evidence_json"));
        assert!(!SELECT_EPISODE_FOR_UPDATE_LEGACY_SQL.contains("fused_signals_json"));
        assert!(!SELECT_EPISODE_FOR_UPDATE_LEGACY_SQL.contains("cross_source_evidence_json"));
        assert!(!INSERT_EPISODE_LEGACY_SQL.contains("fused_signals_json"));
        assert!(!INSERT_EPISODE_LEGACY_SQL.contains("cross_source_evidence_json"));
        assert!(!UPDATE_EPISODE_LEGACY_SQL.contains("fused_signals_json"));
        assert!(!UPDATE_EPISODE_LEGACY_SQL.contains("cross_source_evidence_json"));

        // Exercise the REAL production `evaluate_cross_source_update` CAS + strict monotonic
        // frontier + `delta < 64` + canonical rank-aligned measurement guard directly!
        let base_ts = Utc.with_ymd_and_hms(2026, 5, 1, 0, 0, 0).unwrap();
        let sql_accepts_cross_source = |stored_rev: i64,
                                        stored_last_seen: i64,
                                        stored_dev_count: i32,
                                        stored_uids: &[&str],
                                        expected_rev: Option<i64>,
                                        incoming_last_seen: i64,
                                        incoming_dev_count: i32,
                                        incoming_uids: &[&str],
                                        incoming_has_cs: bool|
         -> bool {
            let mk_ranked_meas = |uids: &[&str]| {
                serde_json::Value::Array(
                    uids.iter()
                        .enumerate()
                        .map(|(idx, uid)| {
                            // Strictly descending surprise so rank order matches slice order.
                            serde_json::json!({
                                "deviationUid": uid,
                                "relation": "process.host_process",
                                "object": uid,
                                "surpriseBits": 100.0 - (idx as f64) * 0.5,
                                "privileged": false,
                                "privilegedBudget30d": 0
                            })
                        })
                        .collect(),
                )
            };
            let existing = ExistingEpisodeRow {
                families: vec!["process".into()],
                relations: vec!["process.host_process".into()],
                deviation_count: stored_dev_count,
                max_surprise_bits: 10.0,
                priority_score: 10.0,
                coverage: "established".into(),
                active_days: 14,
                shadow: false,
                privileged: false,
                revision: stored_rev,
                status: "open".into(),
                triaged_at: None,
                origin_source_types: vec!["sysmon".into()],
                exemplar_event_uids: Vec::new(),
                first_seen: base_ts,
                last_seen: base_ts + Duration::seconds(stored_last_seen),
                measurements_json: mk_ranked_meas(stored_uids),
                front_door_attribution_json: None,
                fused_signals_json: serde_json::json!([]),
                asset_tier: None,
                entity_cohort: None,
            };
            let fam = vec!["process".to_string()];
            let rel = vec!["process.host_process".to_string()];
            let orig = vec!["sysmon".to_string()];
            let empty_uids: Vec<String> = Vec::new();
            let empty_arr = serde_json::json!([]);
            let in_meas = mk_ranked_meas(incoming_uids);
            let cs = incoming_has_cs.then(|| serde_json::json!({"evaluated": true}));
            let p = EpisodeUpsertBindParams {
                id: Uuid::now_v7(),
                tenant_id: "acme",
                fingerprint: "fp-cs-unit",
                title: "t",
                primary_subject: "alice",
                primary_subject_kind: "host",
                families: &fam,
                relations: &rel,
                deviation_count: incoming_dev_count,
                max_surprise_bits: 10.0,
                priority_score: 10.0,
                coverage: "established",
                active_days: 14,
                shadow: false,
                privileged: false,
                origin_source_types: &orig,
                safe_exemplar_uids: &empty_uids,
                safe_legacy_exemplar_uids: &empty_uids,
                first_seen: base_ts,
                last_seen: base_ts + Duration::seconds(incoming_last_seen),
                measurements_json: &in_meas,
                benign_checks_json: &empty_arr,
                baseline_version: 1,
                front_door_json: &None,
                fused_signals_json: &empty_arr,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &cs,
                persisted_revision: expected_rev,
            };
            let res = evaluate_cross_source_update(
                &existing,
                &p,
                pg_timestamptz_micros(existing.last_seen),
                pg_timestamptz_micros(p.last_seen),
                stored_rev + 1,
            );
            if let Some(ref stamped) = res {
                assert_eq!(
                    stamped.get("episodeRevision").and_then(|v| v.as_i64()),
                    Some(stored_rev + 1)
                );
            }
            res.is_some()
        };
        // Step 1->2: Rev 10 had `{u1, u2}` (t=100, cnt=2); N-1 writer advanced to Rev 11 `{u1, u2, u3}` (t=200, cnt=3).
        // Step 3: Delayed v2.7.4 writer submits stale `{u1, u2}` (rev=10, t=100, cnt=2) -> REJECTED!
        assert!(!sql_accepts_cross_source(
            11,
            200,
            3,
            &["u1", "u2", "u3"],
            Some(10),
            100,
            2,
            &["u1", "u2"],
            true
        ));
        // Even with an earlier late deviation `{u0, u1, u2}` (t=100, cnt=3) -> REJECTED!
        assert!(!sql_accepts_cross_source(
            11,
            200,
            3,
            &["u1", "u2", "u3"],
            Some(10),
            100,
            3,
            &["u0", "u1", "u2"],
            true
        ));
        // Equal `(last_seen, deviation_count)` conflicting writer (`{u1, u4}` vs `{u1, u3}`) -> REJECTED!
        assert!(!sql_accepts_cross_source(
            11,
            200,
            2,
            &["u1", "u3"],
            Some(11),
            200,
            2,
            &["u1", "u4"],
            true
        ));
        // Equal `(last_seen, deviation_count)` with identical UIDs -> NOT strict progress -> REJECTED!
        assert!(!sql_accepts_cross_source(
            11,
            200,
            2,
            &["u1", "u3"],
            Some(11),
            200,
            2,
            &["u1", "u3"],
            true
        ));
        // Later timestamp WITHOUT stored `u3` (missed N-1 measurement!) -> REJECTED!
        assert!(!sql_accepts_cross_source(
            11,
            200,
            3,
            &["u1", "u2", "u3"],
            Some(11),
            300,
            3,
            &["u1", "u2", "u4"],
            true
        ));
        // Authoritative v2.7.4 writer at matching CAS rev 11 advancing `{u1, u2, u3}` -> `{u1, u2, u3, u4}` -> ACCEPTED!
        assert!(sql_accepts_cross_source(
            11,
            200,
            3,
            &["u1", "u2", "u3"],
            Some(11),
            300,
            4,
            &["u1", "u2", "u3", "u4"],
            true
        ));

        // P1-13 Round-5 64-measurement saturation concurrent-writer regression:
        // Stored row at Rev 11 has 64 measurements `[u1..=u64]` (strongest-first, count=64, t=200).
        let stored_64_owned: Vec<String> = (1..=64).map(|i| format!("u{i}")).collect();
        let stored_64: Vec<&str> = stored_64_owned.iter().map(String::as_str).collect();
        // Divergent writer that never observed Rev 11 (`expected_rev = Some(10)`, count=65, t=300)
        // omits `u64` and submits `[u1..=u63, u65]` -> MUST BE REJECTED (`NULL`)!
        let mut divergent_64: Vec<String> = (1..=63).map(|i| format!("u{i}")).collect();
        divergent_64.push("u65".to_string());
        let divergent_64_refs: Vec<&str> = divergent_64.iter().map(String::as_str).collect();
        assert!(
            !sql_accepts_cross_source(
                11,
                200,
                64,
                &stored_64,
                Some(10),
                300,
                65,
                &divergent_64_refs,
                true
            ),
            "divergent concurrent writer at 64-cap with stale revision MUST be rejected"
        );
        // Divergent writer even with matching rev if it omits a non-evictable entry (`u10` at ord 10 <= 63) -> REJECTED!
        let mut missing_non_tail: Vec<String> = (1..=64)
            .filter(|&i| i != 10)
            .map(|i| format!("u{i}"))
            .collect();
        missing_non_tail.push("u65".to_string());
        let missing_non_tail_refs: Vec<&str> =
            missing_non_tail.iter().map(String::as_str).collect();
        assert!(
            !sql_accepts_cross_source(
                11,
                200,
                64,
                &stored_64,
                Some(11),
                300,
                65,
                &missing_non_tail_refs,
                true
            ),
            "writer omitting a non-evictable measurement (ord 10 <= 63) at 64-cap MUST be rejected"
        );
        // Un-rehydrated writer (`expected_rev = None`) at 64-cap -> REJECTED!
        assert!(
            !sql_accepts_cross_source(
                11,
                200,
                64,
                &stored_64,
                None,
                300,
                65,
                &divergent_64_refs,
                true
            ),
            "un-rehydrated writer with None expected_rev MUST fail closed"
        );
        // Huge jump (`delta >= 64`) -> fail closed (`NULL`) so fresh evidence is recomputed!
        assert!(
            !sql_accepts_cross_source(
                11,
                200,
                64,
                &stored_64,
                Some(11),
                300,
                128,
                &divergent_64_refs,
                true
            ),
            "delta >= 64 jump must fail closed to NULL"
        );
        // Legitimate authoritative writer at CAS Rev 11 advancing count=64 -> 65 with `u65`
        // displacing only the 64th-ranked tail `u64` (preserving `u1..=u63`) -> ACCEPTED!
        assert!(
            sql_accepts_cross_source(
                11,
                200,
                64,
                &stored_64,
                Some(11),
                300,
                65,
                &divergent_64_refs,
                true
            ),
            "legitimate writer at CAS Rev 11 preserving top 63 + adding u65 MUST be accepted"
        );
        assert!(ACTIVE_CHANGE_WINDOWS_SQL.contains("baseline_change_windows"));
        assert!(ACTIVE_CHANGE_WINDOWS_SQL.contains("cancelled_at IS NULL"));
        assert!(ACTIVE_CHANGE_WINDOWS_SQL.contains("starts_at <= $2"));
        assert!(ACTIVE_CHANGE_WINDOWS_SQL.contains("ends_at >= $3"));
        #[cfg(feature = "enterprise")]
        {
            assert!(ACTIVE_AGENT_SUPPRESSION_SQL.contains("origin = 'agent'"));
            assert!(ACTIVE_AGENT_SUPPRESSION_SQL.contains("origin_episode_id IS NOT NULL"));
            assert!(ACTIVE_AGENT_SUPPRESSION_SQL.contains("suppressed_behaviors_json IS NOT NULL"));
            assert!(ACTIVE_AGENT_SUPPRESSION_SQL.contains("source_types <@ $3::text[]"));
        }
    }

    #[test]
    fn rc5_p0_5_tier0_cache_fail_closed_preserves_last_good_prioritizes_per_tenant_and_matches_short_fqdn() {
        let t0 = Utc::now();
        let mut cache = Tier0AssetCache::default();

        // 1. Before any clean load: status is UNKNOWN (fail-closed!).
        assert!(!cache.is_tier0_status_known());
        assert!(!cache.snapshot().is_tier0_status_known());
        assert!(cache.is_refresh_due(t0));

        // 2. First load fails -> remains unknown, retries in 30s (NOT 5 minutes!).
        cache.apply_refresh_result(Err("connection refused".into()), t0);
        assert!(!cache.is_tier0_status_known());
        assert!(!cache.is_refresh_due(t0 + Duration::seconds(29)));
        assert!(cache.is_refresh_due(t0 + Duration::seconds(30)));

        // 3. Clean load succeeds -> bidirectional host short/FQDN matching works BOTH ways,
        //    while emails (`@`), usernames, domains, and IPs are NEVER split at `.`!
        let mut loaded = Tier0AssetSnapshot::default();
        loaded.insert_tenant_tier0("acme", "host", "dc01.corp.local");
        loaded.insert_tenant_tier0("acme", "host", "dc02");
        loaded.insert_tenant_tier0("acme", "user", "alice.smith@corp.local");
        loaded.insert_tenant_tier0("acme", "user", "bob.jones");
        loaded.insert_tenant_tier0("acme", "ip", "10.0.0.1");
        loaded.insert_cohort_override("acme", "host", "dc01.corp.local", "domain-controllers");
        cache.apply_refresh_result(Ok(loaded), t0 + Duration::seconds(30));

        assert!(cache.is_tier0_status_known());
        assert!(!cache.is_refresh_due(t0 + Duration::seconds(30 + 299)));
        assert!(cache.is_refresh_due(t0 + Duration::seconds(30 + 300)));

        let snap = cache.snapshot();
        let empty = BTreeSet::new();
        // Tag saved as FQDN `dc01.corp.local` matches short event `dc01` (even with empty raw_hostnames!)
        assert!(snap.is_tier0("acme", "host", "dc01", &empty));
        assert!(snap.is_tier0("acme", "host", "dc01.corp.local", &empty));
        assert!(snap.is_tier0("acme", "entity", "dc01.corp.local", &empty));
        assert_eq!(
            snap.cohort_override("acme", "host", "dc01", &empty),
            Some("domain-controllers")
        );
        // Tag saved as short `dc02` matches FQDN event `dc02.corp.local`!
        assert!(snap.is_tier0("acme", "host", "dc02.corp.local", &empty));
        assert!(snap.is_tier0("acme", "host", "dc02", &empty));
        // Usernames, emails with `@`, and IPs MUST NOT be split at `.`!
        assert!(snap.is_tier0("acme", "user", "alice.smith@corp.local", &empty));
        assert!(!snap.is_tier0("acme", "user", "alice", &empty));
        assert!(!snap.is_tier0("acme", "entity", "alice", &empty));
        assert!(!snap.is_tier0("acme", "user", "bob", &empty));
        assert!(snap.is_tier0("acme", "ip", "10.0.0.1", &empty));
        assert!(!snap.is_tier0("acme", "ip", "10", &empty));
        assert_eq!(host_short_label("host", "dc01.corp.local"), Some("dc01"));
        assert_eq!(host_short_label("host", "10.0.0.1"), None);
        assert_eq!(host_short_label("host", "alice.smith@corp.local"), None);
        assert_eq!(host_short_label("user", "alice.smith"), None);
        assert_eq!(host_short_label("entity", "alice.smith@corp.local"), None);

        // 4. Subsequent refresh hits DB error -> MUST preserve last-good snapshot and retry in 30s!
        let t_err = t0 + Duration::seconds(330);
        cache.apply_refresh_result(Err("pool timed out".into()), t_err);
        assert!(cache.is_tier0_status_known());
        assert!(
            cache.snapshot().is_tier0("acme", "host", "dc01", &empty),
            "last-good Tier-0 snapshot must NEVER be overwritten with empty snapshot on DB error"
        );
        assert!(!cache.is_refresh_due(t_err + Duration::seconds(29)));
        assert!(cache.is_refresh_due(t_err + Duration::seconds(30)));

        // 5. SQL contracts: Tier-0 tags load FIRST with per-tenant ROW_NUMBER() + round-robin `rn ASC`,
        //    completely separate from cohort-only tags so cohorts can NEVER crowd out Tier-0!
        assert!(TIER0_ENTITY_TAGS_SQL.contains("WHERE tier = 'tier0'"));
        assert!(TIER0_ENTITY_TAGS_SQL.contains("ROW_NUMBER() OVER"));
        assert!(TIER0_ENTITY_TAGS_SQL.contains("PARTITION BY tenant_id"));
        assert!(TIER0_ENTITY_TAGS_SQL.contains("ORDER BY rn ASC"));
        assert!(TIER1_COHORT_ENTITY_TAGS_SQL.contains("tier <> 'tier0'"));
        assert!(TIER1_COHORT_ENTITY_TAGS_SQL.contains("PARTITION BY tenant_id"));
    }

    #[test]
    fn rc5_p0_6_change_window_requires_full_containment_and_scopes_relations() {
        let t0 = Utc::now();
        let ep_start = t0;
        let ep_end = t0 + Duration::minutes(45);

        // Partial overlap before, after, or strictly inside episode MUST be rejected!
        assert!(!change_window_contains_episode(
            ep_start - Duration::minutes(10),
            ep_end - Duration::minutes(1),
            ep_start,
            ep_end,
        ));
        assert!(!change_window_contains_episode(
            ep_start + Duration::minutes(1),
            ep_end + Duration::minutes(10),
            ep_start,
            ep_end,
        ));
        assert!(!change_window_contains_episode(
            ep_start + Duration::minutes(10),
            ep_end - Duration::minutes(10),
            ep_start,
            ep_end,
        ));
        // Full containment (`window.starts_at <= ep.first_seen && window.ends_at >= ep.last_seen`) passes.
        assert!(change_window_contains_episode(
            ep_start,
            ep_end,
            ep_start,
            ep_end,
        ));
        assert!(change_window_contains_episode(
            ep_start - Duration::minutes(5),
            ep_end + Duration::minutes(5),
            ep_start,
            ep_end,
        ));

        let cw_partial = Uuid::now_v7();
        let cw_rel = Uuid::now_v7();
        let dw_rel = Uuid::now_v7();
        let rows = vec![
            // Partial overlap entity window -> MUST be ignored!
            ActiveChangeWindowRow {
                id: cw_partial,
                window_kind: "change".into(),
                scope_kind: "entity".into(),
                scope_value: "app-01".into(),
                starts_at: ep_start + Duration::minutes(10),
                ends_at: ep_end + Duration::minutes(30),
            },
            // Fully containing relation-scoped change window -> encodes `|relation:process.host_process`!
            ActiveChangeWindowRow {
                id: cw_rel,
                window_kind: "change".into(),
                scope_kind: "relation".into(),
                scope_value: "process.host_process".into(),
                starts_at: ep_start - Duration::minutes(5),
                ends_at: ep_end + Duration::minutes(5),
            },
            // Fully containing relation-scoped deploy window -> encodes `|relation:web.route`!
            ActiveChangeWindowRow {
                id: dw_rel,
                window_kind: "deploy".into(),
                scope_kind: "relation".into(),
                scope_value: "web.route".into(),
                starts_at: ep_start - Duration::minutes(5),
                ends_at: ep_end + Duration::minutes(5),
            },
        ];
        let (change_ref, deploy_ref) = select_active_change_window_refs(&rows, ep_start, ep_end);
        assert_eq!(
            change_ref.as_deref(),
            Some(format!("change_window:{cw_rel}|relation:process.host_process").as_str())
        );
        assert_eq!(
            deploy_ref.as_deref(),
            Some(format!("deploy_window:{dw_rel}|relation:web.route").as_str())
        );
    }

    #[test]
    fn rc5_p1_anti_worm_rollout_requires_three_peers_across_at_least_two_prior_days() {
        let snap = Tier0AssetSnapshot::default();
        let ep_first_seen = Utc.with_ymd_and_hms(2026, 12, 10, 0, 15, 0).unwrap();
        let req_cohort = resolve_host_rollout_cohort("ws-fin-412", "host", None);

        let mk_row = |subj: &str, ts: DateTime<Utc>| {
            serde_json::json!({
                "time": ts.timestamp_millis(),
                "deviation": { "subject": subj, "tenant_id": "default" }
            })
        };

        // 1. 24h-delayed worm: 4 peers all infected 25 hours ago (1 prior day) -> BLOCKED!
        let worm_24h = vec![
            mk_row("ws-eng-101", ep_first_seen - Duration::hours(25)),
            mk_row("ws-hr-202", ep_first_seen - Duration::hours(25)),
            mk_row("ws-fin-303", ep_first_seen - Duration::hours(26)),
            mk_row("ws-ops-404", ep_first_seen - Duration::hours(27)),
        ];
        let ev_worm = evaluate_qualifying_rollout_peers(
            &worm_24h,
            "default",
            "ws-fin-412",
            req_cohort.as_deref(),
            &snap,
            ep_first_seen,
        );
        assert_eq!(ev_worm.distinct_peers, 4);
        assert_eq!(ev_worm.distinct_prior_days, 1);
        assert!(
            !ev_worm.qualifies(),
            "worm waiting 24h (1 prior day) MUST NOT satisfy enterprise rollout check"
        );

        // 2. UTC-midnight straddling worm: peers at 23:55 UTC (24h20m ago) and 00:05 UTC (24h10m ago)
        //    both fall in relative prior-day bucket 1 -> BLOCKED!
        let midnight_worm = vec![
            mk_row("ws-eng-101", ep_first_seen - Duration::minutes(24 * 60 + 20)),
            mk_row("ws-hr-202", ep_first_seen - Duration::minutes(24 * 60 + 10)),
            mk_row("ws-fin-303", ep_first_seen - Duration::minutes(24 * 60 + 5)),
        ];
        let ev_mid = evaluate_qualifying_rollout_peers(
            &midnight_worm,
            "default",
            "ws-fin-412",
            req_cohort.as_deref(),
            &snap,
            ep_first_seen,
        );
        assert_eq!(ev_mid.distinct_prior_days, 1);
        assert!(!ev_mid.qualifies());

        // 3. Peers inside the last 24h window or missing timestamps -> rejected!
        let recent_and_untimed = vec![
            mk_row("ws-eng-101", ep_first_seen - Duration::hours(2)),
            mk_row("ws-hr-202", ep_first_seen - Duration::hours(12)),
            serde_json::json!({"deviation": {"subject": "ws-fin-303", "tenant_id": "default"}}),
        ];
        let ev_recent = evaluate_qualifying_rollout_peers(
            &recent_and_untimed,
            "default",
            "ws-fin-412",
            req_cohort.as_deref(),
            &snap,
            ep_first_seen,
        );
        assert_eq!(ev_recent.distinct_peers, 0);
        assert!(!ev_recent.qualifies());

        // 4. Genuine multi-day cohort rollout: >= 3 distinct peers across >= 2 distinct prior days
        //    (bucket 2 = 50h ago, bucket 1 = 26h ago) -> CONFIRMED!
        let real_rollout = vec![
            mk_row("ws-eng-101", ep_first_seen - Duration::hours(50)),
            mk_row("ws-hr-202", ep_first_seen - Duration::hours(52)),
            mk_row("ws-fin-303", ep_first_seen - Duration::hours(26)),
        ];
        let ev_ok = evaluate_qualifying_rollout_peers(
            &real_rollout,
            "default",
            "ws-fin-412",
            req_cohort.as_deref(),
            &snap,
            ep_first_seen,
        );
        assert_eq!(ev_ok.distinct_peers, 3);
        assert_eq!(ev_ok.distinct_prior_days, 2);
        assert!(ev_ok.qualifies());
    }

    #[test]
    fn rc5_p1_noisy_tracker_counts_only_after_persist_and_excludes_shadow_or_merged() {
        let now = Utc::now();
        let mut tracker = NoisySubjectTracker::new(16, 2);

        let ep_ok_open = Uuid::now_v7();
        let ep_failed_open = Uuid::now_v7();
        let ep_shadow_open = Uuid::now_v7();
        let ep_merged = Uuid::now_v7();

        let opened_ids: BTreeSet<Uuid> = [ep_ok_open, ep_failed_open, ep_shadow_open]
            .into_iter()
            .collect();
        let failed_ids: BTreeSet<Uuid> = [ep_failed_open].into_iter().collect();
        let persisted_meta = vec![
            (ep_ok_open, "default".to_string(), "host-a".to_string(), false),
            (ep_failed_open, "default".to_string(), "host-a".to_string(), false),
            (ep_shadow_open, "default".to_string(), "host-a".to_string(), true),
            (ep_merged, "default".to_string(), "host-a".to_string(), false),
        ];

        record_persisted_episode_opens(&mut tracker, &opened_ids, &persisted_meta, &failed_ids, now);

        // ONLY `ep_ok_open` should have incremented `host-a` (count = 1, NOT 3 or 4!).
        assert_eq!(
            tracker.recent_open_count("default", "host-a", now),
            1,
            "failed writes, shadow opens, and merges must NEVER increment NoisySubjectTracker"
        );
        assert_eq!(tracker.damping_for("default", "host-a", false, false, now), 1.0);

        // Second genuine non-shadow persisted open hits threshold=2 -> now damped.
        let ep_ok_open_2 = Uuid::now_v7();
        let opened_2: BTreeSet<Uuid> = [ep_ok_open_2].into_iter().collect();
        let meta_2 = vec![(ep_ok_open_2, "default".to_string(), "host-a".to_string(), false)];
        record_persisted_episode_opens(&mut tracker, &opened_2, &meta_2, &BTreeSet::new(), now);
        assert_eq!(tracker.recent_open_count("default", "host-a", now), 2);
        assert_eq!(tracker.damping_for("default", "host-a", false, false, now), 0.5);
    }

    #[test]
    fn rc5_p0_7_migration_9000203_uses_non_fk_origin_episode_id_and_unique_active_index() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../migrations/postgres-enterprise/9000203_baseline_agent_hunt_suppressions.sql");
        let sql = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => panic!("failed to read {}: {err}", path.display()),
        };
        assert!(
            sql.contains("ADD COLUMN IF NOT EXISTS origin_episode_id UUID"),
            "9000203 must add non-FK origin_episode_id UUID"
        );
        assert!(
            !sql.contains("REFERENCES baseline_episodes"),
            "9000203 must NOT attach REFERENCES baseline_episodes(id) ON DELETE SET NULL which crashes retention/GDPR deletes"
        );
        assert!(
            sql.contains("DROP CONSTRAINT IF EXISTS hunt_suppressions_origin_episode_id_fkey"),
            "9000203 must idempotently drop any pre-release FK constraint"
        );
        assert!(
            sql.contains("CREATE UNIQUE INDEX IF NOT EXISTS idx_hunt_suppressions_active_baseline_agent_unique"),
            "9000203 must enforce unique partial index against concurrent duplicate active agent baseline suppressions"
        );
        assert!(
            sql.contains("suppressed_behaviors_json"),
            "unique index must cover suppressed_behaviors_json"
        );
    }

    #[test]
    fn risk_to_baselines_correlator_boost_and_shadow_promotion_and_anti_loop() {
        use nanosiem_rules::risk::signal_emit::{
            apply_entity_risk_to_baseline_episode, LiveEntityRiskContext,
        };

        // Elevated host (`score_24h >= 50`): +4.0 boost & promotes shadow when surprise >= 5.0
        let med_hot = LiveEntityRiskContext {
            entity: "app-srv-02".into(),
            entity_type: "hostname".into(),
            score_24h: 55,
            score_7d: 90,
            risk_band: "high".into(),
            ..Default::default()
        };
        let mut prio = 12.0;
        let mut shadow = true;
        assert_eq!(
            apply_entity_risk_to_baseline_episode(&med_hot, &mut prio, &mut shadow, 5.2),
            4.0
        );
        assert_eq!(prio, 16.0);
        assert!(!shadow, "hot host non-trivial deviation must leave shadow");

        // High/critical host (`score_7d >= 150`): +8.0 boost; trivial <5.0 bits stays shadow
        let crit_hot = LiveEntityRiskContext {
            entity: "dc-01".into(),
            entity_type: "hostname".into(),
            score_24h: 40,
            score_7d: 165,
            risk_band: "critical".into(),
            ..Default::default()
        };
        let mut prio2 = 15.0;
        let mut shadow2 = true;
        assert_eq!(
            apply_entity_risk_to_baseline_episode(&crit_hot, &mut prio2, &mut shadow2, 3.5),
            8.0
        );
        assert_eq!(prio2, 23.0);
        assert!(shadow2, "trivial <5.0 bits deviation must not leave shadow");

        // Anti-loop check on `finding_info.types = ["baseline_episode"]` even without "Baseline:" title
        let row = serde_json::json!({
            "class_uid": 2004,
            "finding_info": {
                "types": ["baseline_episode"],
                "analytic": { "category": "baseline_episode", "uid": "abc", "name": "custom" }
            }
        });
        assert!(is_baseline_or_deviation_finding(&row, "abc", "custom", &["edr".into()]));

        // P1-2: Anti-loop check on `hunt_lead` and `"Hunt: "` findings (never fuse back!)
        let hunt_row = serde_json::json!({
            "class_uid": 2004,
            "finding_info": {
                "types": ["hunt_lead"],
                "analytic": { "category": "hunt_lead", "uid": "hunt-1", "name": "Hunt: LSASS Sweep" }
            }
        });
        assert!(is_baseline_or_deviation_finding(&hunt_row, "hunt-1", "custom", &["edr".into()]));
        let hunt_prefix = serde_json::json!({ "class_uid": 2004 });
        assert!(is_baseline_or_deviation_finding(&hunt_prefix, "hunt-1", "Hunt: Kerberoast", &["edr".into()]));
        // Normal rule mentioning "Hunting" (not "Hunt:") stays fusible.
        assert!(!is_baseline_or_deviation_finding(&hunt_prefix, "rule-9", "Credential Hunting Tool", &["edr".into()]));
    }

    #[test]
    fn fable_r4_p0_2_fused_finding_origin_sources_use_unicode_lowercase() {
        let row = serde_json::json!({
            "class_uid": 2004,
            "metadata": { "log_source": "HR_ÜBER" },
            "finding_info": { "data_sources": ["hr_Über", "AWS_CloudTrail"] }
        });
        let srcs = collect_finding_row_origin_sources(&row);
        assert!(srcs.contains(&"hr_über".to_string()));
        assert!(srcs.contains(&"aws_cloudtrail".to_string()));
        assert!(!srcs.iter().any(|s| s.contains('Ü')));

        // P0-2: `fuse_weak_detection_signals` MUST preserve ALL originating sources in
        // `contributing_sources` (never discarding non-primary restricted sources!).
        let rows = vec![serde_json::json!({
            "class_uid": 2004,
            "severity_id": 2,
            "metadata": { "uid": "uid-multi-src-1", "log_source": "aws_cloudtrail" },
            "finding_info": {
                "analytic": { "uid": "rule-multi-src", "name": "Multi Source Weak Rule" },
                "data_sources": ["aws_cloudtrail", "HR_ÜBER"]
            },
            "time": 1_760_000_000_000i64
        })];
        let mut families = BTreeSet::new();
        let mut exemplars = Vec::new();
        let mut prio = 10.0;
        let mut shadow = true;
        let fused = fuse_weak_detection_signals(
            &rows,
            &[],
            &mut families,
            &mut exemplars,
            &mut prio,
            &mut shadow,
            4.0,
        );
        assert_eq!(fused.len(), 1);
        assert_eq!(fused[0].source_type.as_deref(), Some("aws_cloudtrail"));
        assert!(fused[0].contributing_sources.contains(&"aws_cloudtrail".to_string()));
        assert!(
            fused[0].contributing_sources.contains(&"hr_über".to_string()),
            "multi-source fused signal MUST preserve restricted Unicode source in contributing_sources: {:?}",
            fused[0]
        );
    }

    #[test]
    fn fable_r6_p0_2_fused_exemplar_provenance_atomic_on_duplicate_and_saturated_ceiling() {
        // 1. Duplicate rule: Match 1 from visible `aws_cloudtrail` (`uid-vis-1`), Match 2 for
        //    the SAME rule from restricted `HR_ÜBER` (`uid-secret-dup`). Provenance MUST be
        //    merged onto the retained signal AND the unmapped duplicate UID MUST NOT be pushed!
        let dup_rows = vec![
            serde_json::json!({
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "uid-vis-1", "log_source": "aws_cloudtrail" },
                "finding_info": { "analytic": { "uid": "rule-dup", "name": "Dup Rule" } },
                "time": 1_760_000_000_000i64
            }),
            serde_json::json!({
                "class_uid": 2004,
                "severity_id": 2,
                "metadata": { "uid": "uid-secret-dup", "log_source": "HR_ÜBER" },
                "finding_info": { "analytic": { "uid": "rule-dup", "name": "Dup Rule" } },
                "time": 1_760_000_001_000i64
            }),
        ];
        let mut families = BTreeSet::new();
        let mut exemplars = Vec::new();
        let mut prio = 10.0;
        let mut shadow = true;
        let fused_dup = fuse_weak_detection_signals(
            &dup_rows,
            &[],
            &mut families,
            &mut exemplars,
            &mut prio,
            &mut shadow,
            4.0,
        );
        assert_eq!(fused_dup.len(), 1);
        assert!(fused_dup[0].contributing_sources.contains(&"aws_cloudtrail".to_string()));
        assert!(
            fused_dup[0].contributing_sources.contains(&"hr_über".to_string()),
            "duplicate rule match MUST merge restricted provenance onto retained signal"
        );
        assert_eq!(
            exemplars,
            vec!["uid-vis-1".to_string()],
            "unmapped duplicate-rule exemplar UID MUST NOT be appended"
        );

        // 2. Saturated ceiling (`MAX_FUSED_SIGNALS_PER_EPISODE` = 16): a 17th finding from a
        //    restricted source is dropped at the ceiling AND its exemplar UID MUST NOT leak!
        let existing_full: Vec<FusedRuleSignal> = (0..MAX_FUSED_SIGNALS_PER_EPISODE)
            .map(|i| FusedRuleSignal {
                rule_id: format!("existing-rule-{i:02}"),
                rule_name: format!("Existing {i}"),
                severity: "low".into(),
                event_uid: Some(format!("uid-existing-{i:02}")),
                source_type: Some("aws_cloudtrail".into()),
                contributing_sources: vec!["aws_cloudtrail".into()],
                matched_at: None,
            })
            .collect();
        let overflow_rows = vec![serde_json::json!({
            "class_uid": 2004,
            "severity_id": 2,
            "metadata": { "uid": "uid-overflow-secret", "log_source": "HR_ÜBER" },
            "finding_info": { "analytic": { "uid": "rule-overflow", "name": "Overflow Rule" } },
            "time": 1_760_000_002_000i64
        })];
        let mut families2 = BTreeSet::new();
        let mut exemplars2 = Vec::new();
        let mut prio2 = 10.0;
        let mut shadow2 = true;
        let fused_cap = fuse_weak_detection_signals(
            &overflow_rows,
            &existing_full,
            &mut families2,
            &mut exemplars2,
            &mut prio2,
            &mut shadow2,
            4.0,
        );
        assert_eq!(fused_cap.len(), MAX_FUSED_SIGNALS_PER_EPISODE);
        assert!(
            !exemplars2.contains(&"uid-overflow-secret".to_string()),
            "dropped overflow finding's exemplar UID MUST NOT leak into exemplar_uids!"
        );

        // 3. Legacy fallback helper strips all fused exemplar UIDs while keeping baseline exemplars.
        let mixed = vec![
            "uid-baseline-1".to_string(),
            "uid-vis-1".to_string(),
            "uid-baseline-2".to_string(),
        ];
        assert_eq!(
            exclude_fused_exemplar_uids(&mixed, &fused_dup),
            vec!["uid-baseline-1".to_string(), "uid-baseline-2".to_string()]
        );
    }

    #[tokio::test]
    async fn fable_r7_p0_2_postgres_upsert_preserves_atomic_fused_provenance_and_legacy_exclusion() {
        // Pure-Rust provenance & positive-allowlist unit invariants always verified even without Postgres.
        let unattr_merged = merge_fused_signals_json(
            &serde_json::json!([{"ruleId": "r1", "sourceType": null, "contributingSources": []}]),
            &serde_json::json!([{"ruleId": "r1", "sourceType": "aws_cloudtrail", "contributingSources": ["aws_cloudtrail"]}]),
        );
        assert_eq!(
            unattr_merged[0]["contributingSources"],
            serde_json::json!([UNRESOLVED_SOURCE_SENTINEL, "aws_cloudtrail"])
        );
        let malformed_merged = merge_fused_signals_json(
            &serde_json::json!([]),
            &serde_json::json!([{"ruleId": "r2", "sourceType": "aws_cloudtrail", "contributingSources": ["aws_cloudtrail", 123]}]),
        );
        assert_eq!(
            malformed_merged[0]["contributingSources"],
            serde_json::json!([UNRESOLVED_SOURCE_SENTINEL, "aws_cloudtrail"])
        );
        let pruned = compute_effective_exemplar_uids(
            &["uid-orphan".to_string(), "uid-ok".to_string()],
            &[],
            &serde_json::json!([]),
            &serde_json::json!([{"deviationUid": "d1", "exemplarEventUids": ["uid-ok"]}]),
            None,
        );
        assert_eq!(pruned, vec!["uid-ok".to_string()]);

        // Live PostgreSQL 17 end-to-end verification when `NANOSIEM_TEST_DATABASE_URL` is set.
        let Ok(pg_url) = nanosiem_test_db::pg_url() else {
            return;
        };
        let schema = format!("fable_r7_p0_2_{}", Uuid::new_v4().simple());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .after_connect({
                let schema = schema.clone();
                move |conn, _| {
                    let schema = schema.clone();
                    Box::pin(async move {
                        sqlx::Executor::execute(
                            conn,
                            sqlx::AssertSqlSafe(format!("SET search_path TO {schema}")),
                        )
                        .await
                        .map(|_| ())
                    })
                }
            })
            .connect(&pg_url)
            .await
            .expect("connect test pg");

        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE SCHEMA {schema}; \
             SET search_path TO {schema}; \
             CREATE TABLE detection_rules (id UUID PRIMARY KEY, dataset TEXT); \
             CREATE TABLE baseline_definitions (origin TEXT, slug TEXT, default_shadow BOOLEAN, shadow BOOLEAN, updated_at TIMESTAMPTZ, updated_by UUID);"
        )))
        .execute(&pool)
        .await
        .expect("create schema and stub tables");

        // Apply real open baseline_episodes migrations 436, 437, 440, 441, 444.
        for mig in [
            include_str!("../../../migrations/postgres/436_continuous_baselines_and_episodes.sql"),
            include_str!("../../../migrations/postgres/437_baseline_front_door_attribution.sql"),
            include_str!("../../../migrations/postgres/440_baseline_ruling_snapshot_and_rev.sql"),
            include_str!("../../../migrations/postgres/441_baseline_enterprise_maturity.sql"),
            include_str!("../../../migrations/postgres/444_baseline_episodes_cross_source_evidence.sql"),
        ] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(mig))
                .execute(&pool)
                .await
                .expect("apply baseline_episodes migration");
        }

        let t0 = Utc::now();
        let empty_arr = serde_json::json!([]);
        let mk_meas = |dev_uid: &str, base_uid: &str| {
            serde_json::json!([{
                "deviationUid": dev_uid,
                "relation": "iam.policy_write",
                "family": "cloud",
                "subject": "alice",
                "object": "iam:PutRolePolicy",
                "observed": 1.0,
                "expected": 0.0,
                "peerExpected": 0.0,
                "surpriseBits": 7.5,
                "activeDays": 14,
                "coverage": "established",
                "baselineVersion": 1,
                "shadow": false,
                "privileged": true,
                "originSourceType": "aws_cloudtrail",
                "parserQuarantined": false,
                "fastLaneEwma": 0.0,
                "lexicalPerplexityBits": 0.0,
                "privilegedBudget30d": 0,
                "eventTime": t0.to_rfc3339(),
                "exemplarEventUids": [base_uid]
            }])
        };

        async fn run_upsert(
            pool: &sqlx::PgPool,
            t0: DateTime<Utc>,
            id: Uuid,
            fp: &str,
            exemplars: Vec<String>,
            measurements: serde_json::Value,
            front_door: Option<serde_json::Value>,
            fused: serde_json::Value,
        ) -> u64 {
            let empty_arr = serde_json::json!([]);
            let fams = vec!["cloud".to_string()];
            let rels = vec!["iam.policy_write".to_string()];
            let origs = vec!["aws_cloudtrail".to_string()];
            execute_episode_upsert_with_fallback(
                pool,
                EpisodeUpsertBindParams {
                    id,
                    tenant_id: "acme",
                    fingerprint: fp,
                    title: "Suspicious IAM Spike",
                    primary_subject: "alice",
                    primary_subject_kind: "user",
                    families: &fams,
                    relations: &rels,
                    deviation_count: 1,
                    max_surprise_bits: 7.5,
                    priority_score: 20.0,
                    coverage: "established",
                    active_days: 14,
                    shadow: false,
                    privileged: true,
                    origin_source_types: &origs,
                    safe_exemplar_uids: &exemplars,
                    safe_legacy_exemplar_uids: &exemplars,
                    first_seen: t0,
                    last_seen: t0,
                    measurements_json: &measurements,
                    benign_checks_json: &empty_arr,
                    baseline_version: 1,
                    front_door_json: &front_door,
                    fused_signals_json: &fused,
                    asset_tier: Some("standard"),
                    entity_cohort: None,
                    cross_source_json: &None,
                    persisted_revision: None,
                },
            )
            .await
            .expect("upsert baseline_episodes")
            .expect("current schema rows_affected")
        }

        let denied: BTreeSet<String> = ["hr_über".to_string()].into_iter().collect();

        // (a1) Successive duplicate-rule writes:
        //      Write 1: rule R, visible aws_cloudtrail, uid-visible
        //      Write 2: rule R, restricted hr_über, uid-secret
        let fp_dup = "fp-r7-dup";
        let m_dup = mk_meas("dev-dup-1", "uid-base-1");
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_dup,
            vec!["uid-base-1".into(), "uid-visible".into()],
            m_dup.clone(),
            None,
            serde_json::json!([{
                "ruleId": "rule-R",
                "ruleName": "Weak Rule R",
                "severity": "low",
                "eventUid": "uid-visible",
                "sourceType": "aws_cloudtrail",
                "contributingSources": ["aws_cloudtrail"]
            }]),
        )
        .await;
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_dup,
            vec!["uid-base-1".into(), "uid-secret".into()],
            m_dup.clone(),
            None,
            serde_json::json!([{
                "ruleId": "rule-R",
                "ruleName": "Weak Rule R",
                "severity": "low",
                "eventUid": "uid-secret",
                "sourceType": "hr_über",
                "contributingSources": ["hr_über"]
            }]),
        )
        .await;

        let (stored_uids, stored_fused): (Vec<String>, serde_json::Value) = sqlx::query_as(
            "SELECT exemplar_event_uids, fused_signals_json FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_dup)
        .fetch_one(&pool)
        .await
        .expect("fetch merged dup episode");

        assert_eq!(stored_fused.as_array().unwrap().len(), 1);
        assert_eq!(
            stored_fused[0]["contributingSources"],
            serde_json::json!(["aws_cloudtrail", "hr_über"]),
            "PostgreSQL upsert MUST union contributingSources across duplicate-rule writes"
        );
        assert_eq!(stored_uids, vec!["uid-base-1".to_string(), "uid-visible".to_string()]);
        let vis_fused =
            crate::handlers::baselines::filter_fused_signals_for_scope(&stored_fused, &denied);
        assert!(vis_fused.is_empty(), "restricted viewer must see 0 fused signals: {vis_fused:?}");
        let vis_uids = crate::handlers::baselines::filter_fused_exemplar_uids_for_scope(
            &stored_uids,
            &stored_fused,
            &denied,
        );
        assert_eq!(vis_uids, vec!["uid-base-1".to_string()]);

        // (a2) R8 P0: Unattributed individual signal (sourceType: null, contributingSources: [])
        //      MUST stamp `__nano:unresolved_source__` PER SIGNAL BEFORE grouping by rule_key so
        //      a later visible `aws_cloudtrail` match on the same rule NEVER washes away the
        //      unattributed provenance! Seed a raw pre-fix DB row (literally `sourceType: null,
        //      contributingSources: []`) AND verify fresh first-insert stamps the sentinel too!
        let fp_unattr = "fp-r8-unattr";
        let m_unattr = mk_meas("dev-unattr-1", "uid-base-unattr");
        sqlx::query(
            "INSERT INTO baseline_episodes ( \
                 id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, \
                 families, relations, deviation_count, max_surprise_bits, priority_score, \
                 coverage, active_days, shadow, privileged, status, origin_source_types, \
                 exemplar_event_uids, first_seen, last_seen, measurements_json, benign_checks_json, \
                 baseline_version, front_door_attribution_json, fused_signals_json, asset_tier, \
                 entity_cohort, updated_at \
             ) VALUES ( \
                 $1, 'acme', $2, 'Legacy Unattr Row', 'alice', 'user', \
                 ARRAY['cloud'], ARRAY['iam.policy_write'], 1, 7.5, 20.0, \
                 'established', 14, false, true, 'open', ARRAY['aws_cloudtrail'], \
                 ARRAY['uid-base-unattr', 'uid-unattributed'], $3, $3, $4, '[]'::jsonb, \
                 1, NULL, $5, 'standard', NULL, NOW() \
             )",
        )
        .bind(Uuid::new_v4())
        .bind(fp_unattr)
        .bind(t0)
        .bind(&m_unattr)
        .bind(serde_json::json!([{
            "ruleId": "rule-U",
            "ruleName": "Unattributed Rule U",
            "severity": "low",
            "eventUid": "uid-unattributed",
            "sourceType": null,
            "contributingSources": []
        }]))
        .execute(&pool)
        .await
        .expect("seed raw legacy unattributed row");
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_unattr,
            vec!["uid-base-unattr".into(), "uid-visible-u".into()],
            m_unattr.clone(),
            None,
            serde_json::json!([{
                "ruleId": "rule-U",
                "ruleName": "Unattributed Rule U",
                "severity": "low",
                "eventUid": "uid-visible-u",
                "sourceType": "aws_cloudtrail",
                "contributingSources": ["aws_cloudtrail"]
            }]),
        )
        .await;
        let (unattr_uids, unattr_fused): (Vec<String>, serde_json::Value) = sqlx::query_as(
            "SELECT exemplar_event_uids, fused_signals_json FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_unattr)
        .fetch_one(&pool)
        .await
        .expect("fetch unattr episode");
        assert_eq!(
            unattr_fused[0]["contributingSources"],
            serde_json::json!(["__nano:unresolved_source__", "aws_cloudtrail"]),
            "pre-existing unattributed signal MUST retain __nano:unresolved_source__ even when merged with visible aws_cloudtrail!"
        );
        assert_eq!(
            unattr_uids,
            vec!["uid-base-unattr".to_string(), "uid-unattributed".to_string()]
        );
        assert!(
            crate::handlers::baselines::filter_fused_signals_for_scope(&unattr_fused, &denied)
                .is_empty(),
            "restricted viewer must NOT see merged signal containing __nano:unresolved_source__"
        );
        assert_eq!(
            crate::handlers::baselines::filter_fused_exemplar_uids_for_scope(
                &unattr_uids,
                &unattr_fused,
                &denied
            ),
            vec!["uid-base-unattr".to_string()]
        );

        // Fresh first-insert with an unattributed signal ALSO stamps `__nano:unresolved_source__` immediately!
        let fp_unattr_fresh = "fp-r9-unattr-first-insert";
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_unattr_fresh,
            vec!["uid-base-unattr".into(), "uid-unattr-fresh".into()],
            m_unattr.clone(),
            None,
            serde_json::json!([{
                "ruleId": "rule-UF",
                "ruleName": "Fresh Unattributed Rule",
                "severity": "low",
                "eventUid": "uid-unattr-fresh",
                "sourceType": null,
                "contributingSources": []
            }]),
        )
        .await;
        let fresh_unattr_fused: serde_json::Value = sqlx::query_scalar(
            "SELECT fused_signals_json FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_unattr_fresh)
        .fetch_one(&pool)
        .await
        .expect("fetch fresh unattr episode");
        assert_eq!(
            fresh_unattr_fused[0]["contributingSources"],
            serde_json::json!(["__nano:unresolved_source__"])
        );

        // (a3) R8 P0 malformed provenance: visible signal + incoming malformed contributingSources
        //      (`["aws_cloudtrail", 123]`) MUST become fail-closed with `__nano:unresolved_source__`!
        let fp_mal = "fp-r8-malformed";
        let m_mal = mk_meas("dev-mal-1", "uid-base-mal");
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_mal,
            vec!["uid-base-mal".into(), "uid-mal-vis".into()],
            m_mal.clone(),
            None,
            serde_json::json!([{
                "ruleId": "rule-M",
                "ruleName": "Malformed Merge Rule",
                "severity": "low",
                "eventUid": "uid-mal-vis",
                "sourceType": "aws_cloudtrail",
                "contributingSources": ["aws_cloudtrail"]
            }]),
        )
        .await;
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_mal,
            vec!["uid-base-mal".into(), "uid-mal-vis".into()],
            m_mal,
            None,
            serde_json::json!([{
                "ruleId": "rule-M",
                "ruleName": "Malformed Merge Rule",
                "severity": "low",
                "eventUid": "uid-mal-vis",
                "sourceType": "aws_cloudtrail",
                "contributingSources": ["aws_cloudtrail", 123]
            }]),
        )
        .await;
        let mal_fused: serde_json::Value = sqlx::query_scalar(
            "SELECT fused_signals_json FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_mal)
        .fetch_one(&pool)
        .await
        .expect("fetch malformed episode");
        assert_eq!(
            mal_fused[0]["contributingSources"],
            serde_json::json!(["__nano:unresolved_source__", "aws_cloudtrail"]),
            "malformed contributingSources element must stamp __nano:unresolved_source__ fail-closed"
        );

        // Also verify `contributingSources: null` and legacy `originSourceType` parity with baselines.rs.
        let fp_orig = "fp-r8-orig-and-null";
        let m_orig = mk_meas("dev-orig-1", "uid-base-orig");
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_orig,
            vec!["uid-base-orig".into(), "uid-orig-1".into()],
            m_orig.clone(),
            None,
            serde_json::json!([{
                "ruleId": "rule-O",
                "ruleName": "Legacy Origin Source Rule",
                "severity": "low",
                "eventUid": "uid-orig-1",
                "sourceType": "aws_cloudtrail",
                "originSourceType": "hr_über"
            }]),
        )
        .await;
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_orig,
            vec!["uid-base-orig".into(), "uid-orig-1".into()],
            m_orig,
            None,
            serde_json::json!([{
                "ruleId": "rule-O",
                "ruleName": "Legacy Origin Source Rule",
                "severity": "low",
                "eventUid": "uid-orig-1",
                "sourceType": "aws_cloudtrail",
                "contributingSources": null
            }]),
        )
        .await;
        let orig_fused: serde_json::Value = sqlx::query_scalar(
            "SELECT fused_signals_json FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_orig)
        .fetch_one(&pool)
        .await
        .expect("fetch origin/null episode");
        assert_eq!(
            orig_fused[0]["contributingSources"],
            serde_json::json!(["__nano:unresolved_source__", "aws_cloudtrail", "hr_über"]),
            "legacy originSourceType must be preserved and contributingSources: null must stamp __nano:unresolved_source__"
        );

        // (b) Combined 20-rule saturation + historical orphan UID reconciliation (R8 P1 #1) +
        //     strictly isolated provenance-only update & no-op replay revision invariants (R8 P1 #2 & P2)!
        let fp_sat = "fp-r7-sat";
        let m_sat = mk_meas("dev-sat-1", "uid-base-sat");
        let fd_sat = Some(serde_json::json!({
            "status": "attributed",
            "vhost": "api.corp.example",
            "route": "/v1/admin",
            "triggerSources": ["cloudflare"],
            "triggerEventUids": ["uid-front-door-1"]
        }));
        let sigs_w1: Vec<serde_json::Value> = (0..12)
            .map(|i| {
                serde_json::json!({
                    "ruleId": format!("r{i:02}"),
                    "ruleName": format!("Rule {i}"),
                    "severity": "low",
                    "eventUid": format!("uid-r{i:02}"),
                    "sourceType": "aws_cloudtrail",
                    "contributingSources": ["aws_cloudtrail"]
                })
            })
            .collect();
        let mut uids_w1: Vec<String> = vec!["uid-base-sat".into(), "uid-front-door-1".into()];
        uids_w1.extend((0..12).map(|i| format!("uid-r{i:02}")));
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_sat,
            uids_w1,
            m_sat.clone(),
            fd_sat.clone(),
            serde_json::Value::Array(sigs_w1),
        )
        .await;

        let sigs_w2: Vec<serde_json::Value> = (12..20)
            .map(|i| {
                let src = if i >= 16 { "hr_über" } else { "aws_cloudtrail" };
                serde_json::json!({
                    "ruleId": format!("r{i:02}"),
                    "ruleName": format!("Rule {i}"),
                    "severity": "low",
                    "eventUid": format!("uid-r{i:02}"),
                    "sourceType": src,
                    "contributingSources": [src]
                })
            })
            .collect();
        let mut uids_w2: Vec<String> = vec!["uid-base-sat".into(), "uid-front-door-1".into()];
        uids_w2.extend((12..20).map(|i| format!("uid-r{i:02}")));
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_sat,
            uids_w2,
            m_sat.clone(),
            fd_sat.clone(),
            serde_json::Value::Array(sigs_w2),
        )
        .await;

        let (sat_uids, sat_fused): (Vec<String>, serde_json::Value) = sqlx::query_as(
            "SELECT exemplar_event_uids, fused_signals_json FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_sat)
        .fetch_one(&pool)
        .await
        .expect("fetch saturated episode");
        assert_eq!(sat_fused.as_array().unwrap().len(), 16);
        assert!(sat_uids.contains(&"uid-base-sat".to_string()));
        assert!(sat_uids.contains(&"uid-front-door-1".to_string()));
        for dropped in 16..20 {
            let uid = format!("uid-r{dropped:02}");
            assert!(
                !sat_uids.contains(&uid),
                "overflow dropped signal exemplar {uid} MUST NOT be retained: {sat_uids:?}"
            );
        }

        // (b2) R8 P1 #1: Inject a historical orphaned UID left by an older writer directly into
        //      `baseline_episodes.exemplar_event_uids` -> next upsert MUST prune it cleanly while
        //      keeping positive-provenance measurement, front-door, and surviving fused UIDs!
        sqlx::query(
            "UPDATE baseline_episodes SET exemplar_event_uids = array_append(exemplar_event_uids, 'uid-orphan-secret') WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_sat)
        .execute(&pool)
        .await
        .expect("seed historical orphan UID");
        let pruned_rows = run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_sat,
            vec!["uid-base-sat".into()],
            m_sat.clone(),
            fd_sat.clone(),
            serde_json::json!([]),
        )
        .await;
        assert_eq!(pruned_rows, 1, "orphan reconciliation MUST update row to prune historical orphan");
        let (reconciled_uids, rev_before_prov): (Vec<String>, i64) = sqlx::query_as(
            "SELECT exemplar_event_uids, revision FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_sat)
        .fetch_one(&pool)
        .await
        .expect("fetch reconciled episode");
        assert!(
            !reconciled_uids.contains(&"uid-orphan-secret".to_string()),
            "historical orphaned UID MUST be purged by positive-provenance reconciliation: {reconciled_uids:?}"
        );
        assert!(reconciled_uids.contains(&"uid-base-sat".to_string()));
        assert!(reconciled_uids.contains(&"uid-front-door-1".to_string()));
        assert!(reconciled_uids.contains(&"uid-r00".to_string()));
        assert!(reconciled_uids.len() < 32, "fixture must stay below 32-exemplar cap");

        // (c1) R8 P2: STRICTLY ISOLATED provenance-only update at FULL 16-rule saturation:
        //      IDENTICAL exemplar_event_uids, IDENTICAL timestamps/counts/measurements; ONLY
        //      adds `hr_über` onto existing rule `r00`!
        let prov_only_signal = serde_json::json!([{
            "ruleId": "r00",
            "ruleName": "Rule 0",
            "severity": "low",
            "eventUid": "uid-r00",
            "sourceType": "aws_cloudtrail",
            "contributingSources": ["aws_cloudtrail", "hr_über"]
        }]);
        let affected_prov = run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_sat,
            reconciled_uids.clone(),
            m_sat.clone(),
            fd_sat.clone(),
            prov_only_signal.clone(),
        )
        .await;
        assert_eq!(
            affected_prov, 1,
            "isolated provenance-only update at 16-rule cap MUST trigger DO UPDATE"
        );
        let (sat_uids2, sat_fused2, rev_after_prov): (Vec<String>, serde_json::Value, i64) = sqlx::query_as(
            "SELECT exemplar_event_uids, fused_signals_json, revision FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_sat)
        .fetch_one(&pool)
        .await
        .expect("fetch provenance-updated saturated episode");
        assert_eq!(rev_after_prov, rev_before_prov + 1);
        assert_eq!(sat_uids2, reconciled_uids);
        assert_eq!(
            sat_fused2[0]["contributingSources"],
            serde_json::json!(["aws_cloudtrail", "hr_über"]),
            "provenance-only update at 16-rule cap MUST union contributingSources"
        );
        let sat_vis_uids = crate::handlers::baselines::filter_fused_exemplar_uids_for_scope(
            &sat_uids2,
            &sat_fused2,
            &denied,
        );
        assert!(!sat_vis_uids.contains(&"uid-r00".to_string()));

        // (c2) Replay EXACT SAME provenance-only payload -> MUST be a 0-row no-op (`revision` unchanged)!
        let replay_same = run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_sat,
            reconciled_uids.clone(),
            m_sat.clone(),
            fd_sat.clone(),
            prov_only_signal,
        )
        .await;
        assert_eq!(replay_same, 0, "identical provenance replay MUST NOT update row");

        // (c3) R8 P1 #2: Replay dropped duplicate-rule UID AND dropped 17th-rule overflow UID
        //      (while `< 32` exemplars stored!) -> BOTH MUST be 0-row no-ops (`revision` unchanged)!
        let mut with_dup_uid = reconciled_uids.clone();
        with_dup_uid.push("uid-dup-dropped".into());
        let replay_dup = run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_sat,
            with_dup_uid,
            m_sat.clone(),
            fd_sat.clone(),
            serde_json::json!([{
                "ruleId": "r00",
                "ruleName": "Rule 0",
                "severity": "low",
                "eventUid": "uid-dup-dropped",
                "sourceType": "hr_über",
                "contributingSources": ["hr_über"]
            }]),
        )
        .await;
        assert_eq!(
            replay_dup, 0,
            "replaying a dropped duplicate-rule UID MUST be a no-op (zero revision bump)"
        );

        let mut with_overflow_uid = reconciled_uids.clone();
        with_overflow_uid.push("uid-overflow-dropped".into());
        let replay_overflow = run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_sat,
            with_overflow_uid,
            m_sat,
            fd_sat,
            serde_json::json!([{
                "ruleId": "r99",
                "ruleName": "Overflow Rule 99",
                "severity": "low",
                "eventUid": "uid-overflow-dropped",
                "sourceType": "hr_über",
                "contributingSources": ["hr_über"]
            }]),
        )
        .await;
        assert_eq!(
            replay_overflow, 0,
            "replaying a dropped 17th-rule overflow UID MUST be a no-op (zero revision bump)"
        );

        let rev_final: i64 = sqlx::query_scalar(
            "SELECT revision FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_sat)
        .fetch_one(&pool)
        .await
        .expect("fetch final revision");
        assert_eq!(
            rev_final, rev_after_prov,
            "revision MUST NOT increment across identical, duplicate-dropped, or overflow-dropped replays"
        );

        // (c4) R8/R9 P1 #2: 65th weak measurement dropped beyond top-64 (BOTH non-privileged
        //      AND `privileged: true`!) MUST be a strict no-op (zero `deviation_count` bump,
        //      zero `revision` bump, zero exemplar leak across consecutive replays!), while a
        //      stronger 65th privileged measurement IS admitted cleanly!
        let fp_m64 = "fp-r8-meas64";
        let top64_meas: Vec<serde_json::Value> = (0..64)
            .map(|i| {
                serde_json::json!({
                    "deviationUid": format!("dev-top-{i:02}"),
                    "relation": "iam.policy_write",
                    "family": "cloud",
                    "subject": "alice",
                    "object": format!("iam:Role{i}"),
                    "observed": 1.0,
                    "expected": 0.0,
                    "peerExpected": 0.0,
                    "surpriseBits": 10.0,
                    "activeDays": 14,
                    "coverage": "established",
                    "baselineVersion": 1,
                    "shadow": false,
                    "privileged": true,
                    "originSourceType": "aws_cloudtrail",
                    "parserQuarantined": false,
                    "fastLaneEwma": 0.0,
                    "lexicalPerplexityBits": 0.0,
                    "privilegedBudget30d": 0,
                    "eventTime": t0.to_rfc3339(),
                    "exemplarEventUids": ["uid-m64-keep"]
                })
            })
            .collect();
        let m64_fams = vec!["cloud".to_string()];
        let m64_rels = vec!["iam.policy_write".to_string()];
        let m64_origs = vec!["aws_cloudtrail".to_string()];
        let m64_ex = vec!["uid-m64-keep".to_string()];
        let top64_val = serde_json::Value::Array(top64_meas);
        execute_episode_upsert_with_fallback(
            &pool,
            EpisodeUpsertBindParams {
                id: Uuid::new_v4(),
                tenant_id: "acme",
                fingerprint: fp_m64,
                title: "Suspicious IAM Spike",
                primary_subject: "alice",
                primary_subject_kind: "user",
                families: &m64_fams,
                relations: &m64_rels,
                deviation_count: 64,
                max_surprise_bits: 10.0,
                priority_score: 20.0,
                coverage: "established",
                active_days: 14,
                shadow: false,
                privileged: true,
                origin_source_types: &m64_origs,
                safe_exemplar_uids: &m64_ex,
                safe_legacy_exemplar_uids: &m64_ex,
                first_seen: t0,
                last_seen: t0,
                measurements_json: &top64_val,
                benign_checks_json: &empty_arr,
                baseline_version: 1,
                front_door_json: &None,
                fused_signals_json: &empty_arr,
                asset_tier: Some("standard"),
                entity_cohort: None,
                cross_source_json: &None,
                persisted_revision: None,
            },
        )
        .await
        .expect("insert 64 privileged measurements");

        let (rev_m64_before, cnt_m64_before): (i64, i32) = sqlx::query_as(
            "SELECT revision, deviation_count FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_m64)
        .fetch_one(&pool)
        .await
        .expect("fetch rev_m64_before");
        assert_eq!(cnt_m64_before, 64);

        // Non-privileged 65th weak measurement -> 0-row no-op.
        let low65_meas = serde_json::json!([{
            "deviationUid": "dev-low-65",
            "relation": "process.host_process",
            "family": "process",
            "subject": "alice",
            "object": "ls",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 1.0,
            "activeDays": 14,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": false,
            "originSourceType": "aws_cloudtrail",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 0,
            "eventTime": t0.to_rfc3339(),
            "exemplarEventUids": ["uid-m65-dropped"]
        }]);
        let low65_rows = run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_m64,
            vec!["uid-m64-keep".into(), "uid-m65-dropped".into()],
            low65_meas,
            None,
            serde_json::json!([]),
        )
        .await;
        assert_eq!(
            low65_rows, 0,
            "65th low-surprise non-privileged measurement dropped beyond top-64 MUST be a no-op"
        );

        // R9 P1 #2: 65th WEAK PRIVILEGED measurement (`privileged: true, surpriseBits: 1.0`)
        // replayed TWICE consecutively -> BOTH replays MUST be 0-row no-ops with ZERO
        // `deviation_count` bump and ZERO `revision` bump!
        let weak_priv65_meas = serde_json::json!([{
            "deviationUid": "dev-weak-priv-65",
            "relation": "iam.policy_write",
            "family": "cloud",
            "subject": "alice",
            "object": "iam:WeakPrivRole",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 1.0,
            "activeDays": 14,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": true,
            "originSourceType": "aws_cloudtrail",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 0,
            "eventTime": t0.to_rfc3339(),
            "exemplarEventUids": ["uid-weak-priv-65"]
        }]);
        for replay_idx in 0..2 {
            let weak_priv_rows = run_upsert(
                &pool,
                t0,
                Uuid::new_v4(),
                fp_m64,
                vec!["uid-m64-keep".into(), "uid-weak-priv-65".into()],
                weak_priv65_meas.clone(),
                None,
                serde_json::json!([]),
            )
            .await;
            assert_eq!(
                weak_priv_rows, 0,
                "replay #{replay_idx}: dropped weak privileged 65th measurement MUST be a strict no-op"
            );
        }
        let (m64_uids, rev_m64_after, cnt_m64_after): (Vec<String>, i64, i32) = sqlx::query_as(
            "SELECT exemplar_event_uids, revision, deviation_count FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_m64)
        .fetch_one(&pool)
        .await
        .expect("fetch m64 row after weak privileged replays");
        assert_eq!(rev_m64_after, rev_m64_before);
        assert_eq!(cnt_m64_after, 64);
        assert_eq!(m64_uids, vec!["uid-m64-keep".to_string()]);

        // Stronger 65th privileged measurement (`surpriseBits: 15.0`) IS admitted cleanly!
        let strong_priv65_meas = serde_json::json!([{
            "deviationUid": "dev-strong-priv-65",
            "relation": "iam.policy_write",
            "family": "cloud",
            "subject": "alice",
            "object": "iam:AdminBackdoor",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 15.0,
            "activeDays": 14,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": true,
            "originSourceType": "aws_cloudtrail",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 0,
            "eventTime": t0.to_rfc3339(),
            "exemplarEventUids": ["uid-strong-priv-65"]
        }]);
        let strong_rows = run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_m64,
            vec!["uid-m64-keep".into(), "uid-strong-priv-65".into()],
            strong_priv65_meas,
            None,
            serde_json::json!([]),
        )
        .await;
        assert_eq!(strong_rows, 1);
        let (m64_uids_strong, rev_m64_strong, cnt_m64_strong): (Vec<String>, i64, i32) = sqlx::query_as(
            "SELECT exemplar_event_uids, revision, deviation_count FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_m64)
        .fetch_one(&pool)
        .await
        .expect("fetch m64 row after strong privileged merge");
        assert_eq!(rev_m64_strong, rev_m64_before + 1);
        assert_eq!(cnt_m64_strong, 65);
        assert!(m64_uids_strong.contains(&"uid-strong-priv-65".to_string()));

        // (c5) R9 P2: Deterministic `COLLATE "C"` tie-breaking on equal-strength duplicate
        //      `deviationUid`s AND equal-strength 64-cap boundary measurements carrying distinct
        //      exemplar UIDs, with idempotent replay (`rows_affected == 0`)!
        let fp_tie_dup = "fp-r9-tie-dup";
        let dup_w1 = serde_json::json!([{
            "deviationUid": "dev-tie-dup",
            "relation": "iam.policy_write",
            "family": "cloud",
            "subject": "alice",
            "object": "iam:PutRolePolicy",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 10.0,
            "activeDays": 14,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": true,
            "originSourceType": "aws_cloudtrail",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 0,
            "eventTime": t0.to_rfc3339(),
            "exemplarEventUids": ["uid-dup-winner"]
        }]);
        let dup_w2 = serde_json::json!([{
            "deviationUid": "dev-tie-dup",
            "relation": "iam.policy_write",
            "family": "cloud",
            "subject": "alice",
            "object": "iam:PutRolePolicy",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 10.0,
            "activeDays": 14,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": true,
            "originSourceType": "aws_cloudtrail",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 0,
            "eventTime": t0.to_rfc3339(),
            "exemplarEventUids": ["uid-dup-challenger"]
        }]);
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_tie_dup,
            vec!["uid-dup-winner".into()],
            dup_w1,
            None,
            serde_json::json!([]),
        )
        .await;
        let dup_tie_rows = run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_tie_dup,
            vec!["uid-dup-challenger".into()],
            dup_w2,
            None,
            serde_json::json!([]),
        )
        .await;
        assert_eq!(
            dup_tie_rows, 0,
            "equal-strength duplicate deviationUid MUST deterministically keep existing src_ord=0 winner as a no-op"
        );
        let dup_tie_uids: Vec<String> = sqlx::query_scalar(
            "SELECT exemplar_event_uids FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_tie_dup)
        .fetch_one(&pool)
        .await
        .expect("fetch tie dup uids");
        assert_eq!(dup_tie_uids, vec!["uid-dup-winner".to_string()]);

        // Equal-strength 64-cap boundary tie: `dev-tie-01..dev-tie-64` (all surprise 10.0,
        // `dev-tie-64` holds distinct exemplar `uid-tie-64`), then `dev-tie-00` (`uid-tie-00`)
        // deterministically displaces `dev-tie-64` under `COLLATE "C"`, pruning `uid-tie-64`!
        let fp_tie_64 = "fp-r9-tie-64";
        let mk_tie = |idx: usize, ex_uid: &str| {
            serde_json::json!({
                "deviationUid": format!("dev-tie-{idx:02}"),
                "relation": "iam.policy_write",
                "family": "cloud",
                "subject": "alice",
                "object": format!("iam:TieRole{idx:02}"),
                "observed": 1.0,
                "expected": 0.0,
                "peerExpected": 0.0,
                "surpriseBits": 10.0,
                "activeDays": 14,
                "coverage": "established",
                "baselineVersion": 1,
                "shadow": false,
                "privileged": true,
                "originSourceType": "aws_cloudtrail",
                "parserQuarantined": false,
                "fastLaneEwma": 0.0,
                "lexicalPerplexityBits": 0.0,
                "privilegedBudget30d": 0,
                "eventTime": t0.to_rfc3339(),
                "exemplarEventUids": [ex_uid]
            })
        };
        let tie_initial: Vec<serde_json::Value> = (1..=64)
            .map(|i| mk_tie(i, if i == 64 { "uid-tie-64" } else { "uid-tie-shared" }))
            .collect();
        run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_tie_64,
            vec!["uid-tie-shared".into(), "uid-tie-64".into()],
            serde_json::Value::Array(tie_initial),
            None,
            serde_json::json!([]),
        )
        .await;
        let tie_00_arr = serde_json::json!([mk_tie(0, "uid-tie-00")]);
        let tie_admit = run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_tie_64,
            vec!["uid-tie-shared".into(), "uid-tie-00".into()],
            tie_00_arr.clone(),
            None,
            serde_json::json!([]),
        )
        .await;
        assert_eq!(tie_admit, 1, "dev-tie-00 must deterministically win COLLATE \"C\" tie over dev-tie-64");
        let (tie_uids_after, tie_rev_after): (Vec<String>, i64) = sqlx::query_as(
            "SELECT exemplar_event_uids, revision FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_tie_64)
        .fetch_one(&pool)
        .await
        .expect("fetch tie 64 row");
        assert_eq!(
            tie_uids_after,
            vec!["uid-tie-shared".to_string(), "uid-tie-00".to_string()],
            "evicted dev-tie-64 exemplar MUST be pruned when dev-tie-00 wins the COLLATE \"C\" tie"
        );
        // Replaying `dev-tie-00` OR losing `dev-tie-64` MUST both be strict 0-row no-ops!
        assert_eq!(
            run_upsert(
                &pool,
                t0,
                Uuid::new_v4(),
                fp_tie_64,
                vec!["uid-tie-shared".into(), "uid-tie-00".into()],
                tie_00_arr,
                None,
                serde_json::json!([]),
            )
            .await,
            0
        );
        assert_eq!(
            run_upsert(
                &pool,
                t0,
                Uuid::new_v4(),
                fp_tie_64,
                vec!["uid-tie-64".into()],
                serde_json::json!([mk_tie(64, "uid-tie-64")]),
                None,
                serde_json::json!([]),
            )
            .await,
            0
        );
        let tie_rev_final: i64 = sqlx::query_scalar(
            "SELECT revision FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(fp_tie_64)
        .fetch_one(&pool)
        .await
        .expect("fetch tie final rev");
        assert_eq!(tie_rev_final, tie_rev_after);

        // (e) R9 P1 #1: Production-shaped EpisodeCorrelator 65-measurement eviction BEFORE
        //     first persistence + SQL INSERT VALUES positive-provenance defense-in-depth!
        let mut prod_corr = EpisodeCorrelator::default();
        let mut first_weak = DeviationInput {
            deviation_uid: "prod-weak-00".into(),
            tenant_id: "acme".into(),
            relation: "process.host_process".into(),
            family: "process".into(),
            subject: "bob".into(),
            subject_kind: "host".into(),
            object: "helper_weak".into(),
            observed: 1.0,
            expected: 0.0,
            peer_expected: 0.0,
            surprise_bits: 2.0,
            active_days: 14,
            coverage: "established".into(),
            baseline_version: 1,
            shadow: false,
            privileged: false,
            origin_source_type: "sysmon".into(),
            parser_quarantined: false,
            fast_lane_ewma: 0.0,
            lexical_perplexity_bits: 0.0,
            privileged_budget_30d: 0,
            event_time: t0,
            ingest_time: t0,
            exemplar_event_uids: vec!["uid-prod-evicted-weak".into()],
            link_keys: vec![],
            raw_device_hostname: None,
            cohort_id: None,
        };
        let prod_ep_id = prod_corr.ingest(first_weak.clone()).episode_id();
        for i in 1..=64 {
            first_weak.deviation_uid = format!("prod-strong-{i:02}");
            first_weak.object = format!("helper_strong_{i:02}");
            first_weak.surprise_bits = 5.0 + (i as f64) * 0.1;
            first_weak.event_time = t0 + Duration::seconds(i as i64);
            first_weak.ingest_time = first_weak.event_time;
            first_weak.exemplar_event_uids = vec![format!("uid-prod-strong-{i:02}")];
            assert_eq!(prod_corr.ingest(first_weak.clone()).episode_id(), prod_ep_id);
        }
        let prod_ep = prod_corr.episode_by_id(prod_ep_id).unwrap();
        assert_eq!(prod_ep.measurements.len(), 64);
        assert!(
            !prod_ep.exemplar_event_uids.contains(&"uid-prod-evicted-weak".to_string()),
            "EpisodeCorrelator must prune evicted measurement UID before first persistence"
        );
        let prod_meas_json = serde_json::to_value(&prod_ep.measurements).unwrap();
        // Even if a caller intentionally passes the evicted UID + a rogue orphan UID
        // on the VERY FIRST INSERT, `prepare_initial_episode_insert` MUST prune both!
        let mut tampered_first_uids = prod_ep.exemplar_event_uids.clone();
        tampered_first_uids.insert(0, "uid-prod-evicted-weak".into());
        tampered_first_uids.insert(1, "uid-rogue-first-insert".into());
        let first_insert_rows = run_upsert(
            &pool,
            t0,
            prod_ep.id,
            &prod_ep.fingerprint,
            tampered_first_uids,
            prod_meas_json,
            None,
            serde_json::json!([]),
        )
        .await;
        assert_eq!(first_insert_rows, 1);
        let (first_stored_uids, first_rev): (Vec<String>, i64) = sqlx::query_as(
            "SELECT exemplar_event_uids, revision FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(&prod_ep.fingerprint)
        .fetch_one(&pool)
        .await
        .expect("fetch first-insert prod episode");
        assert_eq!(first_rev, 1);
        assert!(
            !first_stored_uids.contains(&"uid-prod-evicted-weak".to_string()),
            "evicted measurement UID MUST NOT be persisted on initial INSERT: {first_stored_uids:?}"
        );
        assert!(
            !first_stored_uids.contains(&"uid-rogue-first-insert".to_string()),
            "rogue orphaned UID MUST NOT be persisted on initial INSERT: {first_stored_uids:?}"
        );
        assert!(
            first_stored_uids.contains(&"uid-prod-strong-01".to_string()),
            "surviving measurement UIDs must be retained on initial INSERT: {first_stored_uids:?}"
        );

        // (c6) R10 P1: Production-shaped rehydration + restart/replay regression binding real
        //      cumulative `ep.deviation_count` (NOT hardcoded `1i32`!):
        //      1. Persist 64 strong privileged measurements (`deviation_count = 64`).
        //      2. Run TWO consecutive restart -> `rehydrate_recent_episodes_from_pg` -> absorb
        //         weaker privileged deviation (`surprise = 1.0`) -> persist cycles.
        //      3. Assert `ep.deviation_count == 64`, `rows_affected == 0` (even if a stale writer
        //         passes `deviation_count = 65`!), DB `deviation_count == 64`, and `revision` unchanged!
        let mut rehyd_seed_corr = EpisodeCorrelator::default();
        let mut seed_ep_id = None;
        for i in 0..64 {
            let dev = DeviationInput {
                deviation_uid: format!("r10-strong-priv-{i:02}"),
                tenant_id: "acme".into(),
                relation: "iam.policy_write".into(),
                family: "cloud".into(),
                subject: "charlie".into(),
                subject_kind: "user".into(),
                object: format!("iam:StrongRole{i:02}"),
                observed: 1.0,
                expected: 0.0,
                peer_expected: 0.0,
                surprise_bits: 10.0,
                active_days: 14,
                coverage: "established".into(),
                baseline_version: 1,
                shadow: false,
                privileged: true,
                origin_source_type: "aws_cloudtrail".into(),
                parser_quarantined: false,
                fast_lane_ewma: 0.0,
                lexical_perplexity_bits: 0.0,
                privileged_budget_30d: 0,
                event_time: t0,
                ingest_time: t0,
                exemplar_event_uids: vec!["uid-r10-strong".into()],
                link_keys: vec![],
                raw_device_hostname: None,
                cohort_id: None,
            };
            seed_ep_id = Some(rehyd_seed_corr.ingest(dev).episode_id());
        }
        let seed_ep = rehyd_seed_corr.episode_by_id(seed_ep_id.unwrap()).unwrap();
        assert_eq!(seed_ep.deviation_count, 64);
        assert_eq!(seed_ep.measurements.len(), 64);
        let seed_fp = seed_ep.fingerprint.clone();
        let bind_ep_upsert = |ep: &CorrelatedEpisode, dev_count_override: Option<i32>| {
            let families: Vec<String> = ep.families.iter().cloned().collect();
            let relations: Vec<String> = ep.relations.iter().cloned().collect();
            let sources: Vec<String> = ep.origin_source_types.iter().cloned().collect();
            let meas_json = serde_json::to_value(&ep.measurements).unwrap();
            let fused_json = serde_json::to_value(&ep.fused_signals).unwrap();
            (
                ep.id,
                ep.tenant_id.clone(),
                ep.fingerprint.clone(),
                ep.title.clone(),
                ep.primary_subject.clone(),
                ep.primary_subject_kind.clone(),
                families,
                relations,
                dev_count_override.unwrap_or(ep.deviation_count),
                ep.max_surprise_bits,
                ep.priority_score,
                ep.coverage.clone(),
                ep.active_days,
                ep.shadow,
                ep.privileged,
                sources,
                ep.exemplar_event_uids.clone(),
                ep.first_seen,
                ep.last_seen,
                meas_json,
                ep.baseline_version,
                fused_json,
            )
        };
        let p0 = bind_ep_upsert(seed_ep, None);
        let ins_r10 = execute_episode_upsert_with_fallback(
            &pool,
            EpisodeUpsertBindParams {
                id: p0.0,
                tenant_id: &p0.1,
                fingerprint: &p0.2,
                title: &p0.3,
                primary_subject: &p0.4,
                primary_subject_kind: &p0.5,
                families: &p0.6,
                relations: &p0.7,
                deviation_count: p0.8,
                max_surprise_bits: p0.9,
                priority_score: p0.10,
                coverage: &p0.11,
                active_days: p0.12,
                shadow: p0.13,
                privileged: p0.14,
                origin_source_types: &p0.15,
                safe_exemplar_uids: &p0.16,
                safe_legacy_exemplar_uids: &p0.16,
                first_seen: p0.17,
                last_seen: p0.18,
                measurements_json: &p0.19,
                benign_checks_json: &empty_arr,
                baseline_version: p0.20,
                front_door_json: &None,
                fused_signals_json: &p0.21,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &None,
                persisted_revision: None,
            },
        )
        .await
        .expect("insert 64-measurement rehydration seed episode")
        .expect("current schema rows_affected");
        assert_eq!(ins_r10, 1);
        let (r10_rev_0, r10_cnt_0): (i64, i32) = sqlx::query_as(
            "SELECT revision, deviation_count FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
        )
        .bind(&seed_fp)
        .fetch_one(&pool)
        .await
        .expect("fetch r10 seed row");
        assert_eq!(r10_cnt_0, 64);

        for restart_cycle in 0..2 {
            let mut restarted_corr = EpisodeCorrelator::default();
            let loaded = rehydrate_recent_episodes_from_pg(&pool, &mut restarted_corr)
                .await
                .expect("rehydrate episodes from PG");
            assert!(loaded >= 1);
            let weak_priv = DeviationInput {
                deviation_uid: format!("r10-weak-priv-replay-{restart_cycle}"),
                tenant_id: "acme".into(),
                relation: "iam.policy_write".into(),
                family: "cloud".into(),
                subject: "charlie".into(),
                subject_kind: "user".into(),
                object: format!("iam:WeakReplay{restart_cycle}"),
                observed: 1.0,
                expected: 0.0,
                peer_expected: 0.0,
                surprise_bits: 1.0,
                active_days: 14,
                coverage: "established".into(),
                baseline_version: 1,
                shadow: false,
                privileged: true,
                origin_source_type: "aws_cloudtrail".into(),
                parser_quarantined: false,
                fast_lane_ewma: 0.0,
                lexical_perplexity_bits: 0.0,
                privileged_budget_30d: 0,
                event_time: t0,
                ingest_time: t0,
                exemplar_event_uids: vec![format!("uid-r10-weak-{restart_cycle}")],
                link_keys: vec![],
                raw_device_hostname: None,
                cohort_id: None,
            };
            let ep_id = restarted_corr.ingest(weak_priv).episode_id();
            let ep = restarted_corr.episode_by_id(ep_id).unwrap();
            assert_eq!(ep.fingerprint, seed_fp);
            assert_eq!(
                ep.deviation_count, 64,
                "restart cycle {restart_cycle}: rejected weak privileged deviation MUST NOT bump in-memory deviation_count"
            );
            // Persist with real cumulative `ep.deviation_count` (64) AND with simulated inflated
            // `65` (proving merge engine independently refuses unverified raw `deviation_count` bumps!).
            for count_override in [None, Some(65)] {
                let p = bind_ep_upsert(ep, count_override);
                let affected = execute_episode_upsert_with_fallback(
                    &pool,
                    EpisodeUpsertBindParams {
                        id: p.0,
                        tenant_id: &p.1,
                        fingerprint: &p.2,
                        title: &p.3,
                        primary_subject: &p.4,
                        primary_subject_kind: &p.5,
                        families: &p.6,
                        relations: &p.7,
                        deviation_count: p.8,
                        max_surprise_bits: p.9,
                        priority_score: p.10,
                        coverage: &p.11,
                        active_days: p.12,
                        shadow: p.13,
                        privileged: p.14,
                        origin_source_types: &p.15,
                        safe_exemplar_uids: &p.16,
                        safe_legacy_exemplar_uids: &p.16,
                        first_seen: p.17,
                        last_seen: p.18,
                        measurements_json: &p.19,
                        benign_checks_json: &empty_arr,
                        baseline_version: p.20,
                        front_door_json: &None,
                        fused_signals_json: &p.21,
                        asset_tier: None,
                        entity_cohort: None,
                        cross_source_json: &None,
                        persisted_revision: None,
                    },
                )
                .await
                .expect("rehydrated weak replay upsert")
                .expect("current schema rows_affected");
                assert_eq!(
                    affected, 0,
                    "restart cycle {restart_cycle} (count_override={count_override:?}): dropped weak privileged replay MUST be a 0-row no-op"
                );
            }
            let (r10_rev, r10_cnt): (i64, i32) = sqlx::query_as(
                "SELECT revision, deviation_count FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = $1",
            )
            .bind(&seed_fp)
            .fetch_one(&pool)
            .await
            .expect("fetch r10 post-replay row");
            assert_eq!(r10_rev, r10_rev_0);
            assert_eq!(r10_cnt, 64);
        }

        // (c7) R10 P2: `privilegedBudget30d = u32::MAX` (`4_294_967_295`, > i32::MAX) MUST
        //      succeed cleanly on BOTH initial INSERT and idempotent conflict replay without
        //      32-bit signed integer overflow!
        let fp_u32max = "fp-r10-u32max-budget";
        let u32max_meas = serde_json::json!([{
            "deviationUid": "dev-u32max-1",
            "relation": "process.host_process",
            "family": "process",
            "subject": "dave",
            "object": "curl",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 6.0,
            "activeDays": 14,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": false,
            "originSourceType": "aws_cloudtrail",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": u32::MAX,
            "eventTime": t0.to_rfc3339(),
            "exemplarEventUids": ["uid-u32max-1"]
        }]);
        let u32max_ins = run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_u32max,
            vec!["uid-u32max-1".into()],
            u32max_meas.clone(),
            None,
            serde_json::json!([]),
        )
        .await;
        assert_eq!(u32max_ins, 1, "u32::MAX privilegedBudget30d MUST insert cleanly via ::bigint");
        let u32max_replay = run_upsert(
            &pool,
            t0,
            Uuid::new_v4(),
            fp_u32max,
            vec!["uid-u32max-1".into()],
            u32max_meas.clone(),
            None,
            serde_json::json!([]),
        )
        .await;
        assert_eq!(u32max_replay, 0, "u32::MAX replay MUST be a 0-row no-op");

        // (d) Legacy pre-441 schema fallback excludes fused exemplar UIDs completely!
        let legacy_schema = format!("fable_r7_legacy_{}", Uuid::new_v4().simple());
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE SCHEMA {legacy_schema}; \
             SET search_path TO {legacy_schema}; \
             CREATE TABLE detection_rules (id UUID PRIMARY KEY, dataset TEXT); \
             CREATE TABLE baseline_definitions (origin TEXT, slug TEXT, default_shadow BOOLEAN, shadow BOOLEAN, updated_at TIMESTAMPTZ, updated_by UUID);"
        )))
        .execute(&pool)
        .await
        .expect("create legacy schema");
        for mig in [
            include_str!("../../../migrations/postgres/436_continuous_baselines_and_episodes.sql"),
            include_str!("../../../migrations/postgres/437_baseline_front_door_attribution.sql"),
            include_str!("../../../migrations/postgres/440_baseline_ruling_snapshot_and_rev.sql"),
        ] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(mig))
                .execute(&pool)
                .await
                .expect("apply legacy migrations");
        }
        let legacy_fused = vec![FusedRuleSignal {
            rule_id: "rule-R".into(),
            rule_name: "Weak Rule R".into(),
            severity: "low".into(),
            event_uid: Some("uid-secret-legacy".into()),
            source_type: Some("hr_über".into()),
            contributing_sources: vec!["hr_über".into()],
            matched_at: None,
        }];
        let legacy_meas = mk_meas("dev-leg-1", "uid-base-legacy");
        let all_legacy_uids = vec!["uid-base-legacy".to_string(), "uid-secret-legacy".to_string()];
        let stripped_legacy_uids = exclude_fused_exemplar_uids(&all_legacy_uids, &legacy_fused);
        let leg_fams = vec!["cloud".to_string()];
        let leg_rels = vec!["iam.policy_write".to_string()];
        let leg_origs = vec!["aws_cloudtrail".to_string()];
        execute_episode_upsert_tier(
            &pool,
            EpisodeUpsertBindParams {
                id: Uuid::new_v4(),
                tenant_id: "acme",
                fingerprint: "fp-legacy-1",
                title: "Legacy Episode",
                primary_subject: "alice",
                primary_subject_kind: "user",
                families: &leg_fams,
                relations: &leg_rels,
                deviation_count: 1,
                max_surprise_bits: 7.5,
                priority_score: 20.0,
                coverage: "established",
                active_days: 14,
                shadow: false,
                privileged: true,
                origin_source_types: &leg_origs,
                safe_exemplar_uids: &all_legacy_uids,
                safe_legacy_exemplar_uids: &stripped_legacy_uids,
                first_seen: t0,
                last_seen: t0,
                measurements_json: &legacy_meas,
                benign_checks_json: &empty_arr,
                baseline_version: 1,
                front_door_json: &None,
                fused_signals_json: &empty_arr,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &None,
                persisted_revision: None,
            },
            EpisodeSchemaTier::Legacy,
        )
        .await
        .expect("legacy upsert");
        let legacy_stored_uids: Vec<String> = sqlx::query_scalar(
            "SELECT exemplar_event_uids FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = 'fp-legacy-1'",
        )
        .fetch_one(&pool)
        .await
        .expect("fetch legacy row");
        assert_eq!(legacy_stored_uids, vec!["uid-base-legacy".to_string()]);

        // Verify `u32::MAX` privilegedBudget30d ALSO inserts cleanly AND replays as a 0-row
        // no-op on legacy pre-441 upsert (`Fable R11 P2 #2`)!
        let leg_u32_fams = vec!["process".to_string()];
        let leg_u32_rels = vec!["process.host_process".to_string()];
        let leg_u32_uids = vec!["uid-u32max-1".to_string()];
        let legacy_u32max_rows = execute_episode_upsert_tier(
            &pool,
            EpisodeUpsertBindParams {
                id: Uuid::new_v4(),
                tenant_id: "acme",
                fingerprint: "fp-legacy-u32max",
                title: "Legacy u32max Episode",
                primary_subject: "dave",
                primary_subject_kind: "user",
                families: &leg_u32_fams,
                relations: &leg_u32_rels,
                deviation_count: 1,
                max_surprise_bits: 6.0,
                priority_score: 12.0,
                coverage: "established",
                active_days: 14,
                shadow: false,
                privileged: false,
                origin_source_types: &leg_origs,
                safe_exemplar_uids: &leg_u32_uids,
                safe_legacy_exemplar_uids: &leg_u32_uids,
                first_seen: t0,
                last_seen: t0,
                measurements_json: &u32max_meas,
                benign_checks_json: &empty_arr,
                baseline_version: 1,
                front_door_json: &None,
                fused_signals_json: &empty_arr,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &None,
                persisted_revision: None,
            },
            EpisodeSchemaTier::Legacy,
        )
        .await
        .expect("legacy u32::MAX upsert");
        assert_eq!(legacy_u32max_rows, 1);
        let (legacy_u32_rev_0, legacy_u32_cnt_0): (i64, i32) = sqlx::query_as(
            "SELECT revision, deviation_count FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = 'fp-legacy-u32max'",
        )
        .fetch_one(&pool)
        .await
        .expect("fetch legacy u32max row before replay");
        assert_eq!(legacy_u32_cnt_0, 1);
        let legacy_u32max_replay = execute_episode_upsert_tier(
            &pool,
            EpisodeUpsertBindParams {
                id: Uuid::new_v4(),
                tenant_id: "acme",
                fingerprint: "fp-legacy-u32max",
                title: "Legacy u32max Episode",
                primary_subject: "dave",
                primary_subject_kind: "user",
                families: &leg_u32_fams,
                relations: &leg_u32_rels,
                deviation_count: 1,
                max_surprise_bits: 6.0,
                priority_score: 12.0,
                coverage: "established",
                active_days: 14,
                shadow: false,
                privileged: false,
                origin_source_types: &leg_origs,
                safe_exemplar_uids: &leg_u32_uids,
                safe_legacy_exemplar_uids: &leg_u32_uids,
                first_seen: t0,
                last_seen: t0,
                measurements_json: &u32max_meas,
                benign_checks_json: &empty_arr,
                baseline_version: 1,
                front_door_json: &None,
                fused_signals_json: &empty_arr,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &None,
                persisted_revision: None,
            },
            EpisodeSchemaTier::Legacy,
        )
        .await
        .expect("legacy u32::MAX conflict replay");
        assert_eq!(
            legacy_u32max_replay, 0,
            "legacy u32::MAX conflict replay MUST be a 0-row no-op"
        );
        let (legacy_u32_rev_1, legacy_u32_cnt_1): (i64, i32) = sqlx::query_as(
            "SELECT revision, deviation_count FROM baseline_episodes WHERE tenant_id = 'acme' AND fingerprint = 'fp-legacy-u32max'",
        )
        .fetch_one(&pool)
        .await
        .expect("fetch legacy u32max row after replay");
        assert_eq!(legacy_u32_rev_1, legacy_u32_rev_0);
        assert_eq!(legacy_u32_cnt_1, legacy_u32_cnt_0);

        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE; DROP SCHEMA IF EXISTS {legacy_schema} CASCADE;"
        )))
        .execute(&pool)
        .await
        .ok();
    }

    /// P1-2 completeness check proving `measurement_rank_privileged_json` (delegating directly to
    /// `nanosiem_behavior::episodes::is_measurement_rank_privileged`) recognizes EVERY curated
    /// privileged operation token in `PRIVILEGED_OP_FULL_EXACT`, `PRIVILEGED_OP_EXACT`, and
    /// `PRIVILEGED_OP_TAIL` while preserving ASCII-only case folding & whitespace rules.
    #[test]
    fn fable_post_rebase_p1_2_sql_mirrors_every_canonical_privileged_op_token() {
        use nanosiem_behavior::{
            PRIVILEGED_OP_EXACT, PRIVILEGED_OP_FULL_EXACT, PRIVILEGED_OP_TAIL,
        };
        for tok in PRIVILEGED_OP_FULL_EXACT
            .iter()
            .chain(PRIVILEGED_OP_EXACT.iter())
            .chain(PRIVILEGED_OP_TAIL.iter())
        {
            let elem = serde_json::json!({
                "deviationUid": "d-tok",
                "relation": "sequence.rare_op_transition",
                "object": format!("ListBuckets->{tok}"),
                "privileged": false,
                "privilegedBudget30d": 0
            });
            assert!(
                measurement_rank_privileged_json(&elem),
                "measurement_rank_privileged_json missed canonical privileged op token '{tok}'"
            );
        }
        // ASCII case-folding succeeds while Unicode Kelvin sign / NBSP stay strictly non-privileged.
        assert!(measurement_rank_privileged_json(&serde_json::json!({
            "relation": "sequence.rare_op_transition",
            "object": "ListBuckets->KMS:DECRYPT"
        })));
        assert!(!measurement_rank_privileged_json(&serde_json::json!({
            "relation": "sequence.rare_op_transition",
            "object": "ListBuckets->\u{212A}ms:Decrypt"
        })));
        assert!(!measurement_rank_privileged_json(&serde_json::json!({
            "relation": "sequence.rare_op_transition",
            "object": "ListBuckets->\u{00A0}CreateAccessKey"
        })));
        // `u32::MAX` numeric and stringified `privilegedBudget30d` rank privileged cleanly.
        assert!(measurement_rank_privileged_json(&serde_json::json!({
            "relation": "process.host_process",
            "object": "ls",
            "privilegedBudget30d": u32::MAX
        })));
        assert!(measurement_rank_privileged_json(&serde_json::json!({
            "relation": "process.host_process",
            "object": "ls",
            "privilegedBudget30d": "4294967295"
        })));
    }

    /// Live PostgreSQL 17 ICU `en-US` verification for:
    /// - P1-1: Production `execute_episode_upsert_with_fallback` dispatch across 444, pre-444
    ///   (retains positively authorized fused exemplars via `safe_exemplar_uids`), and pre-441
    ///   legacy schemas (excludes fused-only exemplars via `safe_legacy_exemplar_uids` at caller
    ///   AND SQL layers).
    /// - P1-2: 64-measurement eviction boundary for `sequence.rare_op_transition` (exact,
    ///   service-prefixed, `KMS:Decrypt`, Kelvin-sign `\u{212A}ms:Decrypt`, and benign `GetObject`),
    ///   proving Rust `EpisodeCorrelator` and PostgreSQL 17 select the exact same 64 survivors
    ///   in the exact same rank order and preserve `cross_source_evidence_json` under CAS.
    #[tokio::test]
    async fn fable_post_rebase_p1_1_and_p1_2_fallback_dispatch_and_rare_op_eviction_if_configured()
    {
        let Some((test_db, pool)) = migrated_test_db(10).await else {
            return;
        };
        let base_ts = Utc::now() - Duration::hours(1);

        // --- Part A (P1-1): Production 3-tier fallback dispatch (`current`, `pre-444`, `legacy`) ---
        let pre444_schema = format!("fable_pr_pre444_{}", Uuid::now_v7().simple());
        let legacy_schema = format!("fable_pr_legacy_{}", Uuid::now_v7().simple());

        let setup_schema = |schema_name: String, migrations: Vec<&'static str>| {
            let url = test_db.url.clone();
            async move {
                let s_pool = sqlx::postgres::PgPoolOptions::new()
                    .max_connections(1)
                    .after_connect({
                        let schema_name = schema_name.clone();
                        move |conn, _| {
                            let schema_name = schema_name.clone();
                            Box::pin(async move {
                                sqlx::Executor::execute(
                                    conn,
                                    sqlx::AssertSqlSafe(format!("SET search_path TO {schema_name}")),
                                )
                                .await
                                .map(|_| ())
                            })
                        }
                    })
                    .connect(&url)
                    .await
                    .expect("connect schema pool");
                sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                    "CREATE SCHEMA {schema_name};
                     CREATE TABLE {schema_name}.detection_rules (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), dataset TEXT);"
                )))
                .execute(&s_pool)
                .await
                .expect("create throwaway schema");
                for mig in migrations {
                    sqlx::raw_sql(sqlx::AssertSqlSafe(mig))
                        .execute(&s_pool)
                        .await
                        .expect("apply migration");
                }
                s_pool
            }
        };

        let pre444_pool = setup_schema(
            pre444_schema.clone(),
            vec![
                include_str!("../../../migrations/postgres/436_continuous_baselines_and_episodes.sql"),
                include_str!("../../../migrations/postgres/437_baseline_front_door_attribution.sql"),
                include_str!("../../../migrations/postgres/439_baseline_definitions.sql"),
                include_str!("../../../migrations/postgres/440_baseline_ruling_snapshot_and_rev.sql"),
                include_str!("../../../migrations/postgres/441_baseline_enterprise_maturity.sql"),
            ],
        )
        .await;
        let legacy_pool = setup_schema(
            legacy_schema.clone(),
            vec![
                include_str!("../../../migrations/postgres/436_continuous_baselines_and_episodes.sql"),
                include_str!("../../../migrations/postgres/437_baseline_front_door_attribution.sql"),
                include_str!("../../../migrations/postgres/439_baseline_definitions.sql"),
                include_str!("../../../migrations/postgres/440_baseline_ruling_snapshot_and_rev.sql"),
            ],
        )
        .await;

        let meas = serde_json::json!([{
            "deviationUid": "dev-fb-1",
            "relation": "cloud.operation",
            "family": "cloud",
            "subject": "alice",
            "object": "iam:policy_write",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 9.0,
            "activeDays": 14,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": true,
            "originSourceType": "aws_cloudtrail",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 1,
            "eventTime": base_ts.to_rfc3339(),
            "exemplarEventUids": ["uid-base-1"]
        }]);
        let fused = serde_json::json!([{
            "ruleId": Uuid::now_v7(),
            "ruleName": "Weak IAM Signal",
            "severity": "low",
            "sourceType": "aws_cloudtrail",
            "contributingSources": ["aws_cloudtrail"],
            "eventUid": "uid-fused-1",
            "matchedAt": base_ts.to_rfc3339()
        }]);
        let empty_checks = serde_json::json!([]);
        let families = vec!["cloud".to_string(), "detection_signal".to_string()];
        let relations = vec!["cloud.operation".to_string()];
        let origins = vec!["aws_cloudtrail".to_string()];
        let safe_exemplars = vec!["uid-base-1".to_string(), "uid-fused-1".to_string()];
        let safe_legacy_exemplars = vec!["uid-base-1".to_string()];

        let mk_params = |id: Uuid, fp: &'static str| EpisodeUpsertBindParams {
            id,
            tenant_id: "acme",
            fingerprint: fp,
            title: "Fallback dispatch test",
            primary_subject: "alice",
            primary_subject_kind: "user",
            families: &families,
            relations: &relations,
            deviation_count: 1,
            max_surprise_bits: 9.0,
            priority_score: 12.0,
            coverage: "established",
            active_days: 14,
            shadow: false,
            privileged: true,
            origin_source_types: &origins,
            safe_exemplar_uids: &safe_exemplars,
            safe_legacy_exemplar_uids: &safe_legacy_exemplars,
            first_seen: base_ts,
            last_seen: base_ts,
            measurements_json: &meas,
            benign_checks_json: &empty_checks,
            baseline_version: 1,
            front_door_json: &None,
            fused_signals_json: &fused,
            asset_tier: Some("tier1"),
            entity_cohort: Some("admins"),
            cross_source_json: &None,
            persisted_revision: None,
        };

        // 1. Pre-444 fallback (has `fused_signals_json`, lacks `cross_source_evidence_json`):
        //    MUST bind `safe_exemplar_uids` so positively authorized `uid-fused-1` IS retained!
        let pre444_id = Uuid::now_v7();
        let pre444_ins = execute_episode_upsert_with_fallback(&pre444_pool, mk_params(pre444_id, "fp-pre444"))
            .await
            .expect("pre-444 fallback dispatch must succeed");
        assert_eq!(pre444_ins, None, "pre-444 fallback must return Ok(None) for fail-closed CAS");
        let (pre444_uids, pre444_fused): (Vec<String>, serde_json::Value) = sqlx::query_as(
            "SELECT exemplar_event_uids, fused_signals_json FROM baseline_episodes WHERE id = $1",
        )
        .bind(pre444_id)
        .fetch_one(&pre444_pool)
        .await
        .expect("fetch pre-444 row");
        assert!(
            pre444_uids.contains(&"uid-base-1".to_string())
                && pre444_uids.contains(&"uid-fused-1".to_string()),
            "pre-444 fallback MUST retain both baseline and positively authorized fused exemplars: {pre444_uids:?}"
        );
        assert_eq!(pre444_fused.as_array().map(Vec::len), Some(1));
        // Pre-444 conflict no-op replay + real conflict UPDATE (`UPDATE_EPISODE_PRE_444_SQL`).
        assert_eq!(
            execute_episode_upsert_with_fallback(&pre444_pool, mk_params(Uuid::now_v7(), "fp-pre444"))
                .await
                .expect("pre-444 noop replay"),
            None
        );
        let pre444_rev_noop: i64 =
            sqlx::query_scalar("SELECT revision FROM baseline_episodes WHERE id = $1")
                .bind(pre444_id)
                .fetch_one(&pre444_pool)
                .await
                .unwrap();
        assert_eq!(pre444_rev_noop, 1, "pre-444 no-op replay must not bump revision");
        let meas_pre444_v2 = serde_json::json!([{
            "deviationUid": "dev-fb-2",
            "relation": "cloud.operation",
            "family": "cloud",
            "subject": "alice",
            "object": "iam:CreateAccessKey",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 12.0,
            "activeDays": 15,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": true,
            "originSourceType": "aws_cloudtrail",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 1,
            "eventTime": (base_ts + Duration::minutes(1)).to_rfc3339(),
            "exemplarEventUids": ["uid-base-2"]
        }]);
        let pre444_v2_ex = vec!["uid-base-2".to_string()];
        let mut pre444_upd = mk_params(Uuid::now_v7(), "fp-pre444");
        pre444_upd.measurements_json = &meas_pre444_v2;
        pre444_upd.safe_exemplar_uids = &pre444_v2_ex;
        pre444_upd.safe_legacy_exemplar_uids = &pre444_v2_ex;
        pre444_upd.max_surprise_bits = 12.0;
        pre444_upd.active_days = 15;
        pre444_upd.last_seen = base_ts + Duration::minutes(1);
        pre444_upd.asset_tier = Some("tier0");
        assert_eq!(
            execute_episode_upsert_with_fallback(&pre444_pool, pre444_upd)
                .await
                .expect("pre-444 conflict update"),
            None
        );
        let (pre444_rev2, pre444_cnt2, pre444_tier2): (i64, i32, Option<String>) = sqlx::query_as(
            "SELECT revision, deviation_count, asset_tier FROM baseline_episodes WHERE id = $1",
        )
        .bind(pre444_id)
        .fetch_one(&pre444_pool)
        .await
        .unwrap();
        assert_eq!(pre444_rev2, 2);
        assert_eq!(pre444_cnt2, 2);
        assert_eq!(pre444_tier2.as_deref(), Some("tier0"));

        // 2. Pre-441 legacy fallback (lacks `fused_signals_json`):
        //    MUST bind `safe_legacy_exemplar_uids` so fused-only `uid-fused-1` is excluded at the
        //    caller layer (proving `safe_legacy_exemplar_uids` is used even if a measurement also
        //    contained a shared UID or not, we pass a distinct marker in `safe_exemplar_uids` only!).
        let legacy_id = Uuid::now_v7();
        let meas_with_extra = serde_json::json!([{
            "deviationUid": "dev-fb-legacy",
            "relation": "cloud.operation",
            "family": "cloud",
            "subject": "alice",
            "object": "iam:policy_write",
            "observed": 1.0,
            "expected": 0.0,
            "peerExpected": 0.0,
            "surpriseBits": 9.0,
            "activeDays": 14,
            "coverage": "established",
            "baselineVersion": 1,
            "shadow": false,
            "privileged": true,
            "originSourceType": "aws_cloudtrail",
            "parserQuarantined": false,
            "fastLaneEwma": 0.0,
            "lexicalPerplexityBits": 0.0,
            "privilegedBudget30d": 1,
            "eventTime": base_ts.to_rfc3339(),
            "exemplarEventUids": ["uid-base-1", "uid-fused-1"]
        }]);
        let mut legacy_params = mk_params(legacy_id, "fp-legacy");
        legacy_params.measurements_json = &meas_with_extra;
        let legacy_ins = execute_episode_upsert_with_fallback(&legacy_pool, legacy_params)
            .await
            .expect("pre-441 legacy fallback dispatch must succeed");
        assert_eq!(legacy_ins, None, "pre-441 legacy fallback must return Ok(None)");
        let (legacy_uids,): (Vec<String>,) =
            sqlx::query_as("SELECT exemplar_event_uids FROM baseline_episodes WHERE id = $1")
                .bind(legacy_id)
                .fetch_one(&legacy_pool)
                .await
                .expect("fetch legacy row");
        assert_eq!(
            legacy_uids,
            vec!["uid-base-1".to_string()],
            "pre-441 legacy fallback MUST bind safe_legacy_exemplar_uids (excluding uid-fused-1 at caller layer even when present in measurements_json!)"
        );
        // Legacy conflict UPDATE (`UPDATE_EPISODE_LEGACY_SQL`) must merge cleanly and keep fused UIDs excluded!
        let mut legacy_upd = mk_params(Uuid::now_v7(), "fp-legacy");
        legacy_upd.measurements_json = &meas_pre444_v2;
        legacy_upd.safe_exemplar_uids = &safe_exemplars;
        legacy_upd.safe_legacy_exemplar_uids = &pre444_v2_ex;
        legacy_upd.max_surprise_bits = 12.0;
        legacy_upd.last_seen = base_ts + Duration::minutes(1);
        assert_eq!(
            execute_episode_upsert_with_fallback(&legacy_pool, legacy_upd)
                .await
                .expect("pre-441 legacy conflict update"),
            None
        );
        let (legacy_rev2, legacy_cnt2, legacy_uids2): (i64, i32, Vec<String>) = sqlx::query_as(
            "SELECT revision, deviation_count, exemplar_event_uids FROM baseline_episodes WHERE id = $1",
        )
        .bind(legacy_id)
        .fetch_one(&legacy_pool)
        .await
        .unwrap();
        assert_eq!(legacy_rev2, 2);
        assert_eq!(legacy_cnt2, 2);
        assert_eq!(legacy_uids2, vec!["uid-base-1".to_string(), "uid-base-2".to_string()]);

        // --- Part B (P1-2): 64-measurement eviction boundary for `sequence.rare_op_transition` ---
        let tenant_p12 = format!("t_p12_{}", Uuid::now_v7().simple());
        let fp_p12 = format!("fp_p12_{}", Uuid::now_v7().simple());
        let mk_dev = |uid: &str, rel: &str, obj: &str, src: &str, surp: f64, sec: i64| {
            let (family, subject_kind, _) =
                nanosiem_behavior::episodes::classify_deviation_relation(rel, "alice", obj);
            DeviationInput {
                deviation_uid: uid.to_string(),
                tenant_id: tenant_p12.clone(),
                family: family.to_string(),
                relation: rel.to_string(),
                subject: "alice".to_string(),
                subject_kind: subject_kind.to_string(),
                object: obj.to_string(),
                observed: 1.0,
                expected: 0.0,
                peer_expected: 0.0,
                surprise_bits: surp,
                active_days: 20,
                coverage: "established".to_string(),
                baseline_version: 1,
                shadow: false,
                privileged: false,
                origin_source_type: src.to_string(),
                parser_quarantined: false,
                fast_lane_ewma: 0.0,
                lexical_perplexity_bits: 0.0,
                privileged_budget_30d: 0,
                event_time: base_ts + Duration::seconds(sec),
                ingest_time: base_ts + Duration::seconds(sec),
                exemplar_event_uids: vec![format!("evt-{uid}")],
                link_keys: vec![],
                raw_device_hostname: None,
                cohort_id: None,
            }
        };

        // 64 measurements:
        // - r01..=r59: ordinary `process.host_process`, surprise 12.0
        // - r60: `sequence.rare_op_transition` `ListBuckets->CreateAccessKey` (privileged=false, surprise=0.5 -> MUST rank privileged!)
        // - r61: `sequence.rare_op_transition` `iam:ListRoles->iam:CreateAccessKey` (privileged=false, surprise=0.5 -> MUST rank privileged!)
        // - r62: `sequence.rare_op_transition` `ListBuckets->KMS:Decrypt` (privileged=false, surprise=0.5 -> MUST rank privileged!)
        // - r63: `sequence.rare_op_transition` `ListBuckets->\u{212A}ms:Decrypt` (Kelvin sign -> non-privileged, surprise=5.0)
        // - r64: `sequence.rare_op_transition` `ListBuckets->GetObject` (benign -> non-privileged, surprise=5.0 -> evicted on 65th!)
        let mut corr = EpisodeCorrelator::default();
        let mut p12_ep_id = None;
        for i in 1..=64u32 {
            let dev = match i {
                60 => mk_dev("r60", "sequence.rare_op_transition", "ListBuckets->CreateAccessKey", "aws_cloudtrail", 0.5, i as i64),
                61 => mk_dev("r61", "sequence.rare_op_transition", "iam:ListRoles->iam:CreateAccessKey", "aws_cloudtrail", 0.5, i as i64),
                62 => mk_dev("r62", "sequence.rare_op_transition", "ListBuckets->KMS:Decrypt", "aws_cloudtrail", 0.5, i as i64),
                63 => mk_dev("r63", "sequence.rare_op_transition", "ListBuckets->\u{212A}ms:Decrypt", "aws_cloudtrail", 5.0, i as i64),
                64 => mk_dev("r64", "sequence.rare_op_transition", "ListBuckets->GetObject", "aws_cloudtrail", 5.0, i as i64),
                _ => mk_dev(&format!("r{i:02}"), "process.host_process", &format!("cmd_{i:02}"), "sysmon", 12.0, i as i64),
            };
            p12_ep_id = Some(corr.ingest(dev).episode_id());
        }
        let p12_ep_id = p12_ep_id.unwrap();
        let ep1 = corr.episode_by_id(p12_ep_id).unwrap().clone();
        assert_eq!(ep1.measurements.len(), 64);
        assert_eq!(
            &ep1.measurements[0..3]
                .iter()
                .map(|m| m.deviation_uid.as_str())
                .collect::<Vec<_>>(),
            &vec!["r60", "r61", "r62"],
            "Rust must rank rare_op_transition privileged destinations r60/r61/r62 in top 3"
        );
        assert_eq!(ep1.measurements[62].deviation_uid, "r63");
        assert_eq!(ep1.measurements[63].deviation_uid, "r64");

        let cs1 = Some(serde_json::json!({"evaluated": true, "episodeRevision": 0, "evidence": {"sources": ["aws_cloudtrail", "sysmon"]}}));
        let ep1_fams: Vec<String> = ep1.families.iter().cloned().collect();
        let ep1_rels: Vec<String> = ep1.relations.iter().cloned().collect();
        let ep1_origs: Vec<String> = ep1.origin_source_types.iter().cloned().collect();
        let ep1_meas_val = serde_json::to_value(&ep1.measurements).unwrap();
        let empty_fused_p12 = serde_json::json!([]);
        execute_episode_upsert_with_fallback(
            &pool,
            EpisodeUpsertBindParams {
                id: p12_ep_id,
                tenant_id: &tenant_p12,
                fingerprint: &fp_p12,
                title: &ep1.title,
                primary_subject: &ep1.primary_subject,
                primary_subject_kind: &ep1.primary_subject_kind,
                families: &ep1_fams,
                relations: &ep1_rels,
                deviation_count: ep1.deviation_count,
                max_surprise_bits: ep1.max_surprise_bits,
                priority_score: ep1.priority_score,
                coverage: &ep1.coverage,
                active_days: ep1.active_days,
                shadow: ep1.shadow,
                privileged: ep1.privileged,
                origin_source_types: &ep1_origs,
                safe_exemplar_uids: &ep1.exemplar_event_uids,
                safe_legacy_exemplar_uids: &ep1.exemplar_event_uids,
                first_seen: ep1.first_seen,
                last_seen: ep1.last_seen,
                measurements_json: &ep1_meas_val,
                benign_checks_json: &empty_checks,
                baseline_version: ep1.baseline_version,
                front_door_json: &None,
                fused_signals_json: &empty_fused_p12,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &cs1,
                persisted_revision: None,
            },
        )
        .await
        .expect("insert p1-2 64-cap episode");

        // Push 65th measurement (surprise 10.0) -> BOTH Rust and PG MUST evict `r64` (keeping
        // `r60`, `r61`, `r62` in top 3 AND keeping `r63` Kelvin-sign before `r64` by UID tie-break!)
        // AND preserve `cross_source_evidence_json` under authoritative CAS!
        let _ = corr.ingest(mk_dev("r65", "process.host_process", "cmd_65", "okta", 10.0, 70));
        let ep2 = corr.episode_by_id(p12_ep_id).unwrap().clone();
        let rust_uids: Vec<String> = ep2.measurements.iter().map(|m| m.deviation_uid.clone()).collect();
        assert_eq!(rust_uids.len(), 64);
        assert_eq!(&rust_uids[0..3], &["r60", "r61", "r62"]);
        assert!(rust_uids.contains(&"r63".to_string()));
        assert!(!rust_uids.contains(&"r64".to_string()));
        assert!(rust_uids.contains(&"r65".to_string()));

        let cs2 = Some(serde_json::json!({"evaluated": true, "episodeRevision": 0, "evidence": {"sources": ["aws_cloudtrail", "okta", "sysmon"]}}));
        let ep2_fams: Vec<String> = ep2.families.iter().cloned().collect();
        let ep2_rels: Vec<String> = ep2.relations.iter().cloned().collect();
        let ep2_origs: Vec<String> = ep2.origin_source_types.iter().cloned().collect();
        let ep2_meas_val = serde_json::to_value(&ep2.measurements).unwrap();
        execute_episode_upsert_with_fallback(
            &pool,
            EpisodeUpsertBindParams {
                id: p12_ep_id,
                tenant_id: &tenant_p12,
                fingerprint: &fp_p12,
                title: &ep2.title,
                primary_subject: &ep2.primary_subject,
                primary_subject_kind: &ep2.primary_subject_kind,
                families: &ep2_fams,
                relations: &ep2_rels,
                deviation_count: ep2.deviation_count,
                max_surprise_bits: ep2.max_surprise_bits,
                priority_score: ep2.priority_score,
                coverage: &ep2.coverage,
                active_days: ep2.active_days,
                shadow: ep2.shadow,
                privileged: ep2.privileged,
                origin_source_types: &ep2_origs,
                safe_exemplar_uids: &ep2.exemplar_event_uids,
                safe_legacy_exemplar_uids: &ep2.exemplar_event_uids,
                first_seen: ep2.first_seen,
                last_seen: ep2.last_seen,
                measurements_json: &ep2_meas_val,
                benign_checks_json: &empty_checks,
                baseline_version: ep2.baseline_version,
                front_door_json: &None,
                fused_signals_json: &empty_fused_p12,
                asset_tier: None,
                entity_cohort: None,
                cross_source_json: &cs2,
                persisted_revision: Some(1),
            },
        )
        .await
        .expect("authoritative 65th upsert for rare_op_transition eviction boundary");

        let (rev, cs_after, meas_after): (i64, Option<serde_json::Value>, serde_json::Value) =
            sqlx::query_as(
                "SELECT revision, cross_source_evidence_json, measurements_json FROM baseline_episodes WHERE id = $1",
            )
            .bind(p12_ep_id)
            .fetch_one(&pool)
            .await
            .expect("fetch p1-2 updated row");
        assert_eq!(rev, 2);
        assert_eq!(
            cs_after
                .as_ref()
                .and_then(|v| v.get("episodeRevision"))
                .and_then(|v| v.as_i64()),
            Some(2),
            "authoritative CAS MUST preserve cross_source_evidence_json when Rust and PG rankings agree 1:1"
        );
        let pg_uids: Vec<String> =
            serde_json::from_value::<Vec<BaselineMeasurementRecord>>(meas_after)
                .unwrap()
                .into_iter()
                .map(|m| m.deviation_uid)
                .collect();
        assert_eq!(
            pg_uids, rust_uids,
            "PostgreSQL 17 and Rust MUST produce identical 64 surviving UIDs in identical order at eviction boundary"
        );

        let _ = sqlx::query("DELETE FROM baseline_episodes WHERE id = $1")
            .bind(p12_ep_id)
            .execute(&pool)
            .await;

        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS {pre444_schema} CASCADE; DROP SCHEMA IF EXISTS {legacy_schema} CASCADE;"
        )))
        .execute(&pool)
        .await
        .ok();
    }

    /// NAN-6184 live PostgreSQL concurrency regression test:
    /// Spawns 8 concurrent tokio tasks calling `execute_episode_upsert_with_fallback`
    /// simultaneously against the SAME `(tenant_id, fingerprint)` across:
    /// 1. Brand-new 8-way first-insert race (7 of 8 hit `ON CONFLICT DO NOTHING` and loop to `FOR UPDATE`),
    /// 2. 8-way concurrent conflict-merge updates exceeding the 64-measurement cap (88 distinct deviations),
    /// 3. 8-way concurrent idempotent no-op replay (`rows_affected == 0`, zero revision drift).
    #[tokio::test]
    async fn nan_6184_concurrent_8_way_upsert_race_and_merge_if_configured() {
        let Some((_test_db, pool)) = migrated_test_db(16).await else {
            return;
        };
        let tenant = format!("t_nan6184_conc_{}", Uuid::now_v7().simple());
        let fp = format!("fp_nan6184_conc_{}", Uuid::now_v7().simple());
        let t0 = Utc::now() - Duration::hours(1);

        let mk_meas = |uid: &str, ex_uid: &str, surp: f64, priv_flag: bool, sec: i64| {
            serde_json::json!({
                "deviationUid": uid,
                "relation": "process.host_process",
                "family": "process",
                "subject": "web-01",
                "object": format!("bin_{uid}"),
                "observed": 1.0,
                "expected": 0.0,
                "peerExpected": 0.0,
                "surpriseBits": surp,
                "activeDays": 14,
                "coverage": "established",
                "baselineVersion": 1,
                "shadow": false,
                "privileged": priv_flag,
                "originSourceType": "sysmon",
                "parserQuarantined": false,
                "fastLaneEwma": 0.0,
                "lexicalPerplexityBits": 0.0,
                "privilegedBudget30d": 0,
                "eventTime": (t0 + Duration::seconds(sec)).to_rfc3339(),
                "exemplarEventUids": [ex_uid]
            })
        };

        // Phase 1: 8-way concurrent brand-new first-insert race on the SAME `(tenant, fp)`.
        let mut phase1_handles = Vec::with_capacity(8);
        for worker in 0..8usize {
            let pool = pool.clone();
            let tenant = tenant.clone();
            let fp = fp.clone();
            let meas = serde_json::Value::Array(vec![mk_meas(
                &format!("p1-dev-{worker:02}"),
                &format!("p1-evt-{worker:02}"),
                6.0 + worker as f64,
                worker == 0,
                worker as i64,
            )]);
            let fused = serde_json::json!([{
                "ruleId": format!("conc-rule-{worker:02}"),
                "ruleName": format!("Conc Rule {worker}"),
                "severity": "low",
                "eventUid": format!("p1-fused-{worker:02}"),
                "sourceType": "aws_cloudtrail",
                "contributingSources": ["aws_cloudtrail"]
            }]);
            phase1_handles.push(tokio::spawn(async move {
                let fams = vec![format!("fam-{worker}")];
                let rels = vec![format!("rel-{worker}")];
                let origs = vec![format!("src-{worker}")];
                let uids = vec![
                    format!("p1-evt-{worker:02}"),
                    format!("p1-fused-{worker:02}"),
                ];
                let empty_checks = serde_json::json!([]);
                execute_episode_upsert_with_fallback(
                    &pool,
                    EpisodeUpsertBindParams {
                        id: Uuid::now_v7(),
                        tenant_id: &tenant,
                        fingerprint: &fp,
                        title: "Concurrent race episode",
                        primary_subject: "web-01",
                        primary_subject_kind: "host",
                        families: &fams,
                        relations: &rels,
                        deviation_count: 1,
                        max_surprise_bits: 6.0 + worker as f64,
                        priority_score: 10.0 + worker as f64,
                        coverage: "established",
                        active_days: 14,
                        shadow: false,
                        privileged: worker == 0,
                        origin_source_types: &origs,
                        safe_exemplar_uids: &uids,
                        safe_legacy_exemplar_uids: &uids,
                        first_seen: t0 + Duration::seconds(worker as i64),
                        last_seen: t0 + Duration::seconds(worker as i64),
                        measurements_json: &meas,
                        benign_checks_json: &empty_checks,
                        baseline_version: 1,
                        front_door_json: &None,
                        fused_signals_json: &fused,
                        asset_tier: None,
                        entity_cohort: None,
                        cross_source_json: &None,
                        persisted_revision: None,
                    },
                )
                .await
            }));
        }
        for h in phase1_handles {
            let res = h.await.expect("phase 1 task join").expect("phase 1 upsert zero errors");
            assert_eq!(res, Some(1), "each distinct concurrent writer must insert or merge");
        }

        let (p1_rev, p1_cnt, p1_priv, p1_fams, p1_rels, p1_origs, p1_uids, p1_meas, p1_fused): (
            i64,
            i32,
            bool,
            Vec<String>,
            Vec<String>,
            Vec<String>,
            Vec<String>,
            serde_json::Value,
            serde_json::Value,
        ) = sqlx::query_as(
            "SELECT revision, deviation_count, privileged, families, relations, origin_source_types, \
                    exemplar_event_uids, measurements_json, fused_signals_json \
               FROM baseline_episodes WHERE tenant_id = $1 AND fingerprint = $2",
        )
        .bind(&tenant)
        .bind(&fp)
        .fetch_one(&pool)
        .await
        .expect("fetch phase 1 row");
        assert_eq!(p1_rev, 8);
        assert_eq!(p1_cnt, 8);
        assert!(p1_priv);
        assert_eq!(p1_fams.len(), 8);
        assert_eq!(p1_rels.len(), 8);
        assert_eq!(p1_origs.len(), 8);
        assert_eq!(p1_uids.len(), 16);
        assert_eq!(p1_meas.as_array().unwrap().len(), 8);
        assert_eq!(p1_fused.as_array().unwrap().len(), 8);

        // Phase 2: 8-way concurrent conflict-merge updates pushing 80 more distinct deviations
        // (total 88 distinct -> deterministic top-64 survivors).
        let mut all_expected_meas: Vec<serde_json::Value> = (0..8)
            .map(|w| {
                mk_meas(
                    &format!("p1-dev-{w:02}"),
                    &format!("p1-evt-{w:02}"),
                    6.0 + w as f64,
                    w == 0,
                    w as i64,
                )
            })
            .collect();
        let mut phase2_handles = Vec::with_capacity(8);
        for worker in 0..8usize {
            let mut batch = Vec::with_capacity(10);
            let mut batch_uids = Vec::with_capacity(10);
            for j in 0..10usize {
                let idx = worker * 10 + j;
                let uid = format!("p2-dev-{idx:02}");
                let ex_uid = format!("p2-evt-{idx:02}");
                // Give distinct deterministic surprise scores and mark idx < 4 privileged.
                let surp = 2.0 + (idx as f64) * 0.25;
                let m = mk_meas(&uid, &ex_uid, surp, idx < 4, 100 + idx as i64);
                all_expected_meas.push(m.clone());
                batch.push(m);
                batch_uids.push(ex_uid);
            }
            let pool = pool.clone();
            let tenant = tenant.clone();
            let fp = fp.clone();
            let meas_val = serde_json::Value::Array(batch);
            phase2_handles.push(tokio::spawn(async move {
                let fams = vec!["fam-0".to_string()];
                let rels = vec!["rel-0".to_string()];
                let origs = vec!["src-0".to_string()];
                let empty_arr = serde_json::json!([]);
                execute_episode_upsert_with_fallback(
                    &pool,
                    EpisodeUpsertBindParams {
                        id: Uuid::now_v7(),
                        tenant_id: &tenant,
                        fingerprint: &fp,
                        title: "Concurrent race episode",
                        primary_subject: "web-01",
                        primary_subject_kind: "host",
                        families: &fams,
                        relations: &rels,
                        deviation_count: 10,
                        max_surprise_bits: 25.0,
                        priority_score: 25.0,
                        coverage: "established",
                        active_days: 14,
                        shadow: false,
                        privileged: worker == 0,
                        origin_source_types: &origs,
                        safe_exemplar_uids: &batch_uids,
                        safe_legacy_exemplar_uids: &batch_uids,
                        first_seen: t0,
                        last_seen: t0 + Duration::seconds(200),
                        measurements_json: &meas_val,
                        benign_checks_json: &empty_arr,
                        baseline_version: 1,
                        front_door_json: &None,
                        fused_signals_json: &empty_arr,
                        asset_tier: None,
                        entity_cohort: None,
                        cross_source_json: &None,
                        persisted_revision: None,
                    },
                )
                .await
            }));
        }
        for h in phase2_handles {
            h.await.expect("phase 2 task join").expect("phase 2 upsert zero errors");
        }

        let (expected_top64_val, expected_top64_keys) = merge_measurements_json(
            &serde_json::json!([]),
            &serde_json::Value::Array(all_expected_meas),
        );
        assert_eq!(expected_top64_keys.len(), 64);

        let (p2_rev, p2_cnt, p2_meas, p2_uids): (i64, i32, serde_json::Value, Vec<String>) =
            sqlx::query_as(
                "SELECT revision, deviation_count, measurements_json, exemplar_event_uids \
                   FROM baseline_episodes WHERE tenant_id = $1 AND fingerprint = $2",
            )
            .bind(&tenant)
            .bind(&fp)
            .fetch_one(&pool)
            .await
            .expect("fetch phase 2 row");
        let actual_keys: Vec<String> = p2_meas
            .as_array()
            .unwrap()
            .iter()
            .map(measurement_dev_key)
            .collect();
        assert_eq!(
            actual_keys, expected_top64_keys,
            "8-way concurrent conflict merge MUST converge to exact deterministic top-64 order"
        );
        assert!(p2_cnt >= 64 && p2_cnt <= 88);
        assert!(p2_uids.len() <= MAX_EXEMPLAR_EVENT_UIDS);

        // Phase 3: 8-way concurrent idempotent replay of the converged top-64 payload ->
        // ZERO errors, `Ok(Some(0))` for every task, ZERO revision bumps!
        let mut phase3_handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let pool = pool.clone();
            let tenant = tenant.clone();
            let fp = fp.clone();
            let meas_replay = expected_top64_val.clone();
            let uids_replay = p2_uids.clone();
            phase3_handles.push(tokio::spawn(async move {
                let fams = vec!["fam-0".to_string()];
                let rels = vec!["rel-0".to_string()];
                let origs = vec!["src-0".to_string()];
                let empty_arr = serde_json::json!([]);
                execute_episode_upsert_with_fallback(
                    &pool,
                    EpisodeUpsertBindParams {
                        id: Uuid::now_v7(),
                        tenant_id: &tenant,
                        fingerprint: &fp,
                        title: "Concurrent race episode",
                        primary_subject: "web-01",
                        primary_subject_kind: "host",
                        families: &fams,
                        relations: &rels,
                        deviation_count: 64,
                        max_surprise_bits: 25.0,
                        priority_score: 25.0,
                        coverage: "established",
                        active_days: 14,
                        shadow: false,
                        privileged: true,
                        origin_source_types: &origs,
                        safe_exemplar_uids: &uids_replay,
                        safe_legacy_exemplar_uids: &uids_replay,
                        first_seen: t0,
                        last_seen: t0 + Duration::seconds(200),
                        measurements_json: &meas_replay,
                        benign_checks_json: &empty_arr,
                        baseline_version: 1,
                        front_door_json: &None,
                        fused_signals_json: &empty_arr,
                        asset_tier: None,
                        entity_cohort: None,
                        cross_source_json: &None,
                        persisted_revision: Some(p2_rev),
                    },
                )
                .await
            }));
        }
        for h in phase3_handles {
            let res = h.await.expect("phase 3 task join").expect("phase 3 replay zero errors");
            assert_eq!(res, Some(0), "concurrent idempotent replay must be a 0-row no-op");
        }
        let p3_rev: i64 = sqlx::query_scalar(
            "SELECT revision FROM baseline_episodes WHERE tenant_id = $1 AND fingerprint = $2",
        )
        .bind(&tenant)
        .bind(&fp)
        .fetch_one(&pool)
        .await
        .expect("fetch phase 3 revision");
        assert_eq!(p3_rev, p2_rev);

        let _ = sqlx::query(
            "DELETE FROM baseline_episodes WHERE tenant_id = $1 AND fingerprint = $2",
        )
        .bind(&tenant)
        .bind(&fp)
        .execute(&pool)
        .await;
    }

    /// Fable R1 regression unit tests covering:
    /// - P1 (`serde_json/float_roundtrip`): exact bit-for-bit JSON round-trip of `12.323490104978221`
    ///   and `9.041681779168925` producing a true `None` no-op in `merge_existing_episode`.
    /// - P2 #2 (non-C collation `contributingSources` stability): existing `en_US.UTF-8` ordered
    ///   `["alpha", "__nano:unresolved_source__"]` replayed with `["__nano:unresolved_source__", "alpha"]`
    ///   produces a `None` no-op (zero revision bump), while adding a new source DOES update.
    /// - P2 #3 (`FOR NO KEY UPDATE`): all 3 SELECT locking statements use `FOR NO KEY UPDATE`
    ///   (never bare `FOR UPDATE`) so child FK `FOR KEY SHARE` locks are never blocked.
    /// - P2 #4 (`-0.0` vs `0.0`): `-0.0` normalizes to `0.0` so `total_cmp` ties identically to PG.
    #[test]
    fn fable_r1_float_roundtrip_collation_lock_mode_and_neg_zero_invariants() {
        // P2 #3: Lock strength check across all 3 schema tiers.
        for (name, sql) in [
            ("SELECT_EPISODE_FOR_UPDATE_CURRENT_SQL", SELECT_EPISODE_FOR_UPDATE_CURRENT_SQL),
            ("SELECT_EPISODE_FOR_UPDATE_PRE_444_SQL", SELECT_EPISODE_FOR_UPDATE_PRE_444_SQL),
            ("SELECT_EPISODE_FOR_UPDATE_LEGACY_SQL", SELECT_EPISODE_FOR_UPDATE_LEGACY_SQL),
        ] {
            assert!(
                sql.contains("FOR NO KEY UPDATE"),
                "{name} must use FOR NO KEY UPDATE to avoid blocking child FK FOR KEY SHARE locks"
            );
            assert!(
                !sql.contains("FOR UPDATE"),
                "{name} must not use bare FOR UPDATE"
            );
        }

        // P1: `serde_json/float_roundtrip` exact f64 JSON text round-trip parity.
        let t0 = pg_timestamptz_micros(Utc::now() - Duration::minutes(30));
        let orig_meas = serde_json::json!([
            {
                "deviationUid": "dev-f1",
                "relation": "process.host_process",
                "family": "process",
                "subject": "host-01",
                "object": "bin_a",
                "surpriseBits": 12.323490104978221f64,
                "privileged": false,
                "privilegedBudget30d": 0,
                "exemplarEventUids": ["evt-f1"]
            },
            {
                "deviationUid": "dev-f2",
                "relation": "process.host_process",
                "family": "process",
                "subject": "host-01",
                "object": "bin_b",
                "surpriseBits": 9.041681779168925f64,
                "privileged": false,
                "privilegedBudget30d": 0,
                "exemplarEventUids": ["evt-f2"]
            }
        ]);
        let roundtripped_meas: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&orig_meas).unwrap()).unwrap();
        assert_eq!(
            roundtripped_meas[0]["surpriseBits"].as_f64(),
            Some(12.323490104978221f64)
        );
        assert_eq!(
            roundtripped_meas[1]["surpriseBits"].as_f64(),
            Some(9.041681779168925f64)
        );
        assert!(jsonb_values_equal(&orig_meas, &roundtripped_meas));

        let fam = vec!["process".to_string()];
        let rel = vec!["process.host_process".to_string()];
        let orig = vec!["sysmon".to_string()];
        let uids = vec!["evt-f1".to_string(), "evt-f2".to_string()];
        let empty_arr = serde_json::json!([]);
        // P2 #2: Seed existing row with non-C `en_US.UTF-8` collation order `["alpha", "__nano:unresolved_source__"]`.
        let existing_fused = serde_json::json!([{
            "ruleId": "rule-coll",
            "ruleName": "Collation Rule",
            "severity": "low",
            "eventUid": "evt-f1",
            "sourceType": "alpha",
            "contributingSources": ["alpha", UNRESOLVED_SOURCE_SENTINEL]
        }]);
        let incoming_fused_same_set = serde_json::json!([{
            "ruleId": "rule-coll",
            "ruleName": "Collation Rule",
            "severity": "low",
            "eventUid": "evt-f1",
            "sourceType": "alpha",
            "contributingSources": [UNRESOLVED_SOURCE_SENTINEL, "alpha"]
        }]);
        let existing = ExistingEpisodeRow {
            families: fam.clone(),
            relations: rel.clone(),
            deviation_count: 2,
            max_surprise_bits: 12.323490104978221f64,
            priority_score: 12.323490104978221f64,
            coverage: "established".into(),
            active_days: 14,
            shadow: false,
            privileged: false,
            revision: 1,
            status: "open".into(),
            triaged_at: None,
            origin_source_types: orig.clone(),
            exemplar_event_uids: uids.clone(),
            first_seen: t0,
            last_seen: t0,
            measurements_json: roundtripped_meas,
            front_door_attribution_json: None,
            fused_signals_json: existing_fused,
            asset_tier: None,
            entity_cohort: None,
        };
        let cs = Some(serde_json::json!({"evaluated": true, "episodeRevision": 1}));
        let replay_params = EpisodeUpsertBindParams {
            id: Uuid::now_v7(),
            tenant_id: "acme",
            fingerprint: "fp-fable-r1",
            title: "float + collation replay",
            primary_subject: "host-01",
            primary_subject_kind: "host",
            families: &fam,
            relations: &rel,
            deviation_count: 2,
            max_surprise_bits: 12.323490104978221f64,
            priority_score: 12.323490104978221f64,
            coverage: "established",
            active_days: 14,
            shadow: false,
            privileged: false,
            origin_source_types: &orig,
            safe_exemplar_uids: &uids,
            safe_legacy_exemplar_uids: &uids,
            first_seen: t0,
            last_seen: t0,
            measurements_json: &orig_meas,
            benign_checks_json: &empty_arr,
            baseline_version: 1,
            front_door_json: &None,
            fused_signals_json: &incoming_fused_same_set,
            asset_tier: None,
            entity_cohort: None,
            cross_source_json: &cs,
            persisted_revision: Some(1),
        };
        assert!(
            merge_existing_episode(&existing, &replay_params, EpisodeSchemaTier::Current).is_none(),
            "float_roundtrip replay + non-C collation contributingSources permutation MUST be a true no-op (zero revision bump)"
        );

        // Adding a genuinely new source `"beta"` MUST still trigger an update and canonicalize.
        let incoming_fused_new_src = serde_json::json!([{
            "ruleId": "rule-coll",
            "ruleName": "Collation Rule",
            "severity": "low",
            "eventUid": "evt-f1",
            "sourceType": "beta",
            "contributingSources": ["beta"]
        }]);
        let mut add_src_params = replay_params;
        add_src_params.fused_signals_json = &incoming_fused_new_src;
        let updated = merge_existing_episode(&existing, &add_src_params, EpisodeSchemaTier::Current)
            .expect("adding new source 'beta' must trigger update");
        assert_eq!(
            updated.fused_signals_json[0]["contributingSources"],
            serde_json::json!([UNRESOLVED_SOURCE_SENTINEL, "alpha", "beta"])
        );

        // P2 #4: `-0.0` vs `0.0` tie normalization in `merge_measurements_json`.
        // 1) Duplicate `deviationUid`: existing `src_ord = 0` (`-0.0`) beats incoming `src_ord = 1` (`0.0`).
        let neg_zero_existing = serde_json::json!([{
            "deviationUid": "dup-zero",
            "relation": "process.host_process",
            "object": "existing_winner",
            "surpriseBits": -0.0f64,
            "privileged": false
        }]);
        let pos_zero_incoming = serde_json::json!([{
            "deviationUid": "dup-zero",
            "relation": "process.host_process",
            "object": "incoming_challenger",
            "surpriseBits": 0.0f64,
            "privileged": false
        }]);
        let (dup_merged, _) = merge_measurements_json(&neg_zero_existing, &pos_zero_incoming);
        assert_eq!(
            dup_merged[0]["object"],
            serde_json::json!("existing_winner"),
            "-0.0 existing measurement must tie 0.0 incoming and win via src_ord = 0"
        );
        // 2) Distinct UIDs: `dev-a` (`-0.0`) sorts before `dev-b` (`0.0`) by `dev_key` C-ASC tiebreaker.
        let distinct_zeros = serde_json::json!([
            {"deviationUid": "dev-b", "relation": "process.host_process", "object": "b", "surpriseBits": 0.0f64},
            {"deviationUid": "dev-a", "relation": "process.host_process", "object": "a", "surpriseBits": -0.0f64}
        ]);
        let (_, zero_keys) = merge_measurements_json(&empty_arr, &distinct_zeros);
        assert_eq!(
            zero_keys,
            vec!["dev-a".to_string(), "dev-b".to_string()],
            "-0.0 and 0.0 must tie identically to PG so dev-a sorts before dev-b"
        );
    }

    /// Fable R1 P1 live PostgreSQL `jsonb` round-trip regression test:
    /// Inserts an episode carrying `surpriseBits: 12.323490104978221` & `9.041681779168925` plus
    /// `cross_source_evidence_json`, replays identically through live PG `jsonb`, and asserts
    /// `Ok(Some(0))` (strict no-op), `revision == 1` (0 bumps), and `cross_source_evidence_json`
    /// preserved with `episodeRevision == 1`.
    #[tokio::test]
    async fn fable_r1_float_roundtrip_live_pg_noop_if_configured() {
        let Some((_test_db, pool)) = migrated_test_db(10).await else {
            return;
        };
        let tenant = format!("t_fable_r1_flt_{}", Uuid::now_v7().simple());
        let fp = format!("fp_fable_r1_flt_{}", Uuid::now_v7().simple());
        let ep_id = Uuid::now_v7();
        let t0 = Utc::now() - Duration::minutes(15);
        let meas = serde_json::json!([
            {
                "deviationUid": "dev-flt-1",
                "relation": "process.host_process",
                "family": "process",
                "subject": "host-flt",
                "object": "bin_1",
                "observed": 1.0,
                "expected": 0.0,
                "peerExpected": 0.0,
                "surpriseBits": 12.323490104978221f64,
                "activeDays": 14,
                "coverage": "established",
                "baselineVersion": 1,
                "shadow": false,
                "privileged": false,
                "originSourceType": "sysmon",
                "parserQuarantined": false,
                "fastLaneEwma": 0.0,
                "lexicalPerplexityBits": 0.0,
                "privilegedBudget30d": 0,
                "eventTime": t0.to_rfc3339(),
                "exemplarEventUids": ["evt-flt-1"]
            },
            {
                "deviationUid": "dev-flt-2",
                "relation": "process.host_process",
                "family": "process",
                "subject": "host-flt",
                "object": "bin_2",
                "observed": 1.0,
                "expected": 0.0,
                "peerExpected": 0.0,
                "surpriseBits": 9.041681779168925f64,
                "activeDays": 14,
                "coverage": "established",
                "baselineVersion": 1,
                "shadow": false,
                "privileged": false,
                "originSourceType": "sysmon",
                "parserQuarantined": false,
                "fastLaneEwma": 0.0,
                "lexicalPerplexityBits": 0.0,
                "privilegedBudget30d": 0,
                "eventTime": t0.to_rfc3339(),
                "exemplarEventUids": ["evt-flt-2"]
            }
        ]);
        let empty_arr = serde_json::json!([]);
        let fams = vec!["process".to_string()];
        let rels = vec!["process.host_process".to_string()];
        let origs = vec!["sysmon".to_string()];
        let uids = vec!["evt-flt-1".to_string(), "evt-flt-2".to_string()];
        let cs = Some(serde_json::json!({
            "evaluated": true,
            "episodeRevision": 0,
            "evidence": {"sources": ["aws_cloudtrail", "sysmon"]}
        }));

        let mk_p = |id: Uuid, rev: Option<i64>| EpisodeUpsertBindParams {
            id,
            tenant_id: &tenant,
            fingerprint: &fp,
            title: "Float roundtrip test",
            primary_subject: "host-flt",
            primary_subject_kind: "host",
            families: &fams,
            relations: &rels,
            deviation_count: 2,
            max_surprise_bits: 12.323490104978221f64,
            priority_score: 12.323490104978221f64,
            coverage: "established",
            active_days: 14,
            shadow: false,
            privileged: false,
            origin_source_types: &origs,
            safe_exemplar_uids: &uids,
            safe_legacy_exemplar_uids: &uids,
            first_seen: t0,
            last_seen: t0,
            measurements_json: &meas,
            benign_checks_json: &empty_arr,
            baseline_version: 1,
            front_door_json: &None,
            fused_signals_json: &empty_arr,
            asset_tier: None,
            entity_cohort: None,
            cross_source_json: &cs,
            persisted_revision: rev,
        };

        assert_eq!(
            execute_episode_upsert_with_fallback(&pool, mk_p(ep_id, None))
                .await
                .expect("initial float insert"),
            Some(1)
        );
        // Replay identically through live PG `jsonb` 5 times -> MUST be 0-row no-op every time!
        for _ in 0..5 {
            assert_eq!(
                execute_episode_upsert_with_fallback(&pool, mk_p(Uuid::now_v7(), Some(1)))
                    .await
                    .expect("float roundtrip replay"),
                Some(0),
                "identical replay of 12.323490104978221 / 9.041681779168925 through PG jsonb MUST be a 0-row no-op"
            );
        }

        let (rev, stored_cs): (i64, Option<serde_json::Value>) = sqlx::query_as(
            "SELECT revision, cross_source_evidence_json FROM baseline_episodes WHERE id = $1",
        )
        .bind(ep_id)
        .fetch_one(&pool)
        .await
        .expect("fetch float roundtrip row");
        assert_eq!(rev, 1, "revision must remain 1 across identical float replays");
        assert_eq!(
            stored_cs
                .as_ref()
                .and_then(|v| v.get("episodeRevision"))
                .and_then(|v| v.as_i64()),
            Some(1),
            "cross_source_evidence_json MUST stay intact at episodeRevision 1 on no-op float replay"
        );

        let _ = sqlx::query("DELETE FROM baseline_episodes WHERE id = $1")
            .bind(ep_id)
            .execute(&pool)
            .await;
    }

    #[test]
    fn correlator_enrich_concurrency_leaves_headroom_on_small_background_lanes() {
        // On 2-slot 4 GiB containers (`bg_cap == 2`), cap enrichment concurrency at 1 so >=1
        // QueryLane::Background slot stays free for hunts_agent, shadow_investigation, and reports.
        assert_eq!(correlator_enrich_concurrency_for(Some(1)), 1);
        assert_eq!(correlator_enrich_concurrency_for(Some(2)), 1);
        assert_eq!(correlator_enrich_concurrency_for(Some(3)), 2);
        assert_eq!(correlator_enrich_concurrency_for(Some(4)), 3);
        assert_eq!(correlator_enrich_concurrency_for(Some(15)), 3);
        assert_eq!(correlator_enrich_concurrency_for(None), 2);
    }

    #[test]
    fn correlator_enrich_pacer_enforces_tick_budget_and_caps_per_search_timeout() {
        let pacer = CorrelatorEnrichPacer::new(1, StdDuration::from_secs(30));
        assert!(pacer.has_budget());
        let capped = pacer
            .remaining_search_timeout(StdDuration::from_secs(CORRELATOR_ENRICH_SEARCH_TIMEOUT_SECS))
            .expect("fresh pacer has budget");
        assert!(capped <= StdDuration::from_secs(CORRELATOR_ENRICH_SEARCH_TIMEOUT_SECS));

        // Expired tick budget returns None so enrichment searches fail open immediately
        // without blocking Postgres episode persistence.
        let expired = CorrelatorEnrichPacer::new(1, StdDuration::ZERO);
        assert!(!expired.has_budget());
        assert!(expired
            .remaining_search_timeout(StdDuration::from_secs(10))
            .is_none());
    }

    #[test]
    fn nan_6246_cursor_strictly_advanced_enforces_monotonic_ms_and_uid_order() {
        // Timestamp strictly increases -> advanced regardless of UID.
        assert!(cursor_strictly_advanced(
            &(1_000, Some("zzz".into())),
            &(1_001, None)
        ));
        assert!(cursor_strictly_advanced(
            &(1_000, Some("zzz".into())),
            &(1_001, Some("aaa".into()))
        ));
        // Timestamp regresses -> never advanced.
        assert!(!cursor_strictly_advanced(
            &(1_001, None),
            &(1_000, Some("zzz".into()))
        ));
        // Equal timestamp: None -> Some(non-empty) advances; equal or lesser UID does NOT.
        assert!(cursor_strictly_advanced(
            &(1_000, None),
            &(1_000, Some("a".into()))
        ));
        assert!(!cursor_strictly_advanced(
            &(1_000, None),
            &(1_000, Some("   ".into()))
        ));
        assert!(!cursor_strictly_advanced(&(1_000, None), &(1_000, None)));
        assert!(cursor_strictly_advanced(
            &(1_000, Some("dev-001".into())),
            &(1_000, Some("dev-002".into()))
        ));
        assert!(!cursor_strictly_advanced(
            &(1_000, Some("dev-002".into())),
            &(1_000, Some("dev-002".into()))
        ));
        assert!(!cursor_strictly_advanced(
            &(1_000, Some("dev-002".into())),
            &(1_000, Some("dev-001".into()))
        ));
    }

    struct FnCatchupDriver<L, T> {
        leader_fn: L,
        tick_fn: T,
    }

    impl<L, LFut, T, TFut> CorrelatorCatchupDriver for FnCatchupDriver<L, T>
    where
        L: FnMut() -> LFut,
        LFut: std::future::Future<Output = bool> + Send,
        T: FnMut(CorrelatorTickPass) -> TFut,
        TFut: std::future::Future<Output = Result<CorrelatorTickOutcome, String>> + Send,
    {
        fn is_still_leader(&mut self) -> impl std::future::Future<Output = bool> + Send {
            (self.leader_fn)()
        }

        fn run_tick(
            &mut self,
            pass: CorrelatorTickPass,
        ) -> impl std::future::Future<Output = Result<CorrelatorTickOutcome, String>> + Send {
            (self.tick_fn)(pass)
        }
    }

    async fn run_catchup_with_fns<L, LFut, T, TFut>(
        shutdown: &nanosiem_core::shutdown::ShutdownToken,
        max_iterations: usize,
        wall_budget: StdDuration,
        leader_fn: L,
        tick_fn: T,
    ) -> CorrelatorCatchupSummary
    where
        L: FnMut() -> LFut,
        LFut: std::future::Future<Output = bool> + Send,
        T: FnMut(CorrelatorTickPass) -> TFut,
        TFut: std::future::Future<Output = Result<CorrelatorTickOutcome, String>> + Send,
    {
        let mut driver = FnCatchupDriver { leader_fn, tick_fn };
        run_correlator_catchup_cycle(shutdown, max_iterations, wall_budget, &mut driver).await
    }

    #[tokio::test]
    async fn nan_6246_catchup_loop_drains_back_to_back_until_caught_up() {
        let shutdown = nanosiem_core::shutdown::ShutdownToken::new();
        let mut cursor_ms = 1_700_000_000_000i64;
        let leader_checks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let lc = std::sync::Arc::clone(&leader_checks);

        let summary = run_catchup_with_fns(
            &shutdown,
            CORRELATOR_MAX_CATCHUP_ITERATIONS,
            StdDuration::from_secs(30),
            move || {
                let lc = std::sync::Arc::clone(&lc);
                async move {
                    lc.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    true
                }
            },
            move |pass| {
                assert!(pass.remaining_wake_budget > StdDuration::ZERO);
                assert_eq!(
                    pass.skip_overlap,
                    pass.iter_idx > 0,
                    "P1-4: Phase 1 descending overlap must run on iter 0 and be skipped on iter > 0"
                );
                if pass.iter_idx == 0 {
                    assert!(pass.target_tenants.is_none());
                } else {
                    assert_eq!(pass.target_tenants.as_deref(), Some(&["default".to_string()][..]));
                }
                let start = (cursor_ms, Some(format!("uid-{:02}", pass.iter_idx)));
                let still_backlog = pass.iter_idx < 3;
                let next_ms = cursor_ms + 60_000;
                cursor_ms = next_ms;
                let next = if still_backlog {
                    Some((next_ms, Some(format!("uid-{:02}", pass.iter_idx + 1))))
                } else {
                    None
                };
                let lag_secs = if still_backlog {
                    (3 - pass.iter_idx) as i64 * 60
                } else {
                    0
                };
                async move {
                    Ok(CorrelatorTickOutcome {
                        persisted: 10,
                        max_lag_secs: lag_secs,
                        tenant_progress: vec![TenantBacklogProgress {
                            tenant_id: "default".into(),
                            resuming_backlog: pass.iter_idx > 0,
                            has_remaining_backlog: still_backlog,
                            start_cursor: start,
                            next_cursor: next,
                            lag_secs,
                        }],
                        tenant_errors: Vec::new(),
                    })
                }
            },
        )
        .await;

        assert_eq!(summary.stop_reason, CorrelatorCatchupStopReason::CaughtUp);
        assert_eq!(summary.iterations, 4);
        assert_eq!(summary.total_persisted, 40);
        assert_eq!(summary.last_max_lag_secs, 0);
        // Leadership fence re-verified before every catch-up iteration (iters 1, 2, 3).
        assert_eq!(
            leader_checks.load(std::sync::atomic::Ordering::Acquire),
            3
        );
    }

    #[tokio::test]
    async fn nan_6246_catchup_loop_bounds_iterations_and_prevents_zero_progress_spin() {
        let shutdown = nanosiem_core::shutdown::ShutdownToken::new();

        // 1. Bounded by `max_iterations` when backlog keeps advancing beyond one wake budget.
        let mut ms = 1_700_000_000_000i64;
        let bounded = run_catchup_with_fns(
            &shutdown,
            4,
            StdDuration::from_secs(30),
            || async { true },
            move |pass| {
                let start = (ms, None);
                ms += 5_000;
                let next = (ms, Some(format!("u-{}", pass.iter_idx)));
                async move {
                    Ok(CorrelatorTickOutcome {
                        persisted: 5,
                        max_lag_secs: 600,
                        tenant_progress: vec![TenantBacklogProgress {
                            tenant_id: "default".into(),
                            resuming_backlog: true,
                            has_remaining_backlog: true,
                            start_cursor: start,
                            next_cursor: Some(next),
                            lag_secs: 600,
                        }],
                        tenant_errors: Vec::new(),
                    })
                }
            },
        )
        .await;
        assert_eq!(
            bounded.stop_reason,
            CorrelatorCatchupStopReason::MaxIterationsReached
        );
        assert_eq!(bounded.iterations, 4);
        assert_eq!(bounded.total_persisted, 20);

        // 2. Zero forward progress (same cursor) stops immediately after 1 tick (NO spin loop!).
        let stalled = run_catchup_with_fns(
            &shutdown,
            10,
            StdDuration::from_secs(30),
            || async { true },
            |_| async move {
                Ok(CorrelatorTickOutcome {
                    persisted: 0,
                    max_lag_secs: 900,
                    tenant_progress: vec![TenantBacklogProgress {
                        tenant_id: "default".into(),
                        resuming_backlog: true,
                        has_remaining_backlog: true,
                        start_cursor: (1_700_000_000_000, Some("uid-same".into())),
                        next_cursor: Some((1_700_000_000_000, Some("uid-same".into()))),
                        lag_secs: 900,
                    }],
                    tenant_errors: Vec::new(),
                })
            },
        )
        .await;
        assert_eq!(
            stalled.stop_reason,
            CorrelatorCatchupStopReason::NoForwardProgress
        );
        assert_eq!(stalled.iterations, 1);

        // 3. Cross-iteration cursor oscillation/regression (`1000 -> 2000`, then `1500 -> 2000`)
        //    is caught by `best_cursor_by_tenant` and stops immediately!
        let oscillating = run_catchup_with_fns(
            &shutdown,
            10,
            StdDuration::from_secs(30),
            || async { true },
            |pass| {
                let (start_ms, next_ms) = if pass.iter_idx == 0 {
                    (1_000, 2_000)
                } else {
                    (1_500, 2_000)
                };
                async move {
                    Ok(CorrelatorTickOutcome {
                        persisted: 1,
                        max_lag_secs: 500,
                        tenant_progress: vec![TenantBacklogProgress {
                            tenant_id: "default".into(),
                            resuming_backlog: true,
                            has_remaining_backlog: true,
                            start_cursor: (start_ms, None),
                            next_cursor: Some((next_ms, None)),
                            lag_secs: 500,
                        }],
                        tenant_errors: Vec::new(),
                    })
                }
            },
        )
        .await;
        assert_eq!(
            oscillating.stop_reason,
            CorrelatorCatchupStopReason::NoForwardProgress
        );
        assert_eq!(oscillating.iterations, 2);
    }

    #[tokio::test]
    async fn nan_6246_catchup_loop_stops_on_shutdown_leadership_loss_wall_budget_and_error() {
        // 1. Shutdown cancelled mid-catch-up stops cleanly before next iteration.
        let shutdown = nanosiem_core::shutdown::ShutdownToken::new();
        let shutdown_cl = shutdown.clone();
        let mut ms = 1_000i64;
        let stopped_shutdown = run_catchup_with_fns(
            &shutdown,
            10,
            StdDuration::from_secs(30),
            || async { true },
            move |pass| {
                let start = (ms, None);
                ms += 1_000;
                let next = (ms, None);
                let s = shutdown_cl.clone();
                async move {
                    if pass.iter_idx == 1 {
                        s.cancel();
                    }
                    Ok(CorrelatorTickOutcome {
                        persisted: 1,
                        max_lag_secs: 100,
                        tenant_progress: vec![TenantBacklogProgress {
                            tenant_id: "default".into(),
                            resuming_backlog: true,
                            has_remaining_backlog: true,
                            start_cursor: start,
                            next_cursor: Some(next),
                            lag_secs: 100,
                        }],
                        tenant_errors: Vec::new(),
                    })
                }
            },
        )
        .await;
        assert_eq!(
            stopped_shutdown.stop_reason,
            CorrelatorCatchupStopReason::ShutdownRequested
        );
        assert_eq!(stopped_shutdown.iterations, 2);

        // 2. Leadership loss between iterations stops immediately before running iter 2.
        let shutdown2 = nanosiem_core::shutdown::ShutdownToken::new();
        let mut ms2 = 1_000i64;
        let mut fence_calls = 0usize;
        let lost_leader = run_catchup_with_fns(
            &shutdown2,
            10,
            StdDuration::from_secs(30),
            move || {
                fence_calls += 1;
                let keep = fence_calls < 2;
                async move { keep }
            },
            move |_| {
                let start = (ms2, None);
                ms2 += 1_000;
                let next = (ms2, None);
                async move {
                    Ok(CorrelatorTickOutcome {
                        persisted: 2,
                        max_lag_secs: 100,
                        tenant_progress: vec![TenantBacklogProgress {
                            tenant_id: "default".into(),
                            resuming_backlog: true,
                            has_remaining_backlog: true,
                            start_cursor: start,
                            next_cursor: Some(next),
                            lag_secs: 100,
                        }],
                        tenant_errors: Vec::new(),
                    })
                }
            },
        )
        .await;
        assert_eq!(
            lost_leader.stop_reason,
            CorrelatorCatchupStopReason::LostLeadership
        );
        assert_eq!(lost_leader.iterations, 2);

        // 3. Tight wall-clock budget stops after iteration 1.
        let wall_capped = run_catchup_with_fns(
            &shutdown2,
            10,
            StdDuration::ZERO,
            || async { true },
            |_| async move {
                Ok(CorrelatorTickOutcome {
                    persisted: 3,
                    max_lag_secs: 100,
                    tenant_progress: vec![TenantBacklogProgress {
                        tenant_id: "default".into(),
                        resuming_backlog: true,
                        has_remaining_backlog: true,
                        start_cursor: (1_000, None),
                        next_cursor: Some((2_000, None)),
                        lag_secs: 100,
                    }],
                    tenant_errors: Vec::new(),
                })
            },
        )
        .await;
        assert_eq!(
            wall_capped.stop_reason,
            CorrelatorCatchupStopReason::WallBudgetExhausted
        );
        assert_eq!(wall_capped.iterations, 1);

        // 4. Transient tick error stops catch-up immediately so cursor stays safe for next poll.
        let errored = run_catchup_with_fns(
            &shutdown2,
            10,
            StdDuration::from_secs(30),
            || async { true },
            |pass| async move {
                if pass.iter_idx == 1 {
                    Err("simulated search timeout".into())
                } else {
                    Ok(CorrelatorTickOutcome {
                        persisted: 4,
                        max_lag_secs: 100,
                        tenant_progress: vec![TenantBacklogProgress {
                            tenant_id: "default".into(),
                            resuming_backlog: true,
                            has_remaining_backlog: true,
                            start_cursor: (1_000, None),
                            next_cursor: Some((2_000, None)),
                            lag_secs: 100,
                        }],
                        tenant_errors: Vec::new(),
                    })
                }
            },
        )
        .await;
        assert_eq!(errored.stop_reason, CorrelatorCatchupStopReason::TickError);
        assert_eq!(errored.iterations, 1);
    }

    #[tokio::test]
    async fn nan_6246_fable_r1_multi_tenant_isolation_stalled_exclusion_overlap_skip_and_cursor_monotonicity() {
        let shutdown = nanosiem_core::shutdown::ShutdownToken::new();
        let observed_passes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(
            usize,
            bool,
            Option<Vec<String>>,
        )>::new()));
        let obs_cl = std::sync::Arc::clone(&observed_passes);

        // Iteration 0 discovers 4 tenants:
        // - `t_healthy`: has backlog & advances (`1000 -> 2000 -> 3000 -> caught up`)
        // - `t_caught_up`: already caught up on iter 0 (MUST NOT be rescanned on iter > 0!)
        // - `t_stalled`: has backlog but zero forward progress (`500 -> 500`, MUST be excluded!)
        // - `t_errored`: failed on iter 0 (MUST NOT block `t_healthy` or be rescanned!)
        let summary = run_catchup_with_fns(
            &shutdown,
            10,
            StdDuration::from_secs(30),
            || async { true },
            move |pass| {
                obs_cl
                    .lock()
                    .unwrap()
                    .push((pass.iter_idx, pass.skip_overlap, pass.target_tenants.clone()));
                async move {
                    match pass.iter_idx {
                        0 => Ok(CorrelatorTickOutcome {
                            persisted: 15,
                            max_lag_secs: 600,
                            tenant_progress: vec![
                                TenantBacklogProgress {
                                    tenant_id: "t_healthy".into(),
                                    resuming_backlog: false,
                                    has_remaining_backlog: true,
                                    start_cursor: (1_000, None),
                                    next_cursor: Some((2_000, Some("u1".into()))),
                                    lag_secs: 600,
                                },
                                TenantBacklogProgress {
                                    tenant_id: "t_caught_up".into(),
                                    resuming_backlog: false,
                                    has_remaining_backlog: false,
                                    start_cursor: (5_000, None),
                                    next_cursor: None,
                                    lag_secs: 0,
                                },
                                TenantBacklogProgress {
                                    tenant_id: "t_stalled".into(),
                                    resuming_backlog: true,
                                    has_remaining_backlog: true,
                                    start_cursor: (500, Some("same".into())),
                                    next_cursor: Some((500, Some("same".into()))),
                                    lag_secs: 900,
                                },
                            ],
                            tenant_errors: vec![("t_errored".into(), "transient search 503".into())],
                        }),
                        1 => Ok(CorrelatorTickOutcome {
                            persisted: 10,
                            max_lag_secs: 300,
                            tenant_progress: vec![TenantBacklogProgress {
                                tenant_id: "t_healthy".into(),
                                resuming_backlog: true,
                                has_remaining_backlog: true,
                                start_cursor: (2_000, Some("u1".into())),
                                next_cursor: Some((3_000, Some("u2".into()))),
                                lag_secs: 300,
                            }],
                            tenant_errors: Vec::new(),
                        }),
                        _ => Ok(CorrelatorTickOutcome {
                            persisted: 5,
                            max_lag_secs: 0,
                            tenant_progress: vec![TenantBacklogProgress {
                                tenant_id: "t_healthy".into(),
                                resuming_backlog: true,
                                has_remaining_backlog: false,
                                start_cursor: (3_000, Some("u2".into())),
                                next_cursor: None,
                                lag_secs: 0,
                            }],
                            tenant_errors: Vec::new(),
                        }),
                    }
                }
            },
        )
        .await;

        assert_eq!(summary.stop_reason, CorrelatorCatchupStopReason::CaughtUp);
        assert_eq!(summary.iterations, 3);
        assert_eq!(summary.total_persisted, 30);
        // R2 P2-2: Even after `t_healthy` caught up to 0s on iter 2, `t_stalled`'s 900s lag from
        // iter 0 MUST remain preserved in `summary.last_max_lag_secs`!
        assert!(summary.has_lag_sample);
        assert_eq!(summary.last_max_lag_secs, 900);

        let passes = observed_passes.lock().unwrap();
        assert_eq!(passes.len(), 3);
        // Iter 0: all tenants (`None`), overlap enabled (`skip_overlap == false`).
        assert_eq!(passes[0], (0, false, None));
        // Iter 1 & 2: ONLY `t_healthy` targeted (`t_caught_up`, `t_stalled`, `t_errored` excluded!),
        // and `skip_overlap == true`!
        assert_eq!(passes[1], (1, true, Some(vec!["t_healthy".to_string()])));
        assert_eq!(passes[2], (2, true, Some(vec!["t_healthy".to_string()])));

        // P2-5: `compute_tick_scan_plan` MUST resume backlog when `cursor_ms == now_ms` (`<=`),
        // not fall back to a 30m normal overlap scan!
        let now = Utc.timestamp_millis_opt(1_776_000_000_000).single().unwrap();
        let plan_eq = compute_tick_scan_plan(
            Some(now.timestamp_millis() - 60_000),
            Some((now.timestamp_millis(), Some("uid-eq".into()))),
            now,
        );
        assert!(
            plan_eq.resuming_backlog,
            "P2-5: backlog cursor equal to now_ms must still resume backlog cleanly"
        );
        assert_eq!(
            plan_eq.forward_cursor,
            Some((now.timestamp_millis(), Some("uid-eq".into())))
        );

        // P2-5: Monotonic backlog cursor SQL guards against backward regression on non-zero upsert.
        assert!(SET_BACKLOG_CURSOR_MONOTONIC_SQL.contains("GREATEST("));
        assert!(SET_BACKLOG_CURSOR_MONOTONIC_SQL.contains("EXCLUDED.last_deviation_uid >"));
        assert!(CLEAR_BACKLOG_CURSOR_SQL.contains("last_ingest_time_ms = 0"));
    }

    #[tokio::test]
    async fn nan_6246_fable_r2_no_iter0_tenant_starvation_and_worst_tenant_lag_preservation() {
        // 1. R2 P1-1: On `iter_idx == 0`, an already-elapsed `wake_deadline` MUST NOT skip later
        //    tenants in `active_tenants`, whereas `iter_idx > 0` strictly stops at `wake_deadline`,
        //    and `shutdown_cancelled` ALWAYS stops immediately.
        let now = std::time::Instant::now();
        let past_deadline = now - StdDuration::from_secs(1);
        let future_deadline = now + StdDuration::from_secs(30);

        let tenants = vec!["alpha".to_string(), "beta".to_string(), "zebra".to_string()];
        let mut visited_iter0 = Vec::new();
        for t in &tenants {
            if should_stop_between_correlator_tenants(false, 0, now, past_deadline) {
                break;
            }
            visited_iter0.push(t.clone());
        }
        assert_eq!(
            visited_iter0, tenants,
            "R2 P1-1: ALL active tenants must still run on iter_idx == 0 even when wake_deadline has elapsed"
        );
        assert!(
            should_stop_between_correlator_tenants(false, 1, now, past_deadline),
            "iter_idx > 0 must stop once wake_deadline has elapsed"
        );
        assert!(
            !should_stop_between_correlator_tenants(false, 1, now, future_deadline),
            "iter_idx > 0 continues while before wake_deadline"
        );
        assert!(
            should_stop_between_correlator_tenants(true, 0, now, future_deadline),
            "graceful shutdown must stop immediately even on iter_idx == 0"
        );

        let mut rotated = tenants.clone();
        rotate_correlator_tenants(&mut rotated, 1);
        assert_eq!(rotated, vec!["beta", "zebra", "alpha"]);
        rotate_correlator_tenants(&mut rotated, 1);
        assert_eq!(rotated, vec!["zebra", "alpha", "beta"]);

        // 2a. R2 P2-2: When `tenant_b` stalls at `7200s` on iter 0 and `tenant_a` catches up to
        //     `0s` on iter 1, `last_max_lag_secs` MUST remain `7200` with `has_lag_sample == true`.
        let shutdown = nanosiem_core::shutdown::ShutdownToken::new();
        let summary_lag = run_catchup_with_fns(
            &shutdown,
            5,
            StdDuration::from_secs(30),
            || async { true },
            |pass| async move {
                if pass.iter_idx == 0 {
                    Ok(CorrelatorTickOutcome {
                        persisted: 4,
                        max_lag_secs: 7_200,
                        tenant_progress: vec![
                            TenantBacklogProgress {
                                tenant_id: "tenant_a".into(),
                                resuming_backlog: true,
                                has_remaining_backlog: true,
                                start_cursor: (1_000, None),
                                next_cursor: Some((2_000, None)),
                                lag_secs: 120,
                            },
                            TenantBacklogProgress {
                                tenant_id: "tenant_b".into(),
                                resuming_backlog: true,
                                has_remaining_backlog: true,
                                start_cursor: (500, None),
                                next_cursor: Some((500, None)), // stalled!
                                lag_secs: 7_200,
                            },
                        ],
                        tenant_errors: Vec::new(),
                    })
                } else {
                    Ok(CorrelatorTickOutcome {
                        persisted: 2,
                        max_lag_secs: 0,
                        tenant_progress: vec![TenantBacklogProgress {
                            tenant_id: "tenant_a".into(),
                            resuming_backlog: true,
                            has_remaining_backlog: false,
                            start_cursor: (2_000, None),
                            next_cursor: None,
                            lag_secs: 0,
                        }],
                        tenant_errors: Vec::new(),
                    })
                }
            },
        )
        .await;
        assert_eq!(summary_lag.stop_reason, CorrelatorCatchupStopReason::CaughtUp);
        assert!(summary_lag.has_lag_sample);
        assert_eq!(
            summary_lag.last_max_lag_secs, 7_200,
            "R2 P2-2: worst-tenant lag from stalled tenant_b must NOT be overwritten to 0 when tenant_a catches up"
        );

        // 2b. R2 P2-2: When ALL tenants error on iter 0 (total search outage), `has_lag_sample`
        //     MUST be `false` so the caller does NOT clobber `nanosiem_baseline_correlator_lag_seconds` to `0.0`!
        let summary_outage = run_catchup_with_fns(
            &shutdown,
            5,
            StdDuration::from_secs(30),
            || async { true },
            |_pass| async move {
                Ok(CorrelatorTickOutcome {
                    persisted: 0,
                    max_lag_secs: 0,
                    tenant_progress: Vec::new(),
                    tenant_errors: vec![
                        ("tenant_a".into(), "search outage".into()),
                        ("tenant_b".into(), "search outage".into()),
                    ],
                })
            },
        )
        .await;
        assert_eq!(summary_outage.stop_reason, CorrelatorCatchupStopReason::TickError);
        assert!(
            !summary_outage.has_lag_sample,
            "R2 P2-2: total outage with zero succeeded tenants MUST NOT report a 0s lag sample"
        );
    }

    #[test]
    fn nan_6268_quiet_frontier_source_advances_on_caught_up_and_next_tick_is_incremental() {
        let t0 = Utc.timestamp_millis_opt(1_798_424_801_000).single().unwrap();
        let t0_ms = t0.timestamp_millis();
        let quiet_13m = (t0 - Duration::minutes(13)).timestamp_millis();
        let quiet_45m = (t0 - Duration::minutes(45)).timestamp_millis();
        let active_1m = (t0 - Duration::minutes(1)).timestamp_millis();
        let sparse_3h = (t0 - Duration::hours(3)).timestamp_millis();
        let dead_48h = (t0 - Duration::hours(48)).timestamp_millis();

        // Initial snapshot mirroring the v2.7.5-rc.4 soak state: two quiet sources (<1h old),
        // one busy active source, one lagging sparse source (>1h), one dead source (>24h),
        // and an active backlog cursor row.
        let mut tenant_rows = vec![
            ("default".to_string(), "aws_cloudtrail".to_string(), quiet_13m),
            ("default".to_string(), "okta".to_string(), quiet_45m),
            ("default".to_string(), "cloudflare_http".to_string(), active_1m),
            ("default".to_string(), "gcp_audit".to_string(), sparse_3h),
            ("default".to_string(), "dead_legacy".to_string(), dead_48h),
            (
                "default".to_string(),
                CORRELATOR_BACKLOG_SOURCE.to_string(),
                (t0 - Duration::minutes(5)).timestamp_millis(),
            ),
        ];

        let part = partition_tenant_watermarks(&tenant_rows, t0);
        assert_eq!(part.frontier_wm_ms, Some(quiet_45m));
        assert_eq!(
            part.in_frontier_sources,
            BTreeSet::from([
                "aws_cloudtrail".to_string(),
                "cloudflare_http".to_string(),
                "okta".to_string(),
            ])
        );
        assert_eq!(
            part.all_lagging_sources,
            BTreeSet::from(["gcp_audit".to_string()])
        );
        assert_eq!(part.lagging_sources.len(), 1);
        assert_eq!(part.lagging_sources[0].1, "gcp_audit");

        // Suppose the catch-up tick completes (`caught_up = true`) through `t0_ms`, and also
        // observed a brand-new `sysmon` source earlier on page 0 at `t0 - 5m`.
        let mut seen_this_tick = BTreeSet::from([
            "cloudflare_http".to_string(),
            "sysmon".to_string(),
        ]);
        tenant_rows.push((
            "default".to_string(),
            "sysmon".to_string(),
            (t0 - Duration::minutes(5)).timestamp_millis(),
        ));

        let advance_sources = select_frontier_advance_sources(
            &part,
            &seen_this_tick,
            true,
            true,
            false,
            t0_ms,
        );
        assert_eq!(
            advance_sources,
            vec![
                "aws_cloudtrail".to_string(),
                "cloudflare_http".to_string(),
                "okta".to_string(),
                "sysmon".to_string(),
            ],
            "CaughtUp frontier advance must cover all in-frontier + newly-seen non-lagging sources and exclude lagging/dead/cursor rows"
        );

        // Apply simulated `GREATEST(last_ingest_time_ms, t0_ms)` advance and clear backlog cursor.
        let advance_set: BTreeSet<&str> = advance_sources.iter().map(String::as_str).collect();
        for (_, src, ms) in &mut tenant_rows {
            if src == CORRELATOR_BACKLOG_SOURCE {
                *ms = 0;
            } else if advance_set.contains(src.as_str()) {
                *ms = (*ms).max(t0_ms);
            }
        }
        // Lagging source `gcp_audit` and dead source `dead_legacy` were untouched by frontier advance.
        assert_eq!(
            tenant_rows.iter().find(|(_, s, _)| s == "gcp_audit").unwrap().2,
            sparse_3h
        );
        assert_eq!(
            tenant_rows.iter().find(|(_, s, _)| s == "dead_legacy").unwrap().2,
            dead_48h
        );

        // Next scheduled tick 60 seconds later (`t1 = t0 + 60s`), `backlog_cursor = None`:
        // quiet sources (`aws_cloudtrail`, `okta`) MUST NOT pin `frontier_wm_ms` back 13m or 45m!
        let t1 = t0 + Duration::seconds(60);
        let next_part = partition_tenant_watermarks(&tenant_rows, t1);
        assert_eq!(
            next_part.frontier_wm_ms,
            Some(t0_ms),
            "after CaughtUp frontier advance, next tick frontier_wm_ms must equal previous window_end (not pinned by quiet <1h sources)"
        );
        let next_plan = compute_tick_scan_plan(next_part.frontier_wm_ms, None, t1);
        assert!(!next_plan.resuming_backlog);
        assert_eq!(
            next_plan.forward_cursor,
            Some((t0_ms, None)),
            "Phase 2 forward scan must start at previous window_end and scan ONLY the 60s incremental delta"
        );
        assert_eq!(
            next_plan.window_start.timestamp_millis(),
            t0_ms - BACKLOG_SAFETY_OVERLAP_SECS * 1_000,
            "Phase 1 safety overlap must still cover the full 5-minute window behind the frontier"
        );
        assert_eq!(next_plan.window_end, t1);

        // Even if `CORRELATOR_BACKLOG_SOURCE` were accidentally inserted into `seen_this_tick`,
        // it must NEVER be returned for frontier advancement.
        seen_this_tick.insert(CORRELATOR_BACKLOG_SOURCE.to_string());
        let filtered = select_frontier_advance_sources(
            &part,
            &seen_this_tick,
            true,
            true,
            false,
            t0_ms,
        );
        assert!(!filtered.iter().any(|s| s == CORRELATOR_BACKLOG_SOURCE));
    }

    #[test]
    fn nan_6268_late_out_of_order_and_delayed_connector_rows_covered_by_overlap_and_envelope() {
        let t0 = Utc.timestamp_millis_opt(1_798_424_801_000).single().unwrap();
        let t1 = t0 + Duration::seconds(60);
        let frontier_ms = t0.timestamp_millis();

        let plan = compute_tick_scan_plan(Some(frontier_ms), None, t1);
        assert!(!plan.resuming_backlog);
        let (fwd_ms, fwd_uid) = plan.forward_cursor.expect("steady-state forward cursor");
        assert_eq!(fwd_ms, frontier_ms);
        assert!(fwd_uid.is_none());

        // 1. Out-of-order flush from another pod arriving with `ingest_time_ms = frontier - 90s`
        //    lies strictly inside `[plan.window_start, fwd_ms]` and is swept by Phase 1 overlap!
        let ooo_ingest_ms = frontier_ms - 90_000;
        let overlap_start_ms = plan.window_start.timestamp_millis();
        assert!(ooo_ingest_ms >= overlap_start_ms && ooo_ingest_ms <= fwd_ms);
        let oq = build_deviations_overlap_query(overlap_start_ms, fwd_ms, None, None, None)
            .expect("valid overlap query");
        assert!(oq.contains(&format!("ingest_time_ms>={overlap_start_ms}")));
        assert!(oq.contains(&format!("ingest_time_ms<={fwd_ms}")));
        assert!(nanosiem_core::query::parse_query(&oq).is_ok());

        let mut seen = SeenDeviationCache::new(1_000);
        // Earlier tick already saw `uid-seen`, did NOT see delayed `uid-ooo-late`.
        seen.insert("default", ooo_ingest_ms, "uid-seen");
        assert!(seen.contains("default", ooo_ingest_ms, "uid-seen"));
        assert!(!seen.contains("default", ooo_ingest_ms, "uid-ooo-late"));

        // 2. Delayed pull-connector deviation (CloudTrail/Okta) with `event_time = t1 - 4h`
        //    published at `ingest_time_ms = t1 - 10s` (> `fwd_ms`) is covered by Phase 2 forward
        //    query AND the 7-day `event_time` envelope (`LATE_DEVIATION_EVENT_TIME_LOOKBACK_DAYS`).
        let delayed_event_time = t1 - Duration::hours(4);
        let delayed_ingest_ms = (t1 - Duration::seconds(10)).timestamp_millis();
        assert!(delayed_ingest_ms >= fwd_ms);
        let fq = build_deviations_scan_query(fwd_ms, None, None, None).expect("valid forward query");
        assert!(fq.contains(&format!("ingest_time_ms>={fwd_ms}")));
        assert!(nanosiem_core::query::parse_query(&fq).is_ok());
        let env_start = t0 - Duration::days(LATE_DEVIATION_EVENT_TIME_LOOKBACK_DAYS);
        assert!(delayed_event_time >= env_start && delayed_event_time <= t1 + Duration::minutes(5));

        // 3. Backward NTP step (`frontier_wm_ms > now_ms`): clamps `forward_cursor` safely to
        //    `now_ms`, preserving full 5m overlap `[now - 5m, now]` and inclusive `>= now_ms`
        //    forward scan without skipping future-skewed rows!
        let skewed_now = t0 - Duration::seconds(30);
        let skewed_plan = compute_tick_scan_plan(Some(frontier_ms), None, skewed_now);
        assert!(!skewed_plan.resuming_backlog);
        assert_eq!(
            skewed_plan.forward_cursor,
            Some((skewed_now.timestamp_millis(), None))
        );
        assert_eq!(
            skewed_plan.window_start.timestamp_millis(),
            skewed_now.timestamp_millis() - BACKLOG_SAFETY_OVERLAP_SECS * 1_000
        );
        assert_eq!(skewed_plan.window_end, skewed_now);

        // 4. Stale watermark > 24h clamps safely to `now - 24h` (`window_start == fwd_ms`).
        let stale_wm = (t1 - Duration::days(3)).timestamp_millis();
        let stale_plan = compute_tick_scan_plan(Some(stale_wm), None, t1);
        let floor_ms = (t1 - Duration::hours(24)).timestamp_millis();
        assert_eq!(stale_plan.forward_cursor, Some((floor_ms, None)));
        assert_eq!(stale_plan.window_start.timestamp_millis(), floor_ms);
        assert_eq!(stale_plan.window_end, t1);
    }

    #[test]
    fn nan_6268_sparse_lagging_sources_beyond_per_tick_cap_never_advance_with_frontier() {
        let now = Utc.timestamp_millis_opt(1_798_424_801_000).single().unwrap();
        let now_ms = now.timestamp_millis();
        let active_1m = (now - Duration::minutes(1)).timestamp_millis();
        let quiet_30m = (now - Duration::minutes(30)).timestamp_millis();

        let mut rows = vec![
            ("tenant_x".to_string(), "busy_edr".to_string(), active_1m),
            ("tenant_x".to_string(), "quiet_idp".to_string(), quiet_30m),
        ];
        // Add 10 sparse lagging sources (> 1h behind active_1m, exceeding MAX_LAGGING_SOURCES_PER_TICK=8).
        for idx in 0..10 {
            let wm = (now - Duration::hours(2) - Duration::minutes(idx * 10)).timestamp_millis();
            rows.push(("tenant_x".to_string(), format!("sparse_src_{idx:02}"), wm));
        }

        let part = partition_tenant_watermarks(&rows, now);
        assert_eq!(part.frontier_wm_ms, Some(quiet_30m));
        assert_eq!(
            part.lagging_sources.len(),
            MAX_LAGGING_SOURCES_PER_TICK,
            "lagging_sources must stay capped at MAX_LAGGING_SOURCES_PER_TICK"
        );
        assert_eq!(
            part.all_lagging_sources.len(),
            10,
            "all_lagging_sources must track EVERY lagging source before per-tick truncation"
        );

        // Even if truncated lagging sources #00/#01 (newest lagging, dropped by truncate) appeared
        // in `seen_sources_this_tick`, frontier advance MUST exclude ALL 10 lagging sources!
        let seen = BTreeSet::from([
            "busy_edr".to_string(),
            "sparse_src_00".to_string(),
            "sparse_src_01".to_string(),
        ]);
        let advance = select_frontier_advance_sources(&part, &seen, true, true, false, now_ms);
        assert_eq!(
            advance,
            vec!["busy_edr".to_string(), "quiet_idp".to_string()]
        );
        for idx in 0..10 {
            let name = format!("sparse_src_{idx:02}");
            assert!(
                !advance.contains(&name),
                "lagging source {name} must NEVER be advanced by frontier sweep"
            );
        }

        // Independent per-source lagging catch-up still preserves the full 30-minute
        // `LATE_ARRIVAL_OVERLAP_SECS` overlap via `compute_correlator_scan_window`.
        let oldest_lag_wm = part.lagging_sources[0].2;
        let (lag_start, lag_end) = compute_correlator_scan_window(Some(oldest_lag_wm), now);
        assert_eq!(
            lag_start.timestamp_millis(),
            oldest_lag_wm - LATE_ARRIVAL_OVERLAP_SECS * 1_000
        );
        assert_eq!(lag_end, now);
    }

    #[test]
    fn nan_6268_partial_errored_or_shutdown_aborted_ticks_never_advance_frontier() {
        let now = Utc.timestamp_millis_opt(1_798_424_801_000).single().unwrap();
        let now_ms = now.timestamp_millis();
        let rows = vec![
            (
                "default".to_string(),
                "quiet_src".to_string(),
                (now - Duration::minutes(20)).timestamp_millis(),
            ),
            (
                "default".to_string(),
                "busy_src".to_string(),
                (now - Duration::minutes(1)).timestamp_millis(),
            ),
        ];
        let part = partition_tenant_watermarks(&rows, now);
        let seen = BTreeSet::from(["busy_src".to_string(), "new_src".to_string()]);

        // 1. Per-tick page cap / shutdown / wake_deadline in Phase 2 (`caught_up == false`).
        assert!(
            select_frontier_advance_sources(&part, &seen, false, true, false, now_ms).is_empty(),
            "partial tick (!caught_up) must NEVER advance frontier watermarks"
        );
        // 2. Unparseable full page, query build None, or transient watermark upsert failure (`!frontier_proven`).
        assert!(
            select_frontier_advance_sources(&part, &seen, true, false, false, now_ms).is_empty(),
            "unproven/errored tick (!frontier_proven) must NEVER advance frontier watermarks"
        );
        // 3. Phase 1 safety overlap aborted early by shutdown or wake_deadline (`overlap_aborted`).
        assert!(
            select_frontier_advance_sources(&part, &seen, true, true, true, now_ms).is_empty(),
            "tick with aborted overlap sweep must NEVER advance frontier watermarks"
        );
        // 4. Non-positive advance timestamp guard.
        assert!(
            select_frontier_advance_sources(&part, &seen, true, true, false, 0).is_empty()
        );
        assert!(
            select_frontier_advance_sources(&part, &seen, true, true, false, -1).is_empty()
        );

        // 5. SQL contract invariants: monotonic GREATEST, UPDATE-only (zero synthetic rows),
        //    excludes `CORRELATOR_BACKLOG_SOURCE`, preserves `last_event_time_ms`, skips rows
        //    already at or past target.
        assert!(ADVANCE_FRONTIER_WATERMARKS_SQL.starts_with("UPDATE baseline_correlator_watermarks"));
        assert!(ADVANCE_FRONTIER_WATERMARKS_SQL.contains("GREATEST(last_ingest_time_ms, $3)"));
        assert!(ADVANCE_FRONTIER_WATERMARKS_SQL.contains("AND last_ingest_time_ms < $3"));
        assert!(ADVANCE_FRONTIER_WATERMARKS_SQL.contains(&format!(
            "source_type <> '{CORRELATOR_BACKLOG_SOURCE}'"
        )));
        assert!(!ADVANCE_FRONTIER_WATERMARKS_SQL.contains("last_event_time_ms"));
    }

    #[test]
    fn nan_6268_fable_r1_overlap_abort_frontier_clean_and_upsert_noop_guards() {
        let now = Utc.timestamp_millis_opt(1_798_424_801_000).single().unwrap();
        let window_end_ms = now.timestamp_millis();

        // 1. Fable R1 P1: `build_aborted_overlap_progress` holds `plan.forward_cursor`, reports
        //    `has_remaining_backlog == false` / `next_cursor == None`, and computes honest lag!
        let steady_wm_ms = (now - Duration::seconds(180)).timestamp_millis();
        let steady_plan = compute_tick_scan_plan(Some(steady_wm_ms), None, now);
        let steady_prog = build_aborted_overlap_progress("default", &steady_plan, window_end_ms);
        assert_eq!(steady_prog.tenant_id, "default");
        assert!(!steady_prog.resuming_backlog);
        assert!(!steady_prog.has_remaining_backlog);
        assert_eq!(steady_prog.start_cursor, (steady_wm_ms, None));
        assert!(steady_prog.next_cursor.is_none());
        assert_eq!(steady_prog.lag_secs, 180);

        let backlog_cursor_ms = (now - Duration::seconds(900)).timestamp_millis();
        let backlog_plan = compute_tick_scan_plan(
            Some(steady_wm_ms),
            Some((backlog_cursor_ms, Some("uid-42".into()))),
            now,
        );
        let backlog_prog =
            build_aborted_overlap_progress("tenant_a", &backlog_plan, window_end_ms);
        assert!(backlog_prog.resuming_backlog);
        assert!(!backlog_prog.has_remaining_backlog);
        assert_eq!(
            backlog_prog.start_cursor,
            (backlog_cursor_ms, Some("uid-42".into()))
        );
        assert!(backlog_prog.next_cursor.is_none());
        assert_eq!(backlog_prog.lag_secs, 900);

        // 2. Fable R1 P2-2: `decide_caught_up_post_scan` gates backlog cursor clearing,
        //    lagging-source catch-up, and honest lag reporting whenever `!frontier_clean` or
        //    `overlap_aborted`.
        let held_cursor_ms = (now - Duration::seconds(420)).timestamp_millis();
        let clean = decide_caught_up_post_scan(true, false, false, window_end_ms, held_cursor_ms);
        assert!(clean.frontier_clean);
        assert!(clean.can_clear_backlog_cursor);
        assert!(clean.can_scan_lagging_sources);
        assert_eq!(clean.reported_lag_secs, 0);

        let unproven =
            decide_caught_up_post_scan(false, false, false, window_end_ms, held_cursor_ms);
        assert!(!unproven.frontier_clean);
        assert!(!unproven.can_clear_backlog_cursor);
        assert!(!unproven.can_scan_lagging_sources);
        assert_eq!(unproven.reported_lag_secs, 420);

        let wm_err = decide_caught_up_post_scan(true, true, false, window_end_ms, held_cursor_ms);
        assert!(!wm_err.frontier_clean);
        assert!(!wm_err.can_clear_backlog_cursor);
        assert!(!wm_err.can_scan_lagging_sources);
        assert_eq!(wm_err.reported_lag_secs, 420);

        let aborted = decide_caught_up_post_scan(true, false, true, window_end_ms, held_cursor_ms);
        assert!(aborted.frontier_clean);
        assert!(!aborted.can_clear_backlog_cursor);
        assert!(!aborted.can_scan_lagging_sources);
        assert_eq!(aborted.reported_lag_secs, 420);

        // 3. Fable R1 P3: `UPSERT_CORRELATOR_WATERMARK_SQL` skips no-op DO UPDATE writes so
        //    steady-state Phase 1 overlap passes do not create dead PG tuples every 60s.
        assert!(UPSERT_CORRELATOR_WATERMARK_SQL.contains(
            "WHERE baseline_correlator_watermarks.last_ingest_time_ms < EXCLUDED.last_ingest_time_ms"
        ));
        assert!(UPSERT_CORRELATOR_WATERMARK_SQL.contains(
            "OR baseline_correlator_watermarks.last_event_time_ms < EXCLUDED.last_event_time_ms"
        ));

        // 4. Legacy mixed-case tenant_id duplicate row keeps shared source lagging (never skipped).
        let mixed_rows = vec![
            (
                "default".to_string(),
                "aws_cloudtrail".to_string(),
                (now - Duration::minutes(1)).timestamp_millis(),
            ),
            (
                "default".to_string(),
                "aws_cloudtrail".to_string(),
                (now - Duration::hours(3)).timestamp_millis(),
            ),
        ];
        let mixed_part = partition_tenant_watermarks(&mixed_rows, now);
        assert!(mixed_part.all_lagging_sources.contains("aws_cloudtrail"));
        assert!(!mixed_part.in_frontier_sources.contains("aws_cloudtrail"));
    }
}
