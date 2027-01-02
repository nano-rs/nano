// SPDX-License-Identifier: AGPL-3.0-or-later

//! Storage-agnostic Tier-0/Tier-1 native signal execution engine (`NAN-6143`).
//!
//! Owns rule evaluation (`NanoSignalEvaluator`), per-rule finding rate limiting
//! (`FindingRateBreaker`), PostgreSQL alert/review/outbox/hook-obligation/gap persistence,
//! GDPR generation fencing, crash recovery, case-grouping / shadow-investigation / webhook
//! dispatch across connected-component entity lanes, and findings outbox flushing over the
//! [`NanoSignalEndpointTransport`] trait boundary (zero `nano-spool` or `nanosiem-search`
//! dependencies).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use futures::{stream, StreamExt};
use nanosiem_core::db::repository::detection_rules::DetectionRuleRepositoryError;
use nanosiem_core::db::repository::{AlertRepository, AlertRepositoryError, DetectionRuleRepository};
use nanosiem_core::extensions::{
    AlertCasePermissions, CaseGroupingHook, NoopCaseGroupingHook, NoopShadowInvestigationHook,
    ShadowInvestigationHook,
};
use nanosiem_core::models::{Alert, AlertMode, DetectionMode, DetectionRule, RuleMode};
use nanosiem_core::schema::entities::alert_primary_entity;
use nanosiem_core::webhooks::WebhookService;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::detection::finding_breaker::{
    FindingRateBreaker, FindingRateBreakerConfig, SuppressedRuleFindings,
};

use super::evaluator::{
    NanoDetectionAlert, NanoSignalEvaluator, NanoSignalOutcome, NanoSignalPlan, Tier0SignalRecord,
};
use super::finding_2004::{stamp_alert_uid_on_finding, stamp_finding_uid_str};
use super::hooks::{
    alert_grouping_keys, alert_matches_signal_for_live_demotion_recovery,
    any_cached_webhook_matches_alert, buffer_review_events, build_bounded_new_alert,
    partition_into_connected_lanes, resolve_alert_hook_concurrency, BatchHookCache,
    CoalescedRuleStats, InflightCooldownKeysGuard, PreparedAlertRow,
};
use super::pg_store::{
    batch_insert_alerts_in_tx, batch_insert_alerts_on_pool, batch_persist_findings_outbox_in_tx,
    batch_persist_review_rows_in_tx, batch_preload_rules,
    batch_record_alert_hook_obligations_in_tx, claim_live_matches, flush_review_rows, insert_alert_in_tx,
    is_anyhow_pool_or_io_error, is_pool_or_io_error, load_global_risk_weight,
    lookup_existing_alert, lookup_existing_alert_in_tx, lookup_existing_alerts,
    persist_finding_outbox_idempotent_in_tx,
    persist_review_row_durable_in_tx, record_alert_hook_obligation_in_tx, try_load_global_risk_weight,
    upsert_tier0_gap_in_tx, GdprBatchCache, ALERT_BATCH_CHUNK_SIZE, OUTBOX_STORE_BATCH_CHUNK_SIZE,
    TIER0_TX_ALERT_BATCH_SIZE, TIER0_TX_NON_ALERT_BATCH_SIZE,
};
use super::alerted::{look_up, AlertKey, SlowLookups, LOOKUP_TIMEOUT};
use super::scope::{
    estimate_tier0_gap_start_ms, live_finding_dedup_key, severity_label,
    signal_tenant_in_rule_scope, NanoSignalProcessorConfig, DEFAULT_FINDINGS_RETRY_ATTEMPTS,
    DEFAULT_FINDINGS_RETRY_BASE_BACKOFF_MS, DEFAULT_PENDING_FINDINGS_RETRY_CAP,
    DEFAULT_PENDING_FINDINGS_RETRY_MAX_BYTES, DEFAULT_TIER0_GAP_FALLBACK_MS,
    WATERMARK_OVERLAP_BUFFER_MS,
};
use super::transport::{
    chunk_outbox_items_with_per_finding_idempotency, estimate_retry_finding_bytes,
    finding_event_time_ms, findings_retry_delay_ms, is_http_413_error,
    retry_floor_ms_for_ingest_error, truncate_oversize_finding, NanoSignalEndpointTransport,
    OutboxChunkItem, PendingFindingsRetryQueue,
};

/// Maximum pages drained per ingest endpoint in one `drain_and_process_once` tick so caught-up
/// loops bound per-tick work cleanly under heavy bursts (P1-9).
const MAX_DRAIN_PAGES_PER_TICK: usize = 64;
/// Minimum interval between best-effort `/internal/detections/tier0/status` breaker checks (`A4.6`).
const TIER0_STATUS_POLL_INTERVAL_MS: i64 = 5_000;
/// Quiet-period save interval for `durable_through_ms` (review P1-3).
const TIER0_QUIET_PERSIST_MS: i64 = 60_000;

/// Summary returned by one [`NanoSignalProcessor::drain_and_process_once`] cycle.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NanoSignalDrainReport {
    pub signals_drained: usize,
    pub alerts_created: usize,
    pub live_matches_recorded: usize,
    pub window_deduped: usize,
    pub pg_deduped: usize,
    pub mode_skipped: usize,
    pub rule_missing: usize,
    pub findings_emitted: usize,
    pub next_seq: u64,
    pub ring_dropped_total: u64,
    /// Number of ring-buffer sequence gaps detected (`oldest_seq > since_seq + 1`, P1-9).
    pub ring_gap_events: usize,
    /// Number of signals whose PostgreSQL persistence failed transiently (watermark held back, P1-9).
    pub pg_transient_errors: usize,
    /// Number of Tier-0 `boot_id` restarts or sequence rewinds detected (`A4.2`).
    #[serde(default)]
    pub boot_id_reset_events: usize,
    /// Number of Tier-0 flood-breaker throttle events observed (`A4.6`).
    #[serde(default)]
    pub throttled_events: usize,
    /// Throttled `tenant:rule` identifiers reported by Tier-0 flood breaker (`A4.6`).
    #[serde(default)]
    pub throttled_rules: Vec<String>,
    /// `true` when any restart, ring eviction gap, or flood-breaker throttle created a Tier-0 blind spot (`A4.2`).
    #[serde(default)]
    pub tier0_gap_detected: bool,
    /// Earliest estimated gap start timestamp (epoch ms) requiring Tier-1 RealTime catch-up (`A4.2`).
    #[serde(default)]
    pub tier0_gap_start_ms: Option<i64>,
    /// Number of OCSF `2004` findings retained in the bounded in-memory retry buffer (`A4.3`).
    #[serde(default)]
    pub findings_retry_buffered: usize,
}

/// Summary returned by [`NanoSignalProcessor::process_tier1_alerts`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NanoTier1BatchReport {
    pub alerts_created: usize,
    pub live_matches_recorded: usize,
    pub window_deduped: usize,
    pub pg_deduped: usize,
    pub findings_emitted: usize,
    /// Number of Tier-1 alerts that failed PostgreSQL persistence (`ApplyPlanOutcome::TransientPgError`, `A4.3`).
    #[serde(default)]
    pub failed_alerts: usize,
    /// Number of transient PostgreSQL errors encountered in this batch (`A4.3`).
    #[serde(default)]
    pub transient_errors: usize,
    /// Rule IDs that experienced at least one failed alert commit in this batch (`A4.3`).
    #[serde(default)]
    pub failed_rule_ids: BTreeSet<String>,
    /// Number of OCSF `2004` findings retained in the bounded in-memory retry buffer (`A4.3`).
    #[serde(default)]
    pub findings_retry_buffered: usize,
    /// Design 2A: `2004` findings suppressed by the per-rule finding rate cap this batch.
    #[serde(default)]
    pub findings_rate_capped: usize,
    /// Design 2A: rule ids whose findings were capped this batch (one summary finding each).
    #[serde(default)]
    pub findings_rate_capped_rules: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApplyPlanOutcome {
    Committed,
    TransientPgError,
}

#[derive(Debug, Clone, Copy, Default)]
struct ApplyPlanDeliveryOptions<'a> {
    /// When true (Tier-0 drain path), persist review evidence and uniquely-keyed class 2004
    /// findings into PostgreSQL BEFORE returning `Committed` so signal page ack / watermark
    /// advance never precedes durable finding & review persistence (`P1-05`).
    durable_outbox_before_commit: bool,
    /// When true (durable PG `nanostore_tier0_signals` queue), `Live` and `WindowDeduped`
    /// review/outbox PG failures also fail closed (`TransientPgError`) instead of falling back
    /// to in-memory buffers.
    strict_durable_live_outbox: bool,
    /// Stable deterministic signal identity used to key `Live` mode findings
    /// (`live:{signal_identity}`) so replays never duplicate findings.
    signal_identity: Option<&'a str>,
    /// Optional `(normalized_tenant_id, expected_gdpr_generation)` fence (`P0-09 Part C`).
    gdpr_tenant_and_expected_gen: Option<(&'a str, i64)>,
}


/// Staged Tier-0 signal ready for batched durable PG persistence + concurrent hook dispatch.
struct StagedTier0WaveItem {
    rule: DetectionRule,
    plan: NanoSignalPlan,
    pending_claim: Option<(String, i64)>,
    signal_identity: String,
    tenant_norm: String,
    gdpr_gen: Option<i64>,
    demotion_check: Option<Box<DemotionCheck>>,
}

/// Carried by a Live rule's staged signal: the rule may have been Alerting when this signal
/// was first tried, and an alert saved then is finished under its own identity (`P1-05`,
/// `NEW-P1-06`). [`NanoSignalEngine::flush_tier0_wave`] looks for such alerts once per wave.
struct DemotionCheck {
    alert_hash: String,
    signal: Tier0SignalRecord,
    global_weight: f64,
    now: DateTime<Utc>,
}

/// How long an idle drain tick reuses the risk weight and the ingest node list (NAN-6181).
const TICK_CACHE_TTL: Duration = Duration::from_secs(2);

/// How often an idle drain tick looks for hook and finding rows other processes left behind.
/// Rows this engine wrote are handled in the tick that wrote them.
const IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// PostgreSQL reads that an idle 250 ms drain tick does not need to repeat every time.
#[derive(Default)]
struct TickCache {
    risk_weight: Option<(Instant, f64)>,
    pg_nodes: Option<(Instant, Arc<PgIngestNodes>)>,
    last_sweep: Option<Instant>,
}

/// Ingest nodes that hand their signals over through PostgreSQL.
#[derive(Default)]
struct PgIngestNodes {
    any: bool,
    /// Base URLs without a trailing slash.
    urls: HashSet<String>,
}

fn fresh<T: Clone>(entry: &Option<(Instant, T)>) -> Option<T> {
    entry.as_ref().filter(|(at, _)| at.elapsed() < TICK_CACHE_TTL).map(|(_, v)| v.clone())
}


/// Per-endpoint Tier-0 drain & watermark state for Multi-VM ingest fleets (P1-9).
struct Tier0EndpointState {
    endpoint_url: String,
    transport: Arc<dyn NanoSignalEndpointTransport>,
    last_seq: AtomicU64,
    watermark_loaded: AtomicBool,
    last_boot_id: Mutex<Option<String>>,
    last_successful_drain_ms: AtomicI64,
    /// Ingest time up to which every Tier-0 signal of this endpoint has been durably processed
    /// (R2 G1 / A4.2). Advanced only when a page commits; persisted with the watermark so the gap
    /// start after a Postgres or API outage is the last processed signal, not "5 s ago" or a
    /// fixed 15 minutes.
    durable_through_ms: AtomicI64,
    /// Last `durable_through_ms` written to Postgres (review P1-3 quiet-period persistence).
    persisted_through_ms: AtomicI64,
    last_breaker_suppressed_total: AtomicU64,
    last_status_check_ms: AtomicI64,
}

impl Tier0EndpointState {
    fn new(transport: Arc<dyn NanoSignalEndpointTransport>) -> Self {
        let endpoint_url = transport.endpoint_url().to_string();
        Self {
            endpoint_url,
            transport,
            last_seq: AtomicU64::new(0),
            watermark_loaded: AtomicBool::new(false),
            last_boot_id: Mutex::new(None),
            last_successful_drain_ms: AtomicI64::new(0),
            durable_through_ms: AtomicI64::new(0),
            persisted_through_ms: AtomicI64::new(0),
            last_breaker_suppressed_total: AtomicU64::new(0),
            last_status_check_ms: AtomicI64::new(0),
        }
    }
}

/// Snapshot of an open Tier-0 blind-spot gap awaiting Tier-1 reconciliation (`A4.2`, `P1-06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTier0Gap {
    pub gap_start_ms: i64,
    /// Optional bounded upper bound when a previous sweep covered a newer suffix (e.g. a >24h
    /// gap clamped to the catch-up horizon) and left `[gap_start_ms, gap_end_ms]` unscanned.
    /// `None` means open-ended through the next sweep's `now_ms`.
    pub gap_end_ms: Option<i64>,
    pub reason: String,
    /// Monotonic in-memory generation captured when this snapshot was loaded.
    pub mem_generation: u64,
    /// Monotonic PostgreSQL `nanostore_tier0_reconcile_gaps.generation` captured when loaded.
    pub db_generation: Option<i64>,
    /// True only when a pre-migration-427 PostgreSQL row (lacking `generation`) was loaded.
    pub db_legacy_row: bool,
}

#[derive(Debug, Default)]
struct InMemoryTier0GapState {
    generation: u64,
    gap_start_ms: Option<i64>,
    gap_end_ms: Option<i64>,
    reason: Option<String>,
}


/// Native `nanostore` Real-Time & Unified Signal Processor (`NAN-6027`, hardened in `NAN-6032`).
///
/// Drains Tier-0 real-time signals across one or more `nanostore` ingest nodes
/// (`NANO_OCSF_INGEST_URLS`), persists per-endpoint watermarks in PostgreSQL, commits suppression
/// & advances sequence watermarks ONLY AFTER durable PG alert persistence succeeds, handles Tier-1
/// scheduled / 72h back-check matches, fires case grouping / shadow investigation / webhooks, and
/// emits OCSF `1.10.0` `class_uid = 2004` (`Detection Finding`) back into `nanostore`.
pub struct NanoSignalEngine {
    pg_pool: PgPool,
    config: NanoSignalProcessorConfig,
    endpoints: Vec<Tier0EndpointState>,
    watermark_table_ready: AtomicBool,
    gap_table_ready: AtomicBool,
    pending_tier0_gap: Mutex<InMemoryTier0GapState>,
    pending_findings_retry: Mutex<PendingFindingsRetryQueue>,
    findings_outbox_ready: AtomicBool,
    findings_delivery_receipts_ready: AtomicBool,
    alert_hook_outbox_ready: AtomicBool,
    /// The outbox may hold rows (true at boot: after a restart only Postgres knows). Cleared
    /// only after a successful read that delivered everything (R2 A4.3 review P1-2).
    findings_outbox_maybe_rows: AtomicBool,
    tick_cache: Mutex<TickCache>,
    findings_retry_max_attempts: usize,
    findings_retry_base_backoff_ms: u64,
    findings_retry_buffer_cap: usize,
    findings_retry_max_bytes: usize,
    findings_retry_dropped_total: AtomicU64,
    pub(crate) evaluator: Mutex<NanoSignalEvaluator>,
    /// Shared across all concurrent `process_tier1_alerts` callers (log track, dataset track,
    /// retro-hunts, backcheck) so two callers cannot simultaneously pass the in-memory cooldown
    /// check and double-alert for the same suppression key (`Fable R1 P2-3`).
    /// Lock ordering: ALWAYS acquire `evaluator` BEFORE `inflight_cooldown_keys`.
    pub(crate) inflight_cooldown_keys: Arc<Mutex<HashSet<String>>>,
    /// Wakes concurrent `process_tier1_alerts` callers waiting for an in-flight cooldown key
    /// to commit or release.
    pub(crate) inflight_cooldown_notify: Arc<tokio::sync::Notify>,
    /// Design 2A: per-rule `2004` finding rate cap for scheduled / back-check runs.
    finding_rate_breaker: FindingRateBreaker,
    case_grouping: Arc<dyn CaseGroupingHook>,
    shadow_investigation: Arc<dyn ShadowInvestigationHook>,
    webhook_service: Option<WebhookService>,
    slow_lookups: Mutex<SlowLookups>,
    /// Shared process-local semaphore bounding total concurrent post-alert hook lanes across
    /// Tier-0, Tier-1, and pending hook drain so parallel callers cannot multiply PG pool demand
    /// (`Wave 2 P1 #7`).
    alert_hook_sem: Arc<tokio::sync::Semaphore>,
}

impl NanoSignalEngine {
    /// Create a new storage-agnostic signal engine backed by PostgreSQL and endpoint transports.
    pub fn new(
        pg_pool: PgPool,
        config: NanoSignalProcessorConfig,
        transports: Vec<Arc<dyn NanoSignalEndpointTransport>>,
    ) -> Self {
        let alert_hook_permits =
            resolve_alert_hook_concurrency(pg_pool.options().get_max_connections());
        let endpoints: Vec<Tier0EndpointState> = transports
            .into_iter()
            .map(Tier0EndpointState::new)
            .collect();
        let evaluator = NanoSignalEvaluator::new(
            config.default_suppression_window_secs,
            config.dedup_cache_capacity,
        );
        Self {
            pg_pool,
            config,
            endpoints,
            watermark_table_ready: AtomicBool::new(false),
            gap_table_ready: AtomicBool::new(false),
            pending_tier0_gap: Mutex::new(InMemoryTier0GapState::default()),
            pending_findings_retry: Mutex::new(PendingFindingsRetryQueue::default()),
            findings_outbox_ready: AtomicBool::new(false),
            findings_delivery_receipts_ready: AtomicBool::new(false),
            alert_hook_outbox_ready: AtomicBool::new(false),
            findings_outbox_maybe_rows: AtomicBool::new(true),
            tick_cache: Mutex::new(TickCache::default()),
            findings_retry_max_attempts: DEFAULT_FINDINGS_RETRY_ATTEMPTS,
            findings_retry_base_backoff_ms: DEFAULT_FINDINGS_RETRY_BASE_BACKOFF_MS,
            findings_retry_buffer_cap: DEFAULT_PENDING_FINDINGS_RETRY_CAP,
            findings_retry_max_bytes: DEFAULT_PENDING_FINDINGS_RETRY_MAX_BYTES,
            findings_retry_dropped_total: AtomicU64::new(0),
            evaluator: Mutex::new(evaluator),
            inflight_cooldown_keys: Arc::new(Mutex::new(HashSet::new())),
            inflight_cooldown_notify: Arc::new(tokio::sync::Notify::new()),
            finding_rate_breaker: FindingRateBreaker::new(FindingRateBreakerConfig::from_env()),
            case_grouping: Arc::new(NoopCaseGroupingHook),
            shadow_investigation: Arc::new(NoopShadowInvestigationHook),
            webhook_service: None,
            slow_lookups: Mutex::default(),
            alert_hook_sem: Arc::new(tokio::sync::Semaphore::new(alert_hook_permits)),
        }
    }

    /// See [`NanoSignalEvaluator::with_risk_stage_reader`].
    pub fn with_risk_stage_reader(
        self,
        reader: crate::detection::risk::RiskStageReader,
    ) -> Self {
        self.with_evaluator(|e| e.set_risk_stage_reader(reader));
        self
    }

    pub fn pg_pool(&self) -> &PgPool {
        &self.pg_pool
    }

    fn tick_cache(&self) -> std::sync::MutexGuard<'_, TickCache> {
        self.tick_cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The global risk weight, at most [`TICK_CACHE_TTL`] old; the last known one when
    /// PostgreSQL does not answer.
    async fn tick_risk_weight(&self) -> f64 {
        if let Some(weight) = fresh(&self.tick_cache().risk_weight) {
            return weight;
        }
        match try_load_global_risk_weight(&self.pg_pool).await {
            Some(weight) => {
                self.tick_cache().risk_weight = Some((Instant::now(), weight));
                weight
            }
            None => self.tick_cache().risk_weight.map_or(1.0, |(_, w)| w),
        }
    }

    /// Ingest nodes registered in PostgreSQL. Cached unless `reload`; the last known list when
    /// PostgreSQL does not answer.
    async fn tick_pg_nodes(&self, reload: bool) -> Arc<PgIngestNodes> {
        if !reload {
            if let Some(nodes) = fresh(&self.tick_cache().pg_nodes) {
                return nodes;
            }
        }
        match nanosiem_core::nanostore_control_plane::list_non_stopped_ingest_nodes(&self.pg_pool).await {
            Ok(rows) => {
                let nodes = Arc::new(PgIngestNodes {
                    any: !rows.is_empty(),
                    urls: rows
                        .iter()
                        .map(|n| n.base_url.trim().trim_end_matches('/').to_string())
                        .filter(|u| !u.is_empty())
                        .collect(),
                });
                self.tick_cache().pg_nodes = Some((Instant::now(), nodes.clone()));
                nodes
            }
            Err(_) => self.tick_cache().pg_nodes.as_ref().map(|(_, n)| n.clone()).unwrap_or_default(),
        }
    }

    /// The [`DemotionCheck`] for a signal evaluated under a Live rule.
    fn demotion_check(
        &self,
        rule: &DetectionRule,
        signal: Tier0SignalRecord,
        plan: &NanoSignalPlan,
        global_weight: f64,
        now: DateTime<Utc>,
    ) -> Option<Box<DemotionCheck>> {
        if rule.mode != RuleMode::Live
            || !matches!(plan.outcome, NanoSignalOutcome::LiveMatchReady | NanoSignalOutcome::WindowDeduped)
        {
            return None;
        }
        let alert_hash = self
            .evaluator
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tier0_alert_dedup_hash(rule, &signal, plan);
        Some(Box::new(DemotionCheck { alert_hash, signal, global_weight, now }))
    }

    /// Execute a closure with exclusive access to the engine's [`NanoSignalEvaluator`].
    pub fn with_evaluator<R>(&self, f: impl FnOnce(&mut NanoSignalEvaluator) -> R) -> R {
        let mut guard = self.evaluator.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    /// Override retry attempts, base backoff (ms), and pending retry buffer capacity for OCSF `2004`
    /// findings emission (`A4.3`).
    pub fn with_findings_retry_policy(
        mut self,
        max_attempts: usize,
        base_backoff_ms: u64,
        buffer_cap: usize,
    ) -> Self {
        self.findings_retry_max_attempts = max_attempts.max(1);
        self.findings_retry_base_backoff_ms = base_backoff_ms;
        self.findings_retry_buffer_cap = buffer_cap;
        self
    }

    /// Number of OCSF `2004` Detection Findings currently waiting in the bounded retry buffer (`A4.3`).
    pub fn pending_findings_retry_len(&self) -> usize {
        self.pending_findings_retry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Cumulative count of oldest OCSF `2004` findings evicted because the retry buffer filled (`A4.3`).
    pub fn findings_retry_dropped_total(&self) -> u64 {
        self.findings_retry_dropped_total.load(Ordering::Relaxed)
    }

    /// Inspect any in-memory pending Tier-0 gap `(gap_start_ms, reason)` awaiting Tier-1 reconciliation (`A4.2`).
    pub fn pending_tier0_gap_in_memory(&self) -> Option<(i64, String)> {
        let state = self
            .pending_tier0_gap
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let ts = state.gap_start_ms?;
        if ts <= 0 {
            return None;
        }
        let reason = state
            .reason
            .clone()
            .unwrap_or_else(|| "tier0_gap".to_string());
        Some((ts, reason))
    }

    /// Inspect full in-memory gap state including bounded upper bound and monotonic generation (`P1-06`).
    pub fn pending_tier0_gap_state_in_memory(&self) -> Option<PendingTier0Gap> {
        let state = self
            .pending_tier0_gap
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let ts = state.gap_start_ms?;
        if ts <= 0 {
            return None;
        }
        Some(PendingTier0Gap {
            gap_start_ms: ts,
            gap_end_ms: state.gap_end_ms,
            reason: state
                .reason
                .clone()
                .unwrap_or_else(|| "tier0_gap".to_string()),
            mem_generation: state.generation,
            db_generation: None,
            db_legacy_row: false,
        })
    }

    /// Record a Tier-0 gap start timestamp in memory, keeping the earliest un-reconciled start
    /// and advancing the monotonic gap generation (`A4.2`, `P1-06`).
    pub fn record_tier0_gap_in_memory(&self, gap_start_ms: i64, reason: impl Into<String>) {
        if gap_start_ms <= 0 {
            return;
        }
        let reason_str = reason.into();
        let mut state = self
            .pending_tier0_gap
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.generation = state.generation.saturating_add(1);
        state.gap_start_ms = Some(match state.gap_start_ms {
            Some(cur) if cur > 0 => cur.min(gap_start_ms),
            _ => gap_start_ms,
        });
        // A newly arrived marker extends open-ended through `now_ms`.
        state.gap_end_ms = None;
        match state.reason.as_mut() {
            Some(existing) if !existing.contains(&reason_str) => {
                existing.push(',');
                existing.push_str(&reason_str);
                if existing.len() > 512 {
                    existing.truncate(512);
                }
            }
            None => state.reason = Some(reason_str),
            _ => {}
        }
    }

    /// Clear any in-memory pending Tier-0 gap marker (`A4.2`).
    pub fn clear_tier0_gap_in_memory(&self) {
        let mut state = self
            .pending_tier0_gap
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.generation = state.generation.saturating_add(1);
        state.gap_start_ms = None;
        state.gap_end_ms = None;
        state.reason = None;
    }

    /// Attach one or more storage-agnostic Tier-0/findings endpoint transports.
    pub fn with_transports(
        mut self,
        transports: Vec<Arc<dyn NanoSignalEndpointTransport>>,
    ) -> Self {
        self.endpoints = transports.into_iter().map(Tier0EndpointState::new).collect();
        self
    }

    pub fn with_case_grouping(mut self, hook: Arc<dyn CaseGroupingHook>) -> Self {
        self.case_grouping = hook;
        self
    }

    pub fn with_shadow_investigation(mut self, hook: Arc<dyn ShadowInvestigationHook>) -> Self {
        self.shadow_investigation = hook;
        self
    }

    pub fn with_webhook_service(mut self, service: WebhookService) -> Self {
        self.webhook_service = Some(service);
        self
    }

    pub fn config(&self) -> &NanoSignalProcessorConfig {
        &self.config
    }

    pub fn last_seq(&self) -> u64 {
        self.endpoints
            .first()
            .map(|ep| ep.last_seq.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    pub fn endpoint_last_seq(&self, endpoint_url: &str) -> Option<u64> {
        let needle = endpoint_url.trim().trim_end_matches('/');
        self.endpoints
            .iter()
            .find(|ep| ep.endpoint_url == needle || ep.transport.matches_url(needle))
            .map(|ep| ep.last_seq.load(Ordering::Acquire))
    }

    pub fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }

    pub fn suppression_cache_len(&self) -> usize {
        self.evaluator
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .suppression_cache_len()
    }

    pub fn has_ingest_client(&self) -> bool {
        !self.endpoints.is_empty()
    }

    /// Force-clear cached rule fingerprints across all configured transports so the next
    /// rule sync pushes unconditionally.
    pub fn invalidate_rules_sync_cache(&self) {
        for ep in &self.endpoints {
            ep.transport.invalidate_rules_sync_cache();
        }
    }

    async fn ensure_watermark_table(&self) {
        if self.watermark_table_ready.load(Ordering::Acquire) {
            return;
        }
        // Carbon-32 P1-4: check `to_regclass` before attempting DDL so least-privilege PG roles
        // succeed cleanly when migrations already created the table.
        if sqlx::query_scalar::<_, bool>(
            "SELECT to_regclass('public.nanostore_tier0_watermarks') IS NOT NULL",
        )
        .fetch_one(&self.pg_pool)
        .await
        .unwrap_or(false)
        {
            self.watermark_table_ready.store(true, Ordering::Release);
            return;
        }
        match sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS nanostore_tier0_watermarks (
                endpoint_url TEXT PRIMARY KEY,
                last_seq BIGINT NOT NULL DEFAULT 0,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&self.pg_pool)
        .await
        {
            Ok(_) => {
                // R2 G1: expand-only columns (N-1 safe; older readers ignore them).
                let _ = sqlx::query(
                    "ALTER TABLE nanostore_tier0_watermarks \
                     ADD COLUMN IF NOT EXISTS boot_id TEXT, \
                     ADD COLUMN IF NOT EXISTS durable_through_ms BIGINT NOT NULL DEFAULT 0",
                )
                .execute(&self.pg_pool)
                .await;
                self.watermark_table_ready.store(true, Ordering::Release);
            }
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "Tier-0 PG watermark table unavailable; falling back to in-memory sequence tracking"
                );
            }
        }
    }

    async fn hydrate_endpoint_watermark(&self, ep: &Tier0EndpointState) {
        if ep.watermark_loaded.load(Ordering::Acquire) {
            return;
        }
        self.ensure_watermark_table().await;
        if !self.watermark_table_ready.load(Ordering::Acquire) {
            return;
        }
        match sqlx::query_as::<_, (i64, Option<String>, Option<i64>)>(
            "SELECT last_seq, boot_id, durable_through_ms FROM nanostore_tier0_watermarks WHERE endpoint_url = $1",
        )
        .bind(&ep.endpoint_url)
        .fetch_optional(&self.pg_pool)
        .await
        {
            Ok(Some((saved, saved_boot, saved_through))) => {
                let saved_u64 = u64::try_from(saved).unwrap_or(0);
                let _ = ep.last_seq.fetch_max(saved_u64, Ordering::AcqRel);
                // R2 G1: after an API restart, still detect an engine restart (boot id) and
                // start any gap at the last durably processed signal.
                if let Some(b) = saved_boot.filter(|b| !b.is_empty()) {
                    if let Ok(mut g) = ep.last_boot_id.lock() {
                        if g.is_none() {
                            *g = Some(b);
                        }
                    }
                }
                if let Some(t) = saved_through.filter(|t| *t > 0) {
                    let _ = ep.durable_through_ms.fetch_max(t, Ordering::AcqRel);
                    let _ = ep.persisted_through_ms.fetch_max(t, Ordering::AcqRel);
                }
                ep.watermark_loaded.store(true, Ordering::Release);
            }
            Ok(None) => {
                ep.watermark_loaded.store(true, Ordering::Release);
            }
            Err(err) => {
                tracing::debug!(
                    endpoint = %ep.endpoint_url,
                    error = %err,
                    "Could not hydrate Tier-0 watermark from PostgreSQL"
                );
            }
        }
    }

    async fn persist_endpoint_watermark(&self, ep: &Tier0EndpointState, seq: u64) {
        if !self.watermark_table_ready.load(Ordering::Acquire) {
            return;
        }
        let seq_i64 = i64::try_from(seq).unwrap_or(i64::MAX);
        let boot_id = ep.last_boot_id.lock().ok().and_then(|g| g.clone());
        let through = ep.durable_through_ms.load(Ordering::Acquire);
        if let Err(err) = sqlx::query(
            r#"
            INSERT INTO nanostore_tier0_watermarks
                (endpoint_url, last_seq, boot_id, durable_through_ms, updated_at)
            VALUES ($1, $2, $3, $4, NOW())
            ON CONFLICT (endpoint_url) DO UPDATE SET
                last_seq = EXCLUDED.last_seq,
                boot_id = COALESCE(EXCLUDED.boot_id, nanostore_tier0_watermarks.boot_id),
                durable_through_ms = GREATEST(EXCLUDED.durable_through_ms, nanostore_tier0_watermarks.durable_through_ms),
                updated_at = NOW()
            "#,
        )
        .bind(&ep.endpoint_url)
        .bind(seq_i64)
        .bind(boot_id)
        .bind(through)
        .execute(&self.pg_pool)
        .await
        {
            tracing::debug!(
                endpoint = %ep.endpoint_url,
                seq,
                error = %err,
                "Best-effort Tier-0 watermark persistence to PostgreSQL failed"
            );
        } else {
            let _ = ep.persisted_through_ms.fetch_max(through, Ordering::AcqRel);
        }
    }

    /// Review P1-3: in quiet periods no seq advances, so `durable_through_ms` was never saved and
    /// a restart swept from the last busy moment. Save it once it has moved 60 s or more past the
    /// last saved value, and only after the saved watermark was loaded (never overwrite it cold).
    async fn persist_quiet_through_if_due(&self, ep: &Tier0EndpointState) {
        if !ep.watermark_loaded.load(Ordering::Acquire) {
            return;
        }
        let through = ep.durable_through_ms.load(Ordering::Acquire);
        let saved = ep.persisted_through_ms.load(Ordering::Acquire);
        if through.saturating_sub(saved) >= TIER0_QUIET_PERSIST_MS {
            self.persist_endpoint_watermark(ep, ep.last_seq.load(Ordering::Acquire))
                .await;
        }
    }

    async fn ensure_gap_table(&self) {
        if self.gap_table_ready.load(Ordering::Acquire) {
            return;
        }
        // Carbon-32 P1-4: check `to_regclass` before attempting DDL for least-privilege PG roles.
        if sqlx::query_scalar::<_, bool>(
            "SELECT to_regclass('public.nanostore_tier0_reconcile_gaps') IS NOT NULL",
        )
        .fetch_one(&self.pg_pool)
        .await
        .unwrap_or(false)
        {
            self.gap_table_ready.store(true, Ordering::Release);
            return;
        }
        match sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS nanostore_tier0_reconcile_gaps (
                id TEXT PRIMARY KEY,
                gap_start_ms BIGINT NOT NULL,
                gap_end_ms BIGINT,
                reason TEXT NOT NULL,
                generation BIGINT NOT NULL DEFAULT 1,
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                reconciled_at TIMESTAMPTZ
            )
            "#,
        )
        .execute(&self.pg_pool)
        .await
        {
            Ok(_) => {
                let _ = sqlx::query(
                    "ALTER TABLE nanostore_tier0_reconcile_gaps \
                     ADD COLUMN IF NOT EXISTS gap_end_ms BIGINT, \
                     ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 1",
                )
                .execute(&self.pg_pool)
                .await;
                self.gap_table_ready.store(true, Ordering::Release);
            }
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "Tier-0 reconcile gap table unavailable; using in-memory gap state"
                );
            }
        }
    }

    /// Durably record a Tier-0 blind-spot gap `(gap_start_ms, reason)` in PostgreSQL
    /// `nanostore_tier0_reconcile_gaps` (bumping monotonic `generation` and clearing any bounded
    /// `gap_end_ms`) and in-memory state (`A4.2`, `P1-06`). Returns `Err` when PG persistence
    /// fails so callers holding a durable PG gap marker can defer acknowledging it!
    pub async fn persist_tier0_gap_checked(&self, gap_start_ms: i64, reason: &str) -> Result<()> {
        self.record_tier0_gap_in_memory(gap_start_ms, reason);
        self.ensure_gap_table().await;
        if !self.gap_table_ready.load(Ordering::Acquire) {
            return Err(anyhow!("nanostore_tier0_reconcile_gaps table unavailable"));
        }
        let mut tx = self
            .pg_pool
            .begin()
            .await
            .map_err(|e| anyhow!("begin tier0 gap tx: {e}"))?;
        upsert_tier0_gap_in_tx(&mut tx, gap_start_ms, reason).await?;
        tx.commit()
            .await
            .map_err(|e| anyhow!("commit tier0 gap tx: {e}"))?;
        Ok(())
    }

    /// Atomically persist a Tier-0 blind-spot gap into `nanostore_tier0_reconcile_gaps` AND
    /// remove the source `nanostore_tier0_signals` row `row_id` in ONE PostgreSQL transaction
    /// (`P1-06`, `NEW-P1-05`). If PG persistence fails, `row_id` remains unacknowledged in
    /// `nanostore_tier0_signals` so the gap marker can never be silently dropped!
    pub(crate) async fn transfer_pg_tier0_gap_marker_atomic(
        &self,
        row_id: i64,
        gap_start_ms: i64,
        reason: &str,
    ) -> Result<()> {
        self.ensure_gap_table().await;
        if !self.gap_table_ready.load(Ordering::Acquire) {
            return Err(anyhow!("nanostore_tier0_reconcile_gaps table unavailable"));
        }
        let mut tx = self
            .pg_pool
            .begin()
            .await
            .map_err(|e| anyhow!("begin atomic gap marker transfer tx: {e}"))?;
        upsert_tier0_gap_in_tx(&mut tx, gap_start_ms, reason).await?;
        sqlx::query("DELETE FROM nanostore_tier0_signals WHERE id = $1")
            .bind(row_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| anyhow!("delete transferred gap marker row {row_id}: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| anyhow!("commit atomic gap marker transfer tx: {e}"))?;
        self.record_tier0_gap_in_memory(gap_start_ms, reason);
        Ok(())
    }

    /// Durably record a Tier-0 blind-spot gap `(gap_start_ms, reason)` in both in-memory state
    /// and PostgreSQL `nanostore_tier0_reconcile_gaps` (best-effort wrapper over
    /// [`Self::persist_tier0_gap_checked`]).
    pub async fn persist_tier0_gap(&self, gap_start_ms: i64, reason: &str) {
        if let Err(err) = self.persist_tier0_gap_checked(gap_start_ms, reason).await {
            tracing::warn!(
                gap_start_ms,
                reason,
                error = %err,
                "Tier-0 gap persistence to PostgreSQL failed (in-memory gap remains active)"
            );
        }
    }

    /// Load the earliest pending Tier-0 gap including its monotonic generation and optional
    /// bounded `gap_end_ms` from PostgreSQL and/or in-memory state (`P1-06`).
    pub async fn load_pending_tier0_gap_state(&self) -> Option<PendingTier0Gap> {
        let mem = self.pending_tier0_gap_state_in_memory();
        let cur_mem_gen = self
            .pending_tier0_gap
            .lock()
            .map(|g| g.generation)
            .unwrap_or(0);
        self.ensure_gap_table().await;
        let db: Option<(i64, Option<i64>, String, Option<i64>, bool)> =
            if self.gap_table_ready.load(Ordering::Acquire) {
                match sqlx::query_as::<_, (i64, Option<i64>, String, i64)>(
                    "SELECT gap_start_ms, gap_end_ms, reason, generation \
                     FROM nanostore_tier0_reconcile_gaps \
                     WHERE id = 'default' AND reconciled_at IS NULL",
                )
                .fetch_optional(&self.pg_pool)
                .await
                {
                    Ok(Some((s, e, r, g))) => Some((s, e, r, Some(g), false)),
                    Ok(None) => None,
                    Err(err)
                        if nanosiem_core::nanostore_control_plane::is_undefined_column_error(
                            &err,
                        ) =>
                    {
                        sqlx::query_as::<_, (i64, String)>(
                            "SELECT gap_start_ms, reason FROM nanostore_tier0_reconcile_gaps \
                             WHERE id = 'default' AND reconciled_at IS NULL",
                        )
                        .fetch_optional(&self.pg_pool)
                        .await
                        .ok()
                        .flatten()
                        .map(|(s, r)| (s, None, r, None, true))
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
        match (mem, db) {
            (Some(m), Some((ms_b, end_b, r_b, db_gen, db_legacy))) => {
                let gap_start_ms = m.gap_start_ms.min(ms_b);
                let gap_end_ms = match (m.gap_end_ms, end_b) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    _ => None,
                };
                let reason = if m.reason == r_b {
                    m.reason
                } else {
                    format!("{},{r_b}", m.reason)
                };
                Some(PendingTier0Gap {
                    gap_start_ms,
                    gap_end_ms,
                    reason,
                    mem_generation: m.mem_generation,
                    db_generation: db_gen,
                    db_legacy_row: db_legacy,
                })
            }
            (Some(m), None) => Some(m),
            (None, Some((ms_b, end_b, r_b, db_gen, db_legacy))) => Some(PendingTier0Gap {
                gap_start_ms: ms_b,
                gap_end_ms: end_b,
                reason: r_b,
                mem_generation: cur_mem_gen,
                db_generation: db_gen,
                db_legacy_row: db_legacy,
            }),
            (None, None) => None,
        }
    }

    /// Load the earliest pending Tier-0 gap `(gap_start_ms, reason)` from PostgreSQL and/or
    /// in-memory state awaiting Tier-1 RealTime reconciliation (`A4.2`).
    pub async fn load_pending_tier0_gap(&self) -> Option<(i64, String)> {
        self.load_pending_tier0_gap_state()
            .await
            .map(|g| (g.gap_start_ms, g.reason))
    }

    /// Generation- and interval-fenced reconciliation completion (`P1-06`):
    ///
    /// - When a sweep covered `[scanned_from_ms, scanned_to_ms]` AND no concurrent gap marker
    ///   bumped `generation` in memory or PG:
    ///   - If `gap_start_ms >= scanned_from_ms` and `(gap_end_ms IS NULL || gap_end_ms <= scanned_to_ms)`:
    ///     clears the gap cleanly (`reconciled_at = NOW()`) and returns `true`.
    ///   - If `gap_start_ms < scanned_from_ms` (for example, a >24h gap clamped to the catch-up
    ///     horizon): DOES NOT clear the gap! Narrows `gap_end_ms` to the uncovered prefix
    ///     `[gap_start_ms, scanned_from_ms + overlap]` (strictly `< scanned_to_ms`) and bumps
    ///     `generation` so the next bounded catch-up pass finishes the earlier prefix.
    /// - If a concurrent gap marker bumped `generation` while the sweep was running (for example
    ///   an earlier marker `B_start < A_start` or a newer blind spot): leaves the newer gap
    ///   completely intact (never clears!) and returns `false`.
    pub async fn mark_tier0_gap_interval_reconciled(
        &self,
        expected: &PendingTier0Gap,
        scanned_from_ms: i64,
        scanned_to_ms: i64,
    ) -> bool {
        let span_ms = scanned_to_ms.saturating_sub(scanned_from_ms).max(1);
        let overlap_ms =
            WATERMARK_OVERLAP_BUFFER_MS.min(span_ms / 2);
        let narrowed_end_ms = scanned_from_ms
            .saturating_add(overlap_ms)
            .min(scanned_to_ms.saturating_sub(1));

        let mem_fully_cleared = {
            let mut state = self
                .pending_tier0_gap
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cur_start) = state.gap_start_ms {
                if state.generation != expected.mem_generation {
                    // Concurrent marker arrived while this sweep ran: preserve it intact!
                    false
                } else if cur_start < scanned_from_ms {
                    // Unscanned earlier prefix remains (e.g. >24h horizon clamp): narrow upper bound!
                    let clamped_end = narrowed_end_ms.max(cur_start);
                    state.gap_end_ms =
                        Some(state.gap_end_ms.map_or(clamped_end, |prev| prev.min(clamped_end)));
                    state.generation = state.generation.saturating_add(1);
                    false
                } else if state.gap_end_ms.is_none_or(|e| scanned_to_ms >= e) {
                    state.gap_start_ms = None;
                    state.gap_end_ms = None;
                    state.reason = None;
                    state.generation = state.generation.saturating_add(1);
                    true
                } else {
                    // Partial suffix still remains after scanned_to_ms.
                    state.gap_start_ms = Some(scanned_to_ms.saturating_sub(overlap_ms).max(cur_start));
                    state.generation = state.generation.saturating_add(1);
                    false
                }
            } else {
                true
            }
        };

        self.ensure_gap_table().await;
        if !self.gap_table_ready.load(Ordering::Acquire) {
            return mem_fully_cleared;
        }

        let db_fully_cleared = match expected.db_generation {
            Some(exp_gen) => {
                // Attempt 1: clear ONLY if exact generation matches AND entire interval was covered.
                let clear_res = sqlx::query(
                    r#"
                    UPDATE nanostore_tier0_reconcile_gaps
                    SET reconciled_at = NOW(),
                        generation = generation + 1
                    WHERE id = 'default'
                      AND reconciled_at IS NULL
                      AND generation = $1
                      AND gap_start_ms >= $2
                      AND (gap_end_ms IS NULL OR gap_end_ms <= $3)
                    "#,
                )
                .bind(exp_gen)
                .bind(scanned_from_ms)
                .bind(scanned_to_ms)
                .execute(&self.pg_pool)
                .await;

                match clear_res {
                    Ok(done) if done.rows_affected() > 0 => true,
                    Ok(_) => {
                        // Attempt 2: if exact generation still matches but an earlier prefix
                        // `gap_start_ms < scanned_from_ms` was left unscanned (horizon clamp),
                        // narrow `gap_end_ms` instead of clearing!
                        let _ = sqlx::query(
                            r#"
                            UPDATE nanostore_tier0_reconcile_gaps
                            SET gap_end_ms = GREATEST(gap_start_ms, LEAST(COALESCE(gap_end_ms, $3), $3)),
                                generation = generation + 1,
                                reconciled_at = NULL
                            WHERE id = 'default'
                              AND reconciled_at IS NULL
                              AND generation = $1
                              AND gap_start_ms < $2
                            "#,
                        )
                        .bind(exp_gen)
                        .bind(scanned_from_ms)
                        .bind(narrowed_end_ms)
                        .execute(&self.pg_pool)
                        .await;
                        false
                    }
                    Err(err)
                        if nanosiem_core::nanostore_control_plane::is_undefined_column_error(
                            &err,
                        ) =>
                    {
                        // N-1 fallback prior to migration 427: only clear when no earlier start arrived.
                        if expected.gap_start_ms >= scanned_from_ms {
                            sqlx::query(
                                r#"
                                UPDATE nanostore_tier0_reconcile_gaps
                                SET reconciled_at = NOW()
                                WHERE id = 'default'
                                  AND reconciled_at IS NULL
                                  AND gap_start_ms >= $1
                                  AND gap_start_ms <= $2
                                "#,
                            )
                            .bind(scanned_from_ms)
                            .bind(scanned_to_ms)
                            .execute(&self.pg_pool)
                            .await
                            .map(|r| r.rows_affected() > 0)
                            .unwrap_or(false)
                        } else {
                            false
                        }
                    }
                    Err(err) => {
                        tracing::debug!(
                            scanned_from_ms,
                            scanned_to_ms,
                            error = %err,
                            "Best-effort Tier-0 gap reconcile update failed"
                        );
                        false
                    }
                }
            }
            None => {
                // Only run legacy unversioned clear when we actually loaded a pre-427 PG row;
                // if there was NO PG row at load time, never blindly clear a concurrent PG marker!
                if expected.db_legacy_row && expected.gap_start_ms >= scanned_from_ms {
                    let _ = sqlx::query(
                        r#"
                        UPDATE nanostore_tier0_reconcile_gaps
                        SET reconciled_at = NOW()
                        WHERE id = 'default'
                          AND reconciled_at IS NULL
                          AND gap_start_ms >= $1
                          AND gap_start_ms <= $2
                        "#,
                    )
                    .bind(scanned_from_ms)
                    .bind(scanned_to_ms)
                    .execute(&self.pg_pool)
                    .await;
                    mem_fully_cleared
                } else if !expected.db_legacy_row {
                    mem_fully_cleared
                } else {
                    false
                }
            }
        };

        mem_fully_cleared && db_fully_cleared
    }

    /// Backwards-compatible wrapper that marks a gap reconciled only when covered up to
    /// `reconciled_up_to_ms` (prefer [`Self::mark_tier0_gap_interval_reconciled`] for full
    /// generation + interval fencing).
    pub async fn mark_tier0_gap_reconciled(&self, reconciled_up_to_ms: i64) {
        if let Some(gap) = self.load_pending_tier0_gap_state().await {
            if gap.gap_start_ms <= reconciled_up_to_ms {
                let _ = self
                    .mark_tier0_gap_interval_reconciled(
                        &gap,
                        gap.gap_start_ms,
                        reconciled_up_to_ms,
                    )
                    .await;
            }
        }
    }

    /// Best-effort publish of a deduped operator `SystemHealth` alert when Tier-0 flood breaker
    /// throttling suppresses signals on an ingest endpoint (`A4.6`).
    async fn publish_tier0_throttle_health_event(
        &self,
        endpoint_url: &str,
        throttled_rules: &[String],
        suppressed_total: u64,
    ) {
        use nanosiem_core::system_health::{
            HealthCategory, HealthSeverity, PublishHealthEvent, SystemHealthRepository,
        };
        let repo = SystemHealthRepository::new(self.pg_pool.clone());
        let rules_preview = if throttled_rules.is_empty() {
            "one or more Tier-0 real-time rules".to_string()
        } else {
            throttled_rules.join(", ")
        };
        let event = PublishHealthEvent::new(
            format!("detection:tier0_flood_breaker:{endpoint_url}"),
            HealthCategory::Service,
            HealthSeverity::High,
            format!("Tier-0 real-time detection flood breaker throttled signals ({endpoint_url})"),
            format!(
                "Nanostore Tier-0 flood breaker suppressed excess real-time signals on {endpoint_url} \
                 (cumulative suppressed={suppressed_total}; throttled={rules_preview}). \
                 Triggered Tier-1 safety-net catch-up sweep; tune noisy rule(s) to restore full real-time coverage."
            ),
            "detection_engine",
            "nano_signal_processor",
        );
        if let Err(err) = repo.publish(&event).await {
            tracing::debug!(
                endpoint = %endpoint_url,
                error = %err,
                "Best-effort SystemHealth alert publish for Tier-0 flood breaker throttling failed"
            );
        }
    }

    async fn ensure_hook_cache_for_rules<'a>(
        &self,
        hook_cache: &mut Option<BatchHookCache>,
        rule_repo: &DetectionRuleRepository,
        rules: impl IntoIterator<Item = &'a DetectionRule>,
    ) {
        let pool_max_conns = self.pg_pool.options().get_max_connections();
        let rule_list: Vec<&DetectionRule> = rules.into_iter().collect();
        if let Some(cache) = hook_cache.as_mut() {
            let missing: Vec<Uuid> = {
                let mut set = BTreeSet::new();
                for r in &rule_list {
                    if r.case_visibility != "public" && !cache.case_groups_by_rule.contains_key(&r.id)
                    {
                        set.insert(r.id);
                    }
                }
                set.into_iter().collect()
            };
            if !missing.is_empty() {
                let concurrency = resolve_alert_hook_concurrency(pool_max_conns);
                let alert_hook_sem = &self.alert_hook_sem;
                let fetched: Vec<Option<(Uuid, Option<Vec<Uuid>>)>> = stream::iter(missing)
                    .map(|rid| async move {
                        let _permit = alert_hook_sem.acquire().await.ok();
                        match rule_repo.get_case_groups(rid).await {
                            Ok(groups) => {
                                let ids = if groups.is_empty() {
                                    None
                                } else {
                                    Some(groups.into_iter().map(|g| g.id).collect())
                                };
                                Some((rid, ids))
                            }
                            Err(err) => {
                                tracing::warn!(
                                    rule_id = %rid,
                                    error = %err,
                                    "Failed to fetch rule case groups for batch hook cache; will fall back to live lookup"
                                );
                                None
                            }
                        }
                    })
                    .buffer_unordered(concurrency)
                    .collect()
                    .await;
                cache.case_groups_by_rule.extend(fetched.into_iter().flatten());
            }
        } else {
            *hook_cache = Some(
                BatchHookCache::preload(
                    self.webhook_service.as_ref(),
                    rule_repo,
                    pool_max_conns,
                    &self.alert_hook_sem,
                    rule_list,
                )
                .await,
            );
        }
    }

    /// Commit a suppression-collision-free wave of Tier-0 signals (`nano/spool` Wave 2 #2):
    /// - Phase 1a: Batches fresh `AlertReady` items of the same `(tenant, expected_gen)` into ONE
    ///   atomic PostgreSQL transaction (`TIER0_TX_ALERT_BATCH_SIZE`), falling back cleanly to
    ///   per-signal `apply_plan_with_options` on `DuplicateAlert` recovery or non-GDPR/non-pool DB
    ///   errors (100% preserving `P0-09`, `P1-05`, `NEW-P1-04`, and `NEW-P1-06`).
    /// - Phase 1b: Batches `LiveMatchReady` + `WindowDeduped` items of the same
    ///   `(tenant, expected_gen)` into ONE PostgreSQL transaction (`TIER0_TX_NON_ALERT_BATCH_SIZE`).
    /// - Phase 2: Dispatches idempotent post-alert case grouping & webhook hooks concurrently across
    ///   entity-ordered lanes (`buffer_unordered`, bounded `1..=16`) reusing `hook_cache`.
    ///
    /// Returns per-item `(ApplyPlanOutcome, Option<(String, i64)>)` aligned 1:1 with `wave` order.
    #[allow(clippy::too_many_arguments)]
    async fn flush_tier0_wave(
        &self,
        wave: Vec<StagedTier0WaveItem>,
        rule_repo: &DetectionRuleRepository,
        alert_repo: &AlertRepository,
        pending_findings: &mut HashMap<Option<String>, Vec<Value>>,
        review_rows: &mut Vec<(DetectionRule, Vec<Value>)>,
        report: &mut NanoSignalDrainReport,
        stats_batch: &mut CoalescedRuleStats,
        gdpr_cache: &mut GdprBatchCache,
        hook_cache: &mut Option<BatchHookCache>,
    ) -> Vec<(ApplyPlanOutcome, Option<(String, i64)>)> {
        if wave.is_empty() {
            return Vec::new();
        }
        self.ensure_durable_delivery_tables().await;
        let today = Utc::now().date_naive();
        let n = wave.len();
        let mut outcomes: Vec<Option<ApplyPlanOutcome>> = vec![None; n];
        let mut claims: Vec<Option<(String, i64)>> = vec![None; n];

        let mut alert_indices: Vec<usize> = Vec::new();
        let mut non_alert_indices: Vec<usize> = Vec::new();
        let mut items: Vec<Option<StagedTier0WaveItem>> = Vec::with_capacity(n);

        // P1-05 / NEW-P1-06 / NAN-6181: one query for every Live signal of the wave. A hit is
        // rare (the rule was demoted between two attempts at the same signal).
        let existing_alerts = {
            let keys: BTreeSet<(Uuid, &str)> = wave
                .iter()
                .filter_map(|it| Some((it.rule.id, it.demotion_check.as_ref()?.alert_hash.as_str())))
                .collect();
            match lookup_existing_alerts(&self.pg_pool, &keys).await {
                Ok(found) => found,
                Err(err) => {
                    tracing::warn!(
                        count = n,
                        error = %err,
                        "Transient PG error checking existing alerts for live rules; holding signals"
                    );
                    return (0..n).map(|_| (ApplyPlanOutcome::TransientPgError, None)).collect();
                }
            }
        };

        for (idx, mut item) in wave.into_iter().enumerate() {
            if let Some(check) = item.demotion_check.take() {
                let existing = existing_alerts.get(&(item.rule.id, check.alert_hash)).filter(|alert| {
                    alert_matches_signal_for_live_demotion_recovery(alert, &check.signal.matched_event)
                });
                if let Some(alert) = existing {
                    let plan = self
                        .evaluator
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .evaluate_tier0_signal_for_existing_alert_recovery(
                            &item.rule,
                            &check.signal,
                            check.global_weight,
                            check.now,
                        );
                    self.ensure_hook_cache_for_rules(hook_cache, rule_repo, std::iter::once(&item.rule))
                        .await;
                    let outcome = self
                        .recover_existing_alert_obligations(
                            &item.rule,
                            alert,
                            plan,
                            rule_repo,
                            &mut report.pg_deduped,
                            item.gdpr_gen.map(|g| (item.tenant_norm.as_str(), g)),
                            hook_cache.as_ref(),
                        )
                        .await;
                    if matches!(outcome, ApplyPlanOutcome::TransientPgError) {
                        gdpr_cache.invalidate();
                    }
                    // Finished as the alert: the live suppression slot stays free.
                    outcomes[idx] = Some(outcome);
                    items.push(None);
                    continue;
                }
            }
            claims[idx] = item.pending_claim.take();
            match item.plan.outcome {
                NanoSignalOutcome::RuleMissing => {
                    report.rule_missing += 1;
                    outcomes[idx] = Some(ApplyPlanOutcome::Committed);
                    items.push(None);
                }
                NanoSignalOutcome::ModeSkipped => {
                    report.mode_skipped += 1;
                    outcomes[idx] = Some(ApplyPlanOutcome::Committed);
                    items.push(None);
                }
                NanoSignalOutcome::AlertReady => {
                    alert_indices.push(idx);
                    items.push(Some(item));
                }
                NanoSignalOutcome::LiveMatchReady | NanoSignalOutcome::WindowDeduped => {
                    non_alert_indices.push(idx);
                    items.push(Some(item));
                }
            }
        }

        // Phase 1a: Batch-commit `AlertReady` items grouped by `(tenant_norm, gdpr_gen)`.
        // Pending post-commit hooks are collected for concurrent Phase 2 dispatch.
        struct PendingTier0Hook {
            idx: usize,
            rule: DetectionRule,
            alert: Alert,
            is_fresh: bool,
        }
        let mut pending_hooks: Vec<PendingTier0Hook> = Vec::new();
        let mut fallback_alert_indices: Vec<usize> = Vec::new();
        let mut pool_io_aborted = false;

        if !alert_indices.is_empty() {
            let mut by_gdpr_group: BTreeMap<(String, Option<i64>), Vec<usize>> = BTreeMap::new();
            for idx in alert_indices {
                if let Some(ref it) = items[idx] {
                    by_gdpr_group
                        .entry((it.tenant_norm.clone(), it.gdpr_gen))
                        .or_default()
                        .push(idx);
                }
            }

            'alert_groups: for ((tenant_norm, expected_gen_opt), group_indices) in by_gdpr_group {
                for chunk_indices in group_indices.chunks(TIER0_TX_ALERT_BATCH_SIZE) {
                    // Split out intra-chunk duplicate `(rule_id, event_hash)` so the multi-row
                    // INSERT has distinct dedup keys; duplicates run the exact crash-recovery path.
                    let mut seen_dedup: HashSet<(Uuid, String)> =
                        HashSet::with_capacity(chunk_indices.len());
                    let mut tx_indices: Vec<usize> = Vec::with_capacity(chunk_indices.len());
                    let mut prepared_rows: Vec<PreparedAlertRow> =
                        Vec::with_capacity(chunk_indices.len());
                    for &idx in chunk_indices {
                        let it = items[idx].as_ref().unwrap();
                        let match_count_i64 =
                            i64::try_from(it.plan.match_count.max(1)).unwrap_or(i64::MAX);
                        let prep = PreparedAlertRow::from_plan(&it.rule, &it.plan, match_count_i64);
                        if seen_dedup.insert(prep.dedup_key()) {
                            tx_indices.push(idx);
                            prepared_rows.push(prep);
                        } else {
                            fallback_alert_indices.push(idx);
                        }
                    }
                    if tx_indices.is_empty() {
                        continue;
                    }

                    let mut tx = match self.pg_pool.begin().await {
                        Ok(tx) => tx,
                        Err(err) => {
                            tracing::warn!(
                                count = tx_indices.len(),
                                error = %err,
                                "Transient PG error starting Tier-0 batch alert tx; holding signals"
                            );
                            for idx in tx_indices {
                                outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                            }
                            if is_pool_or_io_error(&err) {
                                pool_io_aborted = true;
                                break 'alert_groups;
                            }
                            continue;
                        }
                    };

                    if let Some(expected_gen) = expected_gen_opt {
                        match nanosiem_core::gdpr::nanostore_jobs::lock_and_verify_tenant_gdpr_generation_in_tx(
                            &mut tx,
                            &tenant_norm,
                            expected_gen,
                        )
                        .await
                        {
                            Ok(true) => {}
                            Ok(false) => {
                                tracing::info!(
                                    tenant = %tenant_norm,
                                    expected_gen,
                                    count = tx_indices.len(),
                                    "Tenant GDPR erasure generation advanced before Tier-0 batch alert commit; invalidating cache and retrying"
                                );
                                gdpr_cache.invalidate();
                                for idx in tx_indices {
                                    outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                                }
                                continue;
                            }
                            Err(err) => {
                                tracing::warn!(
                                    tenant = %tenant_norm,
                                    error = %err,
                                    "Failed locking tenant GDPR generation in Tier-0 batch alert tx; holding signals"
                                );
                                for idx in tx_indices {
                                    outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                                }
                                if is_pool_or_io_error(&err) {
                                    pool_io_aborted = true;
                                    break 'alert_groups;
                                }
                                continue;
                            }
                        }
                    }

                    let created_rows = match batch_insert_alerts_in_tx(&mut tx, &prepared_rows).await
                    {
                        Ok(rows) => rows,
                        Err(err) if is_pool_or_io_error(&err) => {
                            tracing::warn!(
                                count = tx_indices.len(),
                                error = %err,
                                "Transient PG error batch-inserting Tier-0 alerts; holding signals"
                            );
                            for idx in tx_indices {
                                outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                            }
                            pool_io_aborted = true;
                            break 'alert_groups;
                        }
                        Err(_) => {
                            let _ = tx.rollback().await;
                            fallback_alert_indices.extend(tx_indices);
                            continue;
                        }
                    };

                    let mut by_key: HashMap<(Uuid, String), Alert> =
                        HashMap::with_capacity(created_rows.len());
                    for created in created_rows {
                        if let (Some(rid), Some(eh)) = (created.rule_id, created.event_hash.clone())
                        {
                            by_key.insert((rid, eh), created);
                        }
                    }

                    let mut fresh_entries: Vec<(usize, Alert)> = Vec::with_capacity(by_key.len());
                    let mut dup_indices: Vec<usize> = Vec::new();
                    for (&idx, prep) in tx_indices.iter().zip(prepared_rows.iter()) {
                        if let Some(created) = by_key.remove(&prep.dedup_key()) {
                            fresh_entries.push((idx, created));
                        } else {
                            dup_indices.push(idx);
                        }
                    }

                    if fresh_entries.is_empty() {
                        let _ = tx.rollback().await;
                        fallback_alert_indices.extend(dup_indices);
                        continue;
                    }

                    // Persist review rows, finding outbox rows, and hook obligations for all fresh
                    // alerts in ONE transaction.
                    let review_inputs: Vec<(&DetectionRule, &[Value])> = fresh_entries
                        .iter()
                        .map(|(idx, _)| {
                            let it = items[*idx].as_ref().unwrap();
                            (&it.rule, it.plan.matched_events.as_slice())
                        })
                        .collect();
                    if let Err(err) = batch_persist_review_rows_in_tx(&mut tx, &review_inputs).await
                    {
                        let _ = tx.rollback().await;
                        if is_anyhow_pool_or_io_error(&err) {
                            tracing::warn!(
                                count = fresh_entries.len(),
                                error = %err,
                                "Transient PG pool/IO error on Tier-0 batch review-row persistence; fast-failing wave"
                            );
                            for idx in tx_indices {
                                outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                            }
                            pool_io_aborted = true;
                            break 'alert_groups;
                        }
                        tracing::warn!(
                            count = fresh_entries.len(),
                            error = %err,
                            "Tier-0 batch review-row persistence failed; falling back to per-signal path"
                        );
                        fallback_alert_indices.extend(tx_indices);
                        continue;
                    }

                    let mut outbox_items: Vec<(Option<String>, Value, String, Option<Uuid>)> =
                        Vec::with_capacity(fresh_entries.len());
                    let mut hook_pairs: Vec<(Uuid, Uuid)> = Vec::with_capacity(fresh_entries.len());
                    for (idx, created) in &fresh_entries {
                        let it = items[*idx].as_ref().unwrap();
                        hook_pairs.push((created.id, it.rule.id));
                        if let Some(mut finding) = it.plan.finding_2004.clone() {
                            stamp_alert_uid_on_finding(&mut finding, created.id);
                            let dedup_key = format!("alert:{}", created.id);
                            outbox_items.push((
                                it.plan.tenant_id.clone(),
                                finding,
                                dedup_key,
                                Some(created.id),
                            ));
                        }
                    }

                    let finding_inserted =
                        match batch_persist_findings_outbox_in_tx(&mut tx, &outbox_items).await {
                            Ok(inserted) => inserted,
                            Err(err) => {
                                let _ = tx.rollback().await;
                                if is_anyhow_pool_or_io_error(&err) {
                                    tracing::warn!(
                                        count = fresh_entries.len(),
                                        error = %err,
                                        "Transient PG pool/IO error on Tier-0 batch finding-outbox persistence; fast-failing wave"
                                    );
                                    for idx in tx_indices {
                                        outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                                    }
                                    pool_io_aborted = true;
                                    break 'alert_groups;
                                }
                                tracing::warn!(
                                    count = fresh_entries.len(),
                                    error = %err,
                                    "Tier-0 batch finding-outbox persistence failed; falling back to per-signal path"
                                );
                                fallback_alert_indices.extend(tx_indices);
                                continue;
                            }
                        };

                    if let Err(err) =
                        batch_record_alert_hook_obligations_in_tx(&mut tx, &hook_pairs).await
                    {
                        let _ = tx.rollback().await;
                        if is_anyhow_pool_or_io_error(&err) {
                            tracing::warn!(
                                count = fresh_entries.len(),
                                error = %err,
                                "Transient PG pool/IO error on Tier-0 batch alert-hook outbox persistence; fast-failing wave"
                            );
                            for idx in tx_indices {
                                outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                            }
                            pool_io_aborted = true;
                            break 'alert_groups;
                        }
                        tracing::warn!(
                            count = fresh_entries.len(),
                            error = %err,
                            "Tier-0 batch alert-hook outbox persistence failed; falling back to per-signal path"
                        );
                        fallback_alert_indices.extend(tx_indices);
                        continue;
                    }

                    if let Err(err) = tx.commit().await {
                        tracing::warn!(
                            count = fresh_entries.len(),
                            error = %err,
                            "Transient PG error committing Tier-0 batch alert tx; holding signals"
                        );
                        for idx in tx_indices {
                            outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                        }
                        if is_pool_or_io_error(&err) {
                            pool_io_aborted = true;
                            break 'alert_groups;
                        }
                        continue;
                    }

                    if finding_inserted {
                        self.findings_outbox_maybe_rows
                            .store(true, Ordering::Release);
                    }
                    let mut fusion_batch: Vec<nanosiem_core::fusion::FusionInboxInsert> =
                        Vec::with_capacity(fresh_entries.len());
                    for (idx, created) in fresh_entries {
                        let it = items[idx].take().unwrap();
                        let match_count_i64 =
                            i64::try_from(it.plan.match_count.max(1)).unwrap_or(i64::MAX);
                        report.alerts_created += 1;
                        stats_batch.record_alerting(it.rule.id, today, match_count_i64, 1);
                        if let Some(entry) = build_fusion_inbox_entry_from_nano_plan(
                            &it.rule,
                            &it.plan,
                            rule_repo,
                            hook_cache.as_ref(),
                            "nanostore_tier0",
                            Some(created.id),
                        )
                        .await
                        {
                            fusion_batch.push(entry);
                        }
                        pending_hooks.push(PendingTier0Hook {
                            idx,
                            rule: it.rule,
                            alert: created,
                            is_fresh: true,
                        });
                    }
                    if !fusion_batch.is_empty() {
                        if let Err(err) = nanosiem_core::fusion::EntityFusionRepository::new(
                            self.pg_pool.clone(),
                        )
                        .enqueue_inbox_batch(&fusion_batch)
                        .await
                        {
                            tracing::debug!(
                                count = fusion_batch.len(),
                                error = %format!("{err:#}"),
                                "Best-effort Tier-0 alert fan-out to entity_fusion_inbox failed"
                            );
                        }
                    }
                    // Duplicate alerts (ON CONFLICT DO NOTHING) run exact crash-recovery path.
                    fallback_alert_indices.extend(dup_indices);
                }
            }
        }

        // Phase 1b: Batch-commit `LiveMatchReady` + `WindowDeduped` items grouped by `(tenant, gen)`.
        let mut fallback_non_alert_indices: Vec<usize> = Vec::new();
        if !pool_io_aborted && !non_alert_indices.is_empty() {
            let mut by_gdpr_group: BTreeMap<(String, Option<i64>), Vec<usize>> = BTreeMap::new();
            for idx in non_alert_indices {
                if let Some(ref it) = items[idx] {
                    by_gdpr_group
                        .entry((it.tenant_norm.clone(), it.gdpr_gen))
                        .or_default()
                        .push(idx);
                }
            }

            'non_alert_groups: for ((tenant_norm, expected_gen_opt), group_indices) in by_gdpr_group
            {
                for chunk_indices in group_indices.chunks(TIER0_TX_NON_ALERT_BATCH_SIZE) {
                    let mut tx = match self.pg_pool.begin().await {
                        Ok(tx) => tx,
                        Err(err) => {
                            tracing::warn!(
                                count = chunk_indices.len(),
                                error = %err,
                                "Transient PG error starting Tier-0 batch live/dedup tx; holding signals"
                            );
                            for &idx in chunk_indices {
                                outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                            }
                            if is_pool_or_io_error(&err) {
                                pool_io_aborted = true;
                                break 'non_alert_groups;
                            }
                            continue;
                        }
                    };

                    if let Some(expected_gen) = expected_gen_opt {
                        match nanosiem_core::gdpr::nanostore_jobs::lock_and_verify_tenant_gdpr_generation_in_tx(
                            &mut tx,
                            &tenant_norm,
                            expected_gen,
                        )
                        .await
                        {
                            Ok(true) => {}
                            Ok(false) => {
                                tracing::info!(
                                    tenant = %tenant_norm,
                                    expected_gen,
                                    count = chunk_indices.len(),
                                    "Tenant GDPR erasure generation advanced before Tier-0 batch live/dedup commit; invalidating cache and retrying"
                                );
                                gdpr_cache.invalidate();
                                for &idx in chunk_indices {
                                    outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                                }
                                continue;
                            }
                            Err(err) => {
                                tracing::warn!(
                                    tenant = %tenant_norm,
                                    error = %err,
                                    "Failed locking tenant GDPR generation in Tier-0 batch live/dedup tx; holding signals"
                                );
                                for &idx in chunk_indices {
                                    outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                                }
                                if is_pool_or_io_error(&err) {
                                    pool_io_aborted = true;
                                    break 'non_alert_groups;
                                }
                                continue;
                            }
                        }
                    }

                    let review_inputs: Vec<(&DetectionRule, &[Value])> = chunk_indices
                        .iter()
                        .map(|&idx| {
                            let it = items[idx].as_ref().unwrap();
                            (&it.rule, it.plan.matched_events.as_slice())
                        })
                        .collect();
                    if let Err(err) = batch_persist_review_rows_in_tx(&mut tx, &review_inputs).await
                    {
                        let _ = tx.rollback().await;
                        if is_anyhow_pool_or_io_error(&err) {
                            tracing::warn!(
                                count = chunk_indices.len(),
                                error = %err,
                                "Transient PG pool/IO error on Tier-0 batch live/dedup review-row persistence; fast-failing wave"
                            );
                            for &idx in chunk_indices {
                                outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                            }
                            pool_io_aborted = true;
                            break 'non_alert_groups;
                        }
                        tracing::warn!(
                            count = chunk_indices.len(),
                            error = %err,
                            "Tier-0 batch live/dedup review-row persistence failed; falling back to per-signal path"
                        );
                        fallback_non_alert_indices.extend_from_slice(chunk_indices);
                        continue;
                    }

                    let mut outbox_items: Vec<(Option<String>, Value, String, Option<Uuid>)> =
                        Vec::new();
                    for &idx in chunk_indices {
                        let it = items[idx].as_ref().unwrap();
                        if matches!(it.plan.outcome, NanoSignalOutcome::LiveMatchReady) {
                            if let Some(mut finding) = it.plan.finding_2004.clone() {
                                let dedup_key = live_finding_dedup_key(
                                    Some(it.signal_identity.as_str()),
                                    it.rule.id,
                                    it.plan.dedup_hash.as_deref(),
                                );
                                stamp_finding_uid_str(&mut finding, &dedup_key);
                                outbox_items.push((
                                    it.plan.tenant_id.clone(),
                                    finding,
                                    dedup_key,
                                    None,
                                ));
                            }
                        }
                    }

                    let finding_inserted =
                        match batch_persist_findings_outbox_in_tx(&mut tx, &outbox_items).await {
                            Ok(inserted) => inserted,
                            Err(err) => {
                                let _ = tx.rollback().await;
                                if is_anyhow_pool_or_io_error(&err) {
                                    tracing::warn!(
                                        count = chunk_indices.len(),
                                        error = %err,
                                        "Transient PG pool/IO error on Tier-0 batch live finding-outbox persistence; fast-failing wave"
                                    );
                                    for &idx in chunk_indices {
                                        outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                                    }
                                    pool_io_aborted = true;
                                    break 'non_alert_groups;
                                }
                                tracing::warn!(
                                    count = chunk_indices.len(),
                                    error = %err,
                                    "Tier-0 batch live finding-outbox persistence failed; falling back to per-signal path"
                                );
                                fallback_non_alert_indices.extend_from_slice(chunk_indices);
                                continue;
                            }
                        };

                    if let Err(err) = tx.commit().await {
                        tracing::warn!(
                            count = chunk_indices.len(),
                            error = %err,
                            "Transient PG error committing Tier-0 batch live/dedup tx; holding signals"
                        );
                        for &idx in chunk_indices {
                            outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                        }
                        if is_pool_or_io_error(&err) {
                            pool_io_aborted = true;
                            break 'non_alert_groups;
                        }
                        continue;
                    }

                    if finding_inserted {
                        self.findings_outbox_maybe_rows
                            .store(true, Ordering::Release);
                    }
                    let mut live_fusion_batch: Vec<nanosiem_core::fusion::FusionInboxInsert> =
                        Vec::new();
                    for &idx in chunk_indices {
                        let it = items[idx].take().unwrap();
                        let match_count_i64 =
                            i64::try_from(it.plan.match_count.max(1)).unwrap_or(i64::MAX);
                        match it.plan.outcome {
                            NanoSignalOutcome::LiveMatchReady => {
                                report.live_matches_recorded += 1;
                                stats_batch.record_live(it.rule.id, today, match_count_i64);
                                if let Some(entry) = build_fusion_inbox_entry_from_nano_plan(
                                    &it.rule,
                                    &it.plan,
                                    rule_repo,
                                    hook_cache.as_ref(),
                                    "nanostore_tier0",
                                    None,
                                )
                                .await
                                {
                                    live_fusion_batch.push(entry);
                                }
                            }
                            NanoSignalOutcome::WindowDeduped => {
                                report.window_deduped += 1;
                                match it.rule.mode {
                                    RuleMode::Alerting => {
                                        stats_batch.record_alerting(
                                            it.rule.id,
                                            today,
                                            match_count_i64,
                                            0,
                                        );
                                    }
                                    RuleMode::Live => {
                                        stats_batch.record_live(
                                            it.rule.id,
                                            today,
                                            match_count_i64,
                                        );
                                    }
                                    RuleMode::Staging | RuleMode::Paused => {}
                                }
                            }
                            _ => {}
                        }
                        outcomes[idx] = Some(ApplyPlanOutcome::Committed);
                    }
                    if !live_fusion_batch.is_empty() {
                        if let Err(err) = nanosiem_core::fusion::EntityFusionRepository::new(
                            self.pg_pool.clone(),
                        )
                        .enqueue_inbox_batch(&live_fusion_batch)
                        .await
                        {
                            tracing::debug!(
                                count = live_fusion_batch.len(),
                                error = %format!("{err:#}"),
                                "Best-effort Tier-0 live fan-out to entity_fusion_inbox failed"
                            );
                        }
                    }
                }
            }
        }

        // Phase 2: Concurrently dispatch idempotent post-alert hooks for freshly committed alerts
        // across connected-component entity lanes using the shared PG-pool semaphore & cache!
        if !pool_io_aborted && !pending_hooks.is_empty() {
            self.ensure_hook_cache_for_rules(
                hook_cache,
                rule_repo,
                pending_hooks.iter().map(|h| &h.rule),
            )
            .await;
            let cache_ref = hook_cache.as_ref();
            let concurrency =
                resolve_alert_hook_concurrency(self.pg_pool.options().get_max_connections());
            let lanes = partition_into_connected_lanes(pending_hooks, |h| {
                alert_grouping_keys(&h.rule, &h.alert)
            });
            let lane_results: Vec<Vec<(usize, ApplyPlanOutcome)>> = stream::iter(lanes)
                .map(|lane| async move {
                    let _permit = self.alert_hook_sem.acquire().await.ok();
                    let mut out = Vec::with_capacity(lane.len());
                    for h in lane {
                        let outcome = match self
                            .dispatch_pending_alert_hooks_idempotent_with_cache(
                                &h.rule,
                                rule_repo,
                                &h.alert,
                                h.is_fresh,
                                cache_ref,
                            )
                            .await
                        {
                            Ok(()) => ApplyPlanOutcome::Committed,
                            Err(err) => {
                                tracing::warn!(
                                    rule_id = %h.rule.id,
                                    alert_id = %h.alert.id,
                                    error = %err,
                                    "Transient error dispatching Tier-0 alert hooks after batch commit; holding signal for idempotent DuplicateAlert hook recovery"
                                );
                                ApplyPlanOutcome::TransientPgError
                            }
                        };
                        out.push((h.idx, outcome));
                    }
                    out
                })
                .buffer_unordered(concurrency)
                .collect()
                .await;

            for lane_out in lane_results {
                for (idx, outcome) in lane_out {
                    outcomes[idx] = Some(outcome);
                }
            }
        }

        // Fallback items (`DuplicateAlert` crash-recovery or single-row DB error isolation):
        // preserve original index order, reuse `stats_batch` & `hook_cache`, and abort remaining
        // fallback items immediately on PG pool/IO outage (`Wave 2 P1 #9`).
        let mut fallback_all = fallback_alert_indices;
        fallback_all.extend(fallback_non_alert_indices);
        fallback_all.sort_unstable();
        if !pool_io_aborted && !fallback_all.is_empty() {
            let fallback_rules: Vec<&DetectionRule> = fallback_all
                .iter()
                .filter_map(|&idx| items[idx].as_ref().map(|it| &it.rule))
                .collect();
            self.ensure_hook_cache_for_rules(hook_cache, rule_repo, fallback_rules)
                .await;
            let cache_ref = hook_cache.as_ref();
            for idx in fallback_all {
                if pool_io_aborted {
                    outcomes[idx] = Some(ApplyPlanOutcome::TransientPgError);
                    continue;
                }
                let Some(it) = items[idx].take() else {
                    continue;
                };
                let outcome = self
                    .apply_plan_with_options(
                        &it.rule,
                        it.plan,
                        rule_repo,
                        alert_repo,
                        pending_findings,
                        review_rows,
                        &mut report.alerts_created,
                        &mut report.live_matches_recorded,
                        &mut report.window_deduped,
                        &mut report.pg_deduped,
                        &mut report.mode_skipped,
                        &mut report.rule_missing,
                        ApplyPlanDeliveryOptions {
                            durable_outbox_before_commit: true,
                            strict_durable_live_outbox: true,
                            signal_identity: Some(it.signal_identity.as_str()),
                            gdpr_tenant_and_expected_gen: it
                                .gdpr_gen
                                .map(|g| (it.tenant_norm.as_str(), g)),
                        },
                        Some(stats_batch),
                        cache_ref,
                        &mut pool_io_aborted,
                    )
                    .await;
                if matches!(outcome, ApplyPlanOutcome::TransientPgError) {
                    gdpr_cache.invalidate();
                }
                outcomes[idx] = Some(outcome);
            }
        }

        outcomes
            .into_iter()
            .zip(claims)
            .map(|(o, c)| (o.unwrap_or(ApplyPlanOutcome::TransientPgError), c))
            .collect()
    }

    /// Drain all pending real-time Tier-0 signals across EVERY configured `nanostore` ingest
    /// endpoint until caught up (`signals.len() < drain_batch_size`, P1-9), persist PostgreSQL
    /// alerts & matches, commit suppression + advance per-endpoint watermarks ONLY AFTER durable
    /// PostgreSQL alert persistence succeeds, and emit OCSF `1.10.0` `class_uid = 2004` findings.
    pub async fn drain_and_process_once(
        &self,
        rules: &[DetectionRule],
    ) -> Result<NanoSignalDrainReport> {
        let rules_by_id: HashMap<String, &DetectionRule> =
            rules.iter().map(|r| (r.id.to_string(), r)).collect();
        let global_weight = self.tick_risk_weight().await;
        let now = Utc::now();

        let mut report = NanoSignalDrainReport::default();
        let mut pending_findings: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        let mut review_rows: Vec<(DetectionRule, Vec<Value>)> = Vec::new();
        let mut on_demand_rules: HashMap<String, Option<DetectionRule>> = HashMap::new();
        let mut stats_batch = CoalescedRuleStats::default();
        let mut gdpr_cache = GdprBatchCache::default();
        let mut hook_cache: Option<BatchHookCache> = None;
        let rule_repo = DetectionRuleRepository::new(self.pg_pool.clone());
        let alert_repo = AlertRepository::new(self.pg_pool.clone());

        let mut any_endpoint_ok = false;
        let mut last_endpoint_err: Option<anyhow::Error> = None;
        let now_ms = now.timestamp_millis();
        let mut throttled_rules_set: BTreeSet<String> = BTreeSet::new();

        // Step 1 (Multi-VM HPA): Drain durable PostgreSQL `nanostore_tier0_signals` queue using
        // lease-based claiming (`FOR UPDATE SKIP LOCKED`) so autoscaled pods never drop alerts on
        // scale-up/scale-down and `nanosiem-jobs` failovers never lose signals mid-batch.
        // Include `'draining'` nodes in `pg_node_urls` so a pod entering SIGTERM drain is NEVER
        // double-polled over HTTP while finishing its final PG signal flush.
        let mut pg_nodes = self.tick_pg_nodes(false).await;
        let mut pg_nodes_checked = false;
        // Always drain `nanostore_tier0_signals` even if all nodes momentarily transitioned to
        // `stopped` so final shutdown-flushed signals are never stranded!
        for _page_idx in 0..MAX_DRAIN_PAGES_PER_TICK {
            let claimed = match nanosiem_core::nanostore_control_plane::claim_pg_tier0_signals(
                &self.pg_pool,
                self.config.drain_batch_size as i64,
                60,
            )
            .await
            {
                Ok(rows) => {
                    if pg_nodes.any || !rows.is_empty() {
                        any_endpoint_ok = true;
                    }
                    rows
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "Failed claiming Tier-0 signals from PostgreSQL queue"
                    );
                    last_endpoint_err = Some(anyhow!("claim nanostore_tier0_signals: {err}"));
                    break;
                }
            };
            if claimed.is_empty() {
                break;
            }
            let claimed_len = claimed.len();
            let mut acked_ids: Vec<i64> = Vec::with_capacity(claimed_len);
            let mut release_failed_ids: Vec<i64> = Vec::new();
            let mut release_untouched_ids: Vec<i64> = Vec::new();
            let mut aborted_pg = false;

            // Batch-preload any rules referenced by this page that are absent from `rules_by_id`
            // or `on_demand_rules` in ONE PG query instead of N serial `find_by_id` round-trips.
            let missing_pg_rule_uuids: Vec<Uuid> = {
                let mut set = BTreeSet::new();
                for item in &claimed {
                    if item.is_gap_marker {
                        continue;
                    }
                    if let Some(uid_str) = item.payload_json.get("rule_uid").and_then(Value::as_str)
                    {
                        if !rules_by_id.contains_key(uid_str)
                            && !on_demand_rules.contains_key(uid_str)
                        {
                            if let Ok(uid) = Uuid::parse_str(uid_str) {
                                set.insert(uid);
                            }
                        }
                    }
                }
                set.into_iter().collect()
            };
            if !missing_pg_rule_uuids.is_empty() {
                if let Ok(loaded) = batch_preload_rules(&self.pg_pool, &missing_pg_rule_uuids).await
                {
                    for uid in missing_pg_rule_uuids {
                        on_demand_rules.insert(uid.to_string(), loaded.get(&uid).cloned());
                    }
                }
            }

            let mut pg_wave_row_ids: Vec<i64> = Vec::new();
            let mut pg_wave_items: Vec<StagedTier0WaveItem> = Vec::new();
            let mut pg_wave_cooldown_keys: HashSet<String> = HashSet::new();

            macro_rules! flush_pg_wave {
                () => {
                    if !pg_wave_items.is_empty() {
                        let wave_rows = std::mem::take(&mut pg_wave_row_ids);
                        let wave_batch = std::mem::take(&mut pg_wave_items);
                        pg_wave_cooldown_keys.clear();
                        let results = self
                            .flush_tier0_wave(
                                wave_batch,
                                &rule_repo,
                                &alert_repo,
                                &mut pending_findings,
                                &mut review_rows,
                                &mut report,
                                &mut stats_batch,
                                &mut gdpr_cache,
                                &mut hook_cache,
                            )
                            .await;
                        let mut claims_to_commit: Vec<(String, i64)> = Vec::new();
                        for (rid, (outcome, claim)) in wave_rows.into_iter().zip(results) {
                            match outcome {
                                ApplyPlanOutcome::Committed => {
                                    if let Some(c) = claim {
                                        claims_to_commit.push(c);
                                    }
                                    acked_ids.push(rid);
                                }
                                ApplyPlanOutcome::TransientPgError => {
                                    report.pg_transient_errors += 1;
                                    aborted_pg = true;
                                    release_failed_ids.push(rid);
                                }
                            }
                        }
                        if !claims_to_commit.is_empty() {
                            let mut eval =
                                self.evaluator.lock().unwrap_or_else(|e| e.into_inner());
                            for c in claims_to_commit {
                                eval.commit_suppression(c);
                            }
                        }
                    }
                };
            }

            for item in claimed {
                let row_id = item.id;
                let node_id = item.node_id;
                if aborted_pg {
                    release_untouched_ids.push(row_id);
                    continue;
                }
                if item.is_gap_marker {
                    flush_pg_wave!();
                    if aborted_pg {
                        release_untouched_ids.push(row_id);
                        continue;
                    }
                    let reason = item
                        .payload_json
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("tier0_pg_gap_marker");
                    // When `occurred_at_ms == 0` (boot / pre-first-flush loss), anchor the
                    // conservative 15-minute fallback at marker `created_at_ms` (not consume time!)
                    // so delayed consumption never shortens the catch-up window.
                    let raw_occurred_ms = item
                        .payload_json
                        .get("occurred_at_ms")
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                    let occurred_ms = if raw_occurred_ms > 0 {
                        raw_occurred_ms
                    } else if item.created_at_ms > 0 {
                        item.created_at_ms
                            .saturating_sub(DEFAULT_TIER0_GAP_FALLBACK_MS)
                            .max(1)
                    } else {
                        0
                    };
                    let gap_start_ms = estimate_tier0_gap_start_ms(occurred_ms, now_ms);
                    // P1-06: Atomically transfer the gap marker into `nanostore_tier0_reconcile_gaps`
                    // AND delete the source queue row in ONE PG transaction so a PG failure never
                    // acknowledges and drops a gap marker!
                    match self
                        .transfer_pg_tier0_gap_marker_atomic(row_id, gap_start_ms, reason)
                        .await
                    {
                        Ok(()) => {
                            report.tier0_gap_detected = true;
                            report.tier0_gap_start_ms = Some(
                                report
                                    .tier0_gap_start_ms
                                    .map_or(gap_start_ms, |prev| prev.min(gap_start_ms)),
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                row_id,
                                node_id = %node_id,
                                gap_start_ms,
                                reason,
                                error = %err,
                                "Failed atomically persisting Tier-0 PG gap marker; releasing claim for retry"
                            );
                            report.pg_transient_errors += 1;
                            aborted_pg = true;
                            release_failed_ids.push(row_id);
                        }
                    }
                    continue;
                }
                if item.attempts
                    > nanosiem_core::nanostore_control_plane::MAX_PG_TIER0_SIGNAL_ATTEMPTS
                {
                    flush_pg_wave!();
                    if aborted_pg {
                        release_untouched_ids.push(row_id);
                        continue;
                    }
                    tracing::error!(
                        row_id,
                        node_id = %node_id,
                        attempts = item.attempts,
                        "Dead-lettering Tier-0 signal after max retries to prevent queue poison-pill stall; recording Tier-1 catch-up gap"
                    );
                    let gap_start_ms = estimate_tier0_gap_start_ms(item.created_at_ms, now_ms);
                    match self
                        .transfer_pg_tier0_gap_marker_atomic(
                            row_id,
                            gap_start_ms,
                            "tier0_pg_signal_poison_pill_dead_letter",
                        )
                        .await
                    {
                        Ok(()) => {
                            report.tier0_gap_detected = true;
                            report.tier0_gap_start_ms = Some(
                                report
                                    .tier0_gap_start_ms
                                    .map_or(gap_start_ms, |prev| prev.min(gap_start_ms)),
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                row_id,
                                node_id = %node_id,
                                error = %err,
                                "Failed atomically recording poison-pill catch-up gap; releasing claim for retry"
                            );
                            report.pg_transient_errors += 1;
                            aborted_pg = true;
                            release_failed_ids.push(row_id);
                        }
                    }
                    continue;
                }
                let mut sig: Tier0SignalRecord = match serde_json::from_value(item.payload_json) {
                    Ok(s) => s,
                    Err(err) => {
                        flush_pg_wave!();
                        if aborted_pg {
                            release_untouched_ids.push(row_id);
                            continue;
                        }
                        tracing::error!(
                            row_id,
                            node_id = %node_id,
                            error = %err,
                            "Malformed Tier-0 signal payload in PostgreSQL queue; recording Tier-1 catch-up gap before removing row"
                        );
                        // NEW-P1-05 / P1-06: NEVER silently drop a corrupt signal row without
                        // atomically persisting a reconciliation gap first so detections cannot vanish!
                        let gap_start_ms = estimate_tier0_gap_start_ms(item.created_at_ms, now_ms);
                        match self
                            .transfer_pg_tier0_gap_marker_atomic(
                                row_id,
                                gap_start_ms,
                                "tier0_pg_signal_malformed_payload",
                            )
                            .await
                        {
                            Ok(()) => {
                                report.tier0_gap_detected = true;
                                report.tier0_gap_start_ms = Some(
                                    report
                                        .tier0_gap_start_ms
                                        .map_or(gap_start_ms, |prev| prev.min(gap_start_ms)),
                                );
                            }
                            Err(gap_err) => {
                                tracing::warn!(
                                    row_id,
                                    node_id = %node_id,
                                    error = %gap_err,
                                    "Failed recording catch-up gap for malformed Tier-0 signal; deferring row removal"
                                );
                                report.pg_transient_errors += 1;
                                aborted_pg = true;
                                release_failed_ids.push(row_id);
                            }
                        }
                        continue;
                    }
                };
                report.signals_drained += 1;
                if sig.is_throttle_warning() {
                    flush_pg_wave!();
                    if aborted_pg {
                        release_untouched_ids.push(row_id);
                        continue;
                    }
                    if let Some(tr) = sig
                        .matched_event
                        .get("throttled_rule_id")
                        .and_then(Value::as_str)
                    {
                        throttled_rules_set.insert(format!("{}:{tr}", sig.tenant_id));
                    }
                    report.throttled_events += 1;
                    let sig_ts = if sig.event_time_ms > 0 {
                        sig.event_time_ms
                    } else if item.created_at_ms > 0 {
                        item.created_at_ms
                    } else {
                        0
                    };
                    let gap_start_ms = estimate_tier0_gap_start_ms(sig_ts, now_ms);
                    match self
                        .transfer_pg_tier0_gap_marker_atomic(
                            row_id,
                            gap_start_ms,
                            "tier0_flood_breaker_throttled",
                        )
                        .await
                    {
                        Ok(()) => {
                            report.tier0_gap_detected = true;
                            report.tier0_gap_start_ms = Some(
                                report
                                    .tier0_gap_start_ms
                                    .map_or(gap_start_ms, |prev| prev.min(gap_start_ms)),
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                row_id,
                                node_id = %node_id,
                                error = %err,
                                "Failed atomically recording flood-breaker gap; releasing claim for retry"
                            );
                            report.pg_transient_errors += 1;
                            aborted_pg = true;
                            release_failed_ids.push(row_id);
                        }
                    }
                    continue;
                }
                // P0-09 Part C: Fence against concurrent tenant GDPR erasures before rule
                // evaluation / alert materialization using the batch-cached GDPR snapshot.
                let sig_gdpr_gen = match self
                    .scrub_or_fence_tier0_signal_cached(&mut sig, &mut gdpr_cache, true)
                    .await
                {
                    Ok(Some(gen)) => Some(gen),
                    Ok(None) => {
                        // Signal matched a `drop_matching_rows` GDPR erasure rule; ack without
                        // materializing alert evidence, review row, or finding 2004!
                        acked_ids.push(row_id);
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(
                            row_id,
                            node_id = %node_id,
                            error = %err,
                            "Tier-0 GDPR generation fence check failed transiently; releasing claim for retry"
                        );
                        report.pg_transient_errors += 1;
                        aborted_pg = true;
                        release_failed_ids.push(row_id);
                        continue;
                    }
                };
                let rule: &DetectionRule =
                    if let Some(cached) = rules_by_id.get(&sig.rule_uid).copied() {
                        cached
                    } else {
                        if !on_demand_rules.contains_key(&sig.rule_uid) {
                            // P1-05: Keep archived rules in `on_demand_rules` so a signal retry
                            // after a rule was archived/disabled can still check for an existing
                            // alert and complete durable review/finding/hook recovery!
                            let fetched = match Uuid::parse_str(&sig.rule_uid) {
                                Ok(uid) => match rule_repo.find_by_id(uid).await {
                                    Ok(r) => Some(r),
                                    Err(DetectionRuleRepositoryError::NotFound(_)) => None,
                                    Err(err) => {
                                        tracing::warn!(
                                            rule_uid = %sig.rule_uid,
                                            error = %err,
                                            "Tier-0 PG queue rule lookup failed; releasing claim for retry"
                                        );
                                        report.pg_transient_errors += 1;
                                        aborted_pg = true;
                                        release_failed_ids.push(row_id);
                                        continue;
                                    }
                                },
                                Err(_) => None,
                            };
                            on_demand_rules.insert(sig.rule_uid.clone(), fetched);
                        }
                        match on_demand_rules.get(&sig.rule_uid).and_then(|o| o.as_ref()) {
                            Some(fresh) => fresh,
                            None => {
                                report.rule_missing += 1;
                                acked_ids.push(row_id);
                                continue;
                            }
                        }
                    };

                // Stable deterministic signal identity for idempotent durable finding outbox
                // persistence in both Alerting and Live modes (P1-05).
                let pg_signal_identity = if item.ring_seq > 0 {
                    format!("pg:{}:{}:{}:{}", node_id, item.boot_id, item.ring_seq, rule.id)
                } else {
                    format!("pgrow:{row_id}:{}", rule.id)
                };
                let sig_tenant_norm =
                    nanosiem_core::gdpr::nanostore_jobs::normalize_gdpr_tenant(&sig.tenant_id);

                // P1-05 / NEW-P1-06: If the rule was archived or paused/staged AFTER an alert row
                // was already inserted on an earlier attempt (a demotion to Live is checked per
                // wave, see `DemotionCheck`),
                // check for an existing durable PG alert FIRST and recover any unfinished review
                // row, linked class 2004 finding (`alert:{id}`), and case/webhook hooks under the
                // alert's identity instead of switching to a Live key!
                if (rule.archived || matches!(rule.mode, RuleMode::Staging | RuleMode::Paused))
                    && signal_tenant_in_rule_scope(rule, &sig.tenant_id)
                {
                    flush_pg_wave!();
                    if aborted_pg {
                        release_untouched_ids.push(row_id);
                        continue;
                    }
                    let recovery_plan = {
                        let mut eval = self.evaluator.lock().unwrap_or_else(|e| e.into_inner());
                        eval.evaluate_tier0_signal_for_existing_alert_recovery(
                            rule,
                            &sig,
                            global_weight,
                            now,
                        )
                    };
                    if let Some(ev_hash) = recovery_plan.dedup_hash.as_deref() {
                        match lookup_existing_alert(&self.pg_pool, rule.id, ev_hash).await {
                            Ok(Some(existing_alert)) => {
                                self.ensure_hook_cache_for_rules(
                                    &mut hook_cache,
                                    &rule_repo,
                                    std::iter::once(rule),
                                )
                                .await;
                                match self
                                    .recover_existing_alert_obligations(
                                        rule,
                                        &existing_alert,
                                        recovery_plan,
                                        &rule_repo,
                                        &mut report.pg_deduped,
                                        sig_gdpr_gen.map(|g| (sig_tenant_norm.as_str(), g)),
                                        hook_cache.as_ref(),
                                    )
                                    .await
                                {
                                    ApplyPlanOutcome::Committed => {
                                        acked_ids.push(row_id);
                                        continue;
                                    }
                                    ApplyPlanOutcome::TransientPgError => {
                                        gdpr_cache.invalidate();
                                        report.pg_transient_errors += 1;
                                        aborted_pg = true;
                                        release_failed_ids.push(row_id);
                                        continue;
                                    }
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                tracing::warn!(
                                    row_id,
                                    rule_id = %rule.id,
                                    error = %err,
                                    "Transient PG error checking existing alert for archived/disabled rule; holding signal claim"
                                );
                                report.pg_transient_errors += 1;
                                aborted_pg = true;
                                release_failed_ids.push(row_id);
                                continue;
                            }
                        }
                    }
                }

                let mut plan = {
                    let mut eval = self.evaluator.lock().unwrap_or_else(|e| e.into_inner());
                    eval.evaluate_tier0_signal_uncommitted(rule, &sig, global_weight, now)
                };
                // If this signal collides on an in-flight suppression key in the current wave,
                // flush the wave FIRST so suppression commits before we re-evaluate this signal!
                if let Some((ref key, _)) = plan.pending_suppression_claim {
                    if pg_wave_cooldown_keys.contains(key) {
                        flush_pg_wave!();
                        if aborted_pg {
                            release_untouched_ids.push(row_id);
                            continue;
                        }
                        plan = {
                            let mut eval = self.evaluator.lock().unwrap_or_else(|e| e.into_inner());
                            eval.evaluate_tier0_signal_uncommitted(rule, &sig, global_weight, now)
                        };
                    }
                }
                let pending_claim = plan.pending_suppression_claim.take();
                if matches!(
                    plan.outcome,
                    NanoSignalOutcome::AlertReady | NanoSignalOutcome::LiveMatchReady
                ) {
                    if let Some((ref key, _)) = pending_claim {
                        pg_wave_cooldown_keys.insert(key.clone());
                    }
                }
                let demotion_check = self.demotion_check(rule, sig, &plan, global_weight, now);
                pg_wave_row_ids.push(row_id);
                pg_wave_items.push(StagedTier0WaveItem {
                    rule: rule.clone(),
                    plan,
                    pending_claim,
                    signal_identity: pg_signal_identity,
                    tenant_norm: sig_tenant_norm,
                    gdpr_gen: sig_gdpr_gen,
                    demotion_check,
                });
            }
            flush_pg_wave!();

            if !acked_ids.is_empty() {
                if let Err(err) =
                    nanosiem_core::nanostore_control_plane::ack_pg_tier0_signals(
                        &self.pg_pool,
                        &acked_ids,
                    )
                    .await
                {
                    tracing::warn!(
                        count = acked_ids.len(),
                        error = %err,
                        "Failed deleting acked Tier-0 signals from PostgreSQL queue"
                    );
                }
            }
            if !release_failed_ids.is_empty() {
                let _ = nanosiem_core::nanostore_control_plane::release_pg_tier0_signal_claims(
                    &self.pg_pool,
                    &release_failed_ids,
                    false,
                )
                .await;
            }
            if !release_untouched_ids.is_empty() {
                let _ = nanosiem_core::nanostore_control_plane::release_pg_tier0_signal_claims(
                    &self.pg_pool,
                    &release_untouched_ids,
                    true,
                )
                .await;
            }
            if aborted_pg || claimed_len < self.config.drain_batch_size {
                break;
            }
        }

        for ep in &self.endpoints {
            // Skip HTTP ring polling for ingest pods that are actively forwarding Tier-0 signals
            // via the durable PostgreSQL `nanostore_tier0_signals` queue (prevents duplicate
            // processing while preserving seamless HTTP drain during N-1 upgrades & Single-VM).
            let ep_norm = ep.endpoint_url.trim().trim_end_matches('/');
            if pg_nodes.urls.contains(ep_norm) {
                any_endpoint_ok = true;
                continue;
            }
            self.hydrate_endpoint_watermark(ep).await;
            let mut since_seq = ep.last_seq.load(Ordering::Acquire);
            // R2 G1: gaps start at the last durably processed signal (persisted), not at the last
            // drain call that answered (which kept moving while Postgres was down).
            let prev_healthy_drain_ms = {
                let through = ep.durable_through_ms.load(Ordering::Acquire);
                if through > 0 {
                    through
                } else {
                    ep.last_successful_drain_ms.load(Ordering::Acquire)
                }
            };
            let mut ep_ok = false;
            let mut ep_throttled = false;
            let mut ep_throttle_gap_persisted = false;
            let mut ep_suppressed_total = ep.last_breaker_suppressed_total.load(Ordering::Acquire);
            let mut ep_throttled_rules: Vec<String> = Vec::new();

            for _page_idx in 0..MAX_DRAIN_PAGES_PER_TICK {
                let mut page = match ep
                    .transport
                    .drain_signals(since_seq, self.config.drain_batch_size)
                    .await
                {
                    Ok(p) => {
                        any_endpoint_ok = true;
                        ep_ok = true;
                        p
                    }
                    Err(err) => {
                        tracing::warn!(
                            endpoint = %ep.endpoint_url,
                            error = %err,
                            "Tier-0 signal drain failed for nanostore endpoint"
                        );
                        last_endpoint_err = Some(err);
                        break;
                    }
                };

                // Detect `nanostore` ingest process restart (`boot_id` changed OR `latest_seq < since_seq`):
                // reset watermark, force rule re-sync on that endpoint, AND record a durable Tier-0
                // gap (`A4.2`) so Tier-1 RealTime catch-up closes any restart blind spot!
                let boot_id_changed = if !page.boot_id.is_empty() {
                    if let Ok(mut guard) = ep.last_boot_id.lock() {
                        let changed = guard
                            .as_deref()
                            .is_some_and(|prev| prev != page.boot_id.as_str());
                        *guard = Some(page.boot_id.clone());
                        changed
                    } else {
                        false
                    }
                } else {
                    false
                };
                if boot_id_changed || page.latest_seq < since_seq {
                    let gap_start_ms = estimate_tier0_gap_start_ms(prev_healthy_drain_ms, now_ms);
                    report.boot_id_reset_events += 1;
                    report.tier0_gap_detected = true;
                    report.tier0_gap_start_ms = Some(
                        report
                            .tier0_gap_start_ms
                            .map_or(gap_start_ms, |prev| prev.min(gap_start_ms)),
                    );
                    self.persist_tier0_gap(gap_start_ms, "tier0_boot_id_reset")
                        .await;
                    tracing::warn!(
                        endpoint = %ep.endpoint_url,
                        previous_seq = since_seq,
                        latest_seq = page.latest_seq,
                        boot_id = %page.boot_id,
                        boot_id_changed,
                        gap_start_ms,
                        "Nanostore Tier-0 ingest restart or sequence reset detected; rewinding watermark to 0 and scheduling Tier-1 RealTime catch-up"
                    );
                    since_seq = 0;
                    ep.last_seq.store(0, Ordering::Release);
                    self.persist_endpoint_watermark(ep, 0).await;
                    ep.transport.invalidate_rules_sync_cache();
                    page = match ep
                        .transport
                        .drain_signals(0, self.config.drain_batch_size)
                        .await
                    {
                        Ok(p) => p,
                        Err(err) => {
                            last_endpoint_err = Some(err);
                            break;
                        }
                    };
                }

                // P1-9 + A4.2: Detect ring-buffer eviction gaps (`oldest_seq > since_seq + 1`,
                // including cold-start / post-restart eviction where `since_seq == 0 && oldest > 1 && dropped_total > 0`),
                // warn loudly, and record a durable Tier-0 gap for Tier-1 RealTime catch-up!
                if let Some(oldest) = page.oldest_seq {
                    // R3-a5-2: fair eviction removes from the middle of the ring, so also check the
                    // highest evicted seq against the cursor.
                    let ring_evicted = (since_seq > 0 && oldest > since_seq.saturating_add(1))
                        || (since_seq == 0 && oldest > 1 && page.dropped_total > 0)
                        || (page.max_evicted_seq > since_seq && page.dropped_total > 0);
                    if ring_evicted {
                        let gap = oldest.saturating_sub(since_seq.saturating_add(1));
                        let gap_start_ms =
                            estimate_tier0_gap_start_ms(prev_healthy_drain_ms, now_ms);
                        report.ring_gap_events += 1;
                        report.tier0_gap_detected = true;
                        report.tier0_gap_start_ms = Some(
                            report
                                .tier0_gap_start_ms
                                .map_or(gap_start_ms, |prev| prev.min(gap_start_ms)),
                        );
                        self.persist_tier0_gap(gap_start_ms, "tier0_ring_eviction_gap")
                            .await;
                        tracing::warn!(
                            endpoint = %ep.endpoint_url,
                            since_seq,
                            oldest_seq = oldest,
                            missed_signals = gap,
                            dropped_total = page.dropped_total,
                            gap_start_ms,
                            "Tier-0 signal ring buffer dropped signals before consumer caught up; scheduling Tier-1 RealTime catch-up"
                        );
                    }
                }
                report.ring_dropped_total = report.ring_dropped_total.max(page.dropped_total);

                // A4.6: Surface Tier-0 flood-breaker throttle flags carried on the drain response.
                let mut page_throttled = false;
                if page.signals_throttled || page.signals_suppressed_total > ep_suppressed_total {
                    ep_throttled = true;
                    page_throttled = true;
                    ep_suppressed_total = ep_suppressed_total.max(page.signals_suppressed_total);
                    for tr in &page.throttled_rules {
                        throttled_rules_set.insert(tr.clone());
                        if !ep_throttled_rules.iter().any(|x| x == tr) {
                            ep_throttled_rules.push(tr.clone());
                        }
                    }
                }

                // The node list may be a moment old: a node that has registered since then hands
                // the same signals over through PostgreSQL, so make sure before using these.
                if !page.signals.is_empty() && !pg_nodes_checked {
                    pg_nodes = self.tick_pg_nodes(true).await;
                    pg_nodes_checked = true;
                    if pg_nodes.urls.contains(ep_norm) {
                        break;
                    }
                }

                let drained_len = page.signals.len();
                report.signals_drained += drained_len;
                if drained_len == 0 {
                    // P1-06: Persist any flood-breaker gap signalled on an empty page BEFORE
                    // marking the endpoint caught-up (`durable_through_ms`).
                    if page_throttled && !ep_throttle_gap_persisted {
                        let gap_start_ms =
                            estimate_tier0_gap_start_ms(prev_healthy_drain_ms, now_ms);
                        report.tier0_gap_detected = true;
                        report.tier0_gap_start_ms = Some(
                            report
                                .tier0_gap_start_ms
                                .map_or(gap_start_ms, |prev| prev.min(gap_start_ms)),
                        );
                        match self
                            .persist_tier0_gap_checked(gap_start_ms, "tier0_flood_breaker_throttled")
                            .await
                        {
                            Ok(()) => {
                                ep_throttle_gap_persisted = true;
                            }
                            Err(err) => {
                                tracing::warn!(
                                    endpoint = %ep.endpoint_url,
                                    gap_start_ms,
                                    error = %err,
                                    "P1-06: Failed persisting flood-breaker gap on HTTP drain; holding cursor/durable_through_ms for retry"
                                );
                                report.pg_transient_errors += 1;
                                break;
                            }
                        }
                    }
                    report.next_seq = report.next_seq.max(since_seq);
                    // Caught up: everything ingested so far has been processed (R2 G1). Only once
                    // the saved watermark is loaded: before that, "caught up" is relative to an
                    // unknown position and would jump past a real saved gap (review P1-3).
                    if ep.watermark_loaded.load(Ordering::Acquire) {
                        let _ = ep.durable_through_ms.fetch_max(now_ms, Ordering::AcqRel);
                    }
                    break;
                }

                let mut durable_seq = since_seq;
                let mut aborted_on_pg_err = false;

                // Batch-preload any rules referenced by this HTTP ring page not already cached.
                let missing_ep_rule_uuids: Vec<Uuid> = {
                    let mut set = BTreeSet::new();
                    for sig in &page.signals {
                        if sig.is_throttle_warning() {
                            continue;
                        }
                        if !rules_by_id.contains_key(&sig.rule_uid)
                            && !on_demand_rules.contains_key(&sig.rule_uid)
                        {
                            if let Ok(uid) = Uuid::parse_str(&sig.rule_uid) {
                                set.insert(uid);
                            }
                        }
                    }
                    set.into_iter().collect()
                };
                if !missing_ep_rule_uuids.is_empty() {
                    if let Ok(loaded) =
                        batch_preload_rules(&self.pg_pool, &missing_ep_rule_uuids).await
                    {
                        for uid in missing_ep_rule_uuids {
                            on_demand_rules.insert(uid.to_string(), loaded.get(&uid).cloned());
                        }
                    }
                }

                let ep_boot_id = page.boot_id.clone();
                let mut ep_wave_meta: Vec<(u64, i64)> = Vec::new();
                let mut ep_wave_items: Vec<StagedTier0WaveItem> = Vec::new();
                let mut ep_wave_cooldown_keys: HashSet<String> = HashSet::new();

                macro_rules! flush_ep_wave {
                    () => {
                        if !ep_wave_items.is_empty() {
                            let wave_meta = std::mem::take(&mut ep_wave_meta);
                            let wave_batch = std::mem::take(&mut ep_wave_items);
                            ep_wave_cooldown_keys.clear();
                            let results = self
                                .flush_tier0_wave(
                                    wave_batch,
                                    &rule_repo,
                                    &alert_repo,
                                    &mut pending_findings,
                                    &mut review_rows,
                                    &mut report,
                                    &mut stats_batch,
                                    &mut gdpr_cache,
                                    &mut hook_cache,
                                )
                                .await;
                            // Strict monotonic contiguous-prefix cursor advance: stop advancing
                            // `durable_seq`/`durable_through_ms` at the first failed signal so
                            // watermark NEVER skips an uncommitted row, while still committing
                            // suppression claims for any already-committed suffix items (`P2 #11`).
                            let mut claims_to_commit: Vec<(String, i64)> = Vec::new();
                            let mut prefix_ok = true;
                            for ((seq, ingest_ts), (outcome, claim)) in
                                wave_meta.into_iter().zip(results)
                            {
                                match outcome {
                                    ApplyPlanOutcome::Committed => {
                                        if let Some(c) = claim {
                                            claims_to_commit.push(c);
                                        }
                                        if prefix_ok {
                                            durable_seq = seq.max(durable_seq);
                                            let _ = ep
                                                .durable_through_ms
                                                .fetch_max(ingest_ts, Ordering::AcqRel);
                                        }
                                    }
                                    ApplyPlanOutcome::TransientPgError => {
                                        if prefix_ok {
                                            prefix_ok = false;
                                        }
                                        report.pg_transient_errors += 1;
                                        aborted_on_pg_err = true;
                                    }
                                }
                            }
                            if !claims_to_commit.is_empty() {
                                let mut eval =
                                    self.evaluator.lock().unwrap_or_else(|e| e.into_inner());
                                for c in claims_to_commit {
                                    eval.commit_suppression(c);
                                }
                            }
                        }
                    };
                }

                for mut sig in std::mem::take(&mut page.signals) {
                    // A4.6 + P1-06: Recognize synthetic Tier-0 flood breaker meta warning signals
                    // rather than misclassifying them as `rule_missing`, and durably persist the
                    // reconciliation gap BEFORE advancing `durable_seq` / HTTP cursor!
                    if sig.is_throttle_warning() {
                        flush_ep_wave!();
                        if aborted_on_pg_err {
                            break;
                        }
                        ep_throttled = true;
                        page_throttled = true;
                        if let Some(tr) = sig
                            .matched_event
                            .get("throttled_rule_id")
                            .and_then(Value::as_str)
                        {
                            let key = format!("{}:{tr}", sig.tenant_id);
                            throttled_rules_set.insert(key.clone());
                            if !ep_throttled_rules.iter().any(|x| x == &key) {
                                ep_throttled_rules.push(key);
                            }
                        }
                        tracing::warn!(
                            endpoint = %ep.endpoint_url,
                            tenant_id = %sig.tenant_id,
                            rule_name = %sig.rule_name,
                            details = %sig.matched_event,
                            "Received Tier-0 flood breaker throttle warning signal"
                        );
                        let sig_ts = if sig.event_time_ms > 0 {
                            sig.event_time_ms
                        } else {
                            prev_healthy_drain_ms
                        };
                        let gap_start_ms = estimate_tier0_gap_start_ms(sig_ts, now_ms);
                        report.tier0_gap_detected = true;
                        report.tier0_gap_start_ms = Some(
                            report
                                .tier0_gap_start_ms
                                .map_or(gap_start_ms, |prev| prev.min(gap_start_ms)),
                        );
                        match self
                            .persist_tier0_gap_checked(gap_start_ms, "tier0_flood_breaker_throttled")
                            .await
                        {
                            Ok(()) => {
                                ep_throttle_gap_persisted = true;
                                durable_seq = sig.seq.max(durable_seq);
                            }
                            Err(err) => {
                                tracing::warn!(
                                    endpoint = %ep.endpoint_url,
                                    seq = sig.seq,
                                    gap_start_ms,
                                    error = %err,
                                    "P1-06: Failed persisting flood-breaker gap before advancing HTTP ring cursor; holding watermark for retry"
                                );
                                report.pg_transient_errors += 1;
                                aborted_on_pg_err = true;
                                break;
                            }
                        }
                        continue;
                    }
                    // P0-09 Part C: Scrub/fence HTTP ring signals fail-closed against tenant GDPR
                    // erasure rules using the batch-cached GDPR snapshot.
                    let sig_gdpr_gen = match self
                        .scrub_or_fence_tier0_signal_cached(&mut sig, &mut gdpr_cache, true)
                        .await
                    {
                        Ok(Some(gen)) => Some(gen),
                        Ok(None) => {
                            flush_ep_wave!();
                            if aborted_on_pg_err {
                                break;
                            }
                            durable_seq = sig.seq.max(durable_seq);
                            continue;
                        }
                        Err(err) => {
                            flush_ep_wave!();
                            if aborted_on_pg_err {
                                break;
                            }
                            tracing::warn!(
                                endpoint = %ep.endpoint_url,
                                seq = sig.seq,
                                error = %err,
                                "Tier-0 HTTP ring GDPR generation fence check failed transiently; holding watermark for retry"
                            );
                            report.pg_transient_errors += 1;
                            aborted_on_pg_err = true;
                            break;
                        }
                    };
                    let rule: &DetectionRule =
                        if let Some(cached) = rules_by_id.get(&sig.rule_uid).copied() {
                            cached
                        } else {
                            if !on_demand_rules.contains_key(&sig.rule_uid) {
                                // R3-a5-12 / P1-05: only "no such rule" counts as missing, and keep
                                // archived rules so existing-alert recovery still finishes durable
                                // review/finding/hook obligations before advancing the watermark!
                                let fetched = match Uuid::parse_str(&sig.rule_uid) {
                                    Ok(uid) => match rule_repo.find_by_id(uid).await {
                                        Ok(r) => Some(r),
                                        Err(DetectionRuleRepositoryError::NotFound(_)) => None,
                                        Err(err) => {
                                            flush_ep_wave!();
                                            if aborted_on_pg_err {
                                                break;
                                            }
                                            tracing::warn!(
                                                rule_uid = %sig.rule_uid,
                                                error = %err,
                                                "Tier-0 rule lookup failed; holding the watermark for a retry"
                                            );
                                            report.pg_transient_errors += 1;
                                            aborted_on_pg_err = true;
                                            break;
                                        }
                                    },
                                    Err(_) => None,
                                };
                                on_demand_rules.insert(sig.rule_uid.clone(), fetched);
                            }
                            match on_demand_rules.get(&sig.rule_uid).and_then(|o| o.as_ref()) {
                                Some(fresh) => fresh,
                                None => {
                                    flush_ep_wave!();
                                    if aborted_on_pg_err {
                                        break;
                                    }
                                    report.rule_missing += 1;
                                    durable_seq = sig.seq.max(durable_seq);
                                    continue;
                                }
                            }
                        };

                    let ep_signal_identity =
                        format!("ep:{}:{}:{}:{}", ep.endpoint_url, ep_boot_id, sig.seq, rule.id);
                    let sig_tenant_norm =
                        nanosiem_core::gdpr::nanostore_jobs::normalize_gdpr_tenant(&sig.tenant_id);

                    // P1-05 / NEW-P1-06: Recover unfinished obligations if the rule was archived or
                    // paused/staged after an alert row was already persisted, keeping the alert's
                    // deterministic identity (`alert:{id}`). A demotion to Live is checked once per
                    // wave instead, see `DemotionCheck`.
                    if (rule.archived || matches!(rule.mode, RuleMode::Staging | RuleMode::Paused))
                        && signal_tenant_in_rule_scope(rule, &sig.tenant_id)
                    {
                        flush_ep_wave!();
                        if aborted_on_pg_err {
                            break;
                        }
                        let recovery_plan = {
                            let mut eval =
                                self.evaluator.lock().unwrap_or_else(|e| e.into_inner());
                            eval.evaluate_tier0_signal_for_existing_alert_recovery(
                                rule,
                                &sig,
                                global_weight,
                                now,
                            )
                        };
                        if let Some(ev_hash) = recovery_plan.dedup_hash.as_deref() {
                            match lookup_existing_alert(&self.pg_pool, rule.id, ev_hash).await {
                                Ok(Some(existing_alert)) => {
                                    self.ensure_hook_cache_for_rules(
                                        &mut hook_cache,
                                        &rule_repo,
                                        std::iter::once(rule),
                                    )
                                    .await;
                                    match self
                                        .recover_existing_alert_obligations(
                                            rule,
                                            &existing_alert,
                                            recovery_plan,
                                            &rule_repo,
                                            &mut report.pg_deduped,
                                            sig_gdpr_gen.map(|g| (sig_tenant_norm.as_str(), g)),
                                            hook_cache.as_ref(),
                                        )
                                        .await
                                    {
                                        ApplyPlanOutcome::Committed => {
                                            durable_seq = sig.seq.max(durable_seq);
                                            let _ = ep
                                                .durable_through_ms
                                                .fetch_max(sig.ingest_time_ms, Ordering::AcqRel);
                                            continue;
                                        }
                                        ApplyPlanOutcome::TransientPgError => {
                                            gdpr_cache.invalidate();
                                            report.pg_transient_errors += 1;
                                            aborted_on_pg_err = true;
                                            break;
                                        }
                                    }
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    tracing::warn!(
                                        endpoint = %ep.endpoint_url,
                                        rule_id = %rule.id,
                                        error = %err,
                                        "Transient PG error checking existing alert for archived/disabled rule; holding HTTP watermark"
                                    );
                                    report.pg_transient_errors += 1;
                                    aborted_on_pg_err = true;
                                    break;
                                }
                            }
                        }
                    }

                    let mut plan = {
                        let mut eval = self.evaluator.lock().unwrap_or_else(|e| e.into_inner());
                        eval.evaluate_tier0_signal_uncommitted(rule, &sig, global_weight, now)
                    };
                    if let Some((ref key, _)) = plan.pending_suppression_claim {
                        if ep_wave_cooldown_keys.contains(key) {
                            flush_ep_wave!();
                            if aborted_on_pg_err {
                                break;
                            }
                            plan = {
                                let mut eval =
                                    self.evaluator.lock().unwrap_or_else(|e| e.into_inner());
                                eval.evaluate_tier0_signal_uncommitted(
                                    rule,
                                    &sig,
                                    global_weight,
                                    now,
                                )
                            };
                        }
                    }
                    let pending_claim = plan.pending_suppression_claim.take();
                    if matches!(
                        plan.outcome,
                        NanoSignalOutcome::AlertReady | NanoSignalOutcome::LiveMatchReady
                    ) {
                        if let Some((ref key, _)) = pending_claim {
                            ep_wave_cooldown_keys.insert(key.clone());
                        }
                    }
                    ep_wave_meta.push((sig.seq, sig.ingest_time_ms));
                    let demotion_check = self.demotion_check(rule, sig, &plan, global_weight, now);
                    ep_wave_items.push(StagedTier0WaveItem {
                        rule: rule.clone(),
                        plan,
                        pending_claim,
                        signal_identity: ep_signal_identity,
                        tenant_norm: sig_tenant_norm,
                        gdpr_gen: sig_gdpr_gen,
                        demotion_check,
                    });
                }
                flush_ep_wave!();

                // P1-06: If this HTTP drain page signalled flood-breaker throttling (via
                // `page.signals_throttled` or `signals_suppressed_total`), durably persist the
                // Tier-0 gap STRICTLY BEFORE advancing `ep.last_seq` or persisting the HTTP cursor!
                if !aborted_on_pg_err && page_throttled && !ep_throttle_gap_persisted {
                    let gap_start_ms = estimate_tier0_gap_start_ms(prev_healthy_drain_ms, now_ms);
                    report.tier0_gap_detected = true;
                    report.tier0_gap_start_ms = Some(
                        report
                            .tier0_gap_start_ms
                            .map_or(gap_start_ms, |prev| prev.min(gap_start_ms)),
                    );
                    match self
                        .persist_tier0_gap_checked(gap_start_ms, "tier0_flood_breaker_throttled")
                        .await
                    {
                        Ok(()) => {
                            ep_throttle_gap_persisted = true;
                        }
                        Err(err) => {
                            tracing::warn!(
                                endpoint = %ep.endpoint_url,
                                gap_start_ms,
                                error = %err,
                                "P1-06: Failed persisting flood-breaker gap before HTTP cursor advance; holding watermark for retry"
                            );
                            report.pg_transient_errors += 1;
                            aborted_on_pg_err = true;
                            durable_seq = since_seq;
                        }
                    }
                }

                if !aborted_on_pg_err {
                    durable_seq = page.next_seq.max(durable_seq);
                    if drained_len < self.config.drain_batch_size
                        && ep.watermark_loaded.load(Ordering::Acquire)
                    {
                        // Caught up with no error: everything ingested so far is processed.
                        let _ = ep.durable_through_ms.fetch_max(now_ms, Ordering::AcqRel);
                    }
                }

                if durable_seq != since_seq {
                    ep.last_seq.store(durable_seq, Ordering::Release);
                    self.persist_endpoint_watermark(ep, durable_seq).await;
                }
                report.next_seq = report.next_seq.max(durable_seq);

                if aborted_on_pg_err
                    || drained_len < self.config.drain_batch_size
                    || durable_seq <= since_seq
                {
                    break;
                }
                since_seq = durable_seq;
            }

            self.persist_quiet_through_if_due(ep).await;

            // A4.6: Periodically inspect `/internal/detections/tier0/status` (`breaker`) so even
            // endpoints whose `/signals` route does not embed breaker counters still surface 600/min
            // throttling to operators and trigger Tier-1 safety-net reconciliation.
            if ep_ok {
                let last_check = ep.last_status_check_ms.load(Ordering::Acquire);
                if !ep_throttled
                    && (last_check == 0
                        || now_ms.saturating_sub(last_check) >= TIER0_STATUS_POLL_INTERVAL_MS)
                {
                    ep.last_status_check_ms.store(now_ms, Ordering::Release);
                    if let Ok(status) = ep.transport.status().await {
                        if let Some(breaker) = status.breaker {
                            let prev_sup = ep.last_breaker_suppressed_total.load(Ordering::Acquire);
                            if breaker.active_throttled_rules > 0
                                || breaker.signals_suppressed_total > prev_sup
                            {
                                ep_throttled = true;
                                ep_suppressed_total =
                                    ep_suppressed_total.max(breaker.signals_suppressed_total);
                                for tr in breaker.throttled_rules {
                                    throttled_rules_set.insert(tr.clone());
                                    if !ep_throttled_rules.iter().any(|x| x == &tr) {
                                        ep_throttled_rules.push(tr);
                                    }
                                }
                            }
                        }
                    }
                }
                if ep_throttled {
                    let gap_start_ms = estimate_tier0_gap_start_ms(prev_healthy_drain_ms, now_ms);
                    report.throttled_events += 1;
                    report.tier0_gap_detected = true;
                    report.tier0_gap_start_ms = Some(
                        report
                            .tier0_gap_start_ms
                            .map_or(gap_start_ms, |prev| prev.min(gap_start_ms)),
                    );
                    if !ep_throttle_gap_persisted {
                        match self
                            .persist_tier0_gap_checked(gap_start_ms, "tier0_flood_breaker_throttled")
                            .await
                        {
                            Ok(()) => {
                                ep_throttle_gap_persisted = true;
                            }
                            Err(err) => {
                                tracing::warn!(
                                    endpoint = %ep.endpoint_url,
                                    gap_start_ms,
                                    error = %err,
                                    "Tier-0 flood-breaker gap persistence to PostgreSQL failed (in-memory gap remains active; retaining suppressed_total cursor for retry)"
                                );
                            }
                        }
                    }
                    if ep_throttle_gap_persisted {
                        let prev_sup = ep.last_breaker_suppressed_total.load(Ordering::Acquire);
                        if ep_suppressed_total > prev_sup {
                            ep.last_breaker_suppressed_total
                                .store(ep_suppressed_total, Ordering::Release);
                        }
                    }
                    tracing::warn!(
                        endpoint = %ep.endpoint_url,
                        suppressed_total = ep_suppressed_total,
                        throttled_rules = ?ep_throttled_rules,
                        gap_start_ms,
                        "Tier-0 flood circuit breaker throttled real-time signals; surfacing operator alert and scheduling Tier-1 safety-net reconciliation"
                    );
                    self.publish_tier0_throttle_health_event(
                        &ep.endpoint_url,
                        &ep_throttled_rules,
                        ep_suppressed_total,
                    )
                    .await;
                }
                ep.last_successful_drain_ms.store(now_ms, Ordering::Release);
            }
        }
        report.throttled_rules = throttled_rules_set.into_iter().collect();

        // Flush coalesced rule match/daily stats across the entire drain tick (at most 2 UNNEST writes).
        stats_batch.flush(&rule_repo).await;

        // Persist buffered `detection_matches` review rows (best-effort, multi-row batched).
        flush_review_rows(&self.pg_pool, review_rows).await;

        // NEW-P1-06: Independently sweep & atomically claim any stranded pending alert hook
        // obligations (e.g. crash after alert commit followed by rule change or lease expiry).
        // Every tick that changed something, otherwise every `IDLE_SWEEP_INTERVAL` (NAN-6181).
        let sweep = report.signals_drained > 0
            || report.pg_transient_errors > 0
            || self.tick_cache().last_sweep.is_none_or(|at| at.elapsed() >= IDLE_SWEEP_INTERVAL);
        if sweep {
            let more = self.sweep_alert_hooks(&rules_by_id, &rule_repo).await;
            self.tick_cache().last_sweep = (!more).then(Instant::now);
        }

        // Emit batched OCSF 1.10.0 `class_uid = 2004` findings back into `nanostore` (with bounded retry + buffer).
        if sweep
            || !pending_findings.is_empty()
            || self.pending_findings_retry_len() > 0
            || self.findings_outbox_maybe_rows.load(Ordering::Acquire)
        {
            report.findings_emitted = self.flush_findings_2004(pending_findings).await;
        }
        report.findings_retry_buffered = self.pending_findings_retry_len();

        if !any_endpoint_ok {
            if let Some(err) = last_endpoint_err {
                return Err(err);
            }
        }
        Ok(report)
    }

    /// Process Tier-1 scheduled / 72h back-check / manual-trigger matches through the unified
    /// scoring, PG alert persistence, case grouping, webhook, and OCSF `2004` emission pipeline.
    ///
    /// `nano/spool` Wave 2 #2 batched pipeline:
    /// - Coalesces rule execution & daily stats updates across the batch (at most 2 `UNNEST` writes).
    /// - Batches PostgreSQL `alerts` inserts in multi-row chunks (`ALERT_BATCH_CHUNK_SIZE`) with
    ///   per-alert error-isolation fallback and suppression-key collision waves.
    /// - Caches enabled webhooks and non-public rule case groups once per batch.
    /// - Dispatches post-alert case grouping & webhook hooks concurrently across entity-ordered
    ///   lanes (`buffer_unordered`, bounded `1..=16` by PG pool capacity).
    pub async fn process_tier1_alerts(
        &self,
        rules_by_id: &HashMap<String, &DetectionRule>,
        alerts: &[NanoDetectionAlert],
    ) -> NanoTier1BatchReport {
        let mut report = NanoTier1BatchReport::default();
        if alerts.is_empty() {
            if self.pending_findings_retry_len() > 0
                || self.findings_outbox_maybe_rows.load(Ordering::Acquire)
            {
                report.findings_emitted = self.flush_findings_2004(HashMap::new()).await;
                report.findings_retry_buffered = self.pending_findings_retry_len();
            }
            return report;
        }

        let global_weight = load_global_risk_weight(&self.pg_pool).await;
        let now = Utc::now();
        let today = now.date_naive();
        let rule_repo = DetectionRuleRepository::new(self.pg_pool.clone());
        let alert_repo = AlertRepository::new(self.pg_pool.clone());

        let mut pending_findings: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        let mut review_rows: Vec<(DetectionRule, Vec<Value>)> = Vec::new();
        let mut stats_batch = CoalescedRuleStats::default();
        let mut created_alerts_for_hooks: Vec<(DetectionRule, Alert)> = Vec::new();
        let mut mode_skipped = 0usize;
        let mut rule_missing = 0usize;

        struct StagedAlertItem<'a> {
            rule: &'a DetectionRule,
            rule_id_str: String,
            plan: NanoSignalPlan,
            pending_claim: Option<(String, i64)>,
            match_count_i64: i64,
            prepared: PreparedAlertRow,
        }

        // Process in suppression-collision-free waves across ALL concurrent callers
        // (`Fable R1 P2-3`): 99.9% of batches complete in 1 wave; if an alert shares an
        // in-memory suppression cooldown key with another alert in this batch OR in a
        // concurrent `process_tier1_alerts` call (log/dataset/retro/backcheck), it waits
        // until the holder commits suppression (or fails/drops) so suppression semantics
        // remain 100% identical to serial evaluation with zero double-alerting.
        let mut remaining_indices: Vec<usize> = (0..alerts.len()).collect();
        // Matches that have an alert under another key than the one they would get now: from
        // v2.7.6 and older, from before a change of the rule, or from another window (NAN-6345).
        let earlier: Vec<(usize, Uuid, AlertKey)> = alerts
            .iter()
            .enumerate()
            .filter_map(|(idx, alert)| {
                let rule = rules_by_id.get(&alert.rule_id)?;
                let key = AlertKey::of(alert, rule.alert_mode)
                    .without_own(rule.detection_mode == DetectionMode::RealTime);
                (matches!(rule.mode, RuleMode::Alerting) && !key.is_empty())
                    .then_some((idx, rule.id, key))
            })
            .collect();
        if !earlier.is_empty() {
            let keys: Vec<(Uuid, &AlertKey)> = earlier.iter().map(|(_, r, k)| (*r, k)).collect();
            let slow = || self.slow_lookups.lock().unwrap_or_else(|e| e.into_inner());
            let without_groups = slow().skipped(std::time::Instant::now());
            let lookup = look_up(&self.pg_pool, &keys, &without_groups);
            let lookup = tokio::time::timeout(LOOKUP_TIMEOUT, lookup)
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("the lookup timed out")));
            let (mut skip, held): (HashSet<usize>, Vec<usize>) = match lookup {
                Ok(lookup) => {
                    slow().note(&lookup, std::time::Instant::now());
                    let known = earlier.iter().zip(&lookup.found).filter(|(_, hit)| **hit);
                    let known: HashSet<usize> = known.map(|((idx, _, _), _)| *idx).collect();
                    report.pg_deduped += known.len();
                    (known, lookup.undecided.iter().map(|&i| earlier[i].0).collect())
                }
                Err(err) => {
                    tracing::warn!(error = %err, "Could not look up existing alerts");
                    (HashSet::new(), earlier.iter().map(|(idx, _, _)| *idx).collect())
                }
            };
            if !held.is_empty() {
                tracing::warn!(
                    alerts = held.len(),
                    "Not known whether these alerts are new; holding them for the next run"
                );
            }
            for idx in held {
                report.transient_errors += 1;
                report.failed_alerts += 1;
                report.failed_rule_ids.insert(alerts[idx].rule_id.clone());
                skip.insert(idx);
            }
            remaining_indices.retain(|idx| !skip.contains(idx));
        }
        let live: Vec<(usize, &DetectionRule, &NanoDetectionAlert)> = remaining_indices
            .iter()
            .filter_map(|&idx| {
                let rule = rules_by_id.get(&alerts[idx].rule_id).copied()?;
                (rule.mode == RuleMode::Live
                    && rule.detection_mode != DetectionMode::RealTime
                    && !alerts[idx].dedup_hash.is_empty())
                .then_some((idx, rule, &alerts[idx]))
            })
            .collect();
        // Live matches that are stored already.
        let mut stored_live: HashSet<usize> = HashSet::new();
        if !live.is_empty() {
            match claim_live_matches(&self.pg_pool, &live).await {
                Ok(new) => {
                    let known: HashSet<usize> =
                        live.iter().map(|(idx, ..)| *idx).filter(|idx| !new.contains(idx)).collect();
                    report.pg_deduped += known.len();
                    remaining_indices.retain(|idx| !known.contains(idx));
                    stored_live = new;
                }
                Err(err) => tracing::warn!(
                    error = %err,
                    "Could not store live matches; their findings may repeat in the next run"
                ),
            }
        }
        let mut pending_tier1_fusion: Vec<(DetectionRule, NanoSignalPlan, Option<Uuid>)> = Vec::new();
        while !remaining_indices.is_empty() {
            let mut deferred_indices: Vec<usize> = Vec::new();
            let mut wave_cooldown_guard = InflightCooldownKeysGuard {
                keys: Vec::new(),
                set: Arc::clone(&self.inflight_cooldown_keys),
                notify: Arc::clone(&self.inflight_cooldown_notify),
            };
            let mut staged_alerts: Vec<StagedAlertItem<'_>> = Vec::new();
            let mut ready_claims_to_commit: Vec<(String, i64)> = Vec::new();

            // Register wakeup BEFORE checking `self.inflight_cooldown_keys` so a concurrent
            // holder dropping its guard right after we inspect the set can never lose a wake.
            let cooldown_released = self.inflight_cooldown_notify.notified();
            tokio::pin!(cooldown_released);
            cooldown_released.as_mut().enable();

            {
                let mut eval = self.evaluator.lock().unwrap_or_else(|e| e.into_inner());
                let mut inflight_keys = self
                    .inflight_cooldown_keys
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for idx in remaining_indices {
                    let alert = &alerts[idx];
                    let Some(rule) = rules_by_id.get(&alert.rule_id).copied() else {
                        rule_missing += 1;
                        continue;
                    };
                    let mut plan =
                        eval.evaluate_tier1_alert_uncommitted(rule, alert, global_weight, now);
                    let pending_claim = plan.pending_suppression_claim.take();
                    if let Some((ref key, _)) = pending_claim {
                        if inflight_keys.contains(key) {
                            deferred_indices.push(idx);
                            continue;
                        }
                    }

                    let match_count_i64 = i64::try_from(plan.match_count.max(1)).unwrap_or(i64::MAX);
                    match plan.outcome {
                        NanoSignalOutcome::RuleMissing => {
                            rule_missing += 1;
                            if let Some(claim) = pending_claim {
                                eval.commit_suppression(claim);
                            }
                        }
                        NanoSignalOutcome::ModeSkipped => {
                            mode_skipped += 1;
                            if let Some(claim) = pending_claim {
                                eval.commit_suppression(claim);
                            }
                        }
                        NanoSignalOutcome::WindowDeduped => {
                            if !stored_live.contains(&idx) {
                                buffer_review_events(&mut review_rows, rule, &plan.matched_events);
                            }
                            report.window_deduped += 1;
                            match rule.mode {
                                RuleMode::Alerting => {
                                    stats_batch.record_alerting(rule.id, today, match_count_i64, 0);
                                }
                                RuleMode::Live => {
                                    stats_batch.record_live(rule.id, today, match_count_i64);
                                }
                                RuleMode::Staging | RuleMode::Paused => {}
                            }
                            if let Some(claim) = pending_claim {
                                eval.commit_suppression(claim);
                            }
                        }
                        NanoSignalOutcome::LiveMatchReady => {
                            if !stored_live.contains(&idx) {
                                buffer_review_events(&mut review_rows, rule, &plan.matched_events);
                            }
                            // R2 P0-1: Snapshot Tier-1 Live plan BEFORE taking `finding_2004`
                            // so NanoStore Tier-1 scheduled Live matches fan into `entity_fusion_inbox`.
                            pending_tier1_fusion.push((rule.clone(), plan.clone(), None));
                            if let Some(finding) = plan.finding_2004.take() {
                                pending_findings
                                    .entry(plan.tenant_id.clone())
                                    .or_default()
                                    .push(finding);
                            }
                            report.live_matches_recorded += 1;
                            stats_batch.record_live(rule.id, today, match_count_i64);
                            if let Some(claim) = pending_claim {
                                eval.commit_suppression(claim);
                            }
                        }
                        NanoSignalOutcome::AlertReady => {
                            if let Some((ref key, _)) = pending_claim {
                                if inflight_keys.insert(key.clone()) {
                                    wave_cooldown_guard.keys.push(key.clone());
                                }
                            }
                            let prepared = PreparedAlertRow::from_plan(rule, &plan, match_count_i64);
                            staged_alerts.push(StagedAlertItem {
                                rule,
                                rule_id_str: alert.rule_id.clone(),
                                plan,
                                pending_claim,
                                match_count_i64,
                                prepared,
                            });
                        }
                    }
                }
            }

            // If every remaining alert in this wave was deferred because ANOTHER concurrent
            // caller holds its cooldown key, sleep until that caller commits/releases its key.
            // Deadlock-free: `staged_alerts.is_empty()` guarantees `wave_cooldown_guard.keys`
            // is empty, so we hold ZERO keys while awaiting `cooldown_released`.
            if staged_alerts.is_empty() && !deferred_indices.is_empty() {
                drop(wave_cooldown_guard);
                cooldown_released.await;
                remaining_indices = deferred_indices;
                continue;
            }

            // Deduplicate intra-wave `(rule_id, event_hash)` before multi-row INSERT so Postgres
            // returns an unambiguous row for the winner while intra-wave duplicates follow the
            // exact PG-dedup path.
            let mut seen_dedup_keys: HashSet<(Uuid, String)> =
                HashSet::with_capacity(staged_alerts.len());
            let mut insert_candidates: Vec<StagedAlertItem<'_>> =
                Vec::with_capacity(staged_alerts.len());
            let mut intra_wave_dups: Vec<StagedAlertItem<'_>> = Vec::new();
            for item in staged_alerts {
                if seen_dedup_keys.insert(item.prepared.dedup_key()) {
                    insert_candidates.push(item);
                } else {
                    intra_wave_dups.push(item);
                }
            }

            // Persist `insert_candidates` in multi-row chunks with full per-alert error isolation
            // and complete fast-fail on PG pool/IO outage (`Wave 2 P1 #9` + `P3 #13`).
            let mut failed_dedup_keys: HashSet<(Uuid, String)> = HashSet::new();
            let mut pool_aborted = false;
            let mut iter = insert_candidates.into_iter().peekable();
            while iter.peek().is_some() {
                let chunk: Vec<StagedAlertItem<'_>> =
                    iter.by_ref().take(ALERT_BATCH_CHUNK_SIZE).collect();
                let prepared_refs: Vec<&PreparedAlertRow> =
                    chunk.iter().map(|c| &c.prepared).collect();

                match batch_insert_alerts_on_pool(&self.pg_pool, &prepared_refs).await {
                    Ok(created_rows) => {
                        let mut by_key: HashMap<(Uuid, String), Alert> =
                            HashMap::with_capacity(created_rows.len());
                        for created in created_rows {
                            if let (Some(rid), Some(eh)) =
                                (created.rule_id, created.event_hash.clone())
                            {
                                by_key.insert((rid, eh), created);
                            }
                        }
                        for mut item in chunk {
                            let key = item.prepared.dedup_key();
                            if let Some(created_alert) = by_key.remove(&key) {
                                report.alerts_created += 1;
                                buffer_review_events(
                                    &mut review_rows,
                                    item.rule,
                                    &item.plan.matched_events,
                                );
                                // R2 P0-1: Snapshot freshly persisted Tier-1 AlertReady plan
                                // for append-only `entity_fusion_inbox` fan-out.
                                pending_tier1_fusion.push((
                                    item.rule.clone(),
                                    item.plan.clone(),
                                    Some(created_alert.id),
                                ));
                                if let Some(mut finding) = item.plan.finding_2004.take() {
                                    stamp_alert_uid_on_finding(&mut finding, created_alert.id);
                                    pending_findings
                                        .entry(item.plan.tenant_id.clone())
                                        .or_default()
                                        .push(finding);
                                }
                                stats_batch.record_alerting(
                                    item.rule.id,
                                    today,
                                    item.match_count_i64,
                                    1,
                                );
                                created_alerts_for_hooks.push((item.rule.clone(), created_alert));
                                if let Some(claim) = item.pending_claim {
                                    ready_claims_to_commit.push(claim);
                                }
                            } else {
                                buffer_review_events(
                                    &mut review_rows,
                                    item.rule,
                                    &item.plan.matched_events,
                                );
                                report.pg_deduped += 1;
                                if matches!(item.rule.alert_mode, AlertMode::Grouped) {
                                    stats_batch.record_alerting(
                                        item.rule.id,
                                        today,
                                        item.match_count_i64,
                                        0,
                                    );
                                }
                                if let Some(claim) = item.pending_claim {
                                    ready_claims_to_commit.push(claim);
                                }
                            }
                        }
                    }
                    Err(err) if is_pool_or_io_error(&err) => {
                        tracing::warn!(
                            count = chunk.len(),
                            error = %err,
                            "Transient PostgreSQL pool/IO error batch-persisting nanostore alerts; fast-failing remaining waves and holding watermarks for retry"
                        );
                        for item in chunk {
                            failed_dedup_keys.insert(item.prepared.dedup_key());
                            report.transient_errors += 1;
                            report.failed_alerts += 1;
                            report.failed_rule_ids.insert(item.rule_id_str);
                        }
                        for item in iter.by_ref() {
                            failed_dedup_keys.insert(item.prepared.dedup_key());
                            report.transient_errors += 1;
                            report.failed_alerts += 1;
                            report.failed_rule_ids.insert(item.rule_id_str);
                        }
                        pool_aborted = true;
                        break;
                    }
                    Err(_) => {
                        // Database/row error on batch: isolate per alert so one bad rule/alert
                        // never drops or aborts sibling alerts in the batch.
                        let mut chunk_iter = chunk.into_iter();
                        while let Some(mut item) = chunk_iter.next() {
                            let new_alert = build_bounded_new_alert(
                                item.rule,
                                &item.plan,
                                item.match_count_i64,
                            );
                            match alert_repo.create(&new_alert).await {
                                Ok(created_alert) => {
                                    report.alerts_created += 1;
                                    buffer_review_events(
                                        &mut review_rows,
                                        item.rule,
                                        &item.plan.matched_events,
                                    );
                                    // R2 P0-1: Snapshot single-row fallback Tier-1 AlertReady plan
                                    // for append-only `entity_fusion_inbox` fan-out.
                                    pending_tier1_fusion.push((
                                        item.rule.clone(),
                                        item.plan.clone(),
                                        Some(created_alert.id),
                                    ));
                                    if let Some(mut finding) = item.plan.finding_2004.take() {
                                        stamp_alert_uid_on_finding(&mut finding, created_alert.id);
                                        pending_findings
                                            .entry(item.plan.tenant_id.clone())
                                            .or_default()
                                            .push(finding);
                                    }
                                    stats_batch.record_alerting(
                                        item.rule.id,
                                        today,
                                        item.match_count_i64,
                                        1,
                                    );
                                    created_alerts_for_hooks
                                        .push((item.rule.clone(), created_alert));
                                    if let Some(claim) = item.pending_claim {
                                        ready_claims_to_commit.push(claim);
                                    }
                                }
                                Err(AlertRepositoryError::DuplicateAlert(_, _)) => {
                                    buffer_review_events(
                                        &mut review_rows,
                                        item.rule,
                                        &item.plan.matched_events,
                                    );
                                    report.pg_deduped += 1;
                                    if matches!(item.rule.alert_mode, AlertMode::Grouped) {
                                        stats_batch.record_alerting(
                                            item.rule.id,
                                            today,
                                            item.match_count_i64,
                                            0,
                                        );
                                    }
                                    if let Some(claim) = item.pending_claim {
                                        ready_claims_to_commit.push(claim);
                                    }
                                }
                                Err(row_err) => {
                                    let is_pool_outage = matches!(
                                        &row_err,
                                        AlertRepositoryError::DatabaseError(db_err)
                                            if is_pool_or_io_error(db_err)
                                    );
                                    tracing::warn!(
                                        rule_id = %item.rule.id,
                                        rule_name = %item.rule.name,
                                        error = %row_err,
                                        "Transient PostgreSQL error persisting nanostore alert; holding watermark & suppression for retry"
                                    );
                                    failed_dedup_keys.insert(item.prepared.dedup_key());
                                    report.transient_errors += 1;
                                    report.failed_alerts += 1;
                                    report.failed_rule_ids.insert(item.rule_id_str);
                                    if is_pool_outage {
                                        for rem in chunk_iter.by_ref() {
                                            failed_dedup_keys.insert(rem.prepared.dedup_key());
                                            report.transient_errors += 1;
                                            report.failed_alerts += 1;
                                            report.failed_rule_ids.insert(rem.rule_id_str);
                                        }
                                        for rem in iter.by_ref() {
                                            failed_dedup_keys.insert(rem.prepared.dedup_key());
                                            report.transient_errors += 1;
                                            report.failed_alerts += 1;
                                            report.failed_rule_ids.insert(rem.rule_id_str);
                                        }
                                        pool_aborted = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if pool_aborted {
                            break;
                        }
                    }
                }
            }

            // Record intra-wave exact duplicates only if their exact `(rule_id, event_hash)` winner
            // did not fail transiently (`P3 #13`) and we did not abort on PG pool outage (`P1 #9`).
            for item in intra_wave_dups {
                if pool_aborted || failed_dedup_keys.contains(&item.prepared.dedup_key()) {
                    report.transient_errors += 1;
                    report.failed_alerts += 1;
                    report.failed_rule_ids.insert(item.rule_id_str);
                    continue;
                }
                buffer_review_events(&mut review_rows, item.rule, &item.plan.matched_events);
                report.pg_deduped += 1;
                if matches!(item.rule.alert_mode, AlertMode::Grouped) {
                    stats_batch.record_alerting(item.rule.id, today, item.match_count_i64, 0);
                }
                if let Some(claim) = item.pending_claim {
                    ready_claims_to_commit.push(claim);
                }
            }

            if !ready_claims_to_commit.is_empty() {
                let mut eval = self.evaluator.lock().unwrap_or_else(|e| e.into_inner());
                for claim in ready_claims_to_commit {
                    eval.commit_suppression(claim);
                }
            }

            // Release acquired cooldown keys ONLY AFTER committing suppression timestamps
            // into `self.evaluator` so woken concurrent callers observe the committed cooldown.
            drop(wave_cooldown_guard);

            if pool_aborted {
                // Fail-fast all remaining deferred-wave alerts without re-hitting the dead pool.
                for idx in deferred_indices {
                    let deferred_alert = &alerts[idx];
                    report.transient_errors += 1;
                    report.failed_alerts += 1;
                    report.failed_rule_ids.insert(deferred_alert.rule_id.clone());
                }
                break;
            }

            remaining_indices = deferred_indices;
        }
        let _ = (mode_skipped, rule_missing);

        // Flush coalesced rule match/daily stats (at most 2 UNNEST writes for the entire batch).
        stats_batch.flush(&rule_repo).await;

        // Flush buffered `detection_matches` review rows in multi-row chunks.
        flush_review_rows(&self.pg_pool, review_rows).await;

        // Dispatch case grouping, shadow investigation, and webhooks concurrently across
        // connected-component entity lanes using the shared PG-pool semaphore & cache.
        let mut tier1_hook_cache: Option<BatchHookCache> = None;
        if !created_alerts_for_hooks.is_empty() {
            let pool_max_conns = self.pg_pool.options().get_max_connections();
            let hook_cache = BatchHookCache::preload(
                self.webhook_service.as_ref(),
                &rule_repo,
                pool_max_conns,
                &self.alert_hook_sem,
                created_alerts_for_hooks.iter().map(|(r, _)| r),
            )
            .await;
            let concurrency = resolve_alert_hook_concurrency(pool_max_conns);
            let lanes = partition_into_connected_lanes(created_alerts_for_hooks, |(rule, alert)| {
                alert_grouping_keys(rule, alert)
            });
            stream::iter(lanes)
                .map(|lane| {
                    let rule_repo = &rule_repo;
                    let hook_cache = &hook_cache;
                    async move {
                        let _permit = self.alert_hook_sem.acquire().await.ok();
                        for (rule, alert) in lane {
                            let _ = self
                                .dispatch_alert_hooks_with_cache(
                                    &rule,
                                    rule_repo,
                                    &alert,
                                    false,
                                    Some(hook_cache),
                                )
                                .await;
                        }
                    }
                })
                .buffer_unordered(concurrency)
                .for_each(|()| async {})
                .await;
            tier1_hook_cache = Some(hook_cache);
        }

        // R2 P0-1: Best-effort append-only fan-out of Tier-1 Live + Alerting plans into
        // `entity_fusion_inbox` carrying resolved rule visibility, groups, and real F-34 sources!
        if !pending_tier1_fusion.is_empty() {
            let mut fusion_batch = Vec::with_capacity(pending_tier1_fusion.len());
            for (rule, plan, alert_id) in &pending_tier1_fusion {
                if let Some(entry) = build_fusion_inbox_entry_from_nano_plan(
                    rule,
                    plan,
                    &rule_repo,
                    tier1_hook_cache.as_ref(),
                    "nanostore_tier1",
                    *alert_id,
                )
                .await
                {
                    fusion_batch.push(entry);
                }
            }
            if !fusion_batch.is_empty() {
                if let Err(err) = nanosiem_core::fusion::EntityFusionRepository::new(
                    self.pg_pool.clone(),
                )
                .enqueue_inbox_batch(&fusion_batch)
                .await
                {
                    tracing::debug!(
                        count = fusion_batch.len(),
                        error = %format!("{err:#}"),
                        "Best-effort Tier-1 fan-out to entity_fusion_inbox failed"
                    );
                }
            }
        }

        // Design 2A: Tier-0 is already capped at ingest (600/min/rule); scheduled and
        // back-check runs cap each rule's `2004` findings here, emitting one summary finding.
        let capped =
            self.apply_finding_rate_cap(&mut pending_findings, Utc::now().timestamp_millis());
        report.findings_rate_capped = capped.iter().map(|c| c.suppressed).sum();
        report.findings_rate_capped_rules = capped.into_iter().map(|c| c.rule_id).collect();
        report.findings_emitted = self.flush_findings_2004(pending_findings).await;
        report.findings_retry_buffered = self.pending_findings_retry_len();
        report
    }

    /// Apply the per-rule scheduled-run `2004` finding rate cap ([`FindingRateBreaker`]).
    pub fn apply_finding_rate_cap(
        &self,
        pending: &mut HashMap<Option<String>, Vec<Value>>,
        now_ms: i64,
    ) -> Vec<SuppressedRuleFindings> {
        self.finding_rate_breaker.apply(pending, now_ms)
    }

    /// Scrub or drop an in-flight Tier-0 signal against active/recent GDPR erasure rules for its
    /// tenant, refreshing cached rules whenever `nanostore_gdpr_tenant_generations` advances
    /// (`P0-09 Part C`).
    ///
    /// Returns:
    /// - `Ok(Some(tenant_gdpr_generation))` if the signal may continue (possibly with PII redacted
    ///   in place).
    /// - `Ok(None)` if the signal matched a `drop_matching_rows` GDPR erasure rule and must be
    ///   discarded without creating alert evidence, review rows, or class 2004 findings.
    /// - `Err(_)` when `fail_closed_on_pg_err` is true and the PG generation/rule check failed
    ///   transiently (caller releases claim and retries instead of leaking erased subject data).
    pub(crate) async fn scrub_or_fence_tier0_signal(
        &self,
        sig: &mut Tier0SignalRecord,
        gdpr_gens: &mut HashMap<String, i64>,
        gdpr_rules_by_tenant: &mut HashMap<
            String,
            Vec<nanosiem_core::gdpr::nanostore_jobs::GdprJobSubjectRule>,
        >,
        fail_closed_on_pg_err: bool,
    ) -> Result<Option<i64>> {
        use nanosiem_core::gdpr::nanostore_jobs::{
            apply_gdpr_rules_to_evidence_json, current_tenant_gdpr_generation,
            load_active_gdpr_job_rules, normalize_gdpr_tenant, GdprJsonScrubOutcome,
        };

        let tenant = normalize_gdpr_tenant(&sig.tenant_id);
        let cached_gen = gdpr_gens.get(&tenant).copied();
        let latest_gen = match current_tenant_gdpr_generation(&self.pg_pool, &tenant).await {
            Ok(g) => {
                if cached_gen != Some(g) {
                    match load_active_gdpr_job_rules(&self.pg_pool, Some(&tenant), 900).await {
                        Ok(fresh_rules) => {
                            gdpr_rules_by_tenant.insert(tenant.clone(), fresh_rules);
                            gdpr_gens.insert(tenant.clone(), g);
                        }
                        Err(err) => {
                            // P0-09: NEVER cache `g` with an empty/stale rule set when rule loading
                            // fails! Leave `gdpr_gens` unset/unchanged and fail closed so erased
                            // subject data can NEVER slip past an unpopulated rule cache.
                            return Err(anyhow!(
                                "refresh active GDPR rules for tenant {tenant}: {err}"
                            ));
                        }
                    }
                }
                g
            }
            Err(err) if fail_closed_on_pg_err => {
                return Err(anyhow!(
                    "read tenant GDPR erasure generation for {tenant}: {err}"
                ));
            }
            Err(err) => match cached_gen {
                Some(g) => g,
                None => {
                    return Err(anyhow!(
                        "read tenant GDPR erasure generation for {tenant} without cached state: {err}"
                    ));
                }
            },
        };

        if let Some(rules) = gdpr_rules_by_tenant.get(&tenant) {
            if !rules.is_empty() {
                let sig_ts_ms = if sig.ingest_time_ms > 0 {
                    sig.ingest_time_ms
                } else {
                    sig.event_time_ms
                };
                // R2-04: Scrub EVERY string leaf recursively inside `sig.matched_event` (ZERO key
                // exemptions, including `matched_event.id` and `matched_event.unmapped.id`)!
                match apply_gdpr_rules_to_evidence_json(&mut sig.matched_event, sig_ts_ms, rules) {
                    GdprJsonScrubOutcome::DropRow => return Ok(None),
                    GdprJsonScrubOutcome::Redacted | GdprJsonScrubOutcome::Unchanged => {}
                }
            }
        }

        Ok(Some(latest_gen))
    }

    /// Batch-cached wrapper around [`Self::scrub_or_fence_tier0_signal`] (`nano/spool` Wave 2 #2):
    /// loads all tenant GDPR generations and active rules ONCE per drain tick (generations strictly
    /// before rules) and evaluates subsequent signals in memory with zero per-signal PG round-trips,
    /// while every durable PG commit still verifies `lock_and_verify_tenant_gdpr_generation_in_tx`
    /// under `FOR SHARE` (`P0-09 Part C`). Falls back fail-closed to per-signal PG lookup if the
    /// snapshot could not be loaded or was invalidated by a concurrent erasure!
    pub(crate) async fn scrub_or_fence_tier0_signal_cached(
        &self,
        sig: &mut Tier0SignalRecord,
        cache: &mut GdprBatchCache,
        fail_closed_on_pg_err: bool,
    ) -> Result<Option<i64>> {
        use nanosiem_core::gdpr::nanostore_jobs::{
            apply_gdpr_rules_to_evidence_json, normalize_gdpr_tenant, GdprJsonScrubOutcome,
        };

        cache.ensure_snapshot_loaded(&self.pg_pool).await;
        if !cache.snapshot_loaded {
            return self
                .scrub_or_fence_tier0_signal(
                    sig,
                    &mut cache.gens,
                    &mut cache.rules_by_tenant,
                    fail_closed_on_pg_err,
                )
                .await;
        }

        let tenant = normalize_gdpr_tenant(&sig.tenant_id);
        let cached_gen = cache.gens.get(&tenant).copied().unwrap_or(0);
        if let Some(rules) = cache.rules_by_tenant.get(&tenant) {
            if !rules.is_empty() {
                let sig_ts_ms = if sig.ingest_time_ms > 0 {
                    sig.ingest_time_ms
                } else {
                    sig.event_time_ms
                };
                match apply_gdpr_rules_to_evidence_json(&mut sig.matched_event, sig_ts_ms, rules) {
                    GdprJsonScrubOutcome::DropRow => return Ok(None),
                    GdprJsonScrubOutcome::Redacted | GdprJsonScrubOutcome::Unchanged => {}
                }
            }
        }
        Ok(Some(cached_gen))
    }

    async fn ensure_durable_delivery_tables(&self) {
        if self.findings_outbox_ready.load(Ordering::Acquire)
            && self.findings_delivery_receipts_ready.load(Ordering::Acquire)
            && self.alert_hook_outbox_ready.load(Ordering::Acquire)
        {
            return;
        }
        if let Ok(mut conn) = self.pg_pool.acquire().await {
            let _ = self.ensure_findings_outbox_on(&mut conn).await;
            let _ = self.ensure_findings_delivery_receipts_on(&mut conn).await;
            let _ = self.ensure_alert_hook_outbox_on(&mut conn).await;
        }
    }

    /// Recover unfinished durable obligations (`detection_matches`, keyed class 2004 finding
    /// outbox checking `nanostore_findings_delivery_receipts`, and idempotent case/webhook hook
    /// obligations) for an already-persisted alert — even if the originating rule was archived or
    /// paused/staged between alert creation and signal retry (`P1-05`, `NEW-P1-06`, `P0-09`).
    async fn recover_existing_alert_obligations(
        &self,
        rule: &DetectionRule,
        existing_alert: &Alert,
        mut plan: NanoSignalPlan,
        rule_repo: &DetectionRuleRepository,
        pg_deduped: &mut usize,
        gdpr_tenant_and_expected_gen: Option<(&str, i64)>,
        hook_cache: Option<&BatchHookCache>,
    ) -> ApplyPlanOutcome {
        self.ensure_durable_delivery_tables().await;
        let mut tx = match self.pg_pool.begin().await {
            Ok(tx) => tx,
            Err(err) => {
                tracing::warn!(
                    rule_id = %rule.id,
                    alert_id = %existing_alert.id,
                    error = %err,
                    "Failed starting PG transaction for existing-alert recovery; holding signal"
                );
                return ApplyPlanOutcome::TransientPgError;
            }
        };

        if let Some((tenant, expected_gen)) = gdpr_tenant_and_expected_gen {
            match nanosiem_core::gdpr::nanostore_jobs::lock_and_verify_tenant_gdpr_generation_in_tx(
                &mut tx,
                tenant,
                expected_gen,
            )
            .await
            {
                Ok(true) => {}
                Ok(false) => {
                    tracing::info!(
                        tenant,
                        expected_gen,
                        rule_id = %rule.id,
                        alert_id = %existing_alert.id,
                        "Tenant GDPR erasure generation advanced during existing-alert recovery; retrying"
                    );
                    return ApplyPlanOutcome::TransientPgError;
                }
                Err(err) => {
                    tracing::warn!(
                        tenant,
                        rule_id = %rule.id,
                        alert_id = %existing_alert.id,
                        error = %err,
                        "Failed locking tenant GDPR generation during existing-alert recovery; retrying"
                    );
                    return ApplyPlanOutcome::TransientPgError;
                }
            }
        }

        if let Err(err) = persist_review_row_durable_in_tx(&mut tx, rule, &plan.matched_events).await
        {
            tracing::warn!(
                rule_id = %rule.id,
                alert_id = %existing_alert.id,
                error = %err,
                "Transient PG error persisting review row during existing-alert recovery; retrying"
            );
            return ApplyPlanOutcome::TransientPgError;
        }

        let mut finding_inserted = false;
        if let Some(mut finding) = plan.finding_2004.take() {
            stamp_alert_uid_on_finding(&mut finding, existing_alert.id);
            let dedup_key = format!("alert:{}", existing_alert.id);
            match persist_finding_outbox_idempotent_in_tx(
                &mut tx,
                plan.tenant_id.as_deref(),
                &finding,
                &dedup_key,
                Some(existing_alert.id),
            )
            .await
            {
                Ok(inserted) => finding_inserted = inserted,
                Err(err) => {
                    tracing::warn!(
                        rule_id = %rule.id,
                        alert_id = %existing_alert.id,
                        error = %err,
                        "Transient PG error persisting finding outbox row during existing-alert recovery; retrying"
                    );
                    return ApplyPlanOutcome::TransientPgError;
                }
            }
        }

        let within_hook_window =
            Utc::now().signed_duration_since(existing_alert.created_at) <= chrono::Duration::days(6);
        if within_hook_window {
            if let Err(err) =
                record_alert_hook_obligation_in_tx(&mut tx, existing_alert.id, rule.id).await
            {
                tracing::warn!(
                    rule_id = %rule.id,
                    alert_id = %existing_alert.id,
                    error = %err,
                    "Transient PG error recording hook obligation during existing-alert recovery; retrying"
                );
                return ApplyPlanOutcome::TransientPgError;
            }
        }

        if let Err(err) = tx.commit().await {
            tracing::warn!(
                rule_id = %rule.id,
                alert_id = %existing_alert.id,
                error = %err,
                "Transient PG error committing existing-alert recovery transaction; retrying"
            );
            return ApplyPlanOutcome::TransientPgError;
        }

        if finding_inserted {
            self.findings_outbox_maybe_rows
                .store(true, Ordering::Release);
        }

        if within_hook_window {
            if let Err(err) = self
                .dispatch_pending_alert_hooks_idempotent_with_cache(
                    rule,
                    rule_repo,
                    existing_alert,
                    false,
                    hook_cache,
                )
                .await
            {
                tracing::warn!(
                    rule_id = %rule.id,
                    alert_id = %existing_alert.id,
                    error = %err,
                    "Transient error dispatching pending alert hooks during existing-alert recovery; retrying"
                );
                return ApplyPlanOutcome::TransientPgError;
            }
        }

        *pg_deduped += 1;
        ApplyPlanOutcome::Committed
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_plan_with_options(
        &self,
        rule: &DetectionRule,
        mut plan: NanoSignalPlan,
        rule_repo: &DetectionRuleRepository,
        alert_repo: &AlertRepository,
        pending_findings: &mut HashMap<Option<String>, Vec<Value>>,
        review_rows: &mut Vec<(DetectionRule, Vec<Value>)>,
        alerts_created: &mut usize,
        live_matches_recorded: &mut usize,
        window_deduped: &mut usize,
        pg_deduped: &mut usize,
        mode_skipped: &mut usize,
        rule_missing: &mut usize,
        opts: ApplyPlanDeliveryOptions<'_>,
        mut stats_batch: Option<&mut CoalescedRuleStats>,
        hook_cache: Option<&BatchHookCache>,
        pool_io_outage: &mut bool,
    ) -> ApplyPlanOutcome {
        let today = Utc::now().date_naive();
        let match_count_i64 = i64::try_from(plan.match_count.max(1)).unwrap_or(i64::MAX);

        match plan.outcome {
            NanoSignalOutcome::RuleMissing => {
                *rule_missing += 1;
                return ApplyPlanOutcome::Committed;
            }
            NanoSignalOutcome::ModeSkipped => {
                *mode_skipped += 1;
                return ApplyPlanOutcome::Committed;
            }
            NanoSignalOutcome::WindowDeduped
            | NanoSignalOutcome::LiveMatchReady
            | NanoSignalOutcome::AlertReady => {
                // Non-transactional (Tier-1 scheduled) path still re-verifies tenant GDPR
                // generation before materialization; the transactional Tier-0 path below
                // additionally acquires `FOR SHARE` on `nanostore_gdpr_tenant_generations`
                // INSIDE the alert/outbox transaction (`P0-09`).
                if !opts.durable_outbox_before_commit {
                    if let Some((tenant, expected_gen)) = opts.gdpr_tenant_and_expected_gen {
                        let enforce = opts.strict_durable_live_outbox
                            || matches!(plan.outcome, NanoSignalOutcome::AlertReady);
                        match nanosiem_core::gdpr::nanostore_jobs::current_tenant_gdpr_generation(
                            &self.pg_pool,
                            tenant,
                        )
                        .await
                        {
                            Ok(cur_gen) if cur_gen != expected_gen => {
                                tracing::info!(
                                    tenant,
                                    expected_gen,
                                    cur_gen,
                                    rule_id = %rule.id,
                                    "Tenant GDPR erasure generation advanced while signal was in flight; releasing claim for scrub retry"
                                );
                                return ApplyPlanOutcome::TransientPgError;
                            }
                            Ok(_) => {}
                            Err(err) if enforce => {
                                tracing::warn!(
                                    tenant,
                                    rule_id = %rule.id,
                                    error = %err,
                                    "GDPR erasure generation fence check failed before alert/finding materialization; holding signal for retry"
                                );
                                return ApplyPlanOutcome::TransientPgError;
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
        }

        if opts.durable_outbox_before_commit {
            self.ensure_durable_delivery_tables().await;
        }

        match plan.outcome {
            NanoSignalOutcome::RuleMissing | NanoSignalOutcome::ModeSkipped => {
                return ApplyPlanOutcome::Committed;
            }
            NanoSignalOutcome::WindowDeduped => {
                if opts.durable_outbox_before_commit && opts.strict_durable_live_outbox {
                    let mut tx = match self.pg_pool.begin().await {
                        Ok(tx) => tx,
                        Err(err) => {
                            if is_pool_or_io_error(&err) {
                                *pool_io_outage = true;
                            }
                            tracing::warn!(
                                rule_id = %rule.id,
                                error = %err,
                                "Failed starting PG tx for WindowDeduped review row; retrying"
                            );
                            return ApplyPlanOutcome::TransientPgError;
                        }
                    };
                    if let Some((tenant, expected_gen)) = opts.gdpr_tenant_and_expected_gen {
                        match nanosiem_core::gdpr::nanostore_jobs::lock_and_verify_tenant_gdpr_generation_in_tx(
                            &mut tx,
                            tenant,
                            expected_gen,
                        )
                        .await
                        {
                            Ok(true) => {}
                            Ok(false) => {
                                tracing::info!(
                                    tenant,
                                    expected_gen,
                                    rule_id = %rule.id,
                                    "Tenant GDPR erasure generation advanced before WindowDeduped review commit; retrying"
                                );
                                return ApplyPlanOutcome::TransientPgError;
                            }
                            Err(err) => {
                                tracing::warn!(
                                    tenant,
                                    rule_id = %rule.id,
                                    error = %err,
                                    "GDPR generation lock failed for WindowDeduped review row; retrying"
                                );
                                return ApplyPlanOutcome::TransientPgError;
                            }
                        }
                    }
                    if let Err(err) =
                        persist_review_row_durable_in_tx(&mut tx, rule, &plan.matched_events).await
                    {
                        tracing::warn!(
                            rule_id = %rule.id,
                            error = %err,
                            "Failed persisting review row durably before Tier-0 signal ack; retrying"
                        );
                        return ApplyPlanOutcome::TransientPgError;
                    }
                    if let Err(err) = tx.commit().await {
                        tracing::warn!(
                            rule_id = %rule.id,
                            error = %err,
                            "Failed committing WindowDeduped review tx; retrying"
                        );
                        return ApplyPlanOutcome::TransientPgError;
                    }
                } else {
                    buffer_review_events(review_rows, rule, &plan.matched_events);
                }
                *window_deduped += 1;
                match rule.mode {
                    RuleMode::Alerting => {
                        if let Some(batch) = stats_batch.as_deref_mut() {
                            batch.record_alerting(rule.id, today, match_count_i64, 0);
                        } else {
                            let _ = rule_repo
                                .update_execution_stats(rule.id, match_count_i64)
                                .await;
                            let _ = rule_repo
                                .record_daily_stats(rule.id, today, match_count_i64, 0)
                                .await;
                        }
                    }
                    RuleMode::Live => {
                        if let Some(batch) = stats_batch.as_deref_mut() {
                            batch.record_live(rule.id, today, match_count_i64);
                        } else {
                            let _ = rule_repo
                                .update_live_match_count(rule.id, match_count_i64)
                                .await;
                            let _ = rule_repo
                                .record_daily_stats(rule.id, today, match_count_i64, 0)
                                .await;
                        }
                    }
                    RuleMode::Staging | RuleMode::Paused => {}
                }
                return ApplyPlanOutcome::Committed;
            }
            NanoSignalOutcome::LiveMatchReady => {
                let fusion_lineage = if opts.durable_outbox_before_commit {
                    "nanostore_tier0"
                } else {
                    "nanostore_finding"
                };
                let pending_fusion_entry = build_fusion_inbox_entry_from_nano_plan(
                    rule,
                    &plan,
                    rule_repo,
                    hook_cache,
                    fusion_lineage,
                    None,
                )
                .await;
                if opts.durable_outbox_before_commit {
                    let mut tx = match self.pg_pool.begin().await {
                        Ok(tx) => tx,
                        Err(err) => {
                            if is_pool_or_io_error(&err) {
                                *pool_io_outage = true;
                            }
                            if opts.strict_durable_live_outbox {
                                tracing::warn!(
                                    rule_id = %rule.id,
                                    error = %err,
                                    "Failed starting PG tx for LiveMatchReady durable outbox; holding watermark/claim"
                                );
                                return ApplyPlanOutcome::TransientPgError;
                            }
                            buffer_review_events(review_rows, rule, &plan.matched_events);
                            if let Some(finding) = plan.finding_2004.take() {
                                pending_findings
                                    .entry(plan.tenant_id.clone())
                                    .or_default()
                                    .push(finding);
                            }
                            *live_matches_recorded += 1;
                            return ApplyPlanOutcome::Committed;
                        }
                    };
                    if let Some((tenant, expected_gen)) = opts.gdpr_tenant_and_expected_gen {
                        match nanosiem_core::gdpr::nanostore_jobs::lock_and_verify_tenant_gdpr_generation_in_tx(
                            &mut tx,
                            tenant,
                            expected_gen,
                        )
                        .await
                        {
                            Ok(true) => {}
                            Ok(false) => {
                                tracing::info!(
                                    tenant,
                                    expected_gen,
                                    rule_id = %rule.id,
                                    "Tenant GDPR erasure generation advanced before LiveMatchReady commit; retrying"
                                );
                                return ApplyPlanOutcome::TransientPgError;
                            }
                            Err(err) => {
                                tracing::warn!(
                                    tenant,
                                    rule_id = %rule.id,
                                    error = %err,
                                    "GDPR generation lock failed for LiveMatchReady; retrying"
                                );
                                return ApplyPlanOutcome::TransientPgError;
                            }
                        }
                    }
                    if let Err(err) =
                        persist_review_row_durable_in_tx(&mut tx, rule, &plan.matched_events).await
                    {
                        if opts.strict_durable_live_outbox {
                            tracing::warn!(
                                rule_id = %rule.id,
                                error = %err,
                                "Failed persisting Live review row durably before Tier-0 signal ack; retrying"
                            );
                            return ApplyPlanOutcome::TransientPgError;
                        }
                        buffer_review_events(review_rows, rule, &plan.matched_events);
                    }
                    let mut finding_inserted = false;
                    if let Some(mut finding) = plan.finding_2004.take() {
                        let dedup_key = live_finding_dedup_key(
                            opts.signal_identity,
                            rule.id,
                            plan.dedup_hash.as_deref(),
                        );
                        stamp_finding_uid_str(&mut finding, &dedup_key);
                        match persist_finding_outbox_idempotent_in_tx(
                            &mut tx,
                            plan.tenant_id.as_deref(),
                            &finding,
                            &dedup_key,
                            None,
                        )
                        .await
                        {
                            Ok(inserted) => {
                                finding_inserted = inserted;
                            }
                            Err(err) => {
                                if opts.strict_durable_live_outbox {
                                    tracing::warn!(
                                        rule_id = %rule.id,
                                        dedup_key = %dedup_key,
                                        error = %err,
                                        "Failed persisting Live class 2004 finding to durable outbox before Tier-0 signal ack; retrying"
                                    );
                                    return ApplyPlanOutcome::TransientPgError;
                                }
                                pending_findings
                                    .entry(plan.tenant_id.clone())
                                    .or_default()
                                    .push(finding);
                            }
                        }
                    }
                    if let Err(err) = tx.commit().await {
                        if is_pool_or_io_error(&err) {
                            *pool_io_outage = true;
                        }
                        if opts.strict_durable_live_outbox {
                            tracing::warn!(
                                rule_id = %rule.id,
                                error = %err,
                                "Failed committing LiveMatchReady durable outbox tx; retrying"
                            );
                            return ApplyPlanOutcome::TransientPgError;
                        }
                    }
                    if finding_inserted {
                        self.findings_outbox_maybe_rows
                            .store(true, Ordering::Release);
                    }
                } else {
                    buffer_review_events(review_rows, rule, &plan.matched_events);
                    if let Some(finding) = plan.finding_2004.take() {
                        pending_findings
                            .entry(plan.tenant_id.clone())
                            .or_default()
                            .push(finding);
                    }
                }
                *live_matches_recorded += 1;
                if let Some(batch) = stats_batch.as_deref_mut() {
                    batch.record_live(rule.id, today, match_count_i64);
                } else {
                    if let Err(err) = rule_repo
                        .update_live_match_count(rule.id, match_count_i64)
                        .await
                    {
                        tracing::warn!(rule_id = %rule.id, error = %err, "Failed to update live match stats");
                    }
                    if let Err(err) = rule_repo
                        .record_daily_stats(rule.id, today, match_count_i64, 0)
                        .await
                    {
                        tracing::warn!(rule_id = %rule.id, error = %err, "Failed to update live daily stats");
                    }
                }
                if let Some(entry) = pending_fusion_entry {
                    if let Err(err) = nanosiem_core::fusion::EntityFusionRepository::new(
                        self.pg_pool.clone(),
                    )
                    .enqueue_inbox_entry(&entry)
                    .await
                    {
                        tracing::debug!(
                            rule_id = %rule.id,
                            error = %format!("{err:#}"),
                            "Best-effort LiveMatchReady fan-out to entity_fusion_inbox failed"
                        );
                    }
                }
                return ApplyPlanOutcome::Committed;
            }
            NanoSignalOutcome::AlertReady => {}
        }

        // Alerting path: build bounded alert payload with RBAC provenance preserved.
        let new_alert = build_bounded_new_alert(rule, &plan, match_count_i64);
        let fusion_lineage = if opts.durable_outbox_before_commit {
            "nanostore_tier0"
        } else {
            "nanostore_finding"
        };
        let pending_fusion_entry = build_fusion_inbox_entry_from_nano_plan(
            rule,
            &plan,
            rule_repo,
            hook_cache,
            fusion_lineage,
            None,
        )
        .await;

        if opts.durable_outbox_before_commit {
            // P0-09 + P1-05 + NEW-P1-06: Serialize alert + review + finding outbox + hook
            // obligation atomically in ONE PostgreSQL transaction under a `FOR SHARE` lock on
            // `nanostore_gdpr_tenant_generations`, then dispatch case/webhook hooks idempotently
            // BEFORE returning `Committed`!
            let mut tx = match self.pg_pool.begin().await {
                Ok(tx) => tx,
                Err(err) => {
                    if is_pool_or_io_error(&err) {
                        *pool_io_outage = true;
                    }
                    tracing::warn!(
                        rule_id = %rule.id,
                        rule_name = %rule.name,
                        error = %err,
                        "Transient PostgreSQL error starting alert transaction; holding watermark & suppression for retry"
                    );
                    return ApplyPlanOutcome::TransientPgError;
                }
            };

            if let Some((tenant, expected_gen)) = opts.gdpr_tenant_and_expected_gen {
                match nanosiem_core::gdpr::nanostore_jobs::lock_and_verify_tenant_gdpr_generation_in_tx(
                    &mut tx,
                    tenant,
                    expected_gen,
                )
                .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::info!(
                            tenant,
                            expected_gen,
                            rule_id = %rule.id,
                            "Tenant GDPR erasure generation advanced before atomic alert commit; releasing claim for scrub retry"
                        );
                        return ApplyPlanOutcome::TransientPgError;
                    }
                    Err(err) => {
                        tracing::warn!(
                            tenant,
                            rule_id = %rule.id,
                            error = %err,
                            "Failed locking tenant GDPR generation in alert transaction; holding signal for retry"
                        );
                        return ApplyPlanOutcome::TransientPgError;
                    }
                }
            }

            match insert_alert_in_tx(&mut tx, &new_alert).await {
                Ok(Ok(created_alert)) => {
                    if let Err(err) =
                        persist_review_row_durable_in_tx(&mut tx, rule, &plan.matched_events).await
                    {
                        tracing::warn!(
                            rule_id = %rule.id,
                            alert_id = %created_alert.id,
                            error = %err,
                            "Transient PG error persisting review row in alert tx; rolling back & retrying"
                        );
                        return ApplyPlanOutcome::TransientPgError;
                    }
                    let mut finding_inserted = false;
                    if let Some(mut finding) = plan.finding_2004.take() {
                        stamp_alert_uid_on_finding(&mut finding, created_alert.id);
                        let dedup_key = format!("alert:{}", created_alert.id);
                        match persist_finding_outbox_idempotent_in_tx(
                            &mut tx,
                            plan.tenant_id.as_deref(),
                            &finding,
                            &dedup_key,
                            Some(created_alert.id),
                        )
                        .await
                        {
                            Ok(inserted) => finding_inserted = inserted,
                            Err(err) => {
                                tracing::warn!(
                                    rule_id = %rule.id,
                                    alert_id = %created_alert.id,
                                    error = %err,
                                    "Transient PG error persisting class 2004 finding outbox in alert tx; rolling back & retrying"
                                );
                                return ApplyPlanOutcome::TransientPgError;
                            }
                        }
                    }
                    if let Err(err) =
                        record_alert_hook_obligation_in_tx(&mut tx, created_alert.id, rule.id).await
                    {
                        tracing::warn!(
                            rule_id = %rule.id,
                            alert_id = %created_alert.id,
                            error = %err,
                            "Transient PG error recording alert hook obligation in alert tx; rolling back & retrying"
                        );
                        return ApplyPlanOutcome::TransientPgError;
                    }
                    if let Err(err) = tx.commit().await {
                        tracing::warn!(
                            rule_id = %rule.id,
                            alert_id = %created_alert.id,
                            error = %err,
                            "Transient PG error committing atomic alert tx; retrying"
                        );
                        return ApplyPlanOutcome::TransientPgError;
                    }

                    *alerts_created += 1;
                    if finding_inserted {
                        self.findings_outbox_maybe_rows
                            .store(true, Ordering::Release);
                    }
                    if let Some(mut entry) = pending_fusion_entry {
                        entry.evidence_id = created_alert.id.to_string();
                        if let Err(err) = nanosiem_core::fusion::EntityFusionRepository::new(
                            self.pg_pool.clone(),
                        )
                        .enqueue_inbox_entry(&entry)
                        .await
                        {
                            tracing::debug!(
                                rule_id = %rule.id,
                                alert_id = %created_alert.id,
                                error = %format!("{err:#}"),
                                "Best-effort Tier-0 alert fan-out to entity_fusion_inbox failed"
                            );
                        }
                    }
                    if let Some(batch) = stats_batch.as_deref_mut() {
                        batch.record_alerting(rule.id, today, match_count_i64, 1);
                    } else {
                        if let Err(err) = rule_repo
                            .update_execution_stats(rule.id, match_count_i64)
                            .await
                        {
                            tracing::warn!(rule_id = %rule.id, error = %err, "Failed to update execution stats");
                        }
                        if let Err(err) = rule_repo
                            .record_daily_stats(rule.id, today, match_count_i64, 1)
                            .await
                        {
                            tracing::warn!(rule_id = %rule.id, error = %err, "Failed to update daily stats");
                        }
                    }

                    if let Err(err) = self
                        .dispatch_pending_alert_hooks_idempotent_with_cache(
                            rule,
                            rule_repo,
                            &created_alert,
                            true,
                            hook_cache,
                        )
                        .await
                    {
                        tracing::warn!(
                            rule_id = %rule.id,
                            alert_id = %created_alert.id,
                            error = %err,
                            "Transient error dispatching alert hooks after commit; holding signal for idempotent DuplicateAlert hook recovery"
                        );
                        return ApplyPlanOutcome::TransientPgError;
                    }
                    return ApplyPlanOutcome::Committed;
                }
                Ok(Err((dup_rule_id, dup_event_hash))) => {
                    // P1-05 + NEW-P1-06 crash-recovery path: a prior worker may have inserted the
                    // alert row and crashed BEFORE persisting `detection_matches`,
                    // `nanostore_findings_outbox`, or dispatching case/webhook hooks.
                    // Reconstruct & idempotently complete ALL obligations before acknowledging!
                    let existing_alert = match lookup_existing_alert_in_tx(
                        &mut tx,
                        dup_rule_id,
                        &dup_event_hash,
                    )
                    .await
                    {
                        Ok(a) => a,
                        Err(err) => {
                            tracing::warn!(
                                rule_id = %rule.id,
                                error = %err,
                                "Transient PG error looking up existing alert for DuplicateAlert recovery; retrying"
                            );
                            return ApplyPlanOutcome::TransientPgError;
                        }
                    };
                    if let Err(err) =
                        persist_review_row_durable_in_tx(&mut tx, rule, &plan.matched_events).await
                    {
                        tracing::warn!(
                            rule_id = %rule.id,
                            error = %err,
                            "Transient PG error persisting review row on DuplicateAlert replay; retrying"
                        );
                        return ApplyPlanOutcome::TransientPgError;
                    }
                    let mut finding_inserted = false;
                    let mut within_hook_window = false;
                    if let Some(ref existing) = existing_alert {
                        if let Some(mut finding) = plan.finding_2004.take() {
                            stamp_alert_uid_on_finding(&mut finding, existing.id);
                            let dedup_key = format!("alert:{}", existing.id);
                            match persist_finding_outbox_idempotent_in_tx(
                                &mut tx,
                                plan.tenant_id.as_deref(),
                                &finding,
                                &dedup_key,
                                Some(existing.id),
                            )
                            .await
                            {
                                Ok(inserted) => finding_inserted = inserted,
                                Err(err) => {
                                    tracing::warn!(
                                        rule_id = %rule.id,
                                        alert_id = %existing.id,
                                        error = %err,
                                        "Transient PG error persisting reconstructed finding outbox row on DuplicateAlert replay; retrying"
                                    );
                                    return ApplyPlanOutcome::TransientPgError;
                                }
                            }
                        }
                        within_hook_window = Utc::now().signed_duration_since(existing.created_at)
                            <= chrono::Duration::days(6);
                        if within_hook_window {
                            if let Err(err) =
                                record_alert_hook_obligation_in_tx(&mut tx, existing.id, rule.id)
                                    .await
                            {
                                tracing::warn!(
                                    rule_id = %rule.id,
                                    alert_id = %existing.id,
                                    error = %err,
                                    "Transient PG error recording hook obligation on DuplicateAlert replay; retrying"
                                );
                                return ApplyPlanOutcome::TransientPgError;
                            }
                        }
                    }
                    if let Err(err) = tx.commit().await {
                        tracing::warn!(
                            rule_id = %rule.id,
                            error = %err,
                            "Transient PG error committing DuplicateAlert recovery tx; retrying"
                        );
                        return ApplyPlanOutcome::TransientPgError;
                    }
                    if finding_inserted {
                        self.findings_outbox_maybe_rows
                            .store(true, Ordering::Release);
                    }
                    if let Some(ref existing) = existing_alert {
                        if within_hook_window {
                            if let Err(err) = self
                                .dispatch_pending_alert_hooks_idempotent_with_cache(
                                    rule,
                                    rule_repo,
                                    existing,
                                    false,
                                    hook_cache,
                                )
                                .await
                            {
                                tracing::warn!(
                                    rule_id = %rule.id,
                                    alert_id = %existing.id,
                                    error = %err,
                                    "Transient error dispatching unfinished hooks on DuplicateAlert replay; retrying"
                                );
                                return ApplyPlanOutcome::TransientPgError;
                            }
                        }
                    }
                    *pg_deduped += 1;
                    if matches!(rule.alert_mode, AlertMode::Grouped) {
                        if let Some(batch) = stats_batch.as_deref_mut() {
                            batch.record_alerting(rule.id, today, match_count_i64, 0);
                        } else {
                            let _ = rule_repo
                                .update_execution_stats(rule.id, match_count_i64)
                                .await;
                            let _ = rule_repo
                                .record_daily_stats(rule.id, today, match_count_i64, 0)
                                .await;
                        }
                    }
                    return ApplyPlanOutcome::Committed;
                }
                Err(err) => {
                    if is_anyhow_pool_or_io_error(&err) {
                        *pool_io_outage = true;
                    }
                    tracing::warn!(
                        rule_id = %rule.id,
                        rule_name = %rule.name,
                        error = %err,
                        "Transient PostgreSQL error persisting nanostore alert; holding watermark & suppression for retry"
                    );
                    return ApplyPlanOutcome::TransientPgError;
                }
            }
        }

        // Non-Tier-0 (Tier-1 scheduled) alerting path.
        let created_alert = match alert_repo.create(&new_alert).await {
            Ok(alert) => {
                *alerts_created += 1;
                alert
            }
            Err(AlertRepositoryError::DuplicateAlert(_, _)) => {
                buffer_review_events(review_rows, rule, &plan.matched_events);
                *pg_deduped += 1;
                if matches!(rule.alert_mode, AlertMode::Grouped) {
                    if let Some(batch) = stats_batch.as_deref_mut() {
                        batch.record_alerting(rule.id, today, match_count_i64, 0);
                    } else {
                        let _ = rule_repo
                            .update_execution_stats(rule.id, match_count_i64)
                            .await;
                        let _ = rule_repo
                            .record_daily_stats(rule.id, today, match_count_i64, 0)
                            .await;
                    }
                }
                return ApplyPlanOutcome::Committed;
            }
            Err(err) => {
                if matches!(&err, AlertRepositoryError::DatabaseError(db_err) if is_pool_or_io_error(db_err))
                {
                    *pool_io_outage = true;
                }
                tracing::warn!(
                    rule_id = %rule.id,
                    rule_name = %rule.name,
                    error = %err,
                    "Transient PostgreSQL error persisting nanostore alert; holding watermark & suppression for retry"
                );
                return ApplyPlanOutcome::TransientPgError;
            }
        };

        buffer_review_events(review_rows, rule, &plan.matched_events);
        // Stamp the created PostgreSQL alert UUID onto the OCSF 2004 finding for exact cross-linking.
        if let Some(mut finding) = plan.finding_2004.take() {
            stamp_alert_uid_on_finding(&mut finding, created_alert.id);
            pending_findings
                .entry(plan.tenant_id.clone())
                .or_default()
                .push(finding);
        }

        if let Some(batch) = stats_batch.as_deref_mut() {
            batch.record_alerting(rule.id, today, match_count_i64, 1);
        } else {
            if let Err(err) = rule_repo
                .update_execution_stats(rule.id, match_count_i64)
                .await
            {
                tracing::warn!(rule_id = %rule.id, error = %err, "Failed to update execution stats");
            }
            if let Err(err) = rule_repo
                .record_daily_stats(rule.id, today, match_count_i64, 1)
                .await
            {
                tracing::warn!(rule_id = %rule.id, error = %err, "Failed to update daily stats");
            }
        }

        // Fire case grouping, shadow investigation (new cases only), and webhooks.
        let _ = self
            .dispatch_alert_hooks_with_cache(rule, rule_repo, &created_alert, false, hook_cache)
            .await;
        if let Some(mut entry) = pending_fusion_entry {
            entry.evidence_id = created_alert.id.to_string();
            if let Err(err) =
                nanosiem_core::fusion::EntityFusionRepository::new(self.pg_pool.clone())
                    .enqueue_inbox_entry(&entry)
                    .await
            {
                tracing::debug!(
                    rule_id = %rule.id,
                    alert_id = %created_alert.id,
                    error = %format!("{err:#}"),
                    "Best-effort Tier-1 alert fan-out to entity_fusion_inbox failed"
                );
            }
        }
        ApplyPlanOutcome::Committed
    }

    /// Idempotently execute post-alert hooks (case grouping, shadow investigation, webhooks)
    /// backed by `nanostore_alert_hook_outbox` (`NEW-P1-06`).
    ///
    /// - Atomically claims the pending outbox row (`UPDATE ... SET claimed_at = NOW() WHERE ...
    ///   AND (claimed_at IS NULL OR claimed_at < NOW() - INTERVAL '120 seconds') RETURNING
    ///   alert_id`, falling back to `FOR UPDATE SKIP LOCKED` on pre-`claimed_at` schemas) so two
    ///   concurrent readers can NEVER double-send case/webhook hooks!
    /// - If `dispatched_at IS NOT NULL`, skips re-firing so duplicate retries never double-fire.
    /// - If another worker actively holds the claim lease, returns `Err` so the caller retries
    ///   without double-sending OR prematurely acking before hooks finish.
    /// - If case grouping or webhook preflight fails transiently, releases `claimed_at = NULL`,
    ///   leaves `dispatched_at = NULL`, and propagates `Err` cleanly!
    #[doc(hidden)]
    pub async fn dispatch_pending_alert_hooks_idempotent(
        &self,
        rule: &DetectionRule,
        rule_repo: &DetectionRuleRepository,
        alert: &Alert,
        is_fresh_alert: bool,
    ) -> Result<()> {
        self.dispatch_pending_alert_hooks_idempotent_with_cache(
            rule,
            rule_repo,
            alert,
            is_fresh_alert,
            None,
        )
        .await
    }

    async fn dispatch_pending_alert_hooks_idempotent_with_cache(
        &self,
        rule: &DetectionRule,
        rule_repo: &DetectionRuleRepository,
        alert: &Alert,
        is_fresh_alert: bool,
        hook_cache: Option<&BatchHookCache>,
    ) -> Result<()> {
        let claim_res = sqlx::query_scalar::<_, Uuid>(
            "UPDATE nanostore_alert_hook_outbox \
             SET claimed_at = NOW() \
             WHERE alert_id = $1 \
               AND dispatched_at IS NULL \
               AND (claimed_at IS NULL OR claimed_at < NOW() - INTERVAL '120 seconds') \
             RETURNING alert_id",
        )
        .bind(alert.id)
        .fetch_optional(&self.pg_pool)
        .await;

        match claim_res {
            Ok(Some(_claimed_id)) => {
                match self
                    .dispatch_alert_hooks_with_cache(rule, rule_repo, alert, true, hook_cache)
                    .await
                {
                    Ok(()) => {
                        if let Err(err) = sqlx::query(
                            "UPDATE nanostore_alert_hook_outbox \
                             SET dispatched_at = NOW(), claimed_at = NULL \
                             WHERE alert_id = $1 AND dispatched_at IS NULL",
                        )
                        .bind(alert.id)
                        .execute(&self.pg_pool)
                        .await
                        {
                            tracing::warn!(
                                alert_id = %alert.id,
                                error = %err,
                                "Failed marking nanostore_alert_hook_outbox.dispatched_at after hook dispatch"
                            );
                        }
                        Ok(())
                    }
                    Err(err) => {
                        let _ = sqlx::query(
                            "UPDATE nanostore_alert_hook_outbox \
                             SET claimed_at = NULL \
                             WHERE alert_id = $1 AND dispatched_at IS NULL",
                        )
                        .bind(alert.id)
                        .execute(&self.pg_pool)
                        .await;
                        Err(err)
                    }
                }
            }
            Ok(None) => {
                // Row was either already dispatched, actively claimed by a concurrent worker, or absent.
                let inspect = sqlx::query_as::<_, (Option<DateTime<Utc>>, Option<DateTime<Utc>>)>(
                    "SELECT dispatched_at, claimed_at FROM nanostore_alert_hook_outbox WHERE alert_id = $1",
                )
                .bind(alert.id)
                .fetch_optional(&self.pg_pool)
                .await
                .map_err(|e| anyhow!("inspect nanostore_alert_hook_outbox for alert {}: {e}", alert.id))?;
                match inspect {
                    Some((Some(_dispatched_at), _)) => Ok(()),
                    Some((None, Some(_claimed_at))) => Err(anyhow!(
                        "alert hook obligation for {} is actively claimed by another worker; deferring completion",
                        alert.id
                    )),
                    Some((None, None)) => Err(anyhow!(
                        "alert hook obligation for {} could not be claimed due to concurrent update; retrying",
                        alert.id
                    )),
                    None => {
                        if is_fresh_alert {
                            let _ = self
                                .dispatch_alert_hooks_with_cache(
                                    rule,
                                    rule_repo,
                                    alert,
                                    false,
                                    hook_cache,
                                )
                                .await;
                        }
                        Ok(())
                    }
                }
            }
            Err(err)
                if nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
            {
                // N-1 fallback for schemas with `nanostore_alert_hook_outbox` before `claimed_at`:
                // serialize with a row lock (`FOR UPDATE SKIP LOCKED`) so concurrent readers never
                // double-fire hooks!
                let mut tx = self
                    .pg_pool
                    .begin()
                    .await
                    .map_err(|e| anyhow!("begin fallback alert hook tx for {}: {e}", alert.id))?;
                let locked = sqlx::query_as::<_, (Option<DateTime<Utc>>,)>(
                    "SELECT dispatched_at FROM nanostore_alert_hook_outbox \
                     WHERE alert_id = $1 \
                     FOR UPDATE SKIP LOCKED",
                )
                .bind(alert.id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| anyhow!("lock nanostore_alert_hook_outbox for {}: {e}", alert.id))?;
                match locked {
                    Some((Some(_),)) => {
                        let _ = tx.commit().await;
                        Ok(())
                    }
                    Some((None,)) => {
                        self.dispatch_alert_hooks_with_cache(
                            rule,
                            rule_repo,
                            alert,
                            true,
                            hook_cache,
                        )
                        .await?;
                        sqlx::query(
                            "UPDATE nanostore_alert_hook_outbox \
                             SET dispatched_at = NOW() \
                             WHERE alert_id = $1 AND dispatched_at IS NULL",
                        )
                        .bind(alert.id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            anyhow!(
                                "mark dispatched_at in fallback hook tx for {}: {e}",
                                alert.id
                            )
                        })?;
                        let _ = tx.commit().await;
                        Ok(())
                    }
                    None => {
                        let _ = tx.rollback().await;
                        let exists: Option<(Option<DateTime<Utc>>,)> = sqlx::query_as(
                            "SELECT dispatched_at FROM nanostore_alert_hook_outbox WHERE alert_id = $1",
                        )
                        .bind(alert.id)
                        .fetch_optional(&self.pg_pool)
                        .await
                        .map_err(|e| {
                            anyhow!("recheck nanostore_alert_hook_outbox for {}: {e}", alert.id)
                        })?;
                        match exists {
                            Some((Some(_),)) => Ok(()),
                            Some((None,)) => Err(anyhow!(
                                "alert hook obligation for {} is locked by another worker; deferring completion",
                                alert.id
                            )),
                            None => {
                                if is_fresh_alert {
                                    let _ = self
                                        .dispatch_alert_hooks_with_cache(
                                            rule,
                                            rule_repo,
                                            alert,
                                            false,
                                            hook_cache,
                                        )
                                        .await;
                                }
                                Ok(())
                            }
                        }
                    }
                }
            }
            Err(err)
                if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
            {
                // N-1 pre-migration-427 schema: run hooks on fresh insert only.
                if is_fresh_alert {
                    let _ = self
                        .dispatch_alert_hooks_with_cache(rule, rule_repo, alert, false, hook_cache)
                        .await;
                }
                Ok(())
            }
            Err(err) => Err(anyhow!(
                "claim nanostore_alert_hook_outbox for alert {}: {err}",
                alert.id
            )),
        }
    }

    /// Independent durable drain for stranded pending `nanostore_alert_hook_outbox` obligations
    /// (`NEW-P1-06`), atomically claiming lease-expired or unclaimed rows with `FOR UPDATE SKIP
    /// LOCKED` so crash + rule-change can never permanently strand post-alert case/webhook hooks.
    #[doc(hidden)]
    pub async fn drain_pending_alert_hooks(
        &self,
        rules_by_id: &HashMap<String, &DetectionRule>,
        rule_repo: &DetectionRuleRepository,
    ) {
        self.sweep_alert_hooks(rules_by_id, rule_repo).await;
    }

    /// [`Self::drain_pending_alert_hooks`]; `true` when rows may be left, so the next tick
    /// should look again.
    async fn sweep_alert_hooks(
        &self,
        rules_by_id: &HashMap<String, &DetectionRule>,
        rule_repo: &DetectionRuleRepository,
    ) -> bool {
        const DRAIN_LIMIT: i64 = 32;
        let claimed_rows = match sqlx::query_as::<_, (Uuid, Uuid, DateTime<Utc>)>(
            "WITH to_claim AS ( \
                 SELECT alert_id \
                 FROM nanostore_alert_hook_outbox \
                 WHERE dispatched_at IS NULL \
                   AND (claimed_at IS NULL OR claimed_at < NOW() - INTERVAL '120 seconds') \
                 ORDER BY created_at ASC \
                 LIMIT $1 \
                 FOR UPDATE SKIP LOCKED \
             ) \
             UPDATE nanostore_alert_hook_outbox o \
             SET claimed_at = NOW() \
             FROM to_claim c \
             WHERE o.alert_id = c.alert_id \
             RETURNING o.alert_id, o.rule_id, o.claimed_at",
        )
        .bind(DRAIN_LIMIT)
        .fetch_all(&self.pg_pool)
        .await
        {
            Ok(rows) => rows,
            Err(err)
                if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err)
                    || nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
            {
                return false;
            }
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "Skipped independent nanostore_alert_hook_outbox sweep due to transient PG error"
                );
                return true;
            }
        };

        if claimed_rows.is_empty() {
            return false;
        }

        // Batch-load all claimed alerts in ONE query instead of N serial lookups.
        let claimed_alert_ids: Vec<Uuid> = claimed_rows.iter().map(|(a, _, _)| *a).collect();
        let alerts_by_id: HashMap<Uuid, Alert> = match sqlx::query_as::<_, Alert>(
            "SELECT * FROM alerts WHERE id = ANY($1)",
        )
        .bind(&claimed_alert_ids)
        .fetch_all(&self.pg_pool)
        .await
        {
            Ok(rows) => rows.into_iter().map(|a| (a.id, a)).collect(),
            Err(err) => {
                tracing::warn!(
                    count = claimed_alert_ids.len(),
                    error = %err,
                    "Transient PG error batch-loading alerts for pending hook outbox drain; releasing claims"
                );
                let _ = sqlx::query(
                    "UPDATE nanostore_alert_hook_outbox SET claimed_at = NULL \
                     WHERE alert_id = ANY($1) AND dispatched_at IS NULL",
                )
                .bind(&claimed_alert_ids)
                .execute(&self.pg_pool)
                .await;
                return true;
            }
        };

        // Batch-load any rules not present in `rules_by_id` in ONE query.
        let missing_rule_ids: Vec<Uuid> = {
            let mut set = BTreeSet::new();
            for &(_, rule_id, _) in &claimed_rows {
                if !rules_by_id.contains_key(&rule_id.to_string()) {
                    set.insert(rule_id);
                }
            }
            set.into_iter().collect()
        };
        let mut fetched_rules: HashMap<Uuid, DetectionRule> = HashMap::new();
        let mut missing_rule_lookup_failed = false;
        if !missing_rule_ids.is_empty() {
            match batch_preload_rules(&self.pg_pool, &missing_rule_ids).await {
                Ok(map) => fetched_rules = map,
                Err(err) => {
                    tracing::warn!(
                        count = missing_rule_ids.len(),
                        error = %err,
                        "Transient PG error batch-loading rules for pending hook outbox drain; releasing claims for missing rules"
                    );
                    missing_rule_lookup_failed = true;
                }
            }
        }

        let mut retire_ids: Vec<Uuid> = Vec::new();
        let mut release_ids: Vec<Uuid> = Vec::new();
        let mut dispatchable: Vec<(Uuid, Uuid, DateTime<Utc>, DetectionRule, Alert)> = Vec::new();

        for (alert_id, rule_id, claimed_at) in claimed_rows {
            let Some(alert) = alerts_by_id.get(&alert_id).cloned() else {
                retire_ids.push(alert_id);
                continue;
            };
            let rule_opt: Option<&DetectionRule> = rules_by_id
                .get(&rule_id.to_string())
                .copied()
                .or_else(|| fetched_rules.get(&rule_id));
            match rule_opt {
                Some(rule) => {
                    dispatchable.push((alert_id, rule_id, claimed_at, rule.clone(), alert))
                }
                None if missing_rule_lookup_failed => release_ids.push(alert_id),
                None => retire_ids.push(alert_id),
            }
        }

        if !retire_ids.is_empty() {
            let _ = sqlx::query(
                "UPDATE nanostore_alert_hook_outbox SET dispatched_at = NOW(), claimed_at = NULL \
                 WHERE alert_id = ANY($1) AND dispatched_at IS NULL",
            )
            .bind(&retire_ids)
            .execute(&self.pg_pool)
            .await;
        }
        if !release_ids.is_empty() {
            let _ = sqlx::query(
                "UPDATE nanostore_alert_hook_outbox SET claimed_at = NULL \
                 WHERE alert_id = ANY($1) AND dispatched_at IS NULL",
            )
            .bind(&release_ids)
            .execute(&self.pg_pool)
            .await;
        }

        if dispatchable.is_empty() {
            return true;
        }

        let pool_max_conns = self.pg_pool.options().get_max_connections();
        let hook_cache = BatchHookCache::preload(
            self.webhook_service.as_ref(),
            rule_repo,
            pool_max_conns,
            &self.alert_hook_sem,
            dispatchable.iter().map(|(_, _, _, r, _)| r),
        )
        .await;
        let concurrency = resolve_alert_hook_concurrency(pool_max_conns);
        let lanes = partition_into_connected_lanes(dispatchable, |(_, _, _, rule, alert)| {
            alert_grouping_keys(rule, alert)
        });

        stream::iter(lanes)
            .map(|lane| {
                let rule_repo = &rule_repo;
                let hook_cache = &hook_cache;
                async move {
                    let _permit = self.alert_hook_sem.acquire().await.ok();
                    for (alert_id, rule_id, claimed_at, rule, alert) in lane {
                        // NEW-P1-06: Re-verify and renew lease ownership right before dispatching
                        // each row so a stall on an earlier item can NEVER double-dispatch a row
                        // already reclaimed by another worker after the 120s lease window!
                        let renewed = match sqlx::query_scalar::<_, DateTime<Utc>>(
                            "UPDATE nanostore_alert_hook_outbox \
                             SET claimed_at = NOW() \
                             WHERE alert_id = $1 AND dispatched_at IS NULL AND claimed_at = $2 \
                             RETURNING claimed_at",
                        )
                        .bind(alert_id)
                        .bind(claimed_at)
                        .fetch_optional(&self.pg_pool)
                        .await
                        {
                            Ok(Some(ts)) => ts,
                            Ok(None) | Err(_) => continue,
                        };
                        let _ = renewed;

                        match self
                            .dispatch_alert_hooks_with_cache(
                                &rule,
                                rule_repo,
                                &alert,
                                true,
                                Some(hook_cache),
                            )
                            .await
                        {
                            Ok(()) => {
                                let _ = sqlx::query(
                                    "UPDATE nanostore_alert_hook_outbox SET dispatched_at = NOW(), claimed_at = NULL \
                                     WHERE alert_id = $1 AND dispatched_at IS NULL",
                                )
                                .bind(alert_id)
                                .execute(&self.pg_pool)
                                .await;
                            }
                            Err(err) => {
                                tracing::warn!(
                                    alert_id = %alert_id,
                                    rule_id = %rule_id,
                                    error = %err,
                                    "Pending alert hook outbox dispatch failed; releasing claim for retry"
                                );
                                let _ = sqlx::query(
                                    "UPDATE nanostore_alert_hook_outbox SET claimed_at = NULL \
                                     WHERE alert_id = $1 AND dispatched_at IS NULL",
                                )
                                .bind(alert_id)
                                .execute(&self.pg_pool)
                                .await;
                            }
                        }
                    }
                }
            })
            .buffer_unordered(concurrency)
            .for_each(|()| async {})
            .await;
        true
    }

    async fn dispatch_alert_hooks_with_cache(
        &self,
        rule: &DetectionRule,
        rule_repo: &DetectionRuleRepository,
        alert: &Alert,
        defer_webhook_on_case_err: bool,
        hook_cache: Option<&BatchHookCache>,
    ) -> Result<()> {
        let case_permissions = match hook_cache
            .and_then(|cache| cache.resolve_cached_case_permissions(rule))
        {
            Some(perms) => perms,
            None => {
                let has_non_public_visibility = rule.case_visibility != "public";
                let has_assigned_group = rule.case_assigned_group.is_some();
                if has_non_public_visibility || has_assigned_group {
                    let case_groups = if has_non_public_visibility {
                        rule_repo.get_case_groups(rule.id).await.unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    Some(AlertCasePermissions {
                        visibility: rule.case_visibility.clone(),
                        group_ids: if case_groups.is_empty() {
                            None
                        } else {
                            Some(case_groups.iter().map(|g| g.id).collect())
                        },
                        assigned_group: rule.case_assigned_group,
                        playbook_selector_mode: rule.playbook_selector_mode.clone(),
                        playbook_id: rule.playbook_id,
                    })
                } else {
                    None
                }
            }
        };

        let case_res = self
            .case_grouping
            .group_alert(alert, Some(&rule.name), case_permissions)
            .await;
        let case_err = match case_res {
            Ok(Some(grouped)) => {
                tracing::info!(
                    alert_id = %alert.id,
                    case_id = %grouped.case_id,
                    case_number = grouped.case_number,
                    is_new_case = grouped.is_new_case,
                    "Nanostore alert grouped into case"
                );
                if grouped.is_new_case {
                    let _ = self
                        .shadow_investigation
                        .on_case_created(grouped.case_id, alert, grouped.notebook_id)
                        .await;
                }
                None
            }
            Ok(None) => None,
            Err(err) => {
                tracing::warn!(
                    alert_id = %alert.id,
                    error = %err,
                    "Failed to group nanostore alert into case"
                );
                Some(anyhow!(
                    "case grouping failed transiently for alert {}: {err}",
                    alert.id
                ))
            }
        };

        if defer_webhook_on_case_err {
            if let Some(err) = case_err {
                return Err(err);
            }
        }

        if let Some(ref webhook_service) = self.webhook_service {
            let severity_str = severity_label(rule.severity);
            let should_fire = match hook_cache.and_then(|c| c.enabled_webhooks.as_deref()) {
                Some(cached_webhooks) => any_cached_webhook_matches_alert(
                    cached_webhooks,
                    &alert.kind,
                    rule.id,
                    severity_str,
                ),
                None => {
                    // NEW-P1-06 + Fable R1 P2-5: either no batch cache was provided or preload
                    // failed transiently (`enabled_webhooks: None`). Preflight live so a transient
                    // preload failure retries cleanly instead of silently dropping webhooks for the
                    // entire batch, while still propagating any live DB failure.
                    let enabled_webhooks =
                        webhook_service.repo().list_enabled().await.map_err(|err| {
                            tracing::warn!(
                                alert_id = %alert.id,
                                rule_id = %rule.id,
                                error = %err,
                                "Failed loading enabled webhooks before alert hook dispatch; propagating error for retry"
                            );
                            anyhow!("load enabled webhooks for alert {}: {err}", alert.id)
                        })?;
                    any_cached_webhook_matches_alert(
                        &enabled_webhooks,
                        &alert.kind,
                        rule.id,
                        severity_str,
                    )
                }
            };
            if should_fire {
                let entity =
                    alert_primary_entity(rule.risk_entity_field.as_deref(), &alert.matched_events);
                webhook_service
                    .fire_alert(
                        alert.id,
                        &alert.kind,
                        Some(rule.id),
                        &rule.name,
                        severity_str,
                        entity,
                        &alert.matched_events,
                        alert.created_at,
                    )
                    .await;
            }
        }
        if let Some(err) = case_err {
            return Err(err);
        }
        Ok(())
    }

    /// Flush OCSF `1.10.0` `class_uid = 2004` Detection Findings to `nanostore` with bounded
    /// exponential-backoff retries, `<= 4 MiB` / `<= 250`-event HTTP chunking, HTTP 413 split /
    /// truncate / dead-letter protection, and a bounded in-memory pending retry queue drained on
    /// the next tick so transient HTTP failures never silently drop detection findings (`A4.3`, `D30-9`).
    pub async fn flush_findings_2004(
        &self,
        pending_by_tenant: HashMap<Option<String>, Vec<Value>>,
    ) -> usize {
        const FINDINGS_OUTBOX_MAX_CHUNK_ITEMS: usize = 250;
        const FINDINGS_OUTBOX_MAX_CHUNK_BYTES: usize = 4 * 1024 * 1024;
        self.flush_findings_2004_with_limits(
            pending_by_tenant,
            FINDINGS_OUTBOX_MAX_CHUNK_ITEMS,
            FINDINGS_OUTBOX_MAX_CHUNK_BYTES,
        )
        .await
    }

    #[doc(hidden)]
    pub async fn flush_findings_2004_with_limits(
        &self,
        pending_by_tenant: HashMap<Option<String>, Vec<Value>>,
        max_chunk_items: usize,
        max_chunk_bytes: usize,
    ) -> usize {
        let max_chunk_items = max_chunk_items.max(1);
        let max_chunk_bytes = max_chunk_bytes.max(1024);

        // Merge any durable Postgres outbox rows, previously buffered in-memory retry findings,
        // and freshly produced findings. Each `OutboxChunkItem` carries its OWN
        // `verified_gdpr_generation` (`R2-03`) alongside `(outbox_id, dedup_key, finding)` so
        // scrubbing/dropping chunk 1 at `g+1` can NEVER mark stale chunk 2 (still verified only
        // at `g`) as clean, every delivered HTTP chunk clears ONLY its own outbox rows
        // independently (D30-9), and durable outbox findings emit with per-finding stable
        // idempotency keys across post-crash regrouping (P1-05).
        let mut combined: HashMap<Option<String>, Vec<OutboxChunkItem>> = HashMap::new();
        // R2 A4.3 / Carbon-08 P1-1 / Carbon-16 P0-2 / Carbon-40 P0-2 / D30-9: acquire a
        // non-blocking session advisory lock ONLY long enough to load the outbox page, then
        // explicitly unlock and release the PG connection BEFORE any HTTP POSTs or exponential-
        // backoff retry sleeps! `ingest_ocsf_events` attaches a deterministic `Idempotency-Key`
        // per chunk and outbox `DELETE`s are idempotent, so releasing before HTTP prevents
        // pinning PG pool connections across slow/retrying HTTP calls and never self-deadlocks
        // 1-connection pools.
        const FINDINGS_OUTBOX_LOCK_KEY: i64 = 0x4E41_4E4F_4649_4E44;
        struct OutboxLockGuard {
            conn: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
        }
        impl OutboxLockGuard {
            async fn unlock(mut self) {
                if let Some(mut conn) = self.conn.take() {
                    let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
                        .bind(FINDINGS_OUTBOX_LOCK_KEY)
                        .execute(&mut *conn)
                        .await;
                }
            }
        }
        impl Drop for OutboxLockGuard {
            fn drop(&mut self) {
                if let Some(conn) = self.conn.take() {
                    // Detach so sqlx closes the physical session rather than returning a
                    // locked connection to the pool on cancellation/panic.
                    conn.detach();
                }
            }
        }

        const OUTBOX_PAGE: i64 = 1_000;
        let (loaded, got_lock) = {
            let mut outbox_lock_guard: Option<OutboxLockGuard> = match self.pg_pool.acquire().await {
                Ok(mut conn) => {
                    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
                        .bind(FINDINGS_OUTBOX_LOCK_KEY)
                        .fetch_one(&mut *conn)
                        .await
                        .unwrap_or(false);
                    if got {
                        Some(OutboxLockGuard { conn: Some(conn) })
                    } else {
                        None
                    }
                }
                Err(_) => None,
            };
            let got_lock = outbox_lock_guard.is_some();
            let loaded = if let Some(conn) = outbox_lock_guard
                .as_mut()
                .and_then(|g| g.conn.as_deref_mut())
            {
                self.load_findings_outbox_on(conn, OUTBOX_PAGE).await
            } else {
                Some(Vec::new())
            };
            // D30-9: always unlock and return the PG connection to the pool BEFORE HTTP I/O / backoffs!
            if let Some(guard) = outbox_lock_guard {
                guard.unlock().await;
            }
            (loaded, got_lock)
        };
        // Unknown (read failed) or a full page: there may be more rows.
        let mut outbox_maybe_more = !got_lock
            || loaded.as_ref().is_none_or(|v| v.len() as i64 >= OUTBOX_PAGE);
        let mut any_outbox_rows = false;
        for (id, tenant_hdr, dedup_key, finding) in loaded.unwrap_or_default() {
            any_outbox_rows = true;
            combined
                .entry(tenant_hdr)
                .or_default()
                .push(OutboxChunkItem {
                    outbox_id: Some(id),
                    dedup_key,
                    finding,
                    verified_gdpr_generation: None,
                });
        }
        {
            let mut queue = self
                .pending_findings_retry
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            while let Some((tenant_hdr, finding, _)) = queue.entries.pop_front() {
                combined
                    .entry(tenant_hdr)
                    .or_default()
                    .push(OutboxChunkItem {
                        outbox_id: None,
                        dedup_key: None,
                        finding,
                        verified_gdpr_generation: None,
                    });
            }
            queue.total_bytes = 0;
        }
        for (tenant_hdr, batch) in pending_by_tenant {
            if !batch.is_empty() {
                combined
                    .entry(tenant_hdr)
                    .or_default()
                    .extend(batch.into_iter().map(|finding| OutboxChunkItem {
                        outbox_id: None,
                        dedup_key: None,
                        finding,
                        verified_gdpr_generation: None,
                    }));
            }
        }

        // P0-09 Part C + R2-03: Re-apply active/recent GDPR erasure rules right before HTTP
        // POSTing class 2004 findings AND stamp EVERY individual `OutboxChunkItem` with its own
        // `verified_gdpr_generation` so EVERY chunk and EVERY retry independently re-verifies
        // its own generation before sending!
        let mut gdpr_fence_active = got_lock || any_outbox_rows;
        if !combined.is_empty() {
            let gens_res =
                nanosiem_core::gdpr::nanostore_jobs::load_all_tenant_gdpr_generations(&self.pg_pool)
                    .await;
            if gens_res.is_ok() {
                gdpr_fence_active = true;
            }
            let rules_res = nanosiem_core::gdpr::nanostore_jobs::load_active_gdpr_job_rules(
                &self.pg_pool,
                None,
                900,
            )
            .await;

            match (gens_res, rules_res) {
                (Ok(gens_map), Ok(active_rules)) => {
                    let mut rules_by_tenant: HashMap<
                        String,
                        Vec<nanosiem_core::gdpr::nanostore_jobs::GdprJobSubjectRule>,
                    > = HashMap::new();
                    for r in active_rules {
                        rules_by_tenant
                            .entry(r.tenant_id.clone())
                            .or_default()
                            .push(r);
                    }
                    let mut gdpr_dropped_outbox_ids: Vec<i64> = Vec::new();
                    for (tenant_hdr, items) in combined.iter_mut() {
                        let norm_tenant =
                            nanosiem_core::gdpr::nanostore_jobs::normalize_gdpr_tenant(
                                tenant_hdr.as_deref().unwrap_or("default"),
                            );
                        let tenant_gen_u64 = u64::try_from(
                            gens_map.get(&norm_tenant).copied().unwrap_or(0).max(0),
                        )
                        .unwrap_or(0);
                        let t_rules = rules_by_tenant.get(&norm_tenant);
                        let mut kept = Vec::with_capacity(items.len());
                        for mut item in std::mem::take(items) {
                            if let Some(rules) = t_rules {
                                let ev_ms = finding_event_time_ms(&item.finding);
                                match nanosiem_core::gdpr::nanostore_jobs::apply_gdpr_rules_to_json(
                                    &mut item.finding,
                                    ev_ms,
                                    rules,
                                ) {
                                    nanosiem_core::gdpr::nanostore_jobs::GdprJsonScrubOutcome::DropRow => {
                                        if let Some(id) = item.outbox_id {
                                            gdpr_dropped_outbox_ids.push(id);
                                        }
                                        continue;
                                    }
                                    nanosiem_core::gdpr::nanostore_jobs::GdprJsonScrubOutcome::Redacted
                                    | nanosiem_core::gdpr::nanostore_jobs::GdprJsonScrubOutcome::Unchanged => {}
                                }
                            }
                            item.verified_gdpr_generation = Some(tenant_gen_u64);
                            kept.push(item);
                        }
                        *items = kept;
                    }
                    combined.retain(|_, items| !items.is_empty());
                    if !gdpr_dropped_outbox_ids.is_empty()
                        && !self.delete_findings_outbox(&gdpr_dropped_outbox_ids).await
                    {
                        outbox_maybe_more = true;
                    }
                }
                (gens_err_or_ok, rules_err_or_ok) if gdpr_fence_active => {
                    tracing::warn!(
                        gens_ok = gens_err_or_ok.is_ok(),
                        rules_ok = rules_err_or_ok.is_ok(),
                        "P0-09: Failed loading GDPR generation/rules before flushing findings outbox; deferring flush fail-closed"
                    );
                    let mut deferred_requeue: Vec<(Option<String>, Value)> = Vec::new();
                    for (tenant_hdr, items) in combined {
                        for item in items {
                            if item.outbox_id.is_none() {
                                deferred_requeue.push((tenant_hdr.clone(), item.finding));
                            }
                        }
                    }
                    let deferred_requeue = self.store_findings_outbox(deferred_requeue).await;
                    if !deferred_requeue.is_empty() {
                        let cap = self.findings_retry_buffer_cap;
                        let max_bytes = self.findings_retry_max_bytes;
                        let mut queue = self
                            .pending_findings_retry
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if cap > 0 && max_bytes > 0 {
                            for (tenant_hdr, finding) in deferred_requeue {
                                let item_bytes =
                                    estimate_retry_finding_bytes(&tenant_hdr, &finding);
                                if item_bytes <= max_bytes {
                                    while queue.entries.len() >= cap
                                        || queue.total_bytes.saturating_add(item_bytes) > max_bytes
                                    {
                                        if let Some((_, _, evicted_bytes)) =
                                            queue.entries.pop_front()
                                        {
                                            queue.total_bytes =
                                                queue.total_bytes.saturating_sub(evicted_bytes);
                                        } else {
                                            break;
                                        }
                                    }
                                    queue.total_bytes = queue.total_bytes.saturating_add(item_bytes);
                                    queue.entries.push_back((tenant_hdr, finding, item_bytes));
                                }
                            }
                        }
                    }
                    self.findings_outbox_maybe_rows
                        .store(true, Ordering::Release);
                    return 0;
                }
                _ => {}
            }
        }

        if combined.is_empty() || self.endpoints.is_empty() {
            if combined.is_empty() {
                self.findings_outbox_maybe_rows
                    .store(outbox_maybe_more, Ordering::Release);
            }
            return 0;
        }

        #[derive(Copy, Clone, PartialEq, Eq)]
        enum ChunkSendOutcome {
            Delivered,
            GdprDropped,
            PayloadTooLarge,
            TransientFailed,
        }

        let max_attempts = self.findings_retry_max_attempts.max(1);
        let base_backoff_ms = self.findings_retry_base_backoff_ms;
        let mut emitted = 0usize;
        let mut requeue: Vec<(Option<String>, Value)> = Vec::new();

        for (tenant_hdr, items) in combined {
            let norm_tenant = nanosiem_core::gdpr::nanostore_jobs::normalize_gdpr_tenant(
                tenant_hdr.as_deref().unwrap_or("default"),
            );
            // R2-03: NEVER hold a shared tenant-wide `checked_gen` across chunks! Each individual
            // `OutboxChunkItem` tracks its own `verified_gdpr_generation`, so scrubbing/dropping
            // chunk 1 at `g+1` leaves chunk 2's item still at `g` and guarantees chunk 2 ALSO
            // reloads/re-scrubs/drops itself before touching any ingest endpoint!
            let mut chunks = chunk_outbox_items_with_per_finding_idempotency(
                items,
                max_chunk_items,
                max_chunk_bytes,
            );

            while let Some((mut chunk, mut truncated_once)) = chunks.pop_front() {
                if chunk.is_empty() {
                    continue;
                }
                if chunk.len() == 1 && !truncated_once {
                    let sz = serde_json::to_vec(&chunk[0].finding)
                        .map(|v| v.len())
                        .unwrap_or(0);
                    if sz.saturating_add(2) > max_chunk_bytes {
                        let shrunk =
                            truncate_oversize_finding(&mut chunk[0].finding, max_chunk_bytes);
                        truncated_once = true;
                        if shrunk {
                            tracing::warn!(
                                tenant = ?tenant_hdr,
                                original_bytes = sz,
                                max_chunk_bytes,
                                "Truncated oversized OCSF 2004 finding before POST to avoid HTTP 413"
                            );
                        }
                    }
                }

                let mut payload_values: Vec<Value> =
                    chunk.iter().map(|item| item.finding.clone()).collect();
                let mut count = payload_values.len();
                let mut outcome = ChunkSendOutcome::TransientFailed;
                let mut prev_delay_override_ms: Option<u64> = None;

                'retry: for attempt in 0..max_attempts {
                    if attempt > 0 && base_backoff_ms > 0 {
                        let delay_ms = findings_retry_delay_ms(
                            attempt,
                            base_backoff_ms,
                            prev_delay_override_ms,
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    }
                    prev_delay_override_ms = None;

                    // P0-09 + R2-03: Re-verify EVERY individual item's `verified_gdpr_generation`
                    // against the tenant's current PostgreSQL GDPR generation BEFORE EVERY HTTP
                    // POST attempt (across chunks, retries after backoff, and 413 splits!). If ANY
                    // item in `chunk` has `verified_gdpr_generation != Some(cur_gen)`, reload
                    // active GDPR rules AND refresh/verify durable outbox rows in PG so already-
                    // deleted rows are dropped and modified rows are re-scrubbed fail-closed!
                    if gdpr_fence_active || chunk.iter().any(|item| item.outbox_id.is_some()) {
                        match nanosiem_core::gdpr::nanostore_jobs::current_tenant_gdpr_generation(
                            &self.pg_pool,
                            &norm_tenant,
                        )
                        .await
                        {
                            Ok(cur_gen) => {
                                let cur_gen_u64 = u64::try_from(cur_gen.max(0)).unwrap_or(0);
                                let has_stale_item = chunk.iter().any(|item| {
                                    item.verified_gdpr_generation != Some(cur_gen_u64)
                                });
                                if has_stale_item {
                                    // Refresh any PG-backed outbox items in this chunk so rows
                                    // already deleted/redacted in PG by a concurrent GDPR job
                                    // are never re-sent from stale in-memory copies!
                                    let stale_pg_ids: Vec<i64> = chunk
                                        .iter()
                                        .filter(|item| {
                                            item.verified_gdpr_generation != Some(cur_gen_u64)
                                        })
                                        .filter_map(|item| item.outbox_id)
                                        .collect();
                                    let fresh_pg_rows: Option<HashMap<i64, Value>> =
                                        if stale_pg_ids.is_empty() {
                                            None
                                        } else {
                                            match self
                                                .reload_pending_outbox_findings_by_ids(&stale_pg_ids)
                                                .await
                                            {
                                                Ok(map) => Some(map),
                                                Err(err) => {
                                                    tracing::warn!(
                                                        tenant = %norm_tenant,
                                                        attempt = attempt + 1,
                                                        error = %err,
                                                        "R2-03: Failed refreshing outbox rows after GDPR generation advance before POST; aborting retry fail-closed"
                                                    );
                                                    outcome = ChunkSendOutcome::TransientFailed;
                                                    break 'retry;
                                                }
                                            }
                                        };
                                    match nanosiem_core::gdpr::nanostore_jobs::load_active_gdpr_job_rules(
                                        &self.pg_pool,
                                        Some(&norm_tenant),
                                        900,
                                    )
                                    .await
                                    {
                                        Ok(fresh_rules) => {
                                            let mut dropped_ids: Vec<i64> = Vec::new();
                                            let mut kept = Vec::with_capacity(chunk.len());
                                            for mut item in std::mem::take(&mut chunk) {
                                                if item.verified_gdpr_generation
                                                    == Some(cur_gen_u64)
                                                {
                                                    kept.push(item);
                                                    continue;
                                                }
                                                if let (Some(id), Some(ref fresh_map)) =
                                                    (item.outbox_id, &fresh_pg_rows)
                                                {
                                                    match fresh_map.get(&id) {
                                                        Some(latest_finding) => {
                                                            item.finding = latest_finding.clone();
                                                        }
                                                        None => {
                                                            // Row was already removed in PG (e.g.
                                                            // erased by a concurrent GDPR job or
                                                            // delivered by another worker): drop!
                                                            continue;
                                                        }
                                                    }
                                                }
                                                if !fresh_rules.is_empty() {
                                                    let ev_ms =
                                                        finding_event_time_ms(&item.finding);
                                                    match nanosiem_core::gdpr::nanostore_jobs::apply_gdpr_rules_to_json(
                                                        &mut item.finding,
                                                        ev_ms,
                                                        &fresh_rules,
                                                    ) {
                                                        nanosiem_core::gdpr::nanostore_jobs::GdprJsonScrubOutcome::DropRow => {
                                                            if let Some(id) = item.outbox_id {
                                                                dropped_ids.push(id);
                                                            }
                                                            continue;
                                                        }
                                                        nanosiem_core::gdpr::nanostore_jobs::GdprJsonScrubOutcome::Redacted
                                                        | nanosiem_core::gdpr::nanostore_jobs::GdprJsonScrubOutcome::Unchanged => {}
                                                    }
                                                }
                                                item.verified_gdpr_generation = Some(cur_gen_u64);
                                                kept.push(item);
                                            }
                                            chunk = kept;
                                            if !dropped_ids.is_empty()
                                                && !self.delete_findings_outbox(&dropped_ids).await
                                            {
                                                outbox_maybe_more = true;
                                            }
                                            if chunk.is_empty() {
                                                outcome = ChunkSendOutcome::GdprDropped;
                                                break 'retry;
                                            }
                                            payload_values = chunk
                                                .iter()
                                                .map(|item| item.finding.clone())
                                                .collect();
                                            count = payload_values.len();
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                tenant = %norm_tenant,
                                                attempt = attempt + 1,
                                                error = %err,
                                                "P0-09: Failed reloading GDPR rules after generation advance before outbox POST; aborting retry fail-closed"
                                            );
                                            outcome = ChunkSendOutcome::TransientFailed;
                                            break 'retry;
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    tenant = %norm_tenant,
                                    attempt = attempt + 1,
                                    error = %err,
                                    "P0-09: Failed re-checking tenant GDPR generation before outbox POST; aborting retry fail-closed"
                                );
                                outcome = ChunkSendOutcome::TransientFailed;
                                break 'retry;
                            }
                        }
                    }

                    let mut saw_413 = false;
                    let mut saw_other_err = false;
                    for (ep_idx, ep) in self.endpoints.iter().enumerate() {
                        // P0-09: Before failing over to a secondary endpoint, re-check whether a
                        // GDPR erasure advanced while the prior endpoint was timing out/failing;
                        // if so, break back to the outer retry loop to reload & re-scrub first!
                        if ep_idx > 0
                            && (gdpr_fence_active
                                || chunk.iter().any(|item| item.outbox_id.is_some()))
                        {
                            match nanosiem_core::gdpr::nanostore_jobs::current_tenant_gdpr_generation(
                                &self.pg_pool,
                                &norm_tenant,
                            )
                            .await
                            {
                                Ok(cur_gen) => {
                                    let cur_gen_u64 = u64::try_from(cur_gen.max(0)).unwrap_or(0);
                                    if chunk.iter().any(|item| {
                                        item.verified_gdpr_generation != Some(cur_gen_u64)
                                    }) {
                                        saw_other_err = true;
                                        break;
                                    }
                                }
                                Err(_) => {
                                    outcome = ChunkSendOutcome::TransientFailed;
                                    break 'retry;
                                }
                            }
                        }
                        match ep
                            .transport
                            .ingest_findings_2004(tenant_hdr.as_deref(), &payload_values)
                            .await
                        {
                            Ok(()) => {
                                outcome = ChunkSendOutcome::Delivered;
                                break 'retry;
                            }
                            Err(err) => {
                                if is_http_413_error(&err) {
                                    saw_413 = true;
                                } else {
                                    saw_other_err = true;
                                    if let Some(min_ms) = retry_floor_ms_for_ingest_error(&err) {
                                        prev_delay_override_ms = Some(
                                            prev_delay_override_ms.unwrap_or(0).max(min_ms),
                                        );
                                    }
                                }
                                tracing::warn!(
                                    endpoint = %ep.endpoint_url,
                                    attempt = attempt + 1,
                                    max_attempts,
                                    count,
                                    error = %err,
                                    "POST of OCSF 1.10.0 class_uid=2004 findings to nanostore endpoint failed"
                                );
                            }
                        }
                    }
                    if saw_413 && !saw_other_err {
                        outcome = ChunkSendOutcome::PayloadTooLarge;
                        break 'retry;
                    }
                }

                match outcome {
                    ChunkSendOutcome::Delivered => {
                        emitted += count;
                        let delivered_ids: Vec<i64> =
                            chunk.into_iter().filter_map(|item| item.outbox_id).collect();
                        if !delivered_ids.is_empty()
                            && !self.delete_findings_outbox(&delivered_ids).await
                        {
                            outbox_maybe_more = true;
                        }
                    }
                    ChunkSendOutcome::GdprDropped => {
                        // All items in this chunk were dropped due to a concurrent GDPR erasure
                        // job; outbox rows have already been atomically transferred/deleted.
                    }
                    ChunkSendOutcome::PayloadTooLarge => {
                        if chunk.len() > 1 {
                            let mid = chunk.len() / 2;
                            let right = chunk.split_off(mid);
                            chunks.push_front((right, false));
                            chunks.push_front((chunk, false));
                        } else {
                            let cur_sz = serde_json::to_vec(&chunk[0].finding)
                                .map(|v| v.len())
                                .unwrap_or(0);
                            let target = (cur_sz / 2).min(max_chunk_bytes / 2).max(1024);
                            if !truncated_once
                                && truncate_oversize_finding(&mut chunk[0].finding, target)
                            {
                                tracing::warn!(
                                    tenant = ?tenant_hdr,
                                    original_bytes = cur_sz,
                                    target_bytes = target,
                                    "Retrying single OCSF 2004 finding after truncating oversized fields on HTTP 413"
                                );
                                chunks.push_front((chunk, true));
                            } else {
                                // Dead-letter oversize single finding so it never permanently
                                // head-of-line deadlocks `nanostore_findings_outbox` (D30-9).
                                let dead = chunk.remove(0);
                                let dead_bytes = serde_json::to_vec(&dead.finding)
                                    .map(|v| v.len())
                                    .unwrap_or(0);
                                tracing::error!(
                                    tenant = ?tenant_hdr,
                                    outbox_id = ?dead.outbox_id,
                                    serialized_bytes = dead_bytes,
                                    "Dead-lettering oversized OCSF 2004 finding rejected with HTTP 413 to prevent outbox deadlock"
                                );
                                if let Some(id) = dead.outbox_id {
                                    if !self.delete_findings_outbox(&[id]).await {
                                        outbox_maybe_more = true;
                                    }
                                }
                            }
                        }
                    }
                    ChunkSendOutcome::TransientFailed => {
                        // Rows already in Postgres stay there; only unsaved new findings are requeued.
                        for item in chunk {
                            if item.outbox_id.is_some() {
                                outbox_maybe_more = true;
                            } else {
                                requeue.push((tenant_hdr.clone(), item.finding));
                            }
                        }
                        while let Some((rem_chunk, _)) = chunks.pop_front() {
                            for item in rem_chunk {
                                if item.outbox_id.is_some() {
                                    outbox_maybe_more = true;
                                } else {
                                    requeue.push((tenant_hdr.clone(), item.finding));
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }

        // Durable first: anything Postgres accepts no longer needs the memory buffer.
        let to_store = requeue.len();
        let requeue = self.store_findings_outbox(requeue).await;
        if requeue.len() < to_store {
            outbox_maybe_more = true;
        }
        self.findings_outbox_maybe_rows
            .store(outbox_maybe_more, Ordering::Release);

        if !requeue.is_empty() {
            let cap = self.findings_retry_buffer_cap;
            let max_bytes = self.findings_retry_max_bytes;
            let attempted_requeue = requeue.len();
            let mut dropped = 0u64;
            let (buffered_len, buffered_bytes) = {
                let mut queue = self
                    .pending_findings_retry
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if cap == 0 || max_bytes == 0 {
                    dropped = attempted_requeue as u64;
                } else {
                    for (tenant_hdr, finding) in requeue {
                        let item_bytes = estimate_retry_finding_bytes(&tenant_hdr, &finding);
                        if item_bytes > max_bytes {
                            dropped += 1;
                            continue;
                        }
                        while queue.entries.len() >= cap
                            || queue.total_bytes.saturating_add(item_bytes) > max_bytes
                        {
                            if let Some((_, _, evicted_bytes)) = queue.entries.pop_front() {
                                queue.total_bytes =
                                    queue.total_bytes.saturating_sub(evicted_bytes);
                                dropped += 1;
                            } else {
                                break;
                            }
                        }
                        queue.total_bytes = queue.total_bytes.saturating_add(item_bytes);
                        queue.entries.push_back((tenant_hdr, finding, item_bytes));
                    }
                }
                (queue.entries.len(), queue.total_bytes)
            };
            if dropped > 0 {
                self.findings_retry_dropped_total
                    .fetch_add(dropped, Ordering::Relaxed);
            }
            tracing::warn!(
                requeued = attempted_requeue,
                buffered = buffered_len,
                buffered_bytes,
                buffer_cap = cap,
                buffer_max_bytes = max_bytes,
                dropped_overflow = dropped,
                "All nanostore ingest endpoints failed for OCSF 2004 findings batch; retained in bounded retry buffer for next tick"
            );
        }

        emitted
    }

    async fn ensure_findings_outbox_on(&self, conn: &mut sqlx::PgConnection) -> bool {
        if self.findings_outbox_ready.load(Ordering::Acquire) {
            return true;
        }
        // Carbon-32 P1-4: check `to_regclass` before attempting DDL for least-privilege PG roles.
        if sqlx::query_scalar::<_, bool>(
            "SELECT to_regclass('public.nanostore_findings_outbox') IS NOT NULL",
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap_or(false)
        {
            self.findings_outbox_ready.store(true, Ordering::Release);
            return true;
        }
        let ok = sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS nanostore_findings_outbox (
                id BIGSERIAL PRIMARY KEY,
                tenant_hdr TEXT,
                finding JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                dedup_key TEXT,
                alert_id UUID,
                delivered_at TIMESTAMPTZ
            )
            "#,
        )
        .execute(&mut *conn)
        .await
        .is_ok();
        if ok {
            let _ = sqlx::query(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_nanostore_findings_outbox_dedup_key \
                 ON nanostore_findings_outbox (dedup_key) WHERE dedup_key IS NOT NULL",
            )
            .execute(&mut *conn)
            .await;
            let _ = sqlx::query(
                "CREATE INDEX IF NOT EXISTS idx_nanostore_findings_outbox_pending \
                 ON nanostore_findings_outbox (id) WHERE delivered_at IS NULL",
            )
            .execute(&mut *conn)
            .await;
            self.findings_outbox_ready.store(true, Ordering::Release);
        }
        ok
    }

    async fn ensure_findings_delivery_receipts_on(&self, conn: &mut sqlx::PgConnection) -> bool {
        if self.findings_delivery_receipts_ready.load(Ordering::Acquire) {
            return true;
        }
        if sqlx::query_scalar::<_, bool>(
            "SELECT to_regclass('public.nanostore_findings_delivery_receipts') IS NOT NULL",
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap_or(false)
        {
            self.findings_delivery_receipts_ready
                .store(true, Ordering::Release);
            return true;
        }
        let ok = sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS nanostore_findings_delivery_receipts (
                dedup_key TEXT PRIMARY KEY,
                alert_id UUID,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                delivered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&mut *conn)
        .await
        .is_ok();
        if ok {
            let _ = sqlx::query(
                "CREATE INDEX IF NOT EXISTS idx_nanostore_findings_delivery_receipts_delivered_at \
                 ON nanostore_findings_delivery_receipts (delivered_at)",
            )
            .execute(&mut *conn)
            .await;
            self.findings_delivery_receipts_ready
                .store(true, Ordering::Release);
        }
        ok
    }

    async fn ensure_alert_hook_outbox_on(&self, conn: &mut sqlx::PgConnection) -> bool {
        if self.alert_hook_outbox_ready.load(Ordering::Acquire) {
            return true;
        }
        if sqlx::query_scalar::<_, bool>(
            "SELECT to_regclass('public.nanostore_alert_hook_outbox') IS NOT NULL",
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap_or(false)
        {
            self.alert_hook_outbox_ready.store(true, Ordering::Release);
            return true;
        }
        let ok = sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS nanostore_alert_hook_outbox (
                alert_id UUID PRIMARY KEY,
                rule_id UUID NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                claimed_at TIMESTAMPTZ,
                dispatched_at TIMESTAMPTZ
            )
            "#,
        )
        .execute(&mut *conn)
        .await
        .is_ok();
        if ok {
            let _ = sqlx::query(
                "CREATE INDEX IF NOT EXISTS idx_nanostore_alert_hook_outbox_pending \
                 ON nanostore_alert_hook_outbox (created_at) WHERE dispatched_at IS NULL",
            )
            .execute(&mut *conn)
            .await;
            let _ = sqlx::query(
                "CREATE INDEX IF NOT EXISTS idx_nanostore_alert_hook_outbox_dispatched_at \
                 ON nanostore_alert_hook_outbox (dispatched_at) WHERE dispatched_at IS NOT NULL",
            )
            .execute(&mut *conn)
            .await;
            self.alert_hook_outbox_ready.store(true, Ordering::Release);
        }
        ok
    }

    /// Reload current pending `finding` payloads from `nanostore_findings_outbox` for `ids`
    /// (`R2-03`). Returns a map containing ONLY rows that still exist and remain undelivered in PG,
    /// so rows already deleted or redacted by a concurrent GDPR job are never sent from stale
    /// in-memory copies.
    async fn reload_pending_outbox_findings_by_ids(
        &self,
        ids: &[i64],
    ) -> Result<HashMap<i64, Value>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        match sqlx::query_as::<_, (i64, Value)>(
            "SELECT id, finding FROM nanostore_findings_outbox \
             WHERE id = ANY($1) AND delivered_at IS NULL",
        )
        .bind(ids)
        .fetch_all(&self.pg_pool)
        .await
        {
            Ok(rows) => Ok(rows.into_iter().collect()),
            Err(err)
                if nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
            {
                let rows = sqlx::query_as::<_, (i64, Value)>(
                    "SELECT id, finding FROM nanostore_findings_outbox WHERE id = ANY($1)",
                )
                .bind(ids)
                .fetch_all(&self.pg_pool)
                .await
                .map_err(|e| anyhow!("reload pending findings outbox rows (legacy): {e}"))?;
                Ok(rows.into_iter().collect())
            }
            Err(err) => Err(anyhow!("reload pending findings outbox rows: {err}")),
        }
    }

    /// Oldest undelivered outbox rows (`id`, tenant header, optional `dedup_key`, finding), at
    /// most `limit` (R2 A4.3, P1-05, NEW-P1-04). `None` when the outbox could not be read.
    async fn load_findings_outbox_on(
        &self,
        conn: &mut sqlx::PgConnection,
        limit: i64,
    ) -> Option<Vec<(i64, Option<String>, Option<String>, Value)>> {
        if !self.ensure_findings_outbox_on(conn).await {
            return None;
        }
        match sqlx::query_as::<_, (i64, Option<String>, Option<String>, Value)>(
            "SELECT id, tenant_hdr, dedup_key, finding \
             FROM nanostore_findings_outbox \
             WHERE delivered_at IS NULL \
             ORDER BY id LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        {
            Ok(rows) => Some(rows),
            Err(err)
                if nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
            {
                sqlx::query_as::<_, (i64, Option<String>, Value)>(
                    "SELECT id, tenant_hdr, finding FROM nanostore_findings_outbox ORDER BY id LIMIT $1",
                )
                .bind(limit)
                .fetch_all(&mut *conn)
                .await
                .ok()
                .map(|rows| {
                    rows.into_iter()
                        .map(|(id, tenant_hdr, finding)| (id, tenant_hdr, None, finding))
                        .collect()
                })
            }
            Err(_) => None,
        }
    }

    /// Atomically record delivery receipts into `nanostore_findings_delivery_receipts` AND
    /// remove delivered rows from `nanostore_findings_outbox` (`NEW-P1-04`, `P1-05`, `P0-09`)
    /// so `nanostore_findings_outbox` holds ONLY undelivered rows (100% N-1 safe for `rc.16`/
    /// `rc.17` readers!) while replays still deduplicate against `nanostore_findings_delivery_receipts`.
    /// Returns `false` when the DB update failed.
    async fn delete_findings_outbox_on(
        &self,
        conn: &mut sqlx::PgConnection,
        ids: &[i64],
    ) -> bool {
        if ids.is_empty() {
            return true;
        }
        let receipts_ready = self.ensure_findings_delivery_receipts_on(conn).await;
        if receipts_ready {
            if let Ok(mut tx) = sqlx::Connection::begin(&mut *conn).await {
                // Serialize against concurrent `persist_finding_outbox_idempotent_in_tx` /
                // `batch_persist_findings_outbox_in_tx` replays under PostgreSQL READ COMMITTED by
                // materializing and sorting by the exact `bigint` advisory lock key (`Wave 2 P1 #5`).
                let lock_res = sqlx::query(
                    "WITH ordered AS MATERIALIZED ( \
                         SELECT DISTINCT hashtextextended(dedup_key, 1312902735) AS lock_key \
                         FROM nanostore_findings_outbox \
                         WHERE id = ANY($1) AND dedup_key IS NOT NULL \
                         ORDER BY lock_key \
                     ) \
                     SELECT pg_advisory_xact_lock(lock_key) FROM ordered",
                )
                .bind(ids)
                .execute(&mut *tx)
                .await;
                match lock_res {
                    Ok(_) => {
                        let cte_res = sqlx::query(
                            r#"
                            WITH removed AS (
                                DELETE FROM nanostore_findings_outbox
                                WHERE id = ANY($1)
                                RETURNING
                                    dedup_key,
                                    alert_id,
                                    COALESCE(NULLIF(BTRIM(tenant_hdr), ''), 'default') AS tenant_id
                            )
                            INSERT INTO nanostore_findings_delivery_receipts
                                (dedup_key, alert_id, tenant_id, delivered_at)
                            SELECT dedup_key, alert_id, tenant_id, NOW()
                            FROM removed
                            WHERE dedup_key IS NOT NULL
                            ON CONFLICT (dedup_key) DO NOTHING
                            "#,
                        )
                        .bind(ids)
                        .execute(&mut *tx)
                        .await;
                        match cte_res {
                            Ok(_) => {
                                if let Err(err) = tx.commit().await {
                                    tracing::warn!(
                                        error = %err,
                                        rows = ids.len(),
                                        "could not commit findings receipt + outbox delete; they may be sent twice"
                                    );
                                    return false;
                                }
                                return true;
                            }
                            Err(err)
                                if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err)
                                    || nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
                            {
                                let _ = tx.rollback().await;
                                // Fall through to N-1 legacy DELETE below.
                            }
                            Err(err) => {
                                let _ = tx.rollback().await;
                                tracing::warn!(
                                    error = %err,
                                    rows = ids.len(),
                                    "could not transfer delivered findings to receipts table; they may be sent twice"
                                );
                                return false;
                            }
                        }
                    }
                    Err(err)
                        if nanosiem_core::nanostore_control_plane::is_undefined_column_error(
                            &err,
                        ) =>
                    {
                        let _ = tx.rollback().await;
                        // Fall through to N-1 legacy DELETE below.
                    }
                    Err(err) => {
                        let _ = tx.rollback().await;
                        tracing::warn!(
                            error = %err,
                            rows = ids.len(),
                            "could not lock dedup_key for findings outbox delete; they may be sent twice"
                        );
                        return false;
                    }
                }
            }
        }
        // N-1 fallback (pre-migration-427 schema lacking receipts table or `dedup_key` column).
        if let Err(del_err) =
            sqlx::query("DELETE FROM nanostore_findings_outbox WHERE id = ANY($1)")
                .bind(ids)
                .execute(&mut *conn)
                .await
        {
            tracing::warn!(
                error = %del_err,
                rows = ids.len(),
                "could not clear delivered findings from the outbox; they may be sent twice"
            );
            return false;
        }
        true
    }

    /// Returns false when the delete failed (the rows are still there).
    async fn delete_findings_outbox(&self, ids: &[i64]) -> bool {
        if ids.is_empty() {
            return true;
        }
        let Ok(mut conn) = self.pg_pool.acquire().await else {
            return false;
        };
        self.delete_findings_outbox_on(&mut conn, ids).await
    }

    /// Durable through-time of the first Tier-0 endpoint (tests and diagnostics).
    pub fn tier0_durable_through_ms(&self) -> Option<i64> {
        self.endpoints
            .first()
            .map(|ep| ep.durable_through_ms.load(Ordering::Acquire))
    }

    /// Whether the findings outbox may still hold undelivered rows.
    pub fn findings_outbox_maybe_rows(&self) -> bool {
        self.findings_outbox_maybe_rows.load(Ordering::Acquire)
    }

    /// Store undelivered findings in the outbox; returns what Postgres did not accept.
    async fn store_findings_outbox_on(
        &self,
        conn: &mut sqlx::PgConnection,
        items: Vec<(Option<String>, Value)>,
    ) -> Vec<(Option<String>, Value)> {
        if items.is_empty() || !self.ensure_findings_outbox_on(conn).await {
            return items;
        }
        let mut left = Vec::new();
        let mut iter = items.into_iter().peekable();
        while iter.peek().is_some() {
            let chunk: Vec<(Option<String>, Value)> =
                iter.by_ref().take(OUTBOX_STORE_BATCH_CHUNK_SIZE).collect();
            let tenants: Vec<Option<&str>> =
                chunk.iter().map(|(t, _)| t.as_deref()).collect();
            let findings: Vec<&Value> = chunk.iter().map(|(_, f)| f).collect();
            let batch_res = sqlx::query(
                "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding) \
                 SELECT v.tenant_hdr, v.finding \
                 FROM UNNEST($1::text[], $2::jsonb[]) AS v(tenant_hdr, finding)",
            )
            .bind(&tenants)
            .bind(&findings)
            .execute(&mut *conn)
            .await;
            match batch_res {
                Ok(_) => {}
                Err(err) if is_pool_or_io_error(&err) => {
                    left.extend(chunk);
                    left.extend(iter);
                    break;
                }
                Err(_) => {
                    for (tenant_hdr, finding) in chunk {
                        let res = sqlx::query(
                            "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding) VALUES ($1, $2)",
                        )
                        .bind(tenant_hdr.as_deref())
                        .bind(&finding)
                        .execute(&mut *conn)
                        .await;
                        if res.is_err() {
                            left.push((tenant_hdr, finding));
                        }
                    }
                }
            }
        }
        left
    }

    /// Store undelivered findings in the outbox; returns what Postgres did not accept.
    async fn store_findings_outbox(
        &self,
        items: Vec<(Option<String>, Value)>,
    ) -> Vec<(Option<String>, Value)> {
        if items.is_empty() {
            return items;
        }
        let Ok(mut conn) = self.pg_pool.acquire().await else {
            return items;
        };
        self.store_findings_outbox_on(&mut conn, items).await
    }
}

/// NAN-6532 (P0-1 + P0-4): Build an append-only `entity_fusion_inbox` record from a
/// `NanoSignalPlan` (covering Single-VM HTTP ring, Multi-VM PG Tier-0 drain, and
/// Tier-1 scheduled alerts/findings), preserving exact `detection_rules.case_visibility`,
/// `detection_rule_case_groups`, real F-34 `origin_source_types`, and matched event
/// context for `3002`/`3003`/`6003` session attestation extraction.
pub(super) async fn build_fusion_inbox_entry_from_nano_plan(
    rule: &DetectionRule,
    plan: &NanoSignalPlan,
    rule_repo: &DetectionRuleRepository,
    hook_cache: Option<&BatchHookCache>,
    producer_lineage: &str,
    alert_id: Option<Uuid>,
) -> Option<nanosiem_core::fusion::FusionInboxInsert> {
    let group_ids: Vec<Uuid> = if rule.case_visibility.eq_ignore_ascii_case("group") {
        if let Some(cached) = hook_cache.and_then(|c| c.case_groups_by_rule.get(&rule.id)) {
            cached.clone().unwrap_or_default()
        } else {
            rule_repo
                .get_case_groups(rule.id)
                .await
                .map(|gs| gs.into_iter().map(|g| g.id).collect())
                .unwrap_or_default()
        }
    } else {
        Vec::new()
    };

    let first_event = plan.matched_events.first();
    let payload_json = match (&plan.finding_2004, first_event) {
        (Some(finding), Some(ev)) => {
            let mut merged = finding.clone();
            if let Some(obj) = merged.as_object_mut() {
                obj.entry("matched_event".to_string())
                    .or_insert_with(|| ev.clone());
            }
            merged
        }
        (Some(finding), None) => finding.clone(),
        (None, Some(ev)) => ev.clone(),
        (None, None) => serde_json::json!({
            "rule_name": rule.name,
            "risk_entity": plan.risk_result.entity,
        }),
    };

    let event_time = first_event
        .and_then(|ev| {
            ev.get("time")
                .and_then(|v| v.as_i64())
                .and_then(DateTime::<Utc>::from_timestamp_millis)
                .or_else(|| {
                    ev.get("timestamp")
                        .and_then(|v| v.as_str())
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|d| d.with_timezone(&Utc))
                })
        })
        .or_else(|| {
            plan.finding_2004
                .as_ref()
                .and_then(|f| f.get("time"))
                .and_then(|v| v.as_i64())
                .and_then(DateTime::<Utc>::from_timestamp_millis)
        })
        .unwrap_or_else(Utc::now);

    let class_uid = first_event
        .and_then(|ev| ev.get("class_uid"))
        .and_then(|v| v.as_i64())
        .or_else(|| {
            plan.finding_2004
                .as_ref()
                .and_then(|f| f.get("class_uid"))
                .and_then(|v| v.as_i64())
        });
    let event_code = first_event
        .and_then(|ev| ev.pointer("/metadata/event_code"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let sensor_id = first_event
        .and_then(nanosiem_core::fusion::evaluate_curated_stateless_event)
        .map(|s| s.id.to_string());

    let origin_id = first_event
        .and_then(|ev| {
            ev.get("id")
                .or_else(|| ev.get("_id"))
                .or_else(|| ev.pointer("/metadata/uid"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
        })
        .map(str::to_string)
        .or_else(|| plan.dedup_hash.clone())
        .unwrap_or_else(|| format!("nano:{}:{}", rule.id, event_time.timestamp_millis()));

    let evidence_id = alert_id
        .map(|id| id.to_string())
        .unwrap_or_else(|| origin_id.clone());

    let severity = match plan.severity {
        nanosiem_core::models::Severity::Critical => 5,
        nanosiem_core::models::Severity::High => 4,
        nanosiem_core::models::Severity::Medium => 3,
        nanosiem_core::models::Severity::Low => 2,
        nanosiem_core::models::Severity::Informational => 1,
    };

    let entity_type = match plan.risk_entity_type.trim().to_ascii_lowercase().as_str() {
        "user" | "account" => Some("user".to_string()),
        "host" | "device" | "hostname" => Some("device".to_string()),
        "workload" | "pod" | "container" => Some("workload".to_string()),
        "ip" | "ip_address" => Some("ip".to_string()),
        _ => None,
    };
    let entity_key = (!plan.risk_result.entity.trim().is_empty()
        && !plan.risk_result.entity.eq_ignore_ascii_case("unknown"))
    .then(|| plan.risk_result.entity.clone());

    Some(nanosiem_core::fusion::FusionInboxInsert {
        tenant_id: plan
            .tenant_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "default".to_string()),
        rule_id: Some(rule.id),
        rule_name: rule.name.clone(),
        sensor_id,
        producer_lineage: producer_lineage.to_string(),
        event_time,
        arrival_time: Utc::now(),
        origin_id,
        evidence_id,
        class_uid,
        event_code,
        severity,
        entity_type,
        entity_key,
        case_visibility: rule.case_visibility.clone(),
        case_group_ids: group_ids,
        origin_source_types: plan.origin_source_types.clone(),
        payload_json,
    })
}

