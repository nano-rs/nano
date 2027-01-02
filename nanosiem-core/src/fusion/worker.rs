// SPDX-License-Identifier: AGPL-3.0-or-later

//! Lightweight 5-Second Tick Entity Fusion Worker, Append-Only Fan-Out Inbox,
//! Dual-Backend Ingestion, and Bounded Stateful 5-Minute Sensor Runner (`NAN-6532`).
//!
//! Design invariants:
//! - Runs ONLY while the host process/container is awake (simple 5s `tokio::time::interval`
//!   with `MissedTickBehavior::Skip`; zero keepalive wakeups on sleeping hosted containers).
//! - Bounded resource envelope: max 500 observations per transaction (`<0.05 vCPU`, `<64 MiB`).
//! - Configurable via `NANO_FUSION_MODE` (`active` default at GA, `shadow`, `off`).
//! - Primary ingestion reads the append-only PostgreSQL `entity_fusion_inbox` table
//!   populated via best-effort fan-out from BOTH `NanoSignalEngine` (Single-VM HTTP ring +
//!   Multi-VM PG Tier-0 + Tier-1 findings) AND ClickHouse `SignalProcessor` / `FindingLogger`,
//!   carrying exact `detection_rules.case_visibility`, `detection_rule_case_groups`, and real
//!   F-34 `origin_source_types`.
//! - ClickHouse secondary/fallback poll reads BOTH `dual_pool.table_names().read("signals")`
//!   AND `dual_pool.table_names().read("ocsf_logs")` with daily `timestamp` partition pruning,
//!   projected promoted OCSF columns + `unmapped`, `(_inserted_at, id)` tie-breaking, and
//!   rule visibility lookup.
//! - Watermarks advance strictly POST-COMMIT (never inside `fetch_next_batch`), entity
//!   hydration fails CLOSED on DB error, and `status = Alerted` persists strictly POST-DELIVERY.
//! - Runs the 6 curated stateful 5-minute sensors via `SearchService` (ClickHouse `+20m`/`+4h`
//!   late passes; NanoStore `72h` back-check), gated by `fusion_scan_ledger` (`<= 128 MiB/run`,
//!   `<= 288 GiB/day`), plus lazy novelty checks on entities with `>= 1` existing clue.
//! - Deterministic zero-LLM case delivery routes EXCLUSIVELY through
//!   `AlertRepository::create_alert` + [`CaseGroupingHook::group_alert`] (ZERO raw
//!   `INSERT INTO cases` anywhere!).

use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use clickhouse::Row as ChRow;
use serde::Deserialize;
use sqlx::PgPool;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::auth::{ScopeSet, UNRESOLVED_SOURCE_SENTINEL};
use crate::db::repository::{AlertInsert, AlertRepository};
use crate::db::DualPool;
use crate::detection::circuit_breaker::FleetSensorStormDetector;
use crate::extensions::{AlertCasePermissions, CaseGroupingHook, NoopCaseGroupingHook};
use crate::leader::LeaderFence;
use crate::models::{Alert, Severity};
use crate::search::{SearchRequest, SearchService, TimeRangeInput};
use crate::shutdown::ShutdownToken;

use super::linker::{SessionAttestation, SessionAttestationKind};
use super::reducer::{EntityEvaluation, FusionEngine, IngestResult};
use super::repository::{EntityFusionRepository, FusionInboxRow};
use super::sensors::{
    classify_signal_observation_with_sensor, clickhouse_late_arrival_windows,
    clickhouse_lazy_novelty_sql_for_table, evaluate_curated_stateless_event, evaluate_lazy_novelty,
    extract_novelty_dim_val, nanostore_backcheck_cutoff, ocsf_dimension_agg_entity_type,
    stateful_5m_sensors, CuratedFusionSensor, LazyNoveltyInput, ScanBudgetVerdict,
    CURATED_RAW_CRITICAL_TRIPWIRE_QUERY, CURATED_RAW_WEAK_STATELESS_QUERIES,
    DEFAULT_STATEFUL_LATE_SCHEDULE,
};
use super::types::{
    json_field, json_field_all, json_field_i64, json_field_str, json_value_as_i64,
    resolve_global_entity_cap_from_budget, EntityRef, EvidenceFamily, FusionDecision,
    FusionEntityType, FusionMode, FusionObservation, VisibilityScope,
    DEFAULT_FUSION_TICK_SECS, DEFAULT_MAX_ENTITIES_PER_TENANT, DEFAULT_MAX_OBSERVATIONS_PER_TX,
    FUSION_PRODUCER_LINEAGE,
};

/// Watermark stream keys stored in `fusion_worker_watermarks`.
pub const STREAM_FUSION_INBOX: &str = "entity_fusion_inbox";
pub const STREAM_CURATED_RAW_STATELESS: &str = "curated_raw_stateless";
pub const STREAM_CH_SIGNALS: &str = "ch_signals";
pub const STREAM_CH_FINDINGS: &str = "ch_findings";
pub const STREAM_NANO_TIER0: &str = "nanostore_tier0_signals";
pub const STREAM_NANO_FINDINGS: &str = "nanostore_findings_outbox";

/// Maximum `status = 'armed'` entities retried per tick when an earlier alert
/// delivery hit a transient failure (R2 P2-2).
const MAX_ARMED_RETRIES_PER_TICK: usize = 32;

/// Interval between bounded stateful 5-minute sensor passes (300 seconds).
const STATEFUL_5M_INTERVAL_SECS: u64 = 300;
/// Interval between auxiliary table retention pruning passes (1 hour).
const RETENTION_PRUNE_INTERVAL_SECS: u64 = 3_600;
/// Conservative per-run byte estimate reserved in `fusion_scan_ledger` before
/// executing one bounded 5-minute stateful sensor query (16 MiB <= 128 MiB cap).
const DEFAULT_STATEFUL_RUN_ESTIMATE_BYTES: i64 = 16 * 1024 * 1024;
/// Synthetic placeholder source labels that MUST NEVER replace real F-34 origin sources.
const SYNTHETIC_SOURCE_PLACEHOLDERS: &[&str] =
    &["findings", "signals", "entity_fusion", "unknown", ""];

/// Maximum cached tenant entries in the short-TTL `fusion_mode` cache.
const MAX_MODE_CACHE_ENTRIES: usize = 1_024;

/// Configuration for [`EntityFusionWorker`].
#[derive(Debug, Clone)]
pub struct FusionWorkerConfig {
    /// Default runtime mode (`Active` default at GA, `Shadow`, or `Off`) used
    /// when neither `env_mode_override` nor a Postgres `nrt_fusion_settings`
    /// row is present.
    pub mode: FusionMode,
    /// Optional explicit environment override (`NANO_FUSION_MODE`). When `Some`,
    /// takes precedence over per-tenant Postgres `nrt_fusion_settings.fusion_mode`.
    pub env_mode_override: Option<FusionMode>,
    /// Short bounded TTL (seconds) for per-tenant `fusion_mode` lookups from
    /// `nrt_fusion_settings` (default: `15`).
    pub mode_cache_ttl_secs: u64,
    /// Poll interval in seconds while awake (default: `5`).
    pub tick_interval_secs: u64,
    /// Maximum observations processed in a single transaction (default: `500`).
    pub max_observations_per_tx: usize,
    /// Bounded entity state capacity per tenant (default: `50_000`).
    pub max_entities_per_tenant: usize,
    /// Global cross-tenant entity cap wired to `nano-budget` container RAM.
    pub max_global_entities: usize,
    /// Settling lag in seconds for ClickHouse `_inserted_at` cursors (default: `5`).
    pub ch_watermark_lag_secs: i64,
    /// ClickHouse database name (default: `"nanosiem"`).
    pub clickhouse_database: String,
    /// Whether to run the secondary direct ClickHouse fallback poll alongside `entity_fusion_inbox`.
    pub enable_clickhouse_fallback_poll: bool,
}

impl Default for FusionWorkerConfig {
    fn default() -> Self {
        Self {
            mode: FusionMode::Active,
            env_mode_override: None,
            mode_cache_ttl_secs: super::settings::DEFAULT_MODE_CACHE_TTL_SECS,
            tick_interval_secs: DEFAULT_FUSION_TICK_SECS,
            max_observations_per_tx: DEFAULT_MAX_OBSERVATIONS_PER_TX,
            max_entities_per_tenant: DEFAULT_MAX_ENTITIES_PER_TENANT,
            max_global_entities: resolve_global_entity_cap_from_budget(),
            ch_watermark_lag_secs: 5,
            clickhouse_database: "nanosiem".to_string(),
            enable_clickhouse_fallback_poll: true,
        }
    }
}

impl FusionWorkerConfig {
    pub fn from_env() -> Self {
        let env_mode_override = FusionMode::from_env_override();
        let mode = env_mode_override.unwrap_or(FusionMode::Active);
        let tick_interval_secs = std::env::var("NANO_FUSION_TICK_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_FUSION_TICK_SECS);
        let max_observations_per_tx = std::env::var("NANO_FUSION_MAX_OBS_PER_TX")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&v| v > 0 && v <= 2_000)
            .unwrap_or(DEFAULT_MAX_OBSERVATIONS_PER_TX);
        let clickhouse_database = std::env::var("CLICKHOUSE_DATABASE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "nanosiem".to_string());

        Self {
            mode,
            env_mode_override,
            mode_cache_ttl_secs: super::settings::DEFAULT_MODE_CACHE_TTL_SECS,
            tick_interval_secs,
            max_observations_per_tx,
            max_entities_per_tenant: DEFAULT_MAX_ENTITIES_PER_TENANT,
            max_global_entities: resolve_global_entity_cap_from_budget(),
            ch_watermark_lag_secs: 5,
            clickhouse_database,
            enable_clickhouse_fallback_poll: true,
        }
    }
}

/// Which telemetry storage backend the fusion worker runs alongside PostgreSQL `entity_fusion_inbox`.
#[derive(Clone)]
pub enum FusionBackend {
    /// ClickHouse deployment: reads `entity_fusion_inbox` + ClickHouse fallback poll + CH stateful/novelty passes.
    ClickHouse { dual_pool: DualPool },
    /// Zero-ClickHouse `nano-spool` deployment: reads `entity_fusion_inbox` + NanoStore stateful/novelty passes.
    NanoStore { pool: PgPool },
}

/// Summary metrics for one worker tick (for observability & deterministic tests).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FusionTickReport {
    pub observations_fetched: usize,
    pub observations_processed: usize,
    pub observations_rejected_loop: usize,
    pub observations_duplicate_origin: usize,
    pub alerts_delivered: usize,
    pub cases_grouped: usize,
    pub shadow_events_recorded: usize,
    pub fleet_storm_suppressed: usize,
    pub stateful_sensors_executed: usize,
    pub stateful_sensors_throttled: usize,
    pub lazy_novelty_checked: usize,
}

/// Lightweight 5-second tick entity fusion worker.
#[derive(Clone)]
pub struct EntityFusionWorker {
    config: FusionWorkerConfig,
    backend: FusionBackend,
    pool: PgPool,
    repo: EntityFusionRepository,
    alert_repo: AlertRepository,
    case_grouping: Arc<dyn CaseGroupingHook>,
    search_service: Option<SearchService>,
    fleet_storm: FleetSensorStormDetector,
    leader_fence: Option<LeaderFence>,
    engine: Arc<Mutex<FusionEngine>>,
    /// Short bounded TTL cache for per-tenant `nrt_fusion_settings.fusion_mode`.
    mode_cache: Arc<Mutex<HashMap<String, (FusionMode, Instant)>>>,
}

impl EntityFusionWorker {
    pub fn new(backend: FusionBackend, pool: PgPool, config: FusionWorkerConfig) -> Self {
        let engine = FusionEngine::new(config.mode)
            .with_max_entities_per_tenant(config.max_entities_per_tenant)
            .with_max_global_entities(config.max_global_entities)
            // P1-2: Hold entity at `Armed` until `deliver_evaluation` commits cleanly!
            .with_defer_alert_commit(true);
        let fleet_storm = FleetSensorStormDetector::default().with_pg_pool(pool.clone());
        Self {
            config,
            backend,
            repo: EntityFusionRepository::new(pool.clone()),
            alert_repo: AlertRepository::new(pool.clone()),
            pool,
            case_grouping: Arc::new(NoopCaseGroupingHook),
            search_service: None,
            fleet_storm,
            leader_fence: None,
            engine: Arc::new(Mutex::new(engine)),
            mode_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Resolve the effective [`FusionMode`] for `tenant_id`:
    /// 1. Explicit `NANO_FUSION_MODE` env override always wins when set.
    /// 2. Short bounded TTL cache backed by Postgres `nrt_fusion_settings.fusion_mode`
    ///    (falling back to `'default'` row, then `config.mode` which defaults to `Active`).
    pub async fn resolve_effective_mode(&self, tenant_id: &str) -> FusionMode {
        if let Some(forced) = self.config.env_mode_override {
            return forced;
        }
        let tenant = normalize_tenant(tenant_id);
        let ttl = Duration::from_secs(self.config.mode_cache_ttl_secs.max(1));
        {
            let cache = self.mode_cache.lock().await;
            if let Some(&(mode, fetched_at)) = cache.get(&tenant) {
                if fetched_at.elapsed() < ttl {
                    return mode;
                }
            }
        }
        let resolved = match self.repo.get_nrt_fusion_mode(&tenant).await {
            Ok(Some(mode)) => mode,
            Ok(None) => self.config.mode,
            Err(err) => {
                tracing::debug!(
                    tenant_id = %tenant,
                    error = %format!("{err:#}"),
                    "Failed reading per-tenant fusion_mode from Postgres; falling back to default"
                );
                self.config.mode
            }
        };
        let mut cache = self.mode_cache.lock().await;
        if cache.len() >= MAX_MODE_CACHE_ENTRIES && !cache.contains_key(&tenant) {
            cache.clear();
        }
        cache.insert(tenant, (resolved, Instant::now()));
        resolved
    }

    /// Invalidate the in-memory `fusion_mode` TTL cache (for tests or instant reload).
    pub async fn invalidate_mode_cache(&self) {
        self.mode_cache.lock().await.clear();
    }

    pub fn with_case_grouping(mut self, hook: Arc<dyn CaseGroupingHook>) -> Self {
        self.case_grouping = hook;
        self
    }

    /// Attach a [`SearchService`] (ClickHouse or NanoStore `NanoOcsfBackend`) so the
    /// 6 curated stateful 5-minute sensors and lazy novelty checks execute at runtime (P0-3).
    pub fn with_search_service(mut self, search_service: SearchService) -> Self {
        self.search_service = Some(search_service);
        self
    }

    pub fn with_leader_fence(mut self, fence: LeaderFence) -> Self {
        self.leader_fence = Some(fence);
        self
    }

    pub fn config(&self) -> &FusionWorkerConfig {
        &self.config
    }

    /// Spawn the 5-second tick loop (plus 5-minute stateful sensor cadence and
    /// hourly retention pruning). Runs ONLY while the process is awake
    /// (`MissedTickBehavior::Skip`, zero keepalive wakeups) and stops cleanly on `shutdown`.
    pub fn start(self, shutdown: ShutdownToken) -> tokio::task::JoinHandle<()> {
        let tick_secs = self.config.tick_interval_secs.max(1);
        let mode = self.config.mode;
        tokio::spawn(async move {
            tracing::info!(
                mode = mode.as_str(),
                tick_secs,
                max_obs_per_tx = self.config.max_observations_per_tx,
                max_global_entities = self.config.max_global_entities,
                stateful_sensors_wired = self.search_service.is_some(),
                "Entity fusion worker started (zero-LLM cross-family memory)"
            );
            if self.config.env_mode_override == Some(FusionMode::Off) {
                shutdown.cancelled().await;
                return;
            }
            let mut interval = tokio::time::interval(Duration::from_secs(tick_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate boot burst so startup stays lightweight.
            interval.tick().await;

            let mut last_stateful_run = Instant::now();
            let mut last_prune_run = Instant::now();

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {
                        tracing::info!("Entity fusion worker stopping on shutdown");
                        break;
                    }
                    _ = interval.tick() => {}
                }
                if let Some(ref fence) = self.leader_fence {
                    if !fence.still_leader(&self.pool).await {
                        continue;
                    }
                }
                match self.run_tick().await {
                    Ok(report) if report.observations_fetched > 0 => {
                        metrics::counter!("nanosiem_fusion_observations_processed_total")
                            .increment(report.observations_processed as u64);
                        metrics::counter!("nanosiem_fusion_alerts_delivered_total")
                            .increment(report.alerts_delivered as u64);
                        metrics::counter!("nanosiem_fusion_shadow_events_total")
                            .increment(report.shadow_events_recorded as u64);
                        tracing::debug!(
                            fetched = report.observations_fetched,
                            processed = report.observations_processed,
                            alerts = report.alerts_delivered,
                            cases = report.cases_grouped,
                            shadow = report.shadow_events_recorded,
                            "Entity fusion worker tick completed"
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!(
                            error = %format!("{err:#}"),
                            "Entity fusion worker tick failed; watermarks held for retry"
                        );
                    }
                }

                // P0-3: Bounded 5-minute stateful sensor execution + lazy novelty checks.
                if self.search_service.is_some()
                    && last_stateful_run.elapsed() >= Duration::from_secs(STATEFUL_5M_INTERVAL_SECS)
                {
                    last_stateful_run = Instant::now();
                    match self.run_stateful_5m_sensors_tick(Utc::now()).await {
                        Ok(srep) if srep.stateful_sensors_executed > 0 || srep.stateful_sensors_throttled > 0 => {
                            tracing::debug!(
                                executed = srep.stateful_sensors_executed,
                                throttled = srep.stateful_sensors_throttled,
                                obs = srep.observations_processed,
                                novelty = srep.lazy_novelty_checked,
                                "Entity fusion stateful 5m sensor pass completed"
                            );
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(
                                error = %format!("{err:#}"),
                                "Entity fusion stateful 5m sensor pass failed"
                            );
                        }
                    }
                }

                // P2-1: Hourly bounded retention pruning of inbox/shadow/storm/fleet tables.
                if last_prune_run.elapsed() >= Duration::from_secs(RETENTION_PRUNE_INTERVAL_SECS) {
                    last_prune_run = Instant::now();
                    match self.repo.prune_retention(Utc::now()).await {
                        Ok(stats) => {
                            if stats.inbox_deleted
                                + stats.shadow_deleted
                                + stats.storm_buckets_deleted
                                + stats.fleet_hits_deleted
                                > 0
                            {
                                tracing::debug!(
                                    inbox = stats.inbox_deleted,
                                    shadow = stats.shadow_deleted,
                                    storm_buckets = stats.storm_buckets_deleted,
                                    fleet_hits = stats.fleet_hits_deleted,
                                    "Entity fusion retention pruning completed"
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %format!("{err:#}"),
                                "Entity fusion hourly retention pruning failed"
                            );
                        }
                    }
                }
            }
        })
    }

    /// Execute one bounded tick (<= `max_observations_per_tx`).
    /// Watermarks advance strictly AFTER `process_batch` commits cleanly to PostgreSQL (P1-2).
    /// Also executes a bounded retry sweep for any `status = 'armed'` entities whose
    /// earlier alert delivery failed transiently (R2 P2-2).
    pub async fn run_tick(&self) -> anyhow::Result<FusionTickReport> {
        if self.config.env_mode_override == Some(FusionMode::Off) {
            return Ok(FusionTickReport::default());
        }
        let batch = self.fetch_next_batch().await?;
        let mut report = if !batch.observations.is_empty() || !batch.attestations.is_empty() {
            self.process_batch(batch.observations, batch.attestations)
                .await?
        } else {
            FusionTickReport::default()
        };

        // P1-2: Advance watermarks strictly AFTER batch persistence committed!
        for adv in batch.watermark_advances {
            if let Err(err) = self
                .repo
                .set_watermark_with_id(
                    &adv.stream_key,
                    adv.cursor_ts,
                    adv.cursor_seq,
                    &adv.cursor_id,
                )
                .await
            {
                tracing::warn!(
                    stream = %adv.stream_key,
                    error = %format!("{err:#}"),
                    "Failed advancing entity fusion watermark post-commit"
                );
            }
        }

        // R2 P2-2: Bounded retry sweep for any `status = 'armed'` entities whose
        // previous alert/case delivery failed transiently (only for tenants whose
        // effective runtime mode is `Active`).
        let (retried_alerts, retried_cases, retried_fleet_sup) =
            self.retry_pending_armed_deliveries(MAX_ARMED_RETRIES_PER_TICK).await;
        report.alerts_delivered += retried_alerts;
        report.cases_grouped += retried_cases;
        report.fleet_storm_suppressed += retried_fleet_sup;

        Ok(report)
    }

    /// Bounded delivery retry sweep for entities left in `status = 'armed'` after
    /// a transient alert/case delivery failure or fleet storm clearing (R2 P2-2).
    async fn retry_pending_armed_deliveries(&self, limit: usize) -> (usize, usize, usize) {
        let Ok(armed) = self.repo.list_pending_armed_entities(limit as i64).await else {
            return (0, 0, 0);
        };
        if armed.is_empty() {
            return (0, 0, 0);
        }
        let now = Utc::now();
        let mut alerts_delivered = 0usize;
        let mut cases_grouped = 0usize;
        let mut fleet_suppressed = 0usize;

        for (tenant, scope_hash, ent) in armed {
            if self.resolve_effective_mode(&tenant).await != FusionMode::Active {
                continue;
            }
            // Ensure latest PG state & 1-hop peers are hydrated before re-evaluating.
            let Ok(Some((state, buckets))) =
                self.repo.load_entity(&tenant, &scope_hash, &ent).await
            else {
                continue;
            };
            let peer_links = state.session_links.clone();
            {
                let mut eng = self.engine.lock().await;
                eng.set_mode(FusionMode::Active);
                eng.hydrate_entity(state, buckets);
            }
            for link in peer_links {
                for peer_scope in [link.effective_scope.scope_hash(), scope_hash.clone()] {
                    if let Ok(Some((pst, pbk))) =
                        self.repo.load_entity(&tenant, &peer_scope, &link.peer).await
                    {
                        let mut eng = self.engine.lock().await;
                        eng.hydrate_entity(pst, pbk);
                    }
                }
            }

            let eval_opt = {
                let mut eng = self.engine.lock().await;
                eng.evaluate_armed_retry(&tenant, &scope_hash, &ent, now)
            };
            let Some((eval, sensor_id)) = eval_opt else {
                continue;
            };

            match self.deliver_evaluation(&eval, &sensor_id, now).await {
                DeliveryResult::Delivered { case_id, families } => {
                    alerts_delivered += 1;
                    if case_id.is_some() {
                        cases_grouped += 1;
                    }
                    self.commit_delivered_state(&eval, case_id, &families).await;
                }
                DeliveryResult::FleetStormSuppressed => {
                    fleet_suppressed += 1;
                }
                DeliveryResult::SkippedOrFailed => {}
            }
        }
        (alerts_delivered, cases_grouped, fleet_suppressed)
    }

    async fn commit_delivered_state(
        &self,
        eval: &EntityEvaluation,
        case_id: Option<Uuid>,
        families: &[EvidenceFamily],
    ) {
        let updated_state = {
            let mut eng = self.engine.lock().await;
            eng.confirm_alert_delivered(
                &eval.tenant_id,
                &eval.scope_hash,
                &eval.entity,
                case_id,
                families,
            );
            eng.get_state(&eval.tenant_id, &eval.scope_hash, &eval.entity)
                .cloned()
        };
        if let Some(updated_state) = updated_state {
            match self.pool.begin().await {
                Ok(mut tx) => {
                    if let Err(err) =
                        EntityFusionRepository::upsert_state_in_tx(&mut tx, &updated_state).await
                    {
                        tracing::warn!(
                            entity = %updated_state.entity.entity_key,
                            error = %format!("{err:#}"),
                            "Failed persisting post-delivery Alerted state onto entity_fusion_state"
                        );
                    } else if let Err(err) = tx.commit().await {
                        tracing::warn!(
                            entity = %updated_state.entity.entity_key,
                            error = %format!("{err:#}"),
                            "Failed committing post-delivery Alerted state onto entity_fusion_state"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        entity = %updated_state.entity.entity_key,
                        error = %format!("{err:#}"),
                        "Failed starting tx for post-delivery Alerted state"
                    );
                }
            }
        }
    }

    /// Execute one bounded pass of the 6 curated stateful 5-minute sensors
    /// (wired to `fusion_scan_ledger` enforcing `<= 128 MiB/run` and `<= 288 GiB/day`
    /// per tenant), plus multi-tenant lazy novelty checks on entities that already
    /// have `>= 1` clue (P0-3 + R2 P1-2 + R2 P1-3).
    pub async fn run_stateful_5m_sensors_tick(
        &self,
        now: DateTime<Utc>,
    ) -> anyhow::Result<FusionTickReport> {
        let mut combined = FusionTickReport::default();
        if self.config.env_mode_override == Some(FusionMode::Off) {
            return Ok(combined);
        }
        let Some(ref search) = self.search_service else {
            return Ok(combined);
        };

        // R3 P1-1 (NAN-6312): Authoritative tenant list from storage context ONLY.
        // ClickHouse is single-tenant (`resolve_default_gdpr_tenant_id()`); NanoStore
        // iterates active tenants bound via `with_gdpr_tenant(tenant_ctx, ...)`.
        let default_tenant = crate::search::external_executor::resolve_default_gdpr_tenant_id();
        let active_tenants = {
            let mut ts = self.repo.list_active_tenants(64).await.unwrap_or_default();
            if !ts.iter().any(|t| t.eq_ignore_ascii_case(&default_tenant)) {
                ts.push(default_tenant.clone());
            }
            ts
        };

        let sensors = stateful_5m_sensors();
        let mut all_observations: Vec<FusionObservation> = Vec::new();
        let mut watermark_advances: Vec<WatermarkAdvance> = Vec::new();

        for sensor in &sensors {
            let schedule = sensor.late_arrival.unwrap_or(DEFAULT_STATEFUL_LATE_SCHEDULE);
            let passes: Vec<(&'static str, DateTime<Utc>, DateTime<Utc>)> = match &self.backend {
                FusionBackend::ClickHouse { .. } => {
                    let wins = clickhouse_late_arrival_windows(now, schedule);
                    wins.into_iter()
                        .enumerate()
                        .map(|(i, (s, e))| {
                            let label = match i {
                                0 => "primary",
                                1 => "late_20m",
                                _ => "late_4h",
                            };
                            (label, s, e)
                        })
                        .collect()
                }
                FusionBackend::NanoStore { .. } => {
                    // Primary 5m window + bounded 72h back-check window (run once per hour).
                    let mut p = vec![("primary", now - chrono::Duration::minutes(5), now)];
                    let backcheck_key = format!("stateful:{}:backcheck_72h", sensor.id);
                    let due = self
                        .repo
                        .get_watermark(&backcheck_key)
                        .await
                        .ok()
                        .flatten()
                        .and_then(|w| w.cursor_ts)
                        .is_none_or(|last| now - last >= chrono::Duration::hours(1));
                    if due {
                        let cutoff = nanostore_backcheck_cutoff(now, schedule);
                        p.push(("backcheck_72h", cutoff, now));
                    }
                    p
                }
            };

            let run_tenants: Vec<String> = match &self.backend {
                // ClickHouse is single-tenant (`clickhouse/ocsf/init.sql:32`): pin strictly to
                // the authoritative deployment tenant ID (`NAN-6312`, R3 P1-1).
                FusionBackend::ClickHouse { .. } => vec![default_tenant.clone()],
                // NanoStore executes per tenant under authoritative GDPR tenant context.
                FusionBackend::NanoStore { .. } => active_tenants.clone(),
            };

            for tenant_ctx in &run_tenants {
                if self.resolve_effective_mode(tenant_ctx).await == FusionMode::Off {
                    continue;
                }
                for &(pass_label, start, end) in &passes {
                    let wm_key = if matches!(self.backend, FusionBackend::NanoStore { .. })
                        && !tenant_ctx.eq_ignore_ascii_case(&default_tenant)
                    {
                        format!("stateful:{}:{}:{}", sensor.id, tenant_ctx, pass_label)
                    } else {
                        format!("stateful:{}:{}", sensor.id, pass_label)
                    };
                    let bucket_seq = end.timestamp().div_euclid(300);
                    if let Ok(Some(wm)) = self.repo.get_watermark(&wm_key).await {
                        if wm.cursor_seq >= bucket_seq && pass_label != "backcheck_72h" {
                            continue;
                        }
                    }

                    // Enforce shared `fusion_scan_ledger` <= 128 MiB/run & <= 288 GiB/day BEFORE querying!
                    let verdict = self
                        .repo
                        .try_reserve_stateful_scan_bytes(
                            tenant_ctx,
                            now.date_naive(),
                            sensor.id,
                            DEFAULT_STATEFUL_RUN_ESTIMATE_BYTES,
                            sensor.max_bytes_per_run,
                            None,
                        )
                        .await?;
                    match verdict {
                        ScanBudgetVerdict::Admitted { .. } => {}
                        ScanBudgetVerdict::ExceedsPerRunCap { .. }
                        | ScanBudgetVerdict::ExceedsDailyCeiling { .. } => {
                            combined.stateful_sensors_throttled += 1;
                            tracing::info!(
                                sensor_id = sensor.id,
                                tenant_id = %tenant_ctx,
                                pass = pass_label,
                                verdict = ?verdict,
                                "Throttled stateful 5m fusion sensor under fusion_scan_ledger budget ceiling"
                            );
                            continue;
                        }
                    }

                    let req = SearchRequest {
                        query: sensor.npl_query.to_string(),
                        time_range: TimeRangeInput::new(start, end),
                        limit: Some(100),
                        offset: Some(0),
                        include_sql: Some(false),
                        skip_histogram: true,
                        skip_field_stats: true,
                        use_cache: false,
                        table_view: false,
                        request_id: None,
                        async_mode: false,
                        priority: Some("analytics".to_string()),
                        dataset: Some("logs".to_string()),
                        deep_scan: Some(false),
                    };

                    let search_res = if matches!(self.backend, FusionBackend::NanoStore { .. }) {
                        crate::search::external_executor::with_gdpr_tenant(
                            tenant_ctx.as_str(),
                            search.search(req, &ScopeSet::unrestricted()),
                        )
                        .await
                    } else {
                        search.search(req, &ScopeSet::unrestricted()).await
                    };

                    match search_res {
                        Ok(resp) => {
                            combined.stateful_sensors_executed += 1;
                            let obs = stateful_sensor_rows_to_observations(
                                sensor,
                                &resp.results,
                                end,
                                now,
                                tenant_ctx,
                            );
                            all_observations.extend(obs);
                            watermark_advances.push(WatermarkAdvance {
                                stream_key: wm_key,
                                cursor_ts: Some(end),
                                cursor_seq: bucket_seq,
                                cursor_id: String::new(),
                            });
                        }
                        Err(err) => {
                            tracing::warn!(
                                sensor_id = sensor.id,
                                tenant_id = %tenant_ctx,
                                pass = pass_label,
                                error = %format!("{err:#}"),
                                "Stateful 5m fusion sensor search failed; watermark held for retry"
                            );
                        }
                    }
                }
            }
        }

        // Lazy novelty hook: inspect entities across ALL tenants that already have >= 1 clue.
        combined.lazy_novelty_checked = self.run_lazy_novelty_pass(now).await;

        if !all_observations.is_empty() {
            let batch_report = self.process_batch(all_observations, Vec::new()).await?;
            combined.observations_fetched = batch_report.observations_fetched;
            combined.observations_processed = batch_report.observations_processed;
            combined.observations_rejected_loop = batch_report.observations_rejected_loop;
            combined.observations_duplicate_origin = batch_report.observations_duplicate_origin;
            combined.alerts_delivered = batch_report.alerts_delivered;
            combined.cases_grouped = batch_report.cases_grouped;
            combined.shadow_events_recorded = batch_report.shadow_events_recorded;
            combined.fleet_storm_suppressed = batch_report.fleet_storm_suppressed;
        }

        // Advance stateful sensor watermarks strictly AFTER `process_batch` commits!
        for adv in watermark_advances {
            let _ = self
                .repo
                .set_watermark_with_id(
                    &adv.stream_key,
                    adv.cursor_ts,
                    adv.cursor_seq,
                    &adv.cursor_id,
                )
                .await;
        }

        Ok(combined)
    }

    /// Run strictly lazy novelty checks against entities across ALL tenants that already
    /// have `>= 1` clue (`baseline_incomplete` on days `0..=6`; `novel` only on day `7+`),
    /// using real observed `(dim, val)` pairs and persisting results onto observation
    /// metadata (R2 P1-3).
    async fn run_lazy_novelty_pass(&self, now: DateTime<Utc>) -> usize {
        let Ok(candidates) = self.repo.list_entities_with_clues(32).await else {
            return 0;
        };
        if candidates.is_empty() {
            return 0;
        }
        let mut checked = 0usize;

        for (tenant_id, scope_hash, ent, clue_count) in candidates {
            // Load entity buckets so we extract a concrete observed `(dim, val)` (never `"*"`!).
            let buckets = {
                let eng = self.engine.lock().await;
                eng.get_buckets(&tenant_id, &scope_hash, &ent)
                    .map(|m| m.values().cloned().collect::<Vec<_>>())
            };
            let buckets = match buckets {
                Some(b) if !b.is_empty() => b,
                _ => match self.repo.load_entity(&tenant_id, &scope_hash, &ent).await {
                    Ok(Some((state, bks))) => {
                        let mut eng = self.engine.lock().await;
                        eng.hydrate_entity(state, bks.clone());
                        bks
                    }
                    _ => continue,
                },
            };

            let Some((dim, val)) = extract_novelty_dim_val(ent.entity_type, &buckets) else {
                continue;
            };

            let outcome_opt = match &self.backend {
                FusionBackend::ClickHouse { dual_pool } => {
                    let agg_table = dual_pool
                        .table_names()
                        .read("ocsf_entity_dimension_day_agg");
                    let sql = clickhouse_lazy_novelty_sql_for_table(&agg_table);
                    let agg_entity_type = ocsf_dimension_agg_entity_type(ent.entity_type);
                    match dual_pool
                        .clickhouse()
                        .query(&sql)
                        .param("entity_type", agg_entity_type)
                        .param("entity_value", ent.entity_key.as_str())
                        .param("dim", dim)
                        .param("val", val.as_str())
                        .fetch_optional::<ChLazyNoveltyRow>()
                        .await
                    {
                        Ok(Some(r)) => Some(evaluate_lazy_novelty(&LazyNoveltyInput {
                            existing_clue_count: clue_count,
                            healthy_baseline_days: r.healthy_days,
                            prior_seen_count: r.prior_seen_count,
                        })),
                        Ok(None) => Some(evaluate_lazy_novelty(&LazyNoveltyInput {
                            existing_clue_count: clue_count,
                            healthy_baseline_days: 0,
                            prior_seen_count: 0,
                        })),
                        Err(err) => {
                            tracing::debug!(
                                entity = %ent.entity_key,
                                error = %format!("{err:#}"),
                                "ClickHouse lazy novelty query failed"
                            );
                            None
                        }
                    }
                }
                FusionBackend::NanoStore { .. } => {
                    let Some(ref search) = self.search_service else {
                        continue;
                    };
                    self.evaluate_nanostore_lazy_novelty(
                        search,
                        &tenant_id,
                        &ent,
                        clue_count,
                        dim,
                        &val,
                        now,
                    )
                    .await
                }
            };

            if let Some(outcome) = outcome_opt {
                let attached = {
                    let mut eng = self.engine.lock().await;
                    eng.attach_lazy_novelty(
                        &tenant_id,
                        &scope_hash,
                        &ent,
                        dim,
                        &val,
                        &outcome,
                        now,
                    )
                };
                if let Some((family, payload)) = attached {
                    if let Err(err) = self
                        .repo
                        .persist_entity_novelty_metadata(
                            &tenant_id,
                            &scope_hash,
                            &ent,
                            family,
                            &payload,
                        )
                        .await
                    {
                        tracing::debug!(
                            entity = %ent.entity_key,
                            error = %format!("{err:#}"),
                            "Best-effort persistence of lazy novelty metadata failed"
                        );
                    }
                }
                checked += 1;
            }
        }
        checked
    }

    /// NanoStore lazy novelty evaluation computing `healthy_baseline_days` (via
    /// 30-day `timechart span=1d count()` for the entity) INDEPENDENTLY from
    /// `prior_seen_count` for `(entity, dim, val)` so `LazyNoveltyOutcome::Novel`
    /// is genuinely reachable once `healthy_baseline_days >= 7` (R2 P1-3).
    #[allow(clippy::too_many_arguments)]
    async fn evaluate_nanostore_lazy_novelty(
        &self,
        search: &SearchService,
        tenant_id: &str,
        ent: &EntityRef,
        clue_count: usize,
        dim: &str,
        val: &str,
        now: DateTime<Utc>,
    ) -> Option<super::types::LazyNoveltyOutcome> {
        let entity_field = match ent.entity_type {
            FusionEntityType::User => "user.name",
            FusionEntityType::Device | FusionEntityType::Workload => "device.hostname",
            FusionEntityType::Ip => "src_endpoint.ip",
        };
        let dim_field = match dim {
            "process_name" => "process.name",
            "dest_ip" => "dst_endpoint.ip",
            "src_ip" => "src_endpoint.ip",
            "src_host" => "device.hostname",
            "user" => "user.name",
            _ => return None,
        };
        let escaped_ent = escape_npl_quoted(&ent.entity_key);
        let escaped_val = escape_npl_quoted(val);
        let range = TimeRangeInput::new(
            now - chrono::Duration::days(30),
            now - chrono::Duration::days(1),
        );

        // 1. Measure independent healthy baseline days for this entity over prior 30 days.
        let days_req = SearchRequest {
            query: format!(r#"{entity_field}="{escaped_ent}" | timechart span=1d count()"#),
            time_range: range.clone(),
            limit: Some(31),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: true,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("analytics".to_string()),
            dataset: Some("logs".to_string()),
            deep_scan: Some(false),
        };
        let days_resp = crate::search::external_executor::with_gdpr_tenant(
            tenant_id,
            search.search(days_req, &ScopeSet::unrestricted()),
        )
        .await
        .ok()?;
        let healthy_days = count_active_timechart_days(&days_resp.results);

        // Fast short-circuit on days 0..=6: skip second query and emit BaselineIncomplete!
        if healthy_days < super::types::LAZY_NOVELTY_MIN_BASELINE_DAYS {
            return Some(evaluate_lazy_novelty(&LazyNoveltyInput {
                existing_clue_count: clue_count,
                healthy_baseline_days: healthy_days,
                prior_seen_count: 0,
            }));
        }

        // 2. Measure prior historical count for this specific `(entity, dim, val)` pair.
        let seen_req = SearchRequest {
            query: format!(
                r#"{entity_field}="{escaped_ent}" {dim_field}="{escaped_val}" | stats count() as seen_count"#
            ),
            time_range: range,
            limit: Some(1),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: true,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("analytics".to_string()),
            dataset: Some("logs".to_string()),
            deep_scan: Some(false),
        };
        let seen_resp = crate::search::external_executor::with_gdpr_tenant(
            tenant_id,
            search.search(seen_req, &ScopeSet::unrestricted()),
        )
        .await
        .ok()?;
        let prior_seen_count = seen_resp
            .results
            .first()
            .and_then(|r| json_field_i64(r, "seen_count"))
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0);

        Some(evaluate_lazy_novelty(&LazyNoveltyInput {
            existing_clue_count: clue_count,
            healthy_baseline_days: healthy_days,
            prior_seen_count,
        }))
    }

    /// Process a bounded batch of normalized observations + session attestations,
    /// persisting state updates in a single PostgreSQL transaction (<= 500 obs)
    /// and routing deterministic alerts through [`CaseGroupingHook`].
    ///
    /// Hard invariants (P1-1 & P1-2):
    /// - Fails CLOSED if `repo.load_entity` returns an error (never overwrites existing
    ///   PG state with a blank 1-observation state!).
    /// - Hydrates BOTH touched entities AND their 1-hop `session_links` peers from Postgres
    ///   (restoring persisted links into `EntityLinker`!) before `ingest()`.
    /// - Commits `status = Alerted` + `alerted_families` ONLY AFTER `deliver_evaluation`
    ///   succeeds (so transient `create_alert` failures or fleet storm suppression never
    ///   lock out retry!).
    pub async fn process_batch(
        &self,
        observations: Vec<FusionObservation>,
        attestations: Vec<SessionAttestation>,
    ) -> anyhow::Result<FusionTickReport> {
        let mut report = FusionTickReport {
            observations_fetched: observations.len(),
            ..Default::default()
        };
        if self.config.env_mode_override == Some(FusionMode::Off) {
            return Ok(report);
        }

        let capped: Vec<FusionObservation> = observations
            .into_iter()
            .take(self.config.max_observations_per_tx)
            .collect();

        // Resolve effective per-tenant runtime mode (respecting env override > PG settings > Active).
        let mut tenant_modes: HashMap<String, FusionMode> = HashMap::new();
        for obs in &capped {
            let tenant = normalize_tenant(&obs.tenant_id);
            if !tenant_modes.contains_key(&tenant) {
                let mode = self.resolve_effective_mode(&tenant).await;
                tenant_modes.insert(tenant, mode);
            }
        }
        if !tenant_modes.is_empty() && tenant_modes.values().all(|&m| m == FusionMode::Off) {
            return Ok(report);
        }

        let now = Utc::now();
        let mut dirty_entities: BTreeSet<(String, String, EntityRef)> = BTreeSet::new();
        let mut touched_tenants: BTreeSet<String> = BTreeSet::new();
        let mut pending_deliveries: Vec<(EntityEvaluation, String)> = Vec::new();
        let mut pending_shadow: Vec<super::types::ShadowDecisionEvent> = Vec::new();

        // P1-1 + P1-2: Hydrate touched entities AND 1-hop session-linked peer entities
        // from Postgres; fail CLOSED on any hydration error!
        {
            let mut keys_to_check = BTreeSet::new();
            for obs in &capped {
                let tenant = normalize_tenant(&obs.tenant_id);
                keys_to_check.insert((tenant, obs.scope.scope_hash(), obs.entity.clone()));
            }
            for att in &attestations {
                let tenant = normalize_tenant(&att.tenant_id);
                keys_to_check.insert((
                    tenant.clone(),
                    att.source_scope.scope_hash(),
                    att.source.clone(),
                ));
                keys_to_check.insert((tenant, att.target_scope.scope_hash(), att.target.clone()));
            }

            let mut one_hop_peers: BTreeSet<(String, String, EntityRef)> = BTreeSet::new();
            for (tenant, scope_hash, ent) in &keys_to_check {
                let cached_rev: Option<i64> = {
                    let eng = self.engine.lock().await;
                    if let Some(st) = eng.get_state(tenant, scope_hash, ent) {
                        for link in &st.session_links {
                            one_hop_peers.insert((
                                tenant.clone(),
                                link.effective_scope.scope_hash(),
                                link.peer.clone(),
                            ));
                            one_hop_peers.insert((
                                tenant.clone(),
                                scope_hash.clone(),
                                link.peer.clone(),
                            ));
                        }
                        Some(st.revision)
                    } else {
                        None
                    }
                };
                // R2 P1-1: Check Postgres revision even when cached so cross-process
                // `CaseService::update_status` (`on_case_closed_or_dismissed` clearing
                // `linked_case_id` & activating 24h benign suppression) is NEVER ignored
                // or overwritten by stale in-memory state!
                let need_load = match cached_rev {
                    None => true,
                    Some(rev) => {
                        let pg_rev = self
                            .repo
                            .load_entity_revision(tenant, scope_hash, ent)
                            .await?;
                        should_rehydrate_cached_entity(Some(rev), pg_rev)
                    }
                };
                if need_load {
                    // Fail CLOSED on DB error so we NEVER overwrite existing PG state with a blank record!
                    let loaded = self.repo.load_entity(tenant, scope_hash, ent).await?;
                    if let Some((state, buckets)) = loaded {
                        for link in &state.session_links {
                            one_hop_peers.insert((
                                tenant.clone(),
                                link.effective_scope.scope_hash(),
                                link.peer.clone(),
                            ));
                            one_hop_peers.insert((
                                tenant.clone(),
                                scope_hash.clone(),
                                link.peer.clone(),
                            ));
                        }
                        let mut eng = self.engine.lock().await;
                        eng.hydrate_entity(state, buckets);
                    }
                }
            }

            // Hydrate (or refresh stale revisions of) 1-hop session-linked peer entities before reducing!
            for (tenant, peer_scope_hash, peer_ent) in one_hop_peers {
                if keys_to_check.contains(&(tenant.clone(), peer_scope_hash.clone(), peer_ent.clone()))
                {
                    continue;
                }
                let cached_rev = {
                    let eng = self.engine.lock().await;
                    eng.get_state(&tenant, &peer_scope_hash, &peer_ent)
                        .map(|s| s.revision)
                };
                let need_load = match cached_rev {
                    None => true,
                    Some(rev) => {
                        let pg_rev = self
                            .repo
                            .load_entity_revision(&tenant, &peer_scope_hash, &peer_ent)
                            .await?;
                        should_rehydrate_cached_entity(Some(rev), pg_rev)
                    }
                };
                if need_load {
                    let loaded = self
                        .repo
                        .load_entity(&tenant, &peer_scope_hash, &peer_ent)
                        .await?;
                    if let Some((state, buckets)) = loaded {
                        let mut eng = self.engine.lock().await;
                        eng.hydrate_entity(state, buckets);
                    }
                }
            }
        }

        // Reduce batch inside the in-memory engine (fast, zero lock held across I/O).
        {
            let mut eng = self.engine.lock().await;
            for att in &attestations {
                let _ = eng.register_session_attestation(att, now);
            }
            for obs in capped {
                let tenant = normalize_tenant(&obs.tenant_id);
                let obs_mode = tenant_modes
                    .get(&tenant)
                    .copied()
                    .unwrap_or(self.config.mode);
                eng.set_mode(obs_mode);
                let sensor_id = obs.sensor_id.clone();
                match eng.ingest(obs) {
                    IngestResult::Disabled => {}
                    IngestResult::RejectedLoop { .. } => {
                        report.observations_rejected_loop += 1;
                    }
                    IngestResult::DuplicateOrigin { .. } => {
                        report.observations_duplicate_origin += 1;
                    }
                    IngestResult::Processed {
                        primary,
                        linked_evaluations,
                        ..
                    } => {
                        report.observations_processed += 1;
                        touched_tenants.insert(primary.tenant_id.clone());
                        dirty_entities.insert((
                            primary.tenant_id.clone(),
                            primary.scope_hash.clone(),
                            primary.entity.clone(),
                        ));

                        for eval in std::iter::once(primary).chain(linked_evaluations) {
                            dirty_entities.insert((
                                eval.tenant_id.clone(),
                                eval.scope_hash.clone(),
                                eval.entity.clone(),
                            ));
                            if let Some(ref shadow) = eval.shadow_event {
                                pending_shadow.push(shadow.clone());
                            }
                            if obs_mode == FusionMode::Active
                                && matches!(
                                    eval.case_action,
                                    super::types::CaseAction::OpenOrAttachCase { .. }
                                        | super::types::CaseAction::UpdateExistingCase { .. }
                                )
                            {
                                pending_deliveries.push((eval, sensor_id.clone()));
                            }
                        }
                    }
                }
            }
        }

        // Persist updated observation buckets + entity states (Armed, not yet Alerted) in ONE Postgres tx.
        if !dirty_entities.is_empty() {
            let snapshots = {
                let eng = self.engine.lock().await;
                let mut snaps = Vec::with_capacity(dirty_entities.len());
                for (tenant, scope_hash, ent) in &dirty_entities {
                    if let (Some(st), Some(bks)) = (
                        eng.get_state(tenant, scope_hash, ent).cloned(),
                        eng.get_buckets(tenant, scope_hash, ent)
                            .map(|m| m.values().cloned().collect::<Vec<_>>()),
                    ) {
                        snaps.push((st, bks));
                    }
                }
                snaps
            };

            let mut tx = self.pool.begin().await?;
            for (state, buckets) in &snapshots {
                for bucket in buckets {
                    EntityFusionRepository::upsert_observation_in_tx(
                        &mut tx,
                        &state.tenant_id,
                        &state.scope_hash,
                        &state.entity,
                        bucket,
                    )
                    .await?;
                }
                EntityFusionRepository::upsert_state_in_tx(&mut tx, state).await?;
            }
            tx.commit().await?;
        }

        // Record shadow-mode audit events (never mutates cases).
        for shadow in pending_shadow {
            if let Err(err) = self.repo.insert_shadow_event(&shadow).await {
                tracing::warn!(
                    entity = %shadow.entity.entity_key,
                    error = %format!("{err:#}"),
                    "Failed writing entity_fusion_shadow_events row"
                );
            } else {
                report.shadow_events_recorded += 1;
            }
        }

        // Deliver Active-mode alerts through AlertRepository + CaseGroupingHook (ZERO raw INSERT INTO cases!).
        // P1-2: Persist `status = Alerted` + `alerted_families` + `linked_case_id` ONLY AFTER delivery succeeds!
        for (eval, sensor_id) in pending_deliveries {
            let delivered = self.deliver_evaluation(&eval, &sensor_id, now).await;
            match delivered {
                DeliveryResult::Delivered { case_id, families } => {
                    report.alerts_delivered += 1;
                    if case_id.is_some() {
                        report.cases_grouped += 1;
                    }
                    self.commit_delivered_state(&eval, case_id, &families).await;
                }
                DeliveryResult::FleetStormSuppressed => {
                    report.fleet_storm_suppressed += 1;
                }
                DeliveryResult::SkippedOrFailed => {}
            }
        }

        // Enforce bounded capacity (50k rows/tenant) in Postgres.
        for tenant in touched_tenants {
            if let Err(err) = self
                .repo
                .evict_excess_tenant_rows(&tenant, Some(self.config.max_entities_per_tenant as i64))
                .await
            {
                tracing::warn!(
                    tenant = %tenant,
                    error = %format!("{err:#}"),
                    "Failed enforcing entity_fusion_state tenant capacity cap"
                );
            }
        }

        Ok(report)
    }

    async fn deliver_evaluation(
        &self,
        eval: &EntityEvaluation,
        sensor_id: &str,
        now: DateTime<Utc>,
    ) -> DeliveryResult {
        let FusionDecision::AlertNow {
            trigger,
            families,
            domains,
            contributing_entities,
            effective_scope,
            evidence_ids,
            is_critical_tripwire,
        } = &eval.decision
        else {
            return DeliveryResult::SkippedOrFailed;
        };

        // Check MSSP fleet sensor storm collapse (5+ tenants in 10m; critical & >=3-family exempt!).
        let fleet_verdict = self
            .fleet_storm
            .record_and_check_durable_at(
                sensor_id,
                &eval.tenant_id,
                *is_critical_tripwire,
                families.len(),
                now,
            )
            .await;
        if fleet_verdict.is_suppressed() {
            tracing::warn!(
                sensor_id = %sensor_id,
                tenant_id = %eval.tenant_id,
                entity = %eval.entity.entity_key,
                "Suppressed non-critical fusion alert under MSSP cross-tenant fleet sensor storm"
            );
            return DeliveryResult::FleetStormSuppressed;
        }

        let severity = if *is_critical_tripwire || families.len() >= 3 {
            Severity::High
        } else {
            Severity::Medium
        };
        let title = build_fusion_alert_title(eval, families);
        let mut matched_events = build_fusion_matched_events(
            eval,
            *trigger,
            families,
            domains,
            contributing_entities,
            effective_scope,
            evidence_ids,
            *is_critical_tripwire,
            now,
        );
        // R2 P1-3: Attach persisted lazy novelty evaluation onto the alert's matched
        // event payload when present on any contributing observation bucket.
        let latest_novelty = {
            let eng = self.engine.lock().await;
            eng.get_buckets(&eval.tenant_id, &eval.scope_hash, &eval.entity)
                .and_then(|buckets| {
                    buckets
                        .values()
                        .filter_map(|b| b.metadata.get("_nano_lazy_novelty"))
                        .next()
                        .cloned()
                })
        };
        if let (Some(novelty), Some(first_obj)) = (
            latest_novelty,
            matched_events
                .as_array_mut()
                .and_then(|arr| arr.first_mut())
                .and_then(|v| v.as_object_mut()),
        ) {
            first_obj.insert("_nano_fusion_novelty".to_string(), novelty);
        }
        let source_id = format!(
            "fusion:{}:{}",
            eval.entity.entity_type.as_str(),
            eval.entity.entity_key
        );

        let alert = match self
            .alert_repo
            .create_alert(AlertInsert {
                kind: "risk_notable",
                rule_id: None,
                source_id: Some(source_id),
                severity: &severity,
                matched_events: &matched_events,
                event_hash: None,
                match_count: Some(evidence_ids.len().max(1) as i64),
            })
            .await
        {
            Ok(a) => a,
            Err(err) => {
                tracing::warn!(
                    entity = %eval.entity.entity_key,
                    error = %format!("{err:#}"),
                    "Failed persisting deterministic fusion alert"
                );
                return DeliveryResult::SkippedOrFailed;
            }
        };

        let permissions = permissions_from_scope(effective_scope);
        let case_id = match self
            .case_grouping
            .group_alert(&alert, Some(&title), permissions)
            .await
        {
            Ok(Some(grouped)) => Some(grouped.case_id),
            Ok(None) => None,
            Err(err) => {
                tracing::warn!(
                    alert_id = %alert.id,
                    entity = %eval.entity.entity_key,
                    error = %format!("{err:#}"),
                    "CaseGroupingHook failed for deterministic fusion alert"
                );
                None
            }
        };

        DeliveryResult::Delivered {
            case_id,
            families: families.clone(),
        }
    }

    async fn fetch_next_batch(&self) -> anyhow::Result<FetchedBatch> {
        let mut out = self.fetch_inbox_batch().await?;

        // R2 P0-2: Bounded incremental raw-log sweep executing the 12 curated weak
        // stateless Tier-0 observation sensors + 3 human-approved critical tripwires
        // (plus raw 3002/3003/6003 session attestations) across BOTH ClickHouse and
        // NanoStore even when ZERO user detection rules exist!
        if out.observations.len() < self.config.max_observations_per_tx {
            let remaining = self
                .config
                .max_observations_per_tx
                .saturating_sub(out.observations.len());
            let raw_batch = self.fetch_curated_raw_stateless_batch(remaining).await?;
            out.observations.extend(raw_batch.observations);
            out.attestations.extend(raw_batch.attestations);
            out.watermark_advances.extend(raw_batch.watermark_advances);
        }

        // Secondary fallback poll for ClickHouse raw MV signals / findings in case
        // rows arrived directly without going through `entity_fusion_inbox`.
        if let FusionBackend::ClickHouse { dual_pool } = &self.backend {
            if self.config.enable_clickhouse_fallback_poll
                && out.observations.len() < self.config.max_observations_per_tx
            {
                let remaining = self
                    .config
                    .max_observations_per_tx
                    .saturating_sub(out.observations.len());
                let ch_batch = self.fetch_clickhouse_fallback_batch(dual_pool, remaining).await?;
                out.observations.extend(ch_batch.observations);
                out.attestations.extend(ch_batch.attestations);
                out.watermark_advances.extend(ch_batch.watermark_advances);
            }
        }
        Ok(out)
    }

    /// Bounded incremental sweep of raw ingested OCSF logs using selective pushdown
    /// queries (R3 P0-1 + `NAN-6551`):
    /// 1. Skips tenants with `FusionMode::Off` so disabled tenants never consume
    ///    shared search or observation budget.
    /// 2. Executes in strict 4-tier priority order across ALL enabled tenants so
    ///    routine weak volume on any tenant can NEVER starve critical tripwires:
    ///    - Tier 1: Fast Pass 1 `tripwires` for every enabled tenant
    ///    - Tier 2: Monotonic `:late_2m` `tripwires` catch-up for every enabled tenant
    ///    - Tier 3: Fast Pass 1 weak slices (`weak_endpoint`, `weak_identity_cloud`)
    ///    - Tier 4: Monotonic `:late_2m` weak slice catch-up
    /// 3. Pass 2 clamps strictly to the pre-tick committed fast watermark (`existing_wm`)
    ///    and fast-forwards `:late_2m` past already-settled slices (`<= now - 120s`)
    ///    that Pass 1 just scanned, eliminating burst/outage double-scans.
    /// 4. Defers slices when `remaining_budget` drops below the minimum viable floor
    ///    (`2` for tripwires, `10` for weak slices) instead of issuing `limit = 1`
    ///    inclusive-`since` stalls.
    /// 5. On NanoStore, iterates `active_tenants` under `with_gdpr_tenant(tenant_ctx, ...)`
    ///    with per-tenant watermarks; on ClickHouse, stamps `resolve_default_gdpr_tenant_id()`.
    /// 6. When a query hits its row limit or `resp.truncated`, advances the watermark ONLY
    ///    to the last processed row's timestamp (NEVER jumping blindly past dropped rows!).
    async fn fetch_curated_raw_stateless_batch(
        &self,
        budget: usize,
    ) -> anyhow::Result<FetchedBatch> {
        const MIN_TRIPWIRE_SLICE_BUDGET: usize = 2;
        const MIN_WEAK_SLICE_BUDGET: usize = 10;

        let mut out = FetchedBatch::default();
        let Some(ref search) = self.search_service else {
            return Ok(out);
        };
        if budget < MIN_TRIPWIRE_SLICE_BUDGET {
            return Ok(out);
        }

        let now = Utc::now();
        let upper = now - chrono::Duration::seconds(self.config.ch_watermark_lag_secs.max(1));
        let default_since = upper - chrono::Duration::seconds(60);
        let min_since = upper - chrono::Duration::minutes(15);

        let default_tenant = crate::search::external_executor::resolve_default_gdpr_tenant_id();
        let is_nanostore = matches!(self.backend, FusionBackend::NanoStore { .. });
        let candidate_tenants: Vec<String> = match &self.backend {
            FusionBackend::ClickHouse { .. } => vec![default_tenant.clone()],
            FusionBackend::NanoStore { .. } => {
                let mut ts = self.repo.list_active_tenants(64).await.unwrap_or_default();
                if !ts.iter().any(|t| t.eq_ignore_ascii_case(&default_tenant)) {
                    ts.push(default_tenant.clone());
                }
                ts
            }
        };

        // P2-2: Skip tenants with per-tenant `FusionMode::Off` before issuing queries.
        let mut run_tenants = Vec::with_capacity(candidate_tenants.len());
        for tenant_ctx in candidate_tenants {
            if self.resolve_effective_mode(&tenant_ctx).await != FusionMode::Off {
                run_tenants.push(tenant_ctx);
            }
        }
        if run_tenants.is_empty() {
            return Ok(out);
        }

        let tenant_count = run_tenants.len().max(1);
        let tripwire_slice_limit = (budget / tenant_count).clamp(20, 100);
        let weak_divisor = (tenant_count * CURATED_RAW_WEAK_STATELESS_QUERIES.len().max(1)).max(1);
        let weak_slice_limit = (budget / weak_divisor).clamp(15, 150);

        struct LateCandidate<'a> {
            tenant_ctx: &'a str,
            slice_label: &'static str,
            query: &'static str,
            slice_limit: usize,
            min_budget: usize,
            committed_fast_wm: Option<DateTime<Utc>>,
            late_wm_key: String,
            existing_late_wm: Option<DateTime<Utc>>,
            fast_forwarded: bool,
        }

        let mut late_tripwires: Vec<LateCandidate<'_>> = Vec::with_capacity(run_tenants.len());
        let mut late_weak: Vec<LateCandidate<'_>> =
            Vec::with_capacity(run_tenants.len() * CURATED_RAW_WEAK_STATELESS_QUERIES.len());

        // Helper closure-style loop for Tier 1 (Pass 1 tripwires) and Tier 3 (Pass 1 weak).
        // Tier 1: Fast Pass 1 `tripwires` for ALL enabled tenants FIRST!
        for tenant_ctx in &run_tenants {
            let remaining_budget = budget.saturating_sub(out.observations.len());
            let wm_key = raw_stateless_watermark_key(
                is_nanostore,
                &default_tenant,
                tenant_ctx,
                "tripwires",
                false,
            );
            let late_wm_key = raw_stateless_watermark_key(
                is_nanostore,
                &default_tenant,
                tenant_ctx,
                "tripwires",
                true,
            );
            let existing_fast_wm = self
                .repo
                .get_watermark(&wm_key)
                .await?
                .and_then(|w| w.cursor_ts);
            let existing_late_wm = self
                .repo
                .get_watermark(&late_wm_key)
                .await?
                .and_then(|w| w.cursor_ts);

            let mut fast_forwarded = false;
            if remaining_budget >= MIN_TRIPWIRE_SLICE_BUDGET {
                let since = existing_fast_wm
                    .map(|ts| ts.max(min_since))
                    .unwrap_or(default_since);
                if since < upper {
                    let effective_limit = tripwire_slice_limit.min(remaining_budget);
                    if let Some(next_fast_wm) = self
                        .execute_curated_raw_slice(
                            search,
                            tenant_ctx,
                            &wm_key,
                            CURATED_RAW_CRITICAL_TRIPWIRE_QUERY,
                            since,
                            upper,
                            effective_limit,
                            now,
                            &mut out,
                        )
                        .await
                    {
                        if let Some(ff_ts) = settled_late_watermark_fast_forward(
                            now,
                            since,
                            next_fast_wm,
                            existing_late_wm,
                        ) {
                            out.watermark_advances.push(WatermarkAdvance {
                                stream_key: late_wm_key.clone(),
                                cursor_ts: Some(ff_ts),
                                cursor_seq: 0,
                                cursor_id: String::new(),
                            });
                            fast_forwarded = true;
                        }
                    }
                }
            }

            late_tripwires.push(LateCandidate {
                tenant_ctx: tenant_ctx.as_str(),
                slice_label: "tripwires",
                query: CURATED_RAW_CRITICAL_TRIPWIRE_QUERY,
                slice_limit: tripwire_slice_limit,
                min_budget: MIN_TRIPWIRE_SLICE_BUDGET,
                committed_fast_wm: existing_fast_wm,
                late_wm_key,
                existing_late_wm,
                fast_forwarded,
            });
        }

        // Tier 2: Monotonic `:late_2m` `tripwires` catch-up for ALL enabled tenants
        // BEFORE any weak slice can exhaust `budget` (R3 P0-1 + `NAN-6551` P1-1).
        for cand in late_tripwires {
            if cand.fast_forwarded {
                continue;
            }
            let remaining_budget = budget.saturating_sub(out.observations.len());
            if remaining_budget < cand.min_budget {
                break;
            }
            let Some((late_since, late_upper)) = plan_raw_late_catchup_window(
                now,
                upper,
                cand.committed_fast_wm,
                cand.existing_late_wm,
            ) else {
                continue;
            };
            let effective_limit = cand.slice_limit.min(remaining_budget);
            let _ = self
                .execute_curated_raw_slice(
                    search,
                    cand.tenant_ctx,
                    &cand.late_wm_key,
                    cand.query,
                    late_since,
                    late_upper,
                    effective_limit,
                    now,
                    &mut out,
                )
                .await;
        }

        // Tier 3: Fast Pass 1 weak slices across ALL enabled tenants.
        for tenant_ctx in &run_tenants {
            for &(slice_label, query) in CURATED_RAW_WEAK_STATELESS_QUERIES {
                let remaining_budget = budget.saturating_sub(out.observations.len());
                if remaining_budget < MIN_WEAK_SLICE_BUDGET {
                    break;
                }
                let wm_key = raw_stateless_watermark_key(
                    is_nanostore,
                    &default_tenant,
                    tenant_ctx,
                    slice_label,
                    false,
                );
                let late_wm_key = raw_stateless_watermark_key(
                    is_nanostore,
                    &default_tenant,
                    tenant_ctx,
                    slice_label,
                    true,
                );
                let existing_fast_wm = self
                    .repo
                    .get_watermark(&wm_key)
                    .await?
                    .and_then(|w| w.cursor_ts);
                let existing_late_wm = self
                    .repo
                    .get_watermark(&late_wm_key)
                    .await?
                    .and_then(|w| w.cursor_ts);

                let since = existing_fast_wm
                    .map(|ts| ts.max(min_since))
                    .unwrap_or(default_since);
                let mut fast_forwarded = false;
                if since < upper {
                    let effective_limit = weak_slice_limit.min(remaining_budget);
                    if let Some(next_fast_wm) = self
                        .execute_curated_raw_slice(
                            search,
                            tenant_ctx,
                            &wm_key,
                            query,
                            since,
                            upper,
                            effective_limit,
                            now,
                            &mut out,
                        )
                        .await
                    {
                        if let Some(ff_ts) = settled_late_watermark_fast_forward(
                            now,
                            since,
                            next_fast_wm,
                            existing_late_wm,
                        ) {
                            out.watermark_advances.push(WatermarkAdvance {
                                stream_key: late_wm_key.clone(),
                                cursor_ts: Some(ff_ts),
                                cursor_seq: 0,
                                cursor_id: String::new(),
                            });
                            fast_forwarded = true;
                        }
                    }
                }

                late_weak.push(LateCandidate {
                    tenant_ctx: tenant_ctx.as_str(),
                    slice_label,
                    query,
                    slice_limit: weak_slice_limit,
                    min_budget: MIN_WEAK_SLICE_BUDGET,
                    committed_fast_wm: existing_fast_wm,
                    late_wm_key,
                    existing_late_wm,
                    fast_forwarded,
                });
            }
        }

        // Tier 4: Monotonic `:late_2m` weak slice catch-up across enabled tenants.
        for cand in late_weak {
            if cand.fast_forwarded {
                continue;
            }
            let remaining_budget = budget.saturating_sub(out.observations.len());
            if remaining_budget < cand.min_budget {
                break;
            }
            let _ = cand.slice_label;
            let Some((late_since, late_upper)) = plan_raw_late_catchup_window(
                now,
                upper,
                cand.committed_fast_wm,
                cand.existing_late_wm,
            ) else {
                continue;
            };
            let effective_limit = cand.slice_limit.min(remaining_budget);
            let _ = self
                .execute_curated_raw_slice(
                    search,
                    cand.tenant_ctx,
                    &cand.late_wm_key,
                    cand.query,
                    late_since,
                    late_upper,
                    effective_limit,
                    now,
                    &mut out,
                )
                .await;
        }

        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_curated_raw_slice(
        &self,
        search: &SearchService,
        tenant_ctx: &str,
        wm_key: &str,
        query: &str,
        since: DateTime<Utc>,
        upper: DateTime<Utc>,
        effective_limit: usize,
        now: DateTime<Utc>,
        out: &mut FetchedBatch,
    ) -> Option<DateTime<Utc>> {
        let req = SearchRequest {
            query: query.to_string(),
            time_range: TimeRangeInput::new(since, upper),
            limit: Some(effective_limit),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("analytics".to_string()),
            dataset: Some("logs".to_string()),
            deep_scan: Some(false),
        };

        let search_res = if matches!(self.backend, FusionBackend::NanoStore { .. }) {
            crate::search::external_executor::with_gdpr_tenant(
                tenant_ctx,
                search.search(req, &ScopeSet::unrestricted()),
            )
            .await
        } else {
            search.search(req, &ScopeSet::unrestricted()).await
        };

        match search_res {
            Ok(resp) => {
                let next_wm = compute_raw_sweep_next_watermark(
                    since,
                    upper,
                    &resp.results,
                    effective_limit,
                    resp.truncated,
                );
                let (obs, atts) =
                    evaluate_raw_ocsf_batch_for_curated_sensors(&resp.results, now, tenant_ctx);
                out.observations.extend(obs);
                out.attestations.extend(atts);
                if let Some(cursor_ts) = next_wm {
                    out.watermark_advances.push(WatermarkAdvance {
                        stream_key: wm_key.to_string(),
                        cursor_ts: Some(cursor_ts),
                        cursor_seq: 0,
                        cursor_id: String::new(),
                    });
                }
                next_wm
            }
            Err(err) => {
                tracing::debug!(
                    stream = %wm_key,
                    tenant_id = %tenant_ctx,
                    error = %format!("{err:#}"),
                    "Curated raw stateless OCSF sweep failed; watermark held for retry"
                );
                None
            }
        }
    }

    /// Primary append-only inbox fetch (`entity_fusion_inbox`) used on BOTH
    /// NanoStore (Single-VM HTTP ring + Multi-VM PG Tier-0 + Tier-1) AND
    /// ClickHouse (`SignalProcessor` + `FindingLogger`).
    /// Never advances watermarks here — returns pending `WatermarkAdvance` for post-commit save!
    async fn fetch_inbox_batch(&self) -> anyhow::Result<FetchedBatch> {
        let mut out = FetchedBatch::default();
        let inbox_seq = self
            .repo
            .get_watermark(STREAM_FUSION_INBOX)
            .await?
            .map(|w| w.cursor_seq)
            .unwrap_or(0);

        let rows = match self
            .repo
            .fetch_inbox_after(inbox_seq, self.config.max_observations_per_tx as i64)
            .await
        {
            Ok(r) => r,
            Err(err) => {
                tracing::debug!(
                    stream = STREAM_FUSION_INBOX,
                    error = %format!("{err:#}"),
                    "entity_fusion_inbox unavailable or read failed; skipping inbox poll"
                );
                return Ok(out);
            }
        };

        let mut max_id = inbox_seq;
        let mut max_ts = None;
        for row in rows {
            if row.id > max_id {
                max_id = row.id;
                max_ts = Some(row.created_at);
            }
            let (obs_opt, att_opt) = inbox_row_to_observation_and_attestation(&row);
            if let Some(obs) = obs_opt {
                out.observations.push(obs);
            }
            if let Some(att) = att_opt {
                out.attestations.push(att);
            }
        }

        if max_id > inbox_seq {
            out.watermark_advances.push(WatermarkAdvance {
                stream_key: STREAM_FUSION_INBOX.to_string(),
                cursor_ts: max_ts,
                cursor_seq: max_id,
                cursor_id: max_id.to_string(),
            });
        }
        Ok(out)
    }

    /// Secondary ClickHouse poll reading BOTH `dual_pool.table_names().read("signals")`
    /// AND `dual_pool.table_names().read("ocsf_logs")` with:
    /// - Cluster-safe table resolution via `dual_pool.table_names().read(...)`
    /// - Daily `timestamp` partition pruning (`CLAUDE.md` mandatory rule!)
    /// - Exact `(_inserted_at, id)` tuple tie-breaking (P1-2)
    /// - Promoted OCSF columns + `unmapped` projection on `ocsf_logs` (P0-2)
    /// - Resolved `detection_rules.case_visibility` + `detection_rule_case_groups` (P0-4)
    /// - `3002`/`3003`/`6003` session attestation extraction (P1-1)
    async fn fetch_clickhouse_fallback_batch(
        &self,
        dual_pool: &DualPool,
        budget: usize,
    ) -> anyhow::Result<FetchedBatch> {
        let mut out = FetchedBatch::default();
        let half_limit = (budget / 2).max(1);
        let now = Utc::now();
        let upper = now - chrono::Duration::seconds(self.config.ch_watermark_lag_secs.max(1));
        let default_since = upper - chrono::Duration::minutes(5);
        // Daily partition pruning window covering normal + 7d late-arriving chains.
        let ts_prune_start = now - chrono::Duration::days(7);
        let ts_prune_end = now + chrono::Duration::minutes(5);

        let signals_table = dual_pool.table_names().read("signals");
        let ocsf_logs_table = dual_pool.table_names().read("ocsf_logs");
        let mut rule_scope_cache: HashMap<Uuid, (String, Vec<Uuid>)> = HashMap::new();

        // 1. Real-time ClickHouse `signals` stream with `(_inserted_at, id)` tie-breaker.
        let sig_wm = self.repo.get_watermark(STREAM_CH_SIGNALS).await?;
        let sig_since = sig_wm
            .as_ref()
            .and_then(|w| w.cursor_ts)
            .unwrap_or(default_since);
        let sig_cursor_id = sig_wm.map(|w| w.cursor_id).unwrap_or_default();

        let sig_sql = format!(
            "SELECT toString(id) AS id, \
                    toString(rule_id) AS rule_id, \
                    toUnixTimestamp64Micro(timestamp) AS event_us, \
                    toUnixTimestamp64Micro(_inserted_at) AS inserted_us, \
                    rule_name, severity, risk_entity, \
                    toString(matched_log_id) AS matched_log_id, \
                    source_type, metadata \
             FROM {signals_table} \
             WHERE timestamp >= fromUnixTimestamp64Micro(?) \
               AND timestamp <= fromUnixTimestamp64Micro(?) \
               AND _inserted_at <= fromUnixTimestamp64Micro(?) \
               AND ( \
                   _inserted_at > fromUnixTimestamp64Micro(?) \
                   OR (_inserted_at = fromUnixTimestamp64Micro(?) AND toString(id) > ?) \
               ) \
             ORDER BY _inserted_at ASC, id ASC \
             LIMIT ?"
        );
        let sig_rows: Vec<ChSignalRow> = match dual_pool
            .clickhouse()
            .query(&sig_sql)
            .bind(ts_prune_start.timestamp_micros())
            .bind(ts_prune_end.timestamp_micros())
            .bind(upper.timestamp_micros())
            .bind(sig_since.timestamp_micros())
            .bind(sig_since.timestamp_micros())
            .bind(&sig_cursor_id)
            .bind(half_limit as u64)
            .fetch_all()
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                tracing::warn!(
                    stream = STREAM_CH_SIGNALS,
                    error = %format!("{err:#}"),
                    "Failed polling ClickHouse signals stream for entity fusion"
                );
                Vec::new()
            }
        };

        let mut max_sig_ts = sig_since;
        let mut max_sig_id = sig_cursor_id.clone();
        for row in sig_rows {
            let inserted_at = DateTime::<Utc>::from_timestamp_micros(row.inserted_us).unwrap_or(now);
            if inserted_at > max_sig_ts || (inserted_at == max_sig_ts && row.id > max_sig_id) {
                max_sig_ts = inserted_at;
                max_sig_id = row.id.clone();
            }
            let rule_uuid = Uuid::parse_str(row.rule_id.trim()).ok();
            let scope_override = self
                .resolve_cached_rule_scope(&mut rule_scope_cache, rule_uuid, &row.source_type)
                .await;
            let meta_json: serde_json::Value =
                serde_json::from_str(&row.metadata).unwrap_or_else(|_| serde_json::json!({}));
            let event_time = DateTime::<Utc>::from_timestamp_micros(row.event_us).unwrap_or(inserted_at);
            if let Some(att) = extract_session_attestation_from_json(
                &meta_json,
                event_time,
                &scope_override,
                None,
            ) {
                out.attestations.push(att);
            }
            if let Some(mut obs) = ch_signal_row_to_observation(row, inserted_at) {
                // Preserve resolved rule visibility scope + union real sources!
                let mut merged = scope_override;
                for st in &obs.source_types {
                    merged.source_types.insert(st.clone());
                }
                obs.scope = merged;
                out.observations.push(obs);
            }
        }
        if max_sig_ts > sig_since || max_sig_id > sig_cursor_id {
            out.watermark_advances.push(WatermarkAdvance {
                stream_key: STREAM_CH_SIGNALS.to_string(),
                cursor_ts: Some(max_sig_ts),
                cursor_seq: 0,
                cursor_id: max_sig_id,
            });
        }

        // 2. Scheduled ClickHouse findings (`ocsf_logs WHERE source_type = 'findings'`),
        //    projecting promoted OCSF columns + `unmapped` + `event` (since `event` SKIPs
        //    `unmapped` and promoted columns in `clickhouse/ocsf/init.sql:257-258`, P0-2!).
        let find_wm = self.repo.get_watermark(STREAM_CH_FINDINGS).await?;
        let find_since = find_wm
            .as_ref()
            .and_then(|w| w.cursor_ts)
            .unwrap_or(default_since);
        let find_cursor_id = find_wm.map(|w| w.cursor_id).unwrap_or_default();

        let find_sql = format!(
            "SELECT toString(id) AS id, \
                    toUnixTimestamp64Micro(timestamp) AS event_us, \
                    toUnixTimestamp64Micro(_inserted_at) AS inserted_us, \
                    toInt64(class_uid) AS class_uid, \
                    severity, \
                    toUInt8(severity_id) AS severity_id, \
                    `finding_info.title` AS finding_title, \
                    `finding_info.uid` AS finding_uid, \
                    `metadata.event_code` AS event_code, \
                    `device.hostname` AS device_hostname, \
                    `user.name` AS user_name, \
                    `actor.user.name` AS actor_user_name, \
                    `src_endpoint.ip` AS src_ip, \
                    `session.uid` AS session_uid, \
                    toString(unmapped) AS unmapped_json, \
                    toString(event) AS event_json \
             FROM {ocsf_logs_table} \
             WHERE source_type = 'findings' \
               AND timestamp >= fromUnixTimestamp64Micro(?) \
               AND timestamp <= fromUnixTimestamp64Micro(?) \
               AND _inserted_at <= fromUnixTimestamp64Micro(?) \
               AND ( \
                   _inserted_at > fromUnixTimestamp64Micro(?) \
                   OR (_inserted_at = fromUnixTimestamp64Micro(?) AND toString(id) > ?) \
               ) \
             ORDER BY _inserted_at ASC, id ASC \
             LIMIT ?"
        );
        let find_rows: Vec<ChPromotedFindingRow> = match dual_pool
            .clickhouse()
            .query(&find_sql)
            .bind(ts_prune_start.timestamp_micros())
            .bind(ts_prune_end.timestamp_micros())
            .bind(upper.timestamp_micros())
            .bind(find_since.timestamp_micros())
            .bind(find_since.timestamp_micros())
            .bind(&find_cursor_id)
            .bind(half_limit as u64)
            .fetch_all()
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                tracing::warn!(
                    stream = STREAM_CH_FINDINGS,
                    error = %format!("{err:#}"),
                    "Failed polling ClickHouse ocsf_logs findings stream for entity fusion"
                );
                Vec::new()
            }
        };

        let mut max_find_ts = find_since;
        let mut max_find_id = find_cursor_id.clone();
        for row in find_rows {
            let inserted_at = DateTime::<Utc>::from_timestamp_micros(row.inserted_us).unwrap_or(now);
            if inserted_at > max_find_ts || (inserted_at == max_find_ts && row.id > max_find_id) {
                max_find_ts = inserted_at;
                max_find_id = row.id.clone();
            }
            let event_time = DateTime::<Utc>::from_timestamp_micros(row.event_us).unwrap_or(inserted_at);
            let merged_json = merge_ch_promoted_ocsf_finding_row(&row);
            let rule_uuid = merged_json
                .pointer("/unmapped/rule_id")
                .and_then(|v| v.as_str())
                .and_then(|s| Uuid::parse_str(s.trim()).ok());
            let origins = extract_real_origin_sources(&merged_json);
            let scope = if let Some(rid) = rule_uuid {
                self.resolve_cached_rule_scope_with_sources(&mut rule_scope_cache, rid, &origins)
                    .await
            } else {
                VisibilityScope::public_with_sources(&origins)
            };

            if let Some(att) =
                extract_session_attestation_from_json(&merged_json, event_time, &scope, None)
            {
                out.attestations.push(att);
            }
            if let Some(obs) = ocsf_finding_json_to_observation_with_scope(
                &row.id,
                event_time,
                inserted_at,
                "ch_scheduled_finding",
                &merged_json,
                None,
                Some(scope),
                None,
            ) {
                out.observations.push(obs);
            }
        }
        if max_find_ts > find_since || max_find_id > find_cursor_id {
            out.watermark_advances.push(WatermarkAdvance {
                stream_key: STREAM_CH_FINDINGS.to_string(),
                cursor_ts: Some(max_find_ts),
                cursor_seq: 0,
                cursor_id: max_find_id,
            });
        }

        Ok(out)
    }

    async fn resolve_cached_rule_scope(
        &self,
        cache: &mut HashMap<Uuid, (String, Vec<Uuid>)>,
        rule_id: Option<Uuid>,
        source_type: &str,
    ) -> VisibilityScope {
        let sources = normalize_real_source_list(std::iter::once(source_type));
        let Some(rid) = rule_id else {
            return VisibilityScope::public_with_sources(&sources);
        };
        self.resolve_cached_rule_scope_with_sources(cache, rid, &sources)
            .await
    }

    async fn resolve_cached_rule_scope_with_sources(
        &self,
        cache: &mut HashMap<Uuid, (String, Vec<Uuid>)>,
        rule_id: Uuid,
        source_types: &[String],
    ) -> VisibilityScope {
        if let Some((vis, gids)) = cache.get(&rule_id) {
            return VisibilityScope::from_rule_permissions(vis, Some(rule_id), gids, source_types);
        }
        let resolved = self
            .repo
            .resolve_rule_visibility_scope(rule_id, source_types)
            .await;
        let gids: Vec<Uuid> = resolved.group_ids.iter().copied().collect();
        cache.insert(rule_id, (resolved.visibility.clone(), gids));
        resolved
    }
}

#[derive(Default)]
struct FetchedBatch {
    observations: Vec<FusionObservation>,
    attestations: Vec<SessionAttestation>,
    watermark_advances: Vec<WatermarkAdvance>,
}

#[derive(Debug, Clone)]
struct WatermarkAdvance {
    stream_key: String,
    cursor_ts: Option<DateTime<Utc>>,
    cursor_seq: i64,
    cursor_id: String,
}

enum DeliveryResult {
    Delivered {
        case_id: Option<Uuid>,
        families: Vec<EvidenceFamily>,
    },
    FleetStormSuppressed,
    SkippedOrFailed,
}

#[derive(Debug, ChRow, Deserialize)]
struct ChSignalRow {
    id: String,
    rule_id: String,
    event_us: i64,
    inserted_us: i64,
    rule_name: String,
    severity: String,
    risk_entity: String,
    matched_log_id: String,
    source_type: String,
    metadata: String,
}

/// ClickHouse `ocsf_logs` findings projection carrying promoted OCSF columns PLUS
/// `toString(unmapped)` PLUS `toString(event)` (because `ocsf_logs.event` `SKIP`s
/// `unmapped` and all promoted columns in `clickhouse/ocsf/init.sql:257-258`, P0-2).
#[derive(Debug, Clone, ChRow, Deserialize)]
pub struct ChPromotedFindingRow {
    pub id: String,
    pub event_us: i64,
    pub inserted_us: i64,
    pub class_uid: i64,
    pub severity: String,
    pub severity_id: u8,
    pub finding_title: String,
    pub finding_uid: String,
    pub event_code: String,
    pub device_hostname: String,
    pub user_name: String,
    pub actor_user_name: String,
    pub src_ip: String,
    pub session_uid: String,
    pub unmapped_json: String,
    pub event_json: String,
}

#[derive(Debug, ChRow, Deserialize)]
struct ChLazyNoveltyRow {
    healthy_days: u32,
    prior_seen_count: u64,
}

/// Reconstruct a unified OCSF finding JSON from a ClickHouse `ocsf_logs` row by
/// merging promoted OCSF columns + `unmapped` column + `event` remainder (P0-2).
pub fn merge_ch_promoted_ocsf_finding_row(row: &ChPromotedFindingRow) -> serde_json::Value {
    let mut base = serde_json::from_str::<serde_json::Value>(&row.event_json)
        .ok()
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));

    let Some(map) = base.as_object_mut() else {
        return base;
    };

    if row.class_uid > 0 {
        map.entry("class_uid".to_string())
            .or_insert_with(|| serde_json::json!(row.class_uid));
    }
    if !row.severity.trim().is_empty() {
        map.entry("severity".to_string())
            .or_insert_with(|| serde_json::json!(row.severity));
    }
    if row.severity_id > 0 {
        map.entry("severity_id".to_string())
            .or_insert_with(|| serde_json::json!(row.severity_id));
    }
    if !row.finding_title.trim().is_empty() || !row.finding_uid.trim().is_empty() {
        let fi = map
            .entry("finding_info".to_string())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(fi_obj) = fi.as_object_mut() {
            if !row.finding_title.trim().is_empty() {
                fi_obj
                    .entry("title".to_string())
                    .or_insert_with(|| serde_json::json!(row.finding_title));
            }
            if !row.finding_uid.trim().is_empty() {
                fi_obj
                    .entry("uid".to_string())
                    .or_insert_with(|| serde_json::json!(row.finding_uid));
            }
        }
    }
    if !row.event_code.trim().is_empty() {
        let md = map
            .entry("metadata".to_string())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(md_obj) = md.as_object_mut() {
            md_obj
                .entry("event_code".to_string())
                .or_insert_with(|| serde_json::json!(row.event_code));
        }
    }
    if !row.device_hostname.trim().is_empty() {
        let dev = map
            .entry("device".to_string())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(dev_obj) = dev.as_object_mut() {
            dev_obj
                .entry("hostname".to_string())
                .or_insert_with(|| serde_json::json!(row.device_hostname));
        }
    }
    if !row.user_name.trim().is_empty() {
        let usr = map
            .entry("user".to_string())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(u_obj) = usr.as_object_mut() {
            u_obj
                .entry("name".to_string())
                .or_insert_with(|| serde_json::json!(row.user_name));
        }
    }
    if !row.actor_user_name.trim().is_empty() {
        let actor = map
            .entry("actor".to_string())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(a_obj) = actor.as_object_mut() {
            let au = a_obj
                .entry("user".to_string())
                .or_insert_with(|| serde_json::json!({}));
            if let Some(au_obj) = au.as_object_mut() {
                au_obj
                    .entry("name".to_string())
                    .or_insert_with(|| serde_json::json!(row.actor_user_name));
            }
        }
    }
    if !row.src_ip.trim().is_empty() {
        let se = map
            .entry("src_endpoint".to_string())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(se_obj) = se.as_object_mut() {
            se_obj
                .entry("ip".to_string())
                .or_insert_with(|| serde_json::json!(row.src_ip));
        }
    }
    if !row.session_uid.trim().is_empty() {
        let sess = map
            .entry("session".to_string())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(s_obj) = sess.as_object_mut() {
            s_obj
                .entry("uid".to_string())
                .or_insert_with(|| serde_json::json!(row.session_uid));
        }
    }
    if let Ok(unmapped_val) = serde_json::from_str::<serde_json::Value>(&row.unmapped_json) {
        if unmapped_val.is_object() {
            map.insert("unmapped".to_string(), unmapped_val);
        }
    }
    base
}

/// Convert a persisted `entity_fusion_inbox` row into `(Option<FusionObservation>, Option<SessionAttestation>)`,
/// preserving exact rule `case_visibility`, `case_group_ids`, and F-34 `origin_source_types`!
pub fn inbox_row_to_observation_and_attestation(
    row: &FusionInboxRow,
) -> (Option<FusionObservation>, Option<SessionAttestation>) {
    let mut sources = normalize_real_source_list(row.origin_source_types.iter().map(String::as_str));
    for s in extract_real_origin_sources(&row.payload_json) {
        if !sources.contains(&s) {
            sources.push(s);
        }
    }
    // R2 P1-2: Fail CLOSED at observation construction so unresolved sources NEVER
    // hide inside a public sibling's `effective_scope.source_types`!
    let sources = ensure_fail_closed_sources(sources);
    let scope = VisibilityScope::from_rule_permissions(
        &row.case_visibility,
        row.rule_id,
        &row.case_group_ids,
        &sources,
    );

    let attestation = extract_session_attestation_from_json(
        &row.payload_json,
        row.event_time,
        &scope,
        Some(&row.tenant_id),
    );

    // Check embedded lineage in payload so derived fusion outputs never slip through inbox.
    let effective_lineage = json_field_str(&row.payload_json, "_nano_producer_lineage")
        .or_else(|| json_field_str(&row.payload_json, "unmapped._nano_producer_lineage"))
        .unwrap_or(&row.producer_lineage);

    let entity = match (row.entity_type.as_deref(), row.entity_key.as_deref()) {
        (Some(et), Some(ek)) => FusionEntityType::from_str(et)
            .ok()
            .and_then(|t| EntityRef::new(t, ek)),
        (None, Some(ek)) => infer_entity_ref(ek, Some(&row.payload_json)),
        _ => None,
    }
    .or_else(|| extract_entity_from_ocsf_or_finding(&row.payload_json));

    let Some(entity) = entity else {
        return (None, attestation);
    };

    // Prefer explicit trusted `sensor_id`; otherwise check curated stateless event matcher
    // on the raw/matched OCSF event (for exact curated IDs without trusting arbitrary names!).
    let curated_hit = row
        .sensor_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .or_else(|| {
            let ev = row
                .payload_json
                .get("matched_event")
                .or_else(|| json_field(&row.payload_json, "evidences.0.data"))
                .unwrap_or(&row.payload_json);
            evaluate_curated_stateless_event(ev).map(|s| s.id.to_string())
        });

    let primary_src = sources.first().map(String::as_str).unwrap_or("");
    let (family, domain, tripwire_ok, sensor_id) = classify_signal_observation_with_sensor(
        curated_hit.as_deref(),
        &row.rule_name,
        primary_src,
        row.class_uid,
        row.event_code.as_deref(),
    );

    let obs = FusionObservation {
        tenant_id: normalize_tenant(&row.tenant_id),
        scope,
        entity,
        family,
        domain,
        event_time: row.event_time,
        arrival_time: row.arrival_time,
        origin_id: row.origin_id.clone(),
        evidence_id: row.evidence_id.clone(),
        producer_lineage: effective_lineage.to_string(),
        source_class_uid: row.class_uid,
        is_self_derived: false,
        severity: row.severity.clamp(1, 5) as u8,
        critical_tripwire_approved: tripwire_ok,
        sensor_id,
        source_types: sources,
        metadata: row.payload_json.clone(),
    };
    (Some(obs), attestation)
}

/// Late-arrival catch-up delay (seconds) for the secondary monotonic raw
/// stateless sweep (`NAN-6551`), catching events delayed 6–120s by real-world
/// forwarders (Cloudflare Edge WAL, Vector batching, CloudTrail, Entra, K8s).
pub const RAW_STATELESS_LATE_CATCHUP_DELAY_SECS: i64 = 120;

/// Minimum accumulated settled event window (seconds) before executing a
/// `:late_2m` catch-up query, keeping background query cost minimal (~1/6th of
/// the 5-second fast pass) while draining truncated bursts promptly.
pub const RAW_STATELESS_LATE_CATCHUP_CADENCE_SECS: i64 = 30;

fn raw_stateless_watermark_key(
    is_nanostore: bool,
    default_tenant: &str,
    tenant_ctx: &str,
    slice_label: &str,
    late_catchup: bool,
) -> String {
    let prefix = if late_catchup {
        format!("{STREAM_CURATED_RAW_STATELESS}:late_2m:{slice_label}")
    } else {
        format!("{STREAM_CURATED_RAW_STATELESS}:{slice_label}")
    };
    if is_nanostore && !tenant_ctx.eq_ignore_ascii_case(default_tenant) {
        format!("{prefix}:{tenant_ctx}")
    } else {
        prefix
    }
}

/// When Pass 1 scans `[fast_since, next_fast_wm]` at wall time `now`, every
/// event at `<= now - 120s` was already `>= 120s` old when Pass 1 read it. If
/// `:late_2m` has no older unscanned gap prior to `fast_since` (`existing_late_wm`
/// is `None` or `>= fast_since`), fast-forward `:late_2m` directly to
/// `next_fast_wm.min(now - 120s)` so bursts and outage recoveries never double-scan
/// the exact same settled window (`NAN-6551` P1-2).
pub fn settled_late_watermark_fast_forward(
    now: DateTime<Utc>,
    fast_since: DateTime<Utc>,
    next_fast_wm: DateTime<Utc>,
    existing_late_wm: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    let settled_cutoff =
        now - chrono::Duration::seconds(RAW_STATELESS_LATE_CATCHUP_DELAY_SECS);
    let settled_target = next_fast_wm.min(settled_cutoff);
    if settled_target <= fast_since {
        return None;
    }
    match existing_late_wm {
        // Older gap `[late_wm, fast_since]` still needs Pass 2 catch-up.
        Some(late_wm) if late_wm < fast_since => None,
        Some(late_wm) if settled_target <= late_wm => None,
        _ => Some(settled_target),
    }
}

/// Plan the monotonic `(since, upper)` window for the `:late_2m` late-arrival
/// catch-up pass of a raw stateless OCSF slice (`NAN-6551`):
/// - Waits until the fast pass has an established watermark (`fast_wm: Some(...)`).
/// - Caps `late_upper = (now - 120s).min(fast_upper).min(fast_wm)` so the catch-up
///   pass NEVER races ahead of a fast pass that is still draining a burst.
/// - Bounds lookback to 15 minutes (`min_late_since = late_upper - 15m`).
/// - Returns `None` until at least `RAW_STATELESS_LATE_CATCHUP_CADENCE_SECS` (30s)
///   of settled event time has accumulated past `late_since`.
pub fn plan_raw_late_catchup_window(
    now: DateTime<Utc>,
    fast_upper: DateTime<Utc>,
    fast_wm: Option<DateTime<Utc>>,
    existing_late_wm: Option<DateTime<Utc>>,
) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let fast_wm = fast_wm?;
    let late_upper = (now - chrono::Duration::seconds(RAW_STATELESS_LATE_CATCHUP_DELAY_SECS))
        .min(fast_upper)
        .min(fast_wm);
    let min_late_since = late_upper - chrono::Duration::minutes(15);
    let default_late_since =
        late_upper - chrono::Duration::seconds(RAW_STATELESS_LATE_CATCHUP_CADENCE_SECS);
    let late_since = existing_late_wm
        .map(|ts| ts.max(min_late_since))
        .unwrap_or(default_late_since);
    if late_upper <= late_since
        || (late_upper - late_since)
            < chrono::Duration::seconds(RAW_STATELESS_LATE_CATCHUP_CADENCE_SECS)
    {
        return None;
    }
    Some((late_since, late_upper))
}

/// Compute the next watermark timestamp for an ascending-`timestamp` raw sweep:
/// - When the query was NOT truncated and returned fewer than `limit` rows,
///   all rows in `(since, upper]` were processed -> advance to `upper`.
/// - When the query hit `limit` OR `response_truncated == true`, advance ONLY up
///   to the last processed row's timestamp so dropped rows are NEVER skipped (R3 P0-1)!
pub fn compute_raw_sweep_next_watermark(
    since: DateTime<Utc>,
    upper: DateTime<Utc>,
    rows: &[serde_json::Value],
    limit: usize,
    response_truncated: bool,
) -> Option<DateTime<Utc>> {
    let hit_cap = response_truncated || (limit > 0 && rows.len() >= limit);
    if !hit_cap {
        return Some(upper);
    }
    let max_processed_ts = rows
        .iter()
        .filter_map(|row| extract_row_event_time_opt(row))
        .max()?;
    if max_processed_ts > since {
        Some(max_processed_ts.min(upper))
    } else {
        // Every returned row sits at or before `since` while truncated; hold watermark
        // rather than jumping blindly past unprocessed events.
        None
    }
}

/// Evaluate a raw batch of ingested OCSF log events against ALL 15 curated
/// stateless sensors (12 weak observation-only + 3 human-approved critical
/// tripwires) AND extract verified `3002`/`3003`/`6003` session attestations —
/// pinning EVERY observation & attestation strictly to `authoritative_tenant`
/// (ignoring spoofable `metadata.tenant_uid` / `row["tenant_id"]`, `NAN-6312` R3 P1-1).
pub fn evaluate_raw_ocsf_batch_for_curated_sensors(
    rows: &[serde_json::Value],
    arrival_time: DateTime<Utc>,
    authoritative_tenant: &str,
) -> (Vec<FusionObservation>, Vec<SessionAttestation>) {
    let tenant = normalize_tenant(authoritative_tenant);
    let mut observations = Vec::new();
    let mut attestations = Vec::new();

    for row in rows {
        let sources = ensure_fail_closed_sources(extract_real_origin_sources(row));
        let scope = VisibilityScope::public_with_sources(&sources);
        let event_time = extract_row_event_time(row, arrival_time);

        if let Some(att) =
            extract_session_attestation_from_json(row, event_time, &scope, Some(&tenant))
        {
            attestations.push(att);
        }

        if let Some(sensor) = evaluate_curated_stateless_event(row) {
            if let Some(obs) =
                raw_ocsf_event_to_curated_observation(row, &sensor, arrival_time, &tenant)
            {
                observations.push(obs);
            }
        }
    }
    (observations, attestations)
}

/// Convert one raw ingested OCSF event matched by a curated stateless sensor
/// into a normalized [`FusionObservation`] with fail-closed F-34 sources and
/// authoritative tenant pinning (`NAN-6312`, R3 P1-1).
pub fn raw_ocsf_event_to_curated_observation(
    event: &serde_json::Value,
    sensor: &CuratedFusionSensor,
    arrival_time: DateTime<Utc>,
    authoritative_tenant: &str,
) -> Option<FusionObservation> {
    let entity = extract_entity_from_ocsf_or_finding(event)?;
    let tenant_id = normalize_tenant(authoritative_tenant);
    let event_time = extract_row_event_time(event, arrival_time);
    let sources = ensure_fail_closed_sources(extract_real_origin_sources(event));
    let scope = VisibilityScope::public_with_sources(&sources);
    let class_uid = json_field_i64(event, "class_uid");

    let origin_id = json_field_str(event, "id")
        .or_else(|| json_field_str(event, "_id"))
        .or_else(|| json_field_str(event, "metadata.uid"))
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "{}:{}:{}",
                sensor.id,
                entity.entity_key,
                event_time.timestamp_millis()
            )
        });
    let effective_lineage = json_field_str(event, "_nano_producer_lineage")
        .or_else(|| json_field_str(event, "unmapped._nano_producer_lineage"))
        .unwrap_or("curated_raw_sensor");

    Some(FusionObservation {
        tenant_id,
        scope,
        entity,
        family: sensor.family,
        domain: sensor.domain.clone(),
        event_time,
        arrival_time,
        origin_id: origin_id.clone(),
        evidence_id: origin_id,
        producer_lineage: effective_lineage.to_string(),
        source_class_uid: class_uid,
        is_self_derived: false,
        severity: sensor.severity,
        critical_tripwire_approved: sensor.human_approved_tripwire,
        sensor_id: sensor.id.to_string(),
        source_types: sources,
        metadata: event.clone(),
    })
}

/// Convert aggregated rows returned by one of the 6 curated stateful 5-minute
/// sensors into normalized [`FusionObservation`]s (P0-3 + R2 P1-2 + R3 P1-1).
///
/// Enforces:
/// - Authoritative tenant pinning (`NAN-6312`): ALWAYS stamps `normalize_tenant(authoritative_tenant)`
///   and NEVER lets spoofable log payload fields (`metadata.tenant_uid`, `tenant_id`)
///   override the storage execution tenant!
/// - Fail-closed F-34 source RBAC: if an aggregate row omits real origin sources, stamps
///   [`UNRESOLVED_SOURCE_SENTINEL`] into `source_types` AND `scope.source_types` so it can
///   NEVER hide behind a public sibling observation!
pub fn stateful_sensor_rows_to_observations(
    sensor: &CuratedFusionSensor,
    rows: &[serde_json::Value],
    window_end: DateTime<Utc>,
    arrival_time: DateTime<Utc>,
    authoritative_tenant: &str,
) -> Vec<FusionObservation> {
    let tenant_id = normalize_tenant(authoritative_tenant);
    let mut out = Vec::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        let Some(entity) = extract_entity_from_stateful_row(row) else {
            continue;
        };
        let sources = ensure_fail_closed_sources(extract_real_origin_sources(row));
        let scope = VisibilityScope::public_with_sources(&sources);
        let origin_id = format!(
            "{}:{}:{}:{}",
            sensor.id,
            tenant_id,
            entity.entity_key,
            window_end.timestamp().div_euclid(300)
        );
        out.push(FusionObservation {
            tenant_id: tenant_id.clone(),
            scope,
            entity,
            family: sensor.family,
            domain: sensor.domain.clone(),
            event_time: window_end,
            arrival_time,
            origin_id: origin_id.clone(),
            evidence_id: format!("{origin_id}:{idx}"),
            producer_lineage: "stateful_sensor".to_string(),
            source_class_uid: None,
            is_self_derived: false,
            severity: sensor.severity,
            critical_tripwire_approved: sensor.human_approved_tripwire,
            sensor_id: sensor.id.to_string(),
            source_types: sources,
            metadata: row.clone(),
        });
    }
    out
}

fn extract_entity_from_stateful_row(row: &serde_json::Value) -> Option<EntityRef> {
    for (ptr, kind) in [
        ("/user.name", FusionEntityType::User),
        ("/actor.user.name", FusionEntityType::User),
        ("/user/name", FusionEntityType::User),
        ("/actor/user/name", FusionEntityType::User),
        ("/device.hostname", FusionEntityType::Device),
        ("/device/hostname", FusionEntityType::Device),
        ("/src_endpoint.ip", FusionEntityType::Ip),
        ("/src_endpoint/ip", FusionEntityType::Ip),
    ] {
        if let Some(raw) = row
            .pointer(ptr)
            .or_else(|| row.get(ptr.trim_start_matches('/')))
            .and_then(|v| v.as_str())
        {
            if let Some(ent) = EntityRef::new(kind, raw) {
                return Some(ent);
            }
        }
    }
    extract_primary_entity_from_event(row)
}

/// Convert a ClickHouse `signals` row into a [`FusionObservation`].
#[allow(clippy::too_many_arguments)]
pub fn ch_signal_row_to_observation_fields(
    id: &str,
    event_time: DateTime<Utc>,
    arrival_time: DateTime<Utc>,
    rule_name: &str,
    severity: &str,
    risk_entity: &str,
    matched_log_id: &str,
    source_type: &str,
    metadata_str: &str,
) -> Option<FusionObservation> {
    let entity = infer_entity_ref(risk_entity, None)?;
    let meta: serde_json::Value =
        serde_json::from_str(metadata_str).unwrap_or_else(|_| serde_json::json!({}));
    let effective_lineage = json_field_str(&meta, "_nano_producer_lineage")
        .or_else(|| json_field_str(&meta, "unmapped._nano_producer_lineage"))
        .unwrap_or("ch_mv_signal");
    // NAN-6312 (R3 P1-1): ClickHouse is single-tenant — NEVER trust spoofable
    // payload `metadata.tenant_id` / `metadata.tenant_uid`; stamp authoritative tenant.
    let tenant_id = crate::search::external_executor::resolve_default_gdpr_tenant_id();
    let event_code = json_field_str(&meta, "event_code")
        .or_else(|| json_field_str(&meta, "metadata.event_code"));
    let class_uid = json_field_i64(&meta, "class_uid");
    let curated_id = evaluate_curated_stateless_event(&meta).map(|s| s.id.to_string());
    let (family, domain, tripwire_ok, sensor_id) = classify_signal_observation_with_sensor(
        curated_id.as_deref(),
        rule_name,
        source_type,
        class_uid,
        event_code,
    );

    let origin_id = if !matched_log_id.trim().is_empty()
        && matched_log_id != "00000000-0000-0000-0000-000000000000"
    {
        matched_log_id.to_string()
    } else {
        id.to_string()
    };
    let mut source_types = normalize_real_source_list(std::iter::once(source_type));
    for st in extract_real_origin_sources(&meta) {
        if !source_types.contains(&st) {
            source_types.push(st);
        }
    }
    let source_types = ensure_fail_closed_sources(source_types);
    let scope = VisibilityScope::public_with_sources(&source_types);

    Some(FusionObservation {
        tenant_id,
        scope,
        entity,
        family,
        domain,
        event_time,
        arrival_time,
        origin_id,
        evidence_id: id.to_string(),
        producer_lineage: effective_lineage.to_string(),
        source_class_uid: class_uid,
        is_self_derived: false,
        severity: parse_severity_u8(severity),
        critical_tripwire_approved: tripwire_ok,
        sensor_id,
        source_types,
        metadata: meta,
    })
}

fn ch_signal_row_to_observation(
    row: ChSignalRow,
    arrival_time: DateTime<Utc>,
) -> Option<FusionObservation> {
    let event_time = DateTime::<Utc>::from_timestamp_micros(row.event_us).unwrap_or(arrival_time);
    ch_signal_row_to_observation_fields(
        &row.id,
        event_time,
        arrival_time,
        &row.rule_name,
        &row.severity,
        &row.risk_entity,
        &row.matched_log_id,
        &row.source_type,
        &row.metadata,
    )
}

/// Convert a `nanostore_tier0_signals.payload_json` object into a [`FusionObservation`].
pub fn nanostore_tier0_json_to_observation(
    row_id: i64,
    payload: &serde_json::Value,
    arrival_time: DateTime<Utc>,
) -> Option<FusionObservation> {
    let rule_name = payload
        .get("rule_name")
        .and_then(|v| v.as_str())
        .unwrap_or("tier0_signal");
    let source_type = payload
        .get("source_type")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let tenant_id = payload
        .get("tenant_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string();
    let class_uid = json_field_i64(payload, "class_uid");
    let event_time = json_field_i64(payload, "event_time_ms")
        .and_then(DateTime::<Utc>::from_timestamp_millis)
        .unwrap_or(arrival_time);
    let matched = payload.get("matched_event").unwrap_or(payload);
    let event_code = json_field_str(matched, "metadata.event_code");
    let entity = extract_primary_entity_from_event(matched)?;
    let curated_id = evaluate_curated_stateless_event(matched).map(|s| s.id.to_string());
    let (family, domain, tripwire_ok, sensor_id) = classify_signal_observation_with_sensor(
        curated_id.as_deref(),
        rule_name,
        source_type,
        class_uid,
        event_code,
    );

    let origin_id = payload
        .get("event_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("tier0-{row_id}"));
    let severity = payload
        .get("severity")
        .and_then(|v| v.as_str())
        .map(parse_severity_u8)
        .unwrap_or(2);
    let mut source_types = normalize_real_source_list(std::iter::once(source_type));
    for st in extract_real_origin_sources(matched) {
        if !source_types.contains(&st) {
            source_types.push(st);
        }
    }
    let source_types = ensure_fail_closed_sources(source_types);
    let scope = VisibilityScope::public_with_sources(&source_types);

    Some(FusionObservation {
        tenant_id,
        scope,
        entity,
        family,
        domain,
        event_time,
        arrival_time,
        origin_id,
        evidence_id: format!("tier0-{row_id}"),
        producer_lineage: "nanostore_tier0".to_string(),
        source_class_uid: class_uid,
        is_self_derived: false,
        severity,
        critical_tripwire_approved: tripwire_ok,
        sensor_id,
        source_types,
        metadata: matched.clone(),
    })
}

/// Convert an OCSF `2004` detection finding JSON (from `build_ocsf_detection_finding_2004`
/// in NanoStore OR ClickHouse `FindingLogger` / `ocsf_logs`) into a [`FusionObservation`].
pub fn ocsf_finding_json_to_observation(
    id: &str,
    event_time: DateTime<Utc>,
    arrival_time: DateTime<Utc>,
    producer_lineage: &str,
    finding: &serde_json::Value,
    explicit_tenant: Option<&str>,
) -> Option<FusionObservation> {
    ocsf_finding_json_to_observation_with_scope(
        id,
        event_time,
        arrival_time,
        producer_lineage,
        finding,
        explicit_tenant,
        None,
        None,
    )
}

/// Scope- and sensor-aware variant of [`ocsf_finding_json_to_observation`] so
/// resolved `private`/`group` rule permissions and curated sensor IDs are preserved
/// without downgrading to `public` (P0-2 + P0-4).
#[allow(clippy::too_many_arguments)]
pub fn ocsf_finding_json_to_observation_with_scope(
    id: &str,
    event_time: DateTime<Utc>,
    arrival_time: DateTime<Utc>,
    producer_lineage: &str,
    finding: &serde_json::Value,
    explicit_tenant: Option<&str>,
    explicit_scope: Option<VisibilityScope>,
    explicit_sensor_id: Option<&str>,
) -> Option<FusionObservation> {
    // Carry through any embedded `_nano_producer_lineage` so self-derived fusion
    // outputs are unconditionally rejected by `check_anti_loop_guard`!
    let effective_lineage = json_field_str(finding, "_nano_producer_lineage")
        .or_else(|| json_field_str(finding, "unmapped._nano_producer_lineage"))
        .or_else(|| json_field_str(finding, "evidences.0.data._nano_producer_lineage"))
        .unwrap_or(producer_lineage);

    let rule_name = json_field_str(finding, "finding_info.analytic.name")
        .or_else(|| json_field_str(finding, "finding_info.title"))
        .or_else(|| json_field_str(finding, "unmapped.rule_name"))
        .or_else(|| json_field_str(finding, "rule_name"))
        .unwrap_or("detection_finding");

    // NAN-6312 (R3 P1-1): Use authoritative storage tenant when provided, else the
    // deployment default — NEVER let spoofable log payload `metadata.tenant_uid`
    // (e.g. Azure AD GUIDs on Entra logs) split-brain or spoof another tenant!
    let tenant_id = explicit_tenant
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(crate::search::external_executor::resolve_default_gdpr_tenant_id);

    let entity = extract_entity_from_ocsf_or_finding(finding)?;
    let event_code = json_field_str(finding, "metadata.event_code")
        .or_else(|| json_field_str(finding, "evidences.0.data.metadata.event_code"));

    let source_types = ensure_fail_closed_sources(extract_real_origin_sources(finding));
    let primary_src = source_types.first().map(String::as_str).unwrap_or("");

    let curated_id = explicit_sensor_id.map(str::to_string).or_else(|| {
        let ev = json_field(finding, "evidences.0.data").unwrap_or(finding);
        evaluate_curated_stateless_event(ev).map(|s| s.id.to_string())
    });

    let (family, domain, tripwire_ok, sensor_id) = classify_signal_observation_with_sensor(
        curated_id.as_deref(),
        rule_name,
        primary_src,
        Some(2004),
        event_code,
    );

    let origin_id = json_field_str(finding, "unmapped.matched_log_id")
        .or_else(|| json_field_str(finding, "evidences.0.data.id"))
        .or_else(|| json_field_str(finding, "evidences.0.data._id"))
        .or_else(|| json_field_str(finding, "evidences.0.data.metadata.uid"))
        .or_else(|| json_field_str(finding, "finding_info.uid"))
        .or_else(|| json_field_str(finding, "metadata.uid"))
        .unwrap_or(id)
        .to_string();

    let severity = json_field_str(finding, "severity")
        .map(parse_severity_u8)
        .or_else(|| {
            json_field_i64(finding, "severity_id").map(|n| n.clamp(1, 5) as u8)
        })
        .unwrap_or(3);

    let scope = match explicit_scope {
        Some(mut sc) => {
            for st in &source_types {
                sc.source_types.insert(st.clone());
            }
            sc
        }
        None => VisibilityScope::public_with_sources(&source_types),
    };

    Some(FusionObservation {
        tenant_id,
        scope,
        entity,
        family,
        domain,
        event_time,
        arrival_time,
        origin_id,
        evidence_id: id.to_string(),
        producer_lineage: effective_lineage.to_string(),
        source_class_uid: Some(2004),
        is_self_derived: false,
        severity,
        critical_tripwire_approved: tripwire_ok,
        sensor_id,
        source_types,
        metadata: finding.clone(),
    })
}

/// Extract an explicit time-valid session attestation (`3002`, `3003`, OR `6003`
/// federation handoff) from an event/finding JSON payload when it carries both
/// endpoints and a non-empty session/request identifier (P1-1).
pub fn extract_session_attestation_from_json(
    payload: &serde_json::Value,
    fallback_time: DateTime<Utc>,
    scope: &VisibilityScope,
    explicit_tenant: Option<&str>,
) -> Option<SessionAttestation> {
    let matched = payload
        .get("matched_event")
        .or_else(|| json_field(payload, "evidences.0.data"))
        .unwrap_or(payload);
    let class_uid = json_field_i64(matched, "class_uid")
        .or_else(|| json_field_i64(payload, "class_uid"))?;
    if class_uid != 3002 && class_uid != 3003 && class_uid != 6003 {
        return None;
    }

    let session_id = json_field_str(matched, "session.uid")
        .or_else(|| json_field_str(matched, "api.request.uid"))
        .or_else(|| json_field_str(matched, "metadata.correlation_uid"))?
        .to_string();

    let user = ["user.name", "actor.user.name", "actor.user.email_addr"]
        .into_iter()
        .find_map(|p| json_field_str(matched, p).and_then(EntityRef::user))?;

    let (source, target, kind) = if class_uid == 6003 {
        // R2 P2-1: Restrict `6003` API Activity federation attestations strictly to
        // federation/impersonation/token-exchange operations so routine `GetObject`/
        // `ListBuckets` calls NEVER exhaust the 5-link cap!
        let op = json_field_str(matched, "api.operation").unwrap_or("");
        if !is_federation_or_impersonation_operation(op) {
            return None;
        }
        // Federation handoff: bind `user <-> workload` (e.g. STS AssumeRoleWithWebIdentity,
        // K8s serviceaccounts/token, or cloud workload impersonation).
        let workload = [
            "resources.0.uid",
            "resources.0.name",
            "api.service.name",
            "device.hostname",
        ]
        .into_iter()
        .find_map(|p| json_field_str(matched, p).and_then(EntityRef::workload))?;
        (user, workload, SessionAttestationKind::Federation)
    } else {
        let device = [
            "device.hostname",
            "dst_endpoint.hostname",
            "src_endpoint.hostname",
        ]
        .into_iter()
        .find_map(|p| json_field_str(matched, p).and_then(EntityRef::device))?;
        let kind = if class_uid == 3002 {
            SessionAttestationKind::AuthSession3002
        } else {
            SessionAttestationKind::AuthorizeSession3003
        };
        (device, user, kind)
    };

    let event_time = json_field_i64(payload, "event_time_ms")
        .or_else(|| json_field_i64(matched, "time"))
        .and_then(DateTime::<Utc>::from_timestamp_millis)
        .or_else(|| extract_row_event_time_opt(matched))
        .unwrap_or(fallback_time);
    let tenant_id = explicit_tenant
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(crate::search::external_executor::resolve_default_gdpr_tenant_id);
    let evidence_id = json_field_str(payload, "event_id")
        .or_else(|| json_field_str(matched, "id"))
        .or_else(|| json_field_str(matched, "metadata.uid"))
        .unwrap_or(&session_id)
        .to_string();

    Some(SessionAttestation {
        tenant_id,
        class_uid,
        kind,
        session_id,
        source,
        target,
        valid_from: event_time,
        valid_until: event_time + chrono::Duration::hours(1),
        evidence_id,
        source_scope: scope.clone(),
        target_scope: scope.clone(),
        shared_ip_only: false,
        is_nat_or_jump_host: false,
    })
}

/// Extract real F-34 origin `source_type` values from ANY OCSF finding/signal JSON:
/// - ClickHouse `FindingLogger`: `unmapped.origin_source_types`
/// - NanoStore `build_ocsf_detection_finding_2004`: `finding_info.data_sources`
/// - Embedded matched events: `evidences[0].data._nano_source_types` / `evidences[0].data.source_type`
/// - Top-level `_nano_source_types`, `origin_source_types`, `source_type`, `metadata.log_source`
///   (strictly excluding synthetic placeholders `"findings"`, `"signals"`, `"entity_fusion"`, `"unknown"`!).
pub fn extract_real_origin_sources(val: &serde_json::Value) -> Vec<String> {
    let mut raw: Vec<&str> = Vec::new();
    for arr_path in [
        "unmapped.origin_source_types",
        "finding_info.data_sources",
        "_nano_source_types",
        "origin_source_types",
        "evidences.0.data._nano_source_types",
        "evidences.0.data.origin_source_types",
    ] {
        for cand in json_field_all(val, arr_path) {
            if let Some(arr) = cand.as_array() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        raw.push(s);
                    }
                }
            }
        }
    }
    for str_path in [
        "evidences.0.data.source_type",
        "evidences.0.data.metadata.log_source",
        "source_type",
        "metadata.log_source",
    ] {
        for cand in json_field_all(val, str_path) {
            if let Some(s) = cand.as_str() {
                raw.push(s);
            }
        }
    }
    normalize_real_source_list(raw)
}

fn normalize_real_source_list<'a>(iter: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for raw in iter {
        let norm = raw.trim().to_ascii_lowercase();
        if norm == UNRESOLVED_SOURCE_SENTINEL
            || (!norm.is_empty() && !SYNTHETIC_SOURCE_PLACEHOLDERS.contains(&norm.as_str()))
        {
            seen.insert(norm);
        }
    }
    seen.into_iter().collect()
}

/// Guarantee fail-closed F-34 source tagging at observation construction: if no real
/// origin `source_type` was resolved, stamp [`UNRESOLVED_SOURCE_SENTINEL`] BEFORE
/// building [`VisibilityScope`] so an unresolved observation can NEVER hide behind a
/// public sibling's `source_types` when fused (R2 P1-2).
pub fn ensure_fail_closed_sources(mut sources: Vec<String>) -> Vec<String> {
    if sources.is_empty() {
        sources.push(UNRESOLVED_SOURCE_SENTINEL.to_string());
    }
    sources
}

/// Pure helper deciding whether an already-cached entity must be re-hydrated
/// from Postgres because a cross-process mutation (e.g. `CaseService::update_status`
/// calling `on_case_closed_or_dismissed`) bumped `entity_fusion_state.revision` (R2 P1-1).
pub fn should_rehydrate_cached_entity(
    cached_revision: Option<i64>,
    pg_revision: Option<i64>,
) -> bool {
    match (cached_revision, pg_revision) {
        (None, Some(_)) => true,
        (Some(c), Some(p)) => p > c,
        _ => false,
    }
}

/// Returns `true` ONLY for explicit identity federation, token exchange, or
/// workload impersonation API operations (`class_uid = 6003`, R2 P2-1).
pub fn is_federation_or_impersonation_operation(op: &str) -> bool {
    let norm = op.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    // Strip optional cloud provider prefix (e.g. `sts:AssumeRole` -> `assumerole`).
    let leaf = norm.rsplit(':').next().unwrap_or(norm.as_str());
    matches!(
        leaf,
        "assumerole"
            | "assumerolewithwebidentity"
            | "assumerolewithsaml"
            | "getfederationtoken"
            | "getsessiontoken"
            | "issuetoken"
            | "serviceaccounts/token"
            | "tokenrequest"
            | "generateaccesstoken"
            | "generateidtoken"
            | "impersonateserviceaccount"
            | "createdelegationtoken"
            | "exchangetoken"
            | "oauth2token"
    )
}

/// Count distinct active baseline days from a NanoStore `timechart span=1d count()`
/// response (independent of `(dim, val)` prior-seen counts, R2 P1-3).
pub fn count_active_timechart_days(rows: &[serde_json::Value]) -> u32 {
    rows.iter()
        .filter(|row| {
            json_field_i64(row, "count")
                .or_else(|| json_field_i64(row, "count()"))
                .map(|n| n > 0)
                .unwrap_or(true)
        })
        .count() as u32
}

fn escape_npl_quoted(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

fn extract_row_event_time_opt(row: &serde_json::Value) -> Option<DateTime<Utc>> {
    row.get("time")
        .and_then(json_value_as_i64)
        .and_then(DateTime::<Utc>::from_timestamp_millis)
        .or_else(|| {
            row.get("timestamp")
                .and_then(|v| v.as_str())
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&Utc))
        })
}

fn extract_row_event_time(row: &serde_json::Value, fallback: DateTime<Utc>) -> DateTime<Utc> {
    extract_row_event_time_opt(row).unwrap_or(fallback)
}

/// Extract an entity from an OCSF 2004 finding (`build_ocsf_detection_finding_2004`
/// OR ClickHouse `FindingLogger`) or a raw OCSF event (P0-2).
pub fn extract_entity_from_ocsf_or_finding(val: &serde_json::Value) -> Option<EntityRef> {
    // 1. Explicit `unmapped.risk_entity` or top-level `risk_entity` (ClickHouse FindingLogger).
    if let Some(raw) = json_field_str(val, "unmapped.risk_entity")
        .or_else(|| json_field_str(val, "risk_entity"))
    {
        if let Some(ent) = infer_entity_ref(raw, Some(val)) {
            return Some(ent);
        }
    }

    // 2. NanoStore `build_ocsf_detection_finding_2004`: `resources[0]` (nested OR flat dotted).
    let res_type = json_field_str(val, "resources.0.type")
        .unwrap_or("")
        .to_ascii_lowercase();
    if let Some(u) = json_field_str(val, "resources.0.user.name").and_then(EntityRef::user) {
        return Some(u);
    }
    if let Some(h) = json_field_str(val, "resources.0.hostname").and_then(EntityRef::device) {
        return Some(h);
    }
    if let Some(ip) = json_field_str(val, "resources.0.ip").and_then(EntityRef::ip) {
        return Some(ip);
    }
    if let Some(raw) =
        json_field_str(val, "resources.0.name").or_else(|| json_field_str(val, "resources.0.uid"))
    {
        let typed = match res_type.as_str() {
            "user" | "account" | "principal" => EntityRef::user(raw),
            "device" | "host" | "hostname" | "endpoint" => EntityRef::device(raw),
            "workload" | "pod" | "container" | "service" => EntityRef::workload(raw),
            "ip" | "ip address" | "ip_address" => EntityRef::ip(raw),
            _ => infer_entity_ref(raw, Some(val)),
        };
        if typed.is_some() {
            return typed;
        }
    }

    // 3. NanoStore `build_ocsf_detection_finding_2004`: `observables[0]` (nested OR flat dotted).
    if let Some(raw) = json_field_str(val, "observables.0.value") {
        let type_id = json_field_i64(val, "observables.0.type_id");
        let name_l = json_field_str(val, "observables.0.name")
            .unwrap_or("")
            .to_ascii_lowercase();
        let typed = match type_id {
            Some(4) => EntityRef::user(raw),       // OCSF Observable Type: User Name
            Some(1) => EntityRef::device(raw),     // OCSF Observable Type: Hostname
            Some(2) => EntityRef::ip(raw),         // OCSF Observable Type: IP Address
            _ if name_l.contains("user") => EntityRef::user(raw),
            _ if name_l.contains("host") || name_l.contains("device") => EntityRef::device(raw),
            _ if name_l.contains("ip") => EntityRef::ip(raw),
            _ => infer_entity_ref(raw, Some(val)),
        };
        if typed.is_some() {
            return typed;
        }
    }

    // 4. Embedded matched event in `evidences[0].data` or `matched_event` (nested OR flat dotted).
    if let Some(ev) = json_field(val, "evidences.0.data").or_else(|| val.get("matched_event")) {
        if let Some(ent) = extract_primary_entity_from_event(ev) {
            return Some(ent);
        }
    }
    if let Some(ent) = [
        "evidences.0.data.user.name",
        "evidences.0.data.actor.user.name",
        "evidences.0.data.actor.user.email_addr",
    ]
    .into_iter()
    .find_map(|p| json_field_str(val, p).and_then(EntityRef::user))
    .or_else(|| {
        [
            "evidences.0.data.device.hostname",
            "evidences.0.data.dst_endpoint.hostname",
            "evidences.0.data.src_endpoint.hostname",
        ]
        .into_iter()
        .find_map(|p| json_field_str(val, p).and_then(EntityRef::device))
    })
    .or_else(|| {
        [
            "evidences.0.data.src_endpoint.ip",
            "evidences.0.data.dst_endpoint.ip",
        ]
        .into_iter()
        .find_map(|p| json_field_str(val, p).and_then(EntityRef::ip))
    }) {
        return Some(ent);
    }

    // 5. Top-level OCSF fields (`user.name`, `actor.user.name`, `device.hostname`, `src_endpoint.ip`).
    extract_primary_entity_from_event(val)
}

fn normalize_tenant(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        "default".to_string()
    } else {
        t.to_string()
    }
}

fn infer_entity_ref(raw: &str, context: Option<&serde_json::Value>) -> Option<EntityRef> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return EntityRef::ip(trimmed);
    }
    if trimmed.contains('@') || trimmed.contains('\\') {
        return EntityRef::user(trimmed);
    }
    if let Some(ctx) = context {
        if let Some(et) = json_field_str(ctx, "unmapped.risk_entity_type") {
            if let Ok(parsed) = FusionEntityType::from_str(et) {
                return EntityRef::new(parsed, trimmed);
            }
        }
        if json_field_str(ctx, "user.name").is_some_and(|u| u.eq_ignore_ascii_case(trimmed))
            || json_field_str(ctx, "actor.user.name")
                .is_some_and(|u| u.eq_ignore_ascii_case(trimmed))
        {
            return EntityRef::user(trimmed);
        }
    }
    EntityRef::device(trimmed)
}

fn extract_primary_entity_from_event(event: &serde_json::Value) -> Option<EntityRef> {
    if let Some(user) = ["user.name", "actor.user.name", "actor.user.email_addr"]
        .into_iter()
        .find_map(|p| json_field_str(event, p).and_then(EntityRef::user))
    {
        return Some(user);
    }
    if let Some(host) = [
        "device.hostname",
        "dst_endpoint.hostname",
        "src_endpoint.hostname",
    ]
    .into_iter()
    .find_map(|p| json_field_str(event, p).and_then(EntityRef::device))
    {
        return Some(host);
    }
    ["src_endpoint.ip", "dst_endpoint.ip"]
        .into_iter()
        .find_map(|p| json_field_str(event, p).and_then(EntityRef::ip))
}

fn parse_severity_u8(raw: &str) -> u8 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

/// Build [`AlertCasePermissions`] preserving exact `private`/`group`/`public`
/// visibility and `group_ids` from `effective_scope` (P0-4).
pub fn permissions_from_scope(scope: &VisibilityScope) -> Option<AlertCasePermissions> {
    let vis = scope.normalized_visibility();
    let group_ids = if vis == "group" && !scope.group_ids.is_empty() {
        Some(scope.group_ids.iter().copied().collect())
    } else {
        None
    };
    Some(AlertCasePermissions {
        visibility: vis.to_string(),
        group_ids,
        assigned_group: None,
        playbook_selector_mode: "none".to_string(),
        playbook_id: None,
    })
}

/// Build the analyst-facing single-line title passed to `CaseGroupingHook::group_alert`.
pub fn build_fusion_alert_title(eval: &EntityEvaluation, families: &[EvidenceFamily]) -> String {
    let fam_list: Vec<&str> = families.iter().map(|f| f.as_str()).collect();
    format!(
        "Entity Fusion ({} families): {} [{}]",
        families.len(),
        eval.entity.entity_key,
        fam_list.join(", ")
    )
}

/// Build the OCSF-aligned `matched_events` JSON array for a deterministic fusion alert.
///
/// Stamps:
/// 1. `_nano_producer_lineage = "fusion"` so the anti-loop guard unconditionally rejects re-ingestion.
/// 2. `_nano_fusion_*` metadata so `classify_alert_storm_lane` + `is_fusion_alert` route 2-family
///    alerts into `Standard` and `>= 3`-family / tripwire alerts into `HighDiversityChain` (10/15m).
/// 3. `_nano_source_types` (the exact key read by `AlertRepository::distinct_source_types` at
///    `alerts.rs:179`) carrying EVERY real F-34 origin `source_type` — NEVER inventing `"entity_fusion"`
///    or `"signals"`, and stamping [`UNRESOLVED_SOURCE_SENTINEL`] when empty so F-34 fails CLOSED (P0-4)!
#[allow(clippy::too_many_arguments)]
pub fn build_fusion_matched_events(
    eval: &EntityEvaluation,
    trigger: super::types::TriggerRule,
    families: &[EvidenceFamily],
    domains: &[String],
    contributing_entities: &[EntityRef],
    effective_scope: &VisibilityScope,
    evidence_ids: &[String],
    is_critical_tripwire: bool,
    now: DateTime<Utc>,
) -> serde_json::Value {
    let fam_names: Vec<&str> = families.iter().map(|f| f.as_str()).collect();
    let entity_labels: Vec<String> = contributing_entities
        .iter()
        .map(|e| format!("{}:{}", e.entity_type.as_str(), e.entity_key))
        .collect();

    // P0-4: Strip any synthetic placeholder; if no real origin source is known, fail CLOSED
    // with `UNRESOLVED_SOURCE_SENTINEL` so F-34 source RBAC never leaks restricted telemetry!
    let mut real_sources =
        normalize_real_source_list(effective_scope.source_types.iter().map(String::as_str));
    if real_sources.is_empty() {
        real_sources.push(UNRESOLVED_SOURCE_SENTINEL.to_string());
    }
    let primary_source = real_sources[0].clone();

    let mut obj = serde_json::Map::new();
    obj.insert("timestamp".to_string(), serde_json::json!(now.to_rfc3339()));
    obj.insert("tenant_id".to_string(), serde_json::json!(eval.tenant_id));
    obj.insert("source_type".to_string(), serde_json::json!(primary_source));
    // Exact key consumed by `AlertRepository::distinct_source_types` (`alerts.rs:179`)!
    obj.insert(
        "_nano_source_types".to_string(),
        serde_json::json!(real_sources),
    );
    obj.insert(
        "_nano_producer_lineage".to_string(),
        serde_json::json!(FUSION_PRODUCER_LINEAGE),
    );
    obj.insert(
        "_nano_fusion_trigger".to_string(),
        serde_json::json!(trigger.as_str()),
    );
    obj.insert(
        "_nano_fusion_family_count".to_string(),
        serde_json::json!(families.len()),
    );
    obj.insert(
        "_nano_fusion_families".to_string(),
        serde_json::json!(fam_names),
    );
    obj.insert(
        "_nano_fusion_domains".to_string(),
        serde_json::json!(domains),
    );
    obj.insert(
        "_nano_fusion_entities".to_string(),
        serde_json::json!(entity_labels),
    );
    obj.insert(
        "_nano_fusion_evidence_ids".to_string(),
        serde_json::json!(evidence_ids),
    );
    obj.insert(
        "_nano_fusion_critical_tripwire".to_string(),
        serde_json::json!(is_critical_tripwire),
    );

    match eval.entity.entity_type {
        FusionEntityType::Device | FusionEntityType::Workload => {
            obj.insert(
                "device".to_string(),
                serde_json::json!({ "hostname": eval.entity.entity_key }),
            );
        }
        FusionEntityType::User => {
            obj.insert(
                "user".to_string(),
                serde_json::json!({ "name": eval.entity.entity_key }),
            );
            obj.insert(
                "actor".to_string(),
                serde_json::json!({ "user": { "name": eval.entity.entity_key } }),
            );
        }
        FusionEntityType::Ip => {
            obj.insert(
                "src_endpoint".to_string(),
                serde_json::json!({ "ip": eval.entity.entity_key }),
            );
        }
    }

    serde_json::Value::Array(vec![serde_json::Value::Object(obj)])
}

/// Convenience helper for deterministic Active-mode test harnesses verifying
/// `CaseGroupingHook` routing without needing a live PostgreSQL instance.
pub async fn deliver_fusion_alert_via_hook(
    hook: &dyn CaseGroupingHook,
    eval: &EntityEvaluation,
    now: DateTime<Utc>,
) -> Result<Option<crate::extensions::AlertGrouped>, crate::extensions::ExtensionError> {
    let FusionDecision::AlertNow {
        trigger,
        families,
        domains,
        contributing_entities,
        effective_scope,
        evidence_ids,
        is_critical_tripwire,
    } = &eval.decision
    else {
        return Ok(None);
    };
    let severity = if *is_critical_tripwire || families.len() >= 3 {
        Severity::High
    } else {
        Severity::Medium
    };
    let title = build_fusion_alert_title(eval, families);
    let matched_events = build_fusion_matched_events(
        eval,
        *trigger,
        families,
        domains,
        contributing_entities,
        effective_scope,
        evidence_ids,
        *is_critical_tripwire,
        now,
    );
    let source_types = crate::db::repository::alerts::distinct_source_types(&matched_events);
    let alert = Alert {
        id: Uuid::new_v4(),
        rule_id: None,
        rule_name: Some(title.clone()),
        rule_query: None,
        severity,
        status: crate::models::AlertStatus::New,
        disposition: None,
        matched_events,
        matched_event_count: Some(evidence_ids.len().max(1) as i32),
        event_hash: None,
        assigned_to: None,
        assigned_by: None,
        assigned_at: None,
        assignee_name: None,
        acknowledged_by: None,
        acknowledged_at: None,
        closed_by: None,
        closed_at: None,
        created_at: now,
        triage_verdict: None,
        triage_confidence: None,
        triage_verdict_details: None,
        case_id: None,
        kind: "risk_notable".to_string(),
        source_id: Some(format!(
            "fusion:{}:{}",
            eval.entity.entity_type.as_str(),
            eval.entity.entity_key
        )),
        source_types,
    };
    let perms = permissions_from_scope(effective_scope);
    hook.group_alert(&alert, Some(&title), perms).await
}
