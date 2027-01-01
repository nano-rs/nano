// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL-backed control-plane boot hydration, live `LISTEN/NOTIFY` + poll convergence,
//! dynamic node membership heartbeats, durable Tier-0 signal forwarding, atomic dynamic token
//! usage delta flushing, and multi-replica GDPR erasure support for Multi-VM HPA `--role ingest`.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::{DateTime, TimeZone, Utc};
use serde::Deserialize;
use sqlx::postgres::{PgListener, PgPoolOptions};
use sqlx::{PgPool, Row};

use crate::detection::{
    Tier0DetectionEngine, Tier0RuleFloodBreaker, Tier0RuleSpec, Tier0SignalRingBuffer,
};
use crate::ingest::forge_bridge::ForgeAutoSynthesizer;
use crate::ingest::forge_control::ForgeControlLedger;
use crate::ingest::pipeline_control::{
    sha256_hex, PipelineControlStore, PipelinePromoteRequest,
};
use crate::ingest::registry::ParserRegistry;
use crate::ingest::server::{
    DynamicIngestToken, DynamicIngestTokenStore, IngestMode, IngestPauseGate,
};
use crate::ingest::vector_v2::VectorNativeLiveHandle;
use crate::storage::catalog::{
    is_operator_retention_source, CatalogRetentionPolicy, PgSegmentCatalog, SegmentCatalog,
};
use crate::storage::live_store::{GdprErasureMode, GdprErasureRule, GdprMemoryScrubber};
use crate::storage::multivm::{BootGdprGeneration, BootGdprRuleFence, MultiVmIngestFlusher};
use crate::storage::otel_store::OtelStore;

/// PostgreSQL `LISTEN`/`NOTIFY` channel shared with `nanosiem-api`.
pub const CONTROL_PLANE_NOTIFY_CHANNEL: &str = "nanostore_control_plane";

const HYDRATION_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const POLL_FALLBACK_INTERVAL: Duration = Duration::from_secs(5);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const LISTENER_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const LISTENER_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(3);
const NOTIFY_COALESCE_WINDOW: Duration = Duration::from_millis(50);
const SIGNAL_FLUSH_INTERVAL: Duration = Duration::from_millis(250);
const TOKEN_USAGE_FLUSH_INTERVAL: Duration = Duration::from_secs(30);
const BACKLOG_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const SUSTAINED_THROTTLE_MARKER_INTERVAL: Duration = Duration::from_secs(30);
const LEASE_LAPSE_GDPR_RECONCILE_THRESHOLD_MS: i64 = 30_000;
const MAX_SIGNALS_PER_FLUSH_BATCH: usize = 512;
const MAX_PENDING_PG_SIGNALS_PER_NODE: i64 = 50_000;
const FINAL_SIGNAL_FLUSH_BUDGET: Duration = Duration::from_secs(8);

fn is_undefined_table(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "42P01")
}

fn is_undefined_column(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "42703")
}

fn is_push_capable_transport(source_type: &str) -> bool {
    !matches!(
        source_type.trim(),
        "kafka"
            | "aws_s3"
            | "aws_sqs"
            | "crowdstrike_fdr"
            | "s3"
            | "gcp_pubsub"
            | "pubsub"
            | "azure_event_hubs"
            | "vector"
    )
}

fn routable_token_source(route: &str) -> bool {
    let r = route.trim();
    !r.is_empty() && r != "*" && !r.to_ascii_lowercase().starts_with("nano_enrich")
}

/// Parse a GDPR erasure mode string from `nanostore_gdpr_erase_jobs.mode`.
pub fn parse_gdpr_mode(raw: &str) -> GdprErasureMode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "redact" | "redact_fields" | "redact_in_place" | "mask" => GdprErasureMode::RedactFields,
        _ => GdprErasureMode::DropMatchingRows,
    }
}

/// Build the conflict-free `source_type -> timezone` map from enabled `log_sources` rows.
/// If two enabled rows share the same lowercased `source_type` with different non-empty
/// timezones, that `source_type` is omitted so `nano/spool` keeps the parser default.
pub fn build_source_timezone_map(rows: &[(String, String)]) -> HashMap<String, String> {
    let mut chosen: HashMap<String, String> = HashMap::new();
    let mut conflicted: HashSet<String> = HashSet::new();
    for (raw_src, raw_tz) in rows {
        let src = raw_src.trim().to_ascii_lowercase();
        let tz = raw_tz.trim();
        if src.is_empty() || tz.is_empty() {
            continue;
        }
        if conflicted.contains(&src) {
            continue;
        }
        match chosen.get(&src) {
            Some(prev) if prev != tz => {
                chosen.remove(&src);
                conflicted.insert(src);
            }
            Some(_) => {}
            None => {
                chosen.insert(src, tz.to_string());
            }
        }
    }
    chosen
}

/// Register this ingest pod as `state = 'starting'` in `nanostore_ingest_nodes` BEFORE WAL /
/// `.retry` boot recovery so any GDPR erasure job created during boot recovery sees this node
/// and waits for its acknowledgement before marking the job done.
pub async fn register_starting_node(
    pool: &PgPool,
    node_id: &str,
    base_url: &str,
    boot_id: &str,
) {
    let res = sqlx::query(
        "INSERT INTO nanostore_ingest_nodes
             (node_id, base_url, boot_id, state, paused, control_version, dirty_pending_retries, headroom_json, started_at, last_heartbeat_at)
         VALUES ($1, $2, $3, 'starting', FALSE, 0, 0, jsonb_build_object('baselines_engine_version', '2.7.4', 'baselines_engine_boot_id', $3), NOW(), NOW())
         ON CONFLICT (node_id) DO UPDATE
            SET base_url = EXCLUDED.base_url,
                started_at = CASE
                    WHEN nanostore_ingest_nodes.boot_id IS DISTINCT FROM EXCLUDED.boot_id THEN NOW()
                    ELSE nanostore_ingest_nodes.started_at
                END,
                boot_id = EXCLUDED.boot_id,
                state = 'starting',
                dirty_pending_retries = 0,
                headroom_json = COALESCE(nanostore_ingest_nodes.headroom_json, '{}'::jsonb) || jsonb_build_object('baselines_engine_version', '2.7.4', 'baselines_engine_boot_id', EXCLUDED.boot_id),
                last_heartbeat_at = NOW()",
    )
    .bind(node_id)
    .bind(base_url)
    .bind(boot_id)
    .execute(pool)
    .await;
    if let Err(err) = res {
        if !is_undefined_table(&err) {
            tracing::warn!(
                node_id,
                error = %err,
                "best-effort pre-WAL starting registration in nanostore_ingest_nodes failed"
            );
        }
    }
}

/// RAII guard for the pre-WAL boot `starting` heartbeat refresher. Dropping this guard cancels
/// the background `starting` heartbeat task once [`IngestControlPlaneSyncer::spawn`] takes over.
pub struct BootStartingHeartbeatGuard {
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for BootStartingHeartbeatGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Register this ingest pod as `state = 'starting'` in `nanostore_ingest_nodes` BEFORE WAL /
/// `.retry` boot recovery AND keep refreshing its lease every 10s until dropped so even a >35s
/// dormant-PVC recovery never loses its lease and every GDPR job created during recovery waits
/// for this node's acknowledgement before marking done.
pub async fn start_boot_starting_heartbeat(
    pool: &PgPool,
    node_id: &str,
    base_url: &str,
    boot_id: &str,
) -> BootStartingHeartbeatGuard {
    register_starting_node(pool, node_id, base_url, boot_id).await;
    let pool = pool.clone();
    let node_id = node_id.to_string();
    let base_url = base_url.to_string();
    let boot_id = boot_id.to_string();
    let handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval_at(
            tokio::time::Instant::now() + HEARTBEAT_INTERVAL,
            HEARTBEAT_INTERVAL,
        );
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            register_starting_node(&pool, &node_id, &base_url, &boot_id).await;
        }
    });
    BootStartingHeartbeatGuard { handle }
}

/// Maximum rows loaded per keyset page when fetching historical GDPR erasure rules from
/// PostgreSQL before WAL / `.retry` recovery (P0-01).
pub const BOOT_GDPR_RULES_PAGE_SIZE: i64 = 5_000;

/// First-page SQL for boot GDPR rule loading (NO 30-day cutoff so dormant retained WAL volumes
/// scaled back up after >30 days can never resurrect previously erased subjects).
pub const BOOT_GDPR_RULES_FIRST_PAGE_SQL: &str =
    "SELECT id, request_id, tenant_id, subject_sha256, subject_len, mode, created_at, updated_at
       FROM nanostore_gdpr_erase_jobs
      WHERE status IN ('pending', 'done')
      ORDER BY created_at ASC, id ASC
      LIMIT $1";

/// Subsequent-page keyset cursor SQL for bounded-memory paginated boot GDPR rule loading.
pub const BOOT_GDPR_RULES_NEXT_PAGE_SQL: &str =
    "SELECT id, request_id, tenant_id, subject_sha256, subject_len, mode, created_at, updated_at
       FROM nanostore_gdpr_erase_jobs
      WHERE status IN ('pending', 'done')
        AND (created_at, id) > ($1, $2)
      ORDER BY created_at ASC, id ASC
      LIMIT $3";

/// Lightweight generation probe for `nanostore_gdpr_erase_jobs` used to fence long WAL / `.retry`
/// replays against newly created or completed erasure jobs before publishing recovered segments.
pub async fn query_pg_gdpr_generation(pool: &PgPool) -> Result<BootGdprGeneration> {
    let row = match sqlx::query(
        "SELECT COUNT(*)::BIGINT AS cnt,
                MAX(created_at) AS max_created_at,
                MAX(updated_at) AS max_updated_at
           FROM nanostore_gdpr_erase_jobs
          WHERE status IN ('pending', 'done')",
    )
    .fetch_one(pool)
    .await
    {
        Ok(r) => r,
        Err(err) if is_undefined_table(&err) => return Ok(BootGdprGeneration::default()),
        Err(err) => {
            return Err(err)
                .context("query nanostore_gdpr_erase_jobs generation before WAL recovery publish");
        }
    };
    let cnt: i64 = row.try_get("cnt")?;
    let max_created: Option<DateTime<Utc>> = row.try_get("max_created_at")?;
    let max_updated: Option<DateTime<Utc>> = row.try_get("max_updated_at")?;
    Ok(BootGdprGeneration {
        job_count: u64::try_from(cnt.max(0)).unwrap_or(0),
        max_created_at_us: max_created.map(|t| t.timestamp_micros()).unwrap_or(0),
        max_updated_at_us: max_updated.map(|t| t.timestamp_micros()).unwrap_or(0),
    })
}

/// Load ALL pending and completed GDPR hash-only erasure jobs from PostgreSQL in bounded keyset
/// pages (`LIMIT page_size` on `(created_at, id)`) with NO 30-day cutoff, returning both the
/// observed [`BootGdprGeneration`] snapshot and compiled rules (P0-01).
///
/// Tolerates `42P01` (table not yet created on a brand-new database) by returning an empty list;
/// fails closed on any real PostgreSQL connection or query error.
pub async fn load_pg_gdpr_rules_for_boot_with_page_size(
    pool: &PgPool,
    page_size: i64,
) -> Result<(BootGdprGeneration, Vec<GdprErasureRule>)> {
    let limit = page_size.clamp(1, 50_000);
    let mut rules: Vec<GdprErasureRule> = Vec::new();
    let mut cursor: Option<(DateTime<Utc>, uuid::Uuid)> = None;
    let mut total_rows: u64 = 0;
    let mut max_created_us: i64 = 0;
    let mut max_updated_us: i64 = 0;

    loop {
        let rows = match cursor {
            None => sqlx::query(BOOT_GDPR_RULES_FIRST_PAGE_SQL)
                .bind(limit)
                .fetch_all(pool)
                .await,
            Some((last_created_at, last_id)) => sqlx::query(BOOT_GDPR_RULES_NEXT_PAGE_SQL)
                .bind(last_created_at)
                .bind(last_id)
                .bind(limit)
                .fetch_all(pool)
                .await,
        };
        let rows = match rows {
            Ok(r) => r,
            Err(err) if is_undefined_table(&err) => {
                return Ok((BootGdprGeneration::default(), Vec::new()));
            }
            Err(err) => {
                return Err(err)
                    .context("load nanostore_gdpr_erase_jobs from PostgreSQL before WAL recovery");
            }
        };

        let page_len = rows.len();
        rules.reserve(page_len);
        for row in rows {
            let id: uuid::Uuid = row.try_get("id")?;
            let request_id: uuid::Uuid = row.try_get("request_id")?;
            let tenant_id: String = row.try_get("tenant_id")?;
            let subject_sha256: String = row.try_get("subject_sha256")?;
            let subject_len: i32 = row.try_get("subject_len")?;
            let mode_str: String = row.try_get("mode")?;
            let created_at: DateTime<Utc> = row.try_get("created_at")?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at")?;
            cursor = Some((created_at, id));
            total_rows = total_rows.saturating_add(1);
            max_created_us = max_created_us.max(created_at.timestamp_micros());
            max_updated_us = max_updated_us.max(updated_at.timestamp_micros());

            let sha = subject_sha256.trim().to_ascii_lowercase();
            let tenant = tenant_id.trim();
            if sha.is_empty() || tenant.is_empty() {
                continue;
            }
            let len_usize = usize::try_from(subject_len.max(0)).unwrap_or(0);
            rules.push(GdprErasureRule {
                rule_id: format!("gdpr-req-{request_id}"),
                tenant_id: tenant.to_string(),
                subject_values: Vec::new(),
                subject_hashes: vec![sha],
                subject_lengths: vec![len_usize],
                created_at_ms: created_at.timestamp_millis(),
                mode: parse_gdpr_mode(&mode_str),
                subject_hash_alg: None,
            });
        }
        if (page_len as i64) < limit {
            break;
        }
    }

    Ok((
        BootGdprGeneration {
            job_count: total_rows,
            max_created_at_us: max_created_us,
            max_updated_at_us: max_updated_us,
        },
        rules,
    ))
}

/// Load ALL pending and completed GDPR erasure jobs from PostgreSQL BEFORE WAL / `.retry`
/// recovery (and again before final `SIGTERM` drain) in bounded keyset pages so neither a
/// dormant retained PVC (>30 days offline) nor a draining pod can ever resurrect erased PII.
///
/// Tolerates `42P01` (table not yet created on a brand-new database) by returning an empty list;
/// fails closed on any real PostgreSQL connection or query error.
pub async fn load_pg_gdpr_rules_for_boot(pool: &PgPool) -> Result<Vec<GdprErasureRule>> {
    let (_gen, rules) =
        load_pg_gdpr_rules_for_boot_with_page_size(pool, BOOT_GDPR_RULES_PAGE_SIZE).await?;
    Ok(rules)
}

/// PostgreSQL-backed [`BootGdprRuleFence`] that fences long multi-VM WAL / `.retry` replays
/// against newly arriving or completing GDPR erasure jobs before publishing recovered segments.
pub struct PgBootGdprRuleFence {
    pool: PgPool,
    page_size: i64,
}

impl PgBootGdprRuleFence {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            page_size: BOOT_GDPR_RULES_PAGE_SIZE,
        }
    }

    pub fn with_page_size(mut self, page_size: i64) -> Self {
        self.page_size = page_size.clamp(1, 50_000);
        self
    }
}

#[async_trait::async_trait]
impl BootGdprRuleFence for PgBootGdprRuleFence {
    async fn current_generation(&self) -> Result<BootGdprGeneration> {
        query_pg_gdpr_generation(&self.pool).await
    }

    async fn load_rules(&self) -> Result<(BootGdprGeneration, Vec<GdprErasureRule>)> {
        load_pg_gdpr_rules_for_boot_with_page_size(&self.pool, self.page_size).await
    }
}

fn is_non_routable_bind_url(url: &str) -> bool {
    let trimmed = url.trim().trim_end_matches('/');
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return true;
    };
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(
        host.to_ascii_lowercase().as_str(),
        "" | "0.0.0.0" | "::" | "*" | "127.0.0.1" | "::1" | "localhost"
    )
}

/// Resolve this pod's advertised intra-cluster base URL for `nanostore_ingest_nodes`.
///
/// Never advertises unspecified (`0.0.0.0`, `[::]`) or loopback (`127.0.0.1`, `localhost`) bind
/// addresses unless explicitly configured via `NANO_INGEST_ADVERTISE_URL`, returning `""` instead
/// so Compose / Single-VM deployments cleanly fall back to `NANO_OCSF_INGEST_URLS`.
pub fn resolve_ingest_advertise_url(bound_base_url: &str) -> String {
    if let Ok(raw) = std::env::var("NANO_INGEST_ADVERTISE_URL") {
        let trimmed = raw.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let candidate = bound_base_url.trim().trim_end_matches('/');
    if is_non_routable_bind_url(candidate) {
        String::new()
    } else {
        candidate.to_string()
    }
}

/// The value an admin set, else the one of this node's deployment (`0` = keep forever). The policy
/// row also exists without an admin: then it holds what the compactor was deployed with, which is
/// out of date during a rollout (NAN-6368).
fn effective_otel_retention_days(policy: Option<&CatalogRetentionPolicy>, deployed: u32) -> u32 {
    policy
        .filter(|p| is_operator_retention_source(&p.source))
        .map_or(deployed, |p| p.retention_days)
}

/// Dependencies for [`IngestControlPlaneSyncer`].
pub struct IngestControlPlaneSyncConfig {
    pub node_id: String,
    pub base_url: String,
    pub boot_id: String,
    pub pg_pool: PgPool,
    pub registry: Arc<ParserRegistry>,
    pub dynamic_tokens: Arc<DynamicIngestTokenStore>,
    pub pause_gate: Arc<IngestPauseGate>,
    pub tier0_engine: Arc<Tier0DetectionEngine>,
    pub tier0_ring: Arc<Tier0SignalRingBuffer>,
    pub tier0_breaker: Arc<Tier0RuleFloodBreaker>,
    pub forge: Arc<ForgeAutoSynthesizer>,
    pub forge_control: Arc<ForgeControlLedger>,
    pub pipeline_control: Arc<PipelineControlStore>,
    pub vector_native_live: Option<Arc<VectorNativeLiveHandle>>,
    pub otel_store: Option<Arc<OtelStore>>,
    /// Retention from this node's own configuration, used while no admin has set one.
    pub deployed_retention_days: u32,
    pub flusher: Arc<MultiVmIngestFlusher>,
    pub control_plane_hydrated: Arc<AtomicBool>,
    pub draining: Arc<AtomicBool>,
    pub auto_parsers_dir: Option<PathBuf>,
}

#[derive(Deserialize)]
struct ControlStateTokensPayload {
    #[serde(default)]
    tokens: Vec<DynamicIngestToken>,
}

#[derive(Deserialize)]
struct ControlStateTier0Payload {
    #[serde(default)]
    rules: Vec<Tier0RuleSpec>,
}

#[derive(Deserialize)]
struct ControlStatePipelinesPayload {
    #[serde(default)]
    pipelines: Vec<PipelinePromoteRequest>,
}

#[derive(Deserialize)]
struct ControlStateForgeProfilesPayload {
    #[serde(default)]
    remote_profiles: Vec<ocsf_forge::profiles::ForgeProfileSpec>,
    #[serde(default)]
    source_url: Option<String>,
}

/// Structured outcome of the final shutdown Tier-0 signal drain (P2-04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalSignalFlushOutcome {
    /// `true` iff every Tier-0 signal buffered in `tier0_ring` was confirmed durable in PG.
    pub flushed_all: bool,
    /// Highest signal ring sequence confirmed durable in PostgreSQL.
    pub last_durable_seq: u64,
    /// Number of unsent signals remaining past `last_durable_seq` when shutdown stopped.
    pub pending_count: u64,
    /// Oldest unsent signal timestamp (epoch ms), when any unsent signals remain.
    pub oldest_pending_ms: Option<i64>,
    /// `true` iff a catch-up gap marker was durably written to `nanostore_tier0_signals`.
    pub gap_marker_persisted: bool,
    /// Failure/timeout detail when `flushed_all == false`.
    pub error: Option<String>,
}

impl FinalSignalFlushOutcome {
    pub fn clean(last_durable_seq: u64) -> Self {
        Self {
            flushed_all: true,
            last_durable_seq,
            pending_count: 0,
            oldest_pending_ms: None,
            gap_marker_persisted: false,
            error: None,
        }
    }
}

/// Resolve the final `nanostore_ingest_nodes` state (`"stopped"` vs `"stopped_dirty"`) and dirty
/// count by combining storage retry/unsealed pending work with the final PG signal drain outcome.
/// A failed, timed-out, or aborted final PG signal flush MUST NEVER record a clean `"stopped"`.
pub fn resolve_final_node_stop_state(
    dirty_pending_retries: u64,
    signal_outcome: &FinalSignalFlushOutcome,
) -> (&'static str, u64) {
    let unsent_signals = if signal_outcome.flushed_all {
        0
    } else {
        signal_outcome.pending_count.max(1)
    };
    let total_dirty = dirty_pending_retries.saturating_add(unsent_signals);
    if total_dirty > 0 {
        ("stopped_dirty", total_dirty)
    } else {
        ("stopped", 0)
    }
}

/// Handle returned by [`IngestControlPlaneSyncer::spawn`] for graceful `SIGTERM` drain and final
/// signal / token-usage flushing before process exit.
pub struct IngestControlPlaneSyncHandle {
    node_id: String,
    boot_id: String,
    pg_pool: PgPool,
    tier0_ring: Arc<Tier0SignalRingBuffer>,
    draining: Arc<AtomicBool>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    join: Option<tokio::task::JoinHandle<FinalSignalFlushOutcome>>,
    hb_join: Option<tokio::task::JoinHandle<()>>,
}

/// Scan ALL remaining unsent signals in `ring` strictly after `since_seq` (paging across
/// `MAX_TIER0_DRAIN_LIMIT` chunks so a full ring is never truncated) and return
/// `(pending_count, latest_seq, max_evicted_seq, min_outstanding_ts_ms)` where
/// `min_outstanding_ts_ms` is the MINIMUM `event_time_ms.min(ingest_time_ms)` across EVERY
/// remaining unsent signal in the queue (not just the first pending sequence; P2-04).
fn scan_pending_tier0_signals_min_ts(
    ring: &Tier0SignalRingBuffer,
    since_seq: u64,
) -> (u64, u64, u64, Option<i64>) {
    let mut cursor = since_seq;
    let mut latest_seq = since_seq;
    let mut max_evicted_seq = 0u64;
    let mut buffered_fallback;
    let mut min_ts: Option<i64> = None;
    let mut seen_signals = 0u64;
    let mut pages = 0usize;
    loop {
        let page = ring.drain_since(cursor, crate::detection::MAX_TIER0_DRAIN_LIMIT);
        latest_seq = latest_seq.max(page.latest_seq);
        max_evicted_seq = max_evicted_seq.max(page.max_evicted_seq);
        buffered_fallback = page.buffered;
        if page.signals.is_empty() {
            break;
        }
        seen_signals = seen_signals.saturating_add(page.signals.len() as u64);
        for sig in &page.signals {
            let ts = sig.event_time_ms.min(sig.ingest_time_ms);
            min_ts = Some(min_ts.map_or(ts, |m| m.min(ts)));
        }
        if page.next_seq <= cursor || page.next_seq >= page.latest_seq {
            break;
        }
        cursor = page.next_seq;
        pages += 1;
        if pages >= 512 {
            break;
        }
    }
    let pending_count = latest_seq
        .saturating_sub(since_seq)
        .max(seen_signals)
        .max(if since_seq == 0 {
            buffered_fallback as u64
        } else {
            0
        });
    (pending_count, latest_seq, max_evicted_seq, min_ts)
}

impl IngestControlPlaneSyncHandle {
    /// Immediately mark this pod draining in memory (`/readyz` -> `503`) and in PostgreSQL
    /// `nanostore_ingest_nodes` (bounded 2s timeout so PG slowness never blocks shutdown).
    pub async fn begin_drain(&self) {
        self.draining.store(true, Ordering::Release);
        let pool = self.pg_pool.clone();
        let node_id = self.node_id.clone();
        let _ = tokio::time::timeout(Duration::from_secs(2), async move {
            let _ = sqlx::query(
                "UPDATE nanostore_ingest_nodes
                    SET state = 'draining',
                        last_heartbeat_at = NOW()
                  WHERE node_id = $1",
            )
            .bind(&node_id)
            .execute(&pool)
            .await;
        })
        .await;
    }

    /// Stop the sync & heartbeat tasks, wait for final Tier-0 signal & dynamic token usage
    /// flushes to finish (bounded 10s, aborting tasks on timeout so no delayed heartbeat can
    /// overwrite the final state), and mark `state = 'stopped'` (or `'stopped_dirty'` when
    /// `dirty_pending_retries > 0` OR final PG signal flush failed/timed out/aborted) in
    /// `nanostore_ingest_nodes`.
    pub async fn final_flush_and_stop(
        mut self,
        dirty_pending_retries: u64,
    ) -> FinalSignalFlushOutcome {
        self.draining.store(true, Ordering::Release);
        let _ = self.stop_tx.send(true);
        if let Some(mut hb_join) = self.hb_join.take() {
            if tokio::time::timeout(Duration::from_secs(2), &mut hb_join)
                .await
                .is_err()
            {
                hb_join.abort();
            }
        }
        let signal_outcome = if let Some(mut join) = self.join.take() {
            match tokio::time::timeout(Duration::from_secs(10), &mut join).await {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(join_err)) => {
                    tracing::error!(
                        node_id = %self.node_id,
                        error = %join_err,
                        "Control-plane sync task terminated abnormally during final shutdown flush; marking node stopped_dirty"
                    );
                    let (pending_count, latest_seq, _max_evicted, oldest_pending_ms) =
                        scan_pending_tier0_signals_min_ts(&self.tier0_ring, 0);
                    let gap_ok = self
                        .best_effort_insert_shutdown_gap_marker(
                            "shutdown_signal_flush_task_error",
                            oldest_pending_ms.unwrap_or(0),
                            serde_json::json!({
                                "error": join_err.to_string(),
                                "latest_seq": latest_seq,
                                "pending_count": pending_count,
                                "oldest_pending_ms": oldest_pending_ms,
                            }),
                        )
                        .await;
                    FinalSignalFlushOutcome {
                        flushed_all: false,
                        last_durable_seq: 0,
                        pending_count: pending_count.max(1),
                        oldest_pending_ms,
                        gap_marker_persisted: gap_ok,
                        error: Some(format!("control-plane sync task join error: {join_err}")),
                    }
                }
                Err(_) => {
                    tracing::warn!(
                        node_id = %self.node_id,
                        "Control-plane final flush exceeded 10s budget; aborting sync task and marking node stopped_dirty"
                    );
                    join.abort();
                    let (pending_count, latest_seq, _max_evicted, oldest_pending_ms) =
                        scan_pending_tier0_signals_min_ts(&self.tier0_ring, 0);
                    let gap_ok = self
                        .best_effort_insert_shutdown_gap_marker(
                            "shutdown_signal_flush_aborted",
                            oldest_pending_ms.unwrap_or(0),
                            serde_json::json!({
                                "reason": "10s_final_flush_budget_exceeded",
                                "latest_seq": latest_seq,
                                "pending_count": pending_count,
                                "oldest_pending_ms": oldest_pending_ms,
                            }),
                        )
                        .await;
                    FinalSignalFlushOutcome {
                        flushed_all: false,
                        last_durable_seq: 0,
                        pending_count: pending_count.max(1),
                        oldest_pending_ms,
                        gap_marker_persisted: gap_ok,
                        error: Some(
                            "control-plane final flush exceeded 10s budget and was aborted"
                                .to_string(),
                        ),
                    }
                }
            }
        } else {
            FinalSignalFlushOutcome::clean(0)
        };

        let (final_state, total_dirty) =
            resolve_final_node_stop_state(dirty_pending_retries, &signal_outcome);
        if !signal_outcome.flushed_all {
            tracing::error!(
                node_id = %self.node_id,
                final_state,
                dirty_pending_retries,
                unsent_signals = signal_outcome.pending_count,
                last_durable_seq = signal_outcome.last_durable_seq,
                oldest_pending_ms = ?signal_outcome.oldest_pending_ms,
                gap_marker_persisted = signal_outcome.gap_marker_persisted,
                error = ?signal_outcome.error,
                "Final Tier-0 signal flush did not complete cleanly; recording stopped_dirty"
            );
        }
        let dirty_i64 = i64::try_from(total_dirty).unwrap_or(i64::MAX);
        let pool = self.pg_pool.clone();
        let node_id = self.node_id.clone();
        let _ = tokio::time::timeout(Duration::from_secs(3), async move {
            let _ = sqlx::query(
                "UPDATE nanostore_ingest_nodes
                    SET state = $2,
                        dirty_pending_retries = $3,
                        last_heartbeat_at = NOW()
                  WHERE node_id = $1",
            )
            .bind(&node_id)
            .bind(final_state)
            .bind(dirty_i64)
            .execute(&pool)
            .await;
        })
        .await;
        signal_outcome
    }

    async fn best_effort_insert_shutdown_gap_marker(
        &self,
        reason: &str,
        occurred_at_ms: i64,
        details: serde_json::Value,
    ) -> bool {
        let payload = serde_json::json!({
            "kind": "tier0_gap_marker",
            "reason": reason,
            "node_id": self.node_id,
            "boot_id": self.boot_id,
            "occurred_at_ms": occurred_at_ms.max(0),
            "details": details,
        });
        let pool = self.pg_pool.clone();
        let node_id = self.node_id.clone();
        let boot_id = self.boot_id.clone();
        tokio::time::timeout(Duration::from_millis(1500), async move {
            sqlx::query(
                "INSERT INTO nanostore_tier0_signals
                     (node_id, boot_id, ring_seq, is_gap_marker, payload_json)
                 VALUES ($1, $2, 0, TRUE, $3)",
            )
            .bind(&node_id)
            .bind(&boot_id)
            .bind(&payload)
            .execute(&pool)
            .await
            .is_ok()
        })
        .await
        .unwrap_or(false)
    }
}

/// Upsert one ingest replica's liveness lease in `nanostore_ingest_nodes`.
async fn upsert_node_heartbeat(
    pool: &PgPool,
    node_id: &str,
    base_url: &str,
    boot_id: &str,
    draining: &AtomicBool,
    hydrated: &AtomicBool,
    pause_gate: &IngestPauseGate,
    control_version: &AtomicI64,
) -> Result<()> {
    let state = if draining.load(Ordering::Acquire) {
        "draining"
    } else if hydrated.load(Ordering::Acquire) {
        "ready"
    } else {
        "starting"
    };
    let paused = pause_gate.is_paused();
    let ver = control_version.load(Ordering::Acquire);
    let res = sqlx::query(
        "INSERT INTO nanostore_ingest_nodes
             (node_id, base_url, boot_id, state, paused, control_version, dirty_pending_retries, headroom_json, started_at, last_heartbeat_at)
         VALUES ($1, $2, $3, $4, $5, $6, 0, jsonb_build_object('baselines_engine_version', '2.7.4', 'baselines_engine_boot_id', $3), NOW(), NOW())
         ON CONFLICT (node_id) DO UPDATE
            SET base_url = EXCLUDED.base_url,
                started_at = CASE
                    WHEN nanostore_ingest_nodes.boot_id IS DISTINCT FROM EXCLUDED.boot_id THEN NOW()
                    ELSE nanostore_ingest_nodes.started_at
                END,
                boot_id = EXCLUDED.boot_id,
                state = EXCLUDED.state,
                paused = EXCLUDED.paused,
                control_version = EXCLUDED.control_version,
                dirty_pending_retries = 0,
                headroom_json = COALESCE(nanostore_ingest_nodes.headroom_json, '{}'::jsonb) || jsonb_build_object('baselines_engine_version', '2.7.4', 'baselines_engine_boot_id', EXCLUDED.boot_id),
                last_heartbeat_at = NOW()",
    )
    .bind(node_id)
    .bind(base_url)
    .bind(boot_id)
    .bind(state)
    .bind(paused)
    .bind(ver)
    .execute(pool)
    .await;
    match res {
        Ok(_) => Ok(()),
        Err(err) if is_undefined_table(&err) => Ok(()),
        Err(err) => Err(err).context("upsert nanostore_ingest_nodes heartbeat"),
    }
}

/// Stateful Multi-VM control-plane sync loop running on every `--role ingest` pod.
pub struct IngestControlPlaneSyncer {
    cfg: IngestControlPlaneSyncConfig,
    domain_versions: HashMap<String, i64>,
    pg_forged_parsers: HashMap<(String, String), (i64, String, String)>,
    forged_parsers_fp: Option<(i64, i64, Option<DateTime<Utc>>)>,
    forged_parsers_reconciled_once: bool,
    last_tier0_signal_seq: u64,
    last_tier0_dropped_total: u64,
    last_tier0_throttled: bool,
    last_successful_tier0_flush_ms: i64,
    last_throttle_marker_at: Option<Instant>,
    last_backlog_check_at: Option<Instant>,
    backlog_capped: bool,
    backlog_cap_marker_emitted: bool,
    boot_gap_emitted: bool,
    last_ca_gen: Option<i64>,
    saw_pg_dynamic_tokens_snapshot: bool,
    shared_control_version: Arc<AtomicI64>,
}

impl IngestControlPlaneSyncer {
    /// From here on the OTel store expires nothing until the retention policy was read once: the
    /// configured value may be shorter than what an admin set while this node was down (NAN-6368).
    pub fn new(cfg: IngestControlPlaneSyncConfig) -> Self {
        if let Some(otel) = &cfg.otel_store {
            otel.set_retention_days(0);
            tracing::info!(
                node_id = %cfg.node_id,
                "OTel data is not expired until the retention policy has been read from PostgreSQL"
            );
        }
        Self {
            cfg,
            domain_versions: HashMap::new(),
            pg_forged_parsers: HashMap::new(),
            forged_parsers_fp: None,
            forged_parsers_reconciled_once: false,
            last_tier0_signal_seq: 0,
            last_tier0_dropped_total: 0,
            last_tier0_throttled: false,
            last_successful_tier0_flush_ms: 0,
            last_throttle_marker_at: None,
            last_backlog_check_at: None,
            backlog_capped: false,
            backlog_cap_marker_emitted: false,
            boot_gap_emitted: false,
            last_ca_gen: None,
            saw_pg_dynamic_tokens_snapshot: false,
            shared_control_version: Arc::new(AtomicI64::new(0)),
        }
    }

    /// Spawn the background hydration, `LISTEN/NOTIFY` + poll sync, independent heartbeat task,
    /// Tier-0 signal forwarder, token usage delta flusher, and live GDPR ack loop.
    pub fn spawn(mut self) -> IngestControlPlaneSyncHandle {
        let node_id = self.cfg.node_id.clone();
        let boot_id = self.cfg.boot_id.clone();
        let pg_pool = self.cfg.pg_pool.clone();
        let tier0_ring = Arc::clone(&self.cfg.tier0_ring);
        let draining = Arc::clone(&self.cfg.draining);
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

        // Track last successful heartbeat so if a transient PG partition causes our 35s lease to
        // lapse, we catch up and locally scrub any GDPR jobs that completed while disconnected.
        let last_hb_ok_ms = Arc::new(AtomicI64::new(Utc::now().timestamp_millis()));
        let reconcile_done_gdpr_since_ms = Arc::new(AtomicI64::new(0));

        // Dedicated independent heartbeat task so slow hydration, GDPR flushes, or signal bursts
        // can NEVER starve the 35s `nanostore_ingest_nodes` lease!
        let hb_pool = self.cfg.pg_pool.clone();
        let hb_node_id = self.cfg.node_id.clone();
        let hb_base_url = self.cfg.base_url.clone();
        let hb_boot_id = self.cfg.boot_id.clone();
        let hb_draining = Arc::clone(&self.cfg.draining);
        let hb_hydrated = Arc::clone(&self.cfg.control_plane_hydrated);
        let hb_pause_gate = Arc::clone(&self.cfg.pause_gate);
        let hb_ver = Arc::clone(&self.shared_control_version);
        let hb_last_ok = Arc::clone(&last_hb_ok_ms);
        let hb_reconcile_gdpr = Arc::clone(&reconcile_done_gdpr_since_ms);
        let mut hb_stop_rx = stop_rx.clone();
        let hb_join = tokio::spawn(async move {
            let mut hb_tick = tokio::time::interval(HEARTBEAT_INTERVAL);
            hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    changed = hb_stop_rx.changed() => {
                        if changed.is_err() || *hb_stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = hb_tick.tick() => {
                        match upsert_node_heartbeat(
                            &hb_pool,
                            &hb_node_id,
                            &hb_base_url,
                            &hb_boot_id,
                            &hb_draining,
                            &hb_hydrated,
                            &hb_pause_gate,
                            &hb_ver,
                        ).await {
                            Ok(()) => {
                                let now_ms = Utc::now().timestamp_millis();
                                let prev_ms = hb_last_ok.swap(now_ms, Ordering::AcqRel);
                                if prev_ms > 0
                                    && now_ms.saturating_sub(prev_ms)
                                        >= LEASE_LAPSE_GDPR_RECONCILE_THRESHOLD_MS
                                {
                                    let since = prev_ms.saturating_sub(60_000).max(1);
                                    let _ = hb_reconcile_gdpr.compare_exchange(
                                        0,
                                        since,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    );
                                    tracing::warn!(
                                        node_id = %hb_node_id,
                                        gap_ms = now_ms.saturating_sub(prev_ms),
                                        "Ingest heartbeat recovered after lease lapse; scheduling done-GDPR catch-up scrub"
                                    );
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    node_id = %hb_node_id,
                                    error = %err,
                                    "Ingest node heartbeat upsert failed"
                                );
                            }
                        }
                    }
                }
            }
        });

        let sync_reconcile_gdpr = Arc::clone(&reconcile_done_gdpr_since_ms);
        let join = tokio::spawn(async move {
            // 1. Emit boot gap marker (best-effort) so NanoSignalProcessor catches restart gaps.
            self.emit_boot_gap_marker_once().await;

            // 2. Boot hydration loop: block `/readyz` AND data-ingest admission (P1-27) until
            //    the first complete PG control snapshot (including persisted ingestion pause) is
            //    installed cleanly.
            loop {
                if *stop_rx.borrow() {
                    return self
                        .drain_final_tier0_signals(FINAL_SIGNAL_FLUSH_BUDGET)
                        .await;
                }
                match self.hydrate_once().await {
                    Ok(ver) => {
                        self.shared_control_version.store(ver, Ordering::Release);
                        // Open startup admission gate ONLY AFTER `hydrate_once()` installed
                        // `system_settings.ingestion_paused` (zero window for paused bypass).
                        self.cfg.pause_gate.mark_startup_hydrated();
                        self.cfg
                            .control_plane_hydrated
                            .store(true, Ordering::Release);
                        let _ = self.heartbeat_once().await;
                        tracing::info!(
                            node_id = %self.cfg.node_id,
                            control_version = ver,
                            "Multi-VM ingest control-plane boot hydration succeeded; /readyz and startup admission unblocked"
                        );
                        break;
                    }
                    Err(err) => {
                        tracing::warn!(
                            node_id = %self.cfg.node_id,
                            error = %err,
                            "Multi-VM ingest control-plane boot hydration failed; keeping /readyz 503 and startup admission closed"
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(HYDRATION_RETRY_INTERVAL) => {}
                            changed = stop_rx.changed() => {
                                if changed.is_err() || *stop_rx.borrow() {
                                    return self
                                        .drain_final_tier0_signals(FINAL_SIGNAL_FLUSH_BUDGET)
                                        .await;
                                }
                            }
                        }
                    }
                }
            }

            // 3. Dedicated 1-connection pool for PgListener (NAN-5957) so LISTEN never steals a
            //    slot from PgSegmentCatalog's connection pool! Short 2s acquire_timeout ensures
            //    a black-holed socket's drop `UNLISTEN *` cannot stall the poll arm for 30s.
            let listener_pool = PgPoolOptions::new()
                .max_connections(1)
                .min_connections(0)
                .acquire_timeout(Duration::from_secs(2))
                .idle_timeout(None)
                .max_lifetime(None)
                .connect_lazy_with((*self.cfg.pg_pool.connect_options()).clone());
            let mut listener = self.connect_listener(&listener_pool).await;

            let mut poll_tick = tokio::time::interval(POLL_FALLBACK_INTERVAL);
            poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut keepalive_tick = tokio::time::interval_at(
                tokio::time::Instant::now() + LISTENER_KEEPALIVE_INTERVAL,
                LISTENER_KEEPALIVE_INTERVAL,
            );
            keepalive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut sig_tick = tokio::time::interval(SIGNAL_FLUSH_INTERVAL);
            sig_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut usage_tick = tokio::time::interval(TOKEN_USAGE_FLUSH_INTERVAL);
            usage_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                let notified_payload: Option<String> = tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = Self::recv_notification(&mut listener) => {
                        match res {
                            Ok(payload) => Some(payload),
                            Err(err) => {
                                tracing::warn!(
                                    node_id = %self.cfg.node_id,
                                    error = %err,
                                    "PG LISTEN connection dropped; falling back to 5s poll until reconnect"
                                );
                                listener = None;
                                None
                            }
                        }
                    }
                    _ = keepalive_tick.tick() => {
                        if let Some(ref mut l) = listener {
                            // Ping directly on the PgListener's own held connection (not
                            // `&listener_pool`, which has max_connections=1 held by `l` and would
                            // starve!). `PgListener` implements `Executor` and buffers any
                            // notifications arriving mid-query.
                            let ok = tokio::time::timeout(
                                LISTENER_KEEPALIVE_TIMEOUT,
                                sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&mut *l),
                            )
                            .await
                            .is_ok_and(|r| r.is_ok());
                            if !ok {
                                tracing::warn!(
                                    node_id = %self.cfg.node_id,
                                    "PG LISTEN keepalive failed; reconnecting listener"
                                );
                                listener = None;
                            }
                        }
                        None
                    }
                    _ = poll_tick.tick() => {
                        if listener.is_none() {
                            listener = self.connect_listener(&listener_pool).await;
                        }
                        match self.hydrate_once().await {
                            Ok(ver) => self.shared_control_version.store(ver, Ordering::Release),
                            Err(err) => {
                                tracing::warn!(
                                    node_id = %self.cfg.node_id,
                                    error = %err,
                                    "Periodic ingest control-plane poll failed"
                                );
                            }
                        }
                        let lapse_since = sync_reconcile_gdpr.load(Ordering::Acquire);
                        if lapse_since > 0 {
                            match self.scrub_done_gdpr_jobs_since(lapse_since).await {
                                Ok(processed) if processed < 50 => {
                                    let _ = sync_reconcile_gdpr.compare_exchange(
                                        lapse_since,
                                        0,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    );
                                }
                                Ok(_) => {
                                    // More than 50 done jobs completed during the lease lapse;
                                    // leave the flag set so the next poll drains the remainder.
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        node_id = %self.cfg.node_id,
                                        error = %err,
                                        "Done-GDPR lease-lapse catch-up scrub failed; retrying next poll"
                                    );
                                }
                            }
                        }
                        if let Err(err) = self.ack_pending_gdpr_jobs_once().await {
                            tracing::warn!(
                                node_id = %self.cfg.node_id,
                                error = %err,
                                "Periodic ingest GDPR ack check failed"
                            );
                        }
                        None
                    }
                    _ = sig_tick.tick() => {
                        if !self.boot_gap_emitted {
                            self.emit_boot_gap_marker_once().await;
                        }
                        if let Err(err) = self.flush_tier0_signals_once().await {
                            tracing::warn!(
                                node_id = %self.cfg.node_id,
                                error = %err,
                                "Tier-0 signal PG batch flush failed; holding ring cursor for retry"
                            );
                        }
                        None
                    }
                    _ = usage_tick.tick() => {
                        if let Err(err) = self.flush_token_usage_deltas_once().await {
                            tracing::warn!(
                                node_id = %self.cfg.node_id,
                                error = %err,
                                "Dynamic ingest token usage delta PG flush failed; deltas preserved"
                            );
                        }
                        None
                    }
                };

                if let Some(first_payload) = notified_payload {
                    // Coalesce burst notifications over 50ms into a deduplicated set of domains.
                    let mut domains: HashSet<String> = HashSet::new();
                    domains.insert(
                        first_payload
                            .split(':')
                            .next()
                            .unwrap_or(&first_payload)
                            .trim()
                            .to_string(),
                    );
                    if let Some(ref mut l) = listener {
                        let deadline = Instant::now() + NOTIFY_COALESCE_WINDOW;
                        loop {
                            let rem = deadline.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                break;
                            }
                            match tokio::time::timeout(rem, l.try_recv()).await {
                                Ok(Ok(Some(n))) => {
                                    let p = n.payload();
                                    domains.insert(
                                        p.split(':').next().unwrap_or(p).trim().to_string(),
                                    );
                                }
                                Ok(Ok(None)) | Err(_) => break,
                                Ok(Err(_)) => {
                                    listener = None;
                                    break;
                                }
                            }
                        }
                    }

                    for domain in domains {
                        tracing::debug!(
                            node_id = %self.cfg.node_id,
                            domain = %domain,
                            "Handling PG nanostore_control_plane notification"
                        );
                        if let Err(err) = self.hydrate_domain(&domain).await {
                            tracing::warn!(
                                node_id = %self.cfg.node_id,
                                domain = %domain,
                                error = %err,
                                "Notification-triggered control-plane sync failed"
                            );
                        }
                    }
                    self.shared_control_version
                        .store(self.aggregate_control_version(), Ordering::Release);
                }
            }

            // 4. Final shutdown flush: drain every last Tier-0 signal (up to 16,384 ring capacity,
            //    bounded by FINAL_SIGNAL_FLUSH_BUDGET) & dynamic token usage delta, returning a
            //    structured outcome so failed/timed-out signal flushes NEVER record clean `stopped`.
            let final_signal_outcome = self
                .drain_final_tier0_signals(FINAL_SIGNAL_FLUSH_BUDGET)
                .await;
            if let Err(err) = self.flush_token_usage_deltas_once().await {
                tracing::warn!(
                    node_id = %self.cfg.node_id,
                    error = %err,
                    "Final shutdown dynamic token usage flush failed"
                );
            }
            // Drop `PgListener` BEFORE closing `listener_pool` so its held connection is released
            // instead of deadlocking `Pool::close()` until the shutdown timeout fires!
            drop(listener);
            let _ = tokio::time::timeout(Duration::from_secs(2), listener_pool.close()).await;
            final_signal_outcome
        });

        IngestControlPlaneSyncHandle {
            node_id,
            boot_id,
            pg_pool,
            tier0_ring,
            draining,
            stop_tx,
            join: Some(join),
            hb_join: Some(hb_join),
        }
    }

    /// Inspect ALL Tier-0 signals remaining past `self.last_tier0_signal_seq` without advancing
    /// the durable cursor. Returns `(pending_count, min_outstanding_ts_ms)` computed across EVERY
    /// remaining unsent signal in the ring so out-of-order event timestamps never truncate the
    /// dirty-stop catch-up recovery window (`P2-04`).
    fn inspect_pending_tier0_signals(&self) -> (u64, Option<i64>) {
        let (pending_count, _latest_seq, max_evicted_seq, mut oldest_pending_ms) =
            scan_pending_tier0_signals_min_ts(&self.cfg.tier0_ring, self.last_tier0_signal_seq);
        if max_evicted_seq > self.last_tier0_signal_seq && self.last_successful_tier0_flush_ms > 0 {
            oldest_pending_ms = Some(oldest_pending_ms.map_or(
                self.last_successful_tier0_flush_ms,
                |m| m.min(self.last_successful_tier0_flush_ms),
            ));
        }
        if oldest_pending_ms.is_none()
            && pending_count > 0
            && self.last_successful_tier0_flush_ms > 0
        {
            oldest_pending_ms = Some(self.last_successful_tier0_flush_ms);
        }
        (pending_count, oldest_pending_ms)
    }

    /// Drain all remaining Tier-0 signals within `budget`, returning a structured
    /// [`FinalSignalFlushOutcome`]. On PG error or budget expiry with unsent signals remaining,
    /// best-effort persists a catch-up gap marker and reports `flushed_all = false` so shutdown
    /// marks the node `stopped_dirty` instead of clean `stopped` (P2-04).
    pub async fn drain_final_tier0_signals(&mut self, budget: Duration) -> FinalSignalFlushOutcome {
        let flush_start = Instant::now();
        let mut last_err: Option<String> = None;

        loop {
            let remaining = budget.saturating_sub(flush_start.elapsed());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.flush_tier0_signals_once()).await {
                Ok(Ok(0)) => {
                    let (pending_count, _) = self.inspect_pending_tier0_signals();
                    if pending_count == 0 && !self.backlog_capped {
                        return FinalSignalFlushOutcome::clean(self.last_tier0_signal_seq);
                    }
                    if self.backlog_capped {
                        last_err = Some(
                            "nanostore_tier0_signals queue backlog cap active during final shutdown flush"
                                .to_string(),
                        );
                    }
                    break;
                }
                Ok(Ok(_)) => continue,
                Ok(Err(err)) => {
                    tracing::warn!(
                        node_id = %self.cfg.node_id,
                        error = %err,
                        "Final shutdown Tier-0 signal flush failed"
                    );
                    last_err = Some(format!("{err:#}"));
                    break;
                }
                Err(_) => {
                    tracing::warn!(
                        node_id = %self.cfg.node_id,
                        budget_ms = budget.as_millis() as u64,
                        "Final shutdown Tier-0 signal flush timed out"
                    );
                    last_err = Some(format!(
                        "final Tier-0 signal flush timed out after {}ms",
                        budget.as_millis()
                    ));
                    break;
                }
            }
        }

        let (pending_count, oldest_pending_ms) = self.inspect_pending_tier0_signals();
        if pending_count == 0 && last_err.is_none() && !self.backlog_capped {
            return FinalSignalFlushOutcome::clean(self.last_tier0_signal_seq);
        }

        let occurred_at_ms = oldest_pending_ms
            .unwrap_or(self.last_successful_tier0_flush_ms)
            .max(0);
        let detail_err = last_err.unwrap_or_else(|| {
            format!(
                "final Tier-0 signal flush ended with {pending_count} unsent signal(s) past seq {}",
                self.last_tier0_signal_seq
            )
        });
        let gap_marker_persisted = tokio::time::timeout(
            Duration::from_secs(2),
            self.insert_gap_marker(
                "shutdown_signal_flush_incomplete",
                occurred_at_ms,
                serde_json::json!({
                    "last_durable_seq": self.last_tier0_signal_seq,
                    "pending_count": pending_count,
                    "oldest_pending_ms": oldest_pending_ms,
                    "backlog_capped": self.backlog_capped,
                    "error": detail_err,
                }),
            ),
        )
        .await
        .is_ok_and(|res| res.is_ok());

        FinalSignalFlushOutcome {
            flushed_all: false,
            last_durable_seq: self.last_tier0_signal_seq,
            pending_count,
            oldest_pending_ms,
            gap_marker_persisted,
            error: Some(detail_err),
        }
    }

    async fn connect_listener(&self, listener_pool: &PgPool) -> Option<PgListener> {
        match PgListener::connect_with(listener_pool).await {
            Ok(mut listener) => {
                if let Err(err) = listener.listen(CONTROL_PLANE_NOTIFY_CHANNEL).await {
                    tracing::warn!(
                        node_id = %self.cfg.node_id,
                        error = %err,
                        "Failed LISTEN nanostore_control_plane; relying on 5s poll"
                    );
                    None
                } else {
                    Some(listener)
                }
            }
            Err(err) => {
                tracing::warn!(
                    node_id = %self.cfg.node_id,
                    error = %err,
                    "Failed connecting PgListener for nanostore_control_plane; relying on 5s poll"
                );
                None
            }
        }
    }

    async fn recv_notification(
        listener: &mut Option<PgListener>,
    ) -> std::result::Result<String, sqlx::Error> {
        match listener {
            Some(l) => l.recv().await.map(|n| n.payload().to_string()),
            None => std::future::pending().await,
        }
    }

    fn aggregate_control_version(&self) -> i64 {
        self.domain_versions.values().copied().sum()
    }

    async fn hydrate_domain(&mut self, domain: &str) -> Result<()> {
        match domain {
            "gdpr" => {
                let _ = self.ack_pending_gdpr_jobs_once().await?;
                Ok(())
            }
            "dynamic_tokens"
            | "tier0_rules"
            | "pipelines"
            | "forge_profiles"
            | "baseline_definitions" => self.hydrate_control_state_domains().await,
            "pause" => self.hydrate_pause_gate().await,
            "timezones" => self.hydrate_source_timezones().await,
            "forged_parsers" => self.hydrate_forged_parsers().await,
            "vector_mtls" => self.hydrate_vector_mtls().await,
            "retention" => self.hydrate_retention_policy().await,
            _ => {
                let _ = self.hydrate_once().await?;
                Ok(())
            }
        }
    }

    /// Execute one full idempotent hydration pass across `nanostore_control_state` and
    /// authoritative PostgreSQL control tables. Runs EVERY domain so a transient error in one
    /// domain never skips polling remaining domains (e.g. mTLS or retention), returning the first
    /// error encountered afterward so `/readyz` stays fail-closed during boot hydration.
    pub async fn hydrate_once(&mut self) -> Result<i64> {
        let mut first_err: Option<anyhow::Error> = None;
        let mut capture = |res: Result<()>| {
            if let Err(err) = res {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        };
        capture(self.hydrate_control_state_domains().await);
        capture(self.hydrate_pause_gate().await);
        capture(self.hydrate_source_timezones().await);
        capture(self.hydrate_forged_parsers().await);
        capture(self.hydrate_vector_mtls().await);
        capture(self.hydrate_retention_policy().await);
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(self.aggregate_control_version())
    }

    async fn hydrate_control_state_domains(&mut self) -> Result<()> {
        let rows = match sqlx::query(
            "SELECT domain, version, payload_json
               FROM nanostore_control_state
              ORDER BY domain ASC",
        )
        .fetch_all(&self.cfg.pg_pool)
        .await
        {
            Ok(r) => r,
            Err(err) if is_undefined_table(&err) => {
                // N-1 rolling upgrade before migration 424: continuously hydrate direct tokens.
                self.hydrate_named_tokens_direct_fallback().await?;
                return Ok(());
            }
            Err(err) => return Err(err).context("read nanostore_control_state"),
        };

        let mut saw_dynamic_tokens = false;
        for row in rows {
            let domain: String = row.try_get("domain")?;
            let version: i64 = row.try_get("version")?;
            let payload_json: serde_json::Value = row.try_get("payload_json")?;
            if domain == "dynamic_tokens" {
                saw_dynamic_tokens = true;
            }
            if self.domain_versions.get(&domain).copied() == Some(version) {
                continue;
            }

            match domain.as_str() {
                "dynamic_tokens" => {
                    let parsed: ControlStateTokensPayload = serde_json::from_value(payload_json)
                        .context("decode nanostore_control_state.dynamic_tokens")?;
                    self.cfg
                        .dynamic_tokens
                        .replace_tokens(parsed.tokens)
                        .map_err(|e| anyhow::anyhow!("apply dynamic_tokens from PG: {e}"))?;
                    self.saw_pg_dynamic_tokens_snapshot = true;
                }
                "tier0_rules" => {
                    let parsed: ControlStateTier0Payload = serde_json::from_value(payload_json)
                        .context("decode nanostore_control_state.tier0_rules")?;
                    let engine = Arc::clone(&self.cfg.tier0_engine);
                    let rules = parsed.rules;
                    tokio::task::spawn_blocking(move || engine.hot_swap_rules(rules))
                        .await
                        .context("join tier0 hot_swap worker")?
                        .context("apply tier0_rules from PG")?;
                }
                "baseline_definitions" => {
                    // P1-21: Isolate `baseline_definitions` hydration completely so a corrupt or
                    // future-schema snapshot NEVER blocks `dynamic_tokens`, `tier0_rules`,
                    // `pipelines`, or `forge_profiles`! Uses lenient per-definition compilation
                    // (skipping individual invalid/future definitions with `tracing::warn!`) and
                    // catches any top-level error without advancing `domain_versions`.
                    if let Some(ledger) = self.cfg.flusher.behavior_ledger() {
                        let cs_dir = self
                            .cfg
                            .auto_parsers_dir
                            .as_ref()
                            .and_then(|p| p.parent())
                            .map(crate::ingest::server::control_state_dir_for_data_dir);
                        let hydrate_res = tokio::task::spawn_blocking(move || -> Result<()> {
                            let (compiled, report) =
                                crate::storage::behavior_definitions::CompiledBaselineDefinitions::compile_lenient_from_json_value(
                                    payload_json,
                                )
                                .map_err(|e| {
                                    anyhow::anyhow!(
                                        "decode nanostore_control_state.baseline_definitions: {e}"
                                    )
                                })?;
                            let report =
                                ledger.replace_baseline_definitions_compiled(compiled, report);
                            if !report.rejected_definitions.is_empty() {
                                tracing::warn!(
                                    revision = report.revision,
                                    active_definitions = report.active_definitions,
                                    rejected_count = report.rejected_definitions.len(),
                                    "Hydrated baseline_definitions from PG with skipped invalid/future definitions"
                                );
                            }
                            if !report.stale_ignored {
                                if let Some(ref dir) = cs_dir {
                                    if let Err(err) =
                                        crate::ingest::server::persist_baseline_definitions_atomic(
                                            dir,
                                            &ledger.current_baseline_definitions_payload(),
                                        )
                                    {
                                        tracing::warn!(
                                            dir = %dir.display(),
                                            revision = report.revision,
                                            error = %err,
                                            "Failed persisting baseline_definitions from PG control state"
                                        );
                                    }
                                }
                            }
                            Ok(())
                        })
                        .await
                        .map_err(|e| anyhow::anyhow!("join baseline_definitions hydration worker: {e}"))
                        .and_then(|r| r);
                        if let Err(err) = hydrate_res {
                            tracing::error!(
                                version,
                                error = %err,
                                "Failed hydrating baseline_definitions from PG control state; preserving previous definitions, not advancing version, and continuing remaining control-plane domains"
                            );
                            continue;
                        }
                    } else {
                        tracing::debug!(
                            version,
                            "Skipping baseline_definitions PG hydration: no BehaviorLedgerHandle attached to flusher (will retry once attached)"
                        );
                        continue;
                    }
                }
                "pipelines" => {
                    let parsed: ControlStatePipelinesPayload = serde_json::from_value(payload_json)
                        .context("decode nanostore_control_state.pipelines")?;
                    let registry = Arc::clone(&self.cfg.registry);
                    let pipeline_control = Arc::clone(&self.cfg.pipeline_control);
                    let auto_dir = self.cfg.auto_parsers_dir.clone();
                    ocsf_forge::vrl_sandbox::run_job(move || -> Result<()> {
                        pipeline_control.apply_snapshot(&registry, auto_dir.as_deref(), parsed.pipelines)
                    })
                    .await
                    .context("join pipeline hydration worker")??;
                }
                "forge_profiles" => {
                    let parsed: ControlStateForgeProfilesPayload =
                        serde_json::from_value(payload_json)
                            .context("decode nanostore_control_state.forge_profiles")?;
                    let dir = std::env::var(ocsf_forge::profiles::ENV_FORGE_PROFILES_DIR)
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from)
                        .or_else(|| {
                            self.cfg
                                .auto_parsers_dir
                                .as_ref()
                                .and_then(|p| p.parent().map(|par| par.join("forge-profiles")))
                        });
                    let remote_specs = parsed.remote_profiles;
                    let source_url = parsed.source_url;
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        // Always persist atomically — even when `remote_specs` is empty — so a
                        // retained PVC's stale `remote/bundle.json` is cleared before reload!
                        if let Some(ref base_dir) = dir {
                            let rev = format!("pg-sync-v{version}");
                            ocsf_forge::profiles::persist_remote_profiles_atomic(
                                base_dir,
                                &remote_specs,
                                &rev,
                            )
                            .context("persist forge remote profiles from PG control state")?;
                        }
                        ocsf_forge::profiles::reload_global_profiles(
                            dir.as_deref(),
                            remote_specs,
                            source_url,
                        )
                        .context("reload forge global profiles from PG control state")?;
                        Ok(())
                    })
                    .await
                    .context("join forge_profiles hydration worker")??;
                }
                _ => {}
            }
            self.domain_versions.insert(domain, version);
        }

        // Until API populates `nanostore_control_state.dynamic_tokens`, keep refreshing direct
        // named tokens on every poll tick so token creations and revocations converge cleanly.
        if !saw_dynamic_tokens && !self.saw_pg_dynamic_tokens_snapshot {
            self.hydrate_named_tokens_direct_fallback().await?;
        }
        Ok(())
    }

    /// Cold-start fallback when `nanostore-ingest` starts before `nanosiem-api` has populated
    /// `nanostore_control_state.dynamic_tokens`: mirrors `IngestTokenRepository::active_entries()`
    /// (INNER JOIN `log_sources`, push-capable + routable sources only, clears stale PVC tokens
    /// when empty) so deleted-source or revoked tokens can never be accepted.
    async fn hydrate_named_tokens_direct_fallback(&self) -> Result<()> {
        let rows = match sqlx::query(
            "SELECT t.id::text AS id,
                    t.token_sha256,
                    t.ingest_mode,
                    t.skip_enrichment,
                    t.skip_pipelines,
                    ls.name AS source_name,
                    ls.source_type AS source_transport,
                    ls.match_values AS source_match_values
               FROM ingest_tokens t
               INNER JOIN log_sources ls ON ls.id = t.source_id
              WHERE t.revoked_at IS NULL
                AND (ls.enabled OR NOT (ls.deployed OR ls.deployed_at IS NOT NULL OR ls.first_deployed_at IS NOT NULL OR EXISTS (
                         SELECT 1 FROM log_source_deployments d
                         WHERE d.log_source_id = ls.id
                           AND d.action IN ('deploy', 'undeploy')
                           AND d.status = 'success'
                    )))
              ORDER BY t.id ASC",
        )
        .fetch_all(&self.cfg.pg_pool)
        .await
        {
            Ok(r) => r,
            Err(err) if is_undefined_table(&err) || is_undefined_column(&err) => return Ok(()),
            Err(err) => return Err(err).context("fallback read ingest_tokens"),
        };

        let default_tenant = std::env::var("NANO_ENCLAVE_ID")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("NANO_TENANT_ID")
                    .ok()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                std::env::var("NANO_DEFAULT_TENANT_ID")
                    .ok()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "default".to_string());
        let mut tokens = Vec::with_capacity(rows.len());
        for row in rows {
            let id: String = row.try_get("id")?;
            let token_hash: String = row.try_get("token_sha256")?;
            let mode_str: Option<String> = row.try_get("ingest_mode").ok().flatten();
            let skip_enrichment: Option<bool> = row.try_get("skip_enrichment").ok().flatten();
            let skip_pipelines: Option<bool> = row.try_get("skip_pipelines").ok().flatten();
            let source_name: String = row.try_get("source_name")?;
            let source_transport: String = row.try_get("source_transport")?;
            if !is_push_capable_transport(&source_transport) {
                continue;
            }
            let match_values: Option<Vec<String>> =
                row.try_get("source_match_values").ok().flatten();
            let route = match_values
                .as_deref()
                .and_then(|vals| vals.iter().find(|v| !v.trim().is_empty()))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| source_name.trim().to_string());
            if !routable_token_source(&route) {
                continue;
            }
            let ingest_mode = IngestMode::from_wire(mode_str.as_deref());
            tokens.push(DynamicIngestToken {
                id,
                token_hash,
                source_type: Some(route),
                tenant_id: Some(default_tenant.clone()),
                enabled: true,
                ingest_mode,
                skip_enrichment,
                skip_pipelines,
            });
        }
        // Always apply — even when `tokens` is empty — so revoked tokens preloaded from a dormant
        // retained PVC's `dynamic_tokens.json` are immediately cleared before `/readyz` unblocks!
        self.cfg
            .dynamic_tokens
            .replace_tokens(tokens)
            .map_err(|e| anyhow::anyhow!("direct fallback apply ingest_tokens failed: {e}"))?;
        Ok(())
    }

    async fn hydrate_pause_gate(&self) -> Result<()> {
        let row = match sqlx::query(
            "SELECT ingestion_paused, ingestion_pause_reason
               FROM system_settings
              WHERE id = 'default'",
        )
        .fetch_optional(&self.cfg.pg_pool)
        .await
        {
            Ok(r) => r,
            Err(err) if is_undefined_table(&err) || is_undefined_column(&err) => return Ok(()),
            Err(err) => return Err(err).context("read system_settings.ingestion_paused"),
        };
        if let Some(row) = row {
            let paused: bool = row
                .try_get("ingestion_paused")
                .context("decode system_settings.ingestion_paused")?;
            let reason: Option<String> = row.try_get("ingestion_pause_reason").ok().flatten();
            self.cfg.pause_gate.set_paused(paused, reason);
        }
        Ok(())
    }

    async fn hydrate_source_timezones(&self) -> Result<()> {
        let rows: Vec<(String, String)> = match sqlx::query_as(
            "SELECT COALESCE(source_type, ''), COALESCE(timezone, '')
               FROM log_sources
              WHERE enabled = TRUE",
        )
        .fetch_all(&self.cfg.pg_pool)
        .await
        {
            Ok(r) => r,
            Err(err) if is_undefined_table(&err) || is_undefined_column(&err) => return Ok(()),
            Err(err) => return Err(err).context("read log_sources timezones"),
        };
        let tz_map = build_source_timezone_map(&rows);
        if let Err(bad) = self.cfg.registry.set_source_timezones(&tz_map) {
            tracing::warn!(
                rejected = ?bad,
                "Some log_sources timezones from PostgreSQL were unrecognized and skipped"
            );
        }
        Ok(())
    }

    async fn hydrate_forged_parsers(&mut self) -> Result<()> {
        // Lightweight fingerprint check so 5s idle polls do not re-transfer every `yaml_body`.
        // Includes `SUM(current_revision)` so `revert_to_revision` (which restores an older
        // `updated_at` while another parser may have a newer timestamp) always invalidates the fp.
        let fp_row = match sqlx::query(
            "SELECT COUNT(*)::BIGINT AS cnt,
                    COALESCE(SUM(current_revision), 0)::BIGINT AS rev_sum,
                    MAX(updated_at) AS max_updated
               FROM forged_parsers
              WHERE status IN ('active', 'disabled')",
        )
        .fetch_one(&self.cfg.pg_pool)
        .await
        {
            Ok(r) => r,
            Err(err) if is_undefined_table(&err) || is_undefined_column(&err) => return Ok(()),
            Err(err) => return Err(err).context("fingerprint forged_parsers in PostgreSQL"),
        };
        let cnt: i64 = fp_row.try_get("cnt")?;
        let rev_sum: i64 = fp_row.try_get("rev_sum")?;
        let max_updated: Option<DateTime<Utc>> = fp_row.try_get("max_updated")?;
        let fp = (cnt, rev_sum, max_updated);
        if self.forged_parsers_reconciled_once && self.forged_parsers_fp == Some(fp) {
            return Ok(());
        }

        let rows_with_v438 = sqlx::query(
            "SELECT tenant_id, name, canonical_name, current_revision, status, yaml_body,
                    fingerprint, fingerprints, source_hint,
                    COALESCE(is_builtin_override, FALSE) AS is_builtin_override,
                    COALESCE(allow_raw_vrl, FALSE) AS allow_raw_vrl
               FROM forged_parsers
              WHERE status IN ('active', 'disabled')
              ORDER BY tenant_id ASC, name ASC",
        )
        .fetch_all(&self.cfg.pg_pool)
        .await;

        let (rows, has_ext_cols, has_allow_raw_col) = match rows_with_v438 {
            Ok(r) => (r, true, true),
            Err(err) if is_undefined_column(&err) => {
                // N-1 rolling-upgrade tolerance before migration 438 adds `allow_raw_vrl`
                // (or before migration 426 adds `canonical_name` and `fingerprints`).
                match sqlx::query(
                    "SELECT tenant_id, name, canonical_name, current_revision, status, yaml_body,
                            fingerprint, fingerprints, source_hint,
                            COALESCE(is_builtin_override, FALSE) AS is_builtin_override
                       FROM forged_parsers
                      WHERE status IN ('active', 'disabled')
                      ORDER BY tenant_id ASC, name ASC",
                )
                .fetch_all(&self.cfg.pg_pool)
                .await
                {
                    Ok(r) => (r, true, false),
                    Err(err_v426) if is_undefined_column(&err_v426) => {
                        match sqlx::query(
                            "SELECT tenant_id, name, current_revision, status, yaml_body, fingerprint,
                                    source_hint, COALESCE(is_builtin_override, FALSE) AS is_builtin_override
                               FROM forged_parsers
                              WHERE status IN ('active', 'disabled')
                              ORDER BY tenant_id ASC, name ASC",
                        )
                        .fetch_all(&self.cfg.pg_pool)
                        .await
                        {
                            Ok(r) => (r, false, false),
                            Err(err2) if is_undefined_table(&err2) || is_undefined_column(&err2) => {
                                return Ok(());
                            }
                            Err(err2) => {
                                return Err(err2).context("read forged_parsers from PostgreSQL");
                            }
                        }
                    }
                    Err(err_v426) if is_undefined_table(&err_v426) => return Ok(()),
                    Err(err_v426) => {
                        return Err(err_v426).context("read forged_parsers from PostgreSQL");
                    }
                }
            }
            Err(err) if is_undefined_table(&err) => return Ok(()),
            Err(err) => return Err(err).context("read forged_parsers from PostgreSQL"),
        };

        struct PgForgedRow {
            tenant_id: String,
            name: String,
            canonical_name: String,
            revision: i64,
            status: String,
            yaml_body: String,
            combined_sig: String,
            fingerprint: Option<String>,
            fingerprints: Vec<String>,
            source_hint: Option<String>,
            is_builtin_override: bool,
            allow_raw_vrl: bool,
        }

        let mut desired: HashMap<(String, String), PgForgedRow> = HashMap::new();
        for row in rows {
            let tenant_id: String = row.try_get("tenant_id")?;
            let name: String = row.try_get("name")?;
            let raw_canonical: Option<String> = if has_ext_cols {
                row.try_get("canonical_name").ok().flatten()
            } else {
                None
            };
            // P1-09 Failure A: Canonicalize parser keys identically to `ForgeAutoSynthesizer`
            // (`sanitized_parser_name`) so dotted names like `acme.vpn_ocsf` match local
            // `acme_vpn_ocsf` and are NEVER deleted as orphans on an unrelated revision bump!
            let Some(canonical_name) = raw_canonical
                .as_deref()
                .and_then(crate::ingest::forge_bridge::sanitized_parser_name)
                .or_else(|| crate::ingest::forge_bridge::sanitized_parser_name(&name))
            else {
                tracing::error!(
                    tenant_id = %tenant_id,
                    parser = %name,
                    "Skipping forged_parsers row with deterministically invalid parser name"
                );
                continue;
            };
            // `forged_parsers.current_revision` is SQL `INT` (`INT4` in migration 407) — decode as
            // `i32` before widening to `i64` so sqlx never rejects INT4 as BIGINT!
            let revision = i64::from(row.try_get::<i32, _>("current_revision")?);
            let status: String = row.try_get("status")?;
            let yaml_body: String = row.try_get("yaml_body")?;
            let fingerprint: Option<String> = row.try_get("fingerprint").ok().flatten();
            let mut fp_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            if let Some(fp) = fingerprint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                fp_set.insert(fp.to_string());
            }
            if has_ext_cols {
                if let Ok(fps_val) = row.try_get::<serde_json::Value, _>("fingerprints") {
                    if let Some(arr) = fps_val.as_array() {
                        for v in arr {
                            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                fp_set.insert(s.to_string());
                            }
                        }
                    }
                }
            }
            // P1-09: Always union embedded golden fingerprints with PG `fingerprints` so a
            // singular migration-426 backfill never suppresses discovery of F2 on hydration.
            if let Ok(parsed_yaml) = ocsf_forge::cegis::parse_parser_yaml(&yaml_body) {
                for g in &parsed_yaml.golden_samples {
                    let trimmed = g.raw.trim();
                    if !trimmed.is_empty() {
                        fp_set.insert(crate::ingest::fingerprint::structural_fingerprint(trimmed));
                    }
                }
            }
            let fingerprints: Vec<String> = fp_set.into_iter().take(64).collect();
            let source_hint: Option<String> = row.try_get("source_hint").ok().flatten();
            let is_builtin_override: bool = row.try_get("is_builtin_override").unwrap_or(false);
            let allow_raw_vrl: bool = if has_allow_raw_col {
                row.try_get("allow_raw_vrl").unwrap_or(false)
            } else {
                false
            };
            let yaml_sha256 = sha256_hex(yaml_body.as_bytes());
            let fps_joined = fingerprints.join(",");
            let fps_sha256 = sha256_hex(fps_joined.as_bytes());
            let combined_sig = if allow_raw_vrl {
                format!("{yaml_sha256}:{fps_sha256}:raw")
            } else {
                format!("{yaml_sha256}:{fps_sha256}")
            };
            let key = canonical_forged_parser_key(&tenant_id, &canonical_name);
            let norm_tenant = key.0.clone();
            if let Some(existing) = desired.get(&key) {
                // Legacy ambiguous alias or mixed-case tenant collision (e.g. both `acme.vpn_ocsf`
                // and `acme_vpn_ocsf`, or `"Acme"` and `"acme"`): log visibly and deterministically
                // keep the active / canonical-spelling / canonical-tenant / newer row.
                let new_exact_name = name.eq_ignore_ascii_case(&canonical_name);
                let old_exact_name = existing.name.eq_ignore_ascii_case(&existing.canonical_name);
                let new_norm_tenant = tenant_id == norm_tenant;
                let old_norm_tenant = existing.tenant_id == norm_tenant;
                let prefer_new = (status.eq_ignore_ascii_case("active")
                    && !existing.status.eq_ignore_ascii_case("active"))
                    || (status.eq_ignore_ascii_case(&existing.status)
                        && ((new_exact_name && !old_exact_name)
                            || (new_exact_name == old_exact_name
                                && ((new_norm_tenant && !old_norm_tenant)
                                    || (new_norm_tenant == old_norm_tenant
                                        && revision > existing.revision)))));
                tracing::error!(
                    tenant_id = %tenant_id,
                    canonical_name = %canonical_name,
                    existing_name = %existing.name,
                    duplicate_name = %name,
                    "Ambiguous forged_parsers alias maps to identical canonical key; keeping single deterministic winner"
                );
                if !prefer_new {
                    continue;
                }
            }
            desired.insert(
                key,
                PgForgedRow {
                    tenant_id,
                    name,
                    canonical_name,
                    revision,
                    status,
                    yaml_body,
                    combined_sig,
                    fingerprint,
                    fingerprints,
                    source_hint,
                    is_builtin_override,
                    allow_raw_vrl,
                },
            );
        }

        let mut to_apply = Vec::new();
        for (key, item) in &desired {
            let sig = (item.revision, item.status.clone(), item.combined_sig.clone());
            if self.pg_forged_parsers.get(key) != Some(&sig) {
                to_apply.push((
                    key.clone(),
                    item.tenant_id.clone(),
                    item.name.clone(),
                    item.canonical_name.clone(),
                    item.revision,
                    item.status.clone(),
                    item.yaml_body.clone(),
                    item.combined_sig.clone(),
                    item.fingerprint.clone(),
                    item.fingerprints.clone(),
                    item.source_hint.clone(),
                    item.is_builtin_override,
                    item.allow_raw_vrl,
                ));
            }
        }
        // P1-10: Apply in deterministic sorted order across every replica (never HashMap order).
        to_apply.sort_by(|a, b| a.0.cmp(&b.0));
        // Track parsers that ACTUALLY exist locally on this pod (`forge.list_tracked_parsers()`)
        // separately from `self.pg_forged_parsers` (which also records initially-disabled and
        // terminally-rejected PG rows that were never promoted locally), using the exact same
        // canonical key representation as `desired` (`P1-09`).
        let actually_local = local_tracked_forged_parser_keys(&self.cfg.forge.list_tracked_parsers());
        let to_remove =
            compute_forged_parser_to_remove(&desired, &self.pg_forged_parsers, &actually_local);

        if to_apply.is_empty() && to_remove.is_empty() {
            self.forged_parsers_fp = Some(fp);
            self.forged_parsers_reconciled_once = true;
            return Ok(());
        }

        // P1-01: Pre-fetch bounded historical revisions from `forged_parser_revisions` for any
        // active candidate that fails deterministic schema validation or may fail 5-Gate replay,
        // so warm and fresh replicas ALWAYS select the exact same deterministic last-known-good
        // revision (or both unload cleanly if none exists).
        struct HistRevCandidate {
            revision: i64,
            yaml_body: String,
            fingerprints: Vec<String>,
            allow_raw_vrl: bool,
        }
        let mut rejected_hist_candidates: HashMap<(String, String), Vec<HistRevCandidate>> =
            HashMap::new();
        let load_history_for = |pool: sqlx::PgPool,
                                tenant_id: String,
                                raw_name: String,
                                canonical_name: String,
                                current_rev: i64| async move {
            let v438_res = sqlx::query(
                "SELECT revision, yaml_body, fingerprints, \
                        COALESCE(allow_raw_vrl, FALSE) AS allow_raw_vrl \
                   FROM forged_parser_revisions \
                  WHERE lower(tenant_id) = lower($1) \
                    AND (parser_name = $2 OR parser_name = $3) \
                    AND revision < $4 \
                  ORDER BY revision DESC \
                  LIMIT 10",
            )
            .bind(&tenant_id)
            .bind(&raw_name)
            .bind(&canonical_name)
            .bind(i32::try_from(current_rev).unwrap_or(i32::MAX))
            .fetch_all(&pool)
            .await;
            let (rows, has_fps, has_raw) = match v438_res {
                Ok(r) => (r, true, true),
                Err(err) if is_undefined_column(&err) => {
                    match sqlx::query(
                        "SELECT revision, yaml_body, fingerprints \
                           FROM forged_parser_revisions \
                          WHERE lower(tenant_id) = lower($1) \
                            AND (parser_name = $2 OR parser_name = $3) \
                            AND revision < $4 \
                          ORDER BY revision DESC \
                          LIMIT 10",
                    )
                    .bind(&tenant_id)
                    .bind(&raw_name)
                    .bind(&canonical_name)
                    .bind(i32::try_from(current_rev).unwrap_or(i32::MAX))
                    .fetch_all(&pool)
                    .await
                    {
                        Ok(r) => (r, true, false),
                        Err(e_v426) if is_undefined_column(&e_v426) => {
                            match sqlx::query(
                                "SELECT revision, yaml_body \
                                   FROM forged_parser_revisions \
                                  WHERE lower(tenant_id) = lower($1) \
                                    AND (parser_name = $2 OR parser_name = $3) \
                                    AND revision < $4 \
                                  ORDER BY revision DESC \
                                  LIMIT 10",
                            )
                            .bind(&tenant_id)
                            .bind(&raw_name)
                            .bind(&canonical_name)
                            .bind(i32::try_from(current_rev).unwrap_or(i32::MAX))
                            .fetch_all(&pool)
                            .await
                            {
                                Ok(r) => (r, false, false),
                                Err(e2) if is_undefined_table(&e2) => return Ok(Vec::new()),
                                Err(e2) => return Err(anyhow::Error::from(e2)),
                            }
                        }
                        Err(e_v426) if is_undefined_table(&e_v426) => return Ok(Vec::new()),
                        Err(e_v426) => return Err(anyhow::Error::from(e_v426)),
                    }
                }
                Err(err) if is_undefined_table(&err) => return Ok(Vec::new()),
                Err(err) => return Err(anyhow::Error::from(err)),
            };
            let mut hist = Vec::with_capacity(rows.len());
            for r in rows {
                let rev = i64::from(r.try_get::<i32, _>("revision")?);
                let y: String = r.try_get("yaml_body")?;
                let mut fps = Vec::new();
                if has_fps {
                    if let Ok(v) = r.try_get::<serde_json::Value, _>("fingerprints") {
                        if let Some(arr) = v.as_array() {
                            for item in arr {
                                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                    fps.push(s.to_string());
                                }
                            }
                        }
                    }
                }
                let allow_raw_vrl = if has_raw {
                    r.try_get("allow_raw_vrl").unwrap_or(false)
                } else {
                    false
                };
                hist.push(HistRevCandidate {
                    revision: rev,
                    yaml_body: y,
                    fingerprints: fps,
                    allow_raw_vrl,
                });
            }
            Ok::<_, anyhow::Error>(hist)
        };

        // Pre-validate schema on active items; fetch history eagerly for schema-invalid items,
        // and lazily below if 5-Gate validation rejects a schema-valid item.
        let mut pre_history_err = false;
        for (key, tenant_id, raw_name, canonical_name, revision, status, yaml_body, ..) in &to_apply
        {
            if !status.eq_ignore_ascii_case("disabled")
                && crate::ingest::forge_bridge::validate_cold_parser_yaml_schema(yaml_body).is_err()
            {
                match load_history_for(
                    self.cfg.pg_pool.clone(),
                    tenant_id.clone(),
                    raw_name.clone(),
                    canonical_name.clone(),
                    *revision,
                )
                .await
                {
                    Ok(h) => {
                        rejected_hist_candidates.insert(key.clone(), h);
                    }
                    Err(err) => {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            parser = %canonical_name,
                            revision,
                            error = %err,
                            "Transient DB error loading historical revisions for last-known-good fallback"
                        );
                        pre_history_err = true;
                    }
                }
            }
        }

        let forge = Arc::clone(&self.cfg.forge);
        let forge_control = Arc::clone(&self.cfg.forge_control);
        let registry = Arc::clone(&self.cfg.registry);
        let auto_dir = self.cfg.auto_parsers_dir.clone();

        let mut gate_rejected_needing_lkg: Vec<(
            (String, String),
            String,
            String,
            String,
            i64,
            String,
            String,
            Option<String>,
            bool,
        )> = Vec::new();

        let (mut applied_ok, removed_ok, mut had_failure, deferred_lkg) =
            ocsf_forge::vrl_sandbox::run_job(move || {
                let mut applied_ok: Vec<((String, String), (i64, String, String))> = Vec::new();
                let mut deferred_lkg = Vec::new();
                let mut had_failure = pre_history_err;
                for (
                    key,
                    tenant_id,
                    raw_name,
                    canonical_name,
                    revision,
                    status,
                    yaml_body,
                    combined_sig,
                    fingerprint,
                    fingerprints,
                    source_hint,
                    is_builtin_override,
                    allow_raw_vrl,
                ) in to_apply
                {
                    let disabled = status.eq_ignore_ascii_case("disabled");
                    if disabled {
                        if actually_local.contains(&key) {
                            if let Err(err) = forge.set_parser_disabled(
                                &registry,
                                auto_dir.as_deref(),
                                &tenant_id,
                                &canonical_name,
                                true,
                            ) {
                                tracing::warn!(
                                    tenant_id = %tenant_id,
                                    parser = %canonical_name,
                                    error = %err,
                                    "Failed disabling forged parser from PostgreSQL"
                                );
                                had_failure = true;
                                continue;
                            }
                        }
                        applied_ok.push((key, (revision, status, combined_sig)));
                        continue;
                    }

                    // P1-01: Run exact typed cold schema deserializer (`ParserYaml` + `parse_parser_yaml`)
                    // BEFORE promotion so deterministic YAML/type errors (e.g. scalar `match_values`)
                    // NEVER enter the retry loop and NEVER wedge `/readyz` + startup admission!
                    if let Err(schema_err) =
                        crate::ingest::forge_bridge::validate_cold_parser_yaml_schema(&yaml_body)
                    {
                        tracing::error!(
                            tenant_id = %tenant_id,
                            parser = %canonical_name,
                            revision,
                            error = %schema_err,
                            "Forged parser from PostgreSQL has deterministically invalid YAML/schema; falling back to explicit last-known-good revision"
                        );
                        if let Some(hist_list) = rejected_hist_candidates.get(&key) {
                            let mut restored_lkg = false;
                            let mut infra_err_on_lkg = false;
                            for cand in hist_list {
                                if crate::ingest::forge_bridge::validate_cold_parser_yaml_schema(
                                    &cand.yaml_body,
                                )
                                .is_err()
                                {
                                    continue;
                                }
                                match forge.promote_parser_yaml_with_replace_mode_and_raw_vrl(
                                    &registry,
                                    &cand.yaml_body,
                                    Some(tenant_id.as_str()),
                                    cand.fingerprints.first().map(String::as_str),
                                    &cand.fingerprints,
                                    source_hint.as_deref(),
                                    &[],
                                    Some("pg_control_plane_sync_lkg"),
                                    auto_dir.as_deref(),
                                    false,
                                    is_builtin_override,
                                    true,
                                    cand.allow_raw_vrl,
                                ) {
                                    Ok(res) if res.promoted => {
                                        let _ = forge_control.record_promote(
                                            &tenant_id,
                                            &canonical_name,
                                            u64::try_from(cand.revision).ok(),
                                        );
                                        tracing::warn!(
                                            tenant_id = %tenant_id,
                                            parser = %canonical_name,
                                            rejected_revision = revision,
                                            lkg_revision = cand.revision,
                                            "Restored explicit last-known-good revision after deterministic schema rejection"
                                        );
                                        restored_lkg = true;
                                        break;
                                    }
                                    Ok(_) => continue,
                                    Err(err) => {
                                        tracing::warn!(
                                            tenant_id = %tenant_id,
                                            parser = %canonical_name,
                                            lkg_revision = cand.revision,
                                            error = %err,
                                            "Transient error restoring last-known-good parser revision"
                                        );
                                        infra_err_on_lkg = true;
                                        break;
                                    }
                                }
                            }
                            if infra_err_on_lkg {
                                had_failure = true;
                                continue;
                            }
                            if !restored_lkg && actually_local.contains(&key) {
                                // Keep warm and fresh pods identical: no valid LKG revision exists,
                                // so unload any stale local copy cleanly.
                                if let Err(err) = forge.delete_parser(
                                    &registry,
                                    auto_dir.as_deref(),
                                    &tenant_id,
                                    &canonical_name,
                                ) {
                                    tracing::warn!(
                                        tenant_id = %tenant_id,
                                        parser = %canonical_name,
                                        error = %err,
                                        "Failed unloading stale warm parser after deterministic rejection with no LKG"
                                    );
                                    had_failure = true;
                                    continue;
                                }
                            }
                            applied_ok.push((key, (revision, status, combined_sig)));
                        }
                        continue;
                    }

                    // Strictly tenant-scoped (matching `reconcile_one_forged_parser` / migration 420):
                    // never execute a cross-tenant global built-in swap, replay ALL persisted
                    // fingerprints (`P1-09`), pass `is_repair = is_builtin_override` so normal
                    // forged parsers retain built-in collision checks, and pass
                    // `replace_fingerprints = true` so warm rollback/replacement NEVER unions
                    // stale fingerprints from a superseded revision.
                    match forge.promote_parser_yaml_with_replace_mode_and_raw_vrl(
                        &registry,
                        &yaml_body,
                        Some(tenant_id.as_str()),
                        fingerprint.as_deref(),
                        &fingerprints,
                        source_hint.as_deref(),
                        &[],
                        Some("pg_control_plane_sync"),
                        auto_dir.as_deref(),
                        false,
                        is_builtin_override,
                        true,
                        allow_raw_vrl,
                    ) {
                        Ok(res) if res.promoted => {
                            let _ = forge_control.record_promote(
                                &tenant_id,
                                &canonical_name,
                                u64::try_from(revision).ok(),
                            );
                            applied_ok.push((key, (revision, status, combined_sig)));
                        }
                        Ok(res) => {
                            // Deterministic 5-Gate / missing-golden / collision / VRL-compile
                            // rejection: defer to explicit LKG lookup so warm and fresh replicas
                            // converge identically without wedging `/readyz`! Logged at `warn`
                            // because customer-authored parser validation failures are expected
                            // user data states rather than infrastructure errors.
                            tracing::warn!(
                                tenant_id = %tenant_id,
                                parser = %canonical_name,
                                revision,
                                reason = ?res.rejection_reason,
                                "Forged parser from PostgreSQL deterministically rejected by 5-Gate validator; selecting explicit last-known-good revision"
                            );
                            deferred_lkg.push((
                                key,
                                tenant_id,
                                raw_name,
                                canonical_name,
                                revision,
                                status,
                                combined_sig,
                                source_hint,
                                is_builtin_override,
                            ));
                        }
                        Err(err) => {
                            tracing::warn!(
                                tenant_id = %tenant_id,
                                parser = %canonical_name,
                                revision,
                                error = %err,
                                "Failed hydrating forged parser from PostgreSQL"
                            );
                            had_failure = true;
                        }
                    }
                }
                let mut removed_ok: Vec<(String, String)> = Vec::new();
                for (tenant_id, name) in to_remove {
                    let key = (tenant_id.clone(), name.clone());
                    if !actually_local.contains(&key) {
                        removed_ok.push((tenant_id, name));
                        continue;
                    }
                    match forge.delete_parser(&registry, auto_dir.as_deref(), &tenant_id, &name) {
                        Ok(_) => removed_ok.push((tenant_id, name)),
                        Err(err) => {
                            tracing::warn!(
                                tenant_id = %tenant_id,
                                parser = %name,
                                error = %err,
                                "Failed purging stale forged parser from local auto dir"
                            );
                            had_failure = true;
                        }
                    }
                }
                (applied_ok, removed_ok, had_failure, deferred_lkg)
            })
            .await
            .context("join forged_parsers hydration worker")?;

        gate_rejected_needing_lkg.extend(deferred_lkg);
        for (
            key,
            tenant_id,
            raw_name,
            canonical_name,
            revision,
            status,
            combined_sig,
            source_hint,
            is_builtin_override,
        ) in gate_rejected_needing_lkg
        {
            let hist_list = match load_history_for(
                self.cfg.pg_pool.clone(),
                tenant_id.clone(),
                raw_name.clone(),
                canonical_name.clone(),
                revision,
            )
            .await
            {
                Ok(h) => h,
                Err(err) => {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        parser = %canonical_name,
                        revision,
                        error = %err,
                        "Transient DB error loading historical revisions for 5-Gate LKG fallback"
                    );
                    had_failure = true;
                    continue;
                }
            };
            let forge_lkg = Arc::clone(&self.cfg.forge);
            let forge_control_lkg = Arc::clone(&self.cfg.forge_control);
            let registry_lkg = Arc::clone(&self.cfg.registry);
            let auto_dir_lkg = self.cfg.auto_parsers_dir.clone();
            let tid_lkg = tenant_id.clone();
            let cname_lkg = canonical_name.clone();
            let lkg_ok = ocsf_forge::vrl_sandbox::run_job(move || -> Result<()> {
                let mut restored_lkg = false;
                for cand in hist_list {
                    if crate::ingest::forge_bridge::validate_cold_parser_yaml_schema(&cand.yaml_body)
                        .is_err()
                    {
                        continue;
                    }
                    match forge_lkg.promote_parser_yaml_with_replace_mode_and_raw_vrl(
                        &registry_lkg,
                        &cand.yaml_body,
                        Some(tid_lkg.as_str()),
                        cand.fingerprints.first().map(String::as_str),
                        &cand.fingerprints,
                        source_hint.as_deref(),
                        &[],
                        Some("pg_control_plane_sync_lkg"),
                        auto_dir_lkg.as_deref(),
                        false,
                        is_builtin_override,
                        true,
                        cand.allow_raw_vrl,
                    )? {
                        res if res.promoted => {
                            let _ = forge_control_lkg.record_promote(
                                &tid_lkg,
                                &cname_lkg,
                                u64::try_from(cand.revision).ok(),
                            );
                            tracing::warn!(
                                tenant_id = %tid_lkg,
                                parser = %cname_lkg,
                                rejected_revision = revision,
                                lkg_revision = cand.revision,
                                "Restored explicit last-known-good revision after 5-Gate rejection"
                            );
                            restored_lkg = true;
                            break;
                        }
                        _ => continue,
                    }
                }
                if !restored_lkg {
                    let is_local_now = forge_lkg.list_tracked_parsers().into_iter().any(|p| {
                        let c = crate::ingest::forge_bridge::sanitized_parser_name(&p.parser_name)
                            .unwrap_or_else(|| p.parser_name.to_ascii_lowercase());
                        p.tenant_id.eq_ignore_ascii_case(&tid_lkg)
                            && c.eq_ignore_ascii_case(&cname_lkg)
                    });
                    if is_local_now {
                        let _ = forge_lkg.delete_parser(
                            &registry_lkg,
                            auto_dir_lkg.as_deref(),
                            &tid_lkg,
                            &cname_lkg,
                        )?;
                    }
                }
                Ok(())
            })
            .await
            .context("join forged_parsers LKG fallback worker")?;
            match lkg_ok {
                Ok(()) => applied_ok.push((key, (revision, status, combined_sig))),
                Err(err) => {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        parser = %canonical_name,
                        revision,
                        error = %err,
                        "Transient error applying last-known-good fallback"
                    );
                    had_failure = true;
                }
            }
        }

        for (key, sig) in applied_ok {
            self.pg_forged_parsers.insert(key, sig);
        }
        for key in removed_ok {
            self.pg_forged_parsers.remove(&key);
        }
        if had_failure {
            anyhow::bail!(
                "forged_parsers hydration from PostgreSQL had one or more apply/delete failures"
            );
        }
        self.forged_parsers_fp = Some(fp);
        self.forged_parsers_reconciled_once = true;
        Ok(())
    }

    async fn hydrate_vector_mtls(&mut self) -> Result<()> {
        let Some(live) = self.cfg.vector_native_live.clone() else {
            return Ok(());
        };
        let mut tx = self
            .cfg
            .pg_pool
            .begin()
            .await
            .context("begin repeatable-read vector mTLS hydration tx")?;
        if let Err(err) = sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await
        {
            let _ = tx.rollback().await;
            return Err(err).context("set repeatable-read isolation for vector mTLS hydration");
        }
        let gen: i64 = match sqlx::query_scalar(
            "SELECT COALESCE((SELECT gen FROM vector_native_ca_generation WHERE id = TRUE), 0)::BIGINT",
        )
        .fetch_one(&mut *tx)
        .await
        {
            Ok(g) => g,
            Err(err) if is_undefined_table(&err) => {
                let _ = tx.rollback().await;
                return Ok(());
            }
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err).context("read vector_native_ca_generation");
            }
        };
        if self.last_ca_gen == Some(gen) {
            let _ = tx.commit().await;
            return Ok(());
        }
        let certs: Vec<String> = match sqlx::query_scalar(
            "SELECT ca_cert_pem
               FROM vector_native_client_certs
              WHERE status = 'active'
              ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&mut *tx)
        .await
        {
            Ok(c) => c,
            Err(err) if is_undefined_table(&err) => {
                let _ = tx.rollback().await;
                return Ok(());
            }
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err).context("read vector_native_client_certs");
            }
        };
        tx.commit().await.context("commit vector mTLS hydration tx")?;

        let mut bundle = String::new();
        for cert in certs {
            let trimmed = cert.trim();
            if !trimmed.is_empty() {
                bundle.push_str(trimmed);
                bundle.push('\n');
            }
        }
        let gen_u64 = u64::try_from(gen.max(0)).unwrap_or(0);
        let applied = tokio::task::spawn_blocking(move || {
            live.update_ui_client_ca_bundle_with_generation(&bundle, Some(gen_u64))
        })
        .await
        .context("join vector mTLS CA apply worker")?;
        match applied {
            Ok(res) => {
                if !res.stale_ignored {
                    self.last_ca_gen = Some(gen);
                }
            }
            Err(err) => {
                anyhow::bail!(
                    "failed applying Vector mTLS CA bundle (gen={gen}) from PostgreSQL: {err:?}"
                );
            }
        }
        Ok(())
    }

    async fn hydrate_retention_policy(&self) -> Result<()> {
        let Some(otel) = self.cfg.otel_store.clone() else {
            return Ok(());
        };
        // The compactor's own read, so both sides always agree on which value applies.
        let policy = PgSegmentCatalog::from_pool(self.cfg.pg_pool.clone())
            .load_retention_policy()
            .await?;
        otel.set_retention_days(effective_otel_retention_days(
            policy.as_ref(),
            self.cfg.deployed_retention_days,
        ));
        Ok(())
    }

    /// Upsert this ingest replica's liveness lease in `nanostore_ingest_nodes`.
    pub async fn heartbeat_once(&self) -> Result<()> {
        self.shared_control_version
            .store(self.aggregate_control_version(), Ordering::Release);
        upsert_node_heartbeat(
            &self.cfg.pg_pool,
            &self.cfg.node_id,
            &self.cfg.base_url,
            &self.cfg.boot_id,
            &self.cfg.draining,
            &self.cfg.control_plane_hydrated,
            &self.cfg.pause_gate,
            &self.shared_control_version,
        )
        .await
    }

    async fn insert_gap_marker(
        &self,
        reason: &str,
        occurred_at_ms: i64,
        details: serde_json::Value,
    ) -> Result<()> {
        let payload = serde_json::json!({
            "kind": "tier0_gap_marker",
            "reason": reason,
            "node_id": self.cfg.node_id,
            "boot_id": self.cfg.boot_id,
            // 0 instructs NanoSignalProcessor to apply its conservative 15-minute fallback window
            // (used on process boot or before the first successful Tier-0 flush). Otherwise stamped
            // with the last known durable Tier-0 flush timestamp so catch-up covers the full loss.
            "occurred_at_ms": occurred_at_ms.max(0),
            "details": details,
        });
        match sqlx::query(
            "INSERT INTO nanostore_tier0_signals
                 (node_id, boot_id, ring_seq, is_gap_marker, payload_json)
             VALUES ($1, $2, 0, TRUE, $3)",
        )
        .bind(&self.cfg.node_id)
        .bind(&self.cfg.boot_id)
        .bind(&payload)
        .execute(&self.cfg.pg_pool)
        .await
        {
            Ok(_) => Ok(()),
            Err(err) if is_undefined_table(&err) || is_undefined_column(&err) => Ok(()),
            Err(err) => Err(err).context("insert Tier-0 gap marker into nanostore_tier0_signals"),
        }
    }

    async fn emit_boot_gap_marker_once(&mut self) {
        if self.boot_gap_emitted {
            return;
        }
        // Stamp 0 on boot so Tier-1 catch-up uses its conservative 15-minute fallback window
        // covering any signals lost during the pod restart/crash window.
        if self
            .insert_gap_marker("boot_id_started", 0, serde_json::json!({}))
            .await
            .is_ok()
        {
            self.boot_gap_emitted = true;
        }
    }

    /// Drain matched Tier-0 signals from `tier0_ring` and batch-insert them into PostgreSQL
    /// `nanostore_tier0_signals` (deduplicated via `(node_id, boot_id, ring_seq)`), advancing the
    /// ring cursor ONLY after PostgreSQL commits. Emits durable gap markers on ring eviction,
    /// flood-breaker throttling (start + sustained), or queue backlog cap so `NanoSignalProcessor`
    /// always triggers Tier-1 catch-up cleanly over the true loss window.
    pub async fn flush_tier0_signals_once(&mut self) -> Result<usize> {
        let resp = self.cfg.tier0_ring.drain_since_with_breaker(
            self.last_tier0_signal_seq,
            MAX_SIGNALS_PER_FLUSH_BATCH,
            &self.cfg.tier0_breaker,
        );
        let ring_evicted = (resp.dropped_total > self.last_tier0_dropped_total
            && resp.max_evicted_seq > self.last_tier0_signal_seq)
            || resp
                .oldest_seq
                .is_some_and(|oldest| self.last_tier0_signal_seq > 0 && oldest > self.last_tier0_signal_seq + 1);
        let throttle_started = resp.signals_throttled && !self.last_tier0_throttled;
        let sustained_throttle_due = resp.signals_throttled
            && self
                .last_throttle_marker_at
                .is_none_or(|t| t.elapsed() >= SUSTAINED_THROTTLE_MARKER_INTERVAL);
        let throttle_ended = !resp.signals_throttled && self.last_tier0_throttled;
        let loss_start_ms = self.last_successful_tier0_flush_ms;

        if ring_evicted {
            self.insert_gap_marker(
                "ring_eviction",
                loss_start_ms,
                serde_json::json!({
                    "last_seq": self.last_tier0_signal_seq,
                    "oldest_seq": resp.oldest_seq,
                    "max_evicted_seq": resp.max_evicted_seq,
                    "dropped_total": resp.dropped_total,
                }),
            )
            .await?;
            self.last_tier0_dropped_total = resp.dropped_total;
        }
        if throttle_started || sustained_throttle_due || throttle_ended {
            self.insert_gap_marker(
                "flood_breaker_throttled",
                loss_start_ms,
                serde_json::json!({
                    "throttled_rules": resp.throttled_rules,
                    "throttle_ended": throttle_ended,
                }),
            )
            .await?;
            if throttle_ended {
                self.last_throttle_marker_at = None;
            } else {
                self.last_throttle_marker_at = Some(Instant::now());
            }
        } else if !resp.signals_throttled {
            self.last_throttle_marker_at = None;
        }
        self.last_tier0_throttled = resp.signals_throttled;

        if resp.signals.is_empty() {
            if resp.next_seq > self.last_tier0_signal_seq {
                self.last_tier0_signal_seq = resp.next_seq;
            }
            if !ring_evicted && !resp.signals_throttled && !self.backlog_capped {
                self.last_successful_tier0_flush_ms = Utc::now().timestamp_millis();
            }
            return Ok(0);
        }

        // Cap per-node queue backlog so a prolonged `nanosiem-jobs` outage cannot OOM PostgreSQL.
        // Predicate includes `AND ring_seq > 0` to hit the partial unique index
        // `idx_nanostore_tier0_signals_dedup (node_id, boot_id, ring_seq) WHERE ring_seq > 0`,
        // checked at most once every 2s, emitting ONE gap marker per capped episode plus a closing
        // marker when the cap clears.
        if self
            .last_backlog_check_at
            .is_none_or(|t| t.elapsed() >= BACKLOG_CHECK_INTERVAL)
        {
            let pending_for_node: i64 = match sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT
                   FROM nanostore_tier0_signals
                  WHERE node_id = $1 AND ring_seq > 0",
            )
            .bind(&self.cfg.node_id)
            .fetch_one(&self.cfg.pg_pool)
            .await
            {
                Ok(c) => c,
                Err(err) if is_undefined_table(&err) || is_undefined_column(&err) => return Ok(0),
                Err(err) => return Err(err).context("check nanostore_tier0_signals queue depth"),
            };
            self.last_backlog_check_at = Some(Instant::now());
            let was_capped = self.backlog_capped;
            let now_capped = pending_for_node >= MAX_PENDING_PG_SIGNALS_PER_NODE;
            if was_capped && !now_capped {
                self.insert_gap_marker(
                    "pg_queue_backlog_cap_cleared",
                    loss_start_ms,
                    serde_json::json!({ "pending_for_node": pending_for_node }),
                )
                .await?;
                self.backlog_capped = false;
                self.backlog_cap_marker_emitted = false;
            } else {
                self.backlog_capped = now_capped;
                if !now_capped {
                    self.backlog_cap_marker_emitted = false;
                }
            }
        }
        if self.backlog_capped {
            if !self.backlog_cap_marker_emitted {
                tracing::error!(
                    node_id = %self.cfg.node_id,
                    cap = MAX_PENDING_PG_SIGNALS_PER_NODE,
                    dropped_batch = resp.signals.len(),
                    "nanostore_tier0_signals backlog cap reached; recording gap marker for Tier-1 catch-up"
                );
                self.insert_gap_marker(
                    "pg_queue_backlog_cap",
                    loss_start_ms,
                    serde_json::json!({
                        "cap": MAX_PENDING_PG_SIGNALS_PER_NODE,
                        "dropped_batch": resp.signals.len(),
                    }),
                )
                .await?;
                self.backlog_cap_marker_emitted = true;
            }
            self.last_tier0_signal_seq = resp.next_seq;
            return Ok(0);
        }

        let mut node_ids: Vec<String> = Vec::with_capacity(resp.signals.len());
        let mut boot_ids: Vec<String> = Vec::with_capacity(resp.signals.len());
        let mut ring_seqs: Vec<i64> = Vec::with_capacity(resp.signals.len());
        let mut payloads: Vec<serde_json::Value> = Vec::with_capacity(resp.signals.len());
        for sig in &resp.signals {
            match serde_json::to_value(sig) {
                Ok(val) => {
                    node_ids.push(self.cfg.node_id.clone());
                    boot_ids.push(self.cfg.boot_id.clone());
                    ring_seqs.push(i64::try_from(sig.seq).unwrap_or(0));
                    payloads.push(val);
                }
                Err(err) => {
                    tracing::error!(
                        node_id = %self.cfg.node_id,
                        seq = sig.seq,
                        rule_id = %sig.rule_id,
                        error = %err,
                        "Failed serializing Tier-0 signal for PostgreSQL queue"
                    );
                }
            }
        }
        let count = payloads.len();
        if count > 0 {
            let res = sqlx::query(
                "INSERT INTO nanostore_tier0_signals
                     (node_id, boot_id, ring_seq, is_gap_marker, payload_json)
                 SELECT node_id, boot_id, ring_seq, FALSE, payload_json
                   FROM UNNEST($1::text[], $2::text[], $3::bigint[], $4::jsonb[])
                     AS t(node_id, boot_id, ring_seq, payload_json)
                 ON CONFLICT (node_id, boot_id, ring_seq) WHERE ring_seq > 0 DO NOTHING",
            )
            .bind(&node_ids)
            .bind(&boot_ids)
            .bind(&ring_seqs)
            .bind(&payloads)
            .execute(&self.cfg.pg_pool)
            .await;
            match res {
                Ok(_) => {}
                Err(err) if is_undefined_table(&err) || is_undefined_column(&err) => {
                    return Ok(0);
                }
                Err(err) => return Err(err).context("insert nanostore_tier0_signals batch"),
            }
        }
        self.last_tier0_signal_seq = resp.next_seq;
        // Do NOT advance `last_successful_tier0_flush_ms` while throttled/evicted/capped so
        // sustained-throttle and closing markers always cover the entire suppressed window!
        if !ring_evicted && !resp.signals_throttled && !self.backlog_capped {
            self.last_successful_tier0_flush_ms = Utc::now().timestamp_millis();
        }
        Ok(count)
    }

    /// Atomically flush per-credential request deltas from `DynamicIngestTokenStore` into
    /// PostgreSQL `ingest_tokens` via a single batched `UNNEST` `UPDATE`, restoring deltas on
    /// transient PG error.
    pub async fn flush_token_usage_deltas_once(&self) -> Result<usize> {
        let deltas = self.cfg.dynamic_tokens.take_usage_deltas();
        if deltas.is_empty() {
            return Ok(0);
        }
        let mut ids: Vec<uuid::Uuid> = Vec::with_capacity(deltas.len());
        let mut counts: Vec<i64> = Vec::with_capacity(deltas.len());
        let mut timestamps: Vec<DateTime<Utc>> = Vec::with_capacity(deltas.len());
        let mut restore_on_err: Vec<(String, u64, i64)> = Vec::with_capacity(deltas.len());
        for (id_str, count, last_ms) in deltas {
            let Ok(uuid) = uuid::Uuid::parse_str(id_str.trim()) else {
                // Skip non-UUID synthetic IDs (e.g. install / platform credentials).
                continue;
            };
            let ts = if last_ms > 0 {
                Utc.timestamp_millis_opt(last_ms)
                    .single()
                    .unwrap_or_else(Utc::now)
            } else {
                Utc::now()
            };
            ids.push(uuid);
            counts.push(i64::try_from(count).unwrap_or(i64::MAX));
            timestamps.push(ts);
            restore_on_err.push((id_str, count, last_ms));
        }
        if ids.is_empty() {
            return Ok(0);
        }
        let batch_len = ids.len();
        let res = sqlx::query(
            "UPDATE ingest_tokens AS t
                SET request_count = t.request_count + d.delta,
                    last_used_at = GREATEST(COALESCE(t.last_used_at, to_timestamp(0)), d.last_used)
               FROM UNNEST($1::uuid[], $2::bigint[], $3::timestamptz[])
                 AS d(id, delta, last_used)
              WHERE t.id = d.id",
        )
        .bind(&ids)
        .bind(&counts)
        .bind(&timestamps)
        .execute(&self.cfg.pg_pool)
        .await;
        match res {
            Ok(_) => Ok(batch_len),
            Err(err) if is_undefined_table(&err) => Ok(0),
            Err(err) => {
                self.cfg
                    .dynamic_tokens
                    .restore_usage_deltas(&restore_on_err);
                Err(err).context("batch flush dynamic ingest token usage deltas to PostgreSQL")
            }
        }
    }

    /// Catch-up scrub invoked if this node ever lost its 35s PostgreSQL lease during a transient
    /// network partition: re-checks GDPR jobs that completed (`status = 'done'`) since the last
    /// successful heartbeat and runs full `gdpr_erase` (scrubbing sealed `retry_queue` segments,
    /// memtables, WAL, AND any object-store segments that may have raced into the catalog on
    /// reconnect). Returns the count of processed rows so the caller re-polls when `>= 50`.
    async fn scrub_done_gdpr_jobs_since(&self, since_ms: i64) -> Result<usize> {
        let since = Utc
            .timestamp_millis_opt(since_ms)
            .single()
            .unwrap_or_else(|| Utc::now() - chrono::Duration::hours(1));
        let rows = match sqlx::query(
            "SELECT j.id, j.request_id, j.tenant_id, j.subject_sha256, j.subject_len, j.mode, j.created_at
               FROM nanostore_gdpr_erase_jobs j
              WHERE j.status = 'done'
                AND j.updated_at >= $1
                AND NOT EXISTS (
                    SELECT 1
                      FROM nanostore_gdpr_erase_node_acks a
                     WHERE a.job_id = j.id AND a.node_id = $2
                )
              ORDER BY j.created_at ASC
              LIMIT 50",
        )
        .bind(since)
        .bind(&self.cfg.node_id)
        .fetch_all(&self.cfg.pg_pool)
        .await
        {
            Ok(r) => r,
            Err(err) if is_undefined_table(&err) => return Ok(0),
            Err(err) => return Err(err).context("query done GDPR erasure jobs after lease lapse"),
        };

        let row_count = rows.len();
        for row in rows {
            let job_id: uuid::Uuid = row.try_get("id")?;
            let request_id: uuid::Uuid = row.try_get("request_id")?;
            let tenant_id: String = row.try_get("tenant_id")?;
            let subject_sha256: String = row.try_get("subject_sha256")?;
            let subject_len: i32 = row.try_get("subject_len")?;
            let mode_str: String = row.try_get("mode")?;
            let created_at: DateTime<Utc> = row.try_get("created_at")?;

            let rule = GdprErasureRule {
                rule_id: format!("gdpr-req-{request_id}"),
                tenant_id: tenant_id.trim().to_string(),
                subject_values: Vec::new(),
                subject_hashes: vec![subject_sha256.trim().to_ascii_lowercase()],
                subject_lengths: vec![usize::try_from(subject_len.max(0)).unwrap_or(0)],
                created_at_ms: created_at.timestamp_millis(),
                mode: parse_gdpr_mode(&mode_str),
                subject_hash_alg: None,
            };
            let scrubber = GdprMemoryScrubber::new(std::slice::from_ref(&rule));
            if !scrubber.is_empty() {
                let ring = Arc::clone(&self.cfg.tier0_ring);
                let reg = Arc::clone(&self.cfg.registry);
                let forge = Arc::clone(&self.cfg.forge);
                let auto_dir = self.cfg.auto_parsers_dir.clone();
                let tenant_owned = rule.tenant_id.clone();
                let scrub_res = tokio::task::spawn_blocking(move || -> Result<()> {
                    ring.scrub_matched_events(&|t, v| scrubber.scrub_json(t, v));
                    reg.quarantine()
                        .scrub_samples(&|t, s| scrubber.scrub_text(t, s));
                    forge.scrub_tenant_parser_artifacts_for_gdpr(
                        auto_dir.as_deref(),
                        &tenant_owned,
                        &|s| scrubber.scrub_text(&tenant_owned, s),
                    )?;
                    Ok(())
                })
                .await
                .with_context(|| format!("join lease-lapse GDPR local scrub for job {job_id}"))?;
                scrub_res.with_context(|| {
                    format!("lease-lapse GDPR local parser artifact scrub for job {job_id}")
                })?;
            }
            let report = self
                .cfg
                .flusher
                .gdpr_erase(rule)
                .await
                .with_context(|| format!("lease-lapse GDPR catch-up erase for job {job_id}"))?;
            if report.get("complete").and_then(serde_json::Value::as_bool) != Some(true) {
                anyhow::bail!(
                    "lease-lapse GDPR catch-up erase for job {job_id} incomplete: {report}"
                );
            }
            sqlx::query(
                "INSERT INTO nanostore_gdpr_erase_node_acks (job_id, node_id, acked_at)
                 VALUES ($1, $2, NOW())
                 ON CONFLICT (job_id, node_id) DO UPDATE SET acked_at = NOW()",
            )
            .bind(job_id)
            .bind(&self.cfg.node_id)
            .execute(&self.cfg.pg_pool)
            .await
            .with_context(|| format!("record lease-lapse GDPR ack for job {job_id}"))?;
        }
        Ok(row_count)
    }

    /// Check pending `nanostore_gdpr_erase_jobs` not yet acknowledged by this `node_id`, scrub
    /// local RAM (`tier0_ring` + `registry` quarantine) and local memtable/WAL (even while
    /// draining so draining pods cannot resurrect erased PII!), and record an acknowledgement
    /// in `nanostore_gdpr_erase_node_acks`.
    pub async fn ack_pending_gdpr_jobs_once(&self) -> Result<usize> {
        let rows = match sqlx::query(
            "SELECT j.id, j.request_id, j.tenant_id, j.subject_sha256, j.subject_len, j.mode, j.created_at
               FROM nanostore_gdpr_erase_jobs j
              WHERE j.status = 'pending'
                AND NOT EXISTS (
                    SELECT 1
                      FROM nanostore_gdpr_erase_node_acks a
                     WHERE a.job_id = j.id AND a.node_id = $1
                )
              ORDER BY j.created_at ASC
              LIMIT 50",
        )
        .bind(&self.cfg.node_id)
        .fetch_all(&self.cfg.pg_pool)
        .await
        {
            Ok(r) => r,
            Err(err) if is_undefined_table(&err) => return Ok(0),
            Err(err) => return Err(err).context("query unacked GDPR erasure jobs"),
        };

        let mut acked = 0usize;
        for row in rows {
            let job_id: uuid::Uuid = row.try_get("id")?;
            let request_id: uuid::Uuid = row.try_get("request_id")?;
            let tenant_id: String = row.try_get("tenant_id")?;
            let subject_sha256: String = row.try_get("subject_sha256")?;
            let subject_len: i32 = row.try_get("subject_len")?;
            let mode_str: String = row.try_get("mode")?;
            let created_at: DateTime<Utc> = row.try_get("created_at")?;

            let rule = GdprErasureRule {
                rule_id: format!("gdpr-req-{request_id}"),
                tenant_id: tenant_id.trim().to_string(),
                subject_values: Vec::new(),
                subject_hashes: vec![subject_sha256.trim().to_ascii_lowercase()],
                subject_lengths: vec![usize::try_from(subject_len.max(0)).unwrap_or(0)],
                created_at_ms: created_at.timestamp_millis(),
                mode: parse_gdpr_mode(&mode_str),
                subject_hash_alg: None,
            };

            let scrubber = GdprMemoryScrubber::new(std::slice::from_ref(&rule));
            if !scrubber.is_empty() {
                let ring = Arc::clone(&self.cfg.tier0_ring);
                let reg = Arc::clone(&self.cfg.registry);
                let forge = Arc::clone(&self.cfg.forge);
                let auto_dir = self.cfg.auto_parsers_dir.clone();
                let tenant_owned = rule.tenant_id.clone();
                match tokio::task::spawn_blocking(move || -> Result<()> {
                    ring.scrub_matched_events(&|t, v| scrubber.scrub_json(t, v));
                    reg.quarantine()
                        .scrub_samples(&|t, s| scrubber.scrub_text(t, s));
                    forge.scrub_tenant_parser_artifacts_for_gdpr(
                        auto_dir.as_deref(),
                        &tenant_owned,
                        &|s| scrubber.scrub_text(&tenant_owned, s),
                    )?;
                    Ok(())
                })
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        tracing::warn!(
                            job_id = %job_id,
                            node_id = %self.cfg.node_id,
                            error = %err,
                            "Local forged parser GDPR scrub for pending job incomplete; deferring ack"
                        );
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(
                            job_id = %job_id,
                            node_id = %self.cfg.node_id,
                            error = %err,
                            "Local GDPR scrub task join failed for pending job; deferring ack"
                        );
                        continue;
                    }
                }
            }

            if let Err(err) = self.cfg.flusher.flush_local_for_gdpr_rule(rule).await {
                tracing::warn!(
                    job_id = %job_id,
                    node_id = %self.cfg.node_id,
                    error = %err,
                    "Local GDPR scrub for pending job incomplete; deferring ack"
                );
                continue;
            }

            sqlx::query(
                "INSERT INTO nanostore_gdpr_erase_node_acks (job_id, node_id, acked_at)
                 VALUES ($1, $2, NOW())
                 ON CONFLICT (job_id, node_id) DO UPDATE SET acked_at = NOW()",
            )
            .bind(job_id)
            .bind(&self.cfg.node_id)
            .execute(&self.cfg.pg_pool)
            .await
            .context("insert nanostore_gdpr_erase_node_acks")?;
            acked += 1;
        }
        Ok(acked)
    }
}

fn canonical_forged_parser_key(tenant_id: &str, canonical_name: &str) -> (String, String) {
    (
        crate::ingest::forge_bridge::normalize_tenant_id(tenant_id),
        canonical_name.to_ascii_lowercase(),
    )
}

fn local_tracked_forged_parser_keys(
    tracked: &[crate::ingest::forge_bridge::AutoForgedParserStatus],
) -> HashSet<(String, String)> {
    tracked
        .iter()
        .map(|p| {
            let canonical = crate::ingest::forge_bridge::sanitized_parser_name(&p.parser_name)
                .unwrap_or_else(|| p.parser_name.to_ascii_lowercase());
            canonical_forged_parser_key(&p.tenant_id, &canonical)
        })
        .collect()
}

fn compute_forged_parser_to_remove<V, S>(
    desired: &HashMap<(String, String), V>,
    pg_known: &HashMap<(String, String), S>,
    actually_local: &HashSet<(String, String)>,
) -> Vec<(String, String)> {
    let mut all_known: HashSet<(String, String)> = pg_known.keys().cloned().collect();
    all_known.extend(actually_local.iter().cloned());
    let mut to_remove: Vec<(String, String)> = all_known
        .iter()
        .filter(|k| !desired.contains_key(*k))
        .cloned()
        .collect();
    to_remove.sort();
    to_remove
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Which sources may receive is one rule (`may_receive_sql` in
    /// nanosiem-core, which this crate cannot use): the fallback has to say
    /// the same, or a switched-off source gets its token back after a restart.
    #[test]
    fn token_fallback_uses_the_shared_may_receive_rule() {
        let squash = |s: &str| s.replace(['\\', '"'], " ").split_whitespace().collect::<Vec<_>>().join(" ");
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        if !root.join("Cargo.toml").is_file() {
            // The standalone nano-rs/spool mirror. In the workspace a moved
            // status.rs must fail below, not skip.
            eprintln!("skipped: outside the workspace, so without the shared rule");
            return;
        }
        let path = root.join("nanosiem-core/src/log_sources/repository/status.rs");
        let core = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let rule = core.split("macro_rules! ever_deployed_sql {").nth(1).unwrap();
        let rule = rule.split("() => {").nth(1).unwrap().split("};").next().unwrap();
        let rule = squash(rule.trim_end().trim_end_matches('}'));
        assert!(rule.starts_with("(ls.deployed OR") && rule.ends_with("))"), "{rule}");
        assert!(core.contains("\"(ls.enabled OR NOT \""));

        let fallback = include_str!("control_plane_sync.rs")
            .split("async fn hydrate_named_tokens_direct_fallback(")
            .nth(1)
            .unwrap();
        let fallback = squash(fallback.split("ORDER BY").next().unwrap());
        assert!(fallback.contains(&format!("AND (ls.enabled OR NOT {rule})")), "{fallback}\n{rule}");
    }

    /// NAN-6314: `run` opens a starting node once `hydrate_once` succeeds. Needs a test
    /// database (`NANOSIEM_TEST_DATABASE_URL`).
    #[tokio::test]
    async fn a_node_starts_from_a_snapshot_with_a_refused_program() {
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("cpsync").await else { return };
        let url = test_db.url.clone();
        // One connection, so that the temporary table hides the real one.
        let pool = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
        sqlx::query(
            "CREATE TEMP TABLE nanostore_control_state (domain TEXT PRIMARY KEY, version BIGINT NOT NULL,
             payload_json JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        )
        .execute(&pool)
        .await
        .unwrap();
        let entry = |name: &str, vrl: &str| {
            serde_json::json!({
                "tenant_id": "default", "name": name, "match_values": [name], "vrl_source": vrl,
                "revision": 1, "log_source_id": format!("lsrc_{name}"),
            })
        };
        let good = ". = {\"class_uid\": 3002, \"category_uid\": 3, \"activity_id\": 1, \"time\": 1700000000000}";
        let refused = ". = parse_groks!(string!(.message), patterns: [\"%{A}\"], alias_sources: [\"/etc/hosts\"])";
        let pipelines = [entry("first", good), entry("broken", refused), entry("last", good)];
        sqlx::query("INSERT INTO nanostore_control_state (domain, version, payload_json) VALUES ('pipelines', 1, $1)")
            .bind(serde_json::json!({ "pipelines": pipelines }))
            .execute(&pool)
            .await
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(ParserRegistry::new());
        let mut syncer = test_syncer(pool, Arc::clone(&registry), dir.path(), None, 0);
        syncer.hydrate_once().await.expect("the node starts");
        let class_of = |name| registry.parse_raw_for_tenant("default", Some(name), "x", 1_700_000_000_000, 1).class_uid;
        assert_eq!((class_of("first"), class_of("broken"), class_of("last")), (3002, 0, 3002));
    }

    fn test_syncer(
        pool: PgPool,
        registry: Arc<ParserRegistry>,
        dir: &std::path::Path,
        otel_store: Option<Arc<OtelStore>>,
        deployed_retention_days: u32,
    ) -> IngestControlPlaneSyncer {
        let flusher = MultiVmIngestFlusher::open(
            crate::storage::MultiVmFlusherConfig::new("node", dir.join("wal")),
            Arc::new(crate::storage::InMemoryObjectStore::new()),
            Arc::new(crate::storage::InMemorySegmentCatalog::new()),
        )
        .unwrap();
        IngestControlPlaneSyncer::new(IngestControlPlaneSyncConfig {
            node_id: "node".to_string(),
            base_url: "http://127.0.0.1:9999".to_string(),
            boot_id: "boot".to_string(),
            pg_pool: pool,
            registry,
            dynamic_tokens: Arc::new(DynamicIngestTokenStore::new()),
            pause_gate: Arc::new(IngestPauseGate::new()),
            tier0_engine: Arc::new(Tier0DetectionEngine::new()),
            tier0_ring: Arc::new(Tier0SignalRingBuffer::with_capacity(64)),
            tier0_breaker: Arc::new(Tier0RuleFloodBreaker::new(100, 64)),
            forge: Arc::new(ForgeAutoSynthesizer::offline()),
            forge_control: Arc::new(ForgeControlLedger::in_memory()),
            pipeline_control: Arc::new(PipelineControlStore::new()),
            vector_native_live: None,
            otel_store,
            deployed_retention_days,
            flusher: Arc::new(flusher),
            control_plane_hydrated: Arc::new(AtomicBool::new(false)),
            draining: Arc::new(AtomicBool::new(false)),
            auto_parsers_dir: None,
        })
    }

    /// An OTel store that was deployed with 30 days and holds one span that is 40 days old.
    fn otel_with_old_span(dir: &std::path::Path) -> Arc<OtelStore> {
        let cfg = crate::storage::otel_store::OtelStoreConfig { retention_days: 30, ..Default::default() };
        let otel = OtelStore::open_under_data_dir_with_config(dir, cfg).unwrap();
        let ns = (Utc::now().timestamp_millis() - 40 * 86_400_000) * 1_000_000;
        let span = serde_json::json!({
            "trace_id": "0000000000000000000000000000dead", "span_id": "000000000000dead",
            "service_name": "api", "span_name": "get", "start_time_ns": ns, "end_time_ns": ns + 5,
            "duration_ns": 5
        });
        otel.append_spans(vec![serde_json::from_value(span).unwrap()]).unwrap();
        Arc::new(otel)
    }

    /// NAN-6368: a node that starts does not expire OTel data by its own, maybe outdated, value.
    #[tokio::test]
    async fn nan_6368_otel_data_is_not_expired_before_the_policy_was_read() {
        let dir = tempfile::tempdir().unwrap();
        let otel = otel_with_old_span(dir.path());
        let unreachable = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let syncer =
            test_syncer(unreachable, Arc::new(ParserRegistry::new()), dir.path(), Some(Arc::clone(&otel)), 30);
        for _ in 0..2 {
            let rep = otel.flush_and_maintain().unwrap();
            assert_eq!(rep.ttl_eviction.span_segments_evicted, 0);
            assert_eq!(otel.stats().span_segments, 1, "flushing goes on");
            syncer.hydrate_retention_policy().await.unwrap_err();
        }
        // On a single server there is no syncer, and the configured value applies from the start.
        let single = tempfile::tempdir().unwrap();
        let rep = otel_with_old_span(single.path()).flush_and_maintain().unwrap();
        assert_eq!(rep.ttl_eviction.span_segments_evicted, 1);
    }

    #[test]
    fn nan_6368_otel_retention_is_the_admin_value_or_the_own_deployment_value() {
        let policy = |retention_days, source: &str| CatalogRetentionPolicy {
            retention_days,
            cold_tier_retention_days: None,
            source: source.to_string(),
            cold_tier_source: "deployment".to_string(),
            applied_by_holder_id: None,
            applied_retention_days: None,
            applied_cold_tier_retention_days: None,
        };
        for (row, deployed, want) in [
            (None, 90, 90),
            (Some(policy(30, "deployment")), 90, 90),
            (Some(policy(90, "ui")), 30, 90),
            (Some(policy(7, "api")), 30, 7),
            (Some(policy(0, "ui")), 30, 0),
        ] {
            assert_eq!(effective_otel_retention_days(row.as_ref(), deployed), want, "{row:?}, {deployed}");
        }
    }

    /// The same with the real table, with and without the columns of migration 425. Needs a test
    /// database (`NANOSIEM_TEST_DATABASE_URL`).
    #[tokio::test]
    async fn nan_6368_otel_retention_is_read_from_postgres() {
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("cpsync").await else { return };
        let url = test_db.url.clone();
        // One connection, so that the temporary table hides the real one.
        let pool = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let otel = otel_with_old_span(dir.path());
        let registry = Arc::new(ParserRegistry::new());
        let syncer = test_syncer(pool.clone(), registry, dir.path(), Some(Arc::clone(&otel)), 30);
        let old = "CREATE TEMP TABLE nanostore_retention_policy (id TEXT, retention_days INT,
             cold_tier_retention_days INT, source TEXT, applied_by_holder_id TEXT,
             applied_retention_days INT, applied_cold_tier_retention_days INT)";
        let new = "ALTER TABLE nanostore_retention_policy ADD hot_tier_forever BOOL NOT NULL DEFAULT FALSE,
             ADD cold_tier_forever BOOL NOT NULL DEFAULT FALSE,
             ADD applied_hot_tier_forever BOOL NOT NULL DEFAULT FALSE,
             ADD applied_cold_tier_forever BOOL NOT NULL DEFAULT FALSE,
             ADD hot_tier_source TEXT NOT NULL DEFAULT 'deployment',
             ADD cold_tier_source TEXT NOT NULL DEFAULT 'deployment'";
        let row = |days: i32, source: &str| {
            format!("INSERT INTO nanostore_retention_policy (id, retention_days, source) VALUES ('default', {days}, '{source}')")
        };
        let set = |s: &str| format!("UPDATE nanostore_retention_policy SET {s}");
        for (sql, want) in [
            (old.to_string(), 30),
            (row(90, "ui"), 90),
            (set("source = 'deployment'"), 30),
            (new.to_string(), 30),
            (set("hot_tier_source = 'ui'"), 90),
            (set("hot_tier_forever = TRUE, retention_days = 3650"), 0),
            ("DELETE FROM nanostore_retention_policy".to_string(), 30),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql.clone())).execute(&pool).await.unwrap();
            syncer.hydrate_retention_policy().await.unwrap();
            assert_eq!(otel.retention_days(), want, "{sql}");
        }
        assert_eq!(otel.flush_and_maintain().unwrap().ttl_eviction.span_segments_evicted, 1);
    }

    #[test]
    fn build_source_timezone_map_resolves_unique_and_skips_conflicts() {
        let rows = vec![
            ("Okta".to_string(), "America/New_York".to_string()),
            ("okta".to_string(), "America/New_York".to_string()),
            ("cisco_asa".to_string(), "UTC".to_string()),
            ("cisco_asa".to_string(), "Europe/London".to_string()),
            ("".to_string(), "UTC".to_string()),
            ("empty_tz".to_string(), "   ".to_string()),
        ];
        let map = build_source_timezone_map(&rows);
        assert_eq!(map.len(), 1);
        assert_eq!(map.get("okta").map(String::as_str), Some("America/New_York"));
        assert!(!map.contains_key("cisco_asa"));
    }

    #[test]
    fn parse_gdpr_mode_maps_redact_and_defaults_drop() {
        assert_eq!(parse_gdpr_mode("redact"), GdprErasureMode::RedactFields);
        assert_eq!(
            parse_gdpr_mode("REDACT_IN_PLACE"),
            GdprErasureMode::RedactFields
        );
        assert_eq!(parse_gdpr_mode("drop"), GdprErasureMode::DropMatchingRows);
        assert_eq!(
            parse_gdpr_mode("unknown"),
            GdprErasureMode::DropMatchingRows
        );
    }

    #[test]
    fn resolve_ingest_advertise_url_rejects_unspecified_and_loopback_binds() {
        assert!(is_non_routable_bind_url("http://0.0.0.0:18080"));
        assert!(is_non_routable_bind_url("http://[::]:18080"));
        assert!(is_non_routable_bind_url("http://127.0.0.1:18080"));
        assert!(is_non_routable_bind_url("http://localhost:18080"));
        assert!(!is_non_routable_bind_url("http://nano-ocsf-ingest-1:18080"));
        assert!(!is_non_routable_bind_url(
            "https://nano-nanostore-ingest-0.nano-nanostore-ingest-headless.nano.svc.cluster.local:18080"
        ));
    }

    #[test]
    fn dynamic_token_store_usage_deltas_round_trip_and_restore() {
        let store = DynamicIngestTokenStore::new();
        let hash = "a".repeat(64);
        store
            .replace_tokens(vec![DynamicIngestToken {
                id: "11111111-1111-1111-1111-111111111111".to_string(),
                token_hash: hash,
                source_type: None,
                tenant_id: Some("default".to_string()),
                enabled: true,
                ingest_mode: IngestMode::Standard,
                skip_enrichment: None,
                skip_pipelines: None,
            }])
            .unwrap();
        store.record_credential_request("11111111-1111-1111-1111-111111111111");
        store.record_credential_request("11111111-1111-1111-1111-111111111111");
        let drained = store.take_usage_deltas();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].1, 2);
        assert!(drained[0].2 > 0);
        assert!(store.take_usage_deltas().is_empty());

        // Simulate PG failure -> restore preserves count cleanly.
        store.restore_usage_deltas(&drained);
        store.record_credential_request("11111111-1111-1111-1111-111111111111");
        let drained2 = store.take_usage_deltas();
        assert_eq!(drained2.len(), 1);
        assert_eq!(drained2[0].1, 3);
    }

    /// P2-04 (R2): Dirty shutdown signal recovery interval MUST compute the MINIMUM event
    /// timestamp across ALL remaining unsent signals in the queue (including out-of-order
    /// timestamps and signals past the first `MAX_TIER0_DRAIN_LIMIT` page), never just the first
    /// pending sequence!
    #[test]
    fn astra_r2_p2_04_dirty_shutdown_uses_minimum_outstanding_event_timestamp() {
        use crate::detection::Tier0Match;
        use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        let make_rec_and_match = |event_ts: i64, ingest_ts: i64, seed: u64| {
            let payload = serde_json::json!({
                "class_uid": 3002,
                "message": format!("sig-{seed}")
            });
            let rec = OcsfRecord {
                id: mint_uuidv8(event_ts, 3002, 1, seed),
                event_time_ms: event_ts,
                ingest_time_ms: ingest_ts,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "p2_04".to_string(),
                payload,
                wire_bytes: 32,
                matched_rule_ids: Vec::new(),
            };
            let m = Tier0Match {
                record_index: 0,
                event_id: rec.id,
                event_time_ms: event_ts,
                ingest_time_ms: ingest_ts,
                class_uid: 3002,
                rule_id: 42,
                rule_uid: "rule-p2-04-min".to_string(),
                rule_name: "P2-04 Min Timestamp".to_string(),
                severity: "high".to_string(),
                computed_fields: None,
            };
            (rec, m)
        };

        // 1. Out-of-order timestamps within a small ring: first pending seq has the NEWEST
        //    timestamp (T+10_000), while a later sequence has a much OLDER timestamp (T-90_000)!
        let base_ts: i64 = 1_750_000_000_000;
        let ring = Tier0SignalRingBuffer::with_capacity(64);
        for (i, (ev_ts, ing_ts)) in [
            (base_ts + 10_000, base_ts + 10_000),
            (base_ts + 5_000, base_ts + 5_000),
            (base_ts - 90_000, base_ts + 10_500), // Oldest event_time_ms is seq #3!
            (base_ts + 20_000, base_ts + 20_000),
        ]
        .into_iter()
        .enumerate()
        {
            let (rec, m) = make_rec_and_match(ev_ts, ing_ts, i as u64 + 1);
            ring.push_matches("default", std::slice::from_ref(&rec), &[m]);
        }
        let (pending, _evicted, _max_seq, min_ts) = scan_pending_tier0_signals_min_ts(&ring, 0);
        assert_eq!(pending, 4);
        assert_eq!(
            min_ts,
            Some(base_ts - 90_000),
            "must return MINIMUM event timestamp across all remaining unsent signals, not first seq"
        );

        // 2. Multi-page queue (> MAX_TIER0_DRAIN_LIMIT = 2,000 entries): put the true minimum
        //    timestamp on PAGE 2 (entry #2,050) to prove pagination scans the ENTIRE queue!
        let large_ring = Tier0SignalRingBuffer::with_capacity(2_500);
        let page2_min_ts = base_ts - 500_000;
        for i in 0..2_100u64 {
            let ev_ts = if i == 2_050 {
                page2_min_ts
            } else {
                base_ts + (i as i64) * 10
            };
            let (rec, m) = make_rec_and_match(ev_ts, base_ts + 1_000, i + 1);
            large_ring.push_matches("default", std::slice::from_ref(&rec), &[m]);
        }
        let (pending_large, _evicted_large, _max_large, min_ts_large) =
            scan_pending_tier0_signals_min_ts(&large_ring, 0);
        assert_eq!(pending_large, 2_100);
        assert_eq!(
            min_ts_large,
            Some(page2_min_ts),
            "must paginate across MAX_TIER0_DRAIN_LIMIT to capture minimum event timestamp on page 2"
        );
    }

    #[test]
    fn rc3_ws3_forged_parser_hydration_mixed_case_acme_survives_second_cycle_after_unrelated_bump() {
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = tmp.path().join("auto_parsers");
        let reg = ParserRegistry::new();
        let forge = ForgeAutoSynthesizer::offline();

        let samples = crate::ingest::forge_bridge::tests::unknown_http_samples();
        let acme_yaml = crate::ingest::forge_bridge::tests::versioned_http_parser_yaml(
            "acme_sync_ocsf",
            "v1-acme",
            &samples,
        );
        let fp = crate::ingest::fingerprint::structural_fingerprint(&samples[0]);

        // Cycle 1: PG has a legacy mixed-case row `("Acme", "acme_sync_ocsf")` at rev 1 alongside
        // an unrelated row `("beta", "beta_other_ocsf")` at rev 1.
        let mut pg_forged_parsers: HashMap<(String, String), (i64, String, String)> = HashMap::new();
        let acme_key = canonical_forged_parser_key("Acme", "acme_sync_ocsf");
        let beta_key = canonical_forged_parser_key("beta", "beta_other_ocsf");
        assert_eq!(acme_key, ("acme".to_string(), "acme_sync_ocsf".to_string()));

        // Promote `"Acme"` through ForgeAutoSynthesizer (which normalizes tracked `tenant_id` to `"acme"`).
        let res = forge
            .promote_parser_yaml_with_replace_mode(
                &reg,
                &acme_yaml,
                Some("Acme"),
                Some(&fp),
                std::slice::from_ref(&fp),
                Some("acme_sync"),
                &[],
                Some("pg_control_plane_sync"),
                Some(&auto_dir),
                false,
                false,
                true,
            )
            .expect("promote mixed-case Acme parser");
        assert!(res.promoted, "promote failed: {:?}", res.rejection_reason);
        pg_forged_parsers.insert(acme_key.clone(), (1, "active".into(), "sig-acme-1".into()));
        pg_forged_parsers.insert(beta_key.clone(), (1, "active".into(), "sig-beta-1".into()));

        // Verify local tracked key is normalized to `"acme"`.
        let local_after_cycle1 = local_tracked_forged_parser_keys(&forge.list_tracked_parsers());
        assert!(local_after_cycle1.contains(&acme_key));

        // Cycle 2: Unrelated `beta` parser bumps to rev 2 so fingerprint changes and full
        // reconciliation runs again while `"Acme"` stays at rev 1.
        let mut desired_cycle2: HashMap<(String, String), (i64, String, String)> = HashMap::new();
        desired_cycle2.insert(
            canonical_forged_parser_key("Acme", "acme_sync_ocsf"),
            (1, "active".into(), "sig-acme-1".into()),
        );
        desired_cycle2.insert(
            canonical_forged_parser_key("beta", "beta_other_ocsf"),
            (2, "active".into(), "sig-beta-2".into()),
        );

        let to_apply_cycle2: Vec<_> = desired_cycle2
            .iter()
            .filter(|(k, sig)| pg_forged_parsers.get(*k) != Some(*sig))
            .map(|(k, _)| k.clone())
            .collect();
        let to_remove_cycle2 = compute_forged_parser_to_remove(
            &desired_cycle2,
            &pg_forged_parsers,
            &local_after_cycle1,
        );

        assert_eq!(
            to_apply_cycle2,
            vec![beta_key.clone()],
            "only unrelated bumped beta parser should re-apply; Acme must remain idempotent"
        );
        assert!(
            to_remove_cycle2.is_empty(),
            "mixed-case Acme parser MUST NOT be marked for removal on second hydration cycle: {to_remove_cycle2:?}"
        );
        assert!(
            forge
                .get_tracked_record_for_tenant("acme", "acme_sync_ocsf")
                .is_some(),
            "Acme parser must remain loaded locally"
        );

        // Cycle 3: When PG actually removes `"Acme"`, `to_remove` MUST include `("acme", "acme_sync_ocsf")`.
        desired_cycle2.remove(&acme_key);
        let to_remove_cycle3 = compute_forged_parser_to_remove(
            &desired_cycle2,
            &pg_forged_parsers,
            &local_after_cycle1,
        );
        assert_eq!(to_remove_cycle3, vec![acme_key]);
    }
}
