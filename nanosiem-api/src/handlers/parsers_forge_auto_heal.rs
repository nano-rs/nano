// SPDX-License-Identifier: AGPL-3.0-or-later

//! Leader-only autonomous `nano/etch` parser self-healing controller (`nano-jobs`).
//!
//! Runs periodically after PostgreSQL `forged_parsers` reconciliation on `nano/spool`
//! deployments whenever `Settings -> nano/etch Auto-Heal` is enabled (**ON by default**,
//! toggleable via `GET`/`PUT /api/settings/etch-auto-heal`, or locked off via
//! `NANO_ETCH_AUTO_HEAL_ENABLED=false`).
//!
//! What it heals automatically (strictly through all 5 OCSF 1.10.0 validation gates):
//! 1. **Schema-drifted parsers (`drift_telemetry`):** Evaluates each parser's live 1h/24h
//!    [`DriftPolicy`] (Base Event fallback spike `> 15%` or novel unmapped key spike `> 25%`
//!    over `>= 100` events and `>= 5` drift samples). Runs golden-sample non-regression-gated
//!    drift repair (`forge_repair_inner_with_store`) as a tenant-scoped overlay, persists a new
//!    immutable revision in PostgreSQL `forged_parsers`, and fans out `< 1 ms` hot-swap.
//! 2. **Quarantined named unknown sources (`quarantined_entries`):** When a concrete,
//!    non-reserved `source_hint` accumulates at least `min_quarantine_samples` events (default
//!    `10`) and at least 3 raw samples without an active or operator-disabled parser, synthesizes
//!    a 5-Gate-verified OCSF 1.10.0 parser (`forge_synth_inner_with_store`), persists rev 1 in
//!    PostgreSQL `forged_parsers`, and hot-swaps live.
//!
//! Safety rails:
//! - Defaults to deterministic offline synthesis (`provider = "offline"`, $0 LLM cost, air-gap
//!   safe) unless `use_ai_provider = true` is explicitly opted in from Settings.
//! - Never re-enables or overwrites a parser an operator set to `status = 'disabled'`.
//! - Never overwrites global built-in parsers destructively (`allow_global_builtin_override = false`).
//! - Enforces a per-cycle cap (`MAX_HEALS_PER_CYCLE = 2`), a Postgres-persisted daily cap
//!   (`max_heals_per_day`, default `20`), a per-key 1-hour promotion cooldown (flap breaker),
//!   and a 15-minute failure backoff.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use axum::http::StatusCode;
use chrono::Utc;
use nano_spool::ingest::fingerprint::{normalize_quarantine_source_hint, QuarantinedEntrySummary};
use nano_spool::ingest::forge_bridge::{
    DriftPolicy, DriftTriggerReason, ForgeAutoSynthesizer, DEFAULT_MIN_PROMOTE_INTERVAL_SECS,
};
use nano_spool::ingest::registry::ParserDriftSnapshot;
use nanosiem_core::audit::{AuditEvent, AuditSource};
use nanosiem_core::auth::{permissions, TokenClaims};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::error::ApiError;
use crate::handlers::parsers_forge::{
    canonical_forged_parser_name, forge_repair_inner_with_store_guarded,
    forge_synth_inner_with_stores_and_backparse_guarded, is_valid_tenant_scope,
    proxy_get_to_ingest, resolve_auto_parsers_dirs, resolve_builtin_parsers_dirs,
    resolve_deployment_tenant_id, resolve_existing_parser_yaml_in_dirs, resolve_forge_selection,
    resolve_internal_control_token, sanitize_safe_path_segment, try_derive_tenant_id,
    ExpectedForgeRowState,
    ForgeRegistryStore, ParsersForgeRepairRequest, ParsersForgeSynthRequest, PgForgeRegistryStore,
    ServiceLogSourceStore, PARSER_FORGE_PROMOTED, PARSER_FORGE_REPAIRED, PROXY_FAST_TIMEOUT_SECS,
};
use crate::handlers::settings::etch_auto_heal::{
    env_auto_heal_override, load_etch_auto_heal_state, load_pg_utc_date,
    record_etch_auto_heal_cycle_telemetry, resolve_effective_enabled,
    try_reserve_etch_auto_heal_attempt,
};
use crate::handlers::AuditExt;
use crate::middleware::AuthContext;
use crate::state::AppState;

/// Maximum auto-heal promotions attempted in any single 60-second leader tick.
pub const MAX_HEALS_PER_CYCLE: usize = 2;
/// Outer wall-clock deadline for one `run_etch_auto_heal_cycle` pass (`P2-06`).
pub const ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS: u64 = 240;
/// Maximum wall-clock budget granted to a single synthesis/repair attempt (`P2-06`).
pub const MAX_AUTO_HEAL_ATTEMPT_SECS: u64 = 180;
/// Minimum remaining cycle deadline required before dispatching another attempt (`P2-06`).
pub const MIN_AUTO_HEAL_ATTEMPT_BUDGET_SECS: u64 = 15;
/// Bounded per-target lease TTL so crashed/cancelled cycles never strand a target forever (`P2-06`).
pub const AUTO_HEAL_LEASE_TTL_SECS: i64 = 240;
/// Minimum raw sample lines needed before auto-forging a quarantined source.
pub const MIN_QUARANTINE_SAMPLE_LINES: usize = 3;
/// Maximum raw sample lines passed into a single synthesis/repair call.
pub const MAX_AUTO_HEAL_SAMPLES: usize = 12;
/// Initial cooldown after a failed/rejected auto-heal attempt before retrying the same target (15 min).
pub const FAILURE_BACKOFF_SECS: i64 = 900;
/// Exponential backoff schedule for consecutive failed/rejected auto-heal attempts:
/// 15m -> 30m -> 1h -> 2h -> 6h -> 24h (circuit breaker open).
pub const FAILURE_BACKOFF_SCHEDULE_SECS: &[i64] = &[900, 1800, 3600, 7200, 21_600, 86_400];
/// Consecutive failure count at which the circuit breaker opens for 24 hours.
pub const CIRCUIT_BREAKER_THRESHOLD: u32 = 6;
/// Circuit-breaker open duration once [`CIRCUIT_BREAKER_THRESHOLD`] consecutive failures occur.
pub const CIRCUIT_BREAKER_OPEN_SECS: i64 = 86_400;
/// Maximum entries kept in the in-memory cooldown tracker.
const MAX_TRACKED_KEYS: usize = 2048;

/// Compute the exponential failure backoff duration in seconds for the given consecutive failure count.
pub fn backoff_secs_for_failures(consecutive_failures: u32) -> i64 {
    let idx = consecutive_failures
        .saturating_sub(1)
        .min((FAILURE_BACKOFF_SCHEDULE_SECS.len() - 1) as u32) as usize;
    FAILURE_BACKOFF_SCHEDULE_SECS[idx]
}

/// Per-target exponential backoff and circuit-breaker state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureBackoffEntry {
    pub consecutive_failures: u32,
    pub last_failed_at_secs: i64,
    pub next_retry_after_secs: i64,
    pub circuit_open_until_secs: Option<i64>,
}

impl FailureBackoffEntry {
    pub fn is_active(&self, now_secs: i64) -> bool {
        now_secs < self.next_retry_after_secs
            || self
                .circuit_open_until_secs
                .is_some_and(|until| now_secs < until)
    }

    pub fn next_from_failure(prior_failures: u32, now_secs: i64) -> Self {
        let consecutive_failures = prior_failures.saturating_add(1);
        let delay = backoff_secs_for_failures(consecutive_failures);
        let next_retry_after_secs = now_secs.saturating_add(delay);
        let circuit_open_until_secs = if consecutive_failures >= CIRCUIT_BREAKER_THRESHOLD {
            Some(now_secs.saturating_add(CIRCUIT_BREAKER_OPEN_SECS))
        } else {
            None
        };
        Self {
            consecutive_failures,
            last_failed_at_secs: now_secs,
            next_retry_after_secs,
            circuit_open_until_secs,
        }
    }
}

/// Source hints that must never be auto-forged from quarantine (unassigned, internal, or natively
/// decoded in Rust by `nano/spool`).
const RESERVED_OR_NATIVE_SOURCE_HINTS: &[&str] = &[
    "",
    "unknown",
    "default",
    "raw",
    "generic",
    "audit",
    "findings",
    "nano_upgrade_smoke",
    "otlp",
    "otlp_log",
    "otlp_logs",
    "opentelemetry",
    "opentelemetry_logs",
    "otel_logs",
];

/// Summary of a single `run_etch_auto_heal_cycle` pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EtchAutoHealCycleReport {
    pub skipped_disabled: bool,
    pub skipped_no_ingest: bool,
    pub skipped_budget_exhausted: bool,
    pub drift_repaired: usize,
    pub quarantine_forged: usize,
    pub attempted_failed: usize,
    pub last_action: Option<String>,
}

/// Bounded per-key promotion cooldown (flap breaker), active attempt leases, and exponential
/// failure backoff state.
#[derive(Debug, Default)]
pub struct EtchAutoHealTracker {
    promoted_at_secs: HashMap<String, i64>,
    failed_entries: HashMap<String, FailureBackoffEntry>,
    /// Active per-target leases (`target_key -> lease_expires_at_secs`, `P2-06`).
    active_leases: HashMap<String, i64>,
}

impl EtchAutoHealTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquire a bounded in-memory lease for `key` if not currently held by another attempt (`P2-06`).
    pub fn try_acquire_lease(&mut self, key: String, now_secs: i64, ttl_secs: i64) -> bool {
        self.evict_if_full();
        if let Some(&until) = self.active_leases.get(&key) {
            if now_secs < until {
                return false;
            }
        }
        let expires = now_secs.saturating_add(ttl_secs.max(1));
        self.active_leases.insert(key, expires);
        true
    }

    pub fn release_lease(&mut self, key: &str) {
        self.active_leases.remove(key);
    }

    pub fn is_lease_active(&self, key: &str, now_secs: i64) -> bool {
        self.active_leases
            .get(key)
            .is_some_and(|&until| now_secs < until)
    }

    pub fn lease_expires_at(&self, key: &str) -> Option<i64> {
        self.active_leases.get(key).copied()
    }

    pub fn is_in_cooldown(&self, key: &str, now_secs: i64) -> bool {
        if self.is_lease_active(key, now_secs) {
            return true;
        }
        let promote_cd = DEFAULT_MIN_PROMOTE_INTERVAL_SECS as i64;
        if let Some(&ts) = self.promoted_at_secs.get(key) {
            if now_secs.saturating_sub(ts) < promote_cd {
                return true;
            }
        }
        if let Some(entry) = self.failed_entries.get(key) {
            if entry.is_active(now_secs) {
                return true;
            }
        }
        false
    }

    pub fn consecutive_failures(&self, key: &str) -> u32 {
        self.failed_entries
            .get(key)
            .map_or(0, |e| e.consecutive_failures)
    }

    pub fn seed_failure_entry(&mut self, key: String, entry: FailureBackoffEntry) {
        self.evict_if_full();
        self.failed_entries.insert(key, entry);
    }

    pub fn record_promoted(&mut self, key: String, now_secs: i64) {
        self.evict_if_full();
        self.failed_entries.remove(&key);
        self.promoted_at_secs.insert(key, now_secs);
    }

    pub fn record_failed(&mut self, key: String, now_secs: i64) -> FailureBackoffEntry {
        self.evict_if_full();
        let prior = self.consecutive_failures(&key);
        let entry = FailureBackoffEntry::next_from_failure(prior, now_secs);
        self.failed_entries.insert(key, entry);
        entry
    }

    pub fn record_failed_with_prior(
        &mut self,
        key: String,
        prior_failures: u32,
        now_secs: i64,
    ) -> FailureBackoffEntry {
        self.evict_if_full();
        let prior = self.consecutive_failures(&key).max(prior_failures);
        let entry = FailureBackoffEntry::next_from_failure(prior, now_secs);
        self.failed_entries.insert(key, entry);
        entry
    }

    fn evict_if_full(&mut self) {
        if self.promoted_at_secs.len() >= MAX_TRACKED_KEYS {
            if let Some(oldest) = self
                .promoted_at_secs
                .iter()
                .min_by_key(|(_, &v)| v)
                .map(|(k, _)| k.clone())
            {
                self.promoted_at_secs.remove(&oldest);
            }
        }
        if self.failed_entries.len() >= MAX_TRACKED_KEYS {
            if let Some(oldest) = self
                .failed_entries
                .iter()
                .min_by_key(|(_, v)| v.last_failed_at_secs)
                .map(|(k, _)| k.clone())
            {
                self.failed_entries.remove(&oldest);
            }
        }
        if self.active_leases.len() >= MAX_TRACKED_KEYS {
            if let Some(oldest) = self
                .active_leases
                .iter()
                .min_by_key(|(_, &v)| v)
                .map(|(k, _)| k.clone())
            {
                self.active_leases.remove(&oldest);
            }
        }
    }
}

/// NEW-P2-01: ONLY allow pre-migration lease fallback on SQLSTATE `42P01` (`undefined_table`).
/// NEVER treat `42703` (`undefined_column` — partially migrated / drifted schema) as a benign
/// pre-migration fallback; fail closed on schema drift!
fn is_pg_undefined_table_code(code: Option<&str>) -> bool {
    code == Some("42P01")
}

fn is_pg_undefined_table(err: &sqlx::Error) -> bool {
    is_pg_undefined_table_code(err.as_database_error().and_then(|d| d.code()).as_deref())
}

fn yaml_sha256_hex(yaml: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(yaml.as_bytes());
    hex::encode(hasher.finalize())
}

/// Compute remaining wall-clock budget for a single auto-heal attempt given the cycle's outer
/// deadline (`P2-06`). Returns `None` when fewer than [`MIN_AUTO_HEAL_ATTEMPT_BUDGET_SECS`] remain.
pub(crate) fn compute_attempt_timeout_budget(
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(now);
    if remaining < Duration::from_secs(MIN_AUTO_HEAL_ATTEMPT_BUDGET_SECS) {
        return None;
    }
    Some(remaining.min(Duration::from_secs(MAX_AUTO_HEAL_ATTEMPT_SECS)))
}

/// Acquire a bounded per-target Postgres lease in `etch_auto_heal_leases` (migration 426, `P2-06`).
/// Returns `true` when acquired (or when the table does not exist yet during N-1 rolling upgrades).
/// Acquire a fenced per-`(tenant_id, target_key)` auto-heal lease in PostgreSQL (`P2-06`,
/// `NEW-P2-01`), returning `Some(claim_token)` when acquired.
///
/// - Generates a unique UUID `claim_token` per acquisition so an expired former owner can NEVER
///   mark a successor worker's active lease terminal.
/// - Returns `Some(String::new())` ONLY on explicit `42P01` (pre-migration database lacking
///   `etch_auto_heal_leases`) for rolling-upgrade compatibility.
/// - Fails CLOSED (`None`) on any real SQL/connection/constraint error on a migrated database!
async fn try_acquire_pg_heal_lease(
    pool: &PgPool,
    tenant_id: &str,
    target_key: &str,
    phase: &str,
    ttl_secs: i64,
) -> Option<String> {
    let lease_secs = ttl_secs.max(1);
    let claim_token = Uuid::new_v4().to_string();
    let res = sqlx::query(
        r#"
        INSERT INTO etch_auto_heal_leases (
            tenant_id,
            target_key,
            phase,
            status,
            claim_token,
            started_at,
            lease_expires_at,
            updated_at
        )
        VALUES ($1, $2, $3, 'in_progress', $4, NOW(), NOW() + make_interval(secs => $5::DOUBLE PRECISION), NOW())
        ON CONFLICT (tenant_id, target_key) DO UPDATE SET
            phase = EXCLUDED.phase,
            status = 'in_progress',
            claim_token = EXCLUDED.claim_token,
            started_at = NOW(),
            lease_expires_at = EXCLUDED.lease_expires_at,
            updated_at = NOW()
        WHERE etch_auto_heal_leases.status <> 'in_progress'
           OR etch_auto_heal_leases.lease_expires_at <= NOW()
        "#,
    )
    .bind(tenant_id)
    .bind(target_key)
    .bind(phase)
    .bind(&claim_token)
    .bind(lease_secs as f64)
    .execute(pool)
    .await;

    match res {
        Ok(done) if done.rows_affected() > 0 => Some(claim_token),
        Ok(_) => None,
        Err(err) if is_pg_undefined_table(&err) => Some(String::new()),
        Err(err) => {
            tracing::error!(
                tenant_id,
                target_key,
                error = %err,
                "failed acquiring etch_auto_heal_leases row in Postgres; failing closed (NEW-P2-01)"
            );
            None
        }
    }
}

/// Mark a Postgres `etch_auto_heal_leases` row finished with a terminal outcome ONLY if the
/// caller still owns `claim_token` (`P2-06`, `NEW-P2-01`). Returns `true` if updated.
async fn finish_pg_heal_lease(
    pool: &PgPool,
    tenant_id: &str,
    target_key: &str,
    claim_token: &str,
    status: &str,
) -> bool {
    if claim_token.is_empty() {
        return false;
    }
    let res = sqlx::query(
        r#"
        UPDATE etch_auto_heal_leases
        SET status = $3,
            lease_expires_at = NOW(),
            updated_at = NOW()
        WHERE tenant_id = $1
          AND target_key = $2
          AND claim_token = $4
        "#,
    )
    .bind(tenant_id)
    .bind(target_key)
    .bind(status)
    .bind(claim_token)
    .execute(pool)
    .await;

    match res {
        Ok(done) => {
            if done.rows_affected() == 0 {
                tracing::warn!(
                    tenant_id,
                    target_key,
                    status,
                    "stale auto-heal owner attempted to finish etch_auto_heal_leases row after lease takeover; ignoring (NEW-P2-01)"
                );
                false
            } else {
                true
            }
        }
        Err(err) => {
            if !is_pg_undefined_table(&err) {
                tracing::warn!(
                    tenant_id,
                    target_key,
                    status,
                    error = %err,
                    "failed finishing etch_auto_heal_leases row in Postgres"
                );
            }
            false
        }
    }
}

fn truncate_error_summary(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_string()
}

fn samples_digest(samples: &[String]) -> String {
    let mut hasher = Sha256::new();
    for s in samples {
        hasher.update(s.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

async fn load_pg_backoff(
    pool: &PgPool,
    tenant_id: &str,
    target_key: &str,
) -> Option<FailureBackoffEntry> {
    let res = sqlx::query(
        r#"
        SELECT
            consecutive_failures,
            EXTRACT(EPOCH FROM updated_at)::BIGINT AS updated_secs,
            EXTRACT(EPOCH FROM next_retry_after)::BIGINT AS next_retry_secs,
            EXTRACT(EPOCH FROM circuit_open_until)::BIGINT AS circuit_until_secs
        FROM etch_auto_heal_backoff
        WHERE tenant_id = $1 AND target_key = $2
        "#,
    )
    .bind(tenant_id)
    .bind(target_key)
    .fetch_optional(pool)
    .await;

    match res {
        Ok(Some(row)) => {
            let consecutive_failures = row
                .try_get::<i32, _>("consecutive_failures")
                .unwrap_or(0)
                .max(0) as u32;
            let last_failed_at_secs = row.try_get::<i64, _>("updated_secs").unwrap_or(0);
            let next_retry_after_secs = row.try_get::<i64, _>("next_retry_secs").unwrap_or(0);
            let circuit_open_until_secs = row
                .try_get::<Option<i64>, _>("circuit_until_secs")
                .ok()
                .flatten();
            Some(FailureBackoffEntry {
                consecutive_failures,
                last_failed_at_secs,
                next_retry_after_secs,
                circuit_open_until_secs,
            })
        }
        Ok(None) => None,
        Err(err) if is_pg_undefined_table(&err) => None,
        Err(err) => {
            tracing::warn!(
                tenant_id,
                target_key,
                error = %err,
                "failed reading etch_auto_heal_backoff from Postgres; falling back to in-memory tracker"
            );
            None
        }
    }
}

async fn persist_pg_backoff_failure(
    pool: &PgPool,
    tenant_id: &str,
    target_key: &str,
    entry: FailureBackoffEntry,
    sample_hash: Option<&str>,
    last_error: &str,
) {
    let err_summary = truncate_error_summary(last_error, 512);
    let res = sqlx::query(
        r#"
        INSERT INTO etch_auto_heal_backoff (
            tenant_id,
            target_key,
            consecutive_failures,
            next_retry_after,
            circuit_open_until,
            last_sample_hash,
            last_error,
            updated_at
        )
        VALUES (
            $1,
            $2,
            $3,
            to_timestamp($4::DOUBLE PRECISION),
            CASE WHEN $5::BIGINT IS NOT NULL THEN to_timestamp($5::DOUBLE PRECISION) ELSE NULL END,
            $6,
            $7,
            NOW()
        )
        ON CONFLICT (tenant_id, target_key) DO UPDATE SET
            consecutive_failures = GREATEST(etch_auto_heal_backoff.consecutive_failures + 1, EXCLUDED.consecutive_failures),
            next_retry_after = GREATEST(etch_auto_heal_backoff.next_retry_after, EXCLUDED.next_retry_after),
            circuit_open_until = COALESCE(EXCLUDED.circuit_open_until, etch_auto_heal_backoff.circuit_open_until),
            last_sample_hash = EXCLUDED.last_sample_hash,
            last_error = EXCLUDED.last_error,
            updated_at = NOW()
        "#,
    )
    .bind(tenant_id)
    .bind(target_key)
    .bind(entry.consecutive_failures as i32)
    .bind(entry.next_retry_after_secs)
    .bind(entry.circuit_open_until_secs)
    .bind(sample_hash)
    .bind(&err_summary)
    .execute(pool)
    .await;

    if let Err(err) = res {
        if !is_pg_undefined_table(&err) {
            tracing::warn!(
                tenant_id,
                target_key,
                error = %err,
                "failed persisting etch_auto_heal_backoff failure in Postgres"
            );
        }
    }
}

async fn clear_pg_backoff(pool: &PgPool, tenant_id: &str, target_key: &str) {
    let res = sqlx::query(
        "DELETE FROM etch_auto_heal_backoff WHERE tenant_id = $1 AND target_key = $2",
    )
    .bind(tenant_id)
    .bind(target_key)
    .execute(pool)
    .await;

    if let Err(err) = res {
        if !is_pg_undefined_table(&err) {
            tracing::warn!(
                tenant_id,
                target_key,
                error = %err,
                "failed clearing etch_auto_heal_backoff in Postgres after successful heal"
            );
        }
    }
}

/// Evaluate whether a live [`ParserDriftSnapshot`] meets [`DriftPolicy`] thresholds.
///
/// Mirrors `ForgeBridge::evaluate_drift`: prefers the 1-hour sliding window once it holds at
/// least `policy.min_events` so high historical event totals cannot mask fresh schema drift.
pub fn evaluate_drift_snapshot(
    snapshot: &ParserDriftSnapshot,
    policy: &DriftPolicy,
) -> DriftTriggerReason {
    // If the snapshot carries a last-observation timestamp and both sliding windows have
    // decayed to zero (parser has been idle >24h), do not resurrect historical lifetime totals.
    if snapshot.window_1h_events == 0
        && snapshot.window_24h_events == 0
        && snapshot.last_observed_ms.is_some()
    {
        return DriftTriggerReason::None;
    }

    let (win_total, win_fallbacks, win_spikes) = if snapshot.window_1h_events >= policy.min_events {
        (
            snapshot.window_1h_events,
            snapshot.window_1h_fallbacks,
            snapshot.window_1h_spikes,
        )
    } else if snapshot.window_24h_events >= policy.min_events {
        (
            snapshot.window_24h_events,
            snapshot.window_24h_fallbacks,
            snapshot.window_24h_spikes,
        )
    } else {
        (
            snapshot.total_events,
            snapshot.base_event_fallbacks,
            snapshot.unmapped_key_spike_events,
        )
    };

    if win_total < policy.min_events {
        return DriftTriggerReason::None;
    }

    let fallback_samples_len = if !snapshot.fallback_samples.is_empty() {
        snapshot.fallback_samples.len()
    } else {
        snapshot.unmapped_key_spike_samples.len()
    };
    let unmapped_samples_len = snapshot.unmapped_key_spike_samples.len();

    let fallback_ratio = win_fallbacks as f64 / win_total as f64;
    let unmapped_spike_ratio = win_spikes as f64 / win_total as f64;
    let fallback_hit = fallback_ratio > policy.max_fallback_ratio
        && fallback_samples_len >= policy.min_drift_samples;
    let unmapped_hit = unmapped_spike_ratio > policy.max_unmapped_spike_ratio
        && snapshot.novel_unmapped_keys.len() >= policy.min_novel_unmapped_keys
        && unmapped_samples_len >= policy.min_drift_samples;

    match (fallback_hit, unmapped_hit) {
        (true, true) => DriftTriggerReason::Combined {
            fallback_ratio,
            unmapped_spike_ratio,
            novel_keys: snapshot.novel_unmapped_keys.clone(),
        },
        (true, false) => DriftTriggerReason::BaseEventFallbackSpike {
            fallback_ratio,
            threshold: policy.max_fallback_ratio,
            fallbacks: win_fallbacks,
            total_events: win_total,
        },
        (false, true) => DriftTriggerReason::UnmappedKeySpike {
            unmapped_spike_ratio,
            threshold: policy.max_unmapped_spike_ratio,
            spike_events: win_spikes,
            total_events: win_total,
            novel_keys: snapshot.novel_unmapped_keys.clone(),
        },
        (false, false) => DriftTriggerReason::None,
    }
}

/// Normalize and validate a quarantined entry's `source_hint` for autonomous forging.
/// Returns `None` for missing, reserved, native-receiver, or unsafe path segments.
pub fn eligible_quarantine_source_hint(raw_hint: Option<&str>) -> Option<String> {
    let hint = raw_hint?.trim();
    if hint.is_empty() {
        return None;
    }
    let lowered = hint.to_ascii_lowercase();
    if RESERVED_OR_NATIVE_SOURCE_HINTS.contains(&lowered.as_str()) {
        return None;
    }
    // Reject obvious test/canary strings and invalid path segments.
    if lowered.starts_with("nanocutovercanary") {
        return None;
    }
    sanitize_safe_path_segment(hint)
}

fn system_auto_heal_auth(tenant_id: &str) -> AuthContext {
    let mut roles = vec!["system".to_string()];
    let trimmed = tenant_id.trim();
    // Always bind the explicit `tenant:<id>` role (even for `"default"`) so `derive_tenant_id`
    // matches `tenant_id` consistently even when `NANO_TENANT_ID` is set to a non-default tenant.
    if !trimmed.is_empty() {
        roles.push(format!("tenant:{trimmed}"));
    }
    AuthContext::from_jwt(TokenClaims {
        sid: None,
        iss: "nanosiem-etch-auto-heal".to_string(),
        aud: "nanosiem".to_string(),
        sub: Uuid::nil(),
        roles,
        permissions: vec![
            permissions::PARSERS_VIEW.to_string(),
            permissions::PARSERS_CREATE.to_string(),
            permissions::PARSERS_EDIT.to_string(),
        ],
        exp: i64::MAX,
        iat: 0,
        jti: Uuid::now_v7(),
        purpose: "internal_auto_heal".to_string(),
    })
}

fn select_auto_heal_samples(raw: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.len().min(MAX_AUTO_HEAL_SAMPLES));
    for line in raw {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
            if out.len() >= MAX_AUTO_HEAL_SAMPLES {
                break;
            }
        }
    }
    out
}

fn extend_unique_strings(target: &mut Vec<String>, incoming: Vec<String>, cap: Option<usize>) {
    let mut seen: HashSet<String> = target.iter().cloned().collect();
    for item in incoming {
        if let Some(max) = cap {
            if target.len() >= max {
                break;
            }
        }
        if seen.insert(item.clone()) {
            target.push(item);
        }
    }
}

fn recompute_drift_ratios(snap: &mut ParserDriftSnapshot) {
    if snap.window_1h_events == 0
        && snap.window_24h_events == 0
        && snap.last_observed_ms.is_some()
    {
        snap.fallback_ratio = 0.0;
        snap.unmapped_spike_ratio = 0.0;
        return;
    }
    let (denom, fb, sp) = if snap.window_1h_events > 0 {
        (
            snap.window_1h_events,
            snap.window_1h_fallbacks,
            snap.window_1h_spikes,
        )
    } else if snap.window_24h_events > 0 {
        (
            snap.window_24h_events,
            snap.window_24h_fallbacks,
            snap.window_24h_spikes,
        )
    } else {
        (
            snap.total_events,
            snap.base_event_fallbacks,
            snap.unmapped_key_spike_events,
        )
    };
    if denom > 0 {
        snap.fallback_ratio = fb as f64 / denom as f64;
        snap.unmapped_spike_ratio = sp as f64 / denom as f64;
    } else {
        snap.fallback_ratio = 0.0;
        snap.unmapped_spike_ratio = 0.0;
    }
}

fn merge_drift_snapshot(existing: &mut ParserDriftSnapshot, incoming: ParserDriftSnapshot) {
    const MAX_MERGED_SAMPLES: usize = 20;
    existing.auto_forged |= incoming.auto_forged;
    existing.total_events = existing.total_events.saturating_add(incoming.total_events);
    existing.base_event_fallbacks = existing
        .base_event_fallbacks
        .saturating_add(incoming.base_event_fallbacks);
    existing.unmapped_key_spike_events = existing
        .unmapped_key_spike_events
        .saturating_add(incoming.unmapped_key_spike_events);
    existing.window_1h_events = existing
        .window_1h_events
        .saturating_add(incoming.window_1h_events);
    existing.window_1h_fallbacks = existing
        .window_1h_fallbacks
        .saturating_add(incoming.window_1h_fallbacks);
    existing.window_1h_spikes = existing
        .window_1h_spikes
        .saturating_add(incoming.window_1h_spikes);
    existing.window_24h_events = existing
        .window_24h_events
        .saturating_add(incoming.window_24h_events);
    existing.window_24h_fallbacks = existing
        .window_24h_fallbacks
        .saturating_add(incoming.window_24h_fallbacks);
    existing.window_24h_spikes = existing
        .window_24h_spikes
        .saturating_add(incoming.window_24h_spikes);
    existing.baseline_initialized |= incoming.baseline_initialized;
    existing.warmup_target = existing.warmup_target.max(incoming.warmup_target);
    let combined_warmup = existing
        .warmup_events_seen
        .saturating_add(incoming.warmup_events_seen);
    existing.warmup_events_seen = if existing.warmup_target > 0 {
        combined_warmup.min(existing.warmup_target)
    } else {
        combined_warmup
    };
    existing.last_observed_ms = match (existing.last_observed_ms, incoming.last_observed_ms) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    extend_unique_strings(
        &mut existing.baseline_unmapped_keys,
        incoming.baseline_unmapped_keys,
        None,
    );
    extend_unique_strings(
        &mut existing.novel_unmapped_keys,
        incoming.novel_unmapped_keys,
        None,
    );
    extend_unique_strings(
        &mut existing.unmapped_key_spike_samples,
        incoming.unmapped_key_spike_samples,
        Some(MAX_MERGED_SAMPLES.max(MAX_AUTO_HEAL_SAMPLES)),
    );
    extend_unique_strings(
        &mut existing.fallback_samples,
        incoming.fallback_samples,
        Some(MAX_MERGED_SAMPLES.max(MAX_AUTO_HEAL_SAMPLES)),
    );
    recompute_drift_ratios(existing);
}

fn merge_quarantined_entry(
    existing: &mut QuarantinedEntrySummary,
    incoming: QuarantinedEntrySummary,
) {
    const MAX_MERGED_SAMPLES: usize = 20;
    existing.event_count = existing.event_count.saturating_add(incoming.event_count);
    existing.first_seen_ms = match (existing.first_seen_ms, incoming.first_seen_ms) {
        (a, b) if a > 0 && b > 0 => a.min(b),
        (a, _b) if a > 0 => a,
        (_, b) => b,
    };
    existing.last_seen_ms = existing.last_seen_ms.max(incoming.last_seen_ms);
    if existing
        .source_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        if let Some(hint) = incoming.source_hint {
            if !hint.trim().is_empty() {
                existing.source_hint = Some(hint);
            }
        }
    }
    extend_unique_strings(
        &mut existing.sample_lines,
        incoming.sample_lines,
        Some(MAX_MERGED_SAMPLES.max(MAX_AUTO_HEAL_SAMPLES)),
    );
}

fn scrub_global_drift_snapshot(snap: &mut ParserDriftSnapshot) {
    let is_global = snap
        .tenant_scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none();
    if is_global {
        // P0-08: global built-in telemetry MUST NEVER carry raw tenant samples or learned keys.
        snap.baseline_unmapped_keys.clear();
        snap.unmapped_key_spike_samples.clear();
        snap.fallback_samples.clear();
        snap.novel_unmapped_keys.clear();
    }
}

fn aggregate_node_status_payloads(
    payloads: &[Value],
) -> (
    DriftPolicy,
    Vec<ParserDriftSnapshot>,
    Vec<QuarantinedEntrySummary>,
) {
    let deployment_tenant = resolve_deployment_tenant_id();
    let mut drift_snaps: Vec<ParserDriftSnapshot> = Vec::new();
    let mut quarantined_entries: Vec<QuarantinedEntrySummary> = Vec::new();
    // Preserve `tenant_scope: Option<String>` separately so a shadowed global built-in
    // (`tenant_scope: None`) is NEVER merged into an active tenant-scoped override.
    let mut drift_index: HashMap<(Option<String>, String), usize> = HashMap::new();
    // P1-10: key quarantine aggregation by `(tenant_id, source_type_id, normalized_source_hint,
    // fingerprint)` so distinct feeds sharing a JSON keyset NEVER merge or pool counts.
    let mut quarantine_index: HashMap<(String, u16, String, String), usize> = HashMap::new();
    let mut policy = DriftPolicy::default();
    let mut saw_policy = false;

    for payload in payloads {
        if !saw_policy {
            if let Some(pol_val) = payload.get("drift_policy") {
                if let Ok(pol) = serde_json::from_value::<DriftPolicy>(pol_val.clone()) {
                    policy = pol;
                    saw_policy = true;
                }
            }
        }
        if let Some(arr) = payload.get("drift_telemetry").and_then(Value::as_array) {
            for item in arr {
                if let Ok(mut snap) = serde_json::from_value::<ParserDriftSnapshot>(item.clone()) {
                    scrub_global_drift_snapshot(&mut snap);
                    // P0-08: NEVER case-fold `tenant_scope` — preserve exact case-sensitive
                    // `tenant_id` (matching `nano-spool/src/ingest/server.rs`) so distinct
                    // tenants like `Acme` and `acme` NEVER merge drift samples or repairs!
                    let exact_scope = snap
                        .tenant_scope
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let key = (exact_scope, snap.parser_name.to_ascii_lowercase());
                    if let Some(&idx) = drift_index.get(&key) {
                        merge_drift_snapshot(&mut drift_snaps[idx], snap);
                        scrub_global_drift_snapshot(&mut drift_snaps[idx]);
                    } else {
                        drift_index.insert(key, drift_snaps.len());
                        drift_snaps.push(snap);
                    }
                }
            }
        }
        if let Some(arr) = payload.get("quarantined_entries").and_then(Value::as_array) {
            for item in arr {
                if let Ok(entry) = serde_json::from_value::<QuarantinedEntrySummary>(item.clone()) {
                    let norm_hint =
                        normalize_quarantine_source_hint(entry.source_hint.as_deref())
                            .unwrap_or_default();
                    let key = (
                        entry.tenant_id.clone(),
                        entry.source_type_id,
                        norm_hint,
                        entry.fingerprint.clone(),
                    );
                    if let Some(&idx) = quarantine_index.get(&key) {
                        merge_quarantined_entry(&mut quarantined_entries[idx], entry);
                    } else {
                        quarantine_index.insert(key, quarantined_entries.len());
                        quarantined_entries.push(entry);
                    }
                }
            }
        }
    }

    // Drop shadowed global built-in snapshots (`tenant_scope: None`) whenever an active
    // tenant-scoped override exists for the deployment tenant (or `"default"`).
    let shadowed_global_names: HashSet<String> = drift_snaps
        .iter()
        .filter_map(|s| {
            let scope = s.tenant_scope.as_deref().map(str::trim).filter(|v| !v.is_empty())?;
            if scope == deployment_tenant || scope == "default" {
                Some(s.parser_name.to_ascii_lowercase())
            } else {
                None
            }
        })
        .collect();
    if !shadowed_global_names.is_empty() {
        drift_snaps.retain(|s| {
            let is_global = s
                .tenant_scope
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .is_none();
            !(is_global && shadowed_global_names.contains(&s.parser_name.to_ascii_lowercase()))
        });
    }

    (policy, drift_snaps, quarantined_entries)
}

fn is_builtin_parser_name(
    source_hint: &str,
    tenant_id: &str,
    builtin_dirs: &[std::path::PathBuf],
) -> bool {
    if builtin_dirs.is_empty() {
        return false;
    }
    let hint_lc = source_hint.to_ascii_lowercase();
    let ocsf_name = if hint_lc.ends_with("_ocsf") {
        hint_lc.clone()
    } else {
        format!("{hint_lc}_ocsf")
    };
    resolve_existing_parser_yaml_in_dirs(source_hint, tenant_id, &[], builtin_dirs).is_some()
        || resolve_existing_parser_yaml_in_dirs(&ocsf_name, tenant_id, &[], builtin_dirs).is_some()
}

/// Inspect live drift & quarantine snapshots across all configured `nano/spool` ingest nodes
/// and automatically repair drifted parsers or forge missing ones within policy limits.
pub async fn run_etch_auto_heal_cycle(
    state: &AppState,
    tracker: &Mutex<EtchAutoHealTracker>,
) -> Result<EtchAutoHealCycleReport, ApiError> {
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS);
    run_etch_auto_heal_cycle_with_deadline(state, tracker, deadline).await
}

/// Deadline-aware implementation of [`run_etch_auto_heal_cycle`] (`P2-06`).
///
/// Reserves each daily attempt atomically in Postgres BEFORE dispatching synthesis/repair and
/// caps each attempt's timeout to the remaining cycle deadline so an outer cycle cancellation
/// NEVER loses daily attempt accounting or external provider cost tracking.
pub async fn run_etch_auto_heal_cycle_with_deadline(
    state: &AppState,
    tracker: &Mutex<EtchAutoHealTracker>,
    deadline: tokio::time::Instant,
) -> Result<EtchAutoHealCycleReport, ApiError> {
    let mut report = EtchAutoHealCycleReport::default();
    let base_urls =
        crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    if base_urls.is_empty() {
        report.skipped_no_ingest = true;
        return Ok(report);
    }

    let stored = load_etch_auto_heal_state(&state.pool).await?;
    let (effective_enabled, _override) =
        resolve_effective_enabled(stored.enabled, env_auto_heal_override());
    if !effective_enabled {
        report.skipped_disabled = true;
        return Ok(report);
    }

    let now = Utc::now();
    // NEW-P2-02: Read the authoritative UTC date from PostgreSQL for initial cycle check; each
    // actual reservation below ALSO computes `(NOW() AT TIME ZONE 'UTC')::date` inside PG!
    let today_utc = load_pg_utc_date(&state.pool).await;
    let now_secs = now.timestamp();
    let heals_today = stored.heals_today_for(today_utc);
    let remaining_daily = (stored.max_heals_per_day - heals_today).max(0) as usize;
    if remaining_daily == 0 {
        report.skipped_budget_exhausted = true;
        let _ = record_etch_auto_heal_cycle_telemetry(&state.pool, None).await;
        return Ok(report);
    }
    let cycle_budget = remaining_daily.min(MAX_HEALS_PER_CYCLE);

    let token = resolve_internal_control_token();
    let mut node_payloads: Vec<Value> = Vec::with_capacity(base_urls.len());
    for base in &base_urls {
        let Ok((StatusCode::OK, axum::Json(payload))) =
            proxy_get_to_ingest(base, "status", None, token.as_deref(), PROXY_FAST_TIMEOUT_SECS)
                .await
        else {
            continue;
        };
        node_payloads.push(payload);
    }
    let (policy, drift_snaps, mut quarantined_entries) =
        aggregate_node_status_payloads(&node_payloads);

    let store = PgForgeRegistryStore::new(&state.pool);
    let log_source_store =
        ServiceLogSourceStore::new_with_pool(&state.log_source_service, &state.pool);
    let auto_dirs = resolve_auto_parsers_dirs();
    let builtin_dirs = resolve_builtin_parsers_dirs();
    let provider_override = if stored.use_ai_provider {
        None
    } else {
        Some("offline".to_string())
    };

    // Cache per-tenant Postgres parser statuses so we never touch operator-disabled parsers
    // and never duplicate an already-active forged parser.
    let deployment_tenant = resolve_deployment_tenant_id();
    let mut pg_parsers_cache: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut attempts_done = 0usize;

    // -------------------------------------------------------------------------
    // Phase 1: Auto-repair drifted parsers exceeding DriftPolicy
    // -------------------------------------------------------------------------
    for snap in drift_snaps {
        if attempts_done >= cycle_budget {
            break;
        }
        let Some(attempt_timeout) =
            compute_attempt_timeout_budget(tokio::time::Instant::now(), deadline)
        else {
            tracing::info!("nano/etch auto-heal cycle deadline nearly reached; deferring remaining drift targets");
            break;
        };
        let trigger = evaluate_drift_snapshot(&snap, &policy);
        if !trigger.is_triggered() {
            continue;
        }
        let tenant_id = snap
            .tenant_scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| deployment_tenant.clone());
        // P0-08: Require exact tenant scope validation & round-trip through `try_derive_tenant_id`
        // BEFORE acquiring leases, reserving daily budget, or processing any drift samples.
        let auth = system_auto_heal_auth(&tenant_id);
        if !is_valid_tenant_scope(&tenant_id)
            || try_derive_tenant_id(&auth).ok().as_deref() != Some(tenant_id.as_str())
        {
            tracing::warn!(
                tenant_id = %tenant_id,
                parser_name = %snap.parser_name,
                "skipping drift auto-heal target with unrepresentable/invalid tenant scope (P0-08 fail-closed)"
            );
            continue;
        }
        let canonical_name = canonical_forged_parser_name(&snap.parser_name)
            .unwrap_or_else(|| snap.parser_name.trim().to_ascii_lowercase());
        // P0-08: Preserve exact case-sensitive `tenant_id` in cooldown & lease keys so `Acme`
        // and `acme` never collide or share cooldowns/leases.
        let cooldown_key = format!("drift:{}:{}", tenant_id, canonical_name);
        if tracker
            .lock()
            .map(|t| t.is_in_cooldown(&cooldown_key, now_secs))
            .unwrap_or(false)
        {
            continue;
        }
        let pg_backoff = load_pg_backoff(&state.pool, &tenant_id, &cooldown_key).await;
        if let Some(entry) = pg_backoff {
            if let Ok(mut t) = tracker.lock() {
                t.seed_failure_entry(cooldown_key.clone(), entry);
            }
            if entry.is_active(now_secs) {
                continue;
            }
        }
        let prior_pg_failures = pg_backoff.map_or(0, |e| e.consecutive_failures);

        let Ok(tenant_parsers) =
            load_cached_tenant_parsers(&store, &mut pg_parsers_cache, &tenant_id).await
        else {
            // Fail closed on Postgres error: never risk overwriting an operator-disabled parser.
            continue;
        };
        if tenant_parsers
            .get(&canonical_name)
            .or_else(|| tenant_parsers.get(&snap.parser_name.to_ascii_lowercase()))
            .is_some_and(|st| st.eq_ignore_ascii_case("disabled"))
        {
            // Never auto-heal or re-enable a parser an operator explicitly disabled.
            continue;
        }

        // P1-08: Capture exact expected row state (revision, status, yaml SHA-256) immediately
        // before launching repair so an operator disable or newer save during synthesis aborts
        // cleanly under the DB lock instead of being overwritten!
        let pre_repair_row = match store.get_parser(&tenant_id, &canonical_name).await {
            Ok(row) => row,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %canonical_name,
                    error = %err,
                    "failed pre-repair Postgres state check; skipping drift auto-heal"
                );
                continue;
            }
        };
        if pre_repair_row
            .as_ref()
            .is_some_and(|r| r.status.eq_ignore_ascii_case("disabled"))
        {
            continue;
        }
        let expected_state = match pre_repair_row.as_ref() {
            Some(row) => ExpectedForgeRowState::MustMatch {
                expected_revision: row.current_revision,
                expected_status: row.status.clone(),
                expected_yaml_sha256: yaml_sha256_hex(&row.yaml_body),
            },
            None => ExpectedForgeRowState::MustNotExist,
        };

        let trigger_samples = ForgeAutoSynthesizer::drift_samples_for_trigger(&snap, &trigger);
        let samples = select_auto_heal_samples(&trigger_samples);
        if samples.len() < policy.min_drift_samples {
            continue;
        }
        let sample_hash = samples_digest(&samples);

        // P2-06: Acquire per-target lease + atomically reserve daily attempt BEFORE dispatching.
        let lease_ttl = (attempt_timeout.as_secs() as i64)
            .clamp(MIN_AUTO_HEAL_ATTEMPT_BUDGET_SECS as i64, AUTO_HEAL_LEASE_TTL_SECS);
        let mem_lease_ok = tracker
            .lock()
            .map(|mut t| t.try_acquire_lease(cooldown_key.clone(), now_secs, lease_ttl))
            .unwrap_or(false);
        if !mem_lease_ok {
            continue;
        }
        let Some(lease_claim_token) =
            try_acquire_pg_heal_lease(&state.pool, &tenant_id, &cooldown_key, "drift", lease_ttl)
                .await
        else {
            if let Ok(mut t) = tracker.lock() {
                t.release_lease(&cooldown_key);
            }
            continue;
        };

        let started_msg = format!("Auto-heal repair started for {}", snap.parser_name);
        match try_reserve_etch_auto_heal_attempt(
            &state.pool,
            stored.max_heals_per_day,
            Some(&started_msg),
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "budget_exhausted",
                )
                .await;
                if let Ok(mut t) = tracker.lock() {
                    t.release_lease(&cooldown_key);
                }
                report.skipped_budget_exhausted = true;
                break;
            }
            Err(err) => {
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "reserve_failed",
                )
                .await;
                if let Ok(mut t) = tracker.lock() {
                    t.release_lease(&cooldown_key);
                }
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %snap.parser_name,
                    error = %err,
                    "failed reserving daily auto-heal attempt before dispatch; skipping target"
                );
                continue;
            }
        }

        let req = ParsersForgeRepairRequest {
            existing_yaml: None,
            parser_name: Some(snap.parser_name.clone()),
            drifted_samples: samples,
            fingerprint: None,
            promote: true,
            provider: provider_override.clone(),
            max_rounds: Some(3),
            allow_global_builtin_override: false,
        };

        let selection = if stored.use_ai_provider {
            Some(resolve_forge_selection(state).await)
        } else {
            None
        };
        attempts_done += 1;
        let repair_outcome = tokio::time::timeout(
            attempt_timeout,
            forge_repair_inner_with_store_guarded(
                &auth,
                req,
                &base_urls,
                selection,
                token.as_deref(),
                &auto_dirs,
                &builtin_dirs,
                Some(&store),
                Some(expected_state),
            ),
        )
        .await;

        let attempt_now_secs = Utc::now().timestamp();
        match repair_outcome {
            Ok(Ok((StatusCode::OK, axum::Json(payload))))
                if payload.get("promoted_v2").and_then(Value::as_bool) == Some(true)
                    || payload.get("persisted").and_then(Value::as_bool) == Some(true) =>
            {
                report.drift_repaired += 1;
                let rev = payload
                    .get("revision")
                    .and_then(Value::as_i64)
                    .unwrap_or(1);
                let action_msg = format!(
                    "Auto-repaired parser {} (rev {}, trigger: {:?})",
                    snap.parser_name, rev, trigger
                );
                report.last_action = Some(action_msg.clone());
                if let Ok(mut t) = tracker.lock() {
                    t.release_lease(&cooldown_key);
                    t.record_promoted(cooldown_key.clone(), attempt_now_secs);
                }
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "succeeded",
                )
                .await;
                clear_pg_backoff(&state.pool, &tenant_id, &cooldown_key).await;
                state.emit_audit(
                    AuditEvent::builder(AuditSource::ParserRepo, PARSER_FORGE_REPAIRED)
                        .resource("parser", None, Some(snap.parser_name.clone()))
                        .details(json!({
                            "auto_heal": true,
                            "tenant_id": tenant_id,
                            "parser_name": snap.parser_name,
                            "revision": rev,
                            "trigger": trigger,
                            "use_ai_provider": stored.use_ai_provider,
                        }))
                        .build(),
                );
                tracing::info!(
                    tenant_id = %tenant_id,
                    parser_name = %snap.parser_name,
                    revision = rev,
                    "nano/etch auto-heal repaired and promoted drifted parser"
                );
            }
            Ok(Ok((status, axum::Json(payload)))) => {
                report.attempted_failed += 1;
                let entry = tracker
                    .lock()
                    .map(|mut t| {
                        t.release_lease(&cooldown_key);
                        t.record_failed_with_prior(
                            cooldown_key.clone(),
                            prior_pg_failures,
                            attempt_now_secs,
                        )
                    })
                    .unwrap_or_else(|_| {
                        FailureBackoffEntry::next_from_failure(prior_pg_failures, attempt_now_secs)
                    });
                let reason = payload
                    .get("error")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        payload
                            .get("regression_errors")
                            .and_then(Value::as_array)
                            .and_then(|arr| arr.first())
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "rejected",
                )
                .await;
                persist_pg_backoff_failure(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    entry,
                    Some(&sample_hash),
                    &reason,
                )
                .await;
                let backoff_secs = entry.next_retry_after_secs.saturating_sub(attempt_now_secs);
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-heal repair deferred for {} ({reason}; failure #{}, backoff {}s)",
                        snap.parser_name, entry.consecutive_failures, backoff_secs
                    ));
                }
                tracing::info!(
                    tenant_id = %tenant_id,
                    parser_name = %snap.parser_name,
                    status = %status,
                    consecutive_failures = entry.consecutive_failures,
                    backoff_secs,
                    circuit_open = entry.circuit_open_until_secs.is_some(),
                    "nano/etch auto-heal drift repair did not promote (regression or gate guard kept prior version live)"
                );
            }
            Ok(Err(ApiError::Conflict(conflict_msg))) => {
                // P1-08: An operator disabled or updated this parser while repair was in flight.
                // Abort cleanly without tripping the failure circuit breaker.
                if let Ok(mut t) = tracker.lock() {
                    t.release_lease(&cooldown_key);
                }
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "aborted_stale",
                )
                .await;
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-heal repair aborted (stale) for {}: {}",
                        snap.parser_name, conflict_msg
                    ));
                }
                tracing::info!(
                    tenant_id = %tenant_id,
                    parser_name = %snap.parser_name,
                    reason = %conflict_msg,
                    "nano/etch auto-heal aborted stale drift repair due to concurrent operator change"
                );
            }
            Ok(Err(err)) => {
                report.attempted_failed += 1;
                let entry = tracker
                    .lock()
                    .map(|mut t| {
                        t.release_lease(&cooldown_key);
                        t.record_failed_with_prior(
                            cooldown_key.clone(),
                            prior_pg_failures,
                            attempt_now_secs,
                        )
                    })
                    .unwrap_or_else(|_| {
                        FailureBackoffEntry::next_from_failure(prior_pg_failures, attempt_now_secs)
                    });
                let err_str = err.to_string();
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "failed",
                )
                .await;
                persist_pg_backoff_failure(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    entry,
                    Some(&sample_hash),
                    &err_str,
                )
                .await;
                let backoff_secs = entry.next_retry_after_secs.saturating_sub(attempt_now_secs);
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-heal repair failed for {} (failure #{}, backoff {}s)",
                        snap.parser_name, entry.consecutive_failures, backoff_secs
                    ));
                }
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %snap.parser_name,
                    error = %err,
                    consecutive_failures = entry.consecutive_failures,
                    backoff_secs,
                    circuit_open = entry.circuit_open_until_secs.is_some(),
                    "nano/etch auto-heal drift repair attempt failed; backing off"
                );
            }
            Err(_elapsed) => {
                report.attempted_failed += 1;
                let entry = tracker
                    .lock()
                    .map(|mut t| {
                        t.release_lease(&cooldown_key);
                        t.record_failed_with_prior(
                            cooldown_key.clone(),
                            prior_pg_failures,
                            attempt_now_secs,
                        )
                    })
                    .unwrap_or_else(|_| {
                        FailureBackoffEntry::next_from_failure(prior_pg_failures, attempt_now_secs)
                    });
                let reason = format!(
                    "attempt exceeded remaining cycle budget ({}s)",
                    attempt_timeout.as_secs()
                );
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "timed_out",
                )
                .await;
                persist_pg_backoff_failure(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    entry,
                    Some(&sample_hash),
                    &reason,
                )
                .await;
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-heal repair timed out for {} ({reason})",
                        snap.parser_name
                    ));
                }
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %snap.parser_name,
                    timeout_secs = attempt_timeout.as_secs(),
                    "nano/etch auto-heal drift repair timed out within cycle deadline (attempt remains accounted)"
                );
                break;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Phase 2: Auto-forge quarantined named unknown sources
    // -------------------------------------------------------------------------
    // Highest-volume quarantined sources first so the biggest blind spots heal first.
    quarantined_entries.sort_by(|a, b| b.event_count.cmp(&a.event_count));
    let min_events = stored.min_quarantine_samples.max(1) as u64;

    for entry in quarantined_entries {
        if attempts_done >= cycle_budget {
            break;
        }
        let Some(attempt_timeout) =
            compute_attempt_timeout_budget(tokio::time::Instant::now(), deadline)
        else {
            tracing::info!("nano/etch auto-heal cycle deadline nearly reached; deferring remaining quarantine targets");
            break;
        };
        if entry.event_count < min_events {
            continue;
        }
        let Some(source_hint) = eligible_quarantine_source_hint(entry.source_hint.as_deref())
        else {
            continue;
        };
        let samples = select_auto_heal_samples(&entry.sample_lines);
        if samples.len() < MIN_QUARANTINE_SAMPLE_LINES {
            continue;
        }
        let tenant_id = if entry.tenant_id.trim().is_empty() {
            deployment_tenant.clone()
        } else {
            entry.tenant_id.trim().to_string()
        };
        // P0-08: Require exact tenant scope validation & round-trip through `try_derive_tenant_id`
        // BEFORE acquiring leases, reserving daily budget, or processing any quarantine samples.
        let auth = system_auto_heal_auth(&tenant_id);
        if !is_valid_tenant_scope(&tenant_id)
            || try_derive_tenant_id(&auth).ok().as_deref() != Some(tenant_id.as_str())
        {
            tracing::warn!(
                tenant_id = %tenant_id,
                source_hint = %source_hint,
                "skipping quarantine auto-heal target with unrepresentable/invalid tenant scope (P0-08 fail-closed)"
            );
            continue;
        }
        // P0-08: Preserve exact case-sensitive `tenant_id` in quarantine cooldown & lease keys.
        let cooldown_key = format!(
            "quarantine:{}:{}",
            tenant_id,
            source_hint.to_ascii_lowercase()
        );
        if tracker
            .lock()
            .map(|t| t.is_in_cooldown(&cooldown_key, now_secs))
            .unwrap_or(false)
        {
            continue;
        }
        let pg_backoff = load_pg_backoff(&state.pool, &tenant_id, &cooldown_key).await;
        if let Some(backoff_entry) = pg_backoff {
            if let Ok(mut t) = tracker.lock() {
                t.seed_failure_entry(cooldown_key.clone(), backoff_entry);
            }
            if backoff_entry.is_active(now_secs) {
                continue;
            }
        }
        let prior_pg_failures = pg_backoff.map_or(0, |e| e.consecutive_failures);

        let Ok(tenant_parsers) =
            load_cached_tenant_parsers(&store, &mut pg_parsers_cache, &tenant_id).await
        else {
            // Fail closed on Postgres error: never re-forge an existing/disabled parser.
            continue;
        };
        let hint_lc = source_hint.to_ascii_lowercase();
        let ocsf_name_lc = if hint_lc.ends_with("_ocsf") {
            hint_lc.clone()
        } else {
            format!("{hint_lc}_ocsf")
        };
        let canonical_ocsf_name = canonical_forged_parser_name(&ocsf_name_lc)
            .unwrap_or_else(|| ocsf_name_lc.clone());
        // Skip if already present in Postgres (active or operator-disabled) or owned by a built-in.
        if tenant_parsers.contains_key(&hint_lc)
            || tenant_parsers.contains_key(&ocsf_name_lc)
            || tenant_parsers.contains_key(&canonical_ocsf_name)
            || is_builtin_parser_name(&source_hint, &tenant_id, &builtin_dirs)
        {
            continue;
        }

        let sample_hash = samples_digest(&samples);

        // P2-06: Acquire per-target lease + atomically reserve daily attempt BEFORE dispatching.
        let lease_ttl = (attempt_timeout.as_secs() as i64)
            .clamp(MIN_AUTO_HEAL_ATTEMPT_BUDGET_SECS as i64, AUTO_HEAL_LEASE_TTL_SECS);
        let mem_lease_ok = tracker
            .lock()
            .map(|mut t| t.try_acquire_lease(cooldown_key.clone(), now_secs, lease_ttl))
            .unwrap_or(false);
        if !mem_lease_ok {
            continue;
        }
        let Some(lease_claim_token) = try_acquire_pg_heal_lease(
            &state.pool,
            &tenant_id,
            &cooldown_key,
            "quarantine",
            lease_ttl,
        )
        .await
        else {
            if let Ok(mut t) = tracker.lock() {
                t.release_lease(&cooldown_key);
            }
            continue;
        };

        let started_msg = format!("Auto-heal synth started for source {source_hint}");
        match try_reserve_etch_auto_heal_attempt(
            &state.pool,
            stored.max_heals_per_day,
            Some(&started_msg),
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "budget_exhausted",
                )
                .await;
                if let Ok(mut t) = tracker.lock() {
                    t.release_lease(&cooldown_key);
                }
                report.skipped_budget_exhausted = true;
                break;
            }
            Err(err) => {
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "reserve_failed",
                )
                .await;
                if let Ok(mut t) = tracker.lock() {
                    t.release_lease(&cooldown_key);
                }
                tracing::warn!(
                    tenant_id = %tenant_id,
                    source_hint = %source_hint,
                    error = %err,
                    "failed reserving daily auto-heal attempt before quarantine synth; skipping target"
                );
                continue;
            }
        }

        let req = ParsersForgeSynthRequest {
            samples,
            source_hint: Some(source_hint.clone()),
            fingerprint: Some(entry.fingerprint.clone()),
            promote: true,
            provider: provider_override.clone(),
            max_rounds: Some(3),
            log_source_id: None,
            backparse_recent: true,
            backparse_all_historical: false,
        };

        let selection = if stored.use_ai_provider {
            Some(resolve_forge_selection(state).await)
        } else {
            None
        };
        attempts_done += 1;
        // P1-08: Use insert-only semantics (`MustNotExist`) so a concurrent operator creation or
        // disable is NEVER overwritten by an in-flight quarantine synthesis.
        let synth_outcome = tokio::time::timeout(
            attempt_timeout,
            forge_synth_inner_with_stores_and_backparse_guarded(
                &auth,
                req,
                &base_urls,
                selection,
                token.as_deref(),
                Some(&store),
                Some(&log_source_store),
                Some(&state.backparse_jobs),
                Some(ExpectedForgeRowState::MustNotExist),
            ),
        )
        .await;

        let attempt_now_secs = Utc::now().timestamp();
        match synth_outcome {
            Ok(Ok((StatusCode::OK, axum::Json(payload))))
                if payload.get("promoted").and_then(Value::as_bool) == Some(true)
                    || payload.get("persisted").and_then(Value::as_bool) == Some(true) =>
            {
                report.quarantine_forged += 1;
                let pname = payload
                    .get("parser_name")
                    .and_then(Value::as_str)
                    .unwrap_or(&canonical_ocsf_name)
                    .to_string();
                let rev = payload
                    .get("revision")
                    .and_then(Value::as_i64)
                    .unwrap_or(1);
                let action_msg = format!(
                    "Auto-forged parser {} for source {} ({} quarantined events)",
                    pname, source_hint, entry.event_count
                );
                report.last_action = Some(action_msg);
                if let Ok(mut t) = tracker.lock() {
                    t.release_lease(&cooldown_key);
                    t.record_promoted(cooldown_key.clone(), attempt_now_secs);
                }
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "succeeded",
                )
                .await;
                clear_pg_backoff(&state.pool, &tenant_id, &cooldown_key).await;
                state.emit_audit(
                    AuditEvent::builder(AuditSource::ParserRepo, PARSER_FORGE_PROMOTED)
                        .resource("parser", None, Some(pname.clone()))
                        .details(json!({
                            "auto_heal": true,
                            "tenant_id": tenant_id,
                            "parser_name": pname,
                            "source_hint": source_hint,
                            "fingerprint": entry.fingerprint,
                            "quarantined_events": entry.event_count,
                            "revision": rev,
                            "use_ai_provider": stored.use_ai_provider,
                        }))
                        .build(),
                );
                tracing::info!(
                    tenant_id = %tenant_id,
                    parser_name = %pname,
                    source_hint = %source_hint,
                    quarantined_events = entry.event_count,
                    "nano/etch auto-heal synthesized and promoted parser for quarantined source"
                );
            }
            Ok(Ok((status, axum::Json(payload)))) => {
                report.attempted_failed += 1;
                let backoff_entry = tracker
                    .lock()
                    .map(|mut t| {
                        t.release_lease(&cooldown_key);
                        t.record_failed_with_prior(
                            cooldown_key.clone(),
                            prior_pg_failures,
                            attempt_now_secs,
                        )
                    })
                    .unwrap_or_else(|_| {
                        FailureBackoffEntry::next_from_failure(prior_pg_failures, attempt_now_secs)
                    });
                let reason = payload
                    .get("error")
                    .or_else(|| payload.get("rejection_reason"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "rejected",
                )
                .await;
                persist_pg_backoff_failure(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    backoff_entry,
                    Some(&sample_hash),
                    &reason,
                )
                .await;
                let backoff_secs = backoff_entry
                    .next_retry_after_secs
                    .saturating_sub(attempt_now_secs);
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-heal synth deferred for {} ({reason}; failure #{}, backoff {}s)",
                        source_hint, backoff_entry.consecutive_failures, backoff_secs
                    ));
                }
                tracing::info!(
                    tenant_id = %tenant_id,
                    source_hint = %source_hint,
                    status = %status,
                    consecutive_failures = backoff_entry.consecutive_failures,
                    backoff_secs,
                    circuit_open = backoff_entry.circuit_open_until_secs.is_some(),
                    "nano/etch auto-heal quarantine synthesis did not promote (5-Gate guard kept source quarantined)"
                );
            }
            Ok(Err(ApiError::Conflict(conflict_msg))) => {
                if let Ok(mut t) = tracker.lock() {
                    t.release_lease(&cooldown_key);
                }
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "aborted_stale",
                )
                .await;
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-heal synth aborted (stale) for {}: {}",
                        source_hint, conflict_msg
                    ));
                }
                tracing::info!(
                    tenant_id = %tenant_id,
                    source_hint = %source_hint,
                    reason = %conflict_msg,
                    "nano/etch auto-heal aborted stale quarantine synthesis due to concurrent operator change"
                );
            }
            Ok(Err(err)) => {
                report.attempted_failed += 1;
                let backoff_entry = tracker
                    .lock()
                    .map(|mut t| {
                        t.release_lease(&cooldown_key);
                        t.record_failed_with_prior(
                            cooldown_key.clone(),
                            prior_pg_failures,
                            attempt_now_secs,
                        )
                    })
                    .unwrap_or_else(|_| {
                        FailureBackoffEntry::next_from_failure(prior_pg_failures, attempt_now_secs)
                    });
                let err_str = err.to_string();
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "failed",
                )
                .await;
                persist_pg_backoff_failure(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    backoff_entry,
                    Some(&sample_hash),
                    &err_str,
                )
                .await;
                let backoff_secs = backoff_entry
                    .next_retry_after_secs
                    .saturating_sub(attempt_now_secs);
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-heal synth failed for {} (failure #{}, backoff {}s)",
                        source_hint, backoff_entry.consecutive_failures, backoff_secs
                    ));
                }
                tracing::warn!(
                    tenant_id = %tenant_id,
                    source_hint = %source_hint,
                    error = %err,
                    consecutive_failures = backoff_entry.consecutive_failures,
                    backoff_secs,
                    circuit_open = backoff_entry.circuit_open_until_secs.is_some(),
                    "nano/etch auto-heal quarantine synthesis failed; backing off"
                );
            }
            Err(_elapsed) => {
                report.attempted_failed += 1;
                let backoff_entry = tracker
                    .lock()
                    .map(|mut t| {
                        t.release_lease(&cooldown_key);
                        t.record_failed_with_prior(
                            cooldown_key.clone(),
                            prior_pg_failures,
                            attempt_now_secs,
                        )
                    })
                    .unwrap_or_else(|_| {
                        FailureBackoffEntry::next_from_failure(prior_pg_failures, attempt_now_secs)
                    });
                let reason = format!(
                    "attempt exceeded remaining cycle budget ({}s)",
                    attempt_timeout.as_secs()
                );
                finish_pg_heal_lease(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    &lease_claim_token,
                    "timed_out",
                )
                .await;
                persist_pg_backoff_failure(
                    &state.pool,
                    &tenant_id,
                    &cooldown_key,
                    backoff_entry,
                    Some(&sample_hash),
                    &reason,
                )
                .await;
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-heal synth timed out for {} ({reason})",
                        source_hint
                    ));
                }
                tracing::warn!(
                    tenant_id = %tenant_id,
                    source_hint = %source_hint,
                    timeout_secs = attempt_timeout.as_secs(),
                    "nano/etch auto-heal quarantine synthesis timed out within cycle deadline (attempt remains accounted)"
                );
                break;
            }
        }
    }

    // P2-06 + NEW-P2-02: Every dispatched attempt was ALREADY atomically reserved pre-dispatch
    // using PG's UTC date via `try_reserve_etch_auto_heal_attempt`. Update ONLY cycle telemetry
    // (`etch_auto_heal_last_cycle_at`, `etch_auto_heal_last_action`) so a delayed prior-day cycle
    // finishing after midnight can NEVER erase a newer day's daily charges!
    if let Err(err) =
        record_etch_auto_heal_cycle_telemetry(&state.pool, report.last_action.as_deref()).await
    {
        tracing::warn!(
            error = %err,
            "failed recording nano/etch auto-heal cycle telemetry in system_settings"
        );
    }

    Ok(report)
}

async fn load_cached_tenant_parsers<'a>(
    store: &dyn ForgeRegistryStore,
    cache: &'a mut HashMap<String, HashMap<String, String>>,
    tenant_id: &str,
) -> Result<&'a HashMap<String, String>, ApiError> {
    if !cache.contains_key(tenant_id) {
        let list = match store.list_parsers(tenant_id).await {
            Ok(list) => list,
            Err(err) => {
                tracing::warn!(
                    tenant_id,
                    error = %err,
                    "failed listing forged_parsers during nano/etch auto-heal cycle; failing closed for tenant"
                );
                return Err(err);
            }
        };
        let map = list
            .into_iter()
            .flat_map(|p| {
                let raw = p.name.to_ascii_lowercase();
                let canonical = canonical_forged_parser_name(&p.name);
                let st = p.status;
                let mut entries = vec![(raw, st.clone())];
                if let Some(c) = canonical {
                    entries.push((c, st));
                }
                entries
            })
            .collect();
        cache.insert(tenant_id.to_string(), map);
    }
    Ok(cache.get(tenant_id).expect("inserted above"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_source_hint_filters_reserved_and_native_otlp() {
        for blocked in [
            None,
            Some(""),
            Some("  "),
            Some("unknown"),
            Some("UNKNOWN"),
            Some("audit"),
            Some("findings"),
            Some("otlp"),
            Some("otlp_log"),
            Some("otlp_logs"),
            Some("opentelemetry_logs"),
            Some("nanocutovercanary12345"),
            Some("../etc/passwd"),
        ] {
            assert_eq!(
                eligible_quarantine_source_hint(blocked),
                None,
                "hint {blocked:?} must never be auto-forged"
            );
        }

        assert_eq!(
            eligible_quarantine_source_hint(Some("gcp_logging")),
            Some("gcp_logging".to_string())
        );
        assert_eq!(
            eligible_quarantine_source_hint(Some("acme-edge-fw")),
            Some("acme-edge-fw".to_string())
        );
    }

    #[test]
    fn tracker_enforces_promote_cooldown_and_failure_backoff() {
        let mut tracker = EtchAutoHealTracker::new();
        let now = 1_700_000_000;
        assert!(!tracker.is_in_cooldown("drift:default:p1", now));

        tracker.record_promoted("drift:default:p1".to_string(), now);
        assert!(tracker.is_in_cooldown("drift:default:p1", now + 60));
        assert!(tracker.is_in_cooldown("drift:default:p1", now + 3599));
        assert!(!tracker.is_in_cooldown("drift:default:p1", now + 3600));

        tracker.record_failed("quarantine:default:acme".to_string(), now);
        assert!(tracker.is_in_cooldown("quarantine:default:acme", now + 899));
        assert!(!tracker.is_in_cooldown("quarantine:default:acme", now + 900));
    }

    #[test]
    fn drift_evaluation_triggers_on_1h_fallback_or_novel_unmapped_spike() {
        let policy = DriftPolicy::default();
        let base_snap = ParserDriftSnapshot {
            parser_name: "acme_fw_ocsf".to_string(),
            tenant_scope: Some("default".to_string()),
            auto_forged: true,
            total_events: 100_000,
            base_event_fallbacks: 0,
            unmapped_key_spike_events: 0,
            fallback_ratio: 0.0,
            unmapped_spike_ratio: 0.0,
            baseline_initialized: true,
            baseline_unmapped_keys: vec!["env".to_string()],
            novel_unmapped_keys: vec![],
            unmapped_key_spike_samples: (0..6).map(|i| format!("{{\"seq\":{i}}}")).collect(),
            fallback_samples: vec![],
            window_1h_events: 200,
            window_1h_fallbacks: 50, // 25% > 15% threshold
            window_1h_spikes: 0,
            window_24h_events: 200,
            window_24h_fallbacks: 50,
            window_24h_spikes: 0,
            warmup_events_seen: 200,
            warmup_target: 100,
            last_observed_ms: None,
        };
        assert!(
            matches!(
                evaluate_drift_snapshot(&base_snap, &policy),
                DriftTriggerReason::BaseEventFallbackSpike { .. }
            ),
            "1h fallback spike must trigger despite large total_events"
        );

        let healthy = ParserDriftSnapshot {
            window_1h_fallbacks: 5, // 2.5% < 15%
            ..base_snap
        };
        assert_eq!(evaluate_drift_snapshot(&healthy, &policy), DriftTriggerReason::None);
    }

    #[test]
    fn rc16_multi_node_drift_and_quarantine_snapshots_aggregate_instead_of_dropping() {
        let node0 = serde_json::json!({
            "drift_telemetry": [{
                "parser_name": "acme_fw_ocsf",
                "tenant_scope": "default",
                "auto_forged": true,
                "total_events": 100,
                "base_event_fallbacks": 5,
                "unmapped_key_spike_events": 2,
                "fallback_ratio": 0.05,
                "unmapped_spike_ratio": 0.02,
                "baseline_initialized": true,
                "baseline_unmapped_keys": ["env"],
                "novel_unmapped_keys": ["k1"],
                "unmapped_key_spike_samples": ["s1", "s2"],
                "window_1h_events": 100,
                "window_1h_fallbacks": 5,
                "window_1h_spikes": 2,
                "window_24h_events": 100,
                "window_24h_fallbacks": 5,
                "window_24h_spikes": 2,
                "warmup_events_seen": 100,
                "warmup_target": 100
            }],
            "quarantined_entries": [{
                "fingerprint": "fp-abc",
                "tenant_id": "default",
                "source_hint": "edge_vpn",
                "event_count": 6,
                "first_seen_ms": 2000,
                "last_seen_ms": 5000,
                "sample_lines": ["line-a", "line-b"]
            }]
        });

        let node1 = serde_json::json!({
            "drift_telemetry": [{
                "parser_name": "ACME_FW_OCSF",
                "tenant_scope": "default",
                "auto_forged": false,
                "total_events": 100,
                "base_event_fallbacks": 45,
                "unmapped_key_spike_events": 8,
                "fallback_ratio": 0.45,
                "unmapped_spike_ratio": 0.08,
                "baseline_initialized": false,
                "baseline_unmapped_keys": ["env", "region"],
                "novel_unmapped_keys": ["k1", "k2"],
                "unmapped_key_spike_samples": ["s2", "s3", "s4", "s5", "s6"],
                "window_1h_events": 100,
                "window_1h_fallbacks": 45,
                "window_1h_spikes": 8,
                "window_24h_events": 100,
                "window_24h_fallbacks": 45,
                "window_24h_spikes": 8,
                "warmup_events_seen": 50,
                "warmup_target": 100
            }],
            "quarantined_entries": [{
                "fingerprint": "fp-abc",
                "tenant_id": "default",
                "source_hint": "EDGE_VPN",
                "event_count": 7,
                "first_seen_ms": 1500,
                "last_seen_ms": 9000,
                "sample_lines": ["line-b", "line-c", "line-d"]
            }]
        });

        let (policy, drifts, quarantines) = aggregate_node_status_payloads(&[node0, node1]);
        assert_eq!(drifts.len(), 1);
        let d = &drifts[0];
        assert_eq!(d.total_events, 200);
        assert_eq!(d.window_1h_events, 200);
        assert_eq!(d.window_1h_fallbacks, 50);
        assert_eq!(d.window_1h_spikes, 10);
        assert!((d.fallback_ratio - 0.25).abs() < 1e-9);
        assert!((d.unmapped_spike_ratio - 0.05).abs() < 1e-9);
        assert_eq!(d.novel_unmapped_keys, vec!["k1", "k2"]);
        assert_eq!(d.unmapped_key_spike_samples, vec!["s1", "s2", "s3", "s4", "s5", "s6"]);
        assert!(matches!(
            evaluate_drift_snapshot(d, &policy),
            DriftTriggerReason::BaseEventFallbackSpike { .. }
        ));

        assert_eq!(quarantines.len(), 1);
        let q = &quarantines[0];
        assert_eq!(q.event_count, 13);
        assert_eq!(q.first_seen_ms, 1500);
        assert_eq!(q.last_seen_ms, 9000);
        assert_eq!(q.source_hint.as_deref(), Some("edge_vpn"));
        assert_eq!(q.sample_lines, vec!["line-a", "line-b", "line-c", "line-d"]);
    }

    #[test]
    fn ws2_exponential_backoff_schedule_and_24h_circuit_breaker() {
        let mut tracker = EtchAutoHealTracker::new();
        let t0 = 1_780_000_000i64;
        let expected_delays = [900i64, 1800, 3600, 7200, 21_600, 86_400];

        let mut now = t0;
        for (i, &delay) in expected_delays.iter().enumerate() {
            let entry = tracker.record_failed("drift:default:p_flaky".to_string(), now);
            assert_eq!(entry.consecutive_failures, (i + 1) as u32);
            assert_eq!(entry.next_retry_after_secs, now + delay);
            assert!(tracker.is_in_cooldown("drift:default:p_flaky", now + delay - 1));
            assert!(!tracker.is_in_cooldown("drift:default:p_flaky", now + delay));
            if i + 1 >= CIRCUIT_BREAKER_THRESHOLD as usize {
                assert_eq!(entry.circuit_open_until_secs, Some(now + CIRCUIT_BREAKER_OPEN_SECS));
            } else {
                assert_eq!(entry.circuit_open_until_secs, None);
            }
            now += delay;
        }

        // Promotion resets failure streak cleanly.
        tracker.record_promoted("drift:default:p_flaky".to_string(), now);
        assert_eq!(tracker.consecutive_failures("drift:default:p_flaky"), 0);
    }

    #[test]
    fn ws2_aggregate_drops_shadowed_global_builtin_and_idle_drift_decays_to_none() {
        let deploy_tenant = resolve_deployment_tenant_id();
        let node = serde_json::json!({
            "drift_telemetry": [
                {
                    "parser_name": "nano-platform-api_ocsf",
                    "tenant_scope": null,
                    "auto_forged": false,
                    "total_events": 5000,
                    "base_event_fallbacks": 5000,
                    "unmapped_key_spike_events": 0,
                    "fallback_ratio": 1.0,
                    "unmapped_spike_ratio": 0.0,
                    "baseline_initialized": true,
                    "baseline_unmapped_keys": [],
                    "novel_unmapped_keys": [],
                    "unmapped_key_spike_samples": ["old1", "old2", "old3", "old4", "old5"],
                    "fallback_samples": ["old1", "old2", "old3", "old4", "old5"],
                    "window_1h_events": 500,
                    "window_1h_fallbacks": 500,
                    "window_1h_spikes": 0,
                    "window_24h_events": 5000,
                    "window_24h_fallbacks": 5000,
                    "window_24h_spikes": 0,
                    "warmup_events_seen": 100,
                    "warmup_target": 100,
                    "last_observed_ms": 1_780_000_000_000i64
                },
                {
                    "parser_name": "nano-platform-api_ocsf",
                    "tenant_scope": deploy_tenant,
                    "auto_forged": true,
                    "total_events": 300,
                    "base_event_fallbacks": 0,
                    "unmapped_key_spike_events": 0,
                    "fallback_ratio": 0.0,
                    "unmapped_spike_ratio": 0.0,
                    "baseline_initialized": true,
                    "baseline_unmapped_keys": [],
                    "novel_unmapped_keys": [],
                    "unmapped_key_spike_samples": [],
                    "fallback_samples": [],
                    "window_1h_events": 300,
                    "window_1h_fallbacks": 0,
                    "window_1h_spikes": 0,
                    "window_24h_events": 300,
                    "window_24h_fallbacks": 0,
                    "window_24h_spikes": 0,
                    "warmup_events_seen": 100,
                    "warmup_target": 100,
                    "last_observed_ms": 1_780_000_010_000i64
                }
            ]
        });

        let (policy, drifts, _) = aggregate_node_status_payloads(&[node]);
        assert_eq!(drifts.len(), 1, "shadowed global built-in must not merge or emit alongside override");
        assert_eq!(drifts[0].total_events, 300);
        assert_eq!(drifts[0].base_event_fallbacks, 0);
        assert_eq!(evaluate_drift_snapshot(&drifts[0], &policy), DriftTriggerReason::None);

        // Idle parser (>24h with 0 window events but large lifetime totals) MUST decay to None.
        let idle = ParserDriftSnapshot {
            parser_name: "stale_idle_ocsf".to_string(),
            tenant_scope: Some("default".to_string()),
            auto_forged: true,
            total_events: 10_000,
            base_event_fallbacks: 9_000,
            unmapped_key_spike_events: 0,
            fallback_ratio: 0.0,
            unmapped_spike_ratio: 0.0,
            baseline_initialized: true,
            baseline_unmapped_keys: vec![],
            novel_unmapped_keys: vec![],
            unmapped_key_spike_samples: vec![],
            fallback_samples: (0..6).map(|i| format!("old-{i}")).collect(),
            window_1h_events: 0,
            window_1h_fallbacks: 0,
            window_1h_spikes: 0,
            window_24h_events: 0,
            window_24h_fallbacks: 0,
            window_24h_spikes: 0,
            warmup_events_seen: 100,
            warmup_target: 100,
            last_observed_ms: Some(1_700_000_000_000),
        };
        assert_eq!(
            evaluate_drift_snapshot(&idle, &policy),
            DriftTriggerReason::None,
            "idle parser with decayed 1h/24h windows must not re-trigger on lifetime counters"
        );
    }

    #[tokio::test]
    async fn ws2_system_auto_heal_auth_pins_tenant_and_load_cached_fails_closed() {
        use crate::handlers::parsers_forge::{
            derive_tenant_id, DeletedForgedParserRecord, ForgedParserRecord,
            ForgedParserRevisionItem, PersistedForgedParserSummary, UpsertForgedParserInput,
        };
        use async_trait::async_trait;

        let auth_default = system_auto_heal_auth("default");
        assert!(auth_default.claims.roles.iter().any(|r| r == "tenant:default"));
        assert_eq!(derive_tenant_id(&auth_default), "default");

        let auth_custom = system_auto_heal_auth("kestrel-prod");
        assert_eq!(derive_tenant_id(&auth_custom), "kestrel-prod");

        // Failing store must cause `load_cached_tenant_parsers` to fail closed (Err) and NOT
        // cache an empty map.
        struct FailingStore;
        #[async_trait]
        impl ForgeRegistryStore for FailingStore {
            async fn upsert_parser_revision(
                &self,
                _: UpsertForgedParserInput<'_>,
            ) -> Result<ForgedParserRecord, ApiError> {
                Err(ApiError::InternalError("db down".to_string()))
            }
            async fn list_parsers(&self, _: &str) -> Result<Vec<PersistedForgedParserSummary>, ApiError> {
                Err(ApiError::InternalError("db down".to_string()))
            }
            async fn list_all_parsers(&self) -> Result<Vec<ForgedParserRecord>, ApiError> {
                Err(ApiError::InternalError("db down".to_string()))
            }
            async fn get_parser(&self, _: &str, _: &str) -> Result<Option<ForgedParserRecord>, ApiError> {
                Err(ApiError::InternalError("db down".to_string()))
            }
            async fn list_revisions(&self, _: &str, _: &str) -> Result<Vec<ForgedParserRevisionItem>, ApiError> {
                Err(ApiError::InternalError("db down".to_string()))
            }
            async fn get_revision(&self, _: &str, _: &str, _: i32) -> Result<Option<ForgedParserRevisionItem>, ApiError> {
                Err(ApiError::InternalError("db down".to_string()))
            }
            async fn set_status(&self, _: &str, _: &str, _: &str, _: Option<&str>) -> Result<Option<ForgedParserRecord>, ApiError> {
                Err(ApiError::InternalError("db down".to_string()))
            }
            async fn delete_parser(&self, _: &str, _: &str, _: Option<&str>, _: &str) -> Result<Option<DeletedForgedParserRecord>, ApiError> {
                Err(ApiError::InternalError("db down".to_string()))
            }
            async fn revert_uncommitted_promotion(&self, _: &str, _: &str, _: i32, _: Option<&str>, _: Option<&ForgedParserRecord>) -> Result<(), ApiError> {
                Err(ApiError::InternalError("db down".to_string()))
            }
        }

        let mut cache: HashMap<String, HashMap<String, String>> = HashMap::new();
        let res = load_cached_tenant_parsers(&FailingStore, &mut cache, "default").await;
        assert!(res.is_err(), "DB error must fail closed");
        assert!(
            !cache.contains_key("default"),
            "failed DB lookup must never poison the cache with an empty map"
        );
    }

    #[test]
    fn astra_p0_08_auto_heal_aggregator_scrubs_global_builtin_fallback_and_spike_samples() {
        let node0 = serde_json::json!({
            "drift_telemetry": [{
                "parser_name": "shared_builtin_ocsf",
                "tenant_scope": null,
                "auto_forged": false,
                "total_events": 200,
                "base_event_fallbacks": 80,
                "unmapped_key_spike_events": 40,
                "fallback_ratio": 0.40,
                "unmapped_spike_ratio": 0.20,
                "baseline_initialized": true,
                "baseline_unmapped_keys": [],
                "novel_unmapped_keys": ["tenant_b_secret_key"],
                "unmapped_key_spike_samples": ["{\"secret\":\"TENANT_B_SPIKE\"}"],
                "fallback_samples": ["{\"secret\":\"TENANT_B_FALLBACK\"}"],
                "window_1h_events": 200,
                "window_1h_fallbacks": 80,
                "window_1h_spikes": 40,
                "window_24h_events": 200,
                "window_24h_fallbacks": 80,
                "window_24h_spikes": 40,
                "warmup_events_seen": 100,
                "warmup_target": 100
            }]
        });
        let (_policy, drifts, _) = aggregate_node_status_payloads(&[node0]);
        assert_eq!(drifts.len(), 1);
        let d = &drifts[0];
        assert!(d.tenant_scope.is_none());
        assert_eq!(d.base_event_fallbacks, 80, "counters must remain intact");
        assert!(d.fallback_samples.is_empty(), "P0-08: global fallback_samples must be cleared");
        assert!(
            d.unmapped_key_spike_samples.is_empty(),
            "P0-08: global unmapped_key_spike_samples must be cleared"
        );
        assert!(
            d.novel_unmapped_keys.is_empty(),
            "P0-08: global novel_unmapped_keys must be cleared"
        );
    }

    #[test]
    fn astra_p1_10_multi_node_aggregation_never_pools_distinct_hints_across_threshold() {
        // Two distinct feeds (`feed_a` and `feed_b`) share an identical JSON top-level keyset
        // fingerprint across two nodes. Each feed has 3+3=6 events (< 10 threshold), whereas
        // wrongly pooling them would yield 12 events (>= 10 threshold)!
        let node0 = serde_json::json!({
            "quarantined_entries": [
                {
                    "fingerprint": "fp:shared-json-shape",
                    "tenant_id": "tenant-alpha",
                    "source_type_id": 0,
                    "source_hint": "feed_a",
                    "event_count": 3,
                    "first_seen_ms": 1000,
                    "last_seen_ms": 2000,
                    "sample_lines": ["{\"ts\":1,\"msg\":\"a1\"}"]
                },
                {
                    "fingerprint": "fp:shared-json-shape",
                    "tenant_id": "tenant-alpha",
                    "source_type_id": 0,
                    "source_hint": "feed_b",
                    "event_count": 3,
                    "first_seen_ms": 1100,
                    "last_seen_ms": 2100,
                    "sample_lines": ["{\"ts\":2,\"msg\":\"b1\"}"]
                }
            ]
        });
        let node1 = serde_json::json!({
            "quarantined_entries": [
                {
                    "fingerprint": "fp:shared-json-shape",
                    "tenant_id": "tenant-alpha",
                    "source_type_id": 0,
                    "source_hint": "FEED_A",
                    "event_count": 3,
                    "first_seen_ms": 1200,
                    "last_seen_ms": 2200,
                    "sample_lines": ["{\"ts\":3,\"msg\":\"a2\"}"]
                },
                {
                    "fingerprint": "fp:shared-json-shape",
                    "tenant_id": "tenant-alpha",
                    "source_type_id": 0,
                    "source_hint": "feed_b",
                    "event_count": 3,
                    "first_seen_ms": 1300,
                    "last_seen_ms": 2300,
                    "sample_lines": ["{\"ts\":4,\"msg\":\"b2\"}"]
                },
                {
                    "fingerprint": "fp:shared-json-shape",
                    "tenant_id": "tenant-alpha",
                    "source_type_id": 0,
                    "source_hint": null,
                    "event_count": 4,
                    "first_seen_ms": 1400,
                    "last_seen_ms": 2400,
                    "sample_lines": ["{\"ts\":5,\"msg\":\"anon\"}"]
                }
            ]
        });

        let (_policy, _drifts, quarantines) = aggregate_node_status_payloads(&[node0, node1]);
        assert_eq!(
            quarantines.len(),
            3,
            "feed_a, feed_b, and hintless must stay 3 distinct quarantine entries: {quarantines:?}"
        );
        let feed_a = quarantines
            .iter()
            .find(|q| q.source_hint.as_deref() == Some("feed_a"))
            .expect("feed_a present");
        let feed_b = quarantines
            .iter()
            .find(|q| q.source_hint.as_deref() == Some("feed_b"))
            .expect("feed_b present");
        assert_eq!(feed_a.event_count, 6);
        assert_eq!(feed_b.event_count, 6);
        // Neither feed crossed the default 10-event auto-heal threshold!
        assert!(quarantines.iter().all(|q| q.event_count < 10));
    }

    #[tokio::test(start_paused = true)]
    async fn astra_p2_06_fake_clock_cycle_cancellation_preserves_pre_dispatch_attempt_accounting() {
        use std::sync::atomic::{AtomicI32, Ordering};
        use std::sync::Arc;

        // Simulate Astra's exact scenario on a deterministic fake clock:
        // - Outer cycle deadline = 240s (`ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS`).
        // - Daily cap = 5.
        // - Attempt 1 takes 150s (completes).
        // - Attempt 2 starts at t=150s with remaining cycle budget = 90s (NOT 180s!), hangs for
        //   120s, and is cancelled when the outer 240s deadline fires.
        // Verify BOTH attempts remain accounted in the daily budget (2 used, 3 remaining),
        // per-target leases are bounded, and a subsequent cycle sees accurate remaining budget!
        let daily_cap: i32 = 5;
        let daily_used = Arc::new(AtomicI32::new(0));
        let tracker = Arc::new(Mutex::new(EtchAutoHealTracker::new()));
        let base_epoch = 1_790_000_000i64;

        let try_reserve = |used: &AtomicI32, cap: i32| -> bool {
            let mut cur = used.load(Ordering::Acquire);
            loop {
                if cur >= cap {
                    return false;
                }
                match used.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                {
                    Ok(_) => return true,
                    Err(actual) => cur = actual,
                }
            }
        };

        let start = tokio::time::Instant::now();
        let outer_deadline = start + Duration::from_secs(ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS);

        let used_clone = Arc::clone(&daily_used);
        let tracker_clone = Arc::clone(&tracker);
        let cycle_fut = async move {
            let targets = [("drift:default:p1", 150u64), ("drift:default:p2", 120u64)];
            for (key, work_secs) in targets {
                let now_inst = tokio::time::Instant::now();
                let Some(attempt_budget) = compute_attempt_timeout_budget(now_inst, outer_deadline)
                else {
                    break;
                };
                let elapsed_secs = now_inst.duration_since(start).as_secs() as i64;
                let now_secs = base_epoch + elapsed_secs;
                let lease_ttl = (attempt_budget.as_secs() as i64)
                    .clamp(MIN_AUTO_HEAL_ATTEMPT_BUDGET_SECS as i64, AUTO_HEAL_LEASE_TTL_SECS);
                assert!(tracker_clone
                    .lock()
                    .unwrap()
                    .try_acquire_lease(key.to_string(), now_secs, lease_ttl));
                // Pre-dispatch atomic daily reservation BEFORE awaiting slow synthesis!
                assert!(try_reserve(&used_clone, daily_cap));

                // Verify Attempt 1 gets 180s and Attempt 2 gets 90s (aligned with 240s outer deadline)!
                if key == "drift:default:p1" {
                    assert_eq!(attempt_budget, Duration::from_secs(MAX_AUTO_HEAL_ATTEMPT_SECS));
                } else {
                    assert_eq!(attempt_budget, Duration::from_secs(90));
                }

                // Simulate slow synthesis/LLM call.
                tokio::time::sleep(Duration::from_secs(work_secs)).await;
                tracker_clone.lock().unwrap().release_lease(key);
            }
        };

        // Run under the exact 240s outer lifecycle timeout (which cancels Attempt 2 at t=240s!).
        let outer_res = tokio::time::timeout(
            Duration::from_secs(ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS),
            cycle_fut,
        )
        .await;
        assert!(
            outer_res.is_err(),
            "outer 240s deadline must cancel the cycle mid-attempt-2"
        );

        // Both Attempt 1 AND cancelled Attempt 2 remain accounted in the daily cap!
        assert_eq!(
            daily_used.load(Ordering::Acquire),
            2,
            "P2-06: outer cycle cancellation must NEVER lose pre-dispatch daily attempt accounting"
        );
        assert_eq!(daily_cap - daily_used.load(Ordering::Acquire), 3);

        // Attempt 1's lease was released on completion; Attempt 2's lease is strictly bounded
        // (`<= base_epoch + 240`) so it expires immediately after the 240s deadline without wedging!
        {
            let t = tracker.lock().unwrap();
            assert!(!t.is_lease_active("drift:default:p1", base_epoch + 150));
            let p2_exp = t
                .lease_expires_at("drift:default:p2")
                .expect("cancelled attempt 2 lease recorded");
            assert_eq!(p2_exp, base_epoch + 240);
            assert!(t.is_lease_active("drift:default:p2", base_epoch + 239));
            assert!(!t.is_lease_active("drift:default:p2", base_epoch + 240));
        }

        // Also verify `compute_attempt_timeout_budget` refuses dispatch when < 15s remain.
        let near_end = outer_deadline - Duration::from_secs(MIN_AUTO_HEAL_ATTEMPT_BUDGET_SECS - 1);
        assert_eq!(compute_attempt_timeout_budget(near_end, outer_deadline), None);
    }

    #[test]
    fn astra_r2_p0_08_case_sensitive_tenants_never_merge_drift_quarantine_or_global_keys() {
        let mk_snap = |parser_name: &str,
                       tenant_scope: Option<&str>,
                       total: u64,
                       fb: u64,
                       tag: &str| {
            serde_json::to_value(ParserDriftSnapshot {
                parser_name: parser_name.to_string(),
                tenant_scope: tenant_scope.map(str::to_owned),
                auto_forged: tenant_scope.is_some(),
                total_events: total,
                base_event_fallbacks: fb,
                unmapped_key_spike_events: 0,
                fallback_ratio: (fb as f64) / (total.max(1) as f64),
                unmapped_spike_ratio: 0.0,
                baseline_initialized: true,
                baseline_unmapped_keys: vec![format!("base_{tag}")],
                novel_unmapped_keys: vec![format!("novel_{tag}")],
                unmapped_key_spike_samples: vec![format!(r#"{{"k":"{tag}"}}"#)],
                fallback_samples: vec![format!(r#"{{"secret":"{tag}"}}"#)],
                last_observed_ms: Some(1_780_000_000_000),
                window_1h_events: total,
                window_1h_fallbacks: fb,
                window_1h_spikes: 0,
                window_24h_events: total,
                window_24h_fallbacks: fb,
                window_24h_spikes: 0,
                warmup_events_seen: total as usize,
                warmup_target: 100,
            })
            .unwrap()
        };
        let payloads = vec![serde_json::json!({
            "drift_telemetry": [
                mk_snap("vpn_ocsf", Some("Acme"), 100, 25, "Acme-UPPER-only"),
                mk_snap("vpn_ocsf", Some("acme"), 50, 10, "acme-lower-only"),
                mk_snap("shared_builtin_ocsf", None, 500, 5, "leaked_global"),
            ],
            "quarantined_entries": [
                {
                    "fingerprint": "fp:shared",
                    "tenant_id": "Acme",
                    "source_type_id": 0,
                    "source_hint": "vpn",
                    "event_count": 6,
                    "first_seen_ms": 1780000000000i64,
                    "last_seen_ms": 1780000001000i64,
                    "sample_lines": ["{\"org\":\"Acme-UPPER\"}"]
                },
                {
                    "fingerprint": "fp:shared",
                    "tenant_id": "acme",
                    "source_type_id": 0,
                    "source_hint": "vpn",
                    "event_count": 6,
                    "first_seen_ms": 1780000000000i64,
                    "last_seen_ms": 1780000001000i64,
                    "sample_lines": ["{\"org\":\"acme-lower\"}"]
                }
            ]
        })];

        let (_pol, drifts, quarantines) = aggregate_node_status_payloads(&payloads);

        // 1. `Acme` and `acme` MUST remain two completely distinct drift snapshots!
        let upper = drifts
            .iter()
            .find(|d| d.parser_name == "vpn_ocsf" && d.tenant_scope.as_deref() == Some("Acme"))
            .expect("Acme drift snapshot must stay separate");
        let lower = drifts
            .iter()
            .find(|d| d.parser_name == "vpn_ocsf" && d.tenant_scope.as_deref() == Some("acme"))
            .expect("acme drift snapshot must stay separate");
        assert_eq!(upper.total_events, 100);
        assert_eq!(lower.total_events, 50);
        assert!(upper.fallback_samples.iter().all(|s| !s.contains("acme-lower")));
        assert!(lower.fallback_samples.iter().all(|s| !s.contains("Acme-UPPER")));

        // 2. Shared global built-in (`tenant_scope == None`) must clear ALL 4 payload/key lists!
        let global = drifts
            .iter()
            .find(|d| d.parser_name == "shared_builtin_ocsf" && d.tenant_scope.is_none())
            .expect("global snapshot present");
        assert!(global.baseline_unmapped_keys.is_empty());
        assert!(global.novel_unmapped_keys.is_empty());
        assert!(global.unmapped_key_spike_samples.is_empty());
        assert!(global.fallback_samples.is_empty());

        // 3. `Acme` and `acme` quarantine entries MUST remain separate (event_count 6 each, NOT pooled 12)!
        assert_eq!(quarantines.len(), 2, "Acme and acme quarantine entries must never merge");
        let q_upper = quarantines.iter().find(|q| q.tenant_id == "Acme").expect("Acme quarantine");
        let q_lower = quarantines.iter().find(|q| q.tenant_id == "acme").expect("acme quarantine");
        assert_eq!(q_upper.event_count, 6);
        assert_eq!(q_lower.event_count, 6);
        assert!(q_upper.sample_lines.iter().all(|s| !s.contains("acme-lower")));
        assert!(q_lower.sample_lines.iter().all(|s| !s.contains("Acme-UPPER")));
    }

    #[tokio::test]
    async fn astra_r2_new_p2_01_pg_lease_claim_token_rejects_stale_owner_and_fails_closed_on_sql_error() {
        // Non-DB sqlx errors must NEVER be misclassified as 42P01 missing table!
        assert!(!is_pg_undefined_table(&sqlx::Error::PoolClosed));
        assert!(!is_pg_undefined_table(&sqlx::Error::RowNotFound));

        let Ok(pg_url) = std::env::var("ASTRA_R2_PG_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&pg_url).await.expect("connect ASTRA_R2_PG_URL");
        let tenant = "tenant-lease-test";
        let target_key = format!("drift:{}:lease_test_ocsf", tenant);

        // 1. Worker A acquires lease -> receives unique non-empty claim_token.
        let tok_a = try_acquire_pg_heal_lease(&pool, tenant, &target_key, "drift", 60)
            .await
            .expect("worker A must acquire fresh lease");
        assert!(!tok_a.is_empty());

        // 2. Concurrent Worker B is denied while Worker A's lease is active.
        assert_eq!(
            try_acquire_pg_heal_lease(&pool, tenant, &target_key, "drift", 60).await,
            None,
            "active lease must block concurrent worker B"
        );

        // 3. Force Worker A's lease to expire, then Worker B takes over with a NEW claim_token.
        sqlx::query(
            "UPDATE etch_auto_heal_leases SET lease_expires_at = NOW() - INTERVAL '10 seconds' \
             WHERE tenant_id = $1 AND target_key = $2",
        )
        .bind(tenant)
        .bind(&target_key)
        .execute(&pool)
        .await
        .unwrap();

        let tok_b = try_acquire_pg_heal_lease(&pool, tenant, &target_key, "drift", 60)
            .await
            .expect("worker B must take over expired lease");
        assert!(!tok_b.is_empty());
        assert_ne!(tok_a, tok_b);

        // 4. Stale Worker A attempts to finish/release the lease -> MUST BE REJECTED (returns false)
        //    and DB row MUST remain `in_progress` owned by `tok_b`!
        let stale_finished =
            finish_pg_heal_lease(&pool, tenant, &target_key, &tok_a, "succeeded").await;
        assert!(
            !stale_finished,
            "NEW-P2-01: expired former owner A must NEVER finish B's active lease"
        );
        let (status_after_stale, owner_after_stale): (String, String) = sqlx::query_as(
            "SELECT status, claim_token FROM etch_auto_heal_leases WHERE tenant_id = $1 AND target_key = $2",
        )
        .bind(tenant)
        .bind(&target_key)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status_after_stale, "in_progress");
        assert_eq!(owner_after_stale, tok_b);

        // 5. Legitimate owner B finishes cleanly.
        assert!(finish_pg_heal_lease(&pool, tenant, &target_key, &tok_b, "succeeded").await);
        let status_final: String = sqlx::query_scalar(
            "SELECT status FROM etch_auto_heal_leases WHERE tenant_id = $1 AND target_key = $2",
        )
        .bind(tenant)
        .bind(&target_key)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status_final, "succeeded");

        // 6. Closed pool (real SQL/connection error, NOT 42P01) MUST fail closed (`None`), never fall back!
        pool.close().await;
        assert_eq!(
            try_acquire_pg_heal_lease(&pool, tenant, &target_key, "drift", 60).await,
            None,
            "NEW-P2-01: DB connection/SQL error must fail closed instead of executing without lease"
        );
    }

    #[test]
    fn astra_r3_new_p2_01_42703_fails_closed_and_p0_08_north_lab_round_trips() {
        // NEW-P2-01: ONLY SQLSTATE 42P01 (undefined_table) permits pre-migration fallback;
        // 42703 (undefined_column / drifted schema) MUST fail closed!
        assert!(is_pg_undefined_table_code(Some("42P01")));
        assert!(
            !is_pg_undefined_table_code(Some("42703")),
            "NEW-P2-01: 42703 undefined_column must NEVER fall back to unleased work"
        );
        assert!(!is_pg_undefined_table_code(Some("23505")));
        assert!(!is_pg_undefined_table_code(None));

        // P0-08: `north:lab` dynamic token scope round-trips identically through
        // `system_auto_heal_auth` -> `try_derive_tenant_id`, while unsafe scopes fail closed.
        let auth_colon = system_auto_heal_auth("north:lab");
        assert_eq!(
            try_derive_tenant_id(&auth_colon).expect("north:lab must round-trip"),
            "north:lab"
        );
        assert!(is_valid_tenant_scope("north:lab"));

        let auth_bad = system_auto_heal_auth("../escape");
        assert!(
            matches!(try_derive_tenant_id(&auth_bad), Err(ApiError::Forbidden(_))),
            "P0-08: unsafe tenant scope must fail closed without falling back to deployment tenant"
        );
        assert!(!is_valid_tenant_scope("../escape"));
    }
}
