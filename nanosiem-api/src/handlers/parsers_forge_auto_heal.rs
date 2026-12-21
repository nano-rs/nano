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
use crate::handlers::etch_impact::{
    self, AutoHealCandidateInput, AutoHealGateDecision, EtchImpactItem,
};
use crate::handlers::parsers_forge::{
    canonical_forged_parser_name, collect_bounded_fingerprints,
    forge_promote_inner_with_stores_and_backparse_guarded, forge_repair_inner_with_store_guarded,
    forge_synth_inner_with_stores_and_backparse_guarded, is_valid_tenant_scope,
    proxy_get_to_ingest, resolve_auto_parsers_dirs, resolve_builtin_parsers_dirs,
    resolve_deployment_tenant_id, resolve_existing_parser_yaml_in_dirs, resolve_forge_selection,
    resolve_internal_control_token, sanitize_safe_path_segment, try_derive_tenant_id,
    ExpectedForgeRowState, ForgePromoteGuardOptions, ForgeRegistryStore,
    ParsersForgePromoteRequest, ParsersForgeRepairRequest, ParsersForgeSynthRequest,
    PgForgeRegistryStore, ServiceLogSourceStore, PARSER_FORGE_PROMOTED, PARSER_FORGE_REPAIRED,
    PROXY_FAST_TIMEOUT_SECS,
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
    pub drift_staged_for_review: usize,
    pub quarantine_forged: usize,
    pub attempted_failed: usize,
    pub last_action: Option<String>,
}

/// Bounded per-key promotion cooldown (flap breaker), staged-review cooldown, active attempt
/// leases, and exponential failure backoff state.
#[derive(Debug, Default)]
pub struct EtchAutoHealTracker {
    promoted_at_secs: HashMap<String, i64>,
    staged_for_review_at_secs: HashMap<String, i64>,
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
        if let Some(&ts) = self.staged_for_review_at_secs.get(key) {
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
        self.staged_for_review_at_secs.remove(&key);
        self.promoted_at_secs.insert(key, now_secs);
    }

    /// Record that a drift-repair candidate was cleanly staged into `pending_review`
    /// without promoting. Enforces a 1-hour cooldown so subsequent 60s ticks do not
    /// spam duplicate proposals, while clearing failure backoff (staging is not a repair failure).
    pub fn record_staged_for_review(&mut self, key: String, now_secs: i64) {
        self.evict_if_full();
        self.failed_entries.remove(&key);
        self.staged_for_review_at_secs.insert(key, now_secs);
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
        if self.staged_for_review_at_secs.len() >= MAX_TRACKED_KEYS {
            if let Some(oldest) = self
                .staged_for_review_at_secs
                .iter()
                .min_by_key(|(_, &v)| v)
                .map(|(k, _)| k.clone())
            {
                self.staged_for_review_at_secs.remove(&oldest);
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

/// Grace period (seconds) added to the outer `lifecycle.rs` `tokio::time::timeout`
/// beyond [`ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS`] so an already-started promote+apply
/// finishes cleanly instead of getting cancelled mid-flight (`P1-7`).
pub const ETCH_AUTO_HEAL_CYCLE_GRACE_SECS: u64 = 30;

/// Age threshold (seconds) after which an `auto_migrating` or `promoting` proposal
/// is considered stale/interrupted and reaped on startup / cycle start (`P1-7`).
pub const STALE_IN_FLIGHT_PROPOSAL_AGE_SECS: i64 = 600;

/// Compute remaining wall-clock budget for Phase 1 drift-repair synthesis while
/// reserving [`etch_impact::MIN_PROMOTE_AND_APPLY_BUDGET_SECS`] for the post-repair
/// impact gate, promotion, and downstream migration apply (`P1-7`).
pub(crate) fn compute_repair_phase_timeout_budget(
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> Option<Duration> {
    let reserve = Duration::from_secs(etch_impact::MIN_PROMOTE_AND_APPLY_BUDGET_SECS);
    let min_repair = Duration::from_secs(MIN_AUTO_HEAL_ATTEMPT_BUDGET_SECS);
    let remaining = deadline.saturating_duration_since(now);
    if remaining < reserve + min_repair {
        return None;
    }
    Some((remaining - reserve).min(Duration::from_secs(MAX_AUTO_HEAL_ATTEMPT_SECS)))
}

/// Determine whether a live `forged_parsers` row already carries the candidate
/// YAML of a stale `auto_migrating` / `promoting` proposal whose
/// `promoted_revision` was still `None` (indicating interruption inside promote
/// before `promoted_revision` could be persisted, `R2-P2`).
pub(crate) fn live_parser_matches_unrecorded_candidate_promotion(
    proposal_prior_revision: Option<i32>,
    proposal_candidate_yaml: &str,
    live_revision: i32,
    live_yaml: &str,
) -> bool {
    if live_revision < 1 || proposal_prior_revision == Some(live_revision) {
        return false;
    }
    etch_impact::repo::candidate_yaml_sha256_hex(live_yaml)
        == etch_impact::repo::candidate_yaml_sha256_hex(proposal_candidate_yaml)
}

/// Startup / cycle-start reaper for stale `auto_migrating`, `promoting`, or
/// `rolling_back` proposals older than [`STALE_IN_FLIGHT_PROPOSAL_AGE_SECS`]
/// (`P1-7`, `R2-P1-4`, `R2-P2`).
///
/// - If `status == "rolling_back"`, transitions stale rows to retryable
///   `rollback_failed` so operators can cleanly retry `POST /rollback`.
/// - If `promoted_revision` is `None`, compares the live forged parser's YAML
///   SHA-256 against `proposal.candidate_yaml` SHA-256: if it ALREADY matches
///   (timeout happened inside promote!), records the live revision as
///   `promoted_revision` and falls through to the promoted-rollback path;
///   otherwise transitions cleanly back to `pending_review`.
/// - If `promoted_revision` is `Some` (and ingest nodes are reachable), atomically
///   claims the proposal for rollback, re-reads items AFTER the claim, and
///   reverts both the parser and applied/applying items (marking `rollback_failed`
///   on any error so no proposal ever stays stranded in `rolling_back`).
pub(crate) async fn reap_stale_in_flight_proposals(
    state: &AppState,
    has_ingest_nodes: bool,
) -> usize {
    let stale = match etch_impact::repo::list_stale_in_flight_proposals(
        &state.pool,
        STALE_IN_FLIGHT_PROPOSAL_AGE_SECS,
    )
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed listing stale in-flight etch proposals for recovery"
            );
            return 0;
        }
    };

    let store = PgForgeRegistryStore::new(&state.pool);
    let mut reaped = 0usize;
    for mut proposal in stale {
        // R2-P1-4: Give crashed/interrupted `rolling_back` proposals a clean exit
        // into retryable `rollback_failed`.
        if proposal.status == "rolling_back" {
            let msg = "Recovered stale interrupted rollback; retry POST /rollback to complete recovery.";
            match etch_impact::repo::cas_reap_stale_rolling_back_proposal(
                &state.pool,
                &proposal.tenant_id,
                proposal.id,
                STALE_IN_FLIGHT_PROPOSAL_AGE_SECS,
                msg,
            )
            .await
            {
                Ok(_) => {
                    reaped += 1;
                    tracing::warn!(
                        tenant_id = %proposal.tenant_id,
                        proposal_id = %proposal.id,
                        parser_name = %proposal.parser_name,
                        "reaped stale rolling_back etch proposal to retryable rollback_failed"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        proposal_id = %proposal.id,
                        error = %err,
                        "could not transition stale rolling_back proposal to rollback_failed"
                    );
                }
            }
            continue;
        }

        // R2-P2: Before treating a stale `auto_migrating` / `promoting` row with
        // `promoted_revision == None` as unpromoted, compare the live forged
        // parser's YAML SHA-256 against `proposal.candidate_yaml` SHA-256 in case
        // a timeout/crash occurred inside promote before `promoted_revision` was stored.
        if proposal.promoted_revision.is_none() {
            match store
                .get_parser(&proposal.tenant_id, &proposal.parser_name)
                .await
            {
                Ok(Some(live_rec))
                    if live_parser_matches_unrecorded_candidate_promotion(
                        proposal.prior_revision,
                        &proposal.candidate_yaml,
                        live_rec.current_revision,
                        &live_rec.yaml_body,
                    ) =>
                {
                    match etch_impact::repo::cas_record_discovered_promotion_on_stale_proposal(
                        &state.pool,
                        &proposal.tenant_id,
                        proposal.id,
                        live_rec.current_revision,
                        STALE_IN_FLIGHT_PROPOSAL_AGE_SECS,
                    )
                    .await
                    {
                        Ok(updated) => {
                            tracing::warn!(
                                tenant_id = %proposal.tenant_id,
                                proposal_id = %proposal.id,
                                parser_name = %proposal.parser_name,
                                discovered_revision = live_rec.current_revision,
                                "discovered already-live candidate YAML on stale proposal with NULL promoted_revision; treating as promoted/rollbackable"
                            );
                            proposal = updated;
                        }
                        Err(err) => {
                            tracing::warn!(
                                proposal_id = %proposal.id,
                                error = %err,
                                "failed recording discovered promoted_revision on stale proposal"
                            );
                            continue;
                        }
                    }
                }
                Ok(_) => {
                    let msg = "Recovered stale in-flight proposal after interruption (no parser revision was promoted); staged for human review.";
                    match etch_impact::repo::cas_reap_stale_unpromoted_proposal(
                        &state.pool,
                        &proposal.tenant_id,
                        proposal.id,
                        STALE_IN_FLIGHT_PROPOSAL_AGE_SECS,
                        msg,
                    )
                    .await
                    {
                        Ok(_) => {
                            reaped += 1;
                            tracing::info!(
                                tenant_id = %proposal.tenant_id,
                                proposal_id = %proposal.id,
                                parser_name = %proposal.parser_name,
                                "reaped stale unpromoted etch proposal back to pending_review"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                proposal_id = %proposal.id,
                                error = %err,
                                "could not transition stale unpromoted proposal to pending_review"
                            );
                        }
                    }
                    continue;
                }
                Err(err) => {
                    tracing::warn!(
                        proposal_id = %proposal.id,
                        parser_name = %proposal.parser_name,
                        error = %err,
                        "failed checking live forged parser YAML during stale proposal reaping; deferring recovery"
                    );
                    continue;
                }
            }
        }

        if !has_ingest_nodes {
            continue;
        }

        let auth = system_auto_heal_auth(&proposal.tenant_id);
        if !is_valid_tenant_scope(&proposal.tenant_id)
            || try_derive_tenant_id(&auth).ok().as_deref() != Some(proposal.tenant_id.as_str())
        {
            tracing::warn!(
                tenant_id = %proposal.tenant_id,
                proposal_id = %proposal.id,
                "skipping automatic rollback of stale proposal with unrepresentable tenant scope"
            );
            continue;
        }

        // Claim rollback FIRST (enforcing stale age guard), THEN re-read items from DB!
        let Ok((prior_status, claimed)) = etch_impact::repo::cas_claim_proposal_for_rollback(
            &state.pool,
            &proposal.tenant_id,
            proposal.id,
            STALE_IN_FLIGHT_PROPOSAL_AGE_SECS,
        )
        .await
        else {
            continue;
        };

        let (fresh_proposal, fresh_items) = match etch_impact::repo::get_proposal_with_items(
            &state.pool,
            &proposal.tenant_id,
            claimed.id,
        )
        .await
        {
            Ok(Some((p, its))) => (p, its),
            Ok(None) | Err(_) => {
                let summary =
                    "Stale proposal rollback failed reloading items after claim; retry POST /rollback.";
                let _ = etch_impact::repo::cas_update_proposal_status(
                    &state.pool,
                    &proposal.tenant_id,
                    claimed.id,
                    &["rolling_back"],
                    "rollback_failed",
                    None,
                    false,
                    None,
                    Some(summary),
                    None,
                    false,
                    false,
                    false,
                )
                .await;
                continue;
            }
        };

        match etch_impact::migrator::rollback_claimed_proposal_and_items(
            state,
            &auth,
            None,
            None,
            &fresh_proposal,
            &fresh_items,
            Some("automatic recovery of stale interrupted proposal"),
            etch_impact::migrator::RollbackMode::ExplicitRollback {
                prior_status: prior_status.clone(),
            },
        )
        .await
        {
            Ok(outcome) => {
                reaped += 1;
                tracing::warn!(
                    tenant_id = %proposal.tenant_id,
                    proposal_id = %proposal.id,
                    parser_name = %proposal.parser_name,
                    final_status = %outcome.proposal.status,
                    parser_rolled_back = outcome.parser_rolled_back,
                    rolled_back_items = outcome.rolled_back_items,
                    failed_items = outcome.failed_items,
                    "reaped stale promoted etch proposal via automatic rollback"
                );
            }
            Err(ApiError::Conflict(msg)) => {
                // Newer revision already live: mark `rollback_failed` so the reaper does
                // not loop forever while preserving manual visibility/retryability.
                let summary = format!(
                    "Stale in-flight proposal could not be auto-rolled-back ({msg}); manual verification required."
                );
                let _ = etch_impact::repo::cas_update_proposal_status(
                    &state.pool,
                    &proposal.tenant_id,
                    proposal.id,
                    &[prior_status.as_str(), "rolling_back"],
                    "rollback_failed",
                    None,
                    false,
                    None,
                    Some(&summary),
                    None,
                    false,
                    false,
                    false,
                )
                .await;
                reaped += 1;
            }
            Err(err) => {
                tracing::warn!(
                    proposal_id = %proposal.id,
                    error = %err,
                    "automatic rollback of stale promoted etch proposal errored; marking rollback_failed"
                );
                let summary =
                    "Automatic rollback of stale proposal encountered an error; retry POST /rollback to complete recovery.";
                let _ = etch_impact::repo::cas_update_proposal_status(
                    &state.pool,
                    &proposal.tenant_id,
                    proposal.id,
                    &["rolling_back"],
                    "rollback_failed",
                    None,
                    false,
                    None,
                    Some(summary),
                    None,
                    false,
                    false,
                    false,
                )
                .await;
                reaped += 1;
            }
        }
    }

    reaped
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

/// Outcome of executing an [`AutoHealGateDecision`] for a 5-Gate-verified drift-repair
/// candidate (conditional promotion, verified `pivt` migration apply + fail-closed rollback,
/// or clean `pending_review` staging without touching `forged_parsers` or ingest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GatedDriftRepairDispatchOutcome {
    PromotedAuto {
        proposal_id: Uuid,
        revision: i64,
        beneficial_count: usize,
        added_fields: usize,
    },
    PromotedPivtAuto {
        proposal_id: Uuid,
        revision: i64,
        migrated_count: usize,
        moved_fields: usize,
    },
    StagedForReview {
        proposal_id: Uuid,
        breaking_count: usize,
        failed_migrations: usize,
        reason: String,
    },
    PromoteConflict(String),
    PromoteRejected {
        status: StatusCode,
        reason: String,
    },
    PivtApplyFailedRolledBack {
        proposal_id: Uuid,
        failed_apply_count: usize,
        parser_rolled_back: bool,
        reason: String,
    },
}

fn extract_promote_rejection_reason(status: StatusCode, payload: &Value) -> String {
    payload
        .get("error")
        .or_else(|| payload.get("rejection_reason"))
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
        .unwrap_or_else(|| format!("HTTP {}", status.as_u16()))
}

/// Dispatch a two-tier [`AutoHealGateDecision`] strictly fail-closed:
/// - `StagedForReview` NEVER invokes `promote_fn`, `apply_migrations_fn`, or `finalize_*`.
/// - `ProceedAutoPromote` promotes first and finalizes `promoted_auto` only on success.
/// - `ReadyPivtAutoPromote` promotes first, applies all validated migrations, and if ANY
///   item reports `apply_status == "failed"` (or apply errors), immediately rolls back both
///   applied items and the parser revision so the platform is never left half-migrated.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_gated_drift_repair_decision<
    FPromote,
    FutPromote,
    FApply,
    FutApply,
    FRollback,
    FutRollback,
    FFinAuto,
    FutFinAuto,
    FFinPivt,
    FutFinPivt,
    FAbort,
    FutAbort,
>(
    decision: AutoHealGateDecision,
    mut promote_fn: FPromote,
    mut apply_migrations_fn: FApply,
    mut rollback_fn: FRollback,
    mut finalize_auto_fn: FFinAuto,
    mut finalize_pivt_fn: FFinPivt,
    mut abort_fn: FAbort,
) -> Result<GatedDriftRepairDispatchOutcome, ApiError>
where
    FPromote: FnMut() -> FutPromote,
    FutPromote: std::future::Future<Output = Result<(StatusCode, axum::Json<Value>), ApiError>>,
    FApply: FnMut(Uuid, Option<i32>) -> FutApply,
    FutApply: std::future::Future<Output = Result<Vec<EtchImpactItem>, ApiError>>,
    FRollback: FnMut(Uuid, Option<i32>, String) -> FutRollback,
    FutRollback: std::future::Future<Output = bool>,
    FFinAuto: FnMut(Uuid, Option<i32>) -> FutFinAuto,
    FutFinAuto: std::future::Future<Output = ()>,
    FFinPivt: FnMut(Uuid, Option<i32>) -> FutFinPivt,
    FutFinPivt: std::future::Future<Output = ()>,
    FAbort: FnMut(Uuid, String) -> FutAbort,
    FutAbort: std::future::Future<Output = ()>,
{
    match decision {
        AutoHealGateDecision::StagedForReview {
            proposal_id,
            breaking_count,
            failed_migrations,
            reason,
        } => Ok(GatedDriftRepairDispatchOutcome::StagedForReview {
            proposal_id,
            breaking_count,
            failed_migrations,
            reason,
        }),
        AutoHealGateDecision::ProceedAutoPromote {
            proposal_id,
            field_diff,
            beneficial_count,
        } => match promote_fn().await {
            Ok((StatusCode::OK, axum::Json(payload)))
                if payload.get("promoted").and_then(Value::as_bool) == Some(true)
                    || payload.get("promoted_v2").and_then(Value::as_bool) == Some(true)
                    || payload.get("persisted").and_then(Value::as_bool) == Some(true) =>
            {
                let rev_opt = payload.get("revision").and_then(Value::as_i64);
                let rev_i64 = rev_opt.unwrap_or(1);
                let rev_i32 = rev_opt.and_then(|r| i32::try_from(r).ok());
                finalize_auto_fn(proposal_id, rev_i32).await;
                Ok(GatedDriftRepairDispatchOutcome::PromotedAuto {
                    proposal_id,
                    revision: rev_i64,
                    beneficial_count,
                    added_fields: field_diff.added_fields.len(),
                })
            }
            Ok((status, axum::Json(payload))) => {
                let reason = extract_promote_rejection_reason(status, &payload);
                abort_fn(proposal_id, reason.clone()).await;
                Ok(GatedDriftRepairDispatchOutcome::PromoteRejected { status, reason })
            }
            Err(ApiError::Conflict(conflict_msg)) => {
                abort_fn(proposal_id, conflict_msg.clone()).await;
                Ok(GatedDriftRepairDispatchOutcome::PromoteConflict(
                    conflict_msg,
                ))
            }
            Err(err) => {
                abort_fn(proposal_id, err.to_string()).await;
                Err(err)
            }
        },
        AutoHealGateDecision::ReadyPivtAutoPromote {
            proposal_id,
            field_diff,
            validated_items,
        } => match promote_fn().await {
            Ok((StatusCode::OK, axum::Json(payload)))
                if payload.get("promoted").and_then(Value::as_bool) == Some(true)
                    || payload.get("promoted_v2").and_then(Value::as_bool) == Some(true)
                    || payload.get("persisted").and_then(Value::as_bool) == Some(true) =>
            {
                let rev_opt = payload.get("revision").and_then(Value::as_i64);
                let rev_i64 = rev_opt.unwrap_or(1);
                let rev_i32 = rev_opt.and_then(|r| i32::try_from(r).ok());

                match apply_migrations_fn(proposal_id, rev_i32).await {
                    Ok(applied_items) => {
                        let failed_items: Vec<&EtchImpactItem> = applied_items
                            .iter()
                            .filter(|i| {
                                i.apply_status == "failed" || i.apply_status == "modified_since"
                            })
                            .collect();
                        if !failed_items.is_empty() {
                            let details = failed_items
                                .iter()
                                .map(|i| {
                                    format!(
                                        "{}:{}: {}",
                                        i.object_type,
                                        i.object_name,
                                        i.apply_error.as_deref().unwrap_or("apply failed")
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join("; ");
                            let reason = format!(
                                "{} validated downstream migration(s) failed to apply ({details}); rolled back fail-closed",
                                failed_items.len()
                            );
                            let parser_rolled_back =
                                rollback_fn(proposal_id, rev_i32, reason.clone()).await;
                            Ok(GatedDriftRepairDispatchOutcome::PivtApplyFailedRolledBack {
                                proposal_id,
                                failed_apply_count: failed_items.len(),
                                parser_rolled_back,
                                reason,
                            })
                        } else {
                            finalize_pivt_fn(proposal_id, rev_i32).await;
                            Ok(GatedDriftRepairDispatchOutcome::PromotedPivtAuto {
                                proposal_id,
                                revision: rev_i64,
                                migrated_count: validated_items.len(),
                                moved_fields: field_diff.moved_fields.len(),
                            })
                        }
                    }
                    Err(err) => {
                        let reason = format!(
                            "applying validated downstream migrations failed ({err}); rolled back fail-closed"
                        );
                        let parser_rolled_back =
                            rollback_fn(proposal_id, rev_i32, reason.clone()).await;
                        Ok(GatedDriftRepairDispatchOutcome::PivtApplyFailedRolledBack {
                            proposal_id,
                            failed_apply_count: validated_items.len().max(1),
                            parser_rolled_back,
                            reason,
                        })
                    }
                }
            }
            Ok((status, axum::Json(payload))) => {
                let reason = extract_promote_rejection_reason(status, &payload);
                abort_fn(proposal_id, reason.clone()).await;
                Ok(GatedDriftRepairDispatchOutcome::PromoteRejected { status, reason })
            }
            Err(ApiError::Conflict(conflict_msg)) => {
                abort_fn(proposal_id, conflict_msg.clone()).await;
                Ok(GatedDriftRepairDispatchOutcome::PromoteConflict(
                    conflict_msg,
                ))
            }
            Err(err) => {
                abort_fn(proposal_id, err.to_string()).await;
                Err(err)
            }
        },
    }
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
    // P1-7: Always reap stale in-flight (`auto_migrating` / `promoting`) proposals
    // from crashed or interrupted runs at cycle start.
    let _ = reap_stale_in_flight_proposals(state, !base_urls.is_empty()).await;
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
            compute_repair_phase_timeout_budget(tokio::time::Instant::now(), deadline)
        else {
            tracing::info!("nano/etch auto-heal cycle deadline nearly reached (preserving promote+apply reserve); deferring remaining drift targets");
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

        // Two-tier fail-closed drift repair:
        // Step 1: Synthesize & 5-Gate-verify candidate YAML WITHOUT persisting or fanning out
        // (`promote: false`), so breaking candidates NEVER touch `forged_parsers` or `nano-spool`.
        let req = ParsersForgeRepairRequest {
            existing_yaml: None,
            parser_name: Some(snap.parser_name.clone()),
            drifted_samples: samples.clone(),
            fingerprint: None,
            promote: false,
            provider: provider_override.clone(),
            max_rounds: Some(3),
            allow_global_builtin_override: false,
        };

        // Background auto-heal only invokes an LLM when meloD has a configured
        // AI provider (`via_melod == true`). If no meloD provider is active,
        // force `$0` offline deterministic synthesis so host env vars
        // (`OPENAI_API_KEY`, etc.) can never leak samples on a non-AI install.
        let melod_selection = if stored.use_ai_provider {
            let sel = resolve_forge_selection(state).await;
            if sel.via_melod { Some(sel) } else { None }
        } else {
            None
        };
        let mut req = req;
        if melod_selection.is_none() {
            req.provider = Some("offline".to_string());
        }
        let selection = melod_selection;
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
                Some(expected_state.clone()),
            ),
        )
        .await;

        let attempt_now_secs = Utc::now().timestamp();
        match repair_outcome {
            Ok(Ok((StatusCode::OK, axum::Json(payload))))
                if payload.get("promotion_allowed").and_then(Value::as_bool) == Some(true)
                    && payload
                        .get("repaired_yaml")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty()) =>
            {
                let raw_candidate_yaml = payload
                    .get("repaired_yaml")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let candidate_yaml =
                    ocsf_forge::vrl_compiler::sanitize_parser_yaml_goldens(&raw_candidate_yaml, None)
                        .map(|(sanitized, _)| sanitized)
                        .unwrap_or(raw_candidate_yaml);

                let repaired_parser_name = payload
                    .get("parser_name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&canonical_name);
                let canonical_repaired_name = canonical_forged_parser_name(repaired_parser_name)
                    .unwrap_or_else(|| canonical_name.clone());
                let repaired_source_type = payload
                    .get("source_type")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        ocsf_forge::cegis::parse_parser_yaml(&candidate_yaml)
                            .ok()
                            .and_then(|p| p.source_type)
                            .filter(|s| !s.trim().is_empty())
                    })
                    .unwrap_or_else(|| {
                        canonical_repaired_name
                            .strip_suffix("_ocsf")
                            .unwrap_or(&canonical_repaired_name)
                            .to_string()
                    });

                let prior_yaml = pre_repair_row
                    .as_ref()
                    .map(|r| r.yaml_body.clone())
                    .or_else(|| {
                        resolve_existing_parser_yaml_in_dirs(
                            &snap.parser_name,
                            &tenant_id,
                            &auto_dirs,
                            &builtin_dirs,
                        )
                    })
                    .or_else(|| {
                        resolve_existing_parser_yaml_in_dirs(
                            &canonical_repaired_name,
                            &tenant_id,
                            &auto_dirs,
                            &builtin_dirs,
                        )
                    });
                let prior_revision = pre_repair_row.as_ref().map(|r| r.current_revision);
                let is_builtin_override = pre_repair_row
                    .as_ref()
                    .is_some_and(|r| r.is_builtin_override)
                    || resolve_existing_parser_yaml_in_dirs(
                        &canonical_repaired_name,
                        &tenant_id,
                        &[],
                        &builtin_dirs,
                    )
                    .is_some()
                    || pre_repair_row.is_none();
                let primary_fp = payload
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        samples
                            .first()
                            .map(|s| nano_spool::ingest::structural_fingerprint(s))
                    });
                let candidate_fingerprints = collect_bounded_fingerprints(
                    pre_repair_row
                        .as_ref()
                        .map_or(&[], |r| r.fingerprints.as_slice()),
                    &[],
                    primary_fp.as_deref(),
                    &samples,
                    Some(&candidate_yaml),
                );
                let source_hint = pre_repair_row
                    .as_ref()
                    .and_then(|r| r.source_hint.clone())
                    .or_else(|| Some(canonical_repaired_name.clone()));
                let change_reason = format!("auto-heal drift repair ({trigger:?})");

                // Step 2: Evaluate downstream impact across all 5 surfaces & enforce impact_policy.
                let gate_res = etch_impact::evaluate_and_gate_auto_heal_candidate(
                    state,
                    AutoHealCandidateInput {
                        tenant_id: tenant_id.clone(),
                        parser_name: canonical_repaired_name.clone(),
                        source_type: repaired_source_type.clone(),
                        trigger_kind: "auto_heal_drift".to_string(),
                        prior_revision,
                        prior_yaml,
                        candidate_yaml: candidate_yaml.clone(),
                        candidate_fingerprints: candidate_fingerprints.clone(),
                        source_hint: source_hint.clone(),
                        is_builtin_override,
                        change_reason: change_reason.clone(),
                        extra_samples: samples.clone(),
                        deadline: Some(deadline),
                    },
                )
                .await;

                let decision = match gate_res {
                    Ok(d) => d,
                    Err(err) => {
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
                                FailureBackoffEntry::next_from_failure(
                                    prior_pg_failures,
                                    attempt_now_secs,
                                )
                            });
                        let err_str = format!("impact gate evaluation failed: {err}");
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
                        if report.last_action.is_none() {
                            report.last_action = Some(format!(
                                "Auto-heal impact gate failed for {} ({err_str})",
                                snap.parser_name
                            ));
                        }
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            parser_name = %snap.parser_name,
                            error = %err,
                            "nano/etch impact gate failed closed; prior parser kept live"
                        );
                        continue;
                    }
                };

                // Step 3: Execute gate decision (promote ONLY on ProceedAutoPromote / ReadyPivtAutoPromote).
                let dispatch_res = execute_gated_drift_repair_decision(
                    decision,
                    || {
                        let promote_req = ParsersForgePromoteRequest {
                            yaml: candidate_yaml.clone(),
                            source_hint: source_hint.clone(),
                            fingerprint: primary_fp.clone(),
                            change_reason: Some(change_reason.clone()),
                            samples: samples.clone(),
                            min_entity_coverage: None,
                            log_source_id: None,
                            allow_raw_vrl: false,
                            backparse_recent: false,
                            backparse_all_historical: false,
                        };
                        let guard = ForgePromoteGuardOptions {
                            expected_state: Some(expected_state.clone()),
                            is_builtin_override,
                            is_repair: true,
                            extra_fingerprints: candidate_fingerprints.clone(),
                            parser_name_override: Some(canonical_repaired_name.clone()),
                        };
                        forge_promote_inner_with_stores_and_backparse_guarded(
                            &auth,
                            promote_req,
                            &base_urls,
                            token.as_deref(),
                            Some(&store),
                            Some(&log_source_store),
                            Some(&state.backparse_jobs),
                            guard,
                        )
                    },
                    |proposal_id, promoted_rev| {
                        let tenant_id = tenant_id.clone();
                        async move {
                            let _ = etch_impact::repo::cas_update_proposal_status(
                                &state.pool,
                                &tenant_id,
                                proposal_id,
                                &["auto_migrating"],
                                "auto_migrating",
                                promoted_rev,
                                false,
                                None,
                                None,
                                None,
                                false,
                                false,
                                false,
                            )
                            .await?;
                            let (proposal, items) = etch_impact::repo::get_proposal_with_items(
                                &state.pool,
                                &tenant_id,
                                proposal_id,
                            )
                            .await?
                            .ok_or_else(|| {
                                ApiError::NotFound(format!("proposal {proposal_id} not found"))
                            })?;
                            etch_impact::migrator::apply_validated_migrations(
                                state, &proposal, &items, None, None,
                            )
                            .await
                        }
                    },
                    |proposal_id, _promoted_rev, fail_reason| {
                        let tenant_id = tenant_id.clone();
                        let auth_for_rb = auth.clone();
                        async move {
                            let loaded = etch_impact::repo::get_proposal_with_items(
                                &state.pool,
                                &tenant_id,
                                proposal_id,
                            )
                            .await;
                            let (parser_rolled_back, all_items_reverted) = match loaded {
                                Ok(Some((proposal, items))) => {
                                    match etch_impact::migrator::rollback_claimed_proposal_and_items(
                                        state,
                                        &auth_for_rb,
                                        None,
                                        None,
                                        &proposal,
                                        &items,
                                        Some(&fail_reason),
                                        etch_impact::migrator::RollbackMode::FailClosedAbort {
                                            claimed_status: "auto_migrating".to_string(),
                                        },
                                    )
                                    .await
                                    {
                                        Ok(rb) => (rb.parser_rolled_back, rb.failed_items == 0),
                                        Err(err) => {
                                            tracing::error!(
                                                tenant_id = %tenant_id,
                                                proposal_id = %proposal_id,
                                                error = %err,
                                                "failed rolling back proposal after pivt auto-apply failure"
                                            );
                                            (false, false)
                                        }
                                    }
                                }
                                Ok(None) => (false, false),
                                Err(err) => {
                                    tracing::error!(
                                        tenant_id = %tenant_id,
                                        proposal_id = %proposal_id,
                                        error = %err,
                                        "failed reloading proposal for fail-closed pivt rollback"
                                    );
                                    (false, false)
                                }
                            };
                            let summary = if parser_rolled_back && all_items_reverted {
                                format!(
                                    "Auto-migration apply failed closed ({fail_reason}); applied items and parser were rolled back to prior state. Held for human review."
                                )
                            } else {
                                format!(
                                    "Auto-migration apply failed closed ({fail_reason}); fail-closed rollback did not finish cleanly (parser_rolled_back={parser_rolled_back}, all_items_reverted={all_items_reverted}) — retry POST /rollback."
                                )
                            };
                            etch_impact::downgrade_failed_pivt_apply_proposal(
                                state,
                                &tenant_id,
                                proposal_id,
                                &summary,
                                parser_rolled_back,
                                all_items_reverted,
                            )
                            .await;
                            parser_rolled_back
                        }
                    },
                    |proposal_id, promoted_rev| {
                        let tenant_id = tenant_id.clone();
                        async move {
                            if let Err(err) = etch_impact::finalize_auto_promoted_proposal(
                                state,
                                &tenant_id,
                                proposal_id,
                                promoted_rev,
                            )
                            .await
                            {
                                tracing::warn!(
                                    tenant_id = %tenant_id,
                                    proposal_id = %proposal_id,
                                    error = %err,
                                    "failed finalizing auto-promoted etch proposal metadata (parser is live)"
                                );
                            }
                        }
                    },
                    |proposal_id, promoted_rev| {
                        let tenant_id = tenant_id.clone();
                        async move {
                            if let Err(err) = etch_impact::finalize_pivt_auto_promoted_proposal(
                                state,
                                &tenant_id,
                                proposal_id,
                                promoted_rev,
                            )
                            .await
                            {
                                tracing::warn!(
                                    tenant_id = %tenant_id,
                                    proposal_id = %proposal_id,
                                    error = %err,
                                    "failed finalizing pivt auto-promoted etch proposal metadata (parser & migrations are live)"
                                );
                            }
                        }
                    },
                    |proposal_id, abort_reason| {
                        let tenant_id = tenant_id.clone();
                        async move {
                            etch_impact::abort_auto_promote_proposal(
                                state,
                                &tenant_id,
                                proposal_id,
                                &abort_reason,
                            )
                            .await;
                        }
                    },
                )
                .await;

                match dispatch_res {
                    Ok(GatedDriftRepairDispatchOutcome::PromotedAuto {
                        proposal_id,
                        revision: rev,
                        beneficial_count,
                        added_fields,
                    }) => {
                        report.drift_repaired += 1;
                        let action_msg = format!(
                            "Auto-repaired parser {} (rev {}, trigger: {:?})",
                            snap.parser_name, rev, trigger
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
                            AuditEvent::builder(AuditSource::ParserRepo, PARSER_FORGE_REPAIRED)
                                .resource("parser", None, Some(snap.parser_name.clone()))
                                .details(json!({
                                    "auto_heal": true,
                                    "tenant_id": tenant_id,
                                    "parser_name": snap.parser_name,
                                    "revision": rev,
                                    "trigger": trigger,
                                    "use_ai_provider": stored.use_ai_provider,
                                    "proposal_id": proposal_id,
                                    "beneficial_count": beneficial_count,
                                    "added_fields": added_fields,
                                }))
                                .build(),
                        );
                        tracing::info!(
                            tenant_id = %tenant_id,
                            parser_name = %snap.parser_name,
                            revision = rev,
                            proposal_id = %proposal_id,
                            beneficial_count,
                            added_fields,
                            "nano/etch auto-heal repaired and promoted drifted parser"
                        );
                    }
                    Ok(GatedDriftRepairDispatchOutcome::PromotedPivtAuto {
                        proposal_id,
                        revision: rev,
                        migrated_count,
                        moved_fields,
                    }) => {
                        report.drift_repaired += 1;
                        let action_msg = format!(
                            "Auto-repaired parser {} with pivt ({} migrated, rev {}, trigger: {:?})",
                            snap.parser_name, migrated_count, rev, trigger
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
                            AuditEvent::builder(AuditSource::ParserRepo, PARSER_FORGE_REPAIRED)
                                .resource("parser", None, Some(snap.parser_name.clone()))
                                .details(json!({
                                    "auto_heal": true,
                                    "tenant_id": tenant_id,
                                    "parser_name": snap.parser_name,
                                    "revision": rev,
                                    "trigger": trigger,
                                    "use_ai_provider": stored.use_ai_provider,
                                    "proposal_id": proposal_id,
                                    "pivt_auto_migrated": migrated_count,
                                    "moved_fields": moved_fields,
                                }))
                                .build(),
                        );
                        tracing::info!(
                            tenant_id = %tenant_id,
                            parser_name = %snap.parser_name,
                            revision = rev,
                            proposal_id = %proposal_id,
                            pivt_auto_migrated = migrated_count,
                            "nano/etch auto-heal promoted drifted parser and applied verified pivt migrations"
                        );
                    }
                    Ok(GatedDriftRepairDispatchOutcome::StagedForReview {
                        proposal_id,
                        breaking_count,
                        failed_migrations,
                        reason,
                    }) => {
                        report.drift_staged_for_review += 1;
                        report.last_action = Some(format!(
                            "Auto-heal staged proposal {} for {} ({} breaking item(s); review required)",
                            proposal_id, snap.parser_name, breaking_count
                        ));
                        if let Ok(mut t) = tracker.lock() {
                            t.release_lease(&cooldown_key);
                            t.record_staged_for_review(cooldown_key.clone(), attempt_now_secs);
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
                            AuditEvent::builder(
                                AuditSource::ParserRepo,
                                "etch_proposal_staged_for_review",
                            )
                            .resource(
                                "etch_proposal",
                                Some(proposal_id),
                                Some(snap.parser_name.clone()),
                            )
                            .details(json!({
                                "auto_heal": true,
                                "tenant_id": tenant_id,
                                "parser_name": snap.parser_name,
                                "proposal_id": proposal_id,
                                "breaking_count": breaking_count,
                                "failed_migrations": failed_migrations,
                                "reason": reason,
                                "trigger": trigger,
                            }))
                            .build(),
                        );
                        tracing::info!(
                            tenant_id = %tenant_id,
                            parser_name = %snap.parser_name,
                            proposal_id = %proposal_id,
                            breaking_count,
                            failed_migrations,
                            "nano/etch auto-heal held breaking drift repair in pending_review (prior parser kept live)"
                        );
                    }
                    Ok(GatedDriftRepairDispatchOutcome::PromoteConflict(conflict_msg)) => {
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
                            "nano/etch auto-heal aborted stale gated promotion due to concurrent operator change"
                        );
                    }
                    Ok(GatedDriftRepairDispatchOutcome::PromoteRejected { status, reason }) => {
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
                                FailureBackoffEntry::next_from_failure(
                                    prior_pg_failures,
                                    attempt_now_secs,
                                )
                            });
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
                        let backoff_secs =
                            entry.next_retry_after_secs.saturating_sub(attempt_now_secs);
                        if report.last_action.is_none() {
                            report.last_action = Some(format!(
                                "Auto-heal promotion deferred for {} ({reason}; failure #{}, backoff {}s)",
                                snap.parser_name, entry.consecutive_failures, backoff_secs
                            ));
                        }
                        tracing::info!(
                            tenant_id = %tenant_id,
                            parser_name = %snap.parser_name,
                            status = %status,
                            reason = %reason,
                            "nano/etch auto-heal gated promotion rejected (prior parser kept live)"
                        );
                    }
                    Ok(GatedDriftRepairDispatchOutcome::PivtApplyFailedRolledBack {
                        proposal_id,
                        failed_apply_count,
                        parser_rolled_back,
                        reason,
                    }) => {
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
                                FailureBackoffEntry::next_from_failure(
                                    prior_pg_failures,
                                    attempt_now_secs,
                                )
                            });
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
                            &reason,
                        )
                        .await;
                        report.last_action = Some(format!(
                            "Auto-heal pivt apply rolled back for {} ({failed_apply_count} failed, parser_rolled_back={parser_rolled_back})",
                            snap.parser_name
                        ));
                        state.emit_audit(
                            AuditEvent::builder(
                                AuditSource::ParserRepo,
                                "etch_pivt_auto_migrate_failed_rolled_back",
                            )
                            .resource(
                                "etch_proposal",
                                Some(proposal_id),
                                Some(snap.parser_name.clone()),
                            )
                            .details(json!({
                                "auto_heal": true,
                                "tenant_id": tenant_id,
                                "parser_name": snap.parser_name,
                                "proposal_id": proposal_id,
                                "failed_apply_count": failed_apply_count,
                                "parser_rolled_back": parser_rolled_back,
                                "reason": reason,
                            }))
                            .build(),
                        );
                        tracing::error!(
                            tenant_id = %tenant_id,
                            parser_name = %snap.parser_name,
                            proposal_id = %proposal_id,
                            failed_apply_count,
                            parser_rolled_back,
                            reason = %reason,
                            "nano/etch pivt auto-migration failed during apply and rolled back fail-closed"
                        );
                    }
                    Err(err) => {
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
                                FailureBackoffEntry::next_from_failure(
                                    prior_pg_failures,
                                    attempt_now_secs,
                                )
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
                        let backoff_secs =
                            entry.next_retry_after_secs.saturating_sub(attempt_now_secs);
                        if report.last_action.is_none() {
                            report.last_action = Some(format!(
                                "Auto-heal promotion failed for {} (failure #{}, backoff {}s)",
                                snap.parser_name, entry.consecutive_failures, backoff_secs
                            ));
                        }
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            parser_name = %snap.parser_name,
                            error = %err,
                            "nano/etch auto-heal gated promotion failed; backing off"
                        );
                    }
                }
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

        // Background auto-heal only invokes an LLM when meloD has a configured
        // AI provider (`via_melod == true`). If no meloD provider is active,
        // force `$0` offline deterministic synthesis so host env vars
        // (`OPENAI_API_KEY`, etc.) can never leak samples on a non-AI install.
        let melod_selection = if stored.use_ai_provider {
            let sel = resolve_forge_selection(state).await;
            if sel.via_melod { Some(sel) } else { None }
        } else {
            None
        };
        let mut req = req;
        if melod_selection.is_none() {
            req.provider = Some("offline".to_string());
        }
        let selection = melod_selection;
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
                let health_repo = nanosiem_core::health::HealthRepository::new(state.pool.clone());
                if let Err(err) = health_repo
                    .notify_admins_for_tenant(
                        &tenant_id,
                        &nanosiem_core::health::repository::HealthNotification {
                            notification_type: nanosiem_core::models::NotificationType::System,
                            title: format!("Log source `{source_hint}` parser auto-forged"),
                            message: Some(format!(
                                "Etch synthesized and promoted parser `{pname}` (rev {rev}) for quarantined log source `{source_hint}` ({} events).",
                                entry.event_count
                            )),
                            link: Some("/settings/etch".to_string()),
                            metadata: json!({
                                "kind": "etch_quarantine_auto_forged",
                                "tenant_id": tenant_id,
                                "parser_name": pname,
                                "source_hint": source_hint,
                                "revision": rev,
                                "quarantined_events": entry.event_count,
                            }),
                        },
                    )
                    .await
                {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        parser_name = %pname,
                        error = %err,
                        "failed notifying admins for etch auto-forged log source parser"
                    );
                }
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

        // P0-08 + Phase 0 unified parser: valid `[A-Za-z0-9._-]` scopes round-trip identically
        // through `system_auto_heal_auth` -> `try_derive_tenant_id`, while colon/traversal scopes
        // fail closed without falling back to the deployment tenant.
        let auth_valid = system_auto_heal_auth("north.lab");
        assert_eq!(
            try_derive_tenant_id(&auth_valid).expect("north.lab must round-trip"),
            "north.lab"
        );
        assert!(is_valid_tenant_scope("north.lab"));

        for unsafe_scope in ["north:lab", "../escape", "..", "a b"] {
            let auth_bad = system_auto_heal_auth(unsafe_scope);
            assert!(
                matches!(try_derive_tenant_id(&auth_bad), Err(ApiError::Forbidden(_))),
                "P0-08: unsafe tenant scope `{unsafe_scope}` must fail closed without falling back to deployment tenant"
            );
            assert!(!is_valid_tenant_scope(unsafe_scope));
        }
    }

    fn build_test_parser_yaml(name: &str, source_type: &str, vrl: &str, samples: &[&str]) -> String {
        let mut yaml = format!("name: {name}\nsource_type: {source_type}\nparser_vrl: |\n");
        for line in vrl.lines() {
            yaml.push_str("  ");
            yaml.push_str(line);
            yaml.push('\n');
        }
        yaml.push_str("samples:\n");
        for sample in samples {
            let escaped = serde_json::to_string(sample).unwrap();
            yaml.push_str(&format!("  - raw: {escaped}\n"));
        }
        yaml
    }

    fn sample_impact_item(proposal_id: Uuid, name: &str, apply_status: &str, err: Option<&str>) -> EtchImpactItem {
        EtchImpactItem {
            id: Uuid::new_v4(),
            proposal_id,
            object_type: "detection_rule".to_string(),
            object_id: Uuid::new_v4(),
            sub_object_id: String::new(),
            object_name: name.to_string(),
            owner_id: None,
            impact_severity: "breaking".to_string(),
            affected_fields: vec!["unmapped.src".to_string()],
            original_query: r#"metadata.log_source="okta_system" unmapped.src="10.0.0.1""#.to_string(),
            proposed_query: Some(
                r#"metadata.log_source="okta_system" src_endpoint.ip="10.0.0.1""#.to_string(),
            ),
            rewrite_source: Some("deterministic_ast".to_string()),
            rewrite_rationale: Some("Renamed moved field unmapped.src -> src_endpoint.ip".to_string()),
            validation_status: "passed".to_string(),
            validation_report: None,
            apply_status: apply_status.to_string(),
            applied_at: None,
            apply_error: err.map(str::to_owned),
            tenant_id: "default".to_string(),
            original_meta_json: None,
            proposed_meta_json: None,
        }
    }

    #[tokio::test]
    async fn two_tier_gate_purely_additive_drift_repair_proceeds_to_auto_promote() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        use crate::handlers::etch_impact::diff::compute_parser_field_diff_sync;
        use crate::handlers::etch_impact::scanner::{classify_query_impact, DiffClassificationSets};
        use crate::handlers::etch_impact::{decide_auto_heal_policy_route, AutoHealPolicyRoute};

        let samples = [
            r#"{"src":"10.0.0.1","email":"alice@corp.io"}"#,
            r#"{"src":"10.0.0.2","email":"bob@corp.io"}"#,
        ];
        let prior_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 3002,
  "metadata": { "log_source": "okta_system" },
  "src_endpoint": { "ip": parsed.src }
}
"#;
        // Candidate keeps every prior field intact and purely adds `actor.user.email_addr`.
        let candidate_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 3002,
  "metadata": { "log_source": "okta_system" },
  "src_endpoint": { "ip": parsed.src },
  "actor": { "user": { "email_addr": parsed.email } }
}
"#;
        let prior_yaml = build_test_parser_yaml("okta_system_ocsf", "okta_system", prior_vrl, &samples);
        let cand_yaml =
            build_test_parser_yaml("okta_system_ocsf", "okta_system", candidate_vrl, &samples);

        let (field_diff, _) =
            compute_parser_field_diff_sync(Some(&prior_yaml), &cand_yaml, &[]).expect("field diff");
        assert!(field_diff.removed_fields.is_empty());
        assert!(field_diff.type_changes.is_empty());
        assert!(field_diff.class_uid_changes.is_empty());
        assert!(field_diff
            .added_fields
            .contains(&"actor.user.email_addr".to_string()));

        let sets = DiffClassificationSets::from_diff(&field_diff);
        let impact = classify_query_impact(
            r#"metadata.log_source="okta_system" actor.user.email_addr="alice@corp.io""#,
            &[],
            &[],
            "okta_system",
            &sets,
        )
        .expect("beneficial rule impact");
        assert_eq!(impact.severity, "beneficial");

        // Zero breaking items -> AutoPromote even under strict default `review_required` policy.
        let route = decide_auto_heal_policy_route("review_required", false, &[], &[]);
        assert_eq!(route, AutoHealPolicyRoute::AutoPromote);

        let proposal_id = Uuid::new_v4();
        let promote_calls = Arc::new(AtomicUsize::new(0));
        let finalize_auto_calls = Arc::new(AtomicUsize::new(0));
        let abort_calls = Arc::new(AtomicUsize::new(0));

        let promote_c = Arc::clone(&promote_calls);
        let finalize_c = Arc::clone(&finalize_auto_calls);
        let abort_c = Arc::clone(&abort_calls);

        let outcome = execute_gated_drift_repair_decision(
            AutoHealGateDecision::ProceedAutoPromote {
                proposal_id,
                field_diff,
                beneficial_count: 1,
            },
            move || {
                let promote_c = Arc::clone(&promote_c);
                async move {
                    promote_c.fetch_add(1, Ordering::SeqCst);
                    Ok((
                        StatusCode::OK,
                        axum::Json(json!({
                            "promoted": true,
                            "persisted": true,
                            "revision": 2,
                        })),
                    ))
                }
            },
            |_pid, _rev| async { Ok(Vec::new()) },
            |_pid, _rev, _reason| async { true },
            move |pid, rev| {
                let finalize_c = Arc::clone(&finalize_c);
                async move {
                    assert_eq!(pid, proposal_id);
                    assert_eq!(rev, Some(2));
                    finalize_c.fetch_add(1, Ordering::SeqCst);
                }
            },
            |_pid, _rev| async {},
            move |_pid, _reason| {
                let abort_c = Arc::clone(&abort_c);
                async move {
                    abort_c.fetch_add(1, Ordering::SeqCst);
                }
            },
        )
        .await
        .expect("dispatch succeeds");

        assert_eq!(
            outcome,
            GatedDriftRepairDispatchOutcome::PromotedAuto {
                proposal_id,
                revision: 2,
                beneficial_count: 1,
                added_fields: 1,
            }
        );
        assert_eq!(promote_calls.load(Ordering::SeqCst), 1);
        assert_eq!(finalize_auto_calls.load(Ordering::SeqCst), 1);
        assert_eq!(abort_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn two_tier_gate_breaking_drift_repair_stages_for_review_without_calling_promote() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        use crate::handlers::etch_impact::diff::compute_parser_field_diff_sync;
        use crate::handlers::etch_impact::scanner::{classify_query_impact, DiffClassificationSets};
        use crate::handlers::etch_impact::{decide_auto_heal_policy_route, AutoHealPolicyRoute};

        let samples = [
            r#"{"src":"10.0.0.1"}"#,
            r#"{"src":"10.0.0.2"}"#,
        ];
        let prior_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 3002,
  "metadata": { "log_source": "okta_system" },
  "unmapped": { "src": parsed.src }
}
"#;
        // Candidate moves `unmapped.src` -> `src_endpoint.ip` (breaks queries reading `unmapped.src`).
        let candidate_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 3002,
  "metadata": { "log_source": "okta_system" },
  "src_endpoint": { "ip": parsed.src }
}
"#;
        let prior_yaml = build_test_parser_yaml("okta_system_ocsf", "okta_system", prior_vrl, &samples);
        let cand_yaml =
            build_test_parser_yaml("okta_system_ocsf", "okta_system", candidate_vrl, &samples);

        let (field_diff, _) =
            compute_parser_field_diff_sync(Some(&prior_yaml), &cand_yaml, &[]).expect("field diff");
        assert!(field_diff.removed_fields.contains(&"unmapped.src".to_string()));
        assert!(field_diff
            .moved_fields
            .iter()
            .any(|m| m.old_path == "unmapped.src" && m.new_path == "src_endpoint.ip"));

        let sets = DiffClassificationSets::from_diff(&field_diff);
        let impact = classify_query_impact(
            r#"metadata.log_source="okta_system" unmapped.src="10.0.0.1""#,
            &[],
            &[],
            "okta_system",
            &sets,
        )
        .expect("breaking detection rule");
        assert_eq!(impact.severity, "breaking");

        let route =
            decide_auto_heal_policy_route("review_required", false, &[], &["detection_rule"]);
        assert_eq!(
            route,
            AutoHealPolicyRoute::StageForReview {
                excluded_surface_count: 0,
            }
        );

        let proposal_id = Uuid::new_v4();
        let promote_calls = Arc::new(AtomicUsize::new(0));
        let apply_calls = Arc::new(AtomicUsize::new(0));
        let finalize_calls = Arc::new(AtomicUsize::new(0));

        let promote_c = Arc::clone(&promote_calls);
        let apply_c = Arc::clone(&apply_calls);
        let finalize_c = Arc::clone(&finalize_calls);

        let outcome = execute_gated_drift_repair_decision(
            AutoHealGateDecision::StagedForReview {
                proposal_id,
                breaking_count: 1,
                failed_migrations: 0,
                reason: "Breaking impact held for operator review".to_string(),
            },
            move || {
                let promote_c = Arc::clone(&promote_c);
                async move {
                    promote_c.fetch_add(1, Ordering::SeqCst);
                    panic!("FAIL-CLOSED VIOLATION: promote must NEVER be called for StagedForReview");
                }
            },
            move |_pid, _rev| {
                let apply_c = Arc::clone(&apply_c);
                async move {
                    apply_c.fetch_add(1, Ordering::SeqCst);
                    Ok(Vec::new())
                }
            },
            |_pid, _rev, _reason| async { false },
            move |_pid, _rev| {
                let finalize_c = Arc::clone(&finalize_c);
                async move {
                    finalize_c.fetch_add(1, Ordering::SeqCst);
                }
            },
            |_pid, _rev| async {},
            |_pid, _reason| async {},
        )
        .await
        .expect("staged dispatch succeeds");

        assert_eq!(
            outcome,
            GatedDriftRepairDispatchOutcome::StagedForReview {
                proposal_id,
                breaking_count: 1,
                failed_migrations: 0,
                reason: "Breaking impact held for operator review".to_string(),
            }
        );
        assert_eq!(
            promote_calls.load(Ordering::SeqCst),
            0,
            "breaking drift repair must never touch forged_parsers or ingest nodes"
        );
        assert_eq!(apply_calls.load(Ordering::SeqCst), 0);
        assert_eq!(finalize_calls.load(Ordering::SeqCst), 0);

        // Verify staged cooldown prevents 60s tick spam without incrementing failure counters.
        let mut tracker = EtchAutoHealTracker::new();
        let t0 = 1_795_000_000i64;
        tracker.record_staged_for_review("drift:default:okta_system_ocsf".to_string(), t0);
        assert!(tracker.is_in_cooldown("drift:default:okta_system_ocsf", t0 + 60));
        assert!(!tracker.is_in_cooldown("drift:default:okta_system_ocsf", t0 + 3600));
        assert_eq!(tracker.consecutive_failures("drift:default:okta_system_ocsf"), 0);
    }

    #[tokio::test]
    async fn two_tier_gate_pivt_auto_migrate_rolls_back_fail_closed_on_partial_apply_failure() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let proposal_id = Uuid::new_v4();
        let validated = vec![
            sample_impact_item(proposal_id, "Rule A", "pending", None),
            sample_impact_item(proposal_id, "Rule B", "pending", None),
        ];

        let promote_calls = Arc::new(AtomicUsize::new(0));
        let apply_calls = Arc::new(AtomicUsize::new(0));
        let rollback_calls = Arc::new(AtomicUsize::new(0));
        let finalize_pivt_calls = Arc::new(AtomicUsize::new(0));

        let promote_c = Arc::clone(&promote_calls);
        let apply_c = Arc::clone(&apply_calls);
        let rollback_c = Arc::clone(&rollback_calls);
        let finalize_c = Arc::clone(&finalize_pivt_calls);

        let outcome = execute_gated_drift_repair_decision(
            AutoHealGateDecision::ReadyPivtAutoPromote {
                proposal_id,
                field_diff: etch_impact::EtchFieldDiff::default(),
                validated_items: validated,
            },
            move || {
                let promote_c = Arc::clone(&promote_c);
                async move {
                    promote_c.fetch_add(1, Ordering::SeqCst);
                    Ok((
                        StatusCode::OK,
                        axum::Json(json!({
                            "promoted": true,
                            "persisted": true,
                            "revision": 3,
                        })),
                    ))
                }
            },
            move |pid, _rev| {
                let apply_c = Arc::clone(&apply_c);
                async move {
                    apply_c.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![
                        sample_impact_item(pid, "Rule A", "applied", None),
                        sample_impact_item(pid, "Rule B", "failed", Some("concurrent edit conflict")),
                    ])
                }
            },
            move |pid, rev, _reason| {
                let rollback_c = Arc::clone(&rollback_c);
                async move {
                    assert_eq!(pid, proposal_id);
                    assert_eq!(rev, Some(3));
                    rollback_c.fetch_add(1, Ordering::SeqCst);
                    true
                }
            },
            |_pid, _rev| async {},
            move |_pid, _rev| {
                let finalize_c = Arc::clone(&finalize_c);
                async move {
                    finalize_c.fetch_add(1, Ordering::SeqCst);
                }
            },
            |_pid, _reason| async {},
        )
        .await
        .expect("dispatch succeeds with fail-closed rollback");

        assert!(matches!(
            outcome,
            GatedDriftRepairDispatchOutcome::PivtApplyFailedRolledBack {
                proposal_id: pid,
                failed_apply_count: 1,
                parser_rolled_back: true,
                ..
            } if pid == proposal_id
        ));
        assert_eq!(promote_calls.load(Ordering::SeqCst), 1);
        assert_eq!(apply_calls.load(Ordering::SeqCst), 1);
        assert_eq!(rollback_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            finalize_pivt_calls.load(Ordering::SeqCst),
            0,
            "partial apply failure must never finalize as promoted_pivt_auto"
        );
    }

    #[tokio::test]
    async fn two_tier_gate_pivt_auto_migrate_succeeds_when_all_items_apply_cleanly() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let proposal_id = Uuid::new_v4();
        let validated = vec![
            sample_impact_item(proposal_id, "Rule A", "pending", None),
            sample_impact_item(proposal_id, "Rule B", "pending", None),
        ];

        let promote_calls = Arc::new(AtomicUsize::new(0));
        let apply_calls = Arc::new(AtomicUsize::new(0));
        let rollback_calls = Arc::new(AtomicUsize::new(0));
        let finalize_pivt_calls = Arc::new(AtomicUsize::new(0));

        let promote_c = Arc::clone(&promote_calls);
        let apply_c = Arc::clone(&apply_calls);
        let rollback_c = Arc::clone(&rollback_calls);
        let finalize_c = Arc::clone(&finalize_pivt_calls);

        let outcome = execute_gated_drift_repair_decision(
            AutoHealGateDecision::ReadyPivtAutoPromote {
                proposal_id,
                field_diff: etch_impact::EtchFieldDiff::default(),
                validated_items: validated,
            },
            move || {
                let promote_c = Arc::clone(&promote_c);
                async move {
                    promote_c.fetch_add(1, Ordering::SeqCst);
                    Ok((
                        StatusCode::OK,
                        axum::Json(json!({
                            "promoted": true,
                            "persisted": true,
                            "revision": 4,
                        })),
                    ))
                }
            },
            move |pid, _rev| {
                let apply_c = Arc::clone(&apply_c);
                async move {
                    apply_c.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![
                        sample_impact_item(pid, "Rule A", "applied", None),
                        sample_impact_item(pid, "Rule B", "applied", None),
                    ])
                }
            },
            move |_pid, _rev, _reason| {
                let rollback_c = Arc::clone(&rollback_c);
                async move {
                    rollback_c.fetch_add(1, Ordering::SeqCst);
                    true
                }
            },
            |_pid, _rev| async {},
            move |pid, rev| {
                let finalize_c = Arc::clone(&finalize_c);
                async move {
                    assert_eq!(pid, proposal_id);
                    assert_eq!(rev, Some(4));
                    finalize_c.fetch_add(1, Ordering::SeqCst);
                }
            },
            |_pid, _reason| async {},
        )
        .await
        .expect("pivt auto-migrate dispatch succeeds");

        assert_eq!(
            outcome,
            GatedDriftRepairDispatchOutcome::PromotedPivtAuto {
                proposal_id,
                revision: 4,
                migrated_count: 2,
                moved_fields: 0,
            }
        );
        assert_eq!(promote_calls.load(Ordering::SeqCst), 1);
        assert_eq!(apply_calls.load(Ordering::SeqCst), 1);
        assert_eq!(rollback_calls.load(Ordering::SeqCst), 0);
        assert_eq!(finalize_pivt_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn p1_7_repair_phase_timeout_budget_reserves_promote_and_apply_headroom() {
        let now = tokio::time::Instant::now();
        // With 240s cycle budget, repair gets capped at MAX_AUTO_HEAL_ATTEMPT_SECS (180s),
        // leaving 60s >= 45s reserve for promote+apply.
        let full = compute_repair_phase_timeout_budget(
            now,
            now + Duration::from_secs(ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS),
        )
        .expect("full budget should allow repair");
        assert_eq!(full, Duration::from_secs(MAX_AUTO_HEAL_ATTEMPT_SECS));

        // With 100s remaining, repair gets 100 - 45 = 55s, preserving 45s reserve.
        let partial = compute_repair_phase_timeout_budget(now, now + Duration::from_secs(100))
            .expect("100s remaining should allow 55s repair");
        assert_eq!(
            partial,
            Duration::from_secs(100 - etch_impact::MIN_PROMOTE_AND_APPLY_BUDGET_SECS)
        );

        // With 50s remaining (< 45s reserve + 15s min repair), repair is deferred (`None`).
        assert!(
            compute_repair_phase_timeout_budget(now, now + Duration::from_secs(50)).is_none(),
            "must defer repair when insufficient budget remains beyond promote+apply reserve"
        );
    }

    #[tokio::test]
    async fn p1_5_modified_since_item_during_pivt_auto_apply_triggers_fail_closed_rollback() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let proposal_id = Uuid::new_v4();
        let validated = vec![
            sample_impact_item(proposal_id, "Rule A", "pending", None),
            sample_impact_item(proposal_id, "Rule B", "pending", None),
        ];

        let rollback_calls = Arc::new(AtomicUsize::new(0));
        let finalize_pivt_calls = Arc::new(AtomicUsize::new(0));
        let rollback_c = Arc::clone(&rollback_calls);
        let finalize_c = Arc::clone(&finalize_pivt_calls);

        let outcome = execute_gated_drift_repair_decision(
            AutoHealGateDecision::ReadyPivtAutoPromote {
                proposal_id,
                field_diff: etch_impact::EtchFieldDiff::default(),
                validated_items: validated,
            },
            || async {
                Ok((
                    StatusCode::OK,
                    axum::Json(json!({
                        "promoted": true,
                        "persisted": true,
                        "revision": 7,
                    })),
                ))
            },
            move |pid, _rev| async move {
                Ok(vec![
                    sample_impact_item(pid, "Rule A", "applied", None),
                    sample_impact_item(
                        pid,
                        "Rule B",
                        "modified_since",
                        Some("detection rule query was modified concurrently"),
                    ),
                ])
            },
            move |_pid, _rev, _reason| {
                let rollback_c = Arc::clone(&rollback_c);
                async move {
                    rollback_c.fetch_add(1, Ordering::SeqCst);
                    true
                }
            },
            |_pid, _rev| async {},
            move |_pid, _rev| {
                let finalize_c = Arc::clone(&finalize_c);
                async move {
                    finalize_c.fetch_add(1, Ordering::SeqCst);
                }
            },
            |_pid, _reason| async {},
        )
        .await
        .expect("modified_since must trigger fail-closed rollback");

        assert!(matches!(
            outcome,
            GatedDriftRepairDispatchOutcome::PivtApplyFailedRolledBack {
                failed_apply_count: 1,
                parser_rolled_back: true,
                ..
            }
        ));
        assert_eq!(rollback_calls.load(Ordering::SeqCst), 1);
        assert_eq!(finalize_pivt_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn r2_p2_reaper_detects_unrecorded_candidate_promotion_via_yaml_sha256() {
        let candidate = "name: sysmon_ocsf\nsource_type: sysmon\nparser_vrl: |\n  .class_uid = 1007\n";
        let live_same_trimmed = format!("  {candidate}\n");
        let live_different =
            "name: sysmon_ocsf\nsource_type: sysmon\nparser_vrl: |\n  .class_uid = 4003\n";

        // Timeout happened inside promote: live parser matches candidate YAML at rev 3 (prior was 2).
        assert!(live_parser_matches_unrecorded_candidate_promotion(
            Some(2),
            candidate,
            3,
            &live_same_trimmed,
        ));
        // First-time promotion (prior_revision None) matching candidate YAML at rev 1.
        assert!(live_parser_matches_unrecorded_candidate_promotion(
            None,
            candidate,
            1,
            candidate,
        ));
        // Still at prior_revision -> NOT newly promoted.
        assert!(!live_parser_matches_unrecorded_candidate_promotion(
            Some(2),
            candidate,
            2,
            candidate,
        ));
        // Live YAML differs -> NOT this candidate.
        assert!(!live_parser_matches_unrecorded_candidate_promotion(
            Some(2),
            candidate,
            3,
            live_different,
        ));
    }
}
