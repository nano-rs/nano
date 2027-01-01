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
use nano_spool::ingest::SampleMode;
use nanosiem_core::audit::{AuditEvent, AuditSource, LOG_SOURCE_CREATED};
use nanosiem_core::auth::{permissions, ScopeSet, TokenClaims};
use nanosiem_parsers::log_sources::add_feed_sessions::AddFeedSessionRepository;
use nanosiem_parsers::log_sources::connect::{
    auto_register_unassigned_route_key, removed_unassigned_keys, set_aside_removed,
    source_route_key, unassigned_sources, SourceActivity, SourceActivityReader, UnassignedSource,
    ACTIVITY_WINDOW_HOURS, AUTO_REGISTERED_DESCRIPTION_MARKER,
};
use nanosiem_parsers::log_sources::health_series::source_route_keys;
use nanosiem_parsers::log_sources::{LogSource, FORGED_VERSION_CHANGE_REASON};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::error::ApiError;
use crate::handlers::etch_impact::{
    self, AutoHealCandidateInput, AutoHealGateDecision, EtchImpactItem,
};
use crate::handlers::parsers_forge::{
    canonical_forge_source_slug, canonical_forged_parser_name, collect_bounded_fingerprints,
    collect_drifted_samples_from_all_nodes, extract_prior_ir_from_record,
    forge_promote_inner_with_stores_and_backparse_guarded, is_generic_transport_source_type,
    forge_repair_inner_with_stores_guarded,
    forge_synth_inner_with_stores_and_backparse_guarded, is_valid_tenant_scope,
    merge_node_sample_responses, percent_encode_query_value, proxy_get_to_ingest,
    resolve_auto_parsers_dirs, resolve_builtin_parsers_dirs, resolve_deployment_tenant_id,
    resolve_existing_parser_yaml_in_dirs, resolve_forge_selection, resolve_internal_control_token,
    sanitize_safe_path_segment, try_derive_tenant_id, ExpectedForgeRowState,
    ForgeLiveSamplesResponse, ForgePromoteGuardOptions, ForgeRegistryStore, ForgedParserRecord,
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
/// Outer wall-clock deadline for one `run_etch_auto_heal_cycle` pass (`P2-06`, `NAN-6222`).
pub const ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS: u64 = 420;
/// Maximum wall-clock budget granted to a single synthesis/repair attempt (`P2-06`, `NAN-6222`).
pub const MAX_AUTO_HEAL_ATTEMPT_SECS: u64 = 360;
/// Minimum remaining cycle deadline required before dispatching another attempt (`P2-06`).
pub const MIN_AUTO_HEAL_ATTEMPT_BUDGET_SECS: u64 = 15;
/// Bounded per-target lease TTL so crashed/cancelled cycles never strand a target forever (`P2-06`, `NAN-6222`).
pub const AUTO_HEAL_LEASE_TTL_SECS: i64 = 450;
/// Minimum 24h typed-OCSF parse ratio below which Phase 1 storage backstop and Phase 1b
/// generated-VRL adoption trigger autonomous upgrade (`NAN-6222`).
pub const LOW_PARSE_RATE_AUTO_HEAL_THRESHOLD: f64 = 0.80;
/// Version prefix stamped on structural sample digests in `etch_auto_heal_backoff` (`NAN-6222`).
pub(crate) const AUTO_HEAL_SAMPLE_DIGEST_PREFIX: &str = "v2:";
/// Minimum raw sample lines needed before auto-forging immediately without waiting for
/// the low-volume settle window (`NAN-6208`).
pub const MIN_QUARANTINE_SAMPLE_LINES: usize = 3;
/// Environment variable overriding the settle age (seconds) before low-volume feeds (`1..=2`
/// samples) become eligible for autonomous forging (`NAN-6208`; default `300`, `0` in tests).
pub const ENV_ETCH_LOW_VOLUME_SETTLE_SECS: &str = "NANO_ETCH_LOW_VOLUME_SETTLE_SECS";
/// Default settle duration (5 minutes) for low-volume feeds with `1..=2` samples (`NAN-6208`).
pub const DEFAULT_ETCH_LOW_VOLUME_SETTLE_SECS: i64 = 300;
/// Maximum unassigned route keys auto-registered in a single auto-heal cycle (anti-DoS cap, `NAN-6208`).
pub const MAX_AUTO_REGISTER_PER_CYCLE: usize = 5;
/// Maximum total auto-registered log sources permitted per tenant (anti-DoS cap, `NAN-6208`).
pub const MAX_AUTO_REGISTERED_PER_TENANT: usize = 100;
/// Bounded 24h storage fallback sample limit for quiet Phase 1b feeds (`NAN-6208`).
pub const PHASE1B_STORAGE_FALLBACK_LIMIT: usize = 64;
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
    pub auto_finished: usize,
    pub quarantine_forged: usize,
    pub unassigned_registered: usize,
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

    pub fn clear_failure_entry(&mut self, key: &str) {
        self.failed_entries.remove(key);
    }

    pub fn is_in_promote_or_lease_cooldown(&self, key: &str, now_secs: i64) -> bool {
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
        false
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

/// Sanitize a single-line diagnostic token by collapsing control characters / newlines.
fn flatten_diagnostic_text(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Scrub raw event PII, credentials, and literal value excerpts from a forge rejection
/// diagnostic BEFORE persisting to `etch_auto_heal_backoff.last_error` or emitting logs
/// (`NAN-6226`, Fable R1 P1-3). Preserves structural field names, gate names, and error codes.
fn sanitize_rejection_diagnostic_text(raw: &str) -> String {
    use std::sync::OnceLock;

    let mut s = flatten_diagnostic_text(raw);
    if s.is_empty() {
        return s;
    }

    // Strip raw golden literal tails (`: v1=Some("alice@corp.com") vs v2=None`,
    // `: v1=["curl -H Authorization: Bearer ..."]`) down to structural regression summaries.
    for marker in [": v1=", " v1=", ": v2=", " v2="] {
        if let Some(pos) = s.find(marker) {
            s.truncate(pos);
            s = s.trim_end_matches([':', ' ', ';', ',']).to_string();
        }
    }

    static RE_AUTH_HEADER: OnceLock<regex::Regex> = OnceLock::new();
    static RE_JWT: OnceLock<regex::Regex> = OnceLock::new();
    static RE_KV_SECRET: OnceLock<regex::Regex> = OnceLock::new();
    static RE_API_KEY: OnceLock<regex::Regex> = OnceLock::new();
    static RE_EMAIL: OnceLock<regex::Regex> = OnceLock::new();
    static RE_IPV6: OnceLock<regex::Regex> = OnceLock::new();
    static RE_IPV4: OnceLock<regex::Regex> = OnceLock::new();
    static RE_QUOTED_VALUE: OnceLock<regex::Regex> = OnceLock::new();
    static RE_LONG_HEX: OnceLock<regex::Regex> = OnceLock::new();

    let re_auth = RE_AUTH_HEADER.get_or_init(|| {
        regex::Regex::new(r"(?i)\b(?:bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{6,}")
            .expect("valid auth regex")
    });
    let re_jwt = RE_JWT.get_or_init(|| {
        regex::Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
            .expect("valid jwt regex")
    });
    let re_kv_secret = RE_KV_SECRET.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)\b(?:api[_-]?key|secret|password|passwd|pwd|access[_-]?token|auth[_-]?token|authorization)["']?\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;)"']+)"#,
        )
        .expect("valid kv secret regex")
    });
    let re_api_key = RE_API_KEY.get_or_init(|| {
        regex::Regex::new(
            r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b",
        )
        .expect("valid api key regex")
    });
    let re_email = RE_EMAIL.get_or_init(|| {
        regex::Regex::new(
            r"\b[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b",
        )
        .expect("valid email regex")
    });
    // Match full, compressed (`::`), and IPv4-mapped IPv6 addresses without matching `HH:MM:SS`
    // timestamps or Rust module paths like `foo::add`.
    let re_ipv6 = RE_IPV6.get_or_init(|| {
        regex::Regex::new(
            r"(?P<pre>^|[^A-Za-z0-9_:])(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){6}(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{0,4}::(?:[0-9a-fA-F]{1,4}:){0,5}(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5}|::[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6}|(?:[0-9a-fA-F]{1,4}:){1,7}:)(?P<post>$|[^A-Za-z0-9_:])",
        )
        .expect("valid ipv6 regex")
    });
    let re_ipv4 = RE_IPV4.get_or_init(|| {
        regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid ipv4 regex")
    });
    let re_quoted = RE_QUOTED_VALUE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)\b(value|got|found|actual|input|sample|raw|parse)\s*[:=]?\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`)"#,
        )
        .expect("valid quoted value regex")
    });
    let re_hex = RE_LONG_HEX.get_or_init(|| {
        regex::Regex::new(r"\b[0-9a-fA-F]{24,}\b").expect("valid hex regex")
    });

    let s = re_auth.replace_all(&s, "[REDACTED_AUTH]");
    let s = re_jwt.replace_all(&s, "[REDACTED_JWT]");
    let s = re_kv_secret.replace_all(&s, "[REDACTED_SECRET]");
    let s = re_api_key.replace_all(&s, "[REDACTED_KEY]");
    let s = re_email.replace_all(&s, "[REDACTED_EMAIL]");
    // Run IPv6 scrubber before IPv4 (handles `::ffff:192.0.2.1` cleanly) and run a second pass
    // if colons remain so immediately adjacent space-separated IPv6 addresses are both scrubbed.
    let s = re_ipv6.replace_all(&s, "${pre}[REDACTED_IP]${post}");
    let s = if s.contains(':') {
        re_ipv6
            .replace_all(&s, "${pre}[REDACTED_IP]${post}")
            .into_owned()
    } else {
        s.into_owned()
    };
    let s = re_ipv4.replace_all(&s, "[REDACTED_IP]");
    let s = re_quoted.replace_all(&s, "$1 [REDACTED]");
    let s = re_hex.replace_all(&s, "[REDACTED_HEX]");
    s.into_owned()
}

/// Extract a concise, PII-scrubbed rejection reason (`<= 300` UTF-8 bytes) from a
/// `/api/v1/parsers/forge/*` JSON response so `etch_auto_heal_backoff.last_error` and cycle logs
/// surface concrete failing 5-Gate diagnostics, `golden_failures`, or golden regression errors
/// instead of opaque `"HTTP 200"` or boilerplate `"Promotion refused: 5-Gate or golden verification
/// failed"` messages (`NAN-6226`, `NAN-6230`).
pub fn extract_forge_rejection_reason(status: StatusCode, payload: &Value) -> String {
    const MAX_REASON_BYTES: usize = 300;
    const MAX_DIAGNOSTICS: usize = 4;

    let mut gate_details: Vec<String> = Vec::new();
    let mut golden_details: Vec<String> = Vec::new();

    fn push_unique_diag(target: &mut Vec<String>, item: &str, cap: usize) {
        let clean = sanitize_rejection_diagnostic_text(item);
        if !clean.is_empty() && !target.contains(&clean) && target.len() < cap {
            target.push(clean);
        }
    }

    fn format_diagnostic_item(item: &Value) -> Option<String> {
        if let Some(s) = item.as_str() {
            let clean = sanitize_rejection_diagnostic_text(s);
            return (!clean.is_empty()).then(|| truncate_error_summary(&clean, 120));
        }
        let obj = item.as_object()?;
        let gate = obj.get("gate").and_then(Value::as_str).unwrap_or("").trim();
        let code = obj.get("code").and_then(Value::as_str).unwrap_or("").trim();
        let attr = obj
            .get("attribute_path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let msg = obj
            .get("message")
            .or_else(|| obj.get("error"))
            .or_else(|| obj.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let scrubbed_msg = sanitize_rejection_diagnostic_text(msg);
        let formatted = if !gate.is_empty() && !attr.is_empty() && !code.is_empty() {
            format!("{gate}:{attr} ({code})")
        } else if !gate.is_empty() && !attr.is_empty() {
            format!("{gate}:{attr}")
        } else if !gate.is_empty() && !code.is_empty() && !scrubbed_msg.is_empty() {
            format!(
                "{gate}:{code} ({})",
                truncate_error_summary(&scrubbed_msg, 96)
            )
        } else if !gate.is_empty() && !code.is_empty() {
            format!("{gate}:{code}")
        } else if !scrubbed_msg.is_empty() {
            truncate_error_summary(&scrubbed_msg, 120)
        } else {
            String::new()
        };
        (!formatted.is_empty()).then_some(formatted)
    }

    fn format_golden_failure_item(item: &Value) -> Option<String> {
        if let Some(s) = item.as_str() {
            let clean = sanitize_rejection_diagnostic_text(s);
            return (!clean.is_empty()).then(|| truncate_error_summary(&clean, 120));
        }
        let obj = item.as_object()?;
        let idx = obj
            .get("index")
            .or_else(|| obj.get("golden_index"))
            .and_then(Value::as_u64);
        let expected = obj
            .get("expected_class_uid")
            .or_else(|| obj.get("expected"))
            .and_then(|v| {
                v.as_u64().map(|n| n.to_string()).or_else(|| {
                    v.as_str()
                        .map(sanitize_rejection_diagnostic_text)
                        .filter(|s| !s.is_empty())
                        .map(|s| truncate_error_summary(&s, 32))
                })
            });
        let actual = obj
            .get("actual_class_uid")
            .or_else(|| obj.get("actual"))
            .and_then(|v| {
                v.as_u64().map(|n| n.to_string()).or_else(|| {
                    v.as_str()
                        .map(sanitize_rejection_diagnostic_text)
                        .filter(|s| !s.is_empty())
                        .map(|s| truncate_error_summary(&s, 32))
                })
            });
        let msg = obj
            .get("message")
            .or_else(|| obj.get("error"))
            .or_else(|| obj.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let scrubbed_msg = sanitize_rejection_diagnostic_text(msg);
        let prefix = idx.map_or_else(|| "golden".to_string(), |i| format!("golden[{i}]"));
        let formatted = match (expected.as_deref(), actual.as_deref(), scrubbed_msg.is_empty()) {
            (Some(exp), Some(act), true) => format!("{prefix} expected class_uid={exp}, got {act}"),
            (Some(exp), Some(act), false) => format!(
                "{prefix} expected class_uid={exp}, got {act} ({})",
                truncate_error_summary(&scrubbed_msg, 80)
            ),
            (_, _, false) => format!("{prefix}: {}", truncate_error_summary(&scrubbed_msg, 104)),
            (Some(exp), None, true) => format!("{prefix} expected class_uid={exp}"),
            _ => String::new(),
        };
        (!formatted.is_empty()).then_some(formatted)
    }

    if let Some(reg_errs) = payload.get("regression_errors").and_then(Value::as_array) {
        for err in reg_errs {
            if golden_details.len() >= MAX_DIAGNOSTICS {
                break;
            }
            if let Some(s) = err.as_str() {
                let clean = sanitize_rejection_diagnostic_text(s);
                if !clean.is_empty() {
                    let capped = truncate_error_summary(&clean, 120);
                    push_unique_diag(&mut golden_details, &capped, MAX_DIAGNOSTICS);
                }
            }
        }
    }

    if let Some(gf_arr) = payload.get("golden_failures").and_then(Value::as_array) {
        for item in gf_arr {
            if golden_details.len() >= MAX_DIAGNOSTICS {
                break;
            }
            if let Some(formatted) = format_golden_failure_item(item) {
                push_unique_diag(&mut golden_details, &formatted, MAX_DIAGNOSTICS);
            }
        }
    }

    if let Some(verif) = payload.get("verification") {
        let diag_arrays = [
            verif.get("errors").and_then(Value::as_array),
            verif.get("diagnostics").and_then(Value::as_array),
        ];
        for arr in diag_arrays.into_iter().flatten() {
            for item in arr {
                if gate_details.len() >= MAX_DIAGNOSTICS {
                    break;
                }
                if let Some(formatted) = format_diagnostic_item(item) {
                    push_unique_diag(&mut gate_details, &formatted, MAX_DIAGNOSTICS);
                }
            }
        }
    }

    // Also inspect top-level `payload["diagnostics"]` when `verification.errors` was absent/empty
    // (or still has headroom), ensuring promote 422 payloads never lose gate diagnostics.
    if gate_details.len() < MAX_DIAGNOSTICS {
        if let Some(top_diags) = payload.get("diagnostics").and_then(Value::as_array) {
            for item in top_diags {
                if gate_details.len() >= MAX_DIAGNOSTICS {
                    break;
                }
                if let Some(formatted) = format_diagnostic_item(item) {
                    push_unique_diag(&mut gate_details, &formatted, MAX_DIAGNOSTICS);
                }
            }
        }
    }

    // Interleave / combine gate and golden diagnostics so neither can crowd out the other.
    let has_gate_diags = !gate_details.is_empty();
    let mut details: Vec<String> = Vec::with_capacity(MAX_DIAGNOSTICS);
    if !golden_details.is_empty() && !gate_details.is_empty() {
        for item in golden_details.iter().take(2) {
            push_unique_diag(&mut details, item, MAX_DIAGNOSTICS);
        }
        for item in gate_details.iter().take(2) {
            push_unique_diag(&mut details, item, MAX_DIAGNOSTICS);
        }
    }
    for item in golden_details.iter().chain(gate_details.iter()) {
        if details.len() >= MAX_DIAGNOSTICS {
            break;
        }
        push_unique_diag(&mut details, item, MAX_DIAGNOSTICS);
    }

    let explicit_error = payload
        .get("error")
        .and_then(Value::as_str)
        .map(sanitize_rejection_diagnostic_text)
        .filter(|s| !s.is_empty());
    let rejection_reason = payload
        .get("rejection_reason")
        .and_then(Value::as_str)
        .map(sanitize_rejection_diagnostic_text)
        .filter(|s| !s.is_empty());

    let combined = if let Some(err) = explicit_error {
        if details.is_empty() {
            err
        } else {
            format!("{err}: {}", details.join("; "))
        }
    } else if let Some(rej) = rejection_reason {
        let is_cold_replay_boilerplate = rej
            .contains("failed self-contained cold replay with sanitized embedded goldens");
        let is_generic_gate_boilerplate = rej.contains("5-Gate verification did not pass")
            || rej.contains("5-Gate or golden verification failed");
        if details.is_empty() {
            rej
        } else if is_cold_replay_boilerplate {
            format!("Cold replay failed: {}", details.join("; "))
        } else if is_generic_gate_boilerplate {
            if has_gate_diags {
                format!("5-Gate failed: {}", details.join("; "))
            } else {
                format!("Golden verification failed: {}", details.join("; "))
            }
        } else {
            format!("{rej}: {}", details.join("; "))
        }
    } else if !details.is_empty() {
        details.join("; ")
    } else if let Some(verif) = payload.get("verification") {
        let mut failed_gates: Vec<&str> = Vec::new();
        for (field, label) in [
            ("gate1_compile_ok", "gate1_compile"),
            ("gate2_runtime_ok", "gate2_runtime"),
            ("gate3_contract_ok", "gate3_contract"),
            ("gate4_linter_ok", "gate4_linter"),
            ("gate5_coverage_ok", "gate5_coverage"),
        ] {
            if verif.get(field).and_then(Value::as_bool) == Some(false) {
                failed_gates.push(label);
            }
        }
        let parsed = verif
            .get("samples_parsed_ok")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let tested = verif
            .get("samples_tested")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if !failed_gates.is_empty() {
            format!(
                "5-Gate failed ({}; {parsed}/{tested} parsed)",
                failed_gates.join(", ")
            )
        } else {
            format!("HTTP {} (not promoted)", status.as_u16())
        }
    } else {
        format!("HTTP {} (not promoted)", status.as_u16())
    };

    truncate_error_summary(&combined, MAX_REASON_BYTES)
}

/// Daily auto-heal attempt cap for a given target (`NAN-6226`):
/// - Untried targets (`prior_failures == 0`) may draw up to the full `max_heals_per_day`.
/// - Retrying targets (`prior_failures > 0`) are bounded to the first 50% of `max_heals_per_day`
///   (`(max_heals_per_day / 2).max(1)`), guaranteeing stubborn failing feeds can NEVER starve
///   untried healthy sources out of the daily auto-heal cap while keeping strict total daily caps.
pub fn effective_daily_cap_for_attempt(max_heals_per_day: i32, prior_failures: u32) -> i32 {
    let total_cap = max_heals_per_day.max(1);
    if prior_failures == 0 || total_cap <= 1 {
        total_cap
    } else {
        (total_cap / 2).max(1)
    }
}

/// [`effective_daily_cap_for_attempt`] for a target that may only draw from the first half of the
/// day's attempts even without a failure (`NAN-6317`): one that already had its attempt today, or
/// one that only its sender names. The other half stays free for sources a person set up.
pub(crate) fn daily_cap_for_target(
    max_heals_per_day: i32,
    prior_failures: u32,
    attempted_today: bool,
    named_by_sender: bool,
) -> i32 {
    let first_half_only = attempted_today || named_by_sender;
    effective_daily_cap_for_attempt(max_heals_per_day, prior_failures.max(u32::from(first_half_only)))
}

/// Whether nano/etch registered this source itself, from a name a sender declared.
fn is_auto_registered(source: &LogSource) -> bool {
    source
        .description
        .as_deref()
        .is_some_and(|d| d.starts_with(AUTO_REGISTERED_DESCRIPTION_MARKER))
}

/// Whether only a sender vouches for a target: no log source that a person set up matches `keys`.
/// `false` while there is no such source at all, because then there is nobody to keep attempts for.
pub(crate) fn named_only_by_sender(sources: &[LogSource], keys: &[&str]) -> bool {
    let mut person_made =
        sources.iter().filter(|s| s.kind != "enrichment" && !is_auto_registered(s)).peekable();
    person_made.peek().is_some() && !person_made.any(|s| log_source_matches_any_key(s, keys))
}

/// `(tenant_id, target_key)` of every target that already asked for an attempt today (UTC). A
/// deferred target counts too: its lease row no longer tells whether it had an attempt before.
async fn load_targets_attempted_today(pool: &PgPool) -> HashSet<(String, String)> {
    let res: Result<Vec<(String, String)>, sqlx::Error> = sqlx::query_as(
        r#"
        SELECT tenant_id, target_key
        FROM etch_auto_heal_leases
        WHERE started_at >= date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
          AND status <> 'reserve_failed'
        LIMIT 10000
        "#,
    )
    .fetch_all(pool)
    .await;
    match res {
        Ok(rows) => rows.into_iter().collect(),
        Err(err) => {
            if !is_pg_undefined_table(&err) {
                tracing::warn!(error = ?err, "failed loading today's auto-heal targets");
            }
            HashSet::new()
        }
    }
}

/// Maximum number of `cycle_budget` slots Phase 1 retrying targets (`prior_failures > 0`) may
/// consume within a single cycle so untried Phase 1b / Phase 2 sources always retain cycle headroom
/// (`NAN-6226`).
pub fn phase1_retry_cycle_cap(cycle_budget: usize) -> usize {
    if cycle_budget >= 2 {
        cycle_budget.saturating_sub(1)
    } else {
        cycle_budget
    }
}

/// Record normalized lowercase slug & canonical `_ocsf` variants for a tenant/source touched in
/// the current auto-heal cycle (attempted or actively backed off) so Phase 2 never duplicates
/// Phase 1 / Phase 1b synthesis on the exact same feed (`NAN-6226`).
pub(crate) fn record_attempted_source_slugs(
    attempted: &mut HashSet<(String, String)>,
    tenant_id: &str,
    keys: &[&str],
) {
    for raw in keys {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            continue;
        }
        attempted.insert((tenant_id.to_string(), trimmed.clone()));
        if let Some(stripped) = trimmed.strip_suffix("_ocsf").filter(|s| !s.is_empty()) {
            attempted.insert((tenant_id.to_string(), stripped.to_string()));
        } else {
            attempted.insert((tenant_id.to_string(), format!("{trimmed}_ocsf")));
        }
        if let Some(cname) = canonical_forged_parser_name(&trimmed) {
            attempted.insert((tenant_id.to_string(), cname.clone()));
            if let Some(stripped) = cname.strip_suffix("_ocsf").filter(|s| !s.is_empty()) {
                attempted.insert((tenant_id.to_string(), stripped.to_string()));
            }
        }
    }
}

/// Returns `true` if any of `keys` (or their `_ocsf`/canonical equivalents) was already attempted
/// or actively backed off in an earlier phase of this auto-heal cycle (`NAN-6226`).
pub(crate) fn source_slugs_attempted_this_cycle(
    attempted: &HashSet<(String, String)>,
    tenant_id: &str,
    keys: &[&str],
) -> bool {
    keys.iter().any(|raw| {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return false;
        }
        if attempted.contains(&(tenant_id.to_string(), trimmed.clone())) {
            return true;
        }
        if let Some(stripped) = trimmed.strip_suffix("_ocsf").filter(|s| !s.is_empty()) {
            if attempted.contains(&(tenant_id.to_string(), stripped.to_string())) {
                return true;
            }
        } else if attempted.contains(&(tenant_id.to_string(), format!("{trimmed}_ocsf"))) {
            return true;
        }
        if let Some(cname) = canonical_forged_parser_name(&trimmed) {
            if attempted.contains(&(tenant_id.to_string(), cname)) {
                return true;
            }
        }
        false
    })
}

/// Effective prior failure count for a Phase 2 quarantine candidate (`NAN-6226`, Fable R1 P1-2):
/// carries forward the maximum consecutive failures from BOTH `quarantine:{tenant}:{slug}` AND any
/// matching deployment `LogSource` Phase 1b `finish:{tenant}:{ls.id}` backoff row so an expired
/// Phase 1b failure never looks "untried" in Phase 2 and can never bypass the 50% retry reserve.
pub(crate) fn effective_phase2_prior_failures(
    quarantine_prior_failures: u32,
    matching_finish_prior_failures: u32,
) -> u32 {
    quarantine_prior_failures.max(matching_finish_prior_failures)
}

/// Bulk-load persisted `consecutive_failures` per `(tenant_id, target_key)` from
/// `etch_auto_heal_backoff` in a single bounded query (`LIMIT 10000`) so Phase 1, Phase 1b, and
/// Phase 2 can prioritize untried sources ahead of retrying sources without N+1 queries
/// (`NAN-6226`, Fable R1 P3-3).
async fn load_pg_backoff_failure_counts(pool: &PgPool) -> HashMap<(String, String), u32> {
    let res = sqlx::query(
        r#"
        SELECT tenant_id, target_key, consecutive_failures
        FROM etch_auto_heal_backoff
        WHERE consecutive_failures > 0
        LIMIT 10000
        "#,
    )
    .fetch_all(pool)
    .await;

    let mut out = HashMap::new();
    match res {
        Ok(rows) => {
            for row in rows {
                if let (Ok(tid), Ok(key), Ok(cnt)) = (
                    row.try_get::<String, _>("tenant_id"),
                    row.try_get::<String, _>("target_key"),
                    row.try_get::<i32, _>("consecutive_failures"),
                ) {
                    if cnt > 0 {
                        out.insert((tid, key), cnt as u32);
                    }
                }
            }
        }
        Err(err) if is_pg_undefined_table(&err) => {}
        Err(err) => {
            tracing::debug!(
                error = ?err,
                "failed bulk-loading etch_auto_heal_backoff counts for untried-first ordering"
            );
        }
    }
    out
}

/// Versioned structural sample digest (`"v2:<sha256>"`) computed over deduplicated sorted
/// structural fingerprints so volatile timestamps/UUIDs never trigger retry storms while
/// genuine structural changes or pre-`v2:` upgrade rollouts gracefully reset backoff (`NAN-6222`).
pub(crate) fn samples_digest(samples: &[String]) -> String {
    let mut fps: Vec<String> = samples
        .iter()
        .map(|s| nano_spool::ingest::structural_fingerprint(s))
        .collect();
    fps.sort();
    fps.dedup();
    let mut hasher = Sha256::new();
    hasher.update(AUTO_HEAL_SAMPLE_DIGEST_PREFIX.as_bytes());
    for fp in &fps {
        hasher.update(fp.as_bytes());
        hasher.update(b"\n");
    }
    format!(
        "{AUTO_HEAL_SAMPLE_DIGEST_PREFIX}{}",
        hex::encode(hasher.finalize())
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PgBackoffRecord {
    pub entry: FailureBackoffEntry,
    pub last_sample_hash: Option<String>,
    pub last_error: Option<String>,
}

/// Compute the distributed + in-memory heal lease TTL for an attempt with budget `attempt_timeout`,
/// adding explicit headroom for post-synthesis promote+apply (`MIN_PROMOTE_AND_APPLY_BUDGET_SECS`)
/// plus outer cycle grace (`ETCH_AUTO_HEAL_CYCLE_GRACE_SECS`) so the lease never expires mid-promote
/// (`NAN-6222` Fable R1 P1-2).
pub(crate) fn compute_heal_lease_ttl_secs(attempt_timeout: Duration) -> i64 {
    (attempt_timeout.as_secs() as i64)
        .saturating_add(etch_impact::MIN_PROMOTE_AND_APPLY_BUDGET_SECS as i64)
        .saturating_add(ETCH_AUTO_HEAL_CYCLE_GRACE_SECS as i64)
        .clamp(MIN_AUTO_HEAL_ATTEMPT_BUDGET_SECS as i64, AUTO_HEAL_LEASE_TTL_SECS)
}

/// Returns `true` when a persisted backoff row came from a pre-`NAN-6222` release (legacy
/// unversioned raw-sample hash or a legacy `180s` timeout error with no `v2:` hash) so upgrading
/// immediately retries previously circuit-broken feeds like `github_webhook` with prompt compaction
/// + 360s budget.
///
/// Once a row carries the `"v2:"` structural digest prefix, this ALWAYS returns `false` so a `v2:`
/// row whose error text happens to mention `"180s"` can NEVER infinitely reset backoff (`Fable R1 P2-4`).
pub(crate) fn should_reset_backoff_on_upgrade(
    prior_sample_hash: Option<&str>,
    prior_error: Option<&str>,
) -> bool {
    if let Some(prev) = prior_sample_hash.map(str::trim).filter(|s| !s.is_empty()) {
        if prev.starts_with(AUTO_HEAL_SAMPLE_DIGEST_PREFIX) {
            return false;
        }
        return true;
    }
    if let Some(err) = prior_error {
        let lc = err.to_ascii_lowercase();
        if lc.contains("180s") && (lc.contains("timed out") || lc.contains("budget")) {
            return true;
        }
    }
    false
}

/// Returns `true` when persisted failure backoff should be gracefully reset either because of a
/// versioned compaction/budget upgrade (`should_reset_backoff_on_upgrade`) OR — ONLY after the
/// active backoff/circuit-breaker window has already expired (`!backoff_active`) — because the
/// structural sample digest changed (`NAN-6222`, `Fable R1 P2-4`).
///
/// Never bypasses an active backoff/circuit-breaker on rotating malformed quarantine rings.
pub(crate) fn should_reset_backoff_for_sample_or_upgrade(
    prior_sample_hash: Option<&str>,
    prior_error: Option<&str>,
    current_sample_hash: &str,
    backoff_active: bool,
) -> bool {
    if should_reset_backoff_on_upgrade(prior_sample_hash, prior_error) {
        return true;
    }
    if backoff_active {
        return false;
    }
    match prior_sample_hash.map(str::trim).filter(|s| !s.is_empty()) {
        Some(prev) => prev != current_sample_hash,
        None => false,
    }
}

async fn load_pg_backoff(
    pool: &PgPool,
    tenant_id: &str,
    target_key: &str,
) -> Option<PgBackoffRecord> {
    let res = sqlx::query(
        r#"
        SELECT
            consecutive_failures,
            EXTRACT(EPOCH FROM updated_at)::BIGINT AS updated_secs,
            EXTRACT(EPOCH FROM next_retry_after)::BIGINT AS next_retry_secs,
            EXTRACT(EPOCH FROM circuit_open_until)::BIGINT AS circuit_until_secs,
            last_sample_hash,
            last_error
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
            let last_sample_hash = row
                .try_get::<Option<String>, _>("last_sample_hash")
                .ok()
                .flatten();
            let last_error = row
                .try_get::<Option<String>, _>("last_error")
                .ok()
                .flatten();
            Some(PgBackoffRecord {
                entry: FailureBackoffEntry {
                    consecutive_failures,
                    last_failed_at_secs,
                    next_retry_after_secs,
                    circuit_open_until_secs,
                },
                last_sample_hash,
                last_error,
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

/// Evaluate persisted PG + in-memory failure backoff for `cooldown_key`, gracefully resetting
/// legacy pre-`v2:` / 180s-timeout rows or rows whose structural sample digest changed (`NAN-6222`).
/// Returns `(is_blocked, prior_consecutive_failures)`.
async fn resolve_effective_backoff(
    pool: &PgPool,
    tracker: &Mutex<EtchAutoHealTracker>,
    tenant_id: &str,
    cooldown_key: &str,
    current_sample_hash: Option<&str>,
    now_secs: i64,
) -> (bool, u32) {
    if tracker
        .lock()
        .map(|t| t.is_in_promote_or_lease_cooldown(cooldown_key, now_secs))
        .unwrap_or(false)
    {
        return (true, 0);
    }
    let pg_backoff = load_pg_backoff(pool, tenant_id, cooldown_key).await;
    if let Some(rec) = pg_backoff {
        let is_active = rec.entry.is_active(now_secs);
        let should_reset = match current_sample_hash {
            Some(curr) => should_reset_backoff_for_sample_or_upgrade(
                rec.last_sample_hash.as_deref(),
                rec.last_error.as_deref(),
                curr,
                is_active,
            ),
            None => should_reset_backoff_on_upgrade(
                rec.last_sample_hash.as_deref(),
                rec.last_error.as_deref(),
            ),
        };
        if should_reset {
            clear_pg_backoff(pool, tenant_id, cooldown_key).await;
            if let Ok(mut t) = tracker.lock() {
                t.clear_failure_entry(cooldown_key);
            }
            tracing::info!(
                tenant_id,
                target_key = cooldown_key,
                prior_failures = rec.entry.consecutive_failures,
                "reset etch_auto_heal_backoff due to upgraded compaction/timeout budget or post-expiry shape change (NAN-6222)"
            );
            return (false, 0);
        }
        if let Ok(mut t) = tracker.lock() {
            t.seed_failure_entry(cooldown_key.to_string(), rec.entry);
        }
        if is_active {
            return (true, rec.entry.consecutive_failures);
        }
        return (false, rec.entry.consecutive_failures);
    }
    if tracker
        .lock()
        .map(|t| t.is_in_cooldown(cooldown_key, now_secs))
        .unwrap_or(false)
    {
        return (true, 0);
    }
    (false, 0)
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

/// Resolve the low-volume settle window (`NANO_ETCH_LOW_VOLUME_SETTLE_SECS`, default 300s).
pub fn resolve_low_volume_settle_secs() -> i64 {
    std::env::var(ENV_ETCH_LOW_VOLUME_SETTLE_SECS)
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|v| v.clamp(0, 86_400))
        .unwrap_or(DEFAULT_ETCH_LOW_VOLUME_SETTLE_SECS)
}

/// Returns `true` when `sample_count` is eligible for autonomous forging/registration (`NAN-6208`):
/// - `>= 3` samples/events: eligible immediately
/// - `1..=2` samples/events: eligible once `oldest_activity_ms` is at least `settle_secs` old
///   (or immediately when `settle_secs == 0`).
pub fn low_volume_ready_to_forge(
    sample_count: usize,
    oldest_activity_ms: Option<i64>,
    now_ms: i64,
    settle_secs: i64,
) -> bool {
    if sample_count >= MIN_QUARANTINE_SAMPLE_LINES {
        return true;
    }
    if sample_count == 0 {
        return false;
    }
    if settle_secs <= 0 {
        return true;
    }
    let Some(oldest_ms) = oldest_activity_ms.filter(|&ms| ms > 0) else {
        return false;
    };
    now_ms.saturating_sub(oldest_ms) >= settle_secs.saturating_mul(1000)
}

/// Returns `true` when `vrl` is empty, whitespace/comment-only, or the `. = .` raw passthrough
/// placeholder (`NAN-6208`). Any real custom VRL statements return `false`.
pub fn is_blank_or_passthrough_vrl(vrl: &str) -> bool {
    let mut non_comment_lines = vrl
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let Some(first) = non_comment_lines.next() else {
        return true;
    };
    if non_comment_lines.next().is_some() {
        return false;
    }
    let compact: String = first.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact == ".=."
}

/// Returns `true` when `vrl` is blank/passthrough OR was machine-generated by Etch / `ocsf-forge`
/// / repo library generators (e.g. `scripts/residual_spill.py` or `# NAN-5898 placeholder`).
///
/// Strictly returns `false` for visual `# nano-pipe-v2` plans AND for truly custom human-written
/// VRL so operator-authored parsers remain 100% protected (`NAN-6222`).
pub fn is_etch_or_generated_vrl(vrl: &str) -> bool {
    is_etch_or_generated_vrl_with_active_version(vrl, None, None)
}

/// Active-version-aware variant of [`is_etch_or_generated_vrl`] (`Fable R1 P2-7`, `NAN-6226`):
/// checks `log_source_versions.version_number` + `change_reason` (matching `pipeline_sync.rs:2172`)
/// so:
/// - Initial stock generated-library installs (`version_number <= 1, change_reason = "publish"`
///   from AddFeed/seeder on `scripts/residual_spill.py` / `# NAN-5898 placeholder`, e.g.
///   `ops_platform_api`) ARE eligible for Phase 1b upgrade.
/// - Operator hand-edits in the UI (`version_number > 1` with `"publish"`, unknown version with
///   `"publish"`, `"revert"`, custom reason, OR ANY non-forged reason on `# Deterministically
///   compiled by etch`) remain strictly protected as custom hand-written VRL!
pub fn is_etch_or_generated_vrl_with_active_version(
    vrl: &str,
    active_version_number: Option<i32>,
    active_change_reason: Option<&str>,
) -> bool {
    if vrl.trim_start().starts_with(nanosiem_parsers::parsers::pipe::HEADER) {
        return false;
    }
    if is_blank_or_passthrough_vrl(vrl) {
        return true;
    }
    let mut is_etch_header = false;
    let mut is_generated_library_header = false;
    // Inspect the header comment block (first 12 lines) for known machine-generated markers.
    for line in vrl.lines().take(12) {
        let trimmed = line.trim();
        if !trimmed.starts_with('#') {
            continue;
        }
        let lc = trimmed.to_ascii_lowercase();
        if lc.starts_with("# deterministically compiled by etch")
            || lc.starts_with("# deterministically compiled by ocsf-forge")
        {
            is_etch_header = true;
            break;
        }
        if lc.contains("generated by scripts/residual_spill.py")
            || lc.contains("# nan source timezone. generated by scripts/")
            || lc.contains("# nan-5898 placeholder")
        {
            is_generated_library_header = true;
            break;
        }
    }
    if !is_etch_header && !is_generated_library_header {
        return false;
    }
    if let Some(reason) = active_change_reason.map(str::trim).filter(|s| !s.is_empty()) {
        if reason == FORGED_VERSION_CHANGE_REASON {
            return true;
        }
        // For Etch-compiled headers, ANY non-forged active version reason means an operator
        // manually published/reverted a custom edit in the UI while keeping the comment header!
        if is_etch_header {
            return false;
        }
        // For generated-library headers (`scripts/residual_spill.py` / placeholder), allow
        // non-edit deployment/seed reasons (`deploy`, `initial`, `import`, `seed`) AND initial
        // stock library deploys (`version_number == 1 && change_reason == "publish"`), while
        // strictly rejecting v0/negative, v2+ UI publish, unknown-version publish, revert, and custom edits!
        let lc = reason.to_ascii_lowercase();
        if matches!(lc.as_str(), "deploy" | "initial" | "import" | "seed") {
            return true;
        }
        return lc == "publish" && active_version_number == Some(1);
    }
    true
}

/// Returns `true` when 24h parse counts show real events arriving (`total > 0`), unclassified
/// events present (`unclassified_24h > 0`), and typed-OCSF parse rate `< 80%` (`NAN-6222`).
pub fn parse_rate_needs_upgrade(typed_24h: u64, unclassified_24h: u64) -> bool {
    let total = typed_24h.saturating_add(unclassified_24h);
    if total == 0 || unclassified_24h == 0 {
        return false;
    }
    (typed_24h as f64 / total as f64) < LOW_PARSE_RATE_AUTO_HEAL_THRESHOLD
}

/// Strict anti-DoS / injection allowlist for Phase 2b autonomous route-key registration
/// (`NAN-6208`): matches `^[a-z0-9][a-z0-9_-]{1,62}$`, rejects reserved/native/canary hints,
/// and enforces [`nanosiem_parsers::log_sources::connect::validate_route_key`].
pub fn is_valid_auto_register_slug(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if !(2..=63).contains(&bytes.len()) {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    if !bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return false;
    }
    if RESERVED_OR_NATIVE_SOURCE_HINTS.contains(&raw) || raw.starts_with("nanocutovercanary") {
        return false;
    }
    nanosiem_parsers::log_sources::connect::validate_route_key(raw).is_ok()
}

/// Canonicalize any parser name, source_hint, route_key, or dot-slug (e.g. `"acme.vpn"`,
/// `"ACME.VPN_OCSF"`, `"acme_vpn_ocsf"`) into a unified base slug (`"acme_vpn"`) so Manual
/// mode opt-out, custom VRL guards, and Phase 1b alias checks never miss across naming forms
/// (`NAN-6208` P1-3 / P1-5).
pub(crate) fn normalize_slug_for_matching(raw: &str) -> String {
    let stripped = canonical_forge_source_slug(raw);
    let canonical = canonical_forged_parser_name(&stripped).unwrap_or_else(|| {
        stripped
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect()
    });
    canonical_forge_source_slug(&canonical).to_ascii_lowercase()
}

fn log_source_matches_any_key(source: &LogSource, names_or_keys: &[&str]) -> bool {
    if source.kind == "enrichment" {
        return false;
    }
    let mut source_slugs: Vec<String> = Vec::new();
    let mut push_slug = |raw: &str| {
        let slug = normalize_slug_for_matching(raw);
        if !slug.is_empty() && !source_slugs.iter().any(|s| s == &slug) {
            source_slugs.push(slug);
        }
    };
    push_slug(&source_route_key(source));
    if let Some(mvs) = source.match_values.as_deref() {
        for mv in mvs {
            push_slug(mv);
        }
    }
    if !is_generic_transport_source_type(&source.source_type) {
        push_slug(&source.source_type);
    }
    push_slug(&source.name);
    push_slug(&nanosiem_core::vector_naming::safe_name(&source.name));

    names_or_keys.iter().any(|raw| {
        let slug = normalize_slug_for_matching(raw);
        !slug.is_empty() && source_slugs.iter().any(|s| s == &slug)
    })
}

/// Returns `true` when `ls` has never gone live and is still unfinished (`NAN-6240`):
/// either a modern `draft` row, or a legacy pre-draft row created with
/// `lifecycle_status == "active"`, `enabled == false`, `deployed == false`,
/// `deployed_at == None`, and `first_deployed_at == None` (and absent from
/// `ever_deployed_ids` when deployment history is supplied).
///
/// Operator-paused previously-deployed sources carry `deployed == true`,
/// `deployed_at.is_some()`, `first_deployed_at.is_some()`, or a successful
/// `deploy`/`undeploy` row in `log_source_deployments` (`ever_deployed_ids`),
/// so they NEVER return `true` here (preserving B9, including pre-migration-399 rows).
pub fn is_never_deployed_unfinished(ls: &LogSource) -> bool {
    ls.is_never_deployed_unfinished()
}

/// History-aware variant of [`is_never_deployed_unfinished`] that also rejects
/// pre-migration-399 previously-deployed & undeployed sources present in
/// `ever_deployed_ids` (`log_source_deployments` history, `NAN-6240` P1-2).
pub fn is_never_deployed_unfinished_with_history(
    ls: &LogSource,
    ever_deployed_ids: &HashSet<Uuid>,
) -> bool {
    ls.lifecycle_status == "draft"
        || (ls.is_never_deployed_unfinished() && !ever_deployed_ids.contains(&ls.id))
}

/// Returns `true` ONLY when a never-deployed unfinished row is eligible to bypass the
/// `custom_handwritten_vrl` guard (`NAN-6240` P1-1):
/// - `draft` rows remain eligible (handled via AddFeed/Quick Connect/Phase 2b).
/// - Legacy pre-draft never-deployed rows (`lifecycle_status == "active"`, `!enabled`,
///   `!deployed`, `deployed_at.is_none()`, `first_deployed_at.is_none()`, not in
///   `ever_deployed_ids`) bypass `custom_handwritten_vrl` ONLY when ALL of:
///   1. `!ls.source_parser_linked` (not a catalog-linked parser)
///   2. NOT a `# nano-pipe-v2` visual plan
///   3. Provably broken/unvalidated (`!ls.validated` and the compiler rejects `ls.parser_vrl`; a
///      program that could not be checked is not broken)
///
/// Valid/compilable custom VRLs staged via Terraform, API, CLI, or catalog import are
/// strictly protected and never hijacked by Phase 1b.
fn is_broken_never_deployed_placeholder_vrl(
    ls: &LogSource,
    ever_deployed_ids: &HashSet<Uuid>,
) -> bool {
    if ls.lifecycle_status == "draft" {
        return true;
    }
    if !is_never_deployed_unfinished_with_history(ls, ever_deployed_ids) {
        return false;
    }
    if ls.source_parser_linked {
        return false;
    }
    if ls
        .parser_vrl
        .trim_start()
        .starts_with(nanosiem_parsers::parsers::pipe::HEADER)
    {
        return false;
    }
    !ls.validated
        && matches!(
            ocsf_forge::verifier::compile_vrl_checked(&ls.parser_vrl),
            Err(ocsf_forge::verifier::CompileError::Rejected(_))
        )
}

/// Returns `true` when a single PostgreSQL `log_sources` row opts out of autonomous Etch
/// auto-heal: Manual mode (`auto_heal_enabled == false`) ALWAYS opts out, and any disabled
/// source that is NOT a never-deployed unfinished row (`!enabled && !is_never_deployed_unfinished_with_history`)
/// is treated as operator-paused and strictly opts out (B9).
fn log_source_row_opts_out_of_auto_heal(
    ls: &LogSource,
    ever_deployed_ids: &HashSet<Uuid>,
) -> bool {
    !ls.auto_heal_enabled
        || (!ls.enabled && !is_never_deployed_unfinished_with_history(ls, ever_deployed_ids))
}

/// Returns `true` when any matching PostgreSQL `log_sources` row opts out of autonomous Etch
/// auto-heal (`auto_heal_enabled == false`, Manual mode) or is a previously-deployed
/// operator-paused source (`!enabled && !is_never_deployed_unfinished`). Fail-closed across
/// Phase 1, Phase 1b, and Phase 2.
pub fn log_source_opts_out_of_auto_heal(
    sources: &[LogSource],
    log_source_id: Option<Uuid>,
    names_or_keys: &[&str],
) -> bool {
    let empty = HashSet::new();
    log_source_opts_out_of_auto_heal_with_history(sources, log_source_id, names_or_keys, &empty)
}

/// History-aware variant of [`log_source_opts_out_of_auto_heal`] (`NAN-6240` P1-2) that
/// also enforces B9 opt-out for pre-migration-399 undeployed sources in `ever_deployed_ids`.
pub fn log_source_opts_out_of_auto_heal_with_history(
    sources: &[LogSource],
    log_source_id: Option<Uuid>,
    names_or_keys: &[&str],
    ever_deployed_ids: &HashSet<Uuid>,
) -> bool {
    if let Some(ls_id) = log_source_id {
        if let Some(ls) = sources.iter().find(|s| s.id == ls_id) {
            if log_source_row_opts_out_of_auto_heal(ls, ever_deployed_ids) {
                return true;
            }
        }
    }
    sources.iter().any(|ls| {
        log_source_matches_any_key(ls, names_or_keys)
            && log_source_row_opts_out_of_auto_heal(ls, ever_deployed_ids)
    })
}

/// Returns `true` when a persisted `forged_parsers` row is custom hand-written IR-less VRL
/// (`allow_raw_vrl == true` or no declarative `ir_json`/YAML `ir:`). Autonomous Phase 1 drift
/// repair (even with AI enabled) MUST NEVER overwrite custom hand-written IR-less VRL (`NAN-6208` P1-3).
pub(crate) fn forged_parser_is_handwritten_ir_less(row: &ForgedParserRecord) -> bool {
    row.allow_raw_vrl || extract_prior_ir_from_record(row).is_none()
}

/// Returns `true` when any matching PostgreSQL `log_sources` row carries active/deployed custom
/// hand-written VRL (`!is_etch_or_generated_vrl`), preventing autonomous Phase 1 / Phase 1b
/// from overwriting operator-authored parsers (`NAN-6208` P1-3, `NAN-6222`).
/// Only provably broken unlinked never-deployed placeholder VRLs
/// ([`is_broken_never_deployed_placeholder_vrl`]) are excluded so valid staged Terraform/API/catalog
/// custom VRLs remain 100% protected (`NAN-6240` P1-1).
pub fn log_source_has_custom_handwritten_vrl(
    sources: &[LogSource],
    log_source_id: Option<Uuid>,
    names_or_keys: &[&str],
) -> bool {
    let empty = HashSet::new();
    log_source_has_custom_handwritten_vrl_with_history(
        sources,
        log_source_id,
        names_or_keys,
        &empty,
    )
}

/// History-aware variant of [`log_source_has_custom_handwritten_vrl`] (`NAN-6240` P1-1/P1-2).
pub fn log_source_has_custom_handwritten_vrl_with_history(
    sources: &[LogSource],
    log_source_id: Option<Uuid>,
    names_or_keys: &[&str],
    ever_deployed_ids: &HashSet<Uuid>,
) -> bool {
    let is_custom = |ls: &LogSource| {
        ls.kind != "enrichment"
            && !is_etch_or_generated_vrl(&ls.parser_vrl)
            && !is_broken_never_deployed_placeholder_vrl(ls, ever_deployed_ids)
            && (ls.deployed || ls.lifecycle_status == "active")
    };
    if let Some(ls_id) = log_source_id {
        if let Some(ls) = sources.iter().find(|s| s.id == ls_id) {
            if is_custom(ls) {
                return true;
            }
        }
    }
    sources
        .iter()
        .any(|ls| log_source_matches_any_key(ls, names_or_keys) && is_custom(ls))
}

/// Returns `true` when any matching PostgreSQL `log_sources` row already carries active/deployed
/// non-passthrough VRL (`!is_blank_or_passthrough_vrl`), including generated-library VRLs.
///
/// Phase 2 quarantine synthesis only sees quarantined unmatched samples (never combined
/// parsed+unparsed 24h traffic) and has no non-regression check against an existing live VRL,
/// so Phase 2 MUST leave ALL active non-passthrough sources untouched and defer degraded
/// generated-library VRL adoption exclusively to Phase 1b (`NAN-6222`).
pub fn log_source_has_active_non_passthrough_vrl(
    sources: &[LogSource],
    log_source_id: Option<Uuid>,
    names_or_keys: &[&str],
) -> bool {
    let is_active_non_passthrough = |ls: &LogSource| {
        ls.kind != "enrichment"
            && !is_blank_or_passthrough_vrl(&ls.parser_vrl)
            && (ls.deployed || ls.lifecycle_status == "active")
    };
    if let Some(ls_id) = log_source_id {
        if let Some(ls) = sources.iter().find(|s| s.id == ls_id) {
            if is_active_non_passthrough(ls) {
                return true;
            }
        }
    }
    sources
        .iter()
        .any(|ls| log_source_matches_any_key(ls, names_or_keys) && is_active_non_passthrough(ls))
}

/// Find the unambiguous PostgreSQL `log_sources.id` matching an unlinked active `forged_parsers`
/// row (`rec.log_source_id == None`) by canonical route key, `match_values`, `source_hint`, or
/// normalized slug (`NAN-6222`, `Fable R1 P2-7`).
///
/// Skips enrichment, disabled/paused (`!enabled`), Manual-mode (`!auto_heal_enabled`), custom
/// hand-written VRL (`!is_etch_or_generated_vrl`), and already-linked (`already_linked_ids`)
/// `LogSource`s. Returns `None` if zero or >1 eligible sources match.
pub(crate) fn find_unambiguous_log_source_link_for_forged_parser(
    rec: &ForgedParserRecord,
    sources: &[LogSource],
    already_linked_ids: &HashSet<Uuid>,
) -> Option<Uuid> {
    if rec.log_source_id.is_some() || !rec.status.eq_ignore_ascii_case("active") {
        return None;
    }
    let mut keys: Vec<&str> = vec![rec.name.as_str()];
    if let Some(hint) = rec
        .source_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        keys.push(hint);
    }
    let mut matches = sources.iter().filter(|ls| {
        ls.kind != "enrichment"
            && ls.enabled
            && ls.auto_heal_enabled
            && !already_linked_ids.contains(&ls.id)
            && is_etch_or_generated_vrl(&ls.parser_vrl)
            && log_source_matches_any_key(ls, &keys)
    });
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(first.id)
}

/// Backfill `forged_parsers.log_source_id` for any unlinked active deployment-tenant forged
/// parsers that unambiguously match an existing eligible `log_sources` row (`NAN-6222`).
async fn reconcile_unlinked_forged_parser_links(
    store: &dyn ForgeRegistryStore,
    deployment_tenant: &str,
    all_pg_parsers: &mut [ForgedParserRecord],
    all_log_sources: &[LogSource],
) -> usize {
    let mut already_linked_ids: HashSet<Uuid> = all_pg_parsers
        .iter()
        .filter(|r| r.tenant_id == deployment_tenant)
        .filter_map(|r| r.log_source_id)
        .collect();
    let mut linked = 0usize;
    for rec in all_pg_parsers.iter_mut() {
        if rec.tenant_id != deployment_tenant {
            continue;
        }
        let Some(ls_id) = find_unambiguous_log_source_link_for_forged_parser(
            rec,
            all_log_sources,
            &already_linked_ids,
        ) else {
            continue;
        };
        match store
            .link_log_source_id(&rec.tenant_id, &rec.name, ls_id)
            .await
        {
            Ok(()) => {
                rec.log_source_id = Some(ls_id);
                already_linked_ids.insert(ls_id);
                linked += 1;
                tracing::info!(
                    tenant_id = %rec.tenant_id,
                    parser_name = %rec.name,
                    log_source_id = %ls_id,
                    "auto-linked unlinked forged_parsers row to matching log_sources row (NAN-6222)"
                );
            }
            Err(err) => {
                tracing::warn!(
                    tenant_id = %rec.tenant_id,
                    parser_name = %rec.name,
                    log_source_id = %ls_id,
                    error = %format!("{err:#}"),
                    "failed auto-linking unlinked forged_parsers row (non-fatal)"
                );
            }
        }
    }
    linked
}

/// Strict non-regression gate before adopting a degraded generated-library VRL into Etch
/// (`NAN-6222`): compiles BOTH `live_vrl` and `candidate_yaml` safely, executes both over
/// `eval_samples` (combining previously-parsed and unparsed 24h events), and requires:
/// 1. Candidate strictly parses MORE samples to concrete `class_uid > 0` (without `parse_fallback`
///    or `parse_error`) than `live_vrl` (`cand_ok > live_ok`), AND
/// 2. Candidate retains at least 90% of samples that `live_vrl` already parsed cleanly (never
///    trades away existing working shapes to map unparsed ones).
pub(crate) fn candidate_beats_live_vrl_non_base_rate(
    live_vrl: &str,
    candidate_yaml: &str,
    eval_samples: &[String],
) -> Result<(usize, usize, usize), String> {
    if eval_samples.is_empty() {
        return Err("no evaluation samples available for generated-VRL non-regression check".to_string());
    }
    let parsed_cand = ocsf_forge::cegis::parse_parser_yaml(candidate_yaml)
        .map_err(|e| format!("candidate parser.yaml parse failed: {e:#}"))?;
    let cand_prog = ocsf_forge::verifier::compile_vrl_safe(&parsed_cand.parser_vrl)
        .map_err(|e| format!("candidate VRL compile failed: {e}"))?;
    let live_prog = match ocsf_forge::verifier::compile_vrl_checked(live_vrl) {
        Ok(program) => Some(program),
        Err(ocsf_forge::verifier::CompileError::Rejected(_)) => None,
        Err(ocsf_forge::verifier::CompileError::NotChecked(error)) => {
            return Err(format!("the live VRL could not be checked: {error}"));
        }
    };

    let is_clean_non_base = |out: &Value| -> bool {
        let class_uid = out.get("class_uid").and_then(Value::as_i64).unwrap_or(0);
        let is_fallback = out
            .pointer("/unmapped/parse_fallback")
            .and_then(Value::as_bool)
            == Some(true);
        let has_parse_error = out
            .pointer("/metadata/parse_error")
            .is_some_and(|v| !v.is_null());
        class_uid > 0 && !is_fallback && !has_parse_error
    };

    let mut live_ok = 0usize;
    let mut cand_ok = 0usize;
    let mut retained_from_live = 0usize;
    for sample in eval_samples {
        let l_ok = live_prog.as_ref().is_some_and(|lp| {
            ocsf_forge::verifier::execute_vrl_on_sample(lp, sample)
                .ok()
                .is_some_and(|out| is_clean_non_base(&out))
        });
        let c_ok = ocsf_forge::verifier::execute_vrl_on_sample(&cand_prog, sample)
            .ok()
            .is_some_and(|out| is_clean_non_base(&out));
        if l_ok {
            live_ok += 1;
            if c_ok {
                retained_from_live += 1;
            }
        }
        if c_ok {
            cand_ok += 1;
        }
    }

    // A sample that a limit stopped says nothing about how much a parser parses (NAN-6314).
    if let Some(error) = live_prog.as_ref().and_then(|p| p.stopped()).or_else(|| cand_prog.stopped()) {
        return Err(format!("the non-regression check did not run on every sample: {error}"));
    }
    if cand_ok <= live_ok {
        return Err(format!(
            "candidate non-Base parse rate ({cand_ok}/{}) did not strictly beat live generated VRL ({live_ok}/{})",
            eval_samples.len(),
            eval_samples.len()
        ));
    }
    if live_ok > 0 && retained_from_live * 10 < live_ok * 9 {
        return Err(format!(
            "candidate regressed on previously parsed shapes (retained {retained_from_live}/{live_ok} < 90%)"
        ));
    }
    Ok((live_ok, cand_ok, eval_samples.len()))
}

/// Fresh pre-promote TOCTOU verification (`NAN-6208` P1-3): re-reads PostgreSQL `log_sources`
/// right before promote/upsert so an operator toggling Manual mode (`auto_heal_enabled = false`)
/// or pausing a source during a long (up to 180s) synthesis/repair run aborts cleanly fail-closed.
pub(crate) async fn verify_log_source_still_auto_heal_allowed(
    log_source_store: &dyn crate::handlers::parsers_forge::ForgeLogSourceStore,
    log_source_id: Option<Uuid>,
    names_or_keys: &[&str],
) -> bool {
    let Ok(ever_deployed_ids) = log_source_store.list_ever_deployed_source_ids().await else {
        return false;
    };
    if let Some(ls_id) = log_source_id {
        match log_source_store.find_by_id(ls_id).await {
            Ok(Some(ls)) => {
                if log_source_row_opts_out_of_auto_heal(&ls, &ever_deployed_ids) {
                    return false;
                }
                if ls.lifecycle_status != "draft" && !ls.enabled {
                    match log_source_store.has_ever_been_deployed(ls_id).await {
                        Ok(false) => {}
                        _ => return false,
                    }
                }
            }
            Ok(None) => return false,
            Err(_) => return false,
        }
    }
    match log_source_store.list_all().await {
        Ok(fresh_sources) => !log_source_opts_out_of_auto_heal_with_history(
            &fresh_sources,
            log_source_id,
            names_or_keys,
            &ever_deployed_ids,
        ),
        Err(_) => false,
    }
}

/// Returns `true` for the native OCSF Detection Findings route key (`signals` / `signal`),
/// which carries natively-OCSF `class_uid = 2004` events and must never be wrapped by Phase 1b.
#[inline]
fn is_native_signals_route_key(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "signals" | "signal")
}

/// Phase 1b eligibility verdict for a PostgreSQL `log_sources` row (`NAN-6208`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase1bEligibility {
    Eligible(&'static str),
    Skip(&'static str),
}

/// Strict non-override eligibility classifier for Phase 1b auto-finish (`NAN-6208`).
///
/// Guarantees:
/// - NEVER touches enrichment sources.
/// - NEVER touches sources with `auto_heal_enabled == false` (Manual mode).
/// - NEVER touches previously-deployed operator-paused sources (`!enabled && !is_never_deployed_unfinished`).
/// - NEVER touches native OCSF `signals` / `signal` sources under any storage backend or state.
/// - NEVER touches sources whose `forged_parsers` row was explicitly disabled by an operator.
/// - NEVER duplicates an already-active `forged_parsers` row (Phase 1 handles drift/rare-shape).
/// - NEVER overwrites a custom hand-written VRL parser (`!is_blank_or_passthrough_vrl` on an
///   active or deployed source without forged IR).
/// - NEVER wraps an already-deployed active `. = .` passthrough source unless `unclassified_24h > 0`
///   OR `SourceShapeCatalog` (`mode=unmatched`) reports genuinely unparsed exemplars.
pub fn classify_phase1b_candidate(
    source: &LogSource,
    route_key: &str,
    existing_forged_status: Option<&str>,
    has_builtin_parser: bool,
    typed_ocsf_24h: u64,
    unclassified_24h: u64,
    has_unmatched_catalog_samples: bool,
) -> Phase1bEligibility {
    classify_phase1b_candidate_with_version(
        source,
        route_key,
        existing_forged_status,
        has_builtin_parser,
        typed_ocsf_24h,
        unclassified_24h,
        has_unmatched_catalog_samples,
        None,
        None,
    )
}

/// Active-version-aware variant of [`classify_phase1b_candidate`] (`Fable R1 P2-7`, `NAN-6226`)
/// that checks `(active_version_number, active_change_reason)` so initial stock library installs
/// (`v1 + "publish"`) remain eligible while operator UI edits (`v2+`, `"revert"`, or Etch-header
/// publishes) are treated as custom hand-written VRL and NEVER overwritten.
#[allow(clippy::too_many_arguments)]
pub fn classify_phase1b_candidate_with_version(
    source: &LogSource,
    route_key: &str,
    existing_forged_status: Option<&str>,
    has_builtin_parser: bool,
    typed_ocsf_24h: u64,
    unclassified_24h: u64,
    has_unmatched_catalog_samples: bool,
    active_version_number: Option<i32>,
    active_change_reason: Option<&str>,
) -> Phase1bEligibility {
    let empty = HashSet::new();
    classify_phase1b_candidate_with_version_and_history(
        source,
        route_key,
        existing_forged_status,
        has_builtin_parser,
        typed_ocsf_24h,
        unclassified_24h,
        has_unmatched_catalog_samples,
        active_version_number,
        active_change_reason,
        &empty,
    )
}

/// History-aware variant of [`classify_phase1b_candidate_with_version`] (`NAN-6240` P1-1/P1-2)
/// that also checks `ever_deployed_ids` (pre-migration-399 `log_source_deployments` history),
/// enforces `custom_extension_vrl` unconditionally, and strictly protects valid/compilable or
/// catalog-linked never-deployed custom VRLs from Phase 1b overwrite.
#[allow(clippy::too_many_arguments)]
pub fn classify_phase1b_candidate_with_version_and_history(
    source: &LogSource,
    route_key: &str,
    existing_forged_status: Option<&str>,
    has_builtin_parser: bool,
    typed_ocsf_24h: u64,
    unclassified_24h: u64,
    has_unmatched_catalog_samples: bool,
    active_version_number: Option<i32>,
    active_change_reason: Option<&str>,
    ever_deployed_ids: &HashSet<Uuid>,
) -> Phase1bEligibility {
    if source.kind == "enrichment" {
        return Phase1bEligibility::Skip("enrichment");
    }
    if !source.auto_heal_enabled {
        return Phase1bEligibility::Skip("manual_mode_opt_out");
    }
    let never_deployed_unfinished =
        is_never_deployed_unfinished_with_history(source, ever_deployed_ids);
    if !source.enabled && !never_deployed_unfinished {
        return Phase1bEligibility::Skip("operator_paused_source");
    }
    // NAN-6240 P1-1: Unconditionally protect sources carrying an enabled custom extension VRL
    // regardless of `never_deployed_unfinished` / `draft` state.
    if source.extension_enabled
        && source
            .extension_vrl
            .as_deref()
            .is_some_and(|e| !e.trim().is_empty())
    {
        return Phase1bEligibility::Skip("custom_extension_vrl");
    }
    // NAN-6208 P1-4: Unconditionally protect native OCSF `signals` / `signal` from Phase 1b
    // forging across ClickHouse, quiet 24h windows, and tier-limit draft fallbacks.
    if is_native_signals_route_key(route_key)
        || source_route_keys(source)
            .iter()
            .any(|k| is_native_signals_route_key(k))
    {
        return Phase1bEligibility::Skip("already_parsed_ocsf");
    }
    if eligible_quarantine_source_hint(Some(route_key)).is_none() {
        return Phase1bEligibility::Skip("reserved_or_native_hint");
    }
    if let Some(status) = existing_forged_status {
        if status.eq_ignore_ascii_case("disabled") {
            return Phase1bEligibility::Skip("operator_disabled_forged_parser");
        }
        return Phase1bEligibility::Skip("active_forged_parser_exists");
    }
    if has_builtin_parser {
        return Phase1bEligibility::Skip("builtin_parser_exists");
    }

    let is_passthrough = is_blank_or_passthrough_vrl(&source.parser_vrl);
    let broken_unfinished_placeholder =
        is_broken_never_deployed_placeholder_vrl(source, ever_deployed_ids);
    // Strict custom hand-written VRL protection: never overwrite truly custom human-written VRL
    // authored on a deployed or active source (including UI-published edits that kept line 1's
    // generated header comment, and valid/compilable or catalog-linked never-deployed custom VRLs
    // staged via Terraform/API/CLI). Only provably broken unlinked never-deployed placeholders
    // (e.g. legacy Dec 22 E651 placeholders) or degraded (<80% parsed) machine-generated VRLs
    // are eligible (`NAN-6222`, `NAN-6240` P1-1).
    if !is_passthrough
        && !broken_unfinished_placeholder
        && (source.deployed || source.lifecycle_status == "active")
    {
        if !is_etch_or_generated_vrl_with_active_version(
            &source.parser_vrl,
            active_version_number,
            active_change_reason,
        ) {
            return Phase1bEligibility::Skip("custom_handwritten_vrl");
        }
        if !source.deployed && never_deployed_unfinished {
            return Phase1bEligibility::Eligible("unpublished_source");
        }
        if parse_rate_needs_upgrade(typed_ocsf_24h, unclassified_24h) {
            return Phase1bEligibility::Eligible("degraded_generated_vrl");
        }
        if typed_ocsf_24h > 0 && unclassified_24h == 0 {
            return Phase1bEligibility::Skip("already_parsed_ocsf");
        }
        return Phase1bEligibility::Skip("healthy_active_source");
    }

    // Never forge over an already-active, deployed source whose events are cleanly parsed OCSF.
    // Exception (`NAN-6433`): an active `. = .` passthrough source with unmatched catalog shapes
    // (e.g. an unresolved `source_type` hint hitting `hint_unresolved_fallback` to another parser)
    // is NOT natively parsed OCSF and must fall through to `passthrough_vrl` eligibility.
    if source.deployed
        && source.lifecycle_status == "active"
        && typed_ocsf_24h > 0
        && unclassified_24h == 0
        && !(is_passthrough && has_unmatched_catalog_samples)
    {
        return Phase1bEligibility::Skip("already_parsed_ocsf");
    }

    if source.lifecycle_status == "draft" {
        return Phase1bEligibility::Eligible("draft_source");
    }
    if !source.deployed {
        return Phase1bEligibility::Eligible("unpublished_source");
    }
    if unclassified_24h > 0 && typed_ocsf_24h == 0 {
        return Phase1bEligibility::Eligible("zero_pct_parsed");
    }
    // NAN-6208 P1-4: Only treat an already-deployed active `. = .` passthrough source as eligible
    // when live telemetry proves unparsed events are arriving (`unclassified_24h > 0` or
    // `SourceShapeCatalog` `mode=unmatched` exemplars). Never blindly forge over already-OCSF feeds.
    if is_passthrough && (unclassified_24h > 0 || has_unmatched_catalog_samples) {
        return Phase1bEligibility::Eligible("passthrough_vrl");
    }
    if is_passthrough {
        return Phase1bEligibility::Skip("already_parsed_ocsf");
    }

    Phase1bEligibility::Skip("healthy_active_source")
}

/// Auto-heal's name in the worker queue: it gets one user's share.
pub(crate) const AUTO_HEAL: &str = "auto-heal";

/// Run parser execution off the async threads: a stored program runs in a worker process and can
/// take seconds (NAN-6314). `None` when it panicked.
async fn run_blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    match ocsf_forge::vrl_sandbox::run_job_for(AUTO_HEAL, work).await {
        Ok(result) => Some(result),
        Err(error) => {
            tracing::error!(%error, "auto-heal parser check failed");
            None
        }
    }
}

/// [`filter_unparsed_rare_shape_exemplars`]; keeps every sample when the check fails.
async fn blocking_filter_unparsed(live_yaml: &str, samples: Vec<String>) -> Vec<String> {
    let (yaml, checked) = (live_yaml.to_string(), samples.clone());
    run_blocking(move || filter_unparsed_rare_shape_exemplars(&yaml, checked))
        .await
        .unwrap_or(samples)
}

/// NAN-6208 P1-2: Pre-filter rare-shape exemplars against the live parser's VRL BEFORE
/// reserving daily budget or running repair. Drops any exemplar that the live parser ALREADY
/// parses to a valid non-zero OCSF `class_uid` without `unmapped.parse_fallback` or
/// `metadata.parse_error`, preventing infinite hourly no-op revision churn on stale catalog shapes.
pub(crate) fn filter_unparsed_rare_shape_exemplars(
    live_yaml: &str,
    samples: Vec<String>,
) -> Vec<String> {
    if samples.is_empty() {
        return samples;
    }
    let Ok(parsed) = ocsf_forge::cegis::parse_parser_yaml(live_yaml) else {
        return samples;
    };
    let Ok(compiled) = ocsf_forge::verifier::compile_vrl_safe(&parsed.parser_vrl) else {
        return samples;
    };
    samples
        .into_iter()
        .filter(|sample| {
            match ocsf_forge::verifier::execute_vrl_on_sample(&compiled, sample) {
                Ok(out) => {
                    let class_uid = out.get("class_uid").and_then(Value::as_i64).unwrap_or(0);
                    let is_fallback = out
                        .pointer("/unmapped/parse_fallback")
                        .and_then(Value::as_bool)
                        == Some(true);
                    let has_parse_error = out
                        .pointer("/metadata/parse_error")
                        .is_some_and(|v| !v.is_null());
                    // Keep ONLY genuinely unparsed / fallback / erroring exemplars.
                    class_uid <= 0 || is_fallback || has_parse_error
                }
                Err(_) => true,
            }
        })
        .collect()
}

/// NAN-6208 P1-2 + NAN-6222 P3-6: Sample-aware variant of [`candidate_has_effective_change`].
/// In addition to blocking identical VRL / no-op IR diffs, when `samples` is non-empty and BOTH
/// `prior_yaml` and `candidate_yaml` map `0` samples cleanly to non-Base OCSF (`class_uid > 0`
/// without `parse_fallback` or `parse_error`), rejects the candidate so broken `class_uid == 0`
/// parsers cannot churn hourly revisions without achieving real non-Base classification.
pub(crate) fn candidate_has_effective_change_for_samples(
    prior_yaml: Option<&str>,
    candidate_yaml: &str,
    samples: &[String],
) -> bool {
    if !candidate_has_effective_change(prior_yaml, candidate_yaml) {
        return false;
    }
    let (Some(prior_raw), false) = (prior_yaml, samples.is_empty()) else {
        return true;
    };
    let count_clean_non_base = |yaml: &str| -> Option<usize> {
        let parsed = ocsf_forge::cegis::parse_parser_yaml(yaml).ok()?;
        let compiled = ocsf_forge::verifier::compile_vrl_safe(&parsed.parser_vrl).ok()?;
        let mut clean = 0usize;
        for sample in samples {
            if let Ok(out) = ocsf_forge::verifier::execute_vrl_on_sample(&compiled, sample)
            {
                let class_uid = out.get("class_uid").and_then(Value::as_i64).unwrap_or(0);
                let is_fallback = out
                    .pointer("/unmapped/parse_fallback")
                    .and_then(Value::as_bool)
                    == Some(true);
                let has_parse_error = out
                    .pointer("/metadata/parse_error")
                    .is_some_and(|v| !v.is_null());
                if class_uid > 0 && !is_fallback && !has_parse_error {
                    clean += 1;
                }
            }
        }
        Some(clean)
    };
    if let (Some(prior_ok), Some(cand_ok)) = (
        count_clean_non_base(prior_raw),
        count_clean_non_base(candidate_yaml),
    ) {
        if prior_ok == 0 && cand_ok == 0 {
            return false;
        }
    }
    true
}

/// NAN-6208 P1-2: Returns `true` only when `candidate_yaml` introduces a genuine effective change
/// relative to `prior_yaml` (either normalized VRL differs, or declarative IR added new branches
/// or field bindings). Blocks promoting no-op revisions with identical compiled VRL.
pub(crate) fn candidate_has_effective_change(
    prior_yaml: Option<&str>,
    candidate_yaml: &str,
) -> bool {
    let Some(prior_raw) = prior_yaml else {
        return true;
    };
    let normalize_vrl = |yaml: &str| -> Option<String> {
        ocsf_forge::cegis::parse_parser_yaml(yaml)
            .ok()
            .map(|p| {
                p.parser_vrl
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
    };
    let prior_vrl = normalize_vrl(prior_raw);
    let cand_vrl = normalize_vrl(candidate_yaml);
    if let (Some(pv), Some(cv)) = (&prior_vrl, &cand_vrl) {
        if yaml_sha256_hex(pv) == yaml_sha256_hex(cv) {
            return false;
        }
    }
    if let (Ok(p), Ok(c)) = (
        ocsf_forge::cegis::parse_parser_yaml(prior_raw),
        ocsf_forge::cegis::parse_parser_yaml(candidate_yaml),
    ) {
        if let (Some(pir), Some(cir)) = (p.ir, c.ir) {
            let prior_branches = pir.router.branches.len();
            let cand_branches = cir.router.branches.len();
            let prior_fields: usize = pir.router.branches.iter().map(|b| b.bindings.len()).sum();
            let cand_fields: usize = cir.router.branches.iter().map(|b| b.bindings.len()).sum();
            let branches_added = cand_branches.saturating_sub(prior_branches);
            let fields_added = cand_fields.saturating_sub(prior_fields);
            if branches_added == 0
                && fields_added == 0
                && serde_json::to_value(&pir).ok() == serde_json::to_value(&cir).ok()
            {
                return false;
            }
        }
    }
    true
}

/// Fail-closed per-tenant index of persisted `forged_parsers` built from `store.list_parsers`
/// (`NAN-6208` P1-3 / P1-5). Prefers `"disabled"` on any alias collision so operator disables are
/// strictly sticky across name, canonical `_ocsf` slug, `source_hint`, and `log_source_id`.
#[derive(Debug, Clone, Default)]
pub(crate) struct TenantForgedParserIndex {
    pub by_name: HashMap<String, String>,
    pub by_log_source_id: HashMap<Uuid, String>,
}

impl TenantForgedParserIndex {
    fn insert_status(map: &mut HashMap<String, String>, key: String, status: &str) {
        if key.is_empty() {
            return;
        }
        match map.entry(key) {
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(status.to_string());
            }
            std::collections::hash_map::Entry::Occupied(mut o) => {
                if status.eq_ignore_ascii_case("disabled") {
                    o.insert(status.to_string());
                }
            }
        }
    }

    fn insert_name_aliases(&mut self, raw: &str, status: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let lower = trimmed.to_ascii_lowercase();
        Self::insert_status(&mut self.by_name, lower.clone(), status);
        if let Some(canon) = canonical_forged_parser_name(trimmed) {
            Self::insert_status(&mut self.by_name, canon, status);
        }
        let norm = normalize_slug_for_matching(trimmed);
        if !norm.is_empty() {
            Self::insert_status(&mut self.by_name, norm.clone(), status);
            Self::insert_status(&mut self.by_name, format!("{norm}_ocsf"), status);
        }
        if !lower.ends_with("_ocsf") {
            let with_ocsf = format!("{lower}_ocsf");
            Self::insert_status(&mut self.by_name, with_ocsf.clone(), status);
            if let Some(canon_ocsf) = canonical_forged_parser_name(&with_ocsf) {
                Self::insert_status(&mut self.by_name, canon_ocsf, status);
            }
        }
    }

    pub(crate) fn from_summaries(
        list: Vec<crate::handlers::parsers_forge::PersistedForgedParserSummary>,
    ) -> Self {
        let mut idx = Self::default();
        for p in list {
            let st = p.status.as_str();
            idx.insert_name_aliases(&p.name, st);
            if let Some(ref hint) = p.source_hint {
                idx.insert_name_aliases(hint, st);
            }
            if let Some(ref raw_ls_id) = p.log_source_id {
                if let Ok(ls_uuid) = crate::handlers::parsers_forge::decode_log_source_id(raw_ls_id)
                {
                    match idx.by_log_source_id.entry(ls_uuid) {
                        std::collections::hash_map::Entry::Vacant(v) => {
                            v.insert(p.status.clone());
                        }
                        std::collections::hash_map::Entry::Occupied(mut o) => {
                            if st.eq_ignore_ascii_case("disabled") {
                                o.insert(p.status.clone());
                            }
                        }
                    }
                }
            }
        }
        idx
    }

    pub(crate) fn record_active_promotion(
        &mut self,
        route_key: &str,
        parser_name: &str,
        log_source_id: Option<Uuid>,
    ) {
        self.insert_name_aliases(route_key, "active");
        self.insert_name_aliases(parser_name, "active");
        if let Some(id) = log_source_id {
            self.by_log_source_id
                .entry(id)
                .or_insert_with(|| "active".to_string());
        }
    }

    pub(crate) fn status_for_any_key<'a>(&'a self, keys: &[&str]) -> Option<&'a str> {
        let mut found: Option<&'a str> = None;
        let mut consider = |st: &'a str| {
            if st.eq_ignore_ascii_case("disabled") {
                found = Some(st);
            } else if found.is_none() {
                found = Some(st);
            }
        };
        for raw in keys {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let norm = normalize_slug_for_matching(trimmed);
            let with_ocsf = if lower.ends_with("_ocsf") {
                lower.clone()
            } else {
                format!("{lower}_ocsf")
            };
            let candidates = [
                Some(lower),
                Some(with_ocsf.clone()),
                canonical_forged_parser_name(trimmed),
                canonical_forged_parser_name(&with_ocsf),
                (!norm.is_empty()).then_some(norm.clone()),
                (!norm.is_empty()).then(|| format!("{norm}_ocsf")),
            ];
            for cand in candidates.into_iter().flatten() {
                if let Some(st) = self.by_name.get(&cand) {
                    consider(st.as_str());
                }
            }
        }
        found
    }
}

/// Returns `true` when `SourceShapeCatalog` reports at least one unseen/unmatched shape with
/// at least one raw exemplar, triggering `NAN-6206` additive evolution even when overall
/// fallback ratio is `< 15%` (`NAN-6208`).
pub fn should_trigger_rare_unseen_shape(catalog: Option<&ForgeLiveSamplesResponse>) -> bool {
    catalog.is_some_and(|c| c.unmatched_shapes_seen >= 1 && !c.samples.is_empty())
}

/// Count how many existing `log_sources` rows were auto-registered by Etch auto-heal.
pub fn count_auto_registered_sources(sources: &[LogSource]) -> usize {
    sources
        .iter()
        .filter(|s| is_auto_registered(s))
        .count()
}

/// Walk `builtin_dirs` once and collect every lowercased route key owned by a built-in parser:
/// directory stems, `name`, `source_type`, and all `match_values` entries (plus `_ocsf` /
/// stripped-`_ocsf` variants). Intended to run inside `tokio::task::spawn_blocking` once per
/// auto-heal cycle so Phase 2b checks built-in collisions in O(1) without blocking Tokio workers
/// and covers multi-alias built-ins (e.g. `zeek_dns`, `okta_system_log`, `gws_admin`; `NAN-6433`).
pub fn collect_builtin_parser_keys(builtin_dirs: &[std::path::PathBuf]) -> HashSet<String> {
    const MAX_BUILTIN_DIR_SCAN: usize = 512;
    const MAX_BUILTIN_YAML_BYTES: u64 = 2 * 1024 * 1024;

    let mut keys = HashSet::new();
    let mut insert_variants = |raw: &str| {
        let lc = raw.trim().to_ascii_lowercase();
        if lc.is_empty() {
            return;
        }
        if let Some(base) = lc.strip_suffix("_ocsf") {
            if !base.is_empty() {
                keys.insert(base.to_string());
            }
        } else {
            keys.insert(format!("{lc}_ocsf"));
        }
        keys.insert(lc);
    };

    for builtin_dir in builtin_dirs {
        if !builtin_dir.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(builtin_dir) else {
            continue;
        };
        for entry in entries.flatten().take(MAX_BUILTIN_DIR_SCAN) {
            let entry_path = entry.path();
            let yaml_path = entry_path.join("parser.yaml");
            let Ok(meta) = std::fs::metadata(&yaml_path) else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_BUILTIN_YAML_BYTES {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&yaml_path) else {
                continue;
            };
            if text.trim().is_empty() {
                continue;
            }
            if let Some(stem) = entry_path.file_name().and_then(|s| s.to_str()) {
                insert_variants(stem);
            }
            let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(&text) else {
                continue;
            };
            let Some(map) = doc.as_mapping() else {
                continue;
            };
            for field in ["name", "source_type"] {
                if let Some(val) = map
                    .get(serde_yaml::Value::String(field.to_string()))
                    .and_then(|v| v.as_str())
                {
                    insert_variants(val);
                }
            }
            if let Some(seq) = map
                .get(serde_yaml::Value::String("match_values".to_string()))
                .and_then(|v| v.as_sequence())
            {
                for item in seq {
                    if let Some(val) = item.as_str() {
                        insert_variants(val);
                    }
                }
            }
        }
    }

    keys
}

/// Select bounded, security-validated unassigned route keys eligible for Phase 2b autonomous
/// registration (`NAN-6208`).
pub fn select_auto_register_candidates<'a>(
    offered: &'a [UnassignedSource],
    existing_auto_registered: usize,
    now_ms: i64,
    settle_secs: i64,
    max_per_cycle: usize,
    max_per_tenant: usize,
) -> Vec<&'a UnassignedSource> {
    let empty_builtins = HashSet::new();
    select_auto_register_candidates_excluding_builtins(
        offered,
        existing_auto_registered,
        now_ms,
        settle_secs,
        max_per_cycle,
        max_per_tenant,
        &empty_builtins,
    )
}

/// Built-in-aware variant of [`select_auto_register_candidates`] (`NAN-6433`):
/// skips route keys present in `builtin_keys` (collected once per cycle via
/// [`collect_builtin_parser_keys`]) in O(1) BEFORE applying `max_per_cycle`, so built-in sources
/// (e.g. `linux_journald` emitting `class_uid = 0` for non-security systemd messages, or multi-alias
/// built-ins like `zeek_dns` / `okta_system_log`) neither create orphan disabled `draft`
/// `log_sources` rows nor starve real unassigned feeds.
pub fn select_auto_register_candidates_excluding_builtins<'a>(
    offered: &'a [UnassignedSource],
    existing_auto_registered: usize,
    now_ms: i64,
    settle_secs: i64,
    max_per_cycle: usize,
    max_per_tenant: usize,
    builtin_keys: &HashSet<String>,
) -> Vec<&'a UnassignedSource> {
    let remaining_tenant_cap = max_per_tenant.saturating_sub(existing_auto_registered);
    let cap = max_per_cycle.min(remaining_tenant_cap);
    if cap == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(cap);
    for cand in offered {
        if out.len() >= cap {
            break;
        }
        if !cand.convertible || !is_valid_auto_register_slug(&cand.route_key) {
            continue;
        }
        let key_lc = cand.route_key.trim().to_ascii_lowercase();
        if builtin_keys.contains(&key_lc)
            || key_lc
                .strip_suffix("_ocsf")
                .is_some_and(|base| builtin_keys.contains(base))
        {
            continue;
        }
        let count_usize = usize::try_from(cand.events_24h).unwrap_or(usize::MAX);
        let oldest_ms = cand.first_seen.map(|t| t.timestamp_millis());
        if !low_volume_ready_to_forge(count_usize, oldest_ms, now_ms, settle_secs) {
            continue;
        }
        out.push(cand);
    }
    out
}

/// Determine whether events arriving on an unassigned route key are ALREADY parsed OCSF
/// (for example native detection `signals`, `class_uid = 2004`) so Phase 2b can mark the
/// newly registered `log_sources` row active cleanly instead of forging a parser over it.
pub fn is_unassigned_route_key_already_parsed_ocsf(
    route_key: &str,
    typed_ocsf_24h: u64,
    unclassified_24h: u64,
    catalog_probe: Option<&ForgeLiveSamplesResponse>,
) -> bool {
    if is_native_signals_route_key(route_key) && unclassified_24h == 0 {
        return true;
    }
    // NAN-6433: If SourceShapeCatalog recorded ANY unmatched/drifted shape for this route key
    // (including `hint_unresolved_fallback` events where a fallback parser emitted a non-zero
    // `class_uid` so `typed_ocsf_24h > 0 && unclassified_24h == 0`), it is NOT natively parsed
    // OCSF — leave it as a `draft` so Phase 1b forges a dedicated parser for it.
    if catalog_probe.is_some_and(|probe| probe.unmatched_shapes_seen > 0) {
        return false;
    }
    if typed_ocsf_24h > 0 && unclassified_24h == 0 {
        return true;
    }
    if let Some(probe) = catalog_probe {
        if probe.total_shapes_seen > 0 && probe.unmatched_shapes_seen == 0 && unclassified_24h == 0
        {
            return true;
        }
    }
    false
}

/// Query `/internal/parsers/forge/samples` across all configured ingest nodes in parallel
/// and merge the stratified responses via [`merge_node_sample_responses`] (`NAN-6207` / `NAN-6208`).
pub(crate) async fn collect_node_catalog_samples(
    ingest_base_urls: &[String],
    tenant_id: &str,
    source_type: &str,
    mode: SampleMode,
    limit: usize,
    internal_token: Option<&str>,
) -> Option<ForgeLiveSamplesResponse> {
    if ingest_base_urls.is_empty() {
        return None;
    }
    let canonical_source = canonical_forge_source_slug(source_type);
    if canonical_source.is_empty() {
        return None;
    }
    let cap = limit.clamp(1, 256);
    let subpath = format!(
        "samples?source_type={}&mode={}&limit={cap}",
        percent_encode_query_value(&canonical_source),
        mode.as_str(),
    );
    let futs = ingest_base_urls.iter().map(|base| {
        let base = base.clone();
        let sub = subpath.clone();
        let tid = tenant_id.to_string();
        let tok = internal_token.map(str::to_owned);
        async move {
            proxy_get_to_ingest(&base, &sub, Some(&tid), tok.as_deref(), PROXY_FAST_TIMEOUT_SECS)
                .await
        }
    });
    let responses = futures::future::join_all(futs).await;
    let ok_payloads: Vec<Value> = responses
        .into_iter()
        .filter_map(|res| match res {
            Ok((StatusCode::OK, axum::Json(payload))) => Some(payload),
            _ => None,
        })
        .collect();
    if ok_payloads.is_empty() {
        return None;
    }
    Some(merge_node_sample_responses(
        &canonical_source,
        mode,
        cap,
        &ok_payloads,
    ))
}

/// Clear any superseded `add_feed_sessions` wizard drafts once Etch auto-finishes a log source
/// (`NAN-6208`). Fails open on missing table (`42P01`) or transient DB error.
pub(crate) async fn clear_superseded_add_feed_sessions(
    pool: &PgPool,
    log_source_id: Uuid,
    match_titles: &[String],
) -> u64 {
    let repo = AddFeedSessionRepository::new(pool.clone());
    match repo.delete_for_log_source(log_source_id, match_titles).await {
        Ok(deleted) => deleted,
        Err(nanosiem_core::log_sources::add_feed_sessions::AddFeedSessionError::Database(
            ref db_err,
        )) if is_pg_undefined_table(db_err) => 0,
        Err(err) => {
            tracing::warn!(
                log_source_id = %log_source_id,
                error = ?err,
                "failed clearing superseded add_feed_sessions wizard drafts after auto-finish (non-fatal)"
            );
            0
        }
    }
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
            permissions::LOG_SOURCES_VIEW.to_string(),
            permissions::LOG_SOURCES_CREATE.to_string(),
            permissions::LOG_SOURCES_EDIT.to_string(),
            permissions::LOG_SOURCES_DEPLOY.to_string(),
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
    let mut total_bytes = 0usize;
    for line in raw {
        let trimmed = line.trim();
        // NAN-6208 P2-2: Skip oversized events (> 128 KiB) and enforce the cumulative 1,800 KiB
        // wire cap so a single giant event never aborts Phase 1b storage-fallback healing.
        if trimmed.is_empty()
            || trimmed.len() > nano_spool::ingest::MAX_FORGE_SAMPLE_BYTES
            || total_bytes.saturating_add(trimmed.len())
                > nano_spool::ingest::MAX_STRATIFIED_SAMPLE_TOTAL_BYTES
        {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            total_bytes = total_bytes.saturating_add(trimmed.len());
            out.push(trimmed.to_string());
            if out.len() >= MAX_AUTO_HEAL_SAMPLES {
                break;
            }
        }
    }
    out
}

/// Interleave two sample lists (e.g., unparsed `class_uid = 0` events and general/already-parsed
/// events) with deduplication up to `cap`, ensuring balanced representation of both sets when
/// adopting a degraded generated-library VRL (`NAN-6222`).
pub(crate) fn interleave_balanced_samples(
    primary: Vec<String>,
    secondary: Vec<String>,
    cap: usize,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(primary.len().saturating_add(secondary.len()).min(cap));
    let mut a = primary.into_iter();
    let mut b = secondary.into_iter();
    let push_one = |item: String, seen: &mut HashSet<String>, out: &mut Vec<String>| {
        let t = item.trim();
        if !t.is_empty() && seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    };
    while out.len() < cap {
        let mut progressed = false;
        if let Some(x) = a.next() {
            progressed = true;
            push_one(x, &mut seen, &mut out);
            if out.len() >= cap {
                break;
            }
        }
        if let Some(y) = b.next() {
            progressed = true;
            push_one(y, &mut seen, &mut out);
        }
        if !progressed {
            break;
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

/// Outcome of checking the deployment's active customer Git integration before
/// auto-promoting an etch repair (NAN-6442 P0-3 + R2-P2-1 fail-closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ActiveGitSyncCheck {
    /// Active customer Git integration has `sync_mode == strict`.
    Strict,
    /// Active integration is in `auto` mode, or no customer Git integration is enabled.
    AutoOrNone,
    /// Lookup of `git_integrations` failed — MUST fail closed (stage for review,
    /// NEVER live-promote unattended when strict-mode state cannot be proven).
    LookupError(String),
}

/// Enforce `strict` customer Git integration mode (and fail closed on DB lookup
/// error) before auto-promoting an etch repair (NAN-6442 P0-3, R2-P2-1).
///
/// When an enabled customer Git integration is in `GitSyncMode::Strict` OR when
/// querying `git_integrations` fails, any auto-promote decision
/// (`ProceedAutoPromote` / `ReadyPivtAutoPromote`) is converted into
/// `StagedForReview` so `execute_gated_drift_repair_decision` NEVER promotes live
/// in Postgres.
pub(crate) fn apply_git_strict_mode_gate(
    decision: AutoHealGateDecision,
    check: ActiveGitSyncCheck,
) -> (AutoHealGateDecision, bool) {
    let reason = match check {
        ActiveGitSyncCheck::AutoOrNone => return (decision, false),
        ActiveGitSyncCheck::Strict => {
            "Customer Git integration is in strict mode: staged for GitHub PR review on nano/sync/etch instead of live promotion."
                .to_string()
        }
        ActiveGitSyncCheck::LookupError(err) => format!(
            "Failed to verify customer Git integration sync_mode ({err}); failing closed to pending_review instead of live promotion."
        ),
    };
    match decision {
        AutoHealGateDecision::ProceedAutoPromote { proposal_id, .. }
        | AutoHealGateDecision::ReadyPivtAutoPromote { proposal_id, .. } => (
            AutoHealGateDecision::StagedForReview {
                proposal_id,
                breaking_count: 0,
                failed_migrations: 0,
                reason,
            },
            true,
        ),
        already_staged @ AutoHealGateDecision::StagedForReview { .. } => (already_staged, false),
    }
}

/// Best-effort push of a 5-Gate-verified `nano/etch` drift repair into the
/// customer's rolling `nano/sync/etch` PR when a unified Git integration is active (NAN-6442).
///
/// When `breaking_impact_count > 0`, `build_etch_repair_pr_request` attaches
/// `SafetyBoundaryKind::BreakingEtchImpact` so PR review is required even in `auto` mode.
async fn sync_etch_repair_to_git_best_effort(
    state: &AppState,
    parser_name: &str,
    repaired_yaml: &str,
    breaking_impact_count: usize,
    summary: &str,
) {
    let airgap = state.config.airgap || nanosiem_core::ai_provider::airgap_mode_enabled();
    if airgap {
        return;
    }
    let engine = crate::git_sync::GitSyncEngine::with_credentials(
        state.pool.clone(),
        (*state.encryption_service).clone(),
        (*state.git_credentials).clone(),
    );
    let Ok(Some(integration)) = engine.repository().find_active().await else {
        return;
    };
    let pr_req = crate::git_sync::parsers_etch_adapter::build_etch_repair_pr_request(
        &integration,
        parser_name,
        repaired_yaml,
        Vec::new(),
        breaking_impact_count,
        summary,
    );
    match engine.pr_service().push_changes(&integration, &pr_req).await {
        Ok(_) => tracing::info!(
            integration_id = %integration.id,
            parser_name,
            breaking_impact_count,
            "Synced nano/etch repair to rolling GitHub PR"
        ),
        Err(err) => tracing::warn!(
            integration_id = %integration.id,
            parser_name,
            error = %err,
            "Failed to sync nano/etch repair to rolling GitHub PR"
        ),
    }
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
                let reason = extract_forge_rejection_reason(status, &payload);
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
                let reason = extract_forge_rejection_reason(status, &payload);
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
    let now_ms = now.timestamp_millis();
    let settle_secs = resolve_low_volume_settle_secs();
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
    let (policy, mut drift_snaps, mut quarantined_entries) =
        aggregate_node_status_payloads(&node_payloads);

    let store = PgForgeRegistryStore::new(&state.pool);
    let log_source_store = ServiceLogSourceStore::new(&state.log_source_service);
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
    let mut pg_parsers_cache: HashMap<String, TenantForgedParserIndex> = HashMap::new();
    let mut attempts_done = 0usize;
    let pg_backoff_counts = load_pg_backoff_failure_counts(&state.pool).await;
    let attempted_today = load_targets_attempted_today(&state.pool).await;
    let mut attempted_slugs_this_cycle: HashSet<(String, String)> = HashSet::new();
    let mut phase1_retry_attempts = 0usize;

    // NAN-6208: Load deployment log_sources once so every phase honors per-source
    // `auto_heal_enabled = false` (Manual mode) fail-closed and powers Phase 1b / Phase 2b.
    let (mut all_log_sources, log_sources_loaded) = match state.log_source_service.list(None).await {
        Ok(rows) => (rows, true),
        Err(err) => {
            tracing::warn!(
                error = ?err,
                "failed listing log_sources during nano/etch auto-heal cycle; failing closed for deployment tenant"
            );
            (Vec::new(), false)
        }
    };
    // NAN-6240 P1-2: Load ever-deployed source IDs once per cycle (including pre-migration-399
    // `log_source_deployments` deploy/undeploy history) so previously-deployed undeployed sources
    // are never mistaken for never-deployed legacy rows (fail-closed on query error).
    let ever_deployed_source_ids: HashSet<Uuid> = if log_sources_loaded {
        match state.log_source_service.list_ever_deployed_source_ids().await {
            Ok(ids) => ids,
            Err(err) => {
                tracing::warn!(
                    error = ?err,
                    "failed loading ever-deployed log source history; failing closed for legacy never-deployed sources"
                );
                all_log_sources.iter().map(|s| s.id).collect()
            }
        }
    } else {
        HashSet::new()
    };

    // Include active IR-backed Postgres forged parsers that have not yet appeared in
    // `drift_telemetry` so rare unseen shapes (`unmatched_shapes_seen >= 1`) or quiet
    // low-parse-rate feeds (< 80% parsed in 24h) still evolve cleanly (`NAN-6206`, `NAN-6222`).
    let mut all_pg_parsers: Vec<ForgedParserRecord> = match store.list_all_parsers().await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(
                error = ?err,
                "failed listing forged_parsers for rare unseen-shape & Phase 1b discovery"
            );
            Vec::new()
        }
    };

    // NAN-6222 (3B): Auto-link any unlinked active `forged_parsers` rows (`log_source_id IS NULL`,
    // e.g. `gcp_logging_ocsf` <-> `gcp_logging`) unambiguously within the deployment tenant so
    // Phase 1, UI, and publish remain 100% synchronized.
    if log_sources_loaded && !all_pg_parsers.is_empty() && !all_log_sources.is_empty() {
        let _ = reconcile_unlinked_forged_parser_links(
            &store,
            &deployment_tenant,
            &mut all_pg_parsers,
            &all_log_sources,
        )
        .await;
    }

    // NAN-6222 (3A): Load 24h deployment source activity + parse rates ONCE before Phase 1 so
    // both the Phase 1 low-parse-rate storage backstop and Phase 1b/2b share live telemetry.
    let (deployment_activity, deployment_parse_by_key) = if log_sources_loaded {
        load_deployment_source_activity_and_parse_rates(state, &deployment_tenant, now).await
    } else {
        (Vec::new(), HashMap::new())
    };
    {
        let mut seen_drift: HashSet<(String, String)> = drift_snaps
            .iter()
            .map(|s| {
                let tid = s
                    .tenant_scope
                    .as_deref()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| deployment_tenant.clone());
                let cname = canonical_forged_parser_name(&s.parser_name)
                    .unwrap_or_else(|| s.parser_name.trim().to_ascii_lowercase());
                (tid, cname)
            })
            .collect();
        for rec in &all_pg_parsers {
            if !rec.status.eq_ignore_ascii_case("active")
                || extract_prior_ir_from_record(rec).is_none()
            {
                continue;
            }
            let cname = canonical_forged_parser_name(&rec.name)
                .unwrap_or_else(|| rec.name.trim().to_ascii_lowercase());
            if seen_drift.insert((rec.tenant_id.clone(), cname)) {
                drift_snaps.push(ParserDriftSnapshot {
                    parser_name: rec.name.clone(),
                    tenant_scope: Some(rec.tenant_id.clone()),
                    auto_forged: true,
                    total_events: 0,
                    base_event_fallbacks: 0,
                    unmapped_key_spike_events: 0,
                    fallback_ratio: 0.0,
                    unmapped_spike_ratio: 0.0,
                    baseline_initialized: false,
                    baseline_unmapped_keys: Vec::new(),
                    novel_unmapped_keys: Vec::new(),
                    unmapped_key_spike_samples: Vec::new(),
                    fallback_samples: Vec::new(),
                    last_observed_ms: None,
                    window_1h_events: 0,
                    window_1h_fallbacks: 0,
                    window_1h_spikes: 0,
                    window_24h_events: 0,
                    window_24h_fallbacks: 0,
                    window_24h_spikes: 0,
                    warmup_events_seen: 0,
                    warmup_target: 0,
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // Phase 1: Auto-repair drifted parsers & rare unseen-shape additive evolution
    // -------------------------------------------------------------------------
    // NAN-6226 fairness: sort untried drift targets ahead of targets that have already
    // failed in PG backoff so stubborn feeds never starve fresh sources.
    drift_snaps.sort_by_key(|snap| {
        let tid = snap
            .tenant_scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(deployment_tenant.as_str());
        let cname = canonical_forged_parser_name(&snap.parser_name)
            .unwrap_or_else(|| snap.parser_name.trim().to_ascii_lowercase());
        let key = format!("drift:{tid}:{cname}");
        let prior_fails = pg_backoff_counts
            .get(&(tid.to_string(), key))
            .copied()
            .unwrap_or(0);
        (prior_fails > 0, prior_fails)
    });
    let phase1_retry_cap = phase1_retry_cycle_cap(cycle_budget);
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
        let tenant_id = snap
            .tenant_scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| deployment_tenant.clone());
        // Fail closed for deployment tenant if log_sources failed to load so Manual mode
        // (`auto_heal_enabled = false`) can never be bypassed on transient DB errors.
        if tenant_id == deployment_tenant && !log_sources_loaded {
            continue;
        }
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
        let (backoff_blocked, prior_pg_failures) = resolve_effective_backoff(
            &state.pool,
            tracker,
            &tenant_id,
            &cooldown_key,
            None,
            now_secs,
        )
        .await;
        if backoff_blocked {
            record_attempted_source_slugs(
                &mut attempted_slugs_this_cycle,
                &tenant_id,
                &[&snap.parser_name, &canonical_name],
            );
            continue;
        }
        if prior_pg_failures > 0 && phase1_retry_attempts >= phase1_retry_cap {
            record_attempted_source_slugs(
                &mut attempted_slugs_this_cycle,
                &tenant_id,
                &[&snap.parser_name, &canonical_name],
            );
            tracing::info!(
                tenant_id = %tenant_id,
                parser_name = %snap.parser_name,
                prior_pg_failures,
                phase1_retry_cap,
                "deferring retrying Phase 1 drift target to preserve cycle budget for untried Phase 1b/Phase 2 sources (NAN-6226)"
            );
            continue;
        }

        let Ok(tenant_parsers) =
            load_cached_tenant_parsers(&store, &mut pg_parsers_cache, &tenant_id).await
        else {
            // Fail closed on Postgres error: never risk overwriting an operator-disabled parser.
            continue;
        };
        if tenant_parsers
            .status_for_any_key(&[&canonical_name, &snap.parser_name])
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
                    error = ?err,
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
        // NAN-6208 P1-3: Never overwrite custom hand-written IR-less VRL parsers in Phase 1
        // (even when `use_ai_provider == true`).
        if pre_repair_row
            .as_ref()
            .is_some_and(forged_parser_is_handwritten_ir_less)
        {
            continue;
        }
        // NAN-6208 P1-3: Per-source Manual mode (`auto_heal_enabled = false`) opts out completely
        // across parser name, canonical slug, and persisted `source_hint` (including dot-slugs).
        let mut opt_out_keys: Vec<&str> = vec![&snap.parser_name, &canonical_name];
        if let Some(hint) = pre_repair_row
            .as_ref()
            .and_then(|r| r.source_hint.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            opt_out_keys.push(hint);
        }
        if tenant_id == deployment_tenant
            && (log_source_opts_out_of_auto_heal_with_history(
                &all_log_sources,
                pre_repair_row.as_ref().and_then(|r| r.log_source_id),
                &opt_out_keys,
                &ever_deployed_source_ids,
            ) || log_source_has_custom_handwritten_vrl_with_history(
                &all_log_sources,
                pre_repair_row.as_ref().and_then(|r| r.log_source_id),
                &opt_out_keys,
                &ever_deployed_source_ids,
            ))
        {
            continue;
        }

        let mut is_rare_unseen_shape = false;
        let mut is_low_parse_storage_backstop = false;
        let mut rare_unmatched_shapes = 0usize;
        let samples = if trigger.is_triggered() {
            let trigger_samples = ForgeAutoSynthesizer::drift_samples_for_trigger(&snap, &trigger);
            // NAN-6207: Prefer zero-scan stratified unmatched samples from SourceShapeCatalog across
            // all ingest nodes (automatically falling back on N-1 404/501 or empty catalog to the
            // trigger's legacy drift ring buffer samples).
            let stratified_samples = collect_drifted_samples_from_all_nodes(
                &base_urls,
                &tenant_id,
                &snap.parser_name,
                token.as_deref(),
            )
            .await;
            let merged = if stratified_samples.is_empty() {
                select_auto_heal_samples(&trigger_samples)
            } else {
                let mut out = Vec::with_capacity(stratified_samples.len().min(64));
                let mut seen = HashSet::new();
                let mut total_bytes = 0usize;
                for s in stratified_samples.into_iter().chain(trigger_samples.into_iter()) {
                    let t = s.trim();
                    if t.is_empty()
                        || t.len() > nano_spool::ingest::MAX_FORGE_SAMPLE_BYTES
                        || total_bytes.saturating_add(t.len())
                            > nano_spool::ingest::MAX_STRATIFIED_SAMPLE_TOTAL_BYTES
                    {
                        continue;
                    }
                    if seen.insert(t.to_string()) {
                        total_bytes = total_bytes.saturating_add(t.len());
                        out.push(t.to_string());
                        if out.len() >= 64 {
                            break;
                        }
                    }
                }
                out
            };
            if merged.len() < policy.min_drift_samples {
                continue;
            }
            merged
        } else {
            // NAN-6208: Rare unseen-shape additive evolution for active IR-backed forged parsers:
            // trigger `NAN-6206` additive evolution whenever `SourceShapeCatalog` reports
            // `unmatched_shapes_seen >= 1`, even when overall fallback ratio < 15%!
            let has_declarative_ir = pre_repair_row
                .as_ref()
                .is_some_and(|row| {
                    row.status.eq_ignore_ascii_case("active")
                        && extract_prior_ir_from_record(row).is_some()
                });
            if !has_declarative_ir {
                continue;
            }
            let catalog_source = pre_repair_row
                .as_ref()
                .and_then(|row| row.source_hint.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&snap.parser_name);
            let catalog_unmatched = collect_node_catalog_samples(
                &base_urls,
                &tenant_id,
                catalog_source,
                SampleMode::Unmatched,
                64,
                token.as_deref(),
            )
            .await;

            let mut candidate_samples = if let Some(catalog) = catalog_unmatched
                .filter(|c| should_trigger_rare_unseen_shape(Some(c)))
            {
                rare_unmatched_shapes = catalog.unmatched_shapes_seen;
                is_rare_unseen_shape = true;
                let mut out = Vec::with_capacity(catalog.samples.len().min(64));
                let mut seen = HashSet::new();
                let mut total_bytes = 0usize;
                for s in catalog.samples {
                    let t = s.trim();
                    if t.is_empty()
                        || t.len() > nano_spool::ingest::MAX_FORGE_SAMPLE_BYTES
                        || total_bytes.saturating_add(t.len())
                            > nano_spool::ingest::MAX_STRATIFIED_SAMPLE_TOTAL_BYTES
                    {
                        continue;
                    }
                    if seen.insert(t.to_string()) {
                        total_bytes = total_bytes.saturating_add(t.len());
                        out.push(t.to_string());
                        if out.len() >= 64 {
                            break;
                        }
                    }
                }
                match pre_repair_row.as_ref() {
                    Some(row) => blocking_filter_unparsed(&row.yaml_body, out).await,
                    None => out,
                }
            } else {
                Vec::new()
            };

            // NAN-6222 (3A): Phase 1 Low-Parse-Rate 24h Storage Backstop.
            // When in-memory drift / SourceShapeCatalog counters are cold (e.g. after a
            // `nano-spool` restart on a quiet feed like `ops_platform_audit` or `ops_cf_workers`),
            // check 24h parse telemetry for the linked/matching active enabled `auto_heal_enabled`
            // `log_sources` row. If `events_24h > 0 && unclassified_24h > 0 && parsed_pct < 80%`,
            // fetch up to `PHASE1B_STORAGE_FALLBACK_LIMIT` (64) unparsed (`class_uid = 0`) raw
            // events from storage and filter through the live parser VRL.
            if candidate_samples.is_empty() && tenant_id == deployment_tenant && log_sources_loaded {
                let matched_ls = pre_repair_row
                    .as_ref()
                    .and_then(|r| r.log_source_id)
                    .and_then(|ls_id| all_log_sources.iter().find(|s| s.id == ls_id))
                    .or_else(|| {
                        all_log_sources
                            .iter()
                            .find(|s| log_source_matches_any_key(s, &opt_out_keys))
                    });
                if let Some(ls) = matched_ls.filter(|s| {
                    s.kind != "enrichment"
                        && s.enabled
                        && s.auto_heal_enabled
                        && s.lifecycle_status == "active"
                }) {
                    let ls_route_keys = source_route_keys(ls);
                    let mut typed_24h = 0u64;
                    let mut unclassified_24h = 0u64;
                    for key in &ls_route_keys {
                        if let Some(&(t, u)) = deployment_parse_by_key.get(key) {
                            typed_24h = typed_24h.saturating_add(t);
                            unclassified_24h = unclassified_24h.saturating_add(u);
                        }
                    }
                    if parse_rate_needs_upgrade(typed_24h, unclassified_24h) {
                        let key_refs: Vec<&str> =
                            ls_route_keys.iter().map(String::as_str).collect();
                        let fetched = if let Some(ref nano) = state.nano_ocsf {
                            let scoped_nano = nano.for_tenant(Some(deployment_tenant.to_string()));
                            crate::handlers::log_sources::fetch_nanostore_recent_samples_for_keys_bounded(
                                &scoped_nano,
                                &key_refs,
                                PHASE1B_STORAGE_FALLBACK_LIMIT,
                                true,
                                true,
                                &ScopeSet::unrestricted(),
                            )
                            .await
                        } else {
                            state
                                .log_source_service
                                .fetch_recent_messages_for_keys_bounded(
                                    &key_refs,
                                    PHASE1B_STORAGE_FALLBACK_LIMIT,
                                    true,
                                    &ScopeSet::unrestricted(),
                                )
                                .await
                        };
                        match fetched {
                            Ok(raw_lines) => {
                                let bounded = select_auto_heal_samples(&raw_lines);
                                let unparsed_only = match pre_repair_row.as_ref() {
                                    Some(row) => {
                                        blocking_filter_unparsed(&row.yaml_body, bounded).await
                                    }
                                    None => bounded,
                                };
                                if !unparsed_only.is_empty() {
                                    is_low_parse_storage_backstop = true;
                                    candidate_samples = unparsed_only;
                                    tracing::info!(
                                        tenant_id = %tenant_id,
                                        parser_name = %snap.parser_name,
                                        log_source_name = %ls.name,
                                        typed_24h,
                                        unclassified_24h,
                                        sample_count = candidate_samples.len(),
                                        "nano/etch Phase 1 low-parse-rate 24h storage backstop triggered repair (NAN-6222)"
                                    );
                                }
                            }
                            Err(err) => {
                                tracing::debug!(
                                    tenant_id = %tenant_id,
                                    parser_name = %snap.parser_name,
                                    error = %format!("{err:#}"),
                                    "Phase 1 24h low-parse-rate storage backstop fetch returned error; skipping"
                                );
                            }
                        }
                    }
                }
            }

            if candidate_samples.is_empty() {
                continue;
            }
            candidate_samples
        };
        let expected_state = match pre_repair_row.as_ref() {
            Some(row) => ExpectedForgeRowState::MustMatch {
                expected_revision: row.current_revision,
                expected_status: row.status.clone(),
                expected_yaml_sha256: yaml_sha256_hex(&row.yaml_body),
            },
            None => ExpectedForgeRowState::MustNotExist,
        };
        let sample_hash = samples_digest(&samples);
        let noop_cooldown_key = format!("{cooldown_key}:noop:{sample_hash}");
        let noop_pg_backoff = load_pg_backoff(&state.pool, &tenant_id, &noop_cooldown_key).await;
        if let Some(ref rec) = noop_pg_backoff {
            if rec.entry.is_active(now_secs) {
                if let Ok(mut t) = tracker.lock() {
                    t.seed_failure_entry(noop_cooldown_key.clone(), rec.entry);
                }
                continue;
            }
        }
        if tracker
            .lock()
            .map(|t| t.is_in_cooldown(&noop_cooldown_key, now_secs))
            .unwrap_or(false)
        {
            continue;
        }

        // P2-06 + NAN-6222 Fable R1 P1-2: Acquire per-target lease WITH promote+apply+grace headroom
        // + atomically reserve daily attempt BEFORE dispatching.
        let lease_ttl = compute_heal_lease_ttl_secs(attempt_timeout);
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
        let effective_daily_cap = daily_cap_for_target(
            stored.max_heals_per_day,
            prior_pg_failures,
            attempted_today.contains(&(tenant_id.clone(), cooldown_key.clone())),
            tenant_id == deployment_tenant && named_only_by_sender(&all_log_sources, &opt_out_keys),
        );
        match try_reserve_etch_auto_heal_attempt(
            &state.pool,
            effective_daily_cap,
            Some(&started_msg),
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                let is_retry_reserve = effective_daily_cap < stored.max_heals_per_day.max(1);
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
                if is_retry_reserve {
                    record_attempted_source_slugs(
                        &mut attempted_slugs_this_cycle,
                        &tenant_id,
                        &opt_out_keys,
                    );
                    tracing::info!(
                        tenant_id = %tenant_id,
                        parser_name = %snap.parser_name,
                        prior_pg_failures,
                        effective_daily_cap,
                        max_heals_per_day = stored.max_heals_per_day,
                        "deferring Phase 1 target that may only use the first half of the daily cap (NAN-6226, NAN-6317)"
                    );
                    continue;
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
        record_attempted_source_slugs(&mut attempted_slugs_this_cycle, &tenant_id, &opt_out_keys);
        if prior_pg_failures > 0 {
            phase1_retry_attempts += 1;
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
        let phase1_ls_store = ServiceLogSourceStore::new(&state.log_source_service);
        attempts_done += 1;
        let repair_outcome = tokio::time::timeout(
            attempt_timeout,
            forge_repair_inner_with_stores_guarded(
                &auth,
                req,
                &base_urls,
                selection,
                token.as_deref(),
                &auto_dirs,
                &builtin_dirs,
                Some(&store),
                Some(&phase1_ls_store),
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
                let linked_log_source_id = pre_repair_row
                    .as_ref()
                    .and_then(|r| r.log_source_id)
                    .map(|id| {
                        nanosiem_core::typeid::encode(
                            nanosiem_core::typeid::log_source::PREFIX,
                            &id,
                        )
                    });
                let change_reason = if is_low_parse_storage_backstop {
                    "auto-heal 24h low-parse-rate storage backstop repair".to_string()
                } else if is_rare_unseen_shape {
                    format!(
                        "auto-heal rare unseen-shape additive evolution ({rare_unmatched_shapes} unseen shape(s))"
                    )
                } else {
                    format!("auto-heal drift repair ({trigger:?})")
                };

                // NAN-6208 P1-2 + NAN-6222 P3-6: Never promote a no-op revision when the candidate
                // YAML produces zero effective change OR fails to improve a 0%-parsed Base Event parser.
                let (prior, candidate, on) = (prior_yaml.clone(), candidate_yaml.clone(), samples.clone());
                let has_effective_change = run_blocking(move || {
                    candidate_has_effective_change_for_samples(prior.as_deref(), &candidate, &on)
                })
                .await
                .unwrap_or(false);
                if !has_effective_change {
                    let prior_noop_failures =
                        noop_pg_backoff.as_ref().map_or(0, |r| r.entry.consecutive_failures);
                    let noop_entry = tracker
                        .lock()
                        .map(|mut t| {
                            t.release_lease(&cooldown_key);
                            t.record_promoted(cooldown_key.clone(), attempt_now_secs);
                            t.record_failed_with_prior(
                                noop_cooldown_key.clone(),
                                prior_noop_failures,
                                attempt_now_secs,
                            )
                        })
                        .unwrap_or_else(|_| {
                            FailureBackoffEntry::next_from_failure(
                                prior_noop_failures,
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
                        &noop_cooldown_key,
                        noop_entry,
                        Some(&sample_hash),
                        "no-op repair candidate (identical effective parser)",
                    )
                    .await;
                    tracing::info!(
                        tenant_id = %tenant_id,
                        parser_name = %snap.parser_name,
                        sample_hash = %sample_hash,
                        "nano/etch auto-heal skipped no-op repair candidate (identical effective parser)"
                    );
                    continue;
                }

                // NAN-6208 P1-3: Close mid-cycle TOCTOU window — re-verify fresh PostgreSQL
                // `log_sources.auto_heal_enabled` RIGHT BEFORE impact gate & promote!
                if tenant_id == deployment_tenant {
                    let mut fresh_keys: Vec<&str> =
                        vec![&snap.parser_name, &canonical_name, &canonical_repaired_name];
                    if let Some(hint) = source_hint.as_deref() {
                        fresh_keys.push(hint);
                    }
                    if !verify_log_source_still_auto_heal_allowed(
                        &log_source_store,
                        pre_repair_row.as_ref().and_then(|r| r.log_source_id),
                        &fresh_keys,
                    )
                    .await
                    {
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
                        tracing::info!(
                            tenant_id = %tenant_id,
                            parser_name = %snap.parser_name,
                            "nano/etch Phase 1 aborted promote: source switched to Manual mode or paused mid-cycle"
                        );
                        continue;
                    }
                }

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

                // NAN-6442 P0-3 + R2-P2-1: Check active customer Git integration BEFORE auto-promoting.
                // Fail closed on DB error OR `sync_mode == strict`: NEVER live-promote,
                // force `StagedForReview`, downgrade the persisted proposal to `pending_review`,
                // and (when strict) open/update the rolling `nano/sync/etch` PR.
                let active_git_check = match nanosiem_core::git_integration::GitIntegrationRepository::with_crypto(
                    state.pool.clone(),
                    (*state.encryption_service).clone(),
                )
                .find_active()
                .await
                {
                    Ok(Some(int))
                        if int.sync_mode == nanosiem_core::git_integration::GitSyncMode::Strict =>
                    {
                        ActiveGitSyncCheck::Strict
                    }
                    Ok(_) => ActiveGitSyncCheck::AutoOrNone,
                    Err(err) => {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            parser_name = %snap.parser_name,
                            error = %err,
                            "Failed to load active customer Git integration before etch auto-promote; failing closed to StagedForReview"
                        );
                        ActiveGitSyncCheck::LookupError(err.to_string())
                    }
                };
                let (decision, forced_strict_review) =
                    apply_git_strict_mode_gate(decision, active_git_check);
                if forced_strict_review {
                    if let AutoHealGateDecision::StagedForReview {
                        proposal_id,
                        ref reason,
                        ..
                    } = decision
                    {
                        if let Err(err) = etch_impact::repo::cas_update_proposal_status(
                            &state.pool,
                            &tenant_id,
                            proposal_id,
                            &["auto_migrating"],
                            "pending_review",
                            None,
                            false,
                            None,
                            Some(reason),
                            None,
                            false,
                            false,
                            false,
                        )
                        .await
                        {
                            tracing::warn!(
                                tenant_id = %tenant_id,
                                parser_name = %snap.parser_name,
                                proposal_id = %proposal_id,
                                error = %err,
                                "Failed to downgrade etch proposal from auto_migrating to pending_review under strict Git mode gate"
                            );
                        }
                    }
                }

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
                            log_source_id: linked_log_source_id.clone(),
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
                        let action_msg = if is_rare_unseen_shape {
                            format!(
                                "Auto-evolved parser {} (rev {}, {} unseen shape(s))",
                                snap.parser_name, rev, rare_unmatched_shapes
                            )
                        } else {
                            format!(
                                "Auto-repaired parser {} (rev {}, trigger: {:?})",
                                snap.parser_name, rev, trigger
                            )
                        };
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
                        if tenant_id == deployment_tenant {
                            crate::handlers::pipeline_sync::reconcile_pg_nanostore_pipelines_best_effort(
                                &state.pool,
                                &state.log_source_service,
                                "auto_heal_phase1_promote",
                            )
                            .await;
                        }
                        state.emit_audit(
                            AuditEvent::builder(AuditSource::ParserRepo, PARSER_FORGE_REPAIRED)
                                .resource("parser", None, Some(snap.parser_name.clone()))
                                .details(json!({
                                    "auto_heal": true,
                                    "tenant_id": tenant_id,
                                    "parser_name": snap.parser_name,
                                    "revision": rev,
                                    "trigger": trigger,
                                    "rare_unseen_shape": is_rare_unseen_shape,
                                    "rare_unmatched_shapes": rare_unmatched_shapes,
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
                        sync_etch_repair_to_git_best_effort(
                            state,
                            &snap.parser_name,
                            &candidate_yaml,
                            0,
                            &format!("auto-promoted rev {rev} ({added_fields} added fields)"),
                        )
                        .await;
                    }
                    Ok(GatedDriftRepairDispatchOutcome::PromotedPivtAuto {
                        proposal_id,
                        revision: rev,
                        migrated_count,
                        moved_fields,
                    }) => {
                        report.drift_repaired += 1;
                        let action_msg = if is_rare_unseen_shape {
                            format!(
                                "Auto-evolved parser {} with pivt ({} migrated, rev {}, {} unseen shape(s))",
                                snap.parser_name, migrated_count, rev, rare_unmatched_shapes
                            )
                        } else {
                            format!(
                                "Auto-repaired parser {} with pivt ({} migrated, rev {}, trigger: {:?})",
                                snap.parser_name, migrated_count, rev, trigger
                            )
                        };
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
                        if tenant_id == deployment_tenant {
                            crate::handlers::pipeline_sync::reconcile_pg_nanostore_pipelines_best_effort(
                                &state.pool,
                                &state.log_source_service,
                                "auto_heal_phase1_promote",
                            )
                            .await;
                        }
                        state.emit_audit(
                            AuditEvent::builder(AuditSource::ParserRepo, PARSER_FORGE_REPAIRED)
                                .resource("parser", None, Some(snap.parser_name.clone()))
                                .details(json!({
                                    "auto_heal": true,
                                    "tenant_id": tenant_id,
                                    "parser_name": snap.parser_name,
                                    "revision": rev,
                                    "trigger": trigger,
                                    "rare_unseen_shape": is_rare_unseen_shape,
                                    "rare_unmatched_shapes": rare_unmatched_shapes,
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
                        sync_etch_repair_to_git_best_effort(
                            state,
                            &snap.parser_name,
                            &candidate_yaml,
                            0,
                            &format!("auto-promoted rev {rev} with {migrated_count} pivt migrations"),
                        )
                        .await;
                    }
                    Ok(GatedDriftRepairDispatchOutcome::StagedForReview {
                        proposal_id,
                        breaking_count,
                        failed_migrations,
                        reason,
                    }) => {
                        report.drift_staged_for_review += 1;
                        sync_etch_repair_to_git_best_effort(
                            state,
                            &snap.parser_name,
                            &candidate_yaml,
                            if forced_strict_review {
                                breaking_count
                            } else {
                                breaking_count.max(1)
                            },
                            &reason,
                        )
                        .await;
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
                let reason = extract_forge_rejection_reason(status, &payload);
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
                    reason = %reason,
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
    // Phase 2b + Phase 1b: Auto-register convertible unassigned route keys &
    // auto-finish unpublished / passthrough / 0%-parsed / degraded generated-VRL log_sources
    // -------------------------------------------------------------------------
    if log_sources_loaded {
        let activity = deployment_activity;
        let parse_by_key = deployment_parse_by_key;

        // Phase 2b: Auto-register convertible unassigned route keys (bounded anti-DoS caps).
        // Already-OCSF streams (e.g. `signals`) are marked active cleanly; unparsed streams
        // land as `draft` so Phase 1b below automatically forges & publishes a parser for them.
        run_phase_2b_auto_register_unassigned(
            state,
            &deployment_tenant,
            &base_urls,
            token.as_deref(),
            &builtin_dirs,
            &mut all_log_sources,
            &activity,
            &parse_by_key,
            now_ms,
            settle_secs,
            &mut report,
        )
        .await;

        // Phase 1b: Auto-finish unpublished / draft / passthrough / 0%-parsed log_sources.
        if attempts_done < cycle_budget {
            run_phase_1b_auto_finish_log_sources(
                state,
                tracker,
                &store,
                &log_source_store,
                &mut pg_parsers_cache,
                &pg_backoff_counts,
                &attempted_today,
                &mut attempted_slugs_this_cycle,
                &all_log_sources,
                &ever_deployed_source_ids,
                &activity,
                &parse_by_key,
                &deployment_tenant,
                &base_urls,
                token.as_deref(),
                &builtin_dirs,
                &stored,
                provider_override.as_deref(),
                now_secs,
                now_ms,
                settle_secs,
                deadline,
                cycle_budget,
                &mut attempts_done,
                &mut report,
            )
            .await;
        }
    }

    // -------------------------------------------------------------------------
    // Phase 2: Auto-forge quarantined named unknown sources
    // -------------------------------------------------------------------------
    // Untried quarantined sources first (considering BOTH `quarantine:*` and matching deployment
    // `LogSource` Phase 1b `finish:*` failure counts), then highest-volume so stubborn failures
    // never starve fresh blind spots (`NAN-6226`, Fable R1 P1-2).
    quarantined_entries.sort_by(|a, b| {
        let key_for = |e: &QuarantinedEntrySummary| {
            let tid = if e.tenant_id.trim().is_empty() {
                deployment_tenant.as_str()
            } else {
                e.tenant_id.trim()
            };
            let hint_lc = e
                .source_hint
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let ck = format!("quarantine:{tid}:{hint_lc}");
            let q_fails = pg_backoff_counts
                .get(&(tid.to_string(), ck))
                .copied()
                .unwrap_or(0);
            let mut f_fails = 0u32;
            if tid == deployment_tenant && !hint_lc.is_empty() {
                let ocsf_lc = if hint_lc.ends_with("_ocsf") {
                    hint_lc.clone()
                } else {
                    format!("{hint_lc}_ocsf")
                };
                let canon_ocsf = canonical_forged_parser_name(&ocsf_lc).unwrap_or(ocsf_lc);
                for ls in &all_log_sources {
                    if log_source_matches_any_key(ls, &[&hint_lc, &canon_ocsf]) {
                        let fk = format!("finish:{tid}:{}", ls.id);
                        f_fails = f_fails.max(
                            pg_backoff_counts
                                .get(&(tid.to_string(), fk))
                                .copied()
                                .unwrap_or(0),
                        );
                    }
                }
            }
            effective_phase2_prior_failures(q_fails, f_fails)
        };
        let fa = key_for(a);
        let fb = key_for(b);
        (fa > 0)
            .cmp(&(fb > 0))
            .then_with(|| b.event_count.cmp(&a.event_count))
    });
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
        let Some(source_hint) = eligible_quarantine_source_hint(entry.source_hint.as_deref())
        else {
            continue;
        };
        let samples = select_auto_heal_samples(&entry.sample_lines);
        // NAN-6208: Allow low-volume forging on `>= 3` distinct samples immediately OR `>= 1`
        // sample once the oldest quarantined event has settled (`>= NANO_ETCH_LOW_VOLUME_SETTLE_SECS`).
        let oldest_ms = (entry.first_seen_ms > 0).then_some(entry.first_seen_ms);
        let low_vol_ready = low_volume_ready_to_forge(samples.len(), oldest_ms, now_ms, settle_secs);
        let classic_ready =
            entry.event_count >= min_events && samples.len() >= MIN_QUARANTINE_SAMPLE_LINES;
        if !low_vol_ready && !classic_ready {
            continue;
        }
        let tenant_id = if entry.tenant_id.trim().is_empty() {
            deployment_tenant.clone()
        } else {
            entry.tenant_id.trim().to_string()
        };
        if tenant_id == deployment_tenant && !log_sources_loaded {
            continue;
        }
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
        let hint_lc = source_hint.to_ascii_lowercase();
        let ocsf_name_lc = if hint_lc.ends_with("_ocsf") {
            hint_lc.clone()
        } else {
            format!("{hint_lc}_ocsf")
        };
        let canonical_ocsf_name = canonical_forged_parser_name(&ocsf_name_lc)
            .unwrap_or_else(|| ocsf_name_lc.clone());
        // NAN-6208 P1-3 + NAN-6222: Per-source Manual mode (`auto_heal_enabled = false`) and any
        // active non-passthrough VRL source (both custom human VRL and generated-library VRL,
        // which Phase 1b handles with combined parsed+unparsed samples + strict non-regression)
        // opt out of Phase 2 quarantine-only synthesis!
        if tenant_id == deployment_tenant
            && (log_source_opts_out_of_auto_heal_with_history(
                &all_log_sources,
                None,
                &[&source_hint, &canonical_ocsf_name],
                &ever_deployed_source_ids,
            ) || log_source_has_active_non_passthrough_vrl(
                &all_log_sources,
                None,
                &[&source_hint, &canonical_ocsf_name],
            ))
        {
            continue;
        }
        // NAN-6226: Never duplicate Phase 1 / Phase 1b synthesis on the exact same source within
        // the same cycle (e.g. Phase 1b `finish:default:<uuid>` just failed 5-Gate on
        // `github_webhook` 2s before Phase 2 reached `quarantine:default:github_webhook`), nor
        // bypass an active Phase 1b backoff on the matching deployment `LogSource`.
        if source_slugs_attempted_this_cycle(
            &attempted_slugs_this_cycle,
            &tenant_id,
            &[&source_hint, &hint_lc, &ocsf_name_lc, &canonical_ocsf_name],
        ) {
            tracing::info!(
                tenant_id = %tenant_id,
                source_hint = %source_hint,
                "skipping Phase 2 quarantine synth: source already attempted or backed off in Phase 1/1b this cycle (NAN-6226)"
            );
            continue;
        }
        let mut finish_prior_failures = 0u32;
        if tenant_id == deployment_tenant {
            let mut phase1b_backed_off = false;
            for ls in &all_log_sources {
                if log_source_matches_any_key(ls, &[&source_hint, &canonical_ocsf_name]) {
                    let finish_key = format!("finish:{tenant_id}:{}", ls.id);
                    let (blocked, f_fails) = resolve_effective_backoff(
                        &state.pool,
                        tracker,
                        &tenant_id,
                        &finish_key,
                        None,
                        now_secs,
                    )
                    .await;
                    finish_prior_failures = finish_prior_failures.max(f_fails);
                    if blocked {
                        phase1b_backed_off = true;
                        break;
                    }
                }
            }
            if phase1b_backed_off {
                tracing::info!(
                    tenant_id = %tenant_id,
                    source_hint = %source_hint,
                    "skipping Phase 2 quarantine synth: matching deployment log_source has active Phase 1b backoff (NAN-6226)"
                );
                continue;
            }
        }
        // P0-08: Preserve exact case-sensitive `tenant_id` in quarantine cooldown & lease keys.
        let cooldown_key = format!(
            "quarantine:{}:{}",
            tenant_id,
            source_hint.to_ascii_lowercase()
        );
        let sample_hash = samples_digest(&samples);
        let (backoff_blocked, prior_pg_failures) = resolve_effective_backoff(
            &state.pool,
            tracker,
            &tenant_id,
            &cooldown_key,
            Some(&sample_hash),
            now_secs,
        )
        .await;
        if backoff_blocked {
            continue;
        }

        let Ok(tenant_parsers) =
            load_cached_tenant_parsers(&store, &mut pg_parsers_cache, &tenant_id).await
        else {
            // Fail closed on Postgres error: never re-forge an existing/disabled parser.
            continue;
        };
        // Skip if already present in Postgres (active or operator-disabled) or owned by a built-in.
        if tenant_parsers
            .status_for_any_key(&[&hint_lc, &ocsf_name_lc, &canonical_ocsf_name, &source_hint])
            .is_some()
            || is_builtin_parser_name(&source_hint, &tenant_id, &builtin_dirs)
        {
            continue;
        }

        // P2-06 + NAN-6222 Fable R1 P1-2: Acquire per-target lease WITH promote+apply+grace headroom
        // + atomically reserve daily attempt BEFORE dispatching.
        let lease_ttl = compute_heal_lease_ttl_secs(attempt_timeout);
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
        let effective_prior_failures =
            effective_phase2_prior_failures(prior_pg_failures, finish_prior_failures);
        // Log sources belong to the deployment tenant; another tenant's names come from its senders.
        let effective_daily_cap = daily_cap_for_target(
            stored.max_heals_per_day,
            effective_prior_failures,
            attempted_today.contains(&(tenant_id.clone(), cooldown_key.clone())),
            if tenant_id == deployment_tenant {
                named_only_by_sender(&all_log_sources, &[&source_hint, &canonical_ocsf_name])
            } else {
                named_only_by_sender(&all_log_sources, &[])
            },
        );
        match try_reserve_etch_auto_heal_attempt(
            &state.pool,
            effective_daily_cap,
            Some(&started_msg),
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                let is_retry_reserve = effective_daily_cap < stored.max_heals_per_day.max(1);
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
                if is_retry_reserve {
                    tracing::info!(
                        tenant_id = %tenant_id,
                        source_hint = %source_hint,
                        prior_pg_failures,
                        effective_daily_cap,
                        max_heals_per_day = stored.max_heals_per_day,
                        "deferring Phase 2 target that may only use the first half of the daily cap (NAN-6226, NAN-6317)"
                    );
                    continue;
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
        record_attempted_source_slugs(
            &mut attempted_slugs_this_cycle,
            &tenant_id,
            &[&source_hint, &hint_lc, &ocsf_name_lc, &canonical_ocsf_name],
        );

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
            merge_mode: crate::handlers::parsers_forge::ForgeMergeMode::Auto,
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
                if tenant_id == deployment_tenant {
                    crate::handlers::pipeline_sync::reconcile_pg_nanostore_pipelines_best_effort(
                        &state.pool,
                        &state.log_source_service,
                        "auto_heal_phase2_promote",
                    )
                    .await;
                    if let Some(ls_id) = payload
                        .get("log_source_id")
                        .and_then(Value::as_str)
                        .and_then(|raw| nanosiem_core::typeid::decode(nanosiem_core::typeid::log_source::PREFIX, raw).ok())
                    {
                        let _ = clear_superseded_add_feed_sessions(
                            &state.pool,
                            ls_id,
                            &[source_hint.clone()],
                        )
                        .await;
                    }
                }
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
                            link: Some(crate::handlers::parsers_forge::forge_revisions_link(
                                &pname,
                                Some(rev),
                            )),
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
                let reason = extract_forge_rejection_reason(status, &payload);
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
                    reason = %reason,
                    consecutive_failures = backoff_entry.consecutive_failures,
                    backoff_secs,
                    circuit_open = backoff_entry.circuit_open_until_secs.is_some(),
                    "nano/etch auto-heal quarantine synthesis did not promote (5-Gate guard kept source quarantined)"
                );
            }
            Ok(Err(ApiError::Conflict(conflict_msg))) => {
                // NAN-6208 P1-5: Apply bounded cooldown/backoff on `MustNotExist` conflict so a
                // colliding parser alias can never retry every 60s and exhaust `max_heals_per_day`.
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
                    &conflict_msg,
                )
                .await;
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-heal synth aborted (conflict backoff) for {}: {}",
                        source_hint, conflict_msg
                    ));
                }
                tracing::info!(
                    tenant_id = %tenant_id,
                    source_hint = %source_hint,
                    reason = %conflict_msg,
                    "nano/etch auto-heal backed off quarantine synthesis after MustNotExist conflict"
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

/// Look up any existing `forged_parsers` status for `ls` across direct `log_source_id` link,
/// `route_key`, `ls.name`, ALL `match_values`, and `forged_parsers.source_hint` aliases (with
/// canonical `_ocsf` & dot-slug normalization), preferring `"disabled"` whenever ANY match is
/// disabled so operator disable is strictly sticky (`NAN-6208` P1-3 / P1-5).
pub(crate) fn resolve_existing_forged_status_for_log_source<'a>(
    ls: &LogSource,
    route_key: &str,
    tenant_index: &'a TenantForgedParserIndex,
) -> Option<&'a str> {
    let mut found: Option<&'a str> = None;
    let mut consider = |st: &'a str| {
        if st.eq_ignore_ascii_case("disabled") {
            found = Some(st);
        } else if found.is_none() {
            found = Some(st);
        }
    };
    if let Some(st) = tenant_index.by_log_source_id.get(&ls.id) {
        consider(st.as_str());
    }
    let mut candidate_keys: Vec<String> = Vec::new();
    candidate_keys.push(route_key.to_string());
    candidate_keys.push(ls.name.clone());
    if !is_generic_transport_source_type(&ls.source_type) {
        candidate_keys.push(ls.source_type.clone());
    }
    if let Some(mvs) = ls.match_values.as_deref() {
        for mv in mvs {
            candidate_keys.push(mv.clone());
        }
    }
    for rk in source_route_keys(ls) {
        candidate_keys.push(rk);
    }
    let key_refs: Vec<&str> = candidate_keys.iter().map(String::as_str).collect();
    if let Some(st) = tenant_index.status_for_any_key(&key_refs) {
        consider(st);
    }
    found
}

/// Load 24h per-route-key activity and `(typed_ocsf_24h, unclassified_24h)` parse counts
/// pinned strictly to `deployment_tenant` (`NAN-6208`).
async fn load_deployment_source_activity_and_parse_rates(
    state: &AppState,
    deployment_tenant: &str,
    now: chrono::DateTime<Utc>,
) -> (Vec<SourceActivity>, HashMap<String, (u64, u64)>) {
    if let Some(ref nano) = state.nano_ocsf {
        let scoped_nano = nano.for_tenant(Some(deployment_tenant.to_string()));
        let res = tokio::task::spawn_blocking(move || {
            let scope = ScopeSet::unrestricted();
            let activity =
                scoped_nano.source_activity(None, ACTIVITY_WINDOW_HOURS, &scope, now);
            let overview = scoped_nano.telemetry_overview(&scope, now);
            let mut parse_by_key: HashMap<String, (u64, u64)> = HashMap::new();
            for src in &overview.sources {
                let key = src.source_type.trim().to_ascii_lowercase();
                if key.is_empty() {
                    continue;
                }
                let entry = parse_by_key.entry(key).or_default();
                entry.0 = entry.0.saturating_add(src.typed_ocsf_events_last_24h);
                entry.1 = entry.1.saturating_add(src.unclassified_events_last_24h);
            }
            (activity, parse_by_key)
        })
        .await;
        return match res {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %deployment_tenant,
                    error = %err,
                    "failed loading nano/spool source activity for auto-heal Phase 1b/2b"
                );
                (Vec::new(), HashMap::new())
            }
        };
    }

    let pool = state.dual_pool();
    let reader = SourceActivityReader::new(pool.clickhouse().clone(), pool.table_names());
    let activity = match reader
        .activity(ACTIVITY_WINDOW_HOURS, &ScopeSet::unrestricted())
        .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(
                tenant_id = %deployment_tenant,
                error = %err,
                "failed loading ClickHouse source activity for auto-heal Phase 1b/2b"
            );
            Vec::new()
        }
    };
    (activity, HashMap::new())
}

/// Phase 2b: Auto-register convertible unassigned route keys under bounded anti-DoS caps
/// (`MAX_AUTO_REGISTER_PER_CYCLE = 5`, `MAX_AUTO_REGISTERED_PER_TENANT = 100`, strict slug
/// allowlist, and low-volume settle gate, `NAN-6208`).
#[allow(clippy::too_many_arguments)]
async fn run_phase_2b_auto_register_unassigned(
    state: &AppState,
    deployment_tenant: &str,
    base_urls: &[String],
    token: Option<&str>,
    builtin_dirs: &[std::path::PathBuf],
    all_log_sources: &mut Vec<LogSource>,
    activity: &[SourceActivity],
    parse_by_key: &HashMap<String, (u64, u64)>,
    now_ms: i64,
    settle_secs: i64,
    report: &mut EtchAutoHealCycleReport,
) {
    if activity.is_empty() {
        return;
    }
    let auth = system_auto_heal_auth(deployment_tenant);
    if !is_valid_tenant_scope(deployment_tenant)
        || try_derive_tenant_id(&auth).ok().as_deref() != Some(deployment_tenant)
    {
        tracing::warn!(
            tenant_id = %deployment_tenant,
            "skipping Phase 2b unassigned auto-register due to invalid tenant scope"
        );
        return;
    }

    let removed = removed_unassigned_keys(&state.pool, activity).await;
    let (offered, _) = set_aside_removed(unassigned_sources(all_log_sources, activity), &removed);
    if offered.is_empty() {
        return;
    }
    let existing_auto_registered = count_auto_registered_sources(all_log_sources);
    let builtin_keys = if builtin_dirs.is_empty() {
        HashSet::new()
    } else {
        let dirs = builtin_dirs.to_vec();
        tokio::task::spawn_blocking(move || collect_builtin_parser_keys(&dirs))
            .await
            .unwrap_or_default()
    };
    let candidates = select_auto_register_candidates_excluding_builtins(
        &offered,
        existing_auto_registered,
        now_ms,
        settle_secs,
        MAX_AUTO_REGISTER_PER_CYCLE,
        MAX_AUTO_REGISTERED_PER_TENANT,
        &builtin_keys,
    );

    for cand in candidates {
        match auto_register_unassigned_route_key(
            &state.pool,
            &state.log_source_service,
            &cand.route_key,
        )
        .await
        {
            Ok(Some(mut ls)) => {
                let key_lc = cand.route_key.trim().to_ascii_lowercase();
                let (typed_24h, unclassified_24h) =
                    parse_by_key.get(&key_lc).copied().unwrap_or((0, 0));
                // NAN-6433: Probe SourceShapeCatalog whenever `unclassified_24h == 0` (for
                // non-`signals` keys), including when `typed_24h > 0`, because an unresolved
                // explicit `source_type` hint hitting `hint_unresolved_fallback` can emit non-zero
                // OCSF `class_uid` events while recording `unmatched_shapes_seen > 0` in the
                // in-RAM shape catalog. Probing avoids rubber-stamping it as `. = .` passthrough.
                let catalog_probe = if unclassified_24h == 0
                    && !is_native_signals_route_key(&cand.route_key)
                {
                    collect_node_catalog_samples(
                        base_urls,
                        deployment_tenant,
                        &cand.route_key,
                        SampleMode::All,
                        1,
                        token,
                    )
                    .await
                } else {
                    None
                };
                if is_unassigned_route_key_already_parsed_ocsf(
                    &cand.route_key,
                    typed_24h,
                    unclassified_24h,
                    catalog_probe.as_ref(),
                ) {
                    match state
                        .log_source_service
                        .activate_forged_with_actor(ls.id, Some(". = ."), None, &[])
                        .await
                    {
                        Ok(activated) => ls = activated,
                        Err(err) => {
                            tracing::warn!(
                                tenant_id = %deployment_tenant,
                                log_source_id = %ls.id,
                                route_key = %cand.route_key,
                                error = ?err,
                                "failed activating already-OCSF auto-registered log source (leaving as draft)"
                            );
                        }
                    }
                }
                report.unassigned_registered += 1;
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-registered unassigned source `{}` ({})",
                        cand.route_key, ls.lifecycle_status
                    ));
                }
                state.emit_audit(
                    AuditEvent::builder(AuditSource::LogSource, LOG_SOURCE_CREATED)
                        .resource("log_source", Some(ls.id), Some(ls.name.clone()))
                        .details(json!({
                            "auto_registered_by": "etch_auto_heal",
                            "tenant_id": deployment_tenant,
                            "route_key": cand.route_key,
                            "events_24h": cand.events_24h,
                            "lifecycle_status": ls.lifecycle_status,
                            "already_parsed_ocsf": ls.lifecycle_status == "active",
                        }))
                        .build(),
                );
                tracing::info!(
                    tenant_id = %deployment_tenant,
                    log_source_id = %ls.id,
                    route_key = %cand.route_key,
                    lifecycle_status = %ls.lifecycle_status,
                    events_24h = cand.events_24h,
                    "nano/etch Phase 2b auto-registered unassigned route key"
                );
                all_log_sources.push(ls);
            }
            Ok(None) => {
                // Already claimed or name collision handled idempotently under lock.
            }
            Err(err) => {
                tracing::warn!(
                    tenant_id = %deployment_tenant,
                    route_key = %cand.route_key,
                    error = ?err,
                    "nano/etch Phase 2b failed auto-registering unassigned route key"
                );
            }
        }
    }
}

/// Phase 1b: Auto-finish unpublished / draft / passthrough / 0%-parsed `log_sources` that have
/// `auto_heal_enabled = true` and events arriving (`NAN-6208`).
#[allow(clippy::too_many_arguments)]
async fn run_phase_1b_auto_finish_log_sources(
    state: &AppState,
    tracker: &Mutex<EtchAutoHealTracker>,
    store: &PgForgeRegistryStore<'_>,
    log_source_store: &ServiceLogSourceStore<'_>,
    pg_parsers_cache: &mut HashMap<String, TenantForgedParserIndex>,
    pg_backoff_counts: &HashMap<(String, String), u32>,
    attempted_today: &HashSet<(String, String)>,
    attempted_slugs_this_cycle: &mut HashSet<(String, String)>,
    all_log_sources: &[LogSource],
    ever_deployed_source_ids: &HashSet<Uuid>,
    activity: &[SourceActivity],
    parse_by_key: &HashMap<String, (u64, u64)>,
    deployment_tenant: &str,
    base_urls: &[String],
    token: Option<&str>,
    builtin_dirs: &[std::path::PathBuf],
    stored: &crate::handlers::settings::etch_auto_heal::EtchAutoHealStoredState,
    provider_override: Option<&str>,
    now_secs: i64,
    now_ms: i64,
    settle_secs: i64,
    deadline: tokio::time::Instant,
    cycle_budget: usize,
    attempts_done: &mut usize,
    report: &mut EtchAutoHealCycleReport,
) {
    let auth = system_auto_heal_auth(deployment_tenant);
    if !is_valid_tenant_scope(deployment_tenant)
        || try_derive_tenant_id(&auth).ok().as_deref() != Some(deployment_tenant)
    {
        tracing::warn!(
            tenant_id = %deployment_tenant,
            "skipping Phase 1b auto-finish due to invalid tenant scope"
        );
        return;
    }

    // NAN-6208 P1-3: Fail-closed load of BOTH parser names/aliases AND `log_source_id` bindings
    // directly from `store.list_parsers(deployment_tenant)` (never swallowed-error list_all).
    let Ok(tenant_index_ref) =
        load_cached_tenant_parsers(store, pg_parsers_cache, deployment_tenant).await
    else {
        return;
    };
    let mut tenant_index = tenant_index_ref.clone();

    let activity_by_key: HashMap<String, &SourceActivity> = activity
        .iter()
        .map(|a| (a.route_key.trim().to_ascii_lowercase(), a))
        .collect();

    // Rank non-enrichment sources untried-first (`prior_failures == 0`), then busiest-first by
    // 24h event count, then name so retrying sources never starve untried sources (`NAN-6226`).
    let mut ranked: Vec<(&LogSource, u64, u32)> = all_log_sources
        .iter()
        .filter(|s| s.kind != "enrichment")
        .map(|s| {
            let vol = source_route_keys(s)
                .iter()
                .filter_map(|k| activity_by_key.get(k))
                .fold(0u64, |acc, a| acc.saturating_add(a.events_24h));
            let finish_key = format!("finish:{deployment_tenant}:{}", s.id);
            let prior_fails = pg_backoff_counts
                .get(&(deployment_tenant.to_string(), finish_key))
                .copied()
                .unwrap_or(0);
            (s, vol, prior_fails)
        })
        .collect();
    ranked.sort_by(|(a, va, fa), (b, vb, fb)| {
        (*fa > 0)
            .cmp(&(*fb > 0))
            .then_with(|| vb.cmp(va))
            .then_with(|| a.name.cmp(&b.name))
    });

    for (ls, events_24h, _ranked_prior_fails) in ranked {
        if *attempts_done >= cycle_budget {
            break;
        }
        let Some(attempt_timeout) =
            compute_attempt_timeout_budget(tokio::time::Instant::now(), deadline)
        else {
            tracing::info!("nano/etch auto-heal cycle deadline nearly reached; deferring remaining Phase 1b sources");
            break;
        };

        let route_key = source_route_key(ls);
        let route_keys = source_route_keys(ls);
        let mut typed_ocsf_24h = 0u64;
        let mut unclassified_24h = 0u64;
        let mut oldest_activity_ms: Option<i64> = None;
        for key in &route_keys {
            if let Some(&(t, u)) = parse_by_key.get(key) {
                typed_ocsf_24h = typed_ocsf_24h.saturating_add(t);
                unclassified_24h = unclassified_24h.saturating_add(u);
            }
            if let Some(act) = activity_by_key.get(key) {
                let ts_ms = act
                    .first_seen
                    .or(act.last_seen)
                    .map(|dt| dt.timestamp_millis());
                if let Some(ms) = ts_ms {
                    oldest_activity_ms = Some(oldest_activity_ms.map_or(ms, |cur| cur.min(ms)));
                }
            }
        }

        let existing_forged_status =
            resolve_existing_forged_status_for_log_source(ls, &route_key, &tenant_index);
        let has_builtin = route_keys
            .iter()
            .any(|k| is_builtin_parser_name(k, deployment_tenant, builtin_dirs))
            || is_builtin_parser_name(&ls.name, deployment_tenant, builtin_dirs);

        // NAN-6208 P1-4 + NAN-6433: For an already-deployed active passthrough source with
        // `unclassified_24h == 0` (either ClickHouse / quiet `typed_ocsf_24h == 0` OR fallback-
        // parsed unresolved hints where a fallback parser emitted non-zero `class_uid` so
        // `typed_ocsf_24h > 0`), probe SourceShapeCatalog `mode=unmatched` BEFORE declaring
        // eligibility so natively-OCSF passthrough feeds are never clobbered while fallback-parsed
        // unresolved hints ARE forged into dedicated parsers.
        let mut pre_probed_unmatched_samples: Option<Vec<String>> = None;
        let mut has_unmatched_catalog_samples = false;
        let is_active_deployed_passthrough = ls.deployed
            && ls.lifecycle_status == "active"
            && ls.enabled
            && ls.auto_heal_enabled
            && existing_forged_status.is_none()
            && !has_builtin
            && !is_native_signals_route_key(&route_key)
            && is_blank_or_passthrough_vrl(&ls.parser_vrl)
            && unclassified_24h == 0;
        if is_active_deployed_passthrough {
            if let Some(resp) = collect_node_catalog_samples(
                base_urls,
                deployment_tenant,
                &route_key,
                SampleMode::Unmatched,
                PHASE1B_STORAGE_FALLBACK_LIMIT,
                token,
            )
            .await
            {
                if resp.unmatched_shapes_seen >= 1 && !resp.samples.is_empty() {
                    has_unmatched_catalog_samples = true;
                    pre_probed_unmatched_samples = Some(resp.samples);
                }
            }
        }

        let active_version = state
            .log_source_service
            .get_active_version(ls.id)
            .await
            .ok()
            .flatten();
        let eligibility_reason = match classify_phase1b_candidate_with_version_and_history(
            ls,
            &route_key,
            existing_forged_status,
            has_builtin,
            typed_ocsf_24h,
            unclassified_24h,
            has_unmatched_catalog_samples,
            active_version.as_ref().map(|v| v.version_number),
            active_version.as_ref().map(|v| v.change_reason.as_str()),
            ever_deployed_source_ids,
        ) {
            Phase1bEligibility::Eligible(reason) => reason,
            Phase1bEligibility::Skip(_) => continue,
        };

        let cooldown_key = format!("finish:{}:{}", deployment_tenant, ls.id);
        let (backoff_blocked, prior_pg_failures) = resolve_effective_backoff(
            &state.pool,
            tracker,
            deployment_tenant,
            &cooldown_key,
            None,
            now_secs,
        )
        .await;
        if backoff_blocked {
            let mut slug_refs: Vec<&str> = route_keys.iter().map(String::as_str).collect();
            slug_refs.push(&route_key);
            slug_refs.push(&ls.name);
            record_attempted_source_slugs(
                attempted_slugs_this_cycle,
                deployment_tenant,
                &slug_refs,
            );
            continue;
        }

        // Fetch raw samples: prefer zero-scan SourceShapeCatalog across all ingest nodes,
        // falling back to bounded 24h storage query for quiet feeds whose ring buffer rolled over.
        // For `degraded_generated_vrl` (NAN-6222 3C), gather BOTH already-parsed and unparsed
        // 24h samples so Etch preserves existing mapped shapes AND maps the missing shapes, and
        // strictly verify non-regression before promoting!
        let is_degraded_generated_adoption = eligibility_reason == "degraded_generated_vrl";
        let sample_mode = if is_degraded_generated_adoption {
            SampleMode::All
        } else if ls.deployed && ls.lifecycle_status == "active" {
            SampleMode::Unmatched
        } else {
            SampleMode::All
        };
        let mut raw_samples = if let Some(probed) = pre_probed_unmatched_samples {
            probed
        } else if is_degraded_generated_adoption {
            let unparsed_cat = collect_node_catalog_samples(
                base_urls,
                deployment_tenant,
                &route_key,
                SampleMode::Unmatched,
                32,
                token,
            )
            .await
            .map(|r| r.samples)
            .unwrap_or_default();
            let all_cat = collect_node_catalog_samples(
                base_urls,
                deployment_tenant,
                &route_key,
                SampleMode::All,
                32,
                token,
            )
            .await
            .map(|r| r.samples)
            .unwrap_or_default();
            interleave_balanced_samples(unparsed_cat, all_cat, PHASE1B_STORAGE_FALLBACK_LIMIT)
        } else {
            collect_node_catalog_samples(
                base_urls,
                deployment_tenant,
                &route_key,
                sample_mode,
                PHASE1B_STORAGE_FALLBACK_LIMIT,
                token,
            )
            .await
            .map(|resp| resp.samples)
            .unwrap_or_default()
        };

        if (raw_samples.is_empty() || (is_degraded_generated_adoption && raw_samples.len() < 4))
            && (events_24h > 0 || activity.is_empty())
        {
            let key_refs: Vec<&str> = route_keys.iter().map(String::as_str).collect();
            if is_degraded_generated_adoption {
                let (unparsed_fetched, all_fetched) = if let Some(ref nano) = state.nano_ocsf {
                    let scoped_nano = nano.for_tenant(Some(deployment_tenant.to_string()));
                    let u = crate::handlers::log_sources::fetch_nanostore_recent_samples_for_keys_bounded(
                        &scoped_nano,
                        &key_refs,
                        32,
                        true,
                        true,
                        &ScopeSet::unrestricted(),
                    )
                    .await
                    .unwrap_or_default();
                    let a = crate::handlers::log_sources::fetch_nanostore_recent_samples_for_keys_bounded(
                        &scoped_nano,
                        &key_refs,
                        32,
                        false,
                        true,
                        &ScopeSet::unrestricted(),
                    )
                    .await
                    .unwrap_or_default();
                    (u, a)
                } else {
                    let u = state
                        .log_source_service
                        .fetch_recent_messages_for_keys_bounded(
                            &key_refs,
                            32,
                            true,
                            &ScopeSet::unrestricted(),
                        )
                        .await
                        .unwrap_or_default();
                    let a = state
                        .log_source_service
                        .fetch_recent_messages_for_keys_bounded(
                            &key_refs,
                            32,
                            false,
                            &ScopeSet::unrestricted(),
                        )
                        .await
                        .unwrap_or_default();
                    (u, a)
                };
                let combined_storage = interleave_balanced_samples(
                    unparsed_fetched,
                    all_fetched,
                    PHASE1B_STORAGE_FALLBACK_LIMIT,
                );
                if !combined_storage.is_empty() {
                    raw_samples = interleave_balanced_samples(
                        raw_samples,
                        combined_storage,
                        PHASE1B_STORAGE_FALLBACK_LIMIT,
                    );
                }
            } else {
                let unmatched_only = matches!(sample_mode, SampleMode::Unmatched);
                let fetched = if let Some(ref nano) = state.nano_ocsf {
                    let scoped_nano = nano.for_tenant(Some(deployment_tenant.to_string()));
                    crate::handlers::log_sources::fetch_nanostore_recent_samples_for_keys_bounded(
                        &scoped_nano,
                        &key_refs,
                        PHASE1B_STORAGE_FALLBACK_LIMIT,
                        unmatched_only,
                        true,
                        &ScopeSet::unrestricted(),
                    )
                    .await
                } else {
                    state
                        .log_source_service
                        .fetch_recent_messages_for_keys_bounded(
                            &key_refs,
                            PHASE1B_STORAGE_FALLBACK_LIMIT,
                            unmatched_only,
                            &ScopeSet::unrestricted(),
                        )
                        .await
                };
                match fetched {
                    Ok(lines) => raw_samples = lines,
                    Err(err) => {
                        tracing::debug!(
                            tenant_id = %deployment_tenant,
                            log_source_id = %ls.id,
                            route_key = %route_key,
                            error = ?err,
                            "Phase 1b bounded 24h storage sample fallback returned error; skipping source"
                        );
                    }
                }
            }
        }

        let samples = select_auto_heal_samples(&raw_samples);
        if samples.is_empty() {
            continue;
        }
        let observed_count = raw_samples
            .len()
            .max(usize::try_from(events_24h).unwrap_or(usize::MAX));
        if !low_volume_ready_to_forge(observed_count, oldest_activity_ms, now_ms, settle_secs) {
            continue;
        }

        // Re-verify fresh PostgreSQL row + active version + ever-deployed history immediately
        // before reserving budget so an operator toggling Manual mode, pausing/undeploying, or
        // publishing custom VRL mid-cycle is respected fail-closed.
        match state.log_source_service.get(ls.id).await {
            Ok(fresh) => {
                let mut fresh_ever_deployed = ever_deployed_source_ids.clone();
                if fresh.lifecycle_status != "draft" && !fresh.enabled {
                    match state.log_source_service.has_ever_been_deployed(fresh.id).await {
                        Ok(false) => {}
                        _ => {
                            fresh_ever_deployed.insert(fresh.id);
                        }
                    }
                }
                let fresh_active = state
                    .log_source_service
                    .get_active_version(ls.id)
                    .await
                    .ok()
                    .flatten();
                if !matches!(
                    classify_phase1b_candidate_with_version_and_history(
                        &fresh,
                        &route_key,
                        existing_forged_status,
                        has_builtin,
                        typed_ocsf_24h,
                        unclassified_24h,
                        has_unmatched_catalog_samples,
                        fresh_active.as_ref().map(|v| v.version_number),
                        fresh_active.as_ref().map(|v| v.change_reason.as_str()),
                        &fresh_ever_deployed,
                    ),
                    Phase1bEligibility::Eligible(_)
                ) {
                    continue;
                }
            }
            Err(_) => continue,
        }

        let sample_hash = samples_digest(&samples);
        let lease_ttl = compute_heal_lease_ttl_secs(attempt_timeout);
        let mem_lease_ok = tracker
            .lock()
            .map(|mut t| t.try_acquire_lease(cooldown_key.clone(), now_secs, lease_ttl))
            .unwrap_or(false);
        if !mem_lease_ok {
            continue;
        }
        let Some(lease_claim_token) = try_acquire_pg_heal_lease(
            &state.pool,
            deployment_tenant,
            &cooldown_key,
            "finish",
            lease_ttl,
        )
        .await
        else {
            if let Ok(mut t) = tracker.lock() {
                t.release_lease(&cooldown_key);
            }
            continue;
        };

        let started_msg = format!(
            "Auto-heal Phase 1b synth started for log source {} ({})",
            ls.name, eligibility_reason
        );
        let effective_daily_cap = daily_cap_for_target(
            stored.max_heals_per_day,
            prior_pg_failures,
            attempted_today.contains(&(deployment_tenant.to_string(), cooldown_key.clone())),
            is_auto_registered(ls) && named_only_by_sender(all_log_sources, &[&ls.name, &route_key]),
        );
        match try_reserve_etch_auto_heal_attempt(
            &state.pool,
            effective_daily_cap,
            Some(&started_msg),
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                let is_retry_reserve = effective_daily_cap < stored.max_heals_per_day.max(1);
                finish_pg_heal_lease(
                    &state.pool,
                    deployment_tenant,
                    &cooldown_key,
                    &lease_claim_token,
                    "budget_exhausted",
                )
                .await;
                if let Ok(mut t) = tracker.lock() {
                    t.release_lease(&cooldown_key);
                }
                if is_retry_reserve {
                    let mut slug_refs: Vec<&str> = route_keys.iter().map(String::as_str).collect();
                    slug_refs.push(&route_key);
                    slug_refs.push(&ls.name);
                    record_attempted_source_slugs(
                        attempted_slugs_this_cycle,
                        deployment_tenant,
                        &slug_refs,
                    );
                    tracing::info!(
                        tenant_id = %deployment_tenant,
                        log_source_id = %ls.id,
                        log_source_name = %ls.name,
                        prior_pg_failures,
                        effective_daily_cap,
                        max_heals_per_day = stored.max_heals_per_day,
                        "deferring Phase 1b source that may only use the first half of the daily cap (NAN-6226, NAN-6317)"
                    );
                    continue;
                }
                report.skipped_budget_exhausted = true;
                break;
            }
            Err(err) => {
                finish_pg_heal_lease(
                    &state.pool,
                    deployment_tenant,
                    &cooldown_key,
                    &lease_claim_token,
                    "reserve_failed",
                )
                .await;
                if let Ok(mut t) = tracker.lock() {
                    t.release_lease(&cooldown_key);
                }
                tracing::warn!(
                    tenant_id = %deployment_tenant,
                    log_source_id = %ls.id,
                    error = %err,
                    "failed reserving daily auto-heal attempt before Phase 1b synth; skipping source"
                );
                continue;
            }
        }
        {
            let mut slug_refs: Vec<&str> = route_keys.iter().map(String::as_str).collect();
            slug_refs.push(&route_key);
            slug_refs.push(&ls.name);
            record_attempted_source_slugs(
                attempted_slugs_this_cycle,
                deployment_tenant,
                &slug_refs,
            );
        }

        let encoded_ls_id = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &ls.id,
        );
        // NAN-6208 P1-3: Two-step TOCTOU-safe Phase 1b execution — synthesize & 5-Gate-verify
        // with `promote: false`, then re-read PostgreSQL `log_sources` RIGHT BEFORE promote so
        // an operator flipping Manual mode, pausing, or saving custom VRL during the up-to-180s
        // synthesis window aborts cleanly without ever mutating `forged_parsers` or `log_sources`!
        let mut synth_req = ParsersForgeSynthRequest {
            samples: samples.clone(),
            source_hint: Some(route_key.clone()),
            fingerprint: None,
            promote: false,
            provider: provider_override.map(str::to_owned),
            max_rounds: Some(3),
            log_source_id: Some(encoded_ls_id.clone()),
            backparse_recent: false,
            backparse_all_historical: false,
            merge_mode: crate::handlers::parsers_forge::ForgeMergeMode::Auto,
        };
        let melod_selection = if stored.use_ai_provider {
            let sel = resolve_forge_selection(state).await;
            if sel.via_melod { Some(sel) } else { None }
        } else {
            None
        };
        if melod_selection.is_none() {
            synth_req.provider = Some("offline".to_string());
        }

        *attempts_done += 1;
        let synth_outcome = tokio::time::timeout(
            attempt_timeout,
            forge_synth_inner_with_stores_and_backparse_guarded(
                &auth,
                synth_req,
                base_urls,
                melod_selection,
                token,
                Some(store),
                Some(log_source_store),
                None,
                Some(ExpectedForgeRowState::MustNotExist),
            ),
        )
        .await;

        let synth_promoted_outcome = match synth_outcome {
            Ok(Ok((StatusCode::OK, axum::Json(synth_payload))))
                if synth_payload
                    .pointer("/verification/passed")
                    .and_then(Value::as_bool)
                    == Some(true)
                    && synth_payload
                        .get("rejection_reason")
                        .is_none_or(Value::is_null)
                    && synth_payload
                        .get("parser_yaml")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty()) =>
            {
                // Fresh TOCTOU check immediately before promoting! Also capture the fresh live VRL
                // so the generated-VRL non-regression check compares against the exact live VRL
                // rather than the pre-synthesis snapshot (`Fable R1 P2-7`).
                let fresh_live_vrl_for_gate: Option<String> =
                    match state.log_source_service.get(ls.id).await {
                        Ok(fresh) => {
                            let mut fresh_ever_deployed = ever_deployed_source_ids.clone();
                            if fresh.lifecycle_status != "draft" && !fresh.enabled {
                                match state.log_source_service.has_ever_been_deployed(fresh.id).await
                                {
                                    Ok(false) => {}
                                    _ => {
                                        fresh_ever_deployed.insert(fresh.id);
                                    }
                                }
                            }
                            let fresh_active = state
                                .log_source_service
                                .get_active_version(ls.id)
                                .await
                                .ok()
                                .flatten();
                            let eligible = matches!(
                                classify_phase1b_candidate_with_version_and_history(
                                    &fresh,
                                    &route_key,
                                    existing_forged_status,
                                    has_builtin,
                                    typed_ocsf_24h,
                                    unclassified_24h,
                                    has_unmatched_catalog_samples,
                                    fresh_active.as_ref().map(|v| v.version_number),
                                    fresh_active.as_ref().map(|v| v.change_reason.as_str()),
                                    &fresh_ever_deployed,
                                ),
                                Phase1bEligibility::Eligible(_)
                            );
                            eligible.then(|| {
                                fresh_active
                                    .map(|v| v.parser_vrl)
                                    .unwrap_or(fresh.parser_vrl)
                            })
                        }
                        Err(_) => None,
                    };
                let Some(fresh_live_vrl) = fresh_live_vrl_for_gate else {
                    if let Ok(mut t) = tracker.lock() {
                        t.release_lease(&cooldown_key);
                    }
                    finish_pg_heal_lease(
                        &state.pool,
                        deployment_tenant,
                        &cooldown_key,
                        &lease_claim_token,
                        "aborted_stale",
                    )
                    .await;
                    tracing::info!(
                        tenant_id = %deployment_tenant,
                        log_source_id = %ls.id,
                        log_source_name = %ls.name,
                        "nano/etch Phase 1b aborted promote: source switched to Manual mode, paused, or edited mid-synthesis"
                    );
                    continue;
                };
                let candidate_yaml = synth_payload
                    .get("parser_yaml")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                // NAN-6222 (3C): Strict non-regression gate before adopting a degraded
                // generated-library VRL: candidate must strictly beat the fresh live VRL's non-Base
                // parse rate across the combined parsed+unparsed 24h sample batch.
                if is_degraded_generated_adoption {
                    let eval_batch = if raw_samples.len() >= samples.len() {
                        &raw_samples
                    } else {
                        &samples
                    };
                    let (live, candidate, on) =
                        (fresh_live_vrl.clone(), candidate_yaml.clone(), eval_batch.clone());
                    let beats_live = run_blocking(move || {
                        candidate_beats_live_vrl_non_base_rate(&live, &candidate, &on)
                    })
                    .await
                    .unwrap_or_else(|| Err("the non-regression check did not finish".to_string()));
                    if let Err(reason) = beats_live {
                        let attempt_now = Utc::now().timestamp();
                        report.attempted_failed += 1;
                        let backoff_entry = tracker
                            .lock()
                            .map(|mut t| {
                                t.release_lease(&cooldown_key);
                                t.record_failed_with_prior(
                                    cooldown_key.clone(),
                                    prior_pg_failures,
                                    attempt_now,
                                )
                            })
                            .unwrap_or_else(|_| {
                                FailureBackoffEntry::next_from_failure(
                                    prior_pg_failures,
                                    attempt_now,
                                )
                            });
                        finish_pg_heal_lease(
                            &state.pool,
                            deployment_tenant,
                            &cooldown_key,
                            &lease_claim_token,
                            "rejected",
                        )
                        .await;
                        persist_pg_backoff_failure(
                            &state.pool,
                            deployment_tenant,
                            &cooldown_key,
                            backoff_entry,
                            Some(&sample_hash),
                            &reason,
                        )
                        .await;
                        tracing::info!(
                            tenant_id = %deployment_tenant,
                            log_source_id = %ls.id,
                            log_source_name = %ls.name,
                            reason = %reason,
                            "nano/etch Phase 1b rejected generated-VRL adoption candidate (non-regression guard kept live VRL)"
                        );
                        continue;
                    }
                }
                let synth_fp = synth_payload
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let promote_req = ParsersForgePromoteRequest {
                    yaml: candidate_yaml,
                    source_hint: Some(route_key.clone()),
                    fingerprint: synth_fp,
                    change_reason: Some(format!(
                        "auto-heal Phase 1b auto-finish ({eligibility_reason})"
                    )),
                    samples: samples.clone(),
                    min_entity_coverage: None,
                    log_source_id: Some(encoded_ls_id),
                    allow_raw_vrl: false,
                    backparse_recent: true,
                    backparse_all_historical: false,
                };
                let guard = ForgePromoteGuardOptions {
                    expected_state: Some(ExpectedForgeRowState::MustNotExist),
                    is_builtin_override: false,
                    is_repair: false,
                    extra_fingerprints: Vec::new(),
                    parser_name_override: None,
                };
                let promote_timeout = deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .max(Duration::from_secs(15));
                tokio::time::timeout(
                    promote_timeout,
                    forge_promote_inner_with_stores_and_backparse_guarded(
                        &auth,
                        promote_req,
                        base_urls,
                        token,
                        Some(store),
                        Some(log_source_store),
                        Some(&state.backparse_jobs),
                        guard,
                    ),
                )
                .await
            }
            other => other,
        };

        let attempt_now_secs = Utc::now().timestamp();
        match synth_promoted_outcome {
            Ok(Ok((StatusCode::OK, axum::Json(payload))))
                if payload.get("promoted").and_then(Value::as_bool) == Some(true)
                    || payload.get("persisted").and_then(Value::as_bool) == Some(true) =>
            {
                report.auto_finished += 1;
                let pname = payload
                    .get("parser_name")
                    .and_then(Value::as_str)
                    .unwrap_or(&route_key)
                    .to_string();
                let rev = payload.get("revision").and_then(Value::as_i64).unwrap_or(1);
                let cleared_sessions = clear_superseded_add_feed_sessions(
                    &state.pool,
                    ls.id,
                    &[ls.name.clone(), route_key.clone()],
                )
                .await;
                let action_msg = format!(
                    "Auto-finished log source {} with parser {} (rev {}, reason: {})",
                    ls.name, pname, rev, eligibility_reason
                );
                report.last_action = Some(action_msg);
                if let Ok(mut t) = tracker.lock() {
                    t.release_lease(&cooldown_key);
                    t.record_promoted(cooldown_key.clone(), attempt_now_secs);
                }
                finish_pg_heal_lease(
                    &state.pool,
                    deployment_tenant,
                    &cooldown_key,
                    &lease_claim_token,
                    "succeeded",
                )
                .await;
                clear_pg_backoff(&state.pool, deployment_tenant, &cooldown_key).await;
                crate::handlers::pipeline_sync::reconcile_pg_nanostore_pipelines_best_effort(
                    &state.pool,
                    &state.log_source_service,
                    "auto_heal_phase1b_promote",
                )
                .await;

                // Update local & shared tenant parser cache so Phase 2 skips this source.
                tenant_index.record_active_promotion(&route_key, &pname, Some(ls.id));
                if let Some(cached) = pg_parsers_cache.get_mut(deployment_tenant) {
                    cached.record_active_promotion(&route_key, &pname, Some(ls.id));
                }

                state.emit_audit(
                    AuditEvent::builder(AuditSource::ParserRepo, PARSER_FORGE_PROMOTED)
                        .resource("log_source", Some(ls.id), Some(ls.name.clone()))
                        .details(json!({
                            "auto_heal": true,
                            "phase": "phase_1b_auto_finish",
                            "reason": eligibility_reason,
                            "tenant_id": deployment_tenant,
                            "parser_name": pname,
                            "source_hint": route_key,
                            "log_source_id": ls.id,
                            "revision": rev,
                            "cleared_wizard_sessions": cleared_sessions,
                            "use_ai_provider": stored.use_ai_provider,
                        }))
                        .build(),
                );
                let health_repo = nanosiem_core::health::HealthRepository::new(state.pool.clone());
                if let Err(err) = health_repo
                    .notify_admins_for_tenant(
                        deployment_tenant,
                        &nanosiem_core::health::repository::HealthNotification {
                            notification_type: nanosiem_core::models::NotificationType::System,
                            title: format!("Log source `{}` auto-finished by Etch", ls.name),
                            message: Some(format!(
                                "Etch synthesized, verified, and published parser `{pname}` (rev {rev}) for log source `{}` ({eligibility_reason}).",
                                ls.name
                            )),
                            link: Some(crate::handlers::parsers_forge::forge_revisions_link(
                                &pname,
                                Some(rev),
                            )),
                            metadata: json!({
                                "kind": "etch_phase1b_auto_finished",
                                "tenant_id": deployment_tenant,
                                "log_source_id": ls.id,
                                "parser_name": pname,
                                "source_hint": route_key,
                                "revision": rev,
                                "reason": eligibility_reason,
                                "cleared_wizard_sessions": cleared_sessions,
                            }),
                        },
                    )
                    .await
                {
                    tracing::warn!(
                        tenant_id = %deployment_tenant,
                        log_source_id = %ls.id,
                        parser_name = %pname,
                        error = %err,
                        "failed notifying admins for etch Phase 1b auto-finished log source"
                    );
                }
                tracing::info!(
                    tenant_id = %deployment_tenant,
                    log_source_id = %ls.id,
                    log_source_name = %ls.name,
                    parser_name = %pname,
                    revision = rev,
                    reason = eligibility_reason,
                    cleared_wizard_sessions = cleared_sessions,
                    "nano/etch Phase 1b auto-finished log source and promoted verified parser"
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
                let reason = extract_forge_rejection_reason(status, &payload);
                finish_pg_heal_lease(
                    &state.pool,
                    deployment_tenant,
                    &cooldown_key,
                    &lease_claim_token,
                    "rejected",
                )
                .await;
                persist_pg_backoff_failure(
                    &state.pool,
                    deployment_tenant,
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
                        "Auto-finish deferred for {} ({reason}; failure #{}, backoff {}s)",
                        ls.name, backoff_entry.consecutive_failures, backoff_secs
                    ));
                }
                tracing::info!(
                    tenant_id = %deployment_tenant,
                    log_source_id = %ls.id,
                    log_source_name = %ls.name,
                    status = %status,
                    reason = %reason,
                    consecutive_failures = backoff_entry.consecutive_failures,
                    backoff_secs,
                    "nano/etch Phase 1b auto-finish did not promote (5-Gate guard held)"
                );
            }
            Ok(Err(ApiError::Conflict(conflict_msg))) => {
                // NAN-6208 P1-5: Apply bounded cooldown/backoff on `MustNotExist` conflict so a
                // colliding parser alias can never retry every 60s and exhaust `max_heals_per_day`.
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
                finish_pg_heal_lease(
                    &state.pool,
                    deployment_tenant,
                    &cooldown_key,
                    &lease_claim_token,
                    "failed",
                )
                .await;
                persist_pg_backoff_failure(
                    &state.pool,
                    deployment_tenant,
                    &cooldown_key,
                    backoff_entry,
                    Some(&sample_hash),
                    &conflict_msg,
                )
                .await;
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-finish aborted (conflict backoff) for {}: {}",
                        ls.name, conflict_msg
                    ));
                }
                tracing::info!(
                    tenant_id = %deployment_tenant,
                    log_source_id = %ls.id,
                    reason = %conflict_msg,
                    "nano/etch Phase 1b backed off synthesis after MustNotExist conflict"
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
                    deployment_tenant,
                    &cooldown_key,
                    &lease_claim_token,
                    "failed",
                )
                .await;
                persist_pg_backoff_failure(
                    &state.pool,
                    deployment_tenant,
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
                        "Auto-finish failed for {} (failure #{}, backoff {}s)",
                        ls.name, backoff_entry.consecutive_failures, backoff_secs
                    ));
                }
                tracing::warn!(
                    tenant_id = %deployment_tenant,
                    log_source_id = %ls.id,
                    log_source_name = %ls.name,
                    error = %err,
                    consecutive_failures = backoff_entry.consecutive_failures,
                    backoff_secs,
                    "nano/etch Phase 1b auto-finish synthesis failed; backing off"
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
                    deployment_tenant,
                    &cooldown_key,
                    &lease_claim_token,
                    "timed_out",
                )
                .await;
                persist_pg_backoff_failure(
                    &state.pool,
                    deployment_tenant,
                    &cooldown_key,
                    backoff_entry,
                    Some(&sample_hash),
                    &reason,
                )
                .await;
                if report.last_action.is_none() {
                    report.last_action = Some(format!(
                        "Auto-finish timed out for {} ({reason})",
                        ls.name
                    ));
                }
                tracing::warn!(
                    tenant_id = %deployment_tenant,
                    log_source_id = %ls.id,
                    log_source_name = %ls.name,
                    timeout_secs = attempt_timeout.as_secs(),
                    "nano/etch Phase 1b auto-finish timed out within cycle deadline (attempt remains accounted)"
                );
                break;
            }
        }
    }
}

async fn load_cached_tenant_parsers<'a>(
    store: &dyn ForgeRegistryStore,
    cache: &'a mut HashMap<String, TenantForgedParserIndex>,
    tenant_id: &str,
) -> Result<&'a TenantForgedParserIndex, ApiError> {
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
        cache.insert(
            tenant_id.to_string(),
            TenantForgedParserIndex::from_summaries(list),
        );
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

        let mut cache: HashMap<String, TenantForgedParserIndex> = HashMap::new();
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

        let first_work_secs = ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS - 90;
        let used_clone = Arc::clone(&daily_used);
        let tracker_clone = Arc::clone(&tracker);
        let cycle_fut = async move {
            let targets = [("drift:default:p1", first_work_secs), ("drift:default:p2", 120u64)];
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

                // Verify Attempt 1 gets MAX_AUTO_HEAL_ATTEMPT_SECS and Attempt 2 gets 90s
                // (aligned with ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS outer deadline)!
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

        // Run under the exact outer lifecycle timeout (which cancels Attempt 2 mid-flight!).
        let outer_res = tokio::time::timeout(
            Duration::from_secs(ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS),
            cycle_fut,
        )
        .await;
        assert!(
            outer_res.is_err(),
            "outer cycle deadline must cancel the cycle mid-attempt-2"
        );

        // Both Attempt 1 AND cancelled Attempt 2 remain accounted in the daily cap!
        assert_eq!(
            daily_used.load(Ordering::Acquire),
            2,
            "P2-06: outer cycle cancellation must NEVER lose pre-dispatch daily attempt accounting"
        );
        assert_eq!(daily_cap - daily_used.load(Ordering::Acquire), 3);

        // Attempt 1's lease was released on completion; Attempt 2's lease is strictly bounded
        // (`<= base_epoch + ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS`) so it expires immediately after
        // the deadline without wedging!
        let deadline_i64 = ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS as i64;
        {
            let t = tracker.lock().unwrap();
            assert!(!t.is_lease_active("drift:default:p1", base_epoch + first_work_secs as i64));
            let p2_exp = t
                .lease_expires_at("drift:default:p2")
                .expect("cancelled attempt 2 lease recorded");
            assert_eq!(p2_exp, base_epoch + deadline_i64);
            assert!(t.is_lease_active("drift:default:p2", base_epoch + deadline_i64 - 1));
            assert!(!t.is_lease_active("drift:default:p2", base_epoch + deadline_i64));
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

        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("heal").await else {
            return;
        };
        let pg_url = test_db.url.clone();
        let pool = sqlx::PgPool::connect(&pg_url).await.expect("connect test Postgres");
        nanosiem_core::db::run_postgres_migrations(&pool).await.expect("apply open migrations");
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
        ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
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
        ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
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

    // =========================================================================
    // NAN-6208: Zero-touch autonomous Etch auto-heal (4/4) tests
    // =========================================================================

    fn nan_6208_make_log_source(
        name: &str,
        route_key: &str,
        lifecycle_status: &str,
        deployed: bool,
        enabled: bool,
        auto_heal_enabled: bool,
        parser_vrl: &str,
    ) -> LogSource {
        let now = Utc::now();
        LogSource {
            id: Uuid::now_v7(),
            name: name.to_string(),
            description: None,
            namespace: "default".to_string(),
            timezone: "UTC".to_string(),
            source_type: "routed".to_string(),
            dispatch_source_config_id: None,
            dispatch_source_config_type: None,
            parser_vrl: parser_vrl.to_string(),
            output_fields: None,
            extension_vrl: None,
            extension_enabled: false,
            category: None,
            vendor: None,
            product: None,
            icon: None,
            color: None,
            match_field: None,
            match_pattern: None,
            match_values: Some(vec![route_key.to_string()]),
            validated: deployed,
            validation_error: None,
            deployed,
            deployed_at: deployed.then_some(now),
            first_deployed_at: deployed.then_some(now),
            enabled,
            auto_heal_enabled,
            lifecycle_status: lifecycle_status.to_string(),
            stale_alert_enabled: false,
            stale_threshold_minutes: 60,
            sampling_ratio: None,
            sampling_exclude_condition: None,
            kind: "log".to_string(),
            enrich_kind: None,
            enrich_source: None,
            target_table: None,
            normalize_vrl: None,
            source_parser_repository_id: None,
            source_parser_path: None,
            source_parser_linked: false,
            created_at: now,
            updated_at: now,
            pipeline_updated_at: None,
        }
    }

    struct MemForgeStore {
        rows: std::sync::Mutex<HashMap<(String, String), ForgedParserRecord>>,
    }

    impl MemForgeStore {
        fn new() -> Self {
            Self {
                rows: std::sync::Mutex::new(HashMap::new()),
            }
        }
        fn insert(&self, rec: ForgedParserRecord) {
            self.rows
                .lock()
                .expect("lock")
                .insert((rec.tenant_id.clone(), rec.name.clone()), rec);
        }
    }

    #[async_trait::async_trait]
    impl ForgeRegistryStore for MemForgeStore {
        async fn upsert_parser_revision(
            &self,
            input: crate::handlers::parsers_forge::UpsertForgedParserInput<'_>,
        ) -> Result<ForgedParserRecord, ApiError> {
            let mut guard = self.rows.lock().expect("lock");
            let key = (input.tenant_id.to_string(), input.name.to_string());
            let prior = guard.get(&key);
            if let Some(ref exp) = input.expected_state {
                match exp {
                    ExpectedForgeRowState::MustNotExist => {
                        if prior.is_some() {
                            return Err(ApiError::Conflict("row already exists".into()));
                        }
                    }
                    ExpectedForgeRowState::MustMatch {
                        expected_revision,
                        expected_status,
                        expected_yaml_sha256,
                    } => {
                        let Some(cur) = prior else {
                            return Err(ApiError::Conflict("row vanished".into()));
                        };
                        if cur.current_revision != *expected_revision
                            || cur.status != *expected_status
                            || yaml_sha256_hex(&cur.yaml_body) != *expected_yaml_sha256
                        {
                            return Err(ApiError::Conflict("concurrent edit".into()));
                        }
                    }
                    ExpectedForgeRowState::RollbackFromRevision { .. } => {}
                }
            }
            let rev = prior.map_or(1, |r| r.current_revision + 1);
            let now = Utc::now();
            let rec = ForgedParserRecord {
                tenant_id: input.tenant_id.to_string(),
                name: input.name.to_string(),
                current_revision: rev,
                status: "active".to_string(),
                yaml_body: input.yaml_body.to_string(),
                ir_json: input.ir_json.cloned(),
                fingerprint: input.fingerprint.map(str::to_owned),
                fingerprints: input.fingerprints.to_vec(),
                source_hint: input.source_hint.map(str::to_owned),
                log_source_id: input.log_source_id,
                is_builtin_override: input.is_builtin_override,
                allow_raw_vrl: input.allow_raw_vrl,
                updated_by: input.actor.map(str::to_owned),
                created_at: prior.map_or(now, |r| r.created_at),
                updated_at: now,
            };
            guard.insert(key, rec.clone());
            Ok(rec)
        }
        async fn list_parsers(
            &self,
            tenant_id: &str,
        ) -> Result<Vec<crate::handlers::parsers_forge::PersistedForgedParserSummary>, ApiError>
        {
            let guard = self.rows.lock().expect("lock");
            Ok(guard
                .values()
                .filter(|r| r.tenant_id == tenant_id)
                .map(|r| crate::handlers::parsers_forge::PersistedForgedParserSummary {
                    name: r.name.clone(),
                    parser_name: r.name.clone(),
                    tenant_id: r.tenant_id.clone(),
                    current_revision: r.current_revision,
                    status: r.status.clone(),
                    fingerprint: r.fingerprint.clone(),
                    source_hint: r.source_hint.clone(),
                    log_source_id: r.log_source_id.map(|id| {
                        nanosiem_core::typeid::encode(
                            nanosiem_core::typeid::log_source::PREFIX,
                            &id,
                        )
                    }),
                    has_ir: Some(r.ir_json.is_some()),
                    updated_by: r.updated_by.clone(),
                    created_at: r.created_at,
                    updated_at: r.updated_at,
                })
                .collect())
        }
        async fn list_all_parsers(&self) -> Result<Vec<ForgedParserRecord>, ApiError> {
            Ok(self.rows.lock().expect("lock").values().cloned().collect())
        }
        async fn get_parser(
            &self,
            tenant_id: &str,
            name: &str,
        ) -> Result<Option<ForgedParserRecord>, ApiError> {
            Ok(self
                .rows
                .lock()
                .expect("lock")
                .get(&(tenant_id.to_string(), name.to_string()))
                .cloned())
        }
        async fn list_revisions(
            &self,
            _: &str,
            _: &str,
        ) -> Result<Vec<crate::handlers::parsers_forge::ForgedParserRevisionItem>, ApiError>
        {
            Ok(Vec::new())
        }
        async fn get_revision(
            &self,
            _: &str,
            _: &str,
            _: i32,
        ) -> Result<Option<crate::handlers::parsers_forge::ForgedParserRevisionItem>, ApiError>
        {
            Ok(None)
        }
        async fn set_status(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: Option<&str>,
        ) -> Result<Option<ForgedParserRecord>, ApiError> {
            Ok(None)
        }
        async fn delete_parser(
            &self,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: &str,
        ) -> Result<Option<crate::handlers::parsers_forge::DeletedForgedParserRecord>, ApiError>
        {
            Ok(None)
        }
        async fn revert_uncommitted_promotion(
            &self,
            _: &str,
            _: &str,
            _: i32,
            _: Option<&str>,
            _: Option<&ForgedParserRecord>,
        ) -> Result<(), ApiError> {
            Ok(())
        }
    }

    struct MemLogSourceStore {
        rows: std::sync::Mutex<HashMap<Uuid, LogSource>>,
        ever_deployed_ids: std::sync::Mutex<HashSet<Uuid>>,
        attested_samples: std::sync::Mutex<HashMap<Uuid, Vec<String>>>,
        modes: std::sync::Mutex<HashMap<Uuid, &'static str>>,
    }

    impl MemLogSourceStore {
        fn new(initial: Vec<LogSource>) -> Self {
            let map = initial.into_iter().map(|ls| (ls.id, ls)).collect();
            Self {
                rows: std::sync::Mutex::new(map),
                ever_deployed_ids: std::sync::Mutex::new(HashSet::new()),
                attested_samples: std::sync::Mutex::new(HashMap::new()),
                modes: std::sync::Mutex::new(HashMap::new()),
            }
        }
        fn mark_historically_deployed(&self, id: Uuid) {
            self.ever_deployed_ids.lock().expect("lock").insert(id);
        }
    }

    #[async_trait::async_trait]
    impl crate::handlers::parsers_forge::ForgeLogSourceStore for MemLogSourceStore {
        async fn find_by_id(&self, id: Uuid) -> Result<Option<LogSource>, String> {
            Ok(self.rows.lock().expect("lock").get(&id).cloned())
        }
        async fn list_all(&self) -> Result<Vec<LogSource>, String> {
            Ok(self.rows.lock().expect("lock").values().cloned().collect())
        }
        async fn has_ever_been_deployed(&self, id: Uuid) -> Result<bool, String> {
            let ls = self
                .rows
                .lock()
                .expect("lock")
                .get(&id)
                .cloned()
                .ok_or_else(|| "not found".to_string())?;
            let in_history = self.ever_deployed_ids.lock().expect("lock").contains(&id);
            Ok(ls.deployed
                || ls.deployed_at.is_some()
                || ls.first_deployed_at.is_some()
                || in_history)
        }
        async fn list_ever_deployed_source_ids(&self) -> Result<HashSet<Uuid>, String> {
            let mut ids = self.ever_deployed_ids.lock().expect("lock").clone();
            for ls in self.rows.lock().expect("lock").values() {
                if ls.deployed || ls.deployed_at.is_some() || ls.first_deployed_at.is_some() {
                    ids.insert(ls.id);
                }
            }
            Ok(ids)
        }
        async fn activate_forged(
            &self,
            id: Uuid,
            parser_vrl: Option<&str>,
        ) -> Result<LogSource, String> {
            self.activate_forged_with_actor_and_samples_and_route_key(id, parser_vrl, None, &[], None)
                .await
        }
        async fn activate_forged_with_actor_and_samples(
            &self,
            id: Uuid,
            parser_vrl: Option<&str>,
            created_by: Option<Uuid>,
            validated_samples: &[String],
        ) -> Result<LogSource, String> {
            self.activate_forged_with_actor_and_samples_and_route_key(
                id,
                parser_vrl,
                created_by,
                validated_samples,
                None,
            )
            .await
        }
        async fn activate_forged_with_actor_and_samples_and_route_key(
            &self,
            id: Uuid,
            parser_vrl: Option<&str>,
            _created_by: Option<Uuid>,
            validated_samples: &[String],
            backfill_route_key: Option<&str>,
        ) -> Result<LogSource, String> {
            let in_history = self.ever_deployed_ids.lock().expect("lock").contains(&id);
            let activated = {
                let mut guard = self.rows.lock().expect("lock");
                let ls = guard.get_mut(&id).ok_or_else(|| "not found".to_string())?;
                if !ls.is_never_deployed_unfinished()
                    || (ls.lifecycle_status != "draft" && in_history)
                {
                    return Err(format!(
                        "log source `{id}` is not a draft or never-deployed unfinished source"
                    ));
                }
                let now = Utc::now();
                ls.lifecycle_status = "active".to_string();
                ls.deployed = true;
                ls.enabled = true;
                ls.deployed_at = Some(now);
                ls.first_deployed_at = ls.first_deployed_at.or(Some(now));
                ls.validated = true;
                ls.validation_error = None;
                if let Some(vrl) = parser_vrl.filter(|s| !s.trim().is_empty()) {
                    ls.parser_vrl = vrl.to_string();
                }
                if ls.source_type == "routed"
                    && ls.match_values.as_deref().is_none_or(|v| v.is_empty())
                {
                    if let Some(rk) = backfill_route_key.map(str::trim).filter(|s| !s.is_empty()) {
                        ls.match_values = Some(vec![rk.to_string()]);
                    }
                }
                ls.clone()
            };
            self.attested_samples
                .lock()
                .expect("lock")
                .insert(id, validated_samples.to_vec());
            self.modes.lock().expect("lock").insert(id, "draft_activate");
            Ok(activated)
        }
        async fn publish_forged_active_with_actor_and_samples(
            &self,
            id: Uuid,
            parser_vrl: Option<&str>,
            _created_by: Option<Uuid>,
            validated_samples: &[String],
        ) -> Result<LogSource, String> {
            let mut guard = self.rows.lock().expect("lock");
            let ls = guard.get_mut(&id).ok_or_else(|| "not found".to_string())?;
            if ls.lifecycle_status != "active" || !ls.enabled {
                return Err("not active+enabled".to_string());
            }
            ls.deployed = true;
            ls.validated = true;
            ls.validation_error = None;
            if let Some(vrl) = parser_vrl.filter(|s| !s.trim().is_empty()) {
                ls.parser_vrl = vrl.to_string();
            }
            let out = ls.clone();
            drop(guard);
            self.attested_samples
                .lock()
                .expect("lock")
                .insert(id, validated_samples.to_vec());
            self.modes.lock().expect("lock").insert(id, "active_publish");
            Ok(out)
        }
    }

    async fn spawn_mock_ingest_node(
        samples_payload: Option<Value>,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use axum::{routing::{get, post}, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let promote_hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&promote_hits);
        let sample_body = samples_payload.unwrap_or_else(|| {
            json!({
                "source_type": "unknown",
                "mode": "all",
                "samples": [],
                "total_shapes_seen": 0,
                "unmatched_shapes_seen": 0
            })
        });
        let app = Router::new()
            .route(
                "/internal/parsers/forge/promote",
                post(move || {
                    let hits_c = Arc::clone(&hits_c);
                    async move {
                        hits_c.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "promoted": true })))
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/samples",
                get(move || {
                    let body = sample_body.clone();
                    async move { (StatusCode::OK, Json(body)) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), promote_hits)
    }

    #[tokio::test]
    async fn nan_6208_phase1b_auto_finishes_unpublished_passthrough_and_draft_sources_and_stamps_attestation()
    {
        use std::sync::atomic::Ordering;

        // 1. Classify all Phase 1b incomplete states (gcp_logging unpublished, ops_cf_workers
        //    passthrough `. = .`, ops_platform_audit 0%-parsed, github_webhook draft).
        let gcp_unpublished = nan_6208_make_log_source(
            "GCP Logging",
            "gcp_logging",
            "active",
            false,
            true,
            true,
            "",
        );
        assert_eq!(
            classify_phase1b_candidate(&gcp_unpublished, "gcp_logging", None, false, 0, 5, false),
            Phase1bEligibility::Eligible("unpublished_source")
        );

        let cf_passthrough = nan_6208_make_log_source(
            "Cloudflare Workers",
            "ops_cf_workers",
            "active",
            true,
            true,
            true,
            "# passthrough\n. = .\n",
        );
        assert_eq!(
            classify_phase1b_candidate(&cf_passthrough, "ops_cf_workers", None, false, 0, 0, true),
            Phase1bEligibility::Eligible("passthrough_vrl")
        );

        let audit_zero_pct = nan_6208_make_log_source(
            "Ops Platform Audit",
            "ops_platform_audit",
            "active",
            true,
            true,
            true,
            ". = .",
        );
        assert_eq!(
            classify_phase1b_candidate(
                &audit_zero_pct,
                "ops_platform_audit",
                None,
                false,
                0,
                2,
                false
            ),
            Phase1bEligibility::Eligible("zero_pct_parsed")
        );

        let gh_draft = nan_6208_make_log_source(
            "github_webhook",
            "github_webhook",
            "draft",
            false,
            false,
            true,
            "",
        );
        assert_eq!(
            classify_phase1b_candidate(&gh_draft, "github_webhook", None, false, 0, 1, false),
            Phase1bEligibility::Eligible("draft_source")
        );

        // 2. Low-volume trigger policy: >= 3 immediate; 1..=2 after >= 5m settle (or settle=0).
        let now_ms = 1_780_000_000_000i64;
        assert!(!low_volume_ready_to_forge(0, Some(now_ms - 600_000), now_ms, 300));
        assert!(low_volume_ready_to_forge(3, None, now_ms, 300));
        assert!(!low_volume_ready_to_forge(1, Some(now_ms - 120_000), now_ms, 300));
        assert!(low_volume_ready_to_forge(1, Some(now_ms - 300_000), now_ms, 300));
        assert!(low_volume_ready_to_forge(2, Some(now_ms - 305_000), now_ms, 300));
        assert!(low_volume_ready_to_forge(1, None, now_ms, 0));

        // 3. End-to-end Phase 1b synth+promote against mock ingest node, registry store, and
        //    log_source store for BOTH a 1-sample draft (`github_webhook`) AND a 1-sample active
        //    passthrough source (`ops_platform_audit`).
        let (ingest_url, promote_hits) = spawn_mock_ingest_node(None).await;
        let forge_store = MemForgeStore::new();
        let ls_store = MemLogSourceStore::new(vec![gh_draft.clone(), audit_zero_pct.clone()]);
        let auth = system_auto_heal_auth("default");

        let gh_sample = r#"{"timestamp":"2026-12-26T18:00:00Z","action":"repository.created","actor":"octocat","repo":"acme/siem","src_ip":"198.51.100.14","status":"success"}"#;
        let gh_encoded = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &gh_draft.id,
        );
        let (st1, axum::Json(p1)) = forge_synth_inner_with_stores_and_backparse_guarded(
            &auth,
            ParsersForgeSynthRequest {
                samples: vec![gh_sample.to_string()],
                source_hint: Some("github_webhook".to_string()),
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(3),
                log_source_id: Some(gh_encoded),
                backparse_recent: false,
                backparse_all_historical: false,
                merge_mode: crate::handlers::parsers_forge::ForgeMergeMode::Auto,
            },
            &[ingest_url.clone()],
            None,
            None,
            Some(&forge_store),
            Some(&ls_store),
            None,
            Some(ExpectedForgeRowState::MustNotExist),
        )
        .await
        .expect("draft github_webhook Phase 1b synth should succeed");
        assert_eq!(st1, StatusCode::OK, "payload={p1}");
        assert_eq!(p1.get("promoted").and_then(Value::as_bool), Some(true));

        let gh_after = ls_store.rows.lock().expect("lock").get(&gh_draft.id).cloned().expect("gh");
        assert_eq!(gh_after.lifecycle_status, "active");
        assert!(gh_after.deployed);
        assert!(gh_after.enabled);
        assert!(!is_blank_or_passthrough_vrl(&gh_after.parser_vrl));
        assert_eq!(
            ls_store.modes.lock().expect("lock").get(&gh_draft.id).copied(),
            Some("draft_activate")
        );
        assert!(
            !ls_store
                .attested_samples
                .lock()
                .expect("lock")
                .get(&gh_draft.id)
                .map_or(true, Vec::is_empty),
            "OCSF attestation samples must be stamped for draft auto-finish"
        );

        let audit_sample = r#"{"timestamp":"2026-12-26T18:05:00Z","event_type":"policy.updated","user":"admin@acme.io","client_ip":"203.0.113.42","outcome":"success","resource":"firewall-prod"}"#;
        let audit_encoded = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &audit_zero_pct.id,
        );
        let (st2, axum::Json(p2)) = forge_synth_inner_with_stores_and_backparse_guarded(
            &auth,
            ParsersForgeSynthRequest {
                samples: vec![audit_sample.to_string()],
                source_hint: Some("ops_platform_audit".to_string()),
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(3),
                log_source_id: Some(audit_encoded),
                backparse_recent: false,
                backparse_all_historical: false,
                merge_mode: crate::handlers::parsers_forge::ForgeMergeMode::Auto,
            },
            &[ingest_url],
            None,
            None,
            Some(&forge_store),
            Some(&ls_store),
            None,
            Some(ExpectedForgeRowState::MustNotExist),
        )
        .await
        .expect("active passthrough ops_platform_audit Phase 1b synth should succeed");
        assert_eq!(st2, StatusCode::OK, "payload={p2}");
        assert_eq!(p2.get("promoted").and_then(Value::as_bool), Some(true));

        let audit_after = ls_store
            .rows
            .lock()
            .expect("lock")
            .get(&audit_zero_pct.id)
            .cloned()
            .expect("audit");
        assert_eq!(audit_after.lifecycle_status, "active");
        assert!(audit_after.deployed);
        assert!(!is_blank_or_passthrough_vrl(&audit_after.parser_vrl));
        assert_eq!(
            ls_store.modes.lock().expect("lock").get(&audit_zero_pct.id).copied(),
            Some("active_publish"),
            "active passthrough source must promote via active_publish with LOG_SOURCES_EDIT+DEPLOY"
        );
        assert!(
            !ls_store
                .attested_samples
                .lock()
                .expect("lock")
                .get(&audit_zero_pct.id)
                .map_or(true, Vec::is_empty),
            "OCSF attestation samples must be stamped for active passthrough auto-finish"
        );
        assert_eq!(
            promote_hits.load(Ordering::SeqCst),
            2,
            "both Phase 1b promotions must hot-reload nano-spool"
        );
        // Both forged parsers must carry declarative IR so future rare shapes can evolve them.
        let persisted = forge_store.list_all_parsers().await.expect("list");
        assert_eq!(persisted.len(), 2);
        assert!(persisted.iter().all(|r| r.ir_json.is_some()));
    }

    #[test]
    fn nan_6208_strict_non_override_guards_manual_mode_disabled_forged_and_custom_vrl() {
        let manual_src = nan_6208_make_log_source(
            "Manual Feed",
            "manual_feed",
            "draft",
            false,
            false,
            false,
            "",
        );
        assert_eq!(
            classify_phase1b_candidate(&manual_src, "manual_feed", None, false, 0, 10, false),
            Phase1bEligibility::Skip("manual_mode_opt_out")
        );
        // Manual mode opts out across Phase 1 (by log_source_id or parser name) and Phase 2 (by route key).
        assert!(log_source_opts_out_of_auto_heal(
            &[manual_src.clone()],
            Some(manual_src.id),
            &["unrelated"],
        ));
        assert!(log_source_opts_out_of_auto_heal(
            &[manual_src.clone()],
            None,
            &["manual_feed", "manual_feed_ocsf"],
        ));

        // Operator-disabled forged_parsers row MUST NEVER be touched, even if another alias is active.
        let auto_src = nan_6208_make_log_source(
            "Custom App",
            "custom_app",
            "draft",
            false,
            false,
            true,
            "",
        );
        let auto_src_encoded = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &auto_src.id,
        );
        let now = Utc::now();
        let tenant_index = TenantForgedParserIndex::from_summaries(vec![
            crate::handlers::parsers_forge::PersistedForgedParserSummary {
                name: "other_alias_ocsf".to_string(),
                parser_name: "other_alias_ocsf".to_string(),
                tenant_id: "default".to_string(),
                current_revision: 1,
                status: "active".to_string(),
                fingerprint: None,
                source_hint: None,
                log_source_id: Some(auto_src_encoded),
                has_ir: Some(true),
                updated_by: None,
                created_at: now,
                updated_at: now,
            },
            crate::handlers::parsers_forge::PersistedForgedParserSummary {
                name: "custom_app_ocsf".to_string(),
                parser_name: "custom_app_ocsf".to_string(),
                tenant_id: "default".to_string(),
                current_revision: 1,
                status: "disabled".to_string(),
                fingerprint: None,
                source_hint: Some("custom_app".to_string()),
                log_source_id: None,
                has_ir: Some(true),
                updated_by: None,
                created_at: now,
                updated_at: now,
            },
        ]);
        let resolved =
            resolve_existing_forged_status_for_log_source(&auto_src, "custom_app", &tenant_index);
        assert_eq!(resolved, Some("disabled"));
        assert_eq!(
            classify_phase1b_candidate(&auto_src, "custom_app", resolved, false, 0, 10, false),
            Phase1bEligibility::Skip("operator_disabled_forged_parser")
        );

        // Active custom hand-written IR-less VRL MUST NEVER be overwritten.
        let handwritten = nan_6208_make_log_source(
            "Handcrafted VPN",
            "handcrafted_vpn",
            "active",
            true,
            true,
            true,
            ".class_uid = 3002\n.actor.user.name = .username\n",
        );
        assert!(!is_blank_or_passthrough_vrl(&handwritten.parser_vrl));
        assert_eq!(
            classify_phase1b_candidate(&handwritten, "handcrafted_vpn", None, false, 0, 50, false),
            Phase1bEligibility::Skip("custom_handwritten_vrl")
        );

        // Operator-paused active source MUST NEVER be re-enabled or forged.
        let paused = nan_6208_make_log_source(
            "Paused Source",
            "paused_src",
            "active",
            true,
            false,
            true,
            ". = .",
        );
        assert_eq!(
            classify_phase1b_candidate(&paused, "paused_src", None, false, 0, 50, false),
            Phase1bEligibility::Skip("operator_paused_source")
        );
        assert!(log_source_opts_out_of_auto_heal(
            &[paused],
            None,
            &["paused_src"],
        ));

        // Already-parsed native OCSF source (`signals`) MUST NEVER be forged over.
        let signals_src = nan_6208_make_log_source(
            "signals",
            "signals",
            "active",
            true,
            true,
            true,
            ". = .",
        );
        assert_eq!(
            classify_phase1b_candidate(&signals_src, "signals", None, false, 24, 0, false),
            Phase1bEligibility::Skip("already_parsed_ocsf")
        );
    }

    #[tokio::test]
    async fn nan_6208_phase1_rare_unseen_shape_triggers_additive_evolution_preserving_prior_branches()
    {
        // 1. Overall fallback ratio < 1% (1 unseen event out of 5000 healthy events) does NOT
        //    trigger the 15% ratio policy, yet SourceShapeCatalog reports unmatched_shapes_seen=1!
        let healthy_snap = ParserDriftSnapshot {
            parser_name: "acme_audit_ocsf".to_string(),
            tenant_scope: Some("default".to_string()),
            auto_forged: true,
            total_events: 5000,
            base_event_fallbacks: 1,
            unmapped_key_spike_events: 0,
            fallback_ratio: 0.0002,
            unmapped_spike_ratio: 0.0,
            baseline_initialized: true,
            baseline_unmapped_keys: vec![],
            novel_unmapped_keys: vec![],
            unmapped_key_spike_samples: vec![],
            fallback_samples: vec![],
            last_observed_ms: Some(1_780_000_000_000),
            window_1h_events: 5000,
            window_1h_fallbacks: 1,
            window_1h_spikes: 0,
            window_24h_events: 5000,
            window_24h_fallbacks: 1,
            window_24h_spikes: 0,
            warmup_events_seen: 100,
            warmup_target: 100,
        };
        assert_eq!(
            evaluate_drift_snapshot(&healthy_snap, &DriftPolicy::default()),
            DriftTriggerReason::None
        );

        let shape_a = r#"{"timestamp":"2026-12-26T17:00:00Z","event_type":"user.login","user":"alice","src_ip":"198.51.100.10","status":"success"}"#;
        let shape_b_rare = r#"{"timestamp":"2026-12-26T17:59:00Z","kind":"dns_query","qname":"evil.example.com","qtype":"A","client_ip":"203.0.113.99","rcode":"NOERROR"}"#;

        let (ingest_url, _) = spawn_mock_ingest_node(Some(json!({
            "source_type": "acme_audit",
            "mode": "unmatched",
            "samples": [shape_b_rare],
            "total_shapes_seen": 2,
            "unmatched_shapes_seen": 1
        })))
        .await;

        let catalog = collect_node_catalog_samples(
            &[ingest_url.clone()],
            "default",
            "acme_audit_ocsf",
            SampleMode::Unmatched,
            64,
            None,
        )
        .await;
        assert!(
            should_trigger_rare_unseen_shape(catalog.as_ref()),
            "unmatched_shapes_seen=1 with exemplar must trigger rare unseen-shape additive evolution"
        );
        assert!(!should_trigger_rare_unseen_shape(Some(&ForgeLiveSamplesResponse {
            source_type: "acme_audit".to_string(),
            mode: "unmatched".to_string(),
            source: "live_catalog".to_string(),
            total_shapes_seen: 2,
            unmatched_shapes_seen: 0,
            samples: vec![],
            shapes: vec![],
        })));

        // 2. Synthesize v1 from shape_a (getting embedded declarative `ir_json`), store in
        //    MemForgeStore, then run Phase 1 rare-shape repair with ONLY shape_b_rare and verify
        //    `NAN-6206` additive evolution preserves shape_a's prior IR branch(es)!
        let engine = ocsf_forge::ForgeEngine::offline(ocsf_forge::ForgeConfig::default());
        let v1_outcome = engine
            .forge(&[shape_a.to_string()], Some("acme_audit"))
            .await
            .expect("v1 offline synth");
        assert!(
            v1_outcome.verification.passed,
            "v1 must pass 5 gates"
        );
        let v1_parsed = ocsf_forge::cegis::parse_parser_yaml(&v1_outcome.parser_yaml)
            .expect("parse v1 yaml");
        let v1_ir = v1_parsed.ir.clone().expect("v1 must carry declarative IR");
        let v1_ir_json = serde_json::to_value(&v1_ir).expect("serialize v1 ir");

        let forge_store = MemForgeStore::new();
        let v1_record = ForgedParserRecord {
            tenant_id: "default".to_string(),
            name: v1_parsed.name.clone(),
            current_revision: 1,
            status: "active".to_string(),
            yaml_body: v1_outcome.parser_yaml.clone(),
            ir_json: Some(v1_ir_json),
            fingerprint: None,
            fingerprints: vec![],
            source_hint: Some("acme_audit".to_string()),
            log_source_id: None,
            is_builtin_override: false,
            allow_raw_vrl: false,
            updated_by: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        forge_store.insert(v1_record.clone());

        let auth = system_auto_heal_auth("default");
        let (status, axum::Json(repair_payload)) =
            crate::handlers::parsers_forge::forge_repair_inner_with_store_guarded(
            &auth,
            ParsersForgeRepairRequest {
                existing_yaml: None,
                parser_name: Some(v1_record.name.clone()),
                drifted_samples: vec![shape_b_rare.to_string()],
                fingerprint: None,
                promote: false,
                provider: Some("offline".to_string()),
                max_rounds: Some(3),
                allow_global_builtin_override: false,
            },
            &[ingest_url],
            None,
            None,
            &[],
            &[],
            Some(&forge_store),
            Some(ExpectedForgeRowState::MustMatch {
                expected_revision: 1,
                expected_status: "active".to_string(),
                expected_yaml_sha256: yaml_sha256_hex(&v1_record.yaml_body),
            }),
        )
        .await
        .expect("rare unseen-shape additive repair should succeed");

        assert_eq!(status, StatusCode::OK, "repair_payload={repair_payload}");
        assert_eq!(
            repair_payload.get("promotion_allowed").and_then(Value::as_bool),
            Some(true),
            "additive evolution must pass all 5 gates & non-regression: {repair_payload}"
        );
        let repaired_yaml = repair_payload
            .get("repaired_yaml")
            .and_then(Value::as_str)
            .expect("repaired_yaml present");
        let v2_parsed = ocsf_forge::cegis::parse_parser_yaml(repaired_yaml)
            .expect("parse v2 repaired yaml");
        let v2_ir = v2_parsed
            .ir
            .expect("repaired parser must preserve & embed declarative IR");
        assert!(
            v2_ir.router.branches.len() >= v1_ir.router.branches.len(),
            "additive evolution must preserve all prior IR branches (v1={}, v2={})",
            v1_ir.router.branches.len(),
            v2_ir.router.branches.len()
        );
        // Verify BOTH the original shape_a AND the rare unseen shape_b_rare parse cleanly on v2!
        let compiled_v2 = ocsf_forge::verifier::compile_vrl_safe(&v2_parsed.parser_vrl)
            .expect("compile v2 VRL");
        let out_a = ocsf_forge::verifier::execute_vrl_on_sample(&compiled_v2, shape_a)
            .expect("v2 must still parse prior shape_a");
        let out_b =
            ocsf_forge::verifier::execute_vrl_on_sample(&compiled_v2, shape_b_rare)
                .expect("v2 must parse rare unseen shape_b_rare");
        assert!(
            out_a.get("class_uid").and_then(Value::as_i64).unwrap_or(0) > 0,
            "prior shape_a must keep non-zero OCSF class_uid: {out_a}"
        );
        assert!(
            out_b.get("class_uid").and_then(Value::as_i64).unwrap_or(0) > 0,
            "rare shape_b_rare must produce non-zero OCSF class_uid: {out_b}"
        );
    }

    #[test]
    fn nan_6208_phase2b_unassigned_auto_register_signals_validation_and_dos_caps() {
        let now = Utc::now();
        let now_ms = now.timestamp_millis();

        // 1. Strict anti-DoS / injection slug allowlist (`^[a-z0-9][a-z0-9_-]{1,62}$`).
        assert!(is_valid_auto_register_slug("signals"));
        assert!(is_valid_auto_register_slug("github_webhook"));
        assert!(is_valid_auto_register_slug("ops-cf-workers-01"));

        let long_slug = "a".repeat(64);
        for bad in [
            "",
            "a",
            long_slug.as_str(),
            "UPPERCASE",
            "-leading_dash",
            "_leading_under",
            "../etc/passwd",
            "foo;DROP TABLE log_sources",
            "<script>alert(1)</script>",
            "has space",
            "has\ttab",
            "has\nnewline",
            "unknown",
            "audit",
            "findings",
            "otlp",
            "otlp_logs",
            "nanocutovercanary99",
        ] {
            assert!(
                !is_valid_auto_register_slug(bad),
                "invalid/reserved/hostile slug {bad:?} must be rejected"
            );
        }

        // 2. Native OCSF detection (`signals`) vs unparsed streams.
        assert!(is_unassigned_route_key_already_parsed_ocsf("signals", 24, 0, None));
        assert!(is_unassigned_route_key_already_parsed_ocsf("signals", 0, 0, None));
        assert!(!is_unassigned_route_key_already_parsed_ocsf("signals", 0, 5, None));
        assert!(!is_unassigned_route_key_already_parsed_ocsf("github_webhook", 0, 5, None));
        assert!(is_unassigned_route_key_already_parsed_ocsf("custom_ocsf_feed", 10, 0, None));

        // 3. DoS flood cap: 50 spoofed unassigned route keys -> strictly capped at
        //    MAX_AUTO_REGISTER_PER_CYCLE (5) per cycle, and settles low-volume 1-event keys.
        let mut flood: Vec<UnassignedSource> = vec![
            UnassignedSource {
                route_key: "signals".to_string(),
                events_24h: 24,
                first_seen: Some(now - chrono::Duration::minutes(10)),
                last_seen: Some(now),
                convertible: true,
            },
            UnassignedSource {
                route_key: "fresh_1_event".to_string(),
                events_24h: 1,
                first_seen: Some(now - chrono::Duration::seconds(30)),
                last_seen: Some(now),
                convertible: true,
            },
            UnassignedSource {
                route_key: "aged_1_event".to_string(),
                events_24h: 1,
                first_seen: Some(now - chrono::Duration::minutes(10)),
                last_seen: Some(now),
                convertible: true,
            },
            UnassignedSource {
                route_key: "../bad_path".to_string(),
                events_24h: 999,
                first_seen: Some(now - chrono::Duration::hours(1)),
                last_seen: Some(now),
                convertible: true,
            },
        ];
        for i in 0..50 {
            flood.push(UnassignedSource {
                route_key: format!("spoofed_feed_{i:02}"),
                events_24h: 10,
                first_seen: Some(now - chrono::Duration::minutes(20)),
                last_seen: Some(now),
                convertible: true,
            });
        }
        let picked = select_auto_register_candidates(
            &flood,
            0,
            now_ms,
            300,
            MAX_AUTO_REGISTER_PER_CYCLE,
            MAX_AUTO_REGISTERED_PER_TENANT,
        );
        assert_eq!(picked.len(), MAX_AUTO_REGISTER_PER_CYCLE);
        let picked_keys: Vec<&str> = picked.iter().map(|c| c.route_key.as_str()).collect();
        assert_eq!(picked_keys[0], "signals");
        assert_eq!(picked_keys[1], "aged_1_event");
        assert!(!picked_keys.contains(&"fresh_1_event"));
        assert!(!picked_keys.contains(&"../bad_path"));

        // 4. Tenant-wide cap (MAX_AUTO_REGISTERED_PER_TENANT = 100): when 98 already exist,
        //    only 2 more can be registered; when 100 exist, 0 are registered!
        let mut existing_sources: Vec<LogSource> = (0..98)
            .map(|i| {
                let mut ls = nan_6208_make_log_source(
                    &format!("auto_{i}"),
                    &format!("auto_{i}"),
                    "active",
                    true,
                    true,
                    true,
                    ".class_uid = 6003",
                );
                ls.description = Some(format!(
                    "{AUTO_REGISTERED_DESCRIPTION_MARKER} route key `auto_{i}`."
                ));
                ls
            })
            .collect();
        assert_eq!(count_auto_registered_sources(&existing_sources), 98);
        let capped_2 = select_auto_register_candidates(
            &flood,
            count_auto_registered_sources(&existing_sources),
            now_ms,
            300,
            MAX_AUTO_REGISTER_PER_CYCLE,
            MAX_AUTO_REGISTERED_PER_TENANT,
        );
        assert_eq!(capped_2.len(), 2);

        for i in 98..100 {
            let mut ls = nan_6208_make_log_source(
                &format!("auto_{i}"),
                &format!("auto_{i}"),
                "active",
                true,
                true,
                true,
                ".class_uid = 6003",
            );
            ls.description = Some(format!(
                "{AUTO_REGISTERED_DESCRIPTION_MARKER} route key `auto_{i}`."
            ));
            existing_sources.push(ls);
        }
        let capped_0 = select_auto_register_candidates(
            &flood,
            count_auto_registered_sources(&existing_sources),
            now_ms,
            300,
            MAX_AUTO_REGISTER_PER_CYCLE,
            MAX_AUTO_REGISTERED_PER_TENANT,
        );
        assert!(capped_0.is_empty());

        // 5. Strict tenant isolation: tenant_a auth never round-trips as tenant_b.
        let auth_a = system_auto_heal_auth("tenant_a");
        let auth_b = system_auto_heal_auth("tenant_b");
        assert_eq!(try_derive_tenant_id(&auth_a).ok().as_deref(), Some("tenant_a"));
        assert_eq!(try_derive_tenant_id(&auth_b).ok().as_deref(), Some("tenant_b"));
        assert_ne!(
            try_derive_tenant_id(&auth_a).ok(),
            try_derive_tenant_id(&auth_b).ok()
        );
    }

    #[test]
    fn nan_6208_migration_449_is_expand_only_and_lock_bounded() {
        let sql = include_str!("../../../migrations/postgres/449_log_sources_auto_heal_enabled.sql");
        let normalized = sql.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            normalized.contains("SET LOCAL lock_timeout = '5s';"),
            "migration 449 must bound lock wait: {sql}"
        );
        assert!(
            normalized.contains(
                "ALTER TABLE log_sources ADD COLUMN IF NOT EXISTS auto_heal_enabled BOOLEAN NOT NULL DEFAULT TRUE;"
            ),
            "migration 449 must add auto_heal_enabled with safe default: {sql}"
        );
        let upper = normalized.to_ascii_uppercase();
        assert!(!upper.contains("DROP COLUMN"), "must be expand-only: {sql}");
        assert!(!upper.contains("RENAME "), "must be expand-only: {sql}");
    }

    #[tokio::test]
    async fn nan_6208_r1_p1_2_rare_shape_prefilter_and_noop_guard_prevent_hourly_churn() {
        let shape_a = r#"{"timestamp":"2026-12-26T17:00:00Z","event_type":"user.login","user":"alice","src_ip":"198.51.100.10","status":"success"}"#;
        let shape_b_rare = r#"{"timestamp":"2026-12-26T17:59:00Z","kind":"dns_query","qname":"evil.example.com","qtype":"A","client_ip":"203.0.113.99","rcode":"NOERROR"}"#;

        // Synthesize v1 on shape_a, then evolve additively to v2 on shape_b_rare.
        let engine = ocsf_forge::ForgeEngine::offline(ocsf_forge::ForgeConfig::default());
        let v1_outcome = engine
            .forge(&[shape_a.to_string()], Some("acme_audit"))
            .await
            .expect("v1 offline synth");
        assert!(v1_outcome.verification.passed);
        let v1_parsed =
            ocsf_forge::cegis::parse_parser_yaml(&v1_outcome.parser_yaml).expect("parse v1");
        let v1_ir = v1_parsed.ir.clone().expect("v1 IR");

        let v2_outcome = engine
            .repair_on_drift_with_prior_ir(
                &v1_outcome.parser_yaml,
                &[shape_b_rare.to_string()],
                Some(&v1_ir),
            )
            .await
            .expect("v2 additive evolution");
        assert!(v2_outcome.artifact.verification.passed);

        // 1. Live VRL pre-filter: BEFORE v2 promotes, shape_a is already parsed cleanly by v1
        //    so pre-filtering [shape_a] yields 0 unparsed exemplars (0 budget burned!).
        let already_parsed_on_v1 = filter_unparsed_rare_shape_exemplars(
            &v1_outcome.parser_yaml,
            vec![shape_a.to_string()],
        );
        assert!(
            already_parsed_on_v1.is_empty(),
            "already-parsed exemplar must be filtered out before reserving daily budget"
        );

        // 2. AFTER v2 promotes, BOTH shape_a and shape_b_rare parse cleanly on v2 -> running a
        //    second Phase 1 cycle on those exact exemplars filters them to empty (0 no-op promotions!).
        let remaining_on_v2 = filter_unparsed_rare_shape_exemplars(
            &v2_outcome.artifact.parser_yaml,
            vec![shape_a.to_string(), shape_b_rare.to_string()],
        );
        assert!(
            remaining_on_v2.is_empty(),
            "second Phase 1 cycle on already-healed exemplars must find 0 unparsed exemplars"
        );

        // 3. No-op revision guard: identical parser YAML (or comment-only diff) returns false;
        //    genuine additive evolution v1 -> v2 returns true.
        assert!(
            !candidate_has_effective_change(
                Some(&v2_outcome.artifact.parser_yaml),
                &v2_outcome.artifact.parser_yaml,
            ),
            "identical YAML must be rejected as a no-op"
        );
        assert!(
            candidate_has_effective_change(
                Some(&v1_outcome.parser_yaml),
                &v2_outcome.artifact.parser_yaml,
            ),
            "genuine additive evolution v1 -> v2 must report an effective change"
        );
    }

    #[tokio::test]
    async fn nan_6208_r1_p1_3_dot_slug_manual_optout_toctou_abort_and_irless_vrl_protection() {
        // 1. Dot-slug `acme.vpn` in Manual mode MUST opt out canonical parser `acme_vpn_ocsf`
        //    and `source_hint = "acme.vpn"` across BOTH Phase 1 and Phase 2!
        let mut dot_manual = nan_6208_make_log_source(
            "Acme VPN",
            "acme.vpn",
            "active",
            true,
            true,
            false,
            ". = .",
        );
        dot_manual.match_values = Some(vec!["acme.vpn".to_string()]);
        assert!(
            log_source_opts_out_of_auto_heal(
                std::slice::from_ref(&dot_manual),
                None,
                &["acme_vpn_ocsf"],
            ),
            "Manual mode on dot-slug `acme.vpn` must opt out `acme_vpn_ocsf`"
        );
        assert!(
            log_source_opts_out_of_auto_heal(
                std::slice::from_ref(&dot_manual),
                None,
                &["acme_vpn"],
            ),
            "Manual mode on dot-slug `acme.vpn` must opt out `acme_vpn`"
        );

        // 2. Mid-cycle Manual flip TOCTOU abort: starts auto_heal_enabled = true, then operator
        //    flips auto_heal_enabled = false during synthesis -> pre-promote verify MUST return false!
        let mut live_src = nan_6208_make_log_source(
            "Acme VPN",
            "acme.vpn",
            "active",
            true,
            true,
            true,
            ". = .",
        );
        live_src.match_values = Some(vec!["acme.vpn".to_string()]);
        let ls_store = MemLogSourceStore::new(vec![live_src.clone()]);
        assert!(
            verify_log_source_still_auto_heal_allowed(
                &ls_store,
                Some(live_src.id),
                &["acme_vpn_ocsf", "acme.vpn"],
            )
            .await,
            "auto-heal must be allowed while auto_heal_enabled == true"
        );
        // Simulate operator flipping Manual mode mid-cycle while synthesis is running.
        ls_store
            .rows
            .lock()
            .expect("lock")
            .get_mut(&live_src.id)
            .expect("row")
            .auto_heal_enabled = false;
        assert!(
            !verify_log_source_still_auto_heal_allowed(
                &ls_store,
                Some(live_src.id),
                &["acme_vpn_ocsf", "acme.vpn"],
            )
            .await,
            "mid-cycle Manual flip must abort promotion via fresh DB check (with id)"
        );
        assert!(
            !verify_log_source_still_auto_heal_allowed(
                &ls_store,
                None,
                &["acme_vpn_ocsf"],
            )
            .await,
            "mid-cycle Manual flip must abort promotion even when matched only by dot-slug parser name"
        );

        // 3. Phase 1 AI-drift MUST skip custom hand-written IR-less VRL (`ir_json: None` OR
        //    `allow_raw_vrl: true`), while allowing forged IR parsers (`ir_json: Some(...)`).
        let now = Utc::now();
        let base_yaml = "name: custom_vpn_ocsf\nparser_vrl: |\n  .class_uid = 3002\n";
        let irless_row = ForgedParserRecord {
            tenant_id: "default".to_string(),
            name: "custom_vpn_ocsf".to_string(),
            current_revision: 1,
            status: "active".to_string(),
            yaml_body: base_yaml.to_string(),
            ir_json: None,
            fingerprint: None,
            fingerprints: vec![],
            source_hint: Some("custom.vpn".to_string()),
            log_source_id: None,
            is_builtin_override: false,
            allow_raw_vrl: false,
            updated_by: None,
            created_at: now,
            updated_at: now,
        };
        assert!(
            forged_parser_is_handwritten_ir_less(&irless_row),
            "IR-less forged_parsers row must be protected from Phase 1 drift repair"
        );

        let raw_vrl_row = ForgedParserRecord {
            allow_raw_vrl: true,
            ir_json: Some(json!({"schema_version": 1})),
            ..irless_row.clone()
        };
        assert!(
            forged_parser_is_handwritten_ir_less(&raw_vrl_row),
            "allow_raw_vrl == true row must be protected from Phase 1 drift repair"
        );

        let engine = ocsf_forge::ForgeEngine::offline(ocsf_forge::ForgeConfig::default());
        let forged_ok = engine
            .forge(
                &[r#"{"timestamp":"2026-12-26T17:00:00Z","event_type":"login","user":"bob","src_ip":"198.51.100.5"}"#.to_string()],
                Some("forged_ok"),
            )
            .await
            .expect("forge ok");
        let forged_parsed =
            ocsf_forge::cegis::parse_parser_yaml(&forged_ok.parser_yaml).expect("parse");
        let forged_ir_row = ForgedParserRecord {
            yaml_body: forged_ok.parser_yaml,
            ir_json: Some(serde_json::to_value(forged_parsed.ir.expect("ir")).expect("json")),
            allow_raw_vrl: false,
            ..irless_row
        };
        assert!(
            !forged_parser_is_handwritten_ir_less(&forged_ir_row),
            "forged parser with embedded declarative IR remains eligible for Phase 1 drift repair"
        );

        // 4. Phase 2 quarantine MUST skip sources whose log_sources row has custom hand-written VRL.
        let mut custom_vrl_ls = nan_6208_make_log_source(
            "Custom Dot VPN",
            "acme.vpn",
            "active",
            true,
            true,
            true,
            ".class_uid = 3002\n.actor.user.name = .username\n",
        );
        custom_vrl_ls.match_values = Some(vec!["acme.vpn".to_string()]);
        assert!(
            log_source_has_custom_handwritten_vrl(
                std::slice::from_ref(&custom_vrl_ls),
                None,
                &["acme_vpn_ocsf"],
            ),
            "Phase 2 quarantine must protect active custom hand-written VRL even across dot-slugs"
        );
        let passthrough_ls = nan_6208_make_log_source(
            "Passthrough",
            "acme.pass",
            "active",
            true,
            true,
            true,
            ". = .",
        );
        assert!(
            !log_source_has_custom_handwritten_vrl(&[passthrough_ls], None, &["acme_pass"]),
            "passthrough `. = .` source is NOT custom hand-written VRL"
        );
    }

    #[test]
    fn nan_6208_r1_p1_4_signals_and_already_ocsf_passthrough_never_clobbered_by_phase1b() {
        // 1. `signals` / `signal` MUST ALWAYS be skipped by Phase 1b — even on ClickHouse / quiet
        //    24h windows (`typed_ocsf_24h == 0 && unclassified_24h == 0`) or tier-limit drafts!
        for (route_key, lifecycle, deployed, has_unmatched) in [
            ("signals", "active", true, false),
            ("signals", "active", true, true),
            ("signals", "draft", false, true),
            ("signal", "active", false, false),
        ] {
            let src = nan_6208_make_log_source(
                route_key,
                route_key,
                lifecycle,
                deployed,
                true,
                true,
                ". = .",
            );
            assert_eq!(
                classify_phase1b_candidate(&src, route_key, None, false, 0, 0, has_unmatched),
                Phase1bEligibility::Skip("already_parsed_ocsf"),
                "native OCSF route {route_key} ({lifecycle}, deployed={deployed}) must never be forged by Phase 1b"
            );
        }

        // 2. Deployed active `. = .` passthrough source with 0 unclassified events AND no unmatched
        //    catalog exemplars MUST be skipped (do not clobber already-OCSF feeds!).
        let deployed_ocsf_passthrough = nan_6208_make_log_source(
            "Custom OCSF Producer",
            "custom_ocsf_producer",
            "active",
            true,
            true,
            true,
            ". = .",
        );
        assert_eq!(
            classify_phase1b_candidate(
                &deployed_ocsf_passthrough,
                "custom_ocsf_producer",
                None,
                false,
                0,
                0,
                false,
            ),
            Phase1bEligibility::Skip("already_parsed_ocsf"),
            "deployed active passthrough with 0 unclassified and no unmatched catalog samples must be skipped"
        );

        // 3. Once genuinely unparsed traffic is observed (via unclassified_24h > 0 OR
        //    SourceShapeCatalog unmatched exemplars), the passthrough source becomes eligible.
        assert_eq!(
            classify_phase1b_candidate(
                &deployed_ocsf_passthrough,
                "custom_ocsf_producer",
                None,
                false,
                0,
                0,
                true,
            ),
            Phase1bEligibility::Eligible("passthrough_vrl")
        );
        assert_eq!(
            classify_phase1b_candidate(
                &deployed_ocsf_passthrough,
                "custom_ocsf_producer",
                None,
                false,
                10,
                3,
                false,
            ),
            Phase1bEligibility::Eligible("passthrough_vrl")
        );
    }

    #[test]
    fn nan_6208_r1_p1_5_dot_slug_alias_match_and_conflict_backoff() {
        let now = Utc::now();
        // 1. Existing forged parser `acme_vpn_ocsf` (with `source_hint: "acme.vpn"`, status disabled)
        //    must match a log source whose match_values/route_key use dot-slug `acme.vpn` or alias
        //    `vpn.corp`, and `"disabled"` must win over `"active"`.
        let mut dot_ls = nan_6208_make_log_source(
            "Acme Corp VPN",
            "acme.vpn",
            "draft",
            false,
            false,
            true,
            "",
        );
        dot_ls.match_values = Some(vec!["acme.vpn".to_string(), "vpn.corp".to_string()]);

        let index = TenantForgedParserIndex::from_summaries(vec![
            crate::handlers::parsers_forge::PersistedForgedParserSummary {
                name: "acme_vpn_ocsf".to_string(),
                parser_name: "acme_vpn_ocsf".to_string(),
                tenant_id: "default".to_string(),
                current_revision: 1,
                status: "disabled".to_string(),
                fingerprint: None,
                source_hint: Some("vpn.corp".to_string()),
                log_source_id: None,
                has_ir: Some(true),
                updated_by: None,
                created_at: now,
                updated_at: now,
            },
        ]);
        assert_eq!(
            resolve_existing_forged_status_for_log_source(&dot_ls, "acme.vpn", &index),
            Some("disabled"),
            "dot-slug route key must match canonical `_ocsf` forged parser row"
        );
        assert_eq!(
            resolve_existing_forged_status_for_log_source(&dot_ls, "unrelated_key", &index),
            Some("disabled"),
            "match_values alias `vpn.corp` must match `forged_parsers.source_hint`"
        );

        // 2. Bounded Conflict backoff: recording a Conflict failure immediately puts the
        //    colliding key into cooldown so Phase 1b/Phase 2 cannot retry every 60s.
        let mut tracker = EtchAutoHealTracker::new();
        let t0 = 1_780_000_000i64;
        let key = "phase1b:default:acme.vpn".to_string();
        assert!(tracker.try_acquire_lease(key.clone(), t0, 180));
        tracker.release_lease(&key);
        let entry = tracker.record_failed_with_prior(key.clone(), 0, t0);
        assert_eq!(entry.consecutive_failures, 1);
        assert!(
            entry.next_retry_after_secs > t0 + 60,
            "conflict backoff must exceed the 60s cycle tick (next_retry_after_secs={})",
            entry.next_retry_after_secs
        );
        assert!(
            tracker.is_in_cooldown(&key, t0 + 60),
            "colliding key must remain in cooldown on the next 60s tick"
        );
    }

    #[test]
    fn nan_6208_r1_p2_2_select_auto_heal_samples_enforces_byte_caps() {
        let small_valid = r#"{"event":"ok","user":"alice"}"#.to_string();
        let oversized_line = "x".repeat(nano_spool::ingest::MAX_FORGE_SAMPLE_BYTES + 1024);

        // 1. Oversized (> 128 KiB) line is skipped without aborting valid samples.
        let picked = select_auto_heal_samples(&[oversized_line, small_valid.clone()]);
        assert_eq!(picked, vec![small_valid]);

        // 2. Cumulative byte budget (<= MAX_STRATIFIED_SAMPLE_TOTAL_BYTES = 1,800 KiB) caps
        //    total selected bytes even when individual lines are under 128 KiB.
        let medium_size = 100 * 1024; // 100 KiB each (< 128 KiB per-line cap)
        let many_medium: Vec<String> = (0..30)
            .map(|i| {
                let prefix = format!(r#"{{"id":{i},"pad":""#);
                let pad_len = medium_size - prefix.len() - 2;
                format!("{prefix}{}\"}}", "a".repeat(pad_len))
            })
            .collect();
        let capped = select_auto_heal_samples(&many_medium);
        let total_bytes: usize = capped.iter().map(String::len).sum();
        assert!(
            !capped.is_empty() && capped.len() < many_medium.len(),
            "30 x 100 KiB lines should be capped cleanly (got {} lines)",
            capped.len()
        );
        assert!(
            total_bytes <= nano_spool::ingest::MAX_STRATIFIED_SAMPLE_TOTAL_BYTES,
            "total_bytes ({total_bytes}) must not exceed MAX_STRATIFIED_SAMPLE_TOTAL_BYTES ({})",
            nano_spool::ingest::MAX_STRATIFIED_SAMPLE_TOTAL_BYTES
        );
    }

    #[test]
    fn nan6222_auto_heal_generated_vrl_adoption_unlinked_linking_and_backoff_reset() {
        ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
        // 1. Timeout budgets raised cleanly for oversized webhooks.
        assert_eq!(MAX_AUTO_HEAL_ATTEMPT_SECS, 360);
        assert_eq!(ETCH_AUTO_HEAL_CYCLE_DEADLINE_SECS, 420);
        assert_eq!(AUTO_HEAL_LEASE_TTL_SECS, 450);

        // 2. `is_etch_or_generated_vrl` recognizes generated-library & Etch headers while
        //    strictly protecting human-written custom VRL and `# nano-pipe-v2` visual plans.
        let residual_vrl = "# NAN source timezone. Generated by scripts/residual_spill.py\np = parse_json!(.message)\n.class_uid = 4002\n";
        let etch_vrl = "# Deterministically compiled by etch from OcsfParserIr: gcp_logging_ocsf\n. = parse_json!(.message)\n";
        let forge_vrl = "# Deterministically compiled by ocsf-forge from OcsfParserIr: ops_cf_workers_ocsf\n. = parse_json!(.message)\n";
        let placeholder_vrl = "# NAN-5898 placeholder\n.class_uid = 0\n";
        let custom_human_vrl = "# Corporate VPN custom parser written by secops\np = parse_json!(.message)\n.class_uid = 3002\n";
        let pipe_v2_vrl = "# nano-pipe-v2\n# {\"steps\":[]}\n. = parse_json!(.message)\n";

        assert!(is_etch_or_generated_vrl(residual_vrl));
        assert!(is_etch_or_generated_vrl(etch_vrl));
        assert!(is_etch_or_generated_vrl(forge_vrl));
        assert!(is_etch_or_generated_vrl(placeholder_vrl));
        assert!(is_etch_or_generated_vrl(". = ."));
        assert!(!is_etch_or_generated_vrl(custom_human_vrl));
        assert!(!is_etch_or_generated_vrl(pipe_v2_vrl));

        // 3. `ops_platform_api` (46% parsed, generated by scripts/residual_spill.py) -> Eligible("degraded_generated_vrl"),
        //    whereas healthy (92% parsed) generated VRL -> Skip("healthy_active_source"),
        //    and truly custom human VRL at 46% -> Skip("custom_handwritten_vrl")!
        let now = Utc::now();
        let make_active_ls = |name: &str, vrl: &str| {
            nan_6208_make_log_source(name, name, "active", true, true, true, vrl)
        };

        let ops_api = make_active_ls("ops_platform_api", residual_vrl);
        assert!(
            log_source_has_active_non_passthrough_vrl(
                std::slice::from_ref(&ops_api),
                None,
                &["ops_platform_api"],
            ),
            "Phase 2 quarantine must leave active generated-library VRL to Phase 1b non-regression adoption"
        );
        assert!(
            !log_source_has_custom_handwritten_vrl(
                std::slice::from_ref(&ops_api),
                None,
                &["ops_platform_api"],
            ),
            "generated-library VRL is NOT custom hand-written VRL"
        );
        assert_eq!(
            classify_phase1b_candidate(&ops_api, "ops_platform_api", None, false, 46, 54, false),
            Phase1bEligibility::Eligible("degraded_generated_vrl")
        );
        assert_eq!(
            classify_phase1b_candidate(&ops_api, "ops_platform_api", None, false, 92, 8, false),
            Phase1bEligibility::Skip("healthy_active_source")
        );
        let custom_src = make_active_ls("corp_vpn", custom_human_vrl);
        assert_eq!(
            classify_phase1b_candidate(&custom_src, "corp_vpn", None, false, 46, 54, false),
            Phase1bEligibility::Skip("custom_handwritten_vrl")
        );

        // 4. Strict non-regression gate (`candidate_beats_live_vrl_non_base_rate`):
        let live_partial_vrl = r#"
p, err = parse_json(string!(.message))
if err == null && p.kind == "http" {
    . = { "class_uid": 4002, "time": 1700000000000 }
} else {
    . = { "class_uid": 0, "time": 1700000000000 }
}
"#;
        let eval_samples = vec![
            r#"{"kind":"http","path":"/health"}"#.to_string(),
            r#"{"kind":"http","path":"/search"}"#.to_string(),
            r#"{"kind":"worker","job":"reindex"}"#.to_string(),
            r#"{"kind":"worker","job":"compact"}"#.to_string(),
        ];
        let better_yaml = "name: ops_platform_api_ocsf\nparser_vrl: |\n  p, err = parse_json(string!(.message))\n  if err == null && p.kind == \"http\" {\n    . = { \"class_uid\": 4002, \"time\": 1700000000000 }\n  } else if err == null && p.kind == \"worker\" {\n    . = { \"class_uid\": 6002, \"time\": 1700000000000 }\n  } else {\n    . = { \"class_uid\": 0, \"time\": 1700000000000 }\n  }\n";
        let regressed_yaml = "name: ops_platform_api_ocsf\nparser_vrl: |\n  p, err = parse_json(string!(.message))\n  if err == null && p.kind == \"worker\" {\n    . = { \"class_uid\": 6002, \"time\": 1700000000000 }\n  } else {\n    . = { \"class_uid\": 0, \"time\": 1700000000000 }\n  }\n";
        let improved = candidate_beats_live_vrl_non_base_rate(live_partial_vrl, better_yaml, &eval_samples)
            .expect("candidate mapping 4/4 must beat live 2/4");
        assert_eq!(improved, (2, 4, 4));
        assert!(
            candidate_beats_live_vrl_non_base_rate(live_partial_vrl, regressed_yaml, &eval_samples)
                .is_err(),
            "candidate that trades away already-parsed shapes (2/4 vs 2/4) must be rejected"
        );

        // 5. Phase 1 low-parse-rate threshold (< 80% with unclassified > 0) + `class_uid == 0`
        //    exemplar retention (even without `unmapped.parse_fallback`, like `ops_cf_workers`!).
        assert!(parse_rate_needs_upgrade(0, 10));
        assert!(parse_rate_needs_upgrade(14, 86));
        assert!(!parse_rate_needs_upgrade(85, 15));
        assert!(!parse_rate_needs_upgrade(0, 0));

        let class0_worker_yaml = "name: ops_cf_workers_ocsf\nparser_vrl: |\n  . = { \"class_uid\": 0, \"category_uid\": 0, \"time\": 1797913501129, \"message\": string!(.message) }\n";
        let worker_sample = r#"{"CPUTimeMs":16,"EventTimestampMs":1797913501129,"EventType":"scheduled","Outcome":"ok","ScriptName":"nano-dogfood-edge-relay","WallTimeMs":2643}"#.to_string();
        let kept = filter_unparsed_rare_shape_exemplars(class0_worker_yaml, vec![worker_sample.clone()]);
        assert_eq!(kept, vec![worker_sample.clone()], "class_uid=0 events without parse_fallback must still be kept for repair");

        // 6. Auto-linking unlinked `forged_parsers` (`gcp_logging_ocsf` with `log_source_id = None`).
        let gcp_ls = make_active_ls("gcp_logging", etch_vrl);
        let unlinked_rec = ForgedParserRecord {
            tenant_id: "default".to_string(),
            name: "gcp_logging_ocsf".to_string(),
            source_hint: Some("gcp_logging".to_string()),
            fingerprint: None,
            fingerprints: Vec::new(),
            log_source_id: None,
            status: "active".to_string(),
            current_revision: 1,
            yaml_body: String::new(),
            ir_json: None,
            is_builtin_override: false,
            allow_raw_vrl: false,
            updated_by: None,
            created_at: now,
            updated_at: now,
        };
        assert_eq!(
            find_unambiguous_log_source_link_for_forged_parser(
                &unlinked_rec,
                &[ops_api.clone(), gcp_ls.clone()],
                &HashSet::new(),
            ),
            Some(gcp_ls.id)
        );
        // Fable R1 P2-7: Auto-linker MUST skip disabled, Manual-mode, custom-VRL, and already-linked sources!
        assert_eq!(
            find_unambiguous_log_source_link_for_forged_parser(
                &unlinked_rec,
                &[gcp_ls.clone()],
                &HashSet::from([gcp_ls.id]),
            ),
            None,
            "already-linked LogSource must not be re-linked"
        );
        let mut gcp_disabled = gcp_ls.clone();
        gcp_disabled.enabled = false;
        assert_eq!(
            find_unambiguous_log_source_link_for_forged_parser(&unlinked_rec, &[gcp_disabled], &HashSet::new()),
            None,
            "disabled/paused LogSource must be skipped"
        );
        let mut gcp_manual = gcp_ls.clone();
        gcp_manual.auto_heal_enabled = false;
        assert_eq!(
            find_unambiguous_log_source_link_for_forged_parser(&unlinked_rec, &[gcp_manual], &HashSet::new()),
            None,
            "Manual-mode LogSource must be skipped"
        );
        let mut gcp_custom = gcp_ls.clone();
        gcp_custom.parser_vrl = custom_human_vrl.to_string();
        assert_eq!(
            find_unambiguous_log_source_link_for_forged_parser(&unlinked_rec, &[gcp_custom], &HashSet::new()),
            None,
            "custom human-written VRL LogSource must be skipped"
        );

        // 7. Fable R1 P2-7 + NAN-6226: Active `log_source_versions.(version_number, change_reason)`
        //    allows initial stock library deploys (`v1 + "publish"` on `scripts/residual_spill.py`
        //    such as `ops_platform_api`) while strictly protecting UI hand-edits (`v2+`, `"revert"`,
        //    unknown version `"publish"`, and ANY non-forged publish on Etch-compiled headers).
        assert!(!is_etch_or_generated_vrl_with_active_version(etch_vrl, Some(1), Some("publish")));
        assert!(!is_etch_or_generated_vrl_with_active_version(etch_vrl, Some(2), Some("publish")));
        assert!(!is_etch_or_generated_vrl_with_active_version(etch_vrl, Some(1), Some("revert")));
        assert!(is_etch_or_generated_vrl_with_active_version(etch_vrl, Some(1), Some(FORGED_VERSION_CHANGE_REASON)));
        assert!(
            is_etch_or_generated_vrl_with_active_version(residual_vrl, Some(1), Some("publish")),
            "initial stock library v1 publish (ops_platform_api) must be eligible for Phase 1b"
        );
        assert!(
            !is_etch_or_generated_vrl_with_active_version(residual_vrl, Some(2), Some("publish")),
            "v2+ UI publish over generated header must be protected as custom VRL"
        );
        assert!(
            !is_etch_or_generated_vrl_with_active_version(residual_vrl, None, Some("publish")),
            "unknown version number with publish must fail closed as custom VRL"
        );
        assert!(!is_etch_or_generated_vrl_with_active_version(residual_vrl, Some(1), Some("revert")));
        assert!(is_etch_or_generated_vrl_with_active_version(residual_vrl, Some(1), Some("deploy")));
        assert_eq!(
            classify_phase1b_candidate_with_version(
                &ops_api,
                "ops_platform_api",
                None,
                false,
                46,
                54,
                false,
                Some(1),
                Some("publish"),
            ),
            Phase1bEligibility::Eligible("degraded_generated_vrl"),
            "stock library v1 publish on degraded ops_platform_api must be eligible for Phase 1b"
        );
        assert_eq!(
            classify_phase1b_candidate_with_version(
                &ops_api,
                "ops_platform_api",
                None,
                false,
                46,
                54,
                false,
                Some(2),
                Some("publish"),
            ),
            Phase1bEligibility::Skip("custom_handwritten_vrl"),
            "UI-published v2 edit preserving generated header comment must be treated as custom VRL"
        );
        let mut ops_etch = make_active_ls("ops_etch", etch_vrl);
        ops_etch.auto_heal_enabled = true;
        assert_eq!(
            classify_phase1b_candidate_with_version(
                &ops_etch,
                "ops_etch",
                None,
                false,
                20,
                80,
                false,
                Some(1),
                Some("publish"),
            ),
            Phase1bEligibility::Skip("custom_handwritten_vrl"),
            "v1 publish on Etch header must stay protected as custom VRL"
        );

        // 8. Fable R1 P1-2: Lease TTL includes promote+apply+grace headroom above 360s attempt budget!
        let lease_360 = compute_heal_lease_ttl_secs(Duration::from_secs(MAX_AUTO_HEAL_ATTEMPT_SECS));
        assert!(
            lease_360 >= (MAX_AUTO_HEAL_ATTEMPT_SECS + etch_impact::MIN_PROMOTE_AND_APPLY_BUDGET_SECS + ETCH_AUTO_HEAL_CYCLE_GRACE_SECS) as i64,
            "360s attempt lease must include promote+grace headroom; got {lease_360}s"
        );
        assert!(lease_360 <= AUTO_HEAL_LEASE_TTL_SECS);
        assert_eq!(compute_heal_lease_ttl_secs(Duration::from_secs(400)), AUTO_HEAL_LEASE_TTL_SECS);

        // 9. Fable R1 P3-6: `candidate_has_effective_change_for_samples` blocks class_uid=0 -> class_uid=0 churn!
        let class0_v2_yaml = "name: ops_cf_workers_ocsf\nparser_vrl: |\n  . = { \"class_uid\": 0, \"category_uid\": 0, \"time\": 1797913501129, \"message\": \"reworded\" }\n";
        let class6002_yaml = "name: ops_cf_workers_ocsf\nparser_vrl: |\n  . = { \"class_uid\": 6002, \"category_uid\": 6, \"time\": 1797913501129, \"application\": { \"name\": \"worker\" } }\n";
        assert!(
            !candidate_has_effective_change_for_samples(
                Some(class0_worker_yaml),
                class0_v2_yaml,
                std::slice::from_ref(&worker_sample),
            ),
            "distinct class_uid=0 YAML that still parses 0 samples to non-Base must be rejected as churn"
        );
        assert!(
            candidate_has_effective_change_for_samples(
                Some(class0_worker_yaml),
                class6002_yaml,
                std::slice::from_ref(&worker_sample),
            ),
            "upgrade from class_uid=0 to concrete class_uid=6002 must be accepted"
        );

        // 10. Versioned `"v2:"` structural sample digest + graceful backoff reset on rc.7 upgrade,
        //     NEVER infinitely resetting `v2:` rows mentioning "180s" and NEVER bypassing active
        //     backoff/circuit-breaker on rotating quarantine rings (Fable R1 P2-4).
        let gh1 = r#"{"github_event":"workflow_run","action":"completed","created_at":"2026-12-26T10:00:00Z","repository":{"full_name":"nano/a"}}"#.to_string();
        let gh2 = r#"{"github_event":"workflow_run","action":"completed","created_at":"2026-12-26T11:00:00Z","repository":{"full_name":"nano/b"}}"#.to_string();
        let gh_new_shape = r#"{"github_event":"push","ref":"refs/heads/main","commits":[{"id":"abc"}]}"#.to_string();
        let h1 = samples_digest(&[gh1]);
        let h2 = samples_digest(&[gh2]);
        let h_new = samples_digest(&[gh_new_shape]);
        assert!(h1.starts_with("v2:"));
        assert_eq!(h1, h2, "volatile timestamp/value differences must keep identical v2 structural hash");
        assert_ne!(h1, h_new, "distinct structural shape must produce distinct v2 hash");
        // Legacy rc.7 raw-SHA256 hash (no `v2:` prefix) immediately resets backoff on upgrade!
        assert!(should_reset_backoff_on_upgrade(Some("a1b2c3d4e5f6"), Some("attempt exceeded remaining cycle budget (180s)")));
        assert!(should_reset_backoff_for_sample_or_upgrade(Some("a1b2c3d4e5f6"), None, &h1, true));
        // Fable R1 P2-4: `v2:` row with "180s" error MUST NOT reset backoff!
        assert!(
            !should_reset_backoff_on_upgrade(Some(&h1), Some("attempt timed out after 180s")),
            "v2: rows must never re-trigger legacy 180s upgrade reset"
        );
        // Fable R1 P2-4: Active backoff / open circuit breaker MUST NOT reset on rotating quarantine shape!
        assert!(
            !should_reset_backoff_for_sample_or_upgrade(Some(&h1), Some("5-gate rejected"), &h_new, true),
            "active backoff must NOT be bypassed by rotating sample shapes"
        );
        // After backoff expires (`backoff_active == false`), a genuine shape change starts fresh.
        assert!(should_reset_backoff_for_sample_or_upgrade(Some(&h1), None, &h_new, false));
        assert!(!should_reset_backoff_for_sample_or_upgrade(Some(&h1), Some("5-gate rejected"), &h2, false));
    }

    #[test]
    fn nan6226_rejection_diagnostics_daily_cap_fairness_and_phase1b_phase2_dedup() {
        // 1. Concrete 5-Gate diagnostic extraction (never opaque `"HTTP 200"` or boilerplate).
        let payload_http200_gate3 = json!({
            "promotion_allowed": false,
            "regression_errors": [],
            "verification": {
                "passed": false,
                "gate3_contract_ok": false,
                "errors": [
                    {"gate": "gate3_contract", "code": "attribute_required_missing", "attribute_path": "device.type_id", "message": "missing device.type_id"},
                    {"gate": "gate3_contract", "code": "attribute_required_missing", "attribute_path": "device.type_id", "message": "duplicate"},
                    {"gate": "gate5_coverage", "code": "LOW_ENTITY_COVERAGE", "attribute_path": "entity_coverage", "message": "0.31 < 0.55"}
                ]
            }
        });
        let r1 = extract_forge_rejection_reason(StatusCode::OK, &payload_http200_gate3);
        assert!(r1.contains("gate3_contract:device.type_id"), "got {r1}");
        assert!(r1.contains("gate5_coverage:entity_coverage"), "got {r1}");
        assert!(!r1.contains("HTTP 200"), "must never fall back to bare HTTP 200: {r1}");
        assert!(r1.len() <= 300);

        let payload_generic_rej = json!({
            "promoted": false,
            "rejection_reason": "5-Gate verification did not pass (stateless synth, not promoted)",
            "verification": {
                "passed": false,
                "errors": [
                    {"gate": "gate3_contract", "code": "type_mismatch", "attribute_path": "actor.user.type", "message": "bad type"},
                    {"gate": "gate4_linter", "code": "DEAD_BRANCH", "attribute_path": "router.branches[1]", "message": "unreachable"}
                ]
            }
        });
        let r2 = extract_forge_rejection_reason(StatusCode::OK, &payload_generic_rej);
        assert!(r2.contains("gate3_contract:actor.user.type"), "got {r2}");
        assert!(r2.contains("gate4_linter:router.branches[1]"), "got {r2}");
        assert!(!r2.contains("stateless synth"), "generic boilerplate must be replaced by concrete diagnostics: {r2}");

        let payload_regression = json!({
            "promotion_allowed": false,
            "regression_errors": [
                "golden[1] critical field `src_endpoint.hostname` drifted: v1=Some(\"host-1\") vs v2=None",
                "golden[2] critical field `actor.user.email_addr` drifted: v1=Some(\"alice@corp.com\") vs v2=None",
                "golden[3] field `http_request.headers` changed: v1=[\"curl -H Authorization: Bearer sk-live-secret1234567890\"] vs v2=None"
            ]
        });
        let r3 = extract_forge_rejection_reason(StatusCode::OK, &payload_regression);
        assert!(r3.contains("src_endpoint.hostname"), "got {r3}");
        assert!(r3.contains("actor.user.email_addr"), "got {r3}");
        assert!(!r3.contains("alice@corp.com"), "P1-3: email must never leak into last_error: {r3}");
        assert!(!r3.contains("sk-live-secret"), "P1-3: Bearer token must never leak into last_error: {r3}");
        assert!(!r3.contains("v1=Some"), "P1-3: raw golden v1 literal tails must be stripped: {r3}");

        // P1-3: verification.errors & error fields scrub emails, Bearer/JWT tokens, and quoted raw literals.
        let payload_pii_verif = json!({
            "promoted": false,
            "error": "Gate failed for alice@corp.com with Bearer supersecret_token_999 and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456",
            "verification": {
                "passed": false,
                "errors": [
                    {"gate": "gate3_contract", "code": "type_regex_mismatch", "attribute_path": "", "message": "value \"bob@internal.corp\" from 10.20.30.40 failed regex"}
                ]
            }
        });
        let r_pii = extract_forge_rejection_reason(StatusCode::OK, &payload_pii_verif);
        assert!(!r_pii.contains("alice@corp.com"), "email in error must be redacted: {r_pii}");
        assert!(!r_pii.contains("bob@internal.corp"), "email in verification message must be redacted: {r_pii}");
        assert!(!r_pii.contains("supersecret_token_999"), "Bearer token must be redacted: {r_pii}");
        assert!(!r_pii.contains("eyJhbGciOiJIUzI1NiJ9"), "JWT must be redacted: {r_pii}");
        assert!(!r_pii.contains("10.20.30.40"), "raw IPv4 must be redacted: {r_pii}");
        assert!(r_pii.contains("gate3_contract:type_regex_mismatch"), "structural gate/code preserved: {r_pii}");

        let long_msg = "x".repeat(600);
        let payload_long = json!({ "error": long_msg });
        let r4 = extract_forge_rejection_reason(StatusCode::BAD_REQUEST, &payload_long);
        assert!(r4.len() <= 300, "reason must truncate safely to <= 300 bytes, got {}", r4.len());

        // 2. Daily cap fairness, cycle retry cap, and Phase 1b -> Phase 2 retry-reserve carry-over (P1-2).
        assert_eq!(effective_daily_cap_for_attempt(20, 0), 20, "untried targets get full daily cap");
        assert_eq!(effective_daily_cap_for_attempt(20, 1), 10, "retrying targets capped at 50% so upper 50% stays reserved for untried");
        assert_eq!(effective_daily_cap_for_attempt(20, 5), 10);
        assert_eq!(effective_daily_cap_for_attempt(1, 3), 1, "single-attempt daily cap still allows 1 attempt");
        assert_eq!(effective_daily_cap_for_attempt(2, 1), 1);
        assert_eq!(phase1_retry_cycle_cap(2), 1, "Phase 1 retries leave >= 1 slot for untried Phase 1b/Phase 2");
        assert_eq!(phase1_retry_cycle_cap(1), 1);
        // P1-2: Expired Phase 1b backoff (`finish_prior_failures = 2`) MUST still cap Phase 2 at 50%
        // even when `quarantine_prior_failures == 0`!
        assert_eq!(
            effective_daily_cap_for_attempt(20, effective_phase2_prior_failures(0, 2)),
            10,
            "Phase 2 must inherit matching Phase 1b prior failures so it can never spend the untried 50% reserve"
        );
        // P3-2: version_number == 0 (invalid) with `publish` must NOT be treated as stock v1 deploy.
        let residual_vrl = "# NAN source timezone. Generated by scripts/residual_spill.py\n.class_uid = 4002\n.category_uid = 4";
        assert!(
            !is_etch_or_generated_vrl_with_active_version(residual_vrl, Some(0), Some("publish")),
            "version_number=0 with publish must fail closed (only exact version_number == 1 allowed)"
        );
        assert!(
            is_etch_or_generated_vrl_with_active_version(residual_vrl, Some(1), Some("publish")),
            "version_number=1 with publish on generated library VRL must be eligible"
        );

        // 3. Phase 1b -> Phase 2 duplicate synthesis deduplication (`github_webhook` <-> `github_webhook_ocsf`).
        let mut attempted: HashSet<(String, String)> = HashSet::new();
        record_attempted_source_slugs(&mut attempted, "default", &["github_webhook"]);
        assert!(source_slugs_attempted_this_cycle(&attempted, "default", &["github_webhook"]));
        assert!(source_slugs_attempted_this_cycle(&attempted, "default", &["github_webhook_ocsf"]));
        assert!(!source_slugs_attempted_this_cycle(&attempted, "other-tenant", &["github_webhook"]));
        assert!(!source_slugs_attempted_this_cycle(&attempted, "default", &["ops_platform_api"]));
    }

    #[tokio::test]
    async fn nan6230_extract_forge_rejection_reason_surfaces_422_golden_failures_diagnostics_and_scrubs_pii() {
        // 1. HTTP 422 promotion refusal with string `golden_failures` + PII/secret scrubbing.
        let payload_422_golden = json!({
            "promoted": false,
            "persisted": false,
            "rejection_reason": "Promotion refused: 5-Gate or golden verification failed",
            "golden_total": 6,
            "golden_passed": 5,
            "golden_failures": [
                "golden[3] expected class_uid=0, got Some(6002)",
                "golden[4] runtime error: bad token Bearer sk-live-secret1234567890 for alice@corp.com from 10.20.30.40"
            ],
            "diagnostics": [],
            "verification": {
                "passed": true,
                "errors": []
            }
        });
        let r_golden = extract_forge_rejection_reason(StatusCode::UNPROCESSABLE_ENTITY, &payload_422_golden);
        assert!(
            r_golden.contains("golden[3] expected class_uid=0, got Some(6002)"),
            "expected golden[3] failure detail, got: {r_golden}"
        );
        assert!(
            !r_golden.contains("Promotion refused: 5-Gate or golden verification failed"),
            "generic 422 boilerplate must be replaced by concrete golden failure: {r_golden}"
        );
        assert!(!r_golden.contains("sk-live-secret"), "secret must be scrubbed: {r_golden}");
        assert!(!r_golden.contains("alice@corp.com"), "email must be scrubbed: {r_golden}");
        assert!(!r_golden.contains("10.20.30.40"), "IPv4 must be scrubbed: {r_golden}");
        assert!(r_golden.len() <= 300, "reason must stay <= 300 bytes: {}", r_golden.len());

        // 2. HTTP 422 promotion refusal with structured-object `golden_failures`.
        let payload_422_struct_golden = json!({
            "promoted": false,
            "rejection_reason": "Promotion refused: 5-Gate or golden verification failed",
            "golden_failures": [
                {
                    "index": 5,
                    "expected_class_uid": 0,
                    "actual_class_uid": 6002,
                    "message": "failed for user bob@example.org with eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456"
                }
            ],
            "verification": { "passed": true, "errors": [] }
        });
        let r_struct = extract_forge_rejection_reason(
            StatusCode::UNPROCESSABLE_ENTITY,
            &payload_422_struct_golden,
        );
        assert!(
            r_struct.contains("golden[5] expected class_uid=0, got 6002"),
            "structured golden_failures must be extracted: {r_struct}"
        );
        assert!(!r_struct.contains("bob@example.org"), "email must be scrubbed: {r_struct}");
        assert!(!r_struct.contains("eyJhbGciOiJIUzI1NiJ9"), "JWT must be scrubbed: {r_struct}");
        assert!(r_struct.len() <= 300);

        // 3. HTTP 422 promotion refusal with top-level `diagnostics` when `verification.errors` is empty.
        let payload_422_top_diags = json!({
            "promoted": false,
            "rejection_reason": "Promotion refused: 5-Gate or golden verification failed",
            "golden_failures": [],
            "diagnostics": [
                {
                    "gate": "gate4_linter",
                    "code": "IR_BRANCH_UNEXERCISED",
                    "attribute_path": "$router.branches",
                    "message": "4 of 6 conditional branches are taken by no sample"
                }
            ],
            "verification": { "passed": false, "errors": [] }
        });
        let r_top = extract_forge_rejection_reason(
            StatusCode::UNPROCESSABLE_ENTITY,
            &payload_422_top_diags,
        );
        assert!(
            r_top.contains("gate4_linter:$router.branches (IR_BRANCH_UNEXERCISED)"),
            "top-level diagnostics must be extracted when verification.errors is empty: {r_top}"
        );
        assert!(
            !r_top.contains("Promotion refused: 5-Gate or golden verification failed"),
            "boilerplate must be replaced: {r_top}"
        );
        assert!(r_top.len() <= 300);

        // 4. Cold-replay 422 refusal surfaces concrete golden + gate diagnostics.
        let payload_cold = json!({
            "promoted": false,
            "rejection_reason": "Promotion refused: persisted parser.yaml failed self-contained cold replay with sanitized embedded goldens",
            "golden_failures": ["golden[2] failed OCSF 1.10.0 contract (1 errors)"],
            "diagnostics": [
                {
                    "gate": "gate3_contract",
                    "code": "attribute_required_missing",
                    "attribute_path": "application.name",
                    "message": "missing application"
                }
            ],
            "verification": { "passed": false, "errors": [] }
        });
        let r_cold = extract_forge_rejection_reason(StatusCode::UNPROCESSABLE_ENTITY, &payload_cold);
        assert!(r_cold.starts_with("Cold replay failed:"), "got: {r_cold}");
        assert!(r_cold.contains("golden[2] failed OCSF 1.10.0 contract"), "got: {r_cold}");
        assert!(r_cold.contains("gate3_contract:application.name"), "got: {r_cold}");
        assert!(r_cold.len() <= 300);

        // 5. `execute_gated_drift_repair_decision` routes 422 promote rejections through
        //    `extract_forge_rejection_reason` so live logs & backoff never drop to opaque boilerplate.
        let proposal_id = Uuid::new_v4();
        let mut aborted_reason = String::new();
        let outcome = execute_gated_drift_repair_decision(
            AutoHealGateDecision::ProceedAutoPromote {
                proposal_id,
                field_diff: etch_impact::EtchFieldDiff::default(),
                beneficial_count: 1,
            },
            || async {
                Ok((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    axum::Json(json!({
                        "promoted": false,
                        "rejection_reason": "Promotion refused: 5-Gate or golden verification failed",
                        "golden_failures": ["golden[3] expected class_uid=0, got Some(6002)"],
                        "verification": {
                            "passed": false,
                            "errors": [
                                {
                                    "gate": "gate4_linter",
                                    "code": "IR_BRANCH_UNEXERCISED",
                                    "attribute_path": "$router.branches",
                                    "message": "4 of 6 conditional branches are taken by no sample"
                                }
                            ]
                        }
                    })),
                ))
            },
            |_, _| async { Ok(Vec::new()) },
            |_, _, _| async { false },
            |_, _| async {},
            |_, _| async {},
            |_, reason| {
                aborted_reason = reason;
                async {}
            },
        )
        .await
        .expect("dispatch ok");
        match outcome {
            GatedDriftRepairDispatchOutcome::PromoteRejected { status, reason } => {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
                assert!(
                    reason.contains("IR_BRANCH_UNEXERCISED") && reason.contains("golden[3]"),
                    "gated promote rejection must surface concrete diagnostics + golden_failures: {reason}"
                );
                assert!(
                    !reason.contains("Promotion refused: 5-Gate or golden verification failed"),
                    "must not log opaque boilerplate: {reason}"
                );
                assert_eq!(aborted_reason, reason);
            }
            other => panic!("expected PromoteRejected, got {other:?}"),
        }
    }

    #[test]
    fn nan6230_fable_r1_p2_3_and_p3_2_scrubs_quoted_json_secrets_ipv6_vrl_parse_and_caps_regressions() {
        // 1. Quoted & JSON key-value secrets, IPv6 (compressed, full, IPv4-mapped, adjacent),
        //    and VRL `unable to parse "..."` are all scrubbed while timestamps & gate paths stay intact.
        let raw_payload = json!({
            "promoted": false,
            "rejection_reason": "Promotion refused: 5-Gate or golden verification failed",
            "golden_failures": [
                r#"golden[0] runtime error: unable to parse "{\"password\": \"hunter2-json-secret\", \"user\": \"ops\"}" at 2026-12-27T14:39:22Z"#,
                r#"golden[1] password="quoted-secret-value" src=2001:db8::1 dst=::ffff:192.0.2.10 peer=fe80::1ff:fe23:4567:890a"#,
                r#"golden[2] peer_list=2001:0db8:85a3:0000:0000:8a2e:0370:7334 2001:db8::2"#,
                r#"golden[3] unable to parse "raw customer secret token" with value="sensitive-val""#
            ],
            "verification": { "passed": false, "errors": [] }
        });
        let r_scrub =
            extract_forge_rejection_reason(StatusCode::UNPROCESSABLE_ENTITY, &raw_payload);
        for leaked in [
            "hunter2-json-secret",
            "quoted-secret-value",
            "2001:db8::1",
            "2001:db8::2",
            "192.0.2.10",
            "fe80::1ff:fe23:4567:890a",
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "raw customer secret token",
            "sensitive-val",
        ] {
            assert!(
                !r_scrub.contains(leaked),
                "rejection reason must never leak `{leaked}`: {r_scrub}"
            );
        }

        // Direct scrubber checks for each individual class + negative checks (timestamps / paths intact).
        let json_secret = sanitize_rejection_diagnostic_text(
            r#"json error {"password": "my-json-secret", "api_key": "tok-abc"} ok"#,
        );
        assert!(!json_secret.contains("my-json-secret"), "got: {json_secret}");
        assert!(!json_secret.contains("tok-abc"), "got: {json_secret}");
        assert!(json_secret.contains("[REDACTED_SECRET]"), "got: {json_secret}");

        let quoted_secret = sanitize_rejection_diagnostic_text(
            r#"auth failed password="space secret 123" api_key='single quoted'"#,
        );
        assert!(!quoted_secret.contains("space secret 123"), "got: {quoted_secret}");
        assert!(!quoted_secret.contains("single quoted"), "got: {quoted_secret}");

        let ipv6_scrub = sanitize_rejection_diagnostic_text(
            "conn from 2001:db8::1 2001:db8::2 via ::ffff:192.0.2.1 at 12:34:56 gate2_runtime:time std::io::Error foo::add",
        );
        assert!(!ipv6_scrub.contains("2001:db8::1"), "got: {ipv6_scrub}");
        assert!(!ipv6_scrub.contains("2001:db8::2"), "got: {ipv6_scrub}");
        assert!(!ipv6_scrub.contains("192.0.2.1"), "got: {ipv6_scrub}");
        assert!(ipv6_scrub.contains("12:34:56"), "HH:MM:SS timestamp must NOT be scrubbed: {ipv6_scrub}");
        assert!(ipv6_scrub.contains("gate2_runtime:time"), "gate path must NOT be scrubbed: {ipv6_scrub}");
        assert!(ipv6_scrub.contains("std::io::Error"), "Rust path must NOT be scrubbed: {ipv6_scrub}");
        assert!(ipv6_scrub.contains("foo::add"), "non-IPv6 ::hex suffix must NOT be scrubbed: {ipv6_scrub}");

        let vrl_parse = sanitize_rejection_diagnostic_text(
            r#"function call error: unable to parse "alice secret payload" as timestamp"#,
        );
        assert!(!vrl_parse.contains("alice secret payload"), "got: {vrl_parse}");
        assert!(vrl_parse.contains("parse [REDACTED]"), "got: {vrl_parse}");

        // 2. P3-2: Long `regression_errors` items are individually capped at 120 bytes so a
        //    second error isn't starved out, AND top-level `diagnostics` fills remaining headroom
        //    when `verification.errors` has < MAX_DIAGNOSTICS items.
        let long_reg = format!("golden[0] regression: {}", "a".repeat(220));
        let headroom_payload = json!({
            "promoted": false,
            "rejection_reason": "Promotion refused: 5-Gate or golden verification failed",
            "regression_errors": [long_reg, "golden[1] dropped class_uid=4002"],
            "verification": {
                "passed": false,
                "errors": [
                    {
                        "gate": "gate2_runtime",
                        "code": "REPAIR_EXTERNAL_PARSE_RATE_BELOW_THRESHOLD",
                        "attribute_path": "$samples",
                        "message": "0/2 parsed"
                    }
                ]
            },
            "diagnostics": [
                {
                    "gate": "gate4_linter",
                    "code": "IR_BRANCH_UNEXERCISED",
                    "attribute_path": "$router.branches",
                    "message": "1 branch unexercised"
                }
            ]
        });
        let r_headroom =
            extract_forge_rejection_reason(StatusCode::UNPROCESSABLE_ENTITY, &headroom_payload);
        assert!(
            r_headroom.contains("golden[1] dropped class_uid=4002"),
            "capped regression_errors[0] must leave room for regression_errors[1]: {r_headroom}"
        );
        assert!(
            r_headroom.contains("gate2_runtime:$samples (REPAIR_EXTERNAL_PARSE_RATE_BELOW_THRESHOLD)"),
            "verification.errors must be included: {r_headroom}"
        );
        assert!(
            r_headroom.contains("gate4_linter:$router.branches (IR_BRANCH_UNEXERCISED)"),
            "top-level diagnostics must fill remaining headroom when verification.errors < MAX_DIAGNOSTICS: {r_headroom}"
        );
        assert!(r_headroom.len() <= 300, "must stay <= 300 bytes: {r_headroom}");
    }

    #[tokio::test]
    async fn nan_6240_never_deployed_legacy_source_auto_heals_while_paused_and_manual_strictly_opt_out()
    {
        use std::sync::atomic::Ordering;

        let now = Utc::now();

        // 1. Legacy never-deployed routed source without `match_values` (matches Kestrel
        //    `ops_nano_mssp_cp`: lifecycle_status='active', enabled=false, deployed=false,
        //    deployed_at=None, first_deployed_at=None, broken Dec 22 placeholder VRL failing VRL 0.38 E651).
        let broken_e651_vrl =
            "# legacy Dec 22 placeholder failing VRL 0.38 E651\nx = [\"a\", \"b\"]\n.y = join(x, \"\\t\") ?? \"\"\n";
        assert!(
            ocsf_forge::verifier::compile_vrl_safe(broken_e651_vrl).is_err(),
            "test fixture VRL must genuinely fail VRL 0.38 compilation (E651)"
        );
        let mut legacy_mssp = nan_6208_make_log_source(
            "ops_nano_mssp_cp",
            "ops_nano_mssp_cp",
            "active",
            false,
            false,
            true,
            broken_e651_vrl,
        );
        legacy_mssp.match_values = None;
        legacy_mssp.deployed_at = None;
        legacy_mssp.first_deployed_at = None;
        legacy_mssp.validated = false;
        legacy_mssp.validation_error = Some("error[E651]: unnecessary error coalescing".to_string());

        assert!(is_never_deployed_unfinished(&legacy_mssp));
        assert!(
            !log_source_opts_out_of_auto_heal(
                std::slice::from_ref(&legacy_mssp),
                Some(legacy_mssp.id),
                &["ops_nano_mssp_cp", "ops_nano_mssp_cp_ocsf"],
            ),
            "never-deployed legacy source with auto_heal_enabled=true must NOT opt out"
        );
        assert!(
            !log_source_has_custom_handwritten_vrl(
                std::slice::from_ref(&legacy_mssp),
                Some(legacy_mssp.id),
                &["ops_nano_mssp_cp"],
            ),
            "never-deployed unfinished placeholder must not be treated as live custom VRL"
        );
        assert_eq!(
            classify_phase1b_candidate(&legacy_mssp, "ops_nano_mssp_cp", None, false, 0, 14, false),
            Phase1bEligibility::Eligible("unpublished_source"),
            "never-deployed legacy source must be eligible for Phase 1b auto-finish"
        );

        let ls_store = MemLogSourceStore::new(vec![legacy_mssp.clone()]);
        assert!(
            verify_log_source_still_auto_heal_allowed(
                &ls_store,
                Some(legacy_mssp.id),
                &["ops_nano_mssp_cp"],
            )
            .await,
            "pre-promote TOCTOU check must allow never-deployed legacy source"
        );

        // End-to-end Phase 1b synth+promote activates the never-deployed legacy source cleanly!
        let (ingest_url, promote_hits) = spawn_mock_ingest_node(None).await;
        let forge_store = MemForgeStore::new();
        let auth = system_auto_heal_auth("default");
        let legacy_encoded = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &legacy_mssp.id,
        );
        let sample = r#"{"timestamp":"2026-12-27T18:10:00Z","action":"tenant.sync","user":"svc-mssp","client_ip":"198.51.100.77","status":"success"}"#;
        let (st, axum::Json(payload)) = forge_synth_inner_with_stores_and_backparse_guarded(
            &auth,
            ParsersForgeSynthRequest {
                samples: vec![sample.to_string()],
                source_hint: Some("ops_nano_mssp_cp".to_string()),
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(3),
                log_source_id: Some(legacy_encoded),
                backparse_recent: false,
                backparse_all_historical: false,
                merge_mode: crate::handlers::parsers_forge::ForgeMergeMode::Auto,
            },
            &[ingest_url],
            None,
            None,
            Some(&forge_store),
            Some(&ls_store),
            None,
            Some(ExpectedForgeRowState::MustNotExist),
        )
        .await
        .expect("legacy never-deployed ops_nano_mssp_cp Phase 1b synth+promote should succeed");
        assert_eq!(st, StatusCode::OK, "payload={payload}");
        assert_eq!(payload.get("promoted").and_then(Value::as_bool), Some(true));
        assert_eq!(promote_hits.load(Ordering::SeqCst), 1);

        let after = ls_store
            .rows
            .lock()
            .expect("lock")
            .get(&legacy_mssp.id)
            .cloned()
            .expect("legacy_mssp");
        assert_eq!(after.lifecycle_status, "active");
        assert!(after.deployed);
        assert!(after.enabled);
        assert!(after.validated);
        assert!(after.first_deployed_at.is_some());
        assert_eq!(
            after.match_values,
            Some(vec!["ops_nano_mssp_cp".to_string()]),
            "routed legacy source without match_values must backfill match_values on activate"
        );
        assert!(!is_blank_or_passthrough_vrl(&after.parser_vrl));
        assert_eq!(
            ls_store.modes.lock().expect("lock").get(&legacy_mssp.id).copied(),
            Some("draft_activate"),
            "never-deployed legacy source must activate via activate_forged_with_actor_and_samples"
        );

        // 1b. P1-1: Valid/compilable staged custom VRL (Terraform/API/CLI), catalog-linked sources,
        //     `# nano-pipe-v2` plans, and sources with custom `extension_vrl` MUST NEVER be hijacked
        //     by Phase 1b even when never deployed (`enabled=false, deployed=false, first_deployed_at=None`)!
        let valid_custom_vrl = ".class_uid = 3002\n.actor.user.name = \"alice\"\n";
        assert!(ocsf_forge::verifier::compile_vrl_safe(valid_custom_vrl).is_ok());

        let mut staged_valid_custom = legacy_mssp.clone();
        staged_valid_custom.id = Uuid::now_v7();
        staged_valid_custom.name = "terraform_custom_vpn".to_string();
        staged_valid_custom.parser_vrl = valid_custom_vrl.to_string();
        staged_valid_custom.validated = true;
        staged_valid_custom.validation_error = None;
        assert!(
            log_source_has_custom_handwritten_vrl(
                std::slice::from_ref(&staged_valid_custom),
                Some(staged_valid_custom.id),
                &["terraform_custom_vpn"],
            ),
            "valid staged custom VRL must be protected as custom handwritten VRL"
        );
        assert_eq!(
            classify_phase1b_candidate(
                &staged_valid_custom,
                "terraform_custom_vpn",
                None,
                false,
                0,
                10,
                false,
            ),
            Phase1bEligibility::Skip("custom_handwritten_vrl")
        );

        let mut staged_unvalidated_compilable = staged_valid_custom.clone();
        staged_unvalidated_compilable.id = Uuid::now_v7();
        staged_unvalidated_compilable.validated = false;
        assert_eq!(
            classify_phase1b_candidate(
                &staged_unvalidated_compilable,
                "terraform_custom_vpn",
                None,
                false,
                0,
                10,
                false,
            ),
            Phase1bEligibility::Skip("custom_handwritten_vrl"),
            "compilable custom VRL must stay protected even before validated=true"
        );

        let mut linked_catalog = legacy_mssp.clone();
        linked_catalog.id = Uuid::now_v7();
        linked_catalog.name = "catalog_linked_src".to_string();
        linked_catalog.source_parser_linked = true;
        assert!(log_source_has_custom_handwritten_vrl(
            std::slice::from_ref(&linked_catalog),
            Some(linked_catalog.id),
            &["catalog_linked_src"],
        ));
        assert_eq!(
            classify_phase1b_candidate(&linked_catalog, "catalog_linked_src", None, false, 0, 10, false),
            Phase1bEligibility::Skip("custom_handwritten_vrl"),
            "catalog-linked never-deployed source must never be hijacked by Phase 1b"
        );

        let mut pipe_plan = legacy_mssp.clone();
        pipe_plan.id = Uuid::now_v7();
        pipe_plan.name = "visual_pipe_src".to_string();
        pipe_plan.parser_vrl = format!("{}\n# {{}}\n{broken_e651_vrl}", nanosiem_parsers::parsers::pipe::HEADER);
        assert_eq!(
            classify_phase1b_candidate(&pipe_plan, "visual_pipe_src", None, false, 0, 10, false),
            Phase1bEligibility::Skip("custom_handwritten_vrl"),
            "# nano-pipe-v2 visual plan must never be hijacked by Phase 1b"
        );

        let mut never_deployed_with_ext = legacy_mssp.clone();
        never_deployed_with_ext.id = Uuid::now_v7();
        never_deployed_with_ext.name = "staged_ext_src".to_string();
        never_deployed_with_ext.extension_enabled = true;
        never_deployed_with_ext.extension_vrl = Some(".unmapped.env = \"prod\"".to_string());
        assert_eq!(
            classify_phase1b_candidate(&never_deployed_with_ext, "staged_ext_src", None, false, 0, 10, false),
            Phase1bEligibility::Skip("custom_extension_vrl"),
            "custom extension VRL must ALWAYS be protected even on never-deployed sources"
        );

        let mut draft_with_ext = nan_6208_make_log_source(
            "draft_ext_src",
            "draft_ext_src",
            "draft",
            false,
            false,
            true,
            "",
        );
        draft_with_ext.extension_enabled = true;
        draft_with_ext.extension_vrl = Some(".unmapped.team = \"soc\"".to_string());
        assert_eq!(
            classify_phase1b_candidate(&draft_with_ext, "draft_ext_src", None, false, 0, 10, false),
            Phase1bEligibility::Skip("custom_extension_vrl"),
            "custom extension VRL must ALWAYS be protected even on draft sources"
        );

        // 2. B9: Operator-paused previously-deployed sources MUST STILL strictly opt out:
        //    (a) deployed = true, enabled = false, first_deployed_at = Some(...)
        //    (b) deployed = false (undeployed after deploy), enabled = false, first_deployed_at = Some(...)
        //    (c) pre-399 deployed_at = Some(...), enabled = false
        //    (d) pre-399 undeployed: deployed = false, deployed_at = None, first_deployed_at = None,
        //        enabled = false, present in `log_source_deployments` (`ever_deployed_ids`)!
        let paused_deployed = nan_6208_make_log_source(
            "Paused Deployed",
            "paused_deployed",
            "active",
            true,
            false,
            true,
            ". = .",
        );
        let mut paused_undeployed = nan_6208_make_log_source(
            "Paused Undeployed",
            "paused_undeployed",
            "active",
            false,
            false,
            true,
            ". = .",
        );
        paused_undeployed.first_deployed_at = Some(now - chrono::Duration::days(2));
        let mut paused_pre399 = nan_6208_make_log_source(
            "Paused Pre399",
            "paused_pre399",
            "active",
            false,
            false,
            true,
            ". = .",
        );
        paused_pre399.deployed_at = Some(now - chrono::Duration::days(10));
        paused_pre399.first_deployed_at = None;

        for (label, paused_row, key) in [
            ("deployed+paused", paused_deployed, "paused_deployed"),
            ("undeployed+first_deployed_at", paused_undeployed, "paused_undeployed"),
            ("pre399+deployed_at", paused_pre399, "paused_pre399"),
        ] {
            assert!(
                !is_never_deployed_unfinished(&paused_row),
                "{label} must NOT be classified as never_deployed_unfinished"
            );
            assert!(
                log_source_opts_out_of_auto_heal(
                    std::slice::from_ref(&paused_row),
                    Some(paused_row.id),
                    &[key],
                ),
                "{label} must strictly opt out of auto-heal (B9)"
            );
            assert_eq!(
                classify_phase1b_candidate(&paused_row, key, None, false, 0, 50, false),
                Phase1bEligibility::Skip("operator_paused_source"),
                "{label} must be skipped as operator_paused_source (B9)"
            );
            let paused_store = MemLogSourceStore::new(vec![paused_row.clone()]);
            assert!(
                !verify_log_source_still_auto_heal_allowed(
                    &paused_store,
                    Some(paused_row.id),
                    &[key],
                )
                .await,
                "{label} must fail pre-promote TOCTOU check (B9)"
            );
        }

        // 2d. P1-2: Pre-migration-399 previously-deployed & undeployed source (`first_deployed_at = None`,
        //     `deployed = false`, `deployed_at = None`, recorded in `log_source_deployments`) MUST be
        //     strictly blocked across opt-out, Phase 1b classification, and pre-promote TOCTOU check!
        let mut pre399_undeployed = legacy_mssp.clone();
        pre399_undeployed.id = Uuid::now_v7();
        pre399_undeployed.name = "pre399_undeployed_mssp".to_string();
        let pre399_history = HashSet::from([pre399_undeployed.id]);
        assert!(
            !is_never_deployed_unfinished_with_history(&pre399_undeployed, &pre399_history),
            "pre-399 undeployed source in log_source_deployments history must NOT look never-deployed"
        );
        assert!(
            log_source_opts_out_of_auto_heal_with_history(
                std::slice::from_ref(&pre399_undeployed),
                Some(pre399_undeployed.id),
                &["pre399_undeployed_mssp"],
                &pre399_history,
            ),
            "pre-399 undeployed source must opt out of auto-heal (B9)"
        );
        assert_eq!(
            classify_phase1b_candidate_with_version_and_history(
                &pre399_undeployed,
                "pre399_undeployed_mssp",
                None,
                false,
                0,
                50,
                false,
                None,
                None,
                &pre399_history,
            ),
            Phase1bEligibility::Skip("operator_paused_source"),
            "pre-399 undeployed source must be skipped as operator_paused_source (B9)"
        );
        let pre399_store = MemLogSourceStore::new(vec![pre399_undeployed.clone()]);
        pre399_store.mark_historically_deployed(pre399_undeployed.id);
        assert!(
            !verify_log_source_still_auto_heal_allowed(
                &pre399_store,
                Some(pre399_undeployed.id),
                &["pre399_undeployed_mssp"],
            )
            .await,
            "pre-399 undeployed source must fail pre-promote TOCTOU verification (B9)"
        );

        // 3. Manual mode (`auto_heal_enabled = false`) on a never-deployed legacy source MUST
        //    STILL strictly opt out across every guard!
        let mut manual_legacy = legacy_mssp.clone();
        manual_legacy.id = Uuid::now_v7();
        manual_legacy.name = "manual_legacy_mssp".to_string();
        manual_legacy.auto_heal_enabled = false;
        assert!(is_never_deployed_unfinished(&manual_legacy));
        assert!(
            log_source_opts_out_of_auto_heal(
                std::slice::from_ref(&manual_legacy),
                Some(manual_legacy.id),
                &["manual_legacy_mssp"],
            ),
            "Manual mode (auto_heal_enabled=false) must ALWAYS opt out even if never deployed"
        );
        assert_eq!(
            classify_phase1b_candidate(&manual_legacy, "manual_legacy_mssp", None, false, 0, 14, false),
            Phase1bEligibility::Skip("manual_mode_opt_out")
        );
        let manual_store = MemLogSourceStore::new(vec![manual_legacy.clone()]);
        assert!(
            !verify_log_source_still_auto_heal_allowed(
                &manual_store,
                Some(manual_legacy.id),
                &["manual_legacy_mssp"],
            )
            .await
        );
    }

    fn nan6317_source(name: &str, auto_registered: bool) -> LogSource {
        let mut source = nan_6208_make_log_source(name, name, "active", true, true, true, "");
        if auto_registered {
            source.description =
                Some(format!("{AUTO_REGISTERED_DESCRIPTION_MARKER} route key `{name}`."));
        }
        source
    }

    /// NAN-6317: one source, or one sender that makes up names, cannot use the whole day's attempts.
    #[test]
    fn nan6317_one_source_or_sender_cannot_spend_the_daily_cap_of_the_others() {
        const MAX: i32 = 20;
        // Reservations as `try_reserve_etch_auto_heal_attempt` counts them.
        let mut used = 0;
        let mut attempt = |cap: i32| {
            let granted = used < cap;
            used += i32::from(granted);
            granted
        };

        // A source heals, drifts and heals again all day: no failure is ever recorded.
        let again = (0..100)
            .filter(|n| attempt(daily_cap_for_target(MAX, 0, *n > 0, false)))
            .count();
        assert_eq!(again, 10);
        // A sender invents names next to a source that a person set up.
        let sources = [nan6317_source("okta_prod", false), nan6317_source("made_up_1", true)];
        let flood = (0..100)
            .map(|n| format!("made_up_{n}"))
            .filter(|name| {
                let by_sender = named_only_by_sender(&sources, &[name.as_str()]);
                attempt(daily_cap_for_target(MAX, 0, false, by_sender))
            })
            .count();
        assert_eq!(flood, 0, "the first half is gone");
        // The person's source still gets its first attempt, up to the full cap.
        assert!(!named_only_by_sender(&sources, &["okta_prod"]));
        assert!(!named_only_by_sender(&sources, &["okta_prod_ocsf"]));
        assert!(attempt(daily_cap_for_target(MAX, 0, false, false)));
    }

    #[test]
    fn nan6317_normal_healing_keeps_the_full_daily_cap() {
        assert_eq!(daily_cap_for_target(20, 0, false, false), 20);
        assert_eq!(daily_cap_for_target(20, 2, false, false), 10, "retries as before");
        assert_eq!(daily_cap_for_target(1, 0, true, true), 1, "a cap of one still allows one");
        // Nobody set up a source by hand: everything arrives by name, and nothing is held back.
        assert!(!named_only_by_sender(&[], &["new_feed"]));
        assert!(!named_only_by_sender(&[nan6317_source("new_feed", true)], &["other_feed"]));
    }

    /// The lease table refuses any other status, and the lease then stays open until it expires.
    #[test]
    fn nan6317_every_lease_status_is_allowed_by_the_table() {
        let migration = include_str!(
            "../../../migrations/postgres/426_forged_parsers_canonical_and_heal_leases.sql"
        );
        let allowed = migration.split_once("CHECK (status IN (").unwrap().1.split_once("))").unwrap().0;
        let source = include_str!("parsers_forge_auto_heal.rs");
        let code = &source[..source.find("\nmod tests {").unwrap()];
        for call in code.split("finish_pg_heal_lease(").skip(1) {
            let args = call.split_once(".await").map_or(call, |(args, _)| args);
            for status in args.split('"').skip(1).step_by(2).filter(|s| !s.contains(' ')) {
                assert!(allowed.contains(&format!("'{status}'")), "{status}");
            }
        }
        assert_eq!(code.matches("= daily_cap_for_target(").count(), 3, "every phase uses the share");
    }

    /// Uses a temporary table, so any Postgres will do.
    #[tokio::test]
    #[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
    async fn nan6317_todays_targets_are_read_from_the_leases() {
        let url = nanosiem_test_db::require_pg_url();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect(&url)
            .await
            .unwrap();
        let migration = include_str!(
            "../../../migrations/postgres/426_forged_parsers_canonical_and_heal_leases.sql"
        );
        let table = migration
            .split_once("CREATE TABLE IF NOT EXISTS etch_auto_heal_leases")
            .unwrap()
            .1
            .split_once("\n);")
            .unwrap()
            .0;
        // The text is our own migration file.
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE TEMP TABLE etch_auto_heal_leases{table}\n)")))
            .execute(&pool)
            .await
            .unwrap();

        for (key, status) in [
            ("healed", "succeeded"),
            ("deferred", "budget_exhausted"),
            ("not_reserved", "reserve_failed"),
            ("yesterday", "succeeded"),
        ] {
            let claim = try_acquire_pg_heal_lease(&pool, "t", key, "drift", 60).await.unwrap();
            assert!(finish_pg_heal_lease(&pool, "t", key, &claim, status).await, "{key}");
        }
        try_acquire_pg_heal_lease(&pool, "t", "running", "drift", 60).await.unwrap();
        sqlx::query(
            "UPDATE etch_auto_heal_leases SET started_at = started_at - INTERVAL '1 day' \
             WHERE target_key = 'yesterday'",
        )
        .execute(&pool)
        .await
        .unwrap();

        let today = load_targets_attempted_today(&pool).await;
        let expected = ["healed", "deferred", "running"].map(|k| ("t".to_string(), k.to_string()));
        assert_eq!(today, HashSet::from(expected));

        sqlx::query("DROP TABLE etch_auto_heal_leases").execute(&pool).await.unwrap();
    }

    #[test]
    fn nan_6433_unassigned_already_parsed_ocsf_rejects_unmatched_catalog_fallback() {
        let unmatched_probe = ForgeLiveSamplesResponse {
            source_type: "proxmox_journald".to_string(),
            mode: "all".to_string(),
            source: "live_catalog".to_string(),
            total_shapes_seen: 2,
            unmatched_shapes_seen: 1,
            samples: vec![r#"{"_SYSTEMD_UNIT":"pvedaemon.service","MESSAGE":"auth ok"}"#.to_string()],
            shapes: Vec::new(),
        };
        let clean_probe = ForgeLiveSamplesResponse {
            source_type: "custom_ocsf_feed".to_string(),
            mode: "all".to_string(),
            source: "live_catalog".to_string(),
            total_shapes_seen: 2,
            unmatched_shapes_seen: 0,
            samples: vec![r#"{"class_uid":3002,"time":1797900000000}"#.to_string()],
            shapes: Vec::new(),
        };

        // Unresolved explicit hint hitting fallback parser (`typed_ocsf_24h > 0 && unclassified_24h == 0`)
        // MUST return `false` when `catalog_probe.unmatched_shapes_seen > 0` so Phase 2b leaves it
        // as `draft` instead of rubber-stamping `. = .` passthrough!
        assert!(
            !is_unassigned_route_key_already_parsed_ocsf(
                "proxmox_journald",
                120,
                0,
                Some(&unmatched_probe),
            ),
            "unmatched_shapes_seen > 0 must override typed_ocsf_24h > 0 && unclassified_24h == 0"
        );
        assert!(
            !is_unassigned_route_key_already_parsed_ocsf(
                "proxmox_journald",
                0,
                0,
                Some(&unmatched_probe),
            ),
            "unmatched_shapes_seen > 0 with quiet/ClickHouse 24h counts must also return false"
        );

        // Genuine natively-OCSF feeds (0 unmatched shapes in catalog, or probe absent) stay `true`.
        assert!(is_unassigned_route_key_already_parsed_ocsf(
            "custom_ocsf_feed",
            120,
            0,
            Some(&clean_probe),
        ));
        assert!(is_unassigned_route_key_already_parsed_ocsf(
            "custom_ocsf_feed",
            0,
            0,
            Some(&clean_probe),
        ));
        assert!(is_unassigned_route_key_already_parsed_ocsf(
            "custom_ocsf_feed",
            120,
            0,
            None,
        ));

        // Native detection `signals` stays protected as already-parsed OCSF when unclassified == 0.
        assert!(is_unassigned_route_key_already_parsed_ocsf(
            "signals",
            24,
            0,
            Some(&unmatched_probe),
        ));
        assert!(!is_unassigned_route_key_already_parsed_ocsf(
            "signals",
            0,
            5,
            None,
        ));
    }

    #[test]
    fn nan_6433_phase1b_forges_fallback_parsed_unresolved_hint_draft_and_passthrough() {
        let no_history = HashSet::new();

        // 1. Newly Phase-2b auto-registered `draft` for `proxmox_journald` where fallback parser
        //    emitted non-zero `class_uid` (`typed_ocsf_24h > 0`, `unclassified_24h == 0`) MUST be
        //    Eligible with BOTH `has_unmatched_catalog_samples == false` (matching runtime Phase 1b,
        //    which only pre-probes active deployed passthroughs) AND `true`!
        let mut auto_draft = nan_6208_make_log_source(
            "proxmox_journald",
            "proxmox_journald",
            "draft",
            false,
            false,
            true,
            "",
        );
        auto_draft.description = Some(AUTO_REGISTERED_DESCRIPTION_MARKER.to_string());
        for has_unmatched in [false, true] {
            assert_eq!(
                classify_phase1b_candidate_with_version_and_history(
                    &auto_draft,
                    "proxmox_journald",
                    None,
                    false,
                    250,
                    0,
                    has_unmatched,
                    None,
                    None,
                    &no_history,
                ),
                Phase1bEligibility::Eligible("draft_source"),
                "auto-registered draft with typed_ocsf_24h > 0 (has_unmatched={has_unmatched}) must be forged by Phase 1b"
            );
        }

        // 2. Previously rubber-stamped active deployed `. = .` passthrough `proxmox_journald`
        //    hitting `hint_unresolved_fallback` (`typed_ocsf_24h > 0`, `unclassified_24h == 0`,
        //    `has_unmatched_catalog_samples == true`) MUST also recover via `Eligible("passthrough_vrl")`.
        let deployed_passthrough = nan_6208_make_log_source(
            "proxmox_journald",
            "proxmox_journald",
            "active",
            true,
            true,
            true,
            ". = .",
        );
        assert_eq!(
            classify_phase1b_candidate_with_version_and_history(
                &deployed_passthrough,
                "proxmox_journald",
                None,
                false,
                250,
                0,
                true,
                Some(1),
                Some("auto-activated"),
                &no_history,
            ),
            Phase1bEligibility::Eligible("passthrough_vrl"),
            "active deployed passthrough with typed_ocsf_24h > 0 and unmatched catalog samples must be forged"
        );

        // 3. Genuine native-OCSF deployed `. = .` passthrough (`has_unmatched_catalog_samples == false`)
        //    MUST still be skipped cleanly as `already_parsed_ocsf`!
        assert_eq!(
            classify_phase1b_candidate_with_version_and_history(
                &deployed_passthrough,
                "custom_ocsf_feed",
                None,
                false,
                250,
                0,
                false,
                Some(1),
                Some("auto-activated"),
                &no_history,
            ),
            Phase1bEligibility::Skip("already_parsed_ocsf"),
            "genuine native-OCSF passthrough without unmatched catalog shapes must never be clobbered"
        );
    }

    #[test]
    fn nan_6433_phase2b_skips_builtin_parsers_and_does_not_starve_unassigned_feeds() {
        let tmp = tempfile::tempdir().unwrap();
        let builtin_dir = tmp.path().to_path_buf();

        // Seed built-in parsers covering:
        // - directory-name lookup (`linux_journald`)
        // - `match_values[0]` primary slug lookup (`apache_access` inside `apache/parser.yaml`)
        // - `match_values[1..]` multi-alias built-ins (`zeek_dns`, `okta_system_log`, `gws_admin`)
        let journald_dir = builtin_dir.join("linux_journald");
        std::fs::create_dir_all(&journald_dir).unwrap();
        std::fs::write(
            journald_dir.join("parser.yaml"),
            "name: linux_journald_ocsf\nocsf_version: \"1.10.0\"\nmatch_values:\n  - linux_journald\nparser_vrl: |\n  . = { \"class_uid\": 0, \"time\": 1700000000000 }\n",
        )
        .unwrap();

        let apache_dir = builtin_dir.join("apache");
        std::fs::create_dir_all(&apache_dir).unwrap();
        std::fs::write(
            apache_dir.join("parser.yaml"),
            "name: apache_ocsf\nocsf_version: \"1.10.0\"\nmatch_values:\n  - apache_access\nparser_vrl: |\n  . = { \"class_uid\": 4002, \"time\": 1700000000000 }\n",
        )
        .unwrap();

        let zeek_dir = builtin_dir.join("zeek");
        std::fs::create_dir_all(&zeek_dir).unwrap();
        std::fs::write(
            zeek_dir.join("parser.yaml"),
            "name: zeek_ocsf\nocsf_version: \"1.10.0\"\nmatch_values:\n  - zeek\n  - zeek_dns\n  - zeek_conn\nparser_vrl: |\n  . = { \"class_uid\": 4003, \"time\": 1700000000000 }\n",
        )
        .unwrap();

        let okta_dir = builtin_dir.join("okta");
        std::fs::create_dir_all(&okta_dir).unwrap();
        std::fs::write(
            okta_dir.join("parser.yaml"),
            "name: okta_ocsf\nocsf_version: \"1.10.0\"\nmatch_values:\n  - okta\n  - okta_system_log\n  - okta_logs\nparser_vrl: |\n  . = { \"class_uid\": 3002, \"time\": 1700000000000 }\n",
        )
        .unwrap();

        for extra in ["syslog", "aws_cloudtrail", "nginx_access"] {
            let d = builtin_dir.join(extra);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(
                d.join("parser.yaml"),
                format!(
                    "name: {extra}_ocsf\nocsf_version: \"1.10.0\"\nmatch_values:\n  - {extra}\nparser_vrl: |\n  . = {{ \"class_uid\": 6003, \"time\": 1700000000000 }}\n"
                ),
            )
            .unwrap();
        }

        let builtin_keys = collect_builtin_parser_keys(std::slice::from_ref(&builtin_dir));
        assert!(builtin_keys.contains("linux_journald"));
        assert!(builtin_keys.contains("linux_journald_ocsf"));
        assert!(builtin_keys.contains("apache_access"));
        assert!(builtin_keys.contains("zeek_dns"));
        assert!(builtin_keys.contains("okta_system_log"));
        assert!(!builtin_keys.contains("proxmox_journald"));

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let make_offered = |route_key: &str| UnassignedSource {
            route_key: route_key.to_string(),
            events_24h: 100,
            first_seen: Some(now - chrono::Duration::minutes(30)),
            last_seen: Some(now),
            convertible: true,
        };

        // Put more than MAX_AUTO_REGISTER_PER_CYCLE (5) built-in parser route keys (including
        // `match_values[1..]` aliases `zeek_dns` and `okta_system_log`) BEFORE `proxmox_journald`
        // to verify built-ins are excluded BEFORE the per-cycle cap and neither spawn orphan
        // disabled drafts nor starve genuine unassigned sources!
        let offered = vec![
            make_offered("linux_journald"),
            make_offered("linux_journald_ocsf"),
            make_offered("apache_access"),
            make_offered("zeek_dns"),
            make_offered("okta_system_log"),
            make_offered("syslog"),
            make_offered("aws_cloudtrail"),
            make_offered("nginx_access"),
            make_offered("proxmox_journald"),
            make_offered("custom_pve_backup"),
        ];

        let picked = select_auto_register_candidates_excluding_builtins(
            &offered,
            0,
            now_ms,
            300,
            MAX_AUTO_REGISTER_PER_CYCLE,
            MAX_AUTO_REGISTERED_PER_TENANT,
            &builtin_keys,
        );
        let keys: Vec<&str> = picked.iter().map(|c| c.route_key.as_str()).collect();
        assert_eq!(
            keys,
            vec!["proxmox_journald", "custom_pve_backup"],
            "Phase 2b must skip all built-in parser route keys and aliases without starving real unassigned feeds"
        );
    }
}
