// SPDX-License-Identifier: AGPL-3.0-or-later

//! Native `nanostore` Real-Time Signal Processor (`NAN-6027`).
//!
//! Replaces the legacy `ClickHouse MV -> signals table -> SignalProcessor -> PostgreSQL alerts`
//! pipeline with a zero-ClickHouse, sub-50ms native pipeline:
//!
//! ```text
//! OCSF 1.10.0 Ingest -> Tier0DetectionEngine (ArcSwap) -> Tier0SignalRingBuffer
//!                                                                  │
//!                      GET /internal/detections/tier0/signals ◄────┘
//!                                      │
//!                              NanoSignalProcessor
//!                         (dedup + suppression + risk weight)
//!                           ┌──────────┴──────────┐
//!                           ▼                     ▼
//!              POST /ingest (OCSF 1.10.0       PostgreSQL `alerts` +
//!               class_uid = 2004 Finding)      `detection_matches` +
//!                                              Cases / Shadow / Webhooks
//! ```
//!
//! Also unifies Tier-1 scheduled / 72h late-arrival back-check alerts (`NanoDetectionAlert`)
//! through the same risk scoring, suppression, PostgreSQL persistence, and OCSF `2004` emission.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Result};
use chrono::{DateTime, NaiveDate, Utc};
use futures::{stream, StreamExt};
pub use nano_spool::detection::{classify_npl_tier, DetectionTier};
use nano_spool::detection::{
    is_tier0_throttle_warning_signal, RuleLoadReport, Tier0IngestClient, Tier0RuleSpec,
    Tier0Signal, DEFAULT_TIER0_DRAIN_LIMIT, MAX_TIER0_DRAIN_LIMIT,
};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::db::pg_text::{pg_safe_str, pg_safe_string, sanitize_json_for_pg};
use nanosiem_core::db::repository::alerts::{compute_event_hash_of, distinct_source_types_of};
use nanosiem_core::db::repository::detection_rules::DetectionRuleRepositoryError;
use nanosiem_core::db::repository::{AlertRepository, AlertRepositoryError, DetectionRuleRepository};
use nanosiem_core::detection::match_payload::bound_match_events;
use nanosiem_core::detection::risk::{score_rule_match, RiskResult, ScoreCalculator};
use nanosiem_core::extensions::{
    AlertCasePermissions, CaseGroupingHook, NoopCaseGroupingHook, NoopShadowInvestigationHook,
    ShadowInvestigationHook,
};
use nanosiem_core::models::{
    Alert, AlertMode, DetectionMode, DetectionRule, NewAlert, RuleMode, Severity,
};
use nanosiem_core::schema::entities::alert_primary_entity;
use nanosiem_core::schema::OcsfProfile;
use nanosiem_core::webhooks::models::alert_kind_to_event_type;
use nanosiem_core::webhooks::service::passes_severity_filter;
use nanosiem_core::webhooks::{Webhook, WebhookService};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use super::detections::{bucket_floor_ms, NanoDetectionAlert};
use super::risk_audit::{
    build_ocsf_detection_finding_2004, extract_origin_source_types,
    extract_risk_entity_from_alert, infer_risk_entity_type_for_rows, resolve_nano_ocsf_ingest_url,
    DetectionFinding2004Input,
};

/// Default Tier-0 signal drain interval in milliseconds (`250 ms` for real-time responsiveness).
pub const DEFAULT_SIGNAL_POLL_INTERVAL_MS: u64 = 250;
/// Default Tier-0 rule sync cadence in seconds (`5 s`, plus immediate sync on rule changes).
pub const DEFAULT_TIER0_RULE_SYNC_SECS: u64 = 5;
/// Default Grouped real-time suppression window in seconds (matches `SignalProcessor`'s 60s bucket).
pub const DEFAULT_SUPPRESSION_WINDOW_SECS: u64 = 60;
/// Default capacity of the bounded in-memory suppression & dedup cache.
pub const DEFAULT_SIGNAL_DEDUP_CACHE_CAPACITY: usize = 100_000;

/// Maximum pages drained per ingest endpoint in one `drain_and_process_once` tick so caught-up
/// loops bound per-tick work cleanly under heavy bursts (P1-9).
const MAX_DRAIN_PAGES_PER_TICK: usize = 64;

/// Default fallback lookback (15 minutes) used when estimating a Tier-0 gap start before the first
/// successful drain timestamp was recorded (`A4.2`).
const DEFAULT_TIER0_GAP_FALLBACK_MS: i64 = 15 * 60 * 1_000;
/// Safety overlap behind the last healthy drain timestamp when computing a Tier-0 gap start (`A4.2`).
const TIER0_GAP_OVERLAP_MS: i64 = 5_000;
/// Minimum interval between best-effort `/internal/detections/tier0/status` breaker checks (`A4.6`).
const TIER0_STATUS_POLL_INTERVAL_MS: i64 = 5_000;

/// Default bounded retry attempts for posting OCSF `2004` Detection Findings (`A4.3`).
pub const DEFAULT_FINDINGS_RETRY_ATTEMPTS: usize = 3;
/// Default initial backoff (ms) between retries when posting OCSF `2004` Detection Findings (`A4.3`).
pub const DEFAULT_FINDINGS_RETRY_BASE_BACKOFF_MS: u64 = 50;

/// Maximum concurrent post-alert case grouping / webhook hook lanes (`buffer_unordered`).
/// Scaled down automatically on smaller PG pools (`(pool_max_connections / 4).clamp(1, 8)`) so
/// case grouping and `BatchHookCache` preloads stay comfortably within the jobs PG pool budget
/// (`Fable R1 P1-5`).
const MAX_ALERT_HOOK_CONCURRENCY: usize = 8;

/// Max rows per multi-row `INSERT INTO alerts` statement (100 * 7 = 700 bind params, well below PG's 65,535 limit).
const ALERT_BATCH_CHUNK_SIZE: usize = 100;

/// Max rows per multi-row `INSERT INTO detection_matches` statement.
const REVIEW_ROW_BATCH_CHUNK_SIZE: usize = 100;

/// Max Tier-0 durable alerts combined into one atomic PostgreSQL transaction.
const TIER0_TX_ALERT_BATCH_SIZE: usize = 50;

/// Max Tier-0 durable `LiveMatchReady` / `WindowDeduped` signals combined into one PostgreSQL transaction.
const TIER0_TX_NON_ALERT_BATCH_SIZE: usize = 64;

/// Max rows per batched `INSERT INTO nanostore_findings_outbox` `UNNEST` statement.
const OUTBOX_STORE_BATCH_CHUNK_SIZE: usize = 200;
/// Default bounded in-memory retry buffer capacity for unsent OCSF `2004` Detection Findings (`A4.3`).
pub const DEFAULT_PENDING_FINDINGS_RETRY_CAP: usize = 4_096;
/// Default cumulative estimated byte cap (`16 MiB`) for the in-memory findings retry buffer so an
/// ingest outage cannot accumulate hundreds of MiB of unsent `2004` JSONs in `nanosiem-jobs`.
pub const DEFAULT_PENDING_FINDINGS_RETRY_MAX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Default)]
struct PendingFindingsRetryQueue {
    entries: VecDeque<(Option<String>, Value, usize)>,
    total_bytes: usize,
}

/// Iteratively estimate the resident heap + inline byte footprint of one queued retry finding.
fn estimate_retry_finding_bytes(tenant_hdr: &Option<String>, root: &Value) -> usize {
    let mut total = 64usize.saturating_add(tenant_hdr.as_ref().map_or(0, String::len));
    let mut stack: Vec<&Value> = Vec::with_capacity(16);
    stack.push(root);
    while let Some(v) = stack.pop() {
        total = total.saturating_add(std::mem::size_of::<Value>());
        match v {
            Value::String(s) => {
                total = total.saturating_add(s.len());
            }
            Value::Array(arr) => {
                total = total.saturating_add(
                    arr.capacity()
                        .saturating_mul(std::mem::size_of::<Value>()),
                );
                for item in arr {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for (k, val) in map {
                    total = total.saturating_add(48usize.saturating_add(k.len()));
                    stack.push(val);
                }
            }
            _ => {}
        }
    }
    total
}

/// Estimate the start timestamp of a Tier-0 blind-spot gap window (`A4.2`, `P1-06`).
///
/// Preserves the true unclamped `last_healthy_drain_ms - TIER0_GAP_OVERLAP_MS` (clamped only at
/// `>= 1`) so delayed >24h gap markers NEVER lose their earliest uncovered hours; Tier-1 catch-up
/// bounds each individual pass via `max_catchup_secs` and narrows `gap_end_ms` across passes.
pub fn estimate_tier0_gap_start_ms(last_healthy_drain_ms: i64, now_ms: i64) -> i64 {
    if last_healthy_drain_ms > 0 && last_healthy_drain_ms < now_ms {
        last_healthy_drain_ms
            .saturating_sub(TIER0_GAP_OVERLAP_MS)
            .max(1)
    } else {
        now_ms
            .saturating_sub(DEFAULT_TIER0_GAP_FALLBACK_MS)
            .max(1)
    }
}

/// Parse a comma- or whitespace-separated list of `nanostore` ingest URLs, trimming and
/// deduplicating while preserving order (P1-9).
pub fn parse_nano_ocsf_ingest_urls(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let trimmed = part.trim().trim_end_matches('/');
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Resolve all configured `nanostore` ingest endpoints for Multi-VM Tier-0 signal draining &
/// rule fan-out (`NANO_OCSF_INGEST_URLS` takes precedence, falling back to `NANO_OCSF_INGEST_URL`
/// / `DEFAULT_NANO_OCSF_INGEST_URL` when `NANO_OCSF_DATA_DIR` is set) (P1-9).
pub fn resolve_nano_ocsf_ingest_urls() -> Vec<String> {
    if let Ok(raw) = std::env::var("NANO_OCSF_INGEST_URLS") {
        let parsed = parse_nano_ocsf_ingest_urls(&raw);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    resolve_nano_ocsf_ingest_url().into_iter().collect()
}

/// Configuration for [`NanoSignalProcessor`].
#[derive(Debug, Clone)]
pub struct NanoSignalProcessorConfig {
    /// Polling cadence for draining `GET /internal/detections/tier0/signals` (ms).
    pub poll_interval_ms: u64,
    /// Periodic rule-sync cadence for `PUT /internal/detections/tier0/rules` (secs).
    pub rule_sync_interval_secs: u64,
    /// Maximum Tier-0 signals requested per drain call.
    pub drain_batch_size: usize,
    /// Default Grouped suppression window when a rule has no `alert_cooldown_minutes` (secs).
    pub default_suppression_window_secs: u64,
    /// Maximum entries kept in the bounded in-memory suppression cache.
    pub dedup_cache_capacity: usize,
    /// Primary `nanostore` HTTP ingest URL (e.g. `http://127.0.0.1:18080/ingest`).
    pub ingest_url: Option<String>,
    /// Multi-VM list of `nanostore` ingest endpoints (`NANO_OCSF_INGEST_URLS`, P1-9).
    pub ingest_urls: Vec<String>,
}

impl Default for NanoSignalProcessorConfig {
    fn default() -> Self {
        let ingest_urls = resolve_nano_ocsf_ingest_urls();
        let ingest_url = ingest_urls.first().cloned();
        Self {
            poll_interval_ms: DEFAULT_SIGNAL_POLL_INTERVAL_MS,
            rule_sync_interval_secs: DEFAULT_TIER0_RULE_SYNC_SECS,
            drain_batch_size: DEFAULT_TIER0_DRAIN_LIMIT,
            default_suppression_window_secs: DEFAULT_SUPPRESSION_WINDOW_SECS,
            dedup_cache_capacity: DEFAULT_SIGNAL_DEDUP_CACHE_CAPACITY,
            ingest_url,
            ingest_urls,
        }
    }
}

impl NanoSignalProcessorConfig {
    /// Load configuration from environment variables and [`nano_budget::RuntimeResourceBudget`]
    /// with safe clamped defaults.
    pub fn from_env() -> Self {
        let poll_interval_ms = std::env::var("NANO_OCSF_SIGNAL_POLL_INTERVAL_MS")
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_SIGNAL_POLL_INTERVAL_MS)
            .clamp(25, 30_000);
        let rule_sync_interval_secs = std::env::var("NANO_OCSF_TIER0_RULE_SYNC_SECS")
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_TIER0_RULE_SYNC_SECS)
            .clamp(1, 300);
        let drain_batch_size = std::env::var("NANO_OCSF_SIGNAL_BATCH_SIZE")
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_TIER0_DRAIN_LIMIT)
            .clamp(1, MAX_TIER0_DRAIN_LIMIT);
        let default_suppression_window_secs = std::env::var("NANO_OCSF_SIGNAL_SUPPRESSION_SECS")
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_SUPPRESSION_WINDOW_SECS)
            .max(1);
        let dedup_cache_capacity = std::env::var("NANO_OCSF_SIGNAL_DEDUP_CACHE_CAPACITY")
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or_else(|| {
                nano_budget::RuntimeResourceBudget::detect()
                    .detection_dedup_cache_capacity()
                    .max(DEFAULT_SIGNAL_DEDUP_CACHE_CAPACITY)
            });
        let ingest_urls = resolve_nano_ocsf_ingest_urls();
        let ingest_url = ingest_urls.first().cloned();
        Self {
            poll_interval_ms,
            rule_sync_interval_secs,
            drain_batch_size,
            default_suppression_window_secs,
            dedup_cache_capacity,
            ingest_url,
            ingest_urls,
        }
    }

    /// Return all unique configured ingest endpoint URLs in deterministic order.
    pub fn effective_ingest_urls(&self) -> Vec<String> {
        let mut out = Vec::new();
        for url in &self.ingest_urls {
            let trimmed = url.trim().trim_end_matches('/');
            if !trimmed.is_empty() && !out.iter().any(|u| u == trimmed) {
                out.push(trimmed.to_string());
            }
        }
        if let Some(ref single) = self.ingest_url {
            let trimmed = single.trim().trim_end_matches('/');
            if !trimmed.is_empty() && !out.iter().any(|u| u == trimmed) {
                out.push(trimmed.to_string());
            }
        }
        out
    }
}

/// Deterministic, non-zero compact `u32` ID derived from a PostgreSQL rule UUID for
/// `OcsfRecord::matched_rule_ids` stamping.
#[inline]
pub fn rule_uuid_to_tier0_id(id: Uuid) -> u32 {
    let b = id.as_bytes();
    let hi = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    let lo = u32::from_be_bytes([b[12], b[13], b[14], b[15]]);
    let mixed = hi ^ lo.rotate_left(7);
    if mixed == 0 {
        1
    } else {
        mixed
    }
}

/// Returns `true` when `rule` should execute in-flight in `nanostore`'s Tier-0 real-time engine:
/// active (`Live` or `Alerting`), non-archived, non-retro-hunt, `logs` dataset, `RealTime`
/// detection mode, and stateless single-event nPL query (`DetectionTier::Tier0Realtime`).
pub fn is_tier0_realtime_eligible(rule: &DetectionRule) -> bool {
    if rule.archived || rule.is_retro_hunt() {
        return false;
    }
    if !matches!(rule.mode, RuleMode::Live | RuleMode::Alerting) {
        return false;
    }
    if rule.detection_mode != DetectionMode::RealTime {
        return false;
    }
    let is_logs = rule
        .dataset
        .as_deref()
        .is_none_or(|d| d.trim().is_empty() || d.eq_ignore_ascii_case("logs"));
    if !is_logs {
        return false;
    }
    matches!(classify_npl_tier(&rule.query, 1), Ok(DetectionTier::Tier0Realtime))
}

/// Map a [`Severity`] enum to its canonical lowercase wire label.
#[inline]
pub fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Informational => "informational",
    }
}

/// Convert all eligible active real-time rules from PostgreSQL into [`Tier0RuleSpec`]s for
/// `PUT /internal/detections/tier0/rules`.
pub fn build_tier0_rule_specs(rules: &[DetectionRule]) -> Vec<Tier0RuleSpec> {
    let mut specs: Vec<Tier0RuleSpec> = rules
        .iter()
        .filter(|r| is_tier0_realtime_eligible(r))
        .map(|r| {
            // Carbon-16 P0-1 + Mythos f026: EVERY rule is tenant-pinned. An explicit
            // `tenant:<id>` tag pins it there; an untagged rule is pinned to this deployment's
            // own tenant. `tenant_id: None` would make the Tier-0 engine evaluate the rule
            // against every tenant's events and raise this deployment's alerts on them.
            let tenant_id = Some(rule_tenant_scope(r));
            Tier0RuleSpec {
                rule_id: rule_uuid_to_tier0_id(r.id),
                rule_uid: r.id.to_string(),
                name: r.name.clone(),
                tenant_id,
                npl_query: r.query.clone(),
                class_uid_hint: None,
                severity: severity_label(r.severity).to_string(),
                enabled: true,
            }
        })
        .collect();
    specs.sort_by(|a, b| a.rule_uid.cmp(&b.rule_uid));
    specs
}

/// Log a structured warning (once per rule ID, bounded set) when a detection rule
/// carries malformed or conflicting reserved `tenant:` / `tenant=` tags and fails
/// closed to [`nanosiem_core::auth::INVALID_TENANT_SENTINEL`], so misconfigured or
/// legacy rules are observable without flooding hot signal loops.
fn warn_invalid_rule_tenant_tags_once(rule: &DetectionRule) {
    static WARNED_RULES: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<Uuid>>> =
        std::sync::OnceLock::new();
    const MAX_TRACKED_RULES: usize = 1024;

    let cache = WARNED_RULES.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let should_log = match cache.lock() {
        Ok(mut seen) => {
            if seen.contains(&rule.id) {
                false
            } else {
                if seen.len() >= MAX_TRACKED_RULES {
                    seen.clear();
                }
                seen.insert(rule.id);
                true
            }
        }
        Err(_) => true,
    };
    if should_log {
        tracing::warn!(
            rule_id = %rule.id,
            rule_name = %rule.name,
            "Detection rule has malformed or conflicting reserved tenant tags; failing closed to unmatchable tenant sentinel"
        );
    }
}

/// Mythos f026: the ONE tenant a detection rule may evaluate events of and raise alerts for —
/// its explicit `tenant:<id>` / `tenant=<id>` tag (parsed by the single canonical
/// [`nanosiem_core::auth::rule_tenant_scope_from_tags`] shared with write-time tag validation),
/// else this deployment's default tenant (`NANO_TENANT_ID` -> `NANO_DEFAULT_TENANT_ID` ->
/// `"default"`, the same resolution the search path uses for unscoped callers). Never "all tenants".
/// Malformed or conflicting reserved tenant tags fail closed to [`nanosiem_core::auth::INVALID_TENANT_SENTINEL`].
pub fn rule_tenant_scope(rule: &DetectionRule) -> String {
    match nanosiem_core::auth::rule_tenant_scope_from_tags(&rule.tags) {
        Some(t) if t == nanosiem_core::auth::INVALID_TENANT_SENTINEL => {
            warn_invalid_rule_tenant_tags_once(rule);
            t
        }
        Some(t) => nano_spool::storage::otel_store::normalize_otel_tenant(&t),
        None => nano_spool::storage::otel_store::normalize_otel_tenant(
            &crate::middleware::resolve_default_tenant_id(),
        ),
    }
}

/// Symmetric variant of [`rule_tenant_scope`] honoring an explicit `tenant:<id>` / `tenant=<id>`
/// rule tag first, then falling back to `deployment_tenant_id` (if non-empty) or the process
/// default tenant. Used by Tier-1 scheduled / back-check / retro-hunt evaluators so Tier-0 and
/// Tier-1 share identical tenant-isolation semantics.
pub fn rule_tenant_scope_with_fallback(rule: &DetectionRule, deployment_tenant_id: &str) -> String {
    match nanosiem_core::auth::rule_tenant_scope_from_tags(&rule.tags) {
        Some(t) if t == nanosiem_core::auth::INVALID_TENANT_SENTINEL => {
            warn_invalid_rule_tenant_tags_once(rule);
            t
        }
        Some(t) => nano_spool::storage::otel_store::normalize_otel_tenant(&t),
        None => {
            let trimmed = deployment_tenant_id.trim();
            let raw = if trimmed.is_empty() {
                crate::middleware::resolve_default_tenant_id()
            } else {
                trimmed.to_string()
            };
            nano_spool::storage::otel_store::normalize_otel_tenant(&raw)
        }
    }
}

/// Mythos f026: whether a drained Tier-0 signal's tenant is inside `rule`'s tenant scope.
/// A signal from any other tenant (a stale engine rule set, a mis-pinned spec, a spoofed ring
/// entry) or a rule carrying a fail-closed sentinel scope is refused before it can become an
/// alert, case or `2004` finding.
pub fn signal_tenant_in_rule_scope(rule: &DetectionRule, signal_tenant: &str) -> bool {
    let scope = rule_tenant_scope(rule);
    scope != nanosiem_core::auth::INVALID_TENANT_SENTINEL
        && nano_spool::storage::otel_store::normalize_otel_tenant(signal_tenant)
            .eq_ignore_ascii_case(&scope)
}

/// Compute a deterministic SHA-256 fingerprint over a rule set so the sync loop only pushes
/// `PUT /internal/detections/tier0/rules` when rule definitions actually change.
pub fn tier0_rules_fingerprint(specs: &[Tier0RuleSpec]) -> String {
    let mut hasher = Sha256::new();
    for s in specs {
        hasher.update(s.rule_id.to_le_bytes());
        hasher.update((s.rule_uid.len() as u64).to_le_bytes());
        hasher.update(s.rule_uid.as_bytes());
        hasher.update((s.name.len() as u64).to_le_bytes());
        hasher.update(s.name.as_bytes());
        hasher.update((s.npl_query.len() as u64).to_le_bytes());
        hasher.update(s.npl_query.as_bytes());
        hasher.update((s.severity.len() as u64).to_le_bytes());
        hasher.update(s.severity.as_bytes());
        hasher.update([u8::from(s.enabled)]);
        if let Some(ref tid) = s.tenant_id {
            hasher.update((tid.len() as u64).to_le_bytes());
            hasher.update(tid.as_bytes());
        } else {
            hasher.update(0u64.to_le_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

/// Deterministic SHA-256 dedup key matching `SignalProcessor`'s namespace semantics:
/// `kind` separates `"live"` bake-in from `"alert"` production so promotion never suppresses
/// the first real alert (audit D17), and `tenant_id` isolates multi-tenant alerts so Tenant A
/// can never suppress Tenant B (P1-8).
pub fn compute_signal_dedup_hash(
    kind: &str,
    tenant_id: Option<&str>,
    rule_id: Uuid,
    entity_field: &str,
    entity: &str,
    bucket_start_ms: i64,
) -> String {
    let canonical_tenant = tenant_id
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or("default");
    let mut hasher = Sha256::new();
    for part in [
        kind.as_bytes(),
        canonical_tenant.as_bytes(),
        rule_id.as_bytes(),
        entity_field.as_bytes(),
        entity.as_bytes(),
    ] {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
        hasher.update(b"\x00");
    }
    hasher.update(bucket_start_ms.to_le_bytes());
    hex::encode(hasher.finalize())
}

/// Minimum in-memory suppression retention (30 minutes) for RealTime signal hashes whose bucket
/// timestamp or event ID is already encoded inside the hash, ensuring the 15-minute Tier-1
/// periodic safety-net sweep (`NANO_TIER0_SAFETY_RECONCILE_SECS=900`) never double-fires even
/// for `RuleMode::Live` rules (which do not insert into PostgreSQL `alerts`).
const REALTIME_SAFETY_NET_SUPPRESSION_FLOOR_MS: i64 = 30 * 60 * 1_000;

/// Canonical per-event dedup hash shared across Tier-0 and Tier-1 for `AlertMode::PerEvent`.
///
/// Prefers the canonical record `event_id` (`OcsfRecord::id` / `_id` / `id`) so Tier-0 nested
/// JSON and Tier-1 flattened columnar rows for the exact same OCSF event produce byte-identical
/// hashes while distinct events never suppress each other.
pub fn compute_per_event_signal_dedup_hash(
    kind: &str,
    tenant_id: Option<&str>,
    rule_id: Uuid,
    event_id: Option<&str>,
    events: &[Value],
) -> String {
    if let Some(eid) = event_id.map(str::trim).filter(|s| !s.is_empty()) {
        compute_signal_dedup_hash(kind, tenant_id, rule_id, "_event_id", eid, 0)
    } else {
        compute_event_hash_of(events)
    }
}

fn extract_matched_event_id(events: &[Value]) -> Option<String> {
    for ev in events {
        for key in ["_id", "id"] {
            if let Some(s) = ev
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn extract_matched_event_time_ms(events: &[Value]) -> Option<i64> {
    let mut max_ts: Option<i64> = None;
    for ev in events {
        for key in ["event_time_ms", "time", "timestamp", "_time"] {
            let parsed = ev.get(key).and_then(|v| match v {
                Value::Number(n) => n.as_i64().map(|raw| {
                    if raw.abs() < 100_000_000_000 {
                        raw.saturating_mul(1_000)
                    } else {
                        raw
                    }
                }),
                Value::String(s) => s
                    .trim()
                    .parse::<i64>()
                    .ok()
                    .map(|raw| {
                        if raw.abs() < 100_000_000_000 {
                            raw.saturating_mul(1_000)
                        } else {
                            raw
                        }
                    })
                    .or_else(|| {
                        chrono::DateTime::parse_from_rfc3339(s.trim())
                            .ok()
                            .map(|dt| dt.timestamp_millis())
                    }),
                _ => None,
            });
            if let Some(ts) = parsed {
                max_ts = Some(max_ts.map_or(ts, |prev| prev.max(ts)));
                break;
            }
        }
    }
    max_ts
}

/// Effective suppression / grouping window for `rule` in seconds.
///
/// Uses `rule.alert_cooldown_minutes * 60` when explicitly configured (`> 0`), otherwise falls
/// back to `default_secs.max(1)` (60s, matching `SignalProcessor::REALTIME_DEDUP_BUCKET_SECS`).
#[inline]
pub fn effective_suppression_window_secs(rule: &DetectionRule, default_secs: u64) -> u64 {
    rule.alert_cooldown_minutes
        .filter(|&m| m > 0)
        .map(|m| (m as u64).saturating_mul(60))
        .unwrap_or_else(|| default_secs.max(1))
}

/// Outcome of evaluating a single signal or Tier-1 match in [`NanoSignalEvaluator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NanoSignalOutcome {
    /// Alerting rule produced a new alert + OCSF `2004` finding.
    AlertReady,
    /// Live bake-in rule matched (record stats + OCSF `2004` finding, never create alert/case).
    LiveMatchReady,
    /// Grouped rule already emitted for `(kind, rule, entity, suppression_window)`.
    WindowDeduped,
    /// Rule mode is `Staging` or `Paused` (must not emit alerts or findings).
    ModeSkipped,
    /// Rule is archived or no longer exists.
    RuleMissing,
}

/// Evaluated action plan produced by [`NanoSignalEvaluator`] prior to I/O persistence.
#[derive(Debug, Clone)]
pub struct NanoSignalPlan {
    pub outcome: NanoSignalOutcome,
    pub rule_id: Uuid,
    pub rule_name: String,
    pub severity: Severity,
    pub alert_mode: AlertMode,
    pub rule_mode: RuleMode,
    pub match_count: u64,
    pub matched_events: Vec<Value>,
    pub dedup_hash: Option<String>,
    /// Deferred suppression claim `(key, expires_at_ms)` committed into `NanoSignalEvaluator`
    /// ONLY AFTER durable PostgreSQL alert persistence succeeds (P1-9).
    pub pending_suppression_claim: Option<(String, i64)>,
    pub risk_result: RiskResult,
    pub risk_entity_type: String,
    pub origin_source_types: Vec<String>,
    pub tenant_id: Option<String>,
    /// Pre-built OCSF `1.10.0` `class_uid = 2004` (`Detection Finding`) JSON payload.
    pub finding_2004: Option<Value>,
}

/// Bounded FIFO suppression cache preventing duplicate alerts within a rule's suppression window
/// while bounding memory strictly to `capacity`.
struct BoundedSuppressionCache {
    capacity: usize,
    entries: HashMap<String, i64>,
    order: VecDeque<String>,
}

impl BoundedSuppressionCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns `true` if `key` is currently suppressed at `now_ms` without mutating cache state.
    fn is_suppressed(&self, key: &str, now_ms: i64) -> bool {
        if self.capacity == 0 {
            return false;
        }
        self.entries
            .get(key)
            .is_some_and(|&existing_exp| now_ms < existing_exp)
    }

    /// Commit `key` into the suppression cache until `expires_at_ms` (after durable PG write).
    fn commit(&mut self, key: String, expires_at_ms: i64) {
        if self.capacity == 0 {
            return;
        }
        if self.entries.contains_key(&key) {
            self.entries.insert(key, expires_at_ms);
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.entries.insert(key.clone(), expires_at_ms);
        self.order.push_back(key);
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Pure, database-free signal evaluator enforcing `SignalProcessor` semantics:
/// mode gating (`Staging`/`Paused`/`Archived`), risk scoring (`ScoreCalculator` + `risk_modifiers`
/// + `global_weight`), entity attribution, deterministic dedup + suppression windows, and
/// OCSF `1.10.0` `class_uid = 2004` (`Detection Finding`) construction.
pub struct NanoSignalEvaluator {
    score_calculator: ScoreCalculator,
    default_suppression_window_secs: u64,
    suppression_cache: BoundedSuppressionCache,
}

impl std::fmt::Debug for NanoSignalEvaluator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NanoSignalEvaluator")
            .field(
                "default_suppression_window_secs",
                &self.default_suppression_window_secs,
            )
            .field("suppression_cache_len", &self.suppression_cache.len())
            .finish()
    }
}

impl NanoSignalEvaluator {
    pub fn new(default_suppression_window_secs: u64, dedup_cache_capacity: usize) -> Self {
        Self {
            score_calculator: ScoreCalculator::new().with_profile(Arc::new(OcsfProfile::new())),
            default_suppression_window_secs: default_suppression_window_secs.max(1),
            suppression_cache: BoundedSuppressionCache::new(dedup_cache_capacity),
        }
    }

    pub fn suppression_cache_len(&self) -> usize {
        self.suppression_cache.len()
    }

    /// Commit a deferred suppression claim returned by `evaluate_*_uncommitted` once durable PG
    /// persistence has succeeded (P1-9).
    pub fn commit_suppression(&mut self, claim: (String, i64)) {
        self.suppression_cache.commit(claim.0, claim.1);
    }

    /// Evaluate a real-time Tier-0 signal against its [`DetectionRule`], committing any Grouped
    /// suppression window immediately (for standalone / synchronous evaluation).
    pub fn evaluate_tier0_signal(
        &mut self,
        rule: &DetectionRule,
        signal: &Tier0Signal,
        global_weight: f64,
        now: DateTime<Utc>,
    ) -> NanoSignalPlan {
        self.evaluate_tier0_signal_impl(rule, signal, global_weight, now, true, false)
    }

    /// Evaluate a real-time Tier-0 signal WITHOUT committing its suppression claim into
    /// `suppression_cache` yet — callers must call [`Self::commit_suppression`] ONLY AFTER
    /// durable PostgreSQL persistence succeeds (P1-9).
    pub fn evaluate_tier0_signal_uncommitted(
        &mut self,
        rule: &DetectionRule,
        signal: &Tier0Signal,
        global_weight: f64,
        now: DateTime<Utc>,
    ) -> NanoSignalPlan {
        self.evaluate_tier0_signal_impl(rule, signal, global_weight, now, false, false)
    }

    /// Reconstruct the deterministic Alerting-mode dedup hash, matched events, and class 2004
    /// finding for a rule that was archived or switched out of Alerting mode (including demoted
    /// `Alerting -> Live`) AFTER an alert row was already inserted (`P1-05`). Never mutates
    /// `suppression_cache` and ignores in-memory suppression so recovery always carries the full
    /// `finding_2004` payload and `dedup_hash`.
    pub fn evaluate_tier0_signal_for_existing_alert_recovery(
        &mut self,
        rule: &DetectionRule,
        signal: &Tier0Signal,
        global_weight: f64,
        now: DateTime<Utc>,
    ) -> NanoSignalPlan {
        let mut synthetic = rule.clone();
        synthetic.archived = false;
        synthetic.mode = RuleMode::Alerting;
        let mut plan =
            self.evaluate_tier0_signal_impl(&synthetic, signal, global_weight, now, false, true);
        plan.pending_suppression_claim = None;
        plan
    }

    fn evaluate_tier0_signal_impl(
        &mut self,
        rule: &DetectionRule,
        signal: &Tier0Signal,
        global_weight: f64,
        now: DateTime<Utc>,
        commit_immediately: bool,
        ignore_suppression: bool,
    ) -> NanoSignalPlan {
        if rule.archived {
            return empty_plan(rule, NanoSignalOutcome::RuleMissing);
        }
        if matches!(rule.mode, RuleMode::Staging | RuleMode::Paused) {
            return empty_plan(rule, NanoSignalOutcome::ModeSkipped);
        }
        // Mythos f026: fail closed on a cross-tenant signal — for this tenant the rule does not
        // exist, so it is dropped exactly like a missing rule (no alert, no case, no finding).
        if !signal_tenant_in_rule_scope(rule, &signal.tenant_id) {
            tracing::warn!(
                rule_id = %rule.id,
                signal_tenant = %signal.tenant_id,
                "dropping Tier-0 signal outside the rule's tenant scope"
            );
            return empty_plan(rule, NanoSignalOutcome::RuleMissing);
        }

        let mut event = signal.matched_event.clone();
        sanitize_json_for_pg(&mut event);
        if let Some(obj) = event.as_object_mut() {
            obj.insert("_nano_detected_at".to_string(), json!(now.to_rfc3339()));
            obj.insert("_nano_detection_engine".to_string(), json!("nanostore"));
            obj.insert("_nano_tier".to_string(), json!("tier0_realtime"));
            obj.insert("_nano_signal_seq".to_string(), json!(signal.seq));
            if !signal.source_type.is_empty()
                && !obj.contains_key("source_type")
                && !nanosiem_core::auth::is_reserved_source_type(&signal.source_type)
            {
                obj.insert("source_type".to_string(), json!(signal.source_type));
            }
        }
        let events_vec = vec![event];

        let (mut risk_result, risk_entity_type, query_risk_winning_idx) =
            self.compute_risk_and_entity(rule, "", &events_vec, global_weight);
        risk_result.entity = pg_safe_string(std::mem::take(&mut risk_result.entity));

        let mut origin_source_types = extract_origin_source_types(&events_vec);
        let sig_src = signal.source_type.trim().to_ascii_lowercase();
        if !sig_src.is_empty()
            && !nanosiem_core::auth::is_reserved_source_type(&sig_src)
            && !origin_source_types.iter().any(|s| s == &sig_src)
        {
            origin_source_types.push(sig_src);
            origin_source_types.sort();
        }

        let tenant_opt = (!signal.tenant_id.trim().is_empty() && signal.tenant_id != "default")
            .then(|| signal.tenant_id.clone());

        let kind = if matches!(rule.mode, RuleMode::Live) {
            "live"
        } else {
            "alert"
        };

        let (dedup_hash, pending_suppression_claim, suppressed) = match rule.alert_mode {
            AlertMode::Grouped => {
                let window_secs =
                    effective_suppression_window_secs(rule, self.default_suppression_window_secs);
                let window_ms = (window_secs as i64).saturating_mul(1_000);
                let bucket_start_ms = bucket_floor_ms(signal.event_time_ms, window_ms);
                let field = risk_result.entity_field.as_deref().unwrap_or_default();
                let hash = compute_signal_dedup_hash(
                    kind,
                    tenant_opt.as_deref(),
                    rule.id,
                    field,
                    &risk_result.entity,
                    bucket_start_ms,
                );
                let now_ms = now.timestamp_millis();
                // Keep this exact `(rule, entity, bucket_start_ms)` hash suppressed at least
                // through the 15-minute Tier-1 safety-net sweep; the next bucket carries a
                // distinct `bucket_start_ms` and fires immediately without interference.
                let retain_ms = window_ms.max(REALTIME_SAFETY_NET_SUPPRESSION_FLOOR_MS);
                let expires_at_ms = bucket_start_ms
                    .saturating_add(retain_ms)
                    .max(now_ms.saturating_add(retain_ms));
                if !ignore_suppression && self.suppression_cache.is_suppressed(&hash, now_ms) {
                    (Some(hash), None, true)
                } else if !ignore_suppression && commit_immediately {
                    self.suppression_cache.commit(hash.clone(), expires_at_ms);
                    (Some(hash), None, false)
                } else if !ignore_suppression {
                    (Some(hash.clone()), Some((hash, expires_at_ms)), false)
                } else {
                    (Some(hash), None, false)
                }
            }
            AlertMode::PerEvent => {
                let event_id =
                    (!signal.event_id.trim().is_empty()).then_some(signal.event_id.as_str());
                let hash = compute_per_event_signal_dedup_hash(
                    kind,
                    tenant_opt.as_deref(),
                    rule.id,
                    event_id,
                    &events_vec,
                );
                let now_ms = now.timestamp_millis();
                let expires_at_ms = now_ms.saturating_add(REALTIME_SAFETY_NET_SUPPRESSION_FLOOR_MS);
                if !ignore_suppression
                    && event_id.is_some()
                    && self.suppression_cache.is_suppressed(&hash, now_ms)
                {
                    (Some(hash), None, true)
                } else if !ignore_suppression && event_id.is_some() && commit_immediately {
                    self.suppression_cache.commit(hash.clone(), expires_at_ms);
                    (Some(hash), None, false)
                } else if !ignore_suppression && event_id.is_some() {
                    (Some(hash.clone()), Some((hash, expires_at_ms)), false)
                } else {
                    (Some(hash), None, false)
                }
            }
        };

        if suppressed {
            return NanoSignalPlan {
                outcome: NanoSignalOutcome::WindowDeduped,
                rule_id: rule.id,
                rule_name: rule.name.clone(),
                severity: rule.severity,
                alert_mode: rule.alert_mode,
                rule_mode: rule.mode,
                match_count: 1,
                matched_events: events_vec,
                dedup_hash,
                pending_suppression_claim: None,
                risk_result,
                risk_entity_type,
                origin_source_types,
                tenant_id: tenant_opt,
                finding_2004: None,
            };
        }

        let (outcome, signal_type, rule_mode_str, detection_path) = match rule.mode {
            RuleMode::Alerting => (
                NanoSignalOutcome::AlertReady,
                "alert",
                "alerting",
                "nanostore_realtime",
            ),
            RuleMode::Live => (
                NanoSignalOutcome::LiveMatchReady,
                "detection_match",
                "live",
                "nanostore_realtime_live",
            ),
            RuleMode::Staging | RuleMode::Paused => {
                return empty_plan(rule, NanoSignalOutcome::ModeSkipped);
            }
        };

        // P2-7: RuleMode::Live bake-in findings must stamp risk_score = 0 so they never inflate
        // production entity risk scores while preserving `risk_result.weighted_score` for tuning.
        let finding_risk_score = if matches!(rule.mode, RuleMode::Live) {
            0
        } else {
            risk_result.weighted_score
        };

        let finding_uid = Uuid::now_v7().to_string();
        let severity_str = severity_label(rule.severity);
        let mut finding_2004 = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: &finding_uid,
            rule_id: &rule.id.to_string(),
            rule_name: &rule.name,
            severity: severity_str,
            risk_score: finding_risk_score,
            risk_entity: &risk_result.entity,
            risk_entity_type: &risk_entity_type,
            risk_entity_field: risk_result.entity_field.as_deref(),
            detection_path,
            signal_type,
            rule_mode: rule_mode_str,
            is_late_arrival_backcheck: false,
            dedup_hash: dedup_hash.as_deref().unwrap_or_default(),
            match_count: 1,
            event_time_ms: signal.event_time_ms,
            matched_rows: &events_vec,
            origin_source_types: &origin_source_types,
            mitre_tactics: &rule.mitre_tactics,
            mitre_techniques: &rule.mitre_techniques,
            tenant_id: tenant_opt.as_deref(),
        });
        if query_risk_winning_idx.is_some() {
            sync_finding_query_risk_factors(&mut finding_2004, &risk_result.factors);
        }

        NanoSignalPlan {
            outcome,
            rule_id: rule.id,
            rule_name: rule.name.clone(),
            severity: rule.severity,
            alert_mode: rule.alert_mode,
            rule_mode: rule.mode,
            match_count: 1,
            matched_events: events_vec,
            dedup_hash,
            pending_suppression_claim,
            risk_result,
            risk_entity_type,
            origin_source_types,
            tenant_id: tenant_opt,
            finding_2004: Some(finding_2004),
        }
    }

    /// Evaluate a Tier-1 scheduled or 72h late-arrival back-check match ([`NanoDetectionAlert`])
    /// through the unified scoring, suppression, and OCSF `1.10.0` `2004` builder.
    pub fn evaluate_tier1_alert(
        &mut self,
        rule: &DetectionRule,
        alert: &NanoDetectionAlert,
        global_weight: f64,
        now: DateTime<Utc>,
    ) -> NanoSignalPlan {
        self.evaluate_tier1_alert_impl(rule, alert, global_weight, now, true)
    }

    /// Deferred-commit variant of [`Self::evaluate_tier1_alert`] (P1-9).
    pub fn evaluate_tier1_alert_uncommitted(
        &mut self,
        rule: &DetectionRule,
        alert: &NanoDetectionAlert,
        global_weight: f64,
        now: DateTime<Utc>,
    ) -> NanoSignalPlan {
        self.evaluate_tier1_alert_impl(rule, alert, global_weight, now, false)
    }

    fn evaluate_tier1_alert_impl(
        &mut self,
        rule: &DetectionRule,
        alert: &NanoDetectionAlert,
        global_weight: f64,
        now: DateTime<Utc>,
        commit_immediately: bool,
    ) -> NanoSignalPlan {
        if rule.archived {
            return empty_plan(rule, NanoSignalOutcome::RuleMissing);
        }
        if matches!(rule.mode, RuleMode::Staging | RuleMode::Paused) {
            return empty_plan(rule, NanoSignalOutcome::ModeSkipped);
        }

        let mut matched_json = alert.to_matched_events_json();
        sanitize_json_for_pg(&mut matched_json);
        let events_vec = match matched_json {
            Value::Array(arr) => arr,
            other => vec![other],
        };

        let (mut risk_result, risk_entity_type, query_risk_winning_idx) =
            self.compute_risk_and_entity(rule, &alert.entity_key, &events_vec, global_weight);
        risk_result.entity = pg_safe_string(std::mem::take(&mut risk_result.entity));

        let origin_source_types = extract_origin_source_types(&events_vec);
        let kind = if matches!(rule.mode, RuleMode::Live) {
            "live"
        } else {
            "alert"
        };

        // For RealTime rules evaluated via Tier-1 (15m periodic safety-net, gap catch-up, or
        // RealTime fallback), compute the EXACT SAME dedup hash format as Tier-0 so neither the
        // shared in-memory `suppression_cache` nor PostgreSQL `ON CONFLICT (rule_id, event_hash)`
        // ever double-fires an alert or `2004` finding already emitted by Tier-0!
        let (effective_dedup_hash, pending_suppression_claim, suppressed) =
            if rule.detection_mode == DetectionMode::RealTime {
                let now_ms = now.timestamp_millis();
                match rule.alert_mode {
                    AlertMode::Grouped => {
                        let window_secs = effective_suppression_window_secs(
                            rule,
                            self.default_suppression_window_secs,
                        );
                        let window_ms = (window_secs as i64).saturating_mul(1_000);
                        let event_ts_ms = extract_matched_event_time_ms(&events_vec)
                            .unwrap_or(alert.window_bucket_start_ms);
                        let bucket_start_ms = bucket_floor_ms(event_ts_ms, window_ms);
                        let field = risk_result.entity_field.as_deref().unwrap_or_default();
                        let hash = compute_signal_dedup_hash(
                            kind,
                            alert.tenant_id.as_deref(),
                            rule.id,
                            field,
                            &risk_result.entity,
                            bucket_start_ms,
                        );
                        let retain_ms = window_ms.max(REALTIME_SAFETY_NET_SUPPRESSION_FLOOR_MS);
                        let expires_at_ms = bucket_start_ms
                            .saturating_add(retain_ms)
                            .max(now_ms.saturating_add(retain_ms));
                        if self.suppression_cache.is_suppressed(&hash, now_ms) {
                            (hash, None, true)
                        } else if commit_immediately {
                            self.suppression_cache.commit(hash.clone(), expires_at_ms);
                            (hash, None, false)
                        } else {
                            let claim = (hash.clone(), expires_at_ms);
                            (hash, Some(claim), false)
                        }
                    }
                    AlertMode::PerEvent => {
                        let event_id = extract_matched_event_id(&events_vec);
                        let hash = compute_per_event_signal_dedup_hash(
                            kind,
                            alert.tenant_id.as_deref(),
                            rule.id,
                            event_id.as_deref(),
                            &events_vec,
                        );
                        let expires_at_ms =
                            now_ms.saturating_add(REALTIME_SAFETY_NET_SUPPRESSION_FLOOR_MS);
                        if event_id.is_some() && self.suppression_cache.is_suppressed(&hash, now_ms)
                        {
                            (hash, None, true)
                        } else if event_id.is_some() && commit_immediately {
                            self.suppression_cache.commit(hash.clone(), expires_at_ms);
                            (hash, None, false)
                        } else if event_id.is_some() {
                            let claim = (hash.clone(), expires_at_ms);
                            (hash, Some(claim), false)
                        } else {
                            (hash, None, false)
                        }
                    }
                }
            } else if matches!(rule.alert_mode, AlertMode::Grouped)
                && !alert.is_late_arrival_backcheck
                && rule.alert_cooldown_minutes.is_some_and(|m| m > 0)
            {
                // Honor optional `alert_cooldown_minutes` suppression window on Tier-1 Grouped
                // scheduled rules (while preserving NanoOcsfDetectionRunner's `alert.dedup_hash`).
                let cooldown_ms = (rule.alert_cooldown_minutes.unwrap_or(0) as i64)
                    .saturating_mul(60_000)
                    .max(60_000);
                let bucket_start_ms = bucket_floor_ms(alert.window_end_ms, cooldown_ms);
                let field = risk_result.entity_field.as_deref().unwrap_or_default();
                let cooldown_key = compute_signal_dedup_hash(
                    kind,
                    alert.tenant_id.as_deref(),
                    rule.id,
                    field,
                    &risk_result.entity,
                    bucket_start_ms,
                );
                let now_ms = now.timestamp_millis();
                let expires_at_ms = now_ms.saturating_add(cooldown_ms);
                if self.suppression_cache.is_suppressed(&cooldown_key, now_ms) {
                    (alert.dedup_hash.clone(), None, true)
                } else if commit_immediately {
                    self.suppression_cache.commit(cooldown_key, expires_at_ms);
                    (alert.dedup_hash.clone(), None, false)
                } else {
                    (
                        alert.dedup_hash.clone(),
                        Some((cooldown_key, expires_at_ms)),
                        false,
                    )
                }
            } else {
                (alert.dedup_hash.clone(), None, false)
            };

        if suppressed {
            return NanoSignalPlan {
                outcome: NanoSignalOutcome::WindowDeduped,
                rule_id: rule.id,
                rule_name: rule.name.clone(),
                severity: rule.severity,
                alert_mode: rule.alert_mode,
                rule_mode: rule.mode,
                match_count: alert.match_count.max(1),
                matched_events: events_vec,
                dedup_hash: Some(effective_dedup_hash),
                pending_suppression_claim: None,
                risk_result,
                risk_entity_type,
                origin_source_types,
                tenant_id: alert.tenant_id.clone(),
                finding_2004: None,
            };
        }

        let (outcome, signal_type, rule_mode_str, detection_path) = match rule.mode {
            RuleMode::Alerting => (
                NanoSignalOutcome::AlertReady,
                "alert",
                "alerting",
                if alert.is_late_arrival_backcheck {
                    "nanostore_backcheck"
                } else {
                    "nanostore_scheduled"
                },
            ),
            RuleMode::Live => (
                NanoSignalOutcome::LiveMatchReady,
                "detection_match",
                "live",
                if alert.is_late_arrival_backcheck {
                    "nanostore_backcheck"
                } else {
                    "nanostore_live"
                },
            ),
            RuleMode::Staging | RuleMode::Paused => {
                return empty_plan(rule, NanoSignalOutcome::ModeSkipped);
            }
        };

        let finding_risk_score = if matches!(rule.mode, RuleMode::Live) {
            0
        } else {
            risk_result.weighted_score
        };

        let finding_uid = Uuid::now_v7().to_string();
        let severity_str = severity_label(rule.severity);
        let mut finding_2004 = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: &finding_uid,
            rule_id: &rule.id.to_string(),
            rule_name: &rule.name,
            severity: severity_str,
            risk_score: finding_risk_score,
            risk_entity: &risk_result.entity,
            risk_entity_type: &risk_entity_type,
            risk_entity_field: risk_result.entity_field.as_deref(),
            detection_path,
            signal_type,
            rule_mode: rule_mode_str,
            is_late_arrival_backcheck: alert.is_late_arrival_backcheck,
            dedup_hash: &effective_dedup_hash,
            match_count: alert.match_count.max(1),
            event_time_ms: alert.window_end_ms,
            matched_rows: &events_vec,
            origin_source_types: &origin_source_types,
            mitre_tactics: &rule.mitre_tactics,
            mitre_techniques: &rule.mitre_techniques,
            tenant_id: alert.tenant_id.as_deref(),
        });
        if query_risk_winning_idx.is_some() {
            sync_finding_query_risk_factors(&mut finding_2004, &risk_result.factors);
        }
        if alert.scan_truncated {
            stamp_scan_truncated(&mut finding_2004, &rule.name);
        }

        NanoSignalPlan {
            outcome,
            rule_id: rule.id,
            rule_name: rule.name.clone(),
            severity: rule.severity,
            alert_mode: rule.alert_mode,
            rule_mode: rule.mode,
            match_count: alert.match_count.max(1),
            matched_events: events_vec,
            dedup_hash: Some(effective_dedup_hash),
            pending_suppression_claim,
            risk_result,
            risk_entity_type,
            origin_source_types,
            tenant_id: alert.tenant_id.clone(),
            finding_2004: Some(finding_2004),
        }
    }

    fn compute_risk_and_entity(
        &self,
        rule: &DetectionRule,
        entity_key: &str,
        events: &[Value],
        global_weight: f64,
    ) -> (RiskResult, String, Option<usize>) {
        let clamped_weight = global_weight.clamp(0.0, 1.0);
        // Honor query-derived `| risk` scores (stateless piped Tier-0 real-time rules or Tier-1
        // RBA queries) before falling back to static rule score / severity defaults (NAN-6073).
        // Track the winning event index so `explicit_entity_type` and `risk_factors` come from
        // the exact same highest-risk event (NAN-6078 F-07).
        let winning_query_risk = events
            .iter()
            .enumerate()
            .filter(|(_, ev)| ScoreCalculator::has_query_risk_score(ev))
            .filter_map(|(idx, ev)| {
                self.score_calculator
                    .calculate_from_query_result(ev, clamped_weight)
                    .map(|r| (idx, r))
            })
            .max_by_key(|(_, r)| r.weighted_score);

        let (winning_idx, mut risk_result) = match winning_query_risk {
            Some((idx, r)) => (Some(idx), r),
            None => (
                None,
                score_rule_match(&self.score_calculator, rule, events, clamped_weight),
            ),
        };
        let extract_entity_type = |ev: &Value| {
            ev.get("risk_entity_type")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
        };
        let explicit_entity_type = match winning_idx {
            Some(idx) => events.get(idx).and_then(extract_entity_type),
            None => events.iter().find_map(extract_entity_type),
        };
        let needs_fallback = risk_result.entity.trim().is_empty()
            || risk_result.entity.trim().eq_ignore_ascii_case("unknown");
        let entity_type = if needs_fallback {
            let (fallback_entity, fallback_type, fallback_field) = extract_risk_entity_from_alert(
                rule.risk_entity_field.as_deref(),
                entity_key,
                events,
            );
            if !fallback_entity.is_empty() {
                risk_result.entity = fallback_entity;
                risk_result.entity_field = fallback_field.or(risk_result.entity_field);
                explicit_entity_type.unwrap_or(fallback_type)
            } else {
                String::new()
            }
        } else {
            explicit_entity_type.unwrap_or_else(|| {
                let target_rows: &[Value] = match winning_idx {
                    Some(idx) => events.get(idx).map(std::slice::from_ref).unwrap_or(&[]),
                    None => events,
                };
                infer_risk_entity_type_for_rows(
                    &risk_result.entity,
                    risk_result.entity_field.as_deref(),
                    target_rows,
                )
                .to_string()
            })
        };
        (risk_result, entity_type, winning_idx)
    }
}

/// Loudly mark a `2004` finding whose rule evaluation hit a candidate scan cap (for example an
/// `accumulated_risk_threshold_exceeded` run over `dataset=risk`): the finding is real, but
/// entities past the cap may not have been evaluated this run.
pub(crate) fn stamp_scan_truncated(finding_2004: &mut Value, rule_name: &str) {
    tracing::warn!(
        rule_name,
        "Detection finding emitted from a truncated candidate scan; some entities may not have been evaluated"
    );
    metrics::counter!("nanosiem_detection_findings_scan_truncated_total").increment(1);
    let Some(root) = finding_2004.as_object_mut() else {
        return;
    };
    let unmapped = root
        .entry("unmapped".to_string())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if let Some(u) = unmapped.as_object_mut() {
        u.insert("nano_scan_truncated".to_string(), json!(true));
        u.insert(
            "nano_truncation_warning".to_string(),
            json!("This rule's search hit its scan limit, so some entities may not have been checked in this run."),
        );
    }
    if let Some(meta) = root.get_mut("metadata").and_then(Value::as_object_mut) {
        let labels = meta
            .entry("labels".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = labels.as_array_mut() {
            if !arr.iter().any(|l| l == "scan_truncated") {
                arr.push(json!("scan_truncated"));
            }
        }
    }
}

fn sync_finding_query_risk_factors(finding_2004: &mut Value, factors: &[String]) {
    if let Some(root) = finding_2004.as_object_mut() {
        let cleaned: Vec<&str> = factors
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if cleaned.is_empty() {
            root.remove("risk_details");
        } else {
            root.insert("risk_details".to_string(), json!(cleaned.join("; ")));
        }
    }
}

fn empty_plan(rule: &DetectionRule, outcome: NanoSignalOutcome) -> NanoSignalPlan {
    NanoSignalPlan {
        outcome,
        rule_id: rule.id,
        rule_name: rule.name.clone(),
        severity: rule.severity,
        alert_mode: rule.alert_mode,
        rule_mode: rule.mode,
        match_count: 0,
        matched_events: Vec::new(),
        dedup_hash: None,
        pending_suppression_claim: None,
        risk_result: RiskResult::new(0, 0, String::new(), None, Vec::new()),
        risk_entity_type: String::new(),
        origin_source_types: Vec::new(),
        tenant_id: None,
        finding_2004: None,
    }
}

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

/// Coalesces per-alert/per-signal rule execution and daily stats updates across a batch so
/// `2N` serial PostgreSQL updates become at most 2 sorted `UNNEST` statements (`nano/spool` Wave 2 #2).
#[derive(Debug, Default)]
struct CoalescedRuleStats {
    /// `rule_id -> (total_matches, live_matches)`
    match_stats: BTreeMap<Uuid, (i64, i64)>,
    /// `(rule_id, utc_date) -> (match_count, alert_count)`
    daily_stats: BTreeMap<(Uuid, NaiveDate), (i64, i64)>,
}

impl CoalescedRuleStats {
    fn record_alerting(&mut self, rule_id: Uuid, date: NaiveDate, matches: i64, alerts: i64) {
        let m = matches.max(0);
        let a = alerts.max(0);
        if m > 0 {
            let entry = self.match_stats.entry(rule_id).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(m);
        }
        if m > 0 || a > 0 {
            let daily = self.daily_stats.entry((rule_id, date)).or_insert((0, 0));
            daily.0 = daily.0.saturating_add(m);
            daily.1 = daily.1.saturating_add(a);
        }
    }

    fn record_live(&mut self, rule_id: Uuid, date: NaiveDate, matches: i64) {
        let m = matches.max(0);
        if m > 0 {
            let entry = self.match_stats.entry(rule_id).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(m);
            entry.1 = entry.1.saturating_add(m);
            let daily = self.daily_stats.entry((rule_id, date)).or_insert((0, 0));
            daily.0 = daily.0.saturating_add(m);
        }
    }

    fn is_empty(&self) -> bool {
        self.match_stats.is_empty() && self.daily_stats.is_empty()
    }

    async fn flush(&mut self, rule_repo: &DetectionRuleRepository) {
        if self.is_empty() {
            return;
        }
        if !self.match_stats.is_empty() {
            let deltas: Vec<(Uuid, i64, i64)> = std::mem::take(&mut self.match_stats)
                .into_iter()
                .map(|(id, (total, live))| (id, total, live))
                .collect();
            if let Err(err) = rule_repo.batch_update_match_stats(&deltas).await {
                tracing::warn!(
                    rules = deltas.len(),
                    error = %err,
                    "Failed to flush coalesced detection rule match stats"
                );
            }
        }
        if !self.daily_stats.is_empty() {
            let deltas: Vec<(Uuid, NaiveDate, i64, i64)> = std::mem::take(&mut self.daily_stats)
                .into_iter()
                .map(|((id, date), (m, a))| (id, date, m, a))
                .collect();
            if let Err(err) = rule_repo.batch_record_daily_stats(&deltas).await {
                tracing::warn!(
                    entries = deltas.len(),
                    error = %err,
                    "Failed to flush coalesced detection daily stats"
                );
            }
        }
    }
}

/// Per-batch cache of enabled webhooks and non-public rule case groups (`nano/spool` Wave 2 #2).
///
/// Eliminates redundant `webhook_service.repo().list_enabled()` and `rule_repo.get_case_groups()`
/// queries inside per-alert hook dispatch. Transient DB failures are NEVER cached (`Fable R1 P2-5`):
/// `enabled_webhooks` stays `None` (uncached) on error so downstream dispatch falls back to live
/// lookup and retries cleanly. All PG preloads acquire permits from `alert_hook_sem` (`Fable R1 P1-5`).
#[derive(Debug, Default)]
struct BatchHookCache {
    enabled_webhooks: Option<Vec<Webhook>>,
    case_groups_by_rule: HashMap<Uuid, Option<Vec<Uuid>>>,
}

impl BatchHookCache {
    async fn preload<'a>(
        webhook_service: Option<&WebhookService>,
        rule_repo: &DetectionRuleRepository,
        pool_max_connections: u32,
        alert_hook_sem: &Arc<tokio::sync::Semaphore>,
        rules: impl IntoIterator<Item = &'a DetectionRule>,
    ) -> Self {
        let enabled_webhooks = if let Some(ws) = webhook_service {
            let _permit = alert_hook_sem.acquire().await.ok();
            match ws.repo().list_enabled().await {
                Ok(hooks) => Some(hooks),
                Err(err) => {
                    // Fable R1 P2-5: NEVER cache transient `list_enabled()` errors across the
                    // entire batch; store `None` so downstream dispatch falls back to live lookup
                    // and retries cleanly.
                    tracing::warn!(
                        error = %err,
                        "Failed to preload enabled webhooks for batch hook cache; will fall back to live lookup"
                    );
                    None
                }
            }
        } else {
            None
        };

        let non_public_ids: Vec<Uuid> = {
            let mut seen = BTreeSet::new();
            for r in rules {
                if r.case_visibility != "public" {
                    seen.insert(r.id);
                }
            }
            seen.into_iter().collect()
        };

        let mut case_groups_by_rule = HashMap::with_capacity(non_public_ids.len());
        if !non_public_ids.is_empty() {
            let concurrency = resolve_alert_hook_concurrency(pool_max_connections);
            let fetched: Vec<Option<(Uuid, Option<Vec<Uuid>>)>> = stream::iter(non_public_ids)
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
                            // P2 #12: Never cache transient DB failures as `None` (no groups)
                            // for the whole tick; omit so hook dispatch falls back to live lookup.
                            tracing::warn!(
                                rule_id = %rid,
                                error = %err,
                                "Failed to preload rule case groups for batch hook cache; will fall back to live lookup"
                            );
                            None
                        }
                    }
                })
                .buffer_unordered(concurrency)
                .collect()
                .await;
            case_groups_by_rule.extend(fetched.into_iter().flatten());
        }

        Self {
            enabled_webhooks,
            case_groups_by_rule,
        }
    }

    fn resolve_cached_case_permissions(
        &self,
        rule: &DetectionRule,
    ) -> Option<Option<AlertCasePermissions>> {
        let has_non_public_visibility = rule.case_visibility != "public";
        let has_assigned_group = rule.case_assigned_group.is_some();
        if !has_non_public_visibility && !has_assigned_group {
            return Some(None);
        }
        let group_ids = if has_non_public_visibility {
            match self.case_groups_by_rule.get(&rule.id) {
                Some(cached) => cached.clone(),
                None => return None,
            }
        } else {
            None
        };
        Some(Some(AlertCasePermissions {
            visibility: rule.case_visibility.clone(),
            group_ids,
            assigned_group: rule.case_assigned_group,
            playbook_selector_mode: rule.playbook_selector_mode.clone(),
            playbook_id: rule.playbook_id,
        }))
    }
}

/// Returns `true` when at least one cached enabled webhook matches this alert's stream category,
/// rule filter, and severity filter (avoiding an unnecessary `WebhookService::fire_alert` PG
/// round-trip when no enabled webhook subscribes to the alert).
fn any_cached_webhook_matches_alert(
    webhooks: &[Webhook],
    alert_kind: &str,
    rule_id: Uuid,
    severity_str: &str,
) -> bool {
    if webhooks.is_empty() {
        return false;
    }
    let category = alert_kind_to_event_type(alert_kind);
    webhooks.iter().any(|w| {
        w.subscribes_to(category)
            && w.passes_rule_filter(Some(rule_id))
            && passes_severity_filter(w, severity_str)
    })
}

/// Per-tick GDPR generation & active-rule snapshot cache for Tier-0 signal draining
/// (`nano/spool` Wave 2 #2, preserving `P0-09 Part C` linearizability).
///
/// Generations are loaded strictly BEFORE active GDPR rules so the cached rule set is always at
/// least as fresh as the cached generation. Every durable PG commit still verifies
/// `lock_and_verify_tenant_gdpr_generation_in_tx(&mut tx, tenant, expected_gen)` under `FOR SHARE`
/// inside PostgreSQL, so any concurrent mid-batch erasure aborts the tx, invalidates this cache,
/// and retries cleanly on the next tick.
#[derive(Debug, Default)]
struct GdprBatchCache {
    snapshot_loaded: bool,
    attempted_load: bool,
    gens: HashMap<String, i64>,
    rules_by_tenant: HashMap<String, Vec<nanosiem_core::gdpr::nanostore_jobs::GdprJobSubjectRule>>,
}

impl GdprBatchCache {
    async fn ensure_snapshot_loaded(&mut self, pool: &PgPool) {
        if self.attempted_load {
            return;
        }
        self.attempted_load = true;
        // Strict ordering: read generations FIRST, then load active rules SECOND so rules are
        // guaranteed to include every erasure committed at or before the observed generation.
        if let Ok(gens_map) =
            nanosiem_core::gdpr::nanostore_jobs::load_all_tenant_gdpr_generations(pool).await
        {
            if let Ok(rules_vec) =
                nanosiem_core::gdpr::nanostore_jobs::load_active_gdpr_job_rules(pool, None, 900)
                    .await
            {
                self.gens = gens_map;
                self.rules_by_tenant.clear();
                for r in rules_vec {
                    self.rules_by_tenant
                        .entry(r.tenant_id.clone())
                        .or_default()
                        .push(r);
                }
                self.snapshot_loaded = true;
            }
        }
    }

    fn invalidate(&mut self) {
        self.snapshot_loaded = false;
        self.attempted_load = false;
        self.gens.clear();
        self.rules_by_tenant.clear();
    }
}

/// Resolve bounded hook concurrency (`1..=8`) safely from PostgreSQL pool capacity so concurrent
/// case grouping and `BatchHookCache` preloads stay within `(pool_max / 4).clamp(1, 8)`
/// (`Fable R1 P1-5`).
fn resolve_alert_hook_concurrency(pool_max_connections: u32) -> usize {
    ((pool_max_connections / 4) as usize).clamp(1, MAX_ALERT_HOOK_CONCURRENCY)
}

/// RAII guard releasing in-flight Tier-1 suppression cooldown keys from
/// [`NanoSignalProcessor::inflight_cooldown_keys`] on completion, cancellation,
/// or panic, and waking any concurrent callers awaiting those keys (`Fable R1 P2-3`).
struct InflightCooldownKeysGuard {
    keys: Vec<String>,
    set: Arc<Mutex<HashSet<String>>>,
    notify: Arc<tokio::sync::Notify>,
}

impl Drop for InflightCooldownKeysGuard {
    fn drop(&mut self) {
        if !self.keys.is_empty() {
            let mut guard = self.set.lock().unwrap_or_else(|e| e.into_inner());
            for key in &self.keys {
                guard.remove(key);
            }
            drop(guard);
            self.notify.notify_waiters();
        }
    }
}

/// Extract ALL candidate case-grouping dimensions for an alert (`Wave 2 P0 #1`):
/// `rule.id`, every resolved `host` / `user` / `ip` value across the active schema profile AND
/// `nanosiem_core::schema::entities::resolve_all` (covering nested OCSF objects and flat UDM
/// keys), plus the rule's configured `risk_entity_field`.
///
/// Paired with [`partition_into_connected_lanes`], any two alerts sharing *any* host, user, IP,
/// risk entity, or `rule_id` (directly or transitively) serialize strictly in arrival order within
/// the same lane, while completely disjoint alerts execute concurrently.
fn alert_grouping_keys(rule: &DetectionRule, alert: &Alert) -> Vec<String> {
    use nanosiem_core::schema::entities::{resolve_all, EntityKind};
    use nanosiem_core::schema::{active_profile_from_env, EntityType, SchemaProfile, UdmProfile};

    let mut keys: Vec<String> = Vec::with_capacity(8);
    let mut seen: HashSet<String> = HashSet::with_capacity(8);
    let mut push_key = |prefix: &str, raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "-" || trimmed.eq_ignore_ascii_case("null") {
            return;
        }
        let key = format!("{prefix}:{}", trimmed.to_ascii_lowercase());
        if seen.insert(key.clone()) {
            keys.push(key);
        }
    };

    push_key("rule", &rule.id.to_string());

    if let Some(entity) =
        alert_primary_entity(rule.risk_entity_field.as_deref(), &alert.matched_events)
    {
        push_key("entity", &entity);
    }

    let profile: Arc<dyn SchemaProfile> =
        active_profile_from_env().unwrap_or_else(|_| Arc::new(UdmProfile::new()));

    let events: Vec<&serde_json::Map<String, Value>> = match &alert.matched_events {
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
        Value::Object(obj) => vec![obj],
        _ => Vec::new(),
    };

    for row in events {
        // 1. Nested OCSF + UDM entity resolution (`entities::resolve_all`) across both source and
        //    destination hosts, users, and IPs.
        for (kind, prefix) in [
            (EntityKind::SrcHost, "host"),
            (EntityKind::DestHost, "host"),
            (EntityKind::User, "user"),
            (EntityKind::DestUser, "user"),
            (EntityKind::SrcIp, "ip"),
            (EntityKind::DestIp, "ip"),
        ] {
            for val in resolve_all(row, kind) {
                push_key(prefix, &val);
            }
        }
        // 2. Active schema profile top-level string entity fields (matches
        //    `cases::service::grouping::resolve_grouping_entity_value` byte-for-byte).
        for field in profile.fields() {
            let prefix = match field.entity_type {
                Some(EntityType::Host) => "host",
                Some(EntityType::User) => "user",
                Some(EntityType::Ip) => "ip",
                _ => continue,
            };
            if let Some(val) = row.get(field.name).and_then(Value::as_str) {
                push_key(prefix, val);
            }
        }
    }

    keys
}

/// Partition items into connected-component sequential lanes via union-find across ALL keys
/// returned by `keys_fn` (`Wave 2 P0 #1`).
///
/// Guarantees:
/// - Any two items sharing *any* key (directly or transitively) are placed in the SAME lane.
/// - Original arrival order is strictly preserved inside every lane.
/// - Lanes themselves are ordered deterministically by earliest member index.
fn partition_into_connected_lanes<T, F>(items: Vec<T>, mut keys_fn: F) -> Vec<Vec<T>>
where
    F: FnMut(&T) -> Vec<String>,
{
    let n = items.len();
    if n <= 1 {
        return if n == 0 { Vec::new() } else { vec![items] };
    }

    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    fn union(parent: &mut [usize], a: usize, b: usize) {
        let ra = find(parent, a);
        let rb = find(parent, b);
        if ra != rb {
            // Keep the smaller index as root for deterministic lane ordering.
            if ra < rb {
                parent[rb] = ra;
            } else {
                parent[ra] = rb;
            }
        }
    }

    let mut first_seen: HashMap<String, usize> = HashMap::with_capacity(n * 2);
    for (idx, item) in items.iter().enumerate() {
        for key in keys_fn(item) {
            if let Some(&prev_idx) = first_seen.get(&key) {
                union(&mut parent, prev_idx, idx);
            } else {
                first_seen.insert(key, idx);
            }
        }
    }

    let mut root_to_lane: HashMap<usize, usize> = HashMap::new();
    let mut lanes: Vec<Vec<T>> = Vec::new();
    for (idx, item) in items.into_iter().enumerate() {
        let root = find(&mut parent, idx);
        if let Some(&lane_idx) = root_to_lane.get(&root) {
            lanes[lane_idx].push(item);
        } else {
            let lane_idx = lanes.len();
            root_to_lane.insert(root, lane_idx);
            lanes.push(vec![item]);
        }
    }
    lanes
}

fn is_pool_or_io_error(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::Io(_)
            | sqlx::Error::WorkerCrashed
    )
}

fn is_anyhow_pool_or_io_error(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.downcast_ref::<sqlx::Error>().is_some_and(is_pool_or_io_error))
}

/// Staged Tier-0 signal ready for batched durable PG persistence + concurrent hook dispatch.
struct StagedTier0WaveItem {
    rule: DetectionRule,
    plan: NanoSignalPlan,
    pending_claim: Option<(String, i64)>,
    signal_identity: String,
    tenant_norm: String,
    gdpr_gen: Option<i64>,
}

/// Pre-sanitized, provenance-preserving `alerts` row payload ready for single or batched INSERT.
struct PreparedAlertRow {
    rule_id: Uuid,
    severity: Severity,
    matched_events: Value,
    event_hash: String,
    source_id: String,
    match_count_col: Option<i32>,
    source_types: Vec<String>,
}

impl PreparedAlertRow {
    fn from_plan(rule: &DetectionRule, plan: &NanoSignalPlan, match_count_i64: i64) -> Self {
        let new_alert = build_bounded_new_alert(rule, plan, match_count_i64);
        Self::from_new_alert(&new_alert)
    }

    fn from_new_alert(alert: &NewAlert) -> Self {
        let mut matched_events = alert.matched_events.clone();
        sanitize_json_for_pg(&mut matched_events);
        let events_slice: Vec<Value> = match &matched_events {
            Value::Array(arr) => arr.clone(),
            other => vec![other.clone()],
        };
        let source_types: Vec<String> = distinct_source_types_of(&events_slice)
            .into_iter()
            .map(|s| pg_safe_str(&s).into_owned())
            .collect();
        let event_hash = alert
            .event_hash
            .clone()
            .unwrap_or_else(|| compute_event_hash_of(&events_slice));
        let match_count_col: Option<i32> = alert
            .match_count
            .map(|c| i32::try_from(c).unwrap_or(i32::MAX));
        let source_id = alert.rule_id.to_string();
        Self {
            rule_id: alert.rule_id,
            severity: alert.severity,
            matched_events,
            event_hash,
            source_id,
            match_count_col,
            source_types,
        }
    }

    fn dedup_key(&self) -> (Uuid, String) {
        (self.rule_id, self.event_hash.clone())
    }
}

fn build_bounded_new_alert(
    rule: &DetectionRule,
    plan: &NanoSignalPlan,
    match_count_i64: i64,
) -> NewAlert {
    let mut bounded_alert_events = bound_match_events(&plan.matched_events);
    if bounded_alert_events.dropped > 0 {
        let overflow = &plan.matched_events[bounded_alert_events.events.len()..];
        let extra = distinct_source_types_of(overflow);
        if !extra.is_empty() {
            let has_provenance = |e: &Value| {
                e.get("_nano_source_types").is_some()
                    || e.get("source_type")
                        .and_then(Value::as_str)
                        .is_some_and(|st| !st.trim().is_empty())
            };
            let target = bounded_alert_events.events.iter().position(has_provenance);
            if let Some(obj) = bounded_alert_events
                .events
                .get_mut(target.unwrap_or(0))
                .and_then(Value::as_object_mut)
            {
                let mut merged: BTreeSet<String> = obj
                    .get("_nano_source_types")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if target.is_none() {
                    merged.insert(
                        nanosiem_core::auth::scope::UNRESOLVED_SOURCE_SENTINEL.to_string(),
                    );
                }
                merged.extend(extra);
                obj.insert(
                    "_nano_source_types".to_string(),
                    Value::Array(merged.into_iter().map(Value::String).collect()),
                );
            }
        }
    }
    NewAlert {
        rule_id: rule.id,
        severity: rule.severity,
        matched_events: Value::Array(bounded_alert_events.events),
        event_hash: plan.dedup_hash.clone(),
        match_count: Some(match_count_i64),
    }
}

/// Per-endpoint Tier-0 drain & rule-sync state for Multi-VM ingest fleets (P1-9).
struct Tier0EndpointState {
    endpoint_url: String,
    client: Tier0IngestClient,
    last_seq: AtomicU64,
    watermark_loaded: AtomicBool,
    last_rules_fingerprint: Mutex<Option<String>>,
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
    fn new(client: Tier0IngestClient) -> Self {
        let endpoint_url = client.base_url().to_string();
        Self {
            endpoint_url,
            client,
            last_seq: AtomicU64::new(0),
            watermark_loaded: AtomicBool::new(false),
            last_rules_fingerprint: Mutex::new(None),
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
pub struct NanoSignalProcessor {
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
    findings_retry_max_attempts: usize,
    findings_retry_base_backoff_ms: u64,
    findings_retry_buffer_cap: usize,
    findings_retry_max_bytes: usize,
    findings_retry_dropped_total: AtomicU64,
    evaluator: Mutex<NanoSignalEvaluator>,
    /// Shared across all concurrent `process_tier1_alerts` callers (log track, dataset track,
    /// retro-hunts, backcheck) so two callers cannot simultaneously pass the in-memory cooldown
    /// check and double-alert for the same suppression key (`Fable R1 P2-3`).
    /// Lock ordering: ALWAYS acquire `evaluator` BEFORE `inflight_cooldown_keys`.
    inflight_cooldown_keys: Arc<Mutex<HashSet<String>>>,
    /// Wakes concurrent `process_tier1_alerts` callers waiting for an in-flight cooldown key
    /// to commit or release.
    inflight_cooldown_notify: Arc<tokio::sync::Notify>,
    /// Design 2A: per-rule `2004` finding rate cap for scheduled / back-check runs.
    finding_rate_breaker: super::finding_breaker::FindingRateBreaker,
    case_grouping: Arc<dyn CaseGroupingHook>,
    shadow_investigation: Arc<dyn ShadowInvestigationHook>,
    webhook_service: Option<WebhookService>,
    /// Shared process-local semaphore bounding total concurrent post-alert hook lanes across
    /// Tier-0, Tier-1, and pending hook drain so parallel callers cannot multiply PG pool demand
    /// (`Wave 2 P1 #7`).
    alert_hook_sem: Arc<tokio::sync::Semaphore>,
    last_published_pg_rules_fp: Mutex<Option<String>>,
}

impl NanoSignalProcessor {
    /// Create a new processor backed by PostgreSQL + configured `nanostore` HTTP ingest endpoint(s).
    pub fn new(pg_pool: PgPool, config: NanoSignalProcessorConfig) -> Self {
        let alert_hook_permits =
            resolve_alert_hook_concurrency(pg_pool.options().get_max_connections());
        let endpoints: Vec<Tier0EndpointState> = config
            .effective_ingest_urls()
            .into_iter()
            .filter_map(|url| match Tier0IngestClient::from_ingest_url(&url) {
                Ok(c) => Some(Tier0EndpointState::new(c)),
                Err(err) => {
                    tracing::warn!(url, error = %err, "Invalid NANO_OCSF_INGEST_URL(S) entry for NanoSignalProcessor");
                    None
                }
            })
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
            findings_retry_max_attempts: DEFAULT_FINDINGS_RETRY_ATTEMPTS,
            findings_retry_base_backoff_ms: DEFAULT_FINDINGS_RETRY_BASE_BACKOFF_MS,
            findings_retry_buffer_cap: DEFAULT_PENDING_FINDINGS_RETRY_CAP,
            findings_retry_max_bytes: DEFAULT_PENDING_FINDINGS_RETRY_MAX_BYTES,
            findings_retry_dropped_total: AtomicU64::new(0),
            evaluator: Mutex::new(evaluator),
            inflight_cooldown_keys: Arc::new(Mutex::new(HashSet::new())),
            inflight_cooldown_notify: Arc::new(tokio::sync::Notify::new()),
            finding_rate_breaker: super::finding_breaker::FindingRateBreaker::new(
                super::finding_breaker::FindingRateBreakerConfig::from_env(),
            ),
            case_grouping: Arc::new(NoopCaseGroupingHook),
            shadow_investigation: Arc::new(NoopShadowInvestigationHook),
            webhook_service: None,
            alert_hook_sem: Arc::new(tokio::sync::Semaphore::new(alert_hook_permits)),
            last_published_pg_rules_fp: Mutex::new(None),
        }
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

    pub fn with_ingest_client(mut self, client: Tier0IngestClient) -> Self {
        self.endpoints = vec![Tier0EndpointState::new(client)];
        self
    }

    /// Attach multiple Multi-VM `nanostore` ingest endpoints (P1-9).
    pub fn with_ingest_clients(mut self, clients: Vec<Tier0IngestClient>) -> Self {
        self.endpoints = clients.into_iter().map(Tier0EndpointState::new).collect();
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
            .find(|ep| ep.endpoint_url == needle || ep.client.ingest_url() == needle)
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

    /// Force-clear cached rule fingerprints across all endpoints (and the PG snapshot cache) so
    /// the next `sync_tier0_rules` pushes unconditionally.
    pub fn invalidate_rules_sync_cache(&self) {
        if let Ok(mut guard) = self.last_published_pg_rules_fp.lock() {
            *guard = None;
        }
        for ep in &self.endpoints {
            if let Ok(mut guard) = ep.last_rules_fingerprint.lock() {
                *guard = None;
            }
        }
    }

    /// Hot-swap eligible Tier-0 real-time rules to ALL configured `nanostore` ingest endpoints
    /// (`PUT /internal/detections/tier0/rules`, P1-9).
    ///
    /// Tracks per-endpoint rule fingerprints so healthy endpoints skip redundant pushes while
    /// restarted or newly recovered endpoints still receive the current rule set.
    pub async fn sync_tier0_rules(
        &self,
        rules: &[DetectionRule],
        force: bool,
    ) -> Result<Option<RuleLoadReport>> {
        let specs = build_tier0_rule_specs(rules);
        let fp = tier0_rules_fingerprint(&specs);

        // Publish canonical Tier-0 rules snapshot into PostgreSQL `nanostore_control_state` so
        // dynamically autoscaled Multi-VM HPA ingest pods hydrate & converge via LISTEN/NOTIFY.
        let pg_changed = force
            || self
                .last_published_pg_rules_fp
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_deref()
                != Some(fp.as_str());
        if pg_changed {
            let payload = serde_json::json!({ "rules": &specs });
            match nanosiem_core::nanostore_control_plane::publish_control_state(
                &self.pg_pool,
                nanosiem_core::nanostore_control_plane::DOMAIN_TIER0_RULES,
                &payload,
            )
            .await
            {
                Ok(_) => {
                    *self
                        .last_published_pg_rules_fp
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(fp.clone());
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "Failed publishing Tier-0 rules to nanostore_control_state (will retry)"
                    );
                }
            }
        }

        if self.endpoints.is_empty() {
            return Ok(None);
        }

        let mut last_report: Option<RuleLoadReport> = None;
        let mut last_err: Option<anyhow::Error> = None;
        for ep in &self.endpoints {
            if !force {
                let unchanged = ep
                    .last_rules_fingerprint
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_deref()
                    == Some(fp.as_str());
                if unchanged {
                    continue;
                }
            }
            match ep.client.sync_rules(&specs).await {
                Ok(report) => {
                    *ep.last_rules_fingerprint
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(fp.clone());
                    last_report = Some(report);
                }
                Err(err) => {
                    tracing::warn!(
                        endpoint = %ep.endpoint_url,
                        error = %err,
                        "Failed to sync Tier-0 rules to nanostore endpoint"
                    );
                    last_err = Some(err);
                }
            }
        }
        if last_report.is_some() {
            Ok(last_report)
        } else if let Some(err) = last_err {
            Err(err)
        } else {
            Ok(None)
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
    async fn transfer_pg_tier0_gap_marker_atomic(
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
            super::detections::WATERMARK_OVERLAP_BUFFER_MS.min(span_ms / 2);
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

        for (idx, mut item) in wave.into_iter().enumerate() {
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
                    for (idx, created) in fresh_entries {
                        let it = items[idx].take().unwrap();
                        let match_count_i64 =
                            i64::try_from(it.plan.match_count.max(1)).unwrap_or(i64::MAX);
                        report.alerts_created += 1;
                        stats_batch.record_alerting(it.rule.id, today, match_count_i64, 1);
                        pending_hooks.push(PendingTier0Hook {
                            idx,
                            rule: it.rule,
                            alert: created,
                            is_fresh: true,
                        });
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
                    for &idx in chunk_indices {
                        let it = items[idx].take().unwrap();
                        let match_count_i64 =
                            i64::try_from(it.plan.match_count.max(1)).unwrap_or(i64::MAX);
                        match it.plan.outcome {
                            NanoSignalOutcome::LiveMatchReady => {
                                report.live_matches_recorded += 1;
                                stats_batch.record_live(it.rule.id, today, match_count_i64);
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
        let global_weight = load_global_risk_weight(&self.pg_pool).await;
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
        let pg_non_stopped_nodes =
            nanosiem_core::nanostore_control_plane::list_non_stopped_ingest_nodes(&self.pg_pool)
                .await
                .unwrap_or_default();
        let pg_node_urls: std::collections::HashSet<String> = pg_non_stopped_nodes
            .iter()
            .map(|n| n.base_url.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .collect();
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
                    if !pg_non_stopped_nodes.is_empty() || !rows.is_empty() {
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
                let mut sig: Tier0Signal = match serde_json::from_value(item.payload_json) {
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
                if is_tier0_throttle_warning_signal(&sig) {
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

                // P1-05 / NEW-P1-06: If the rule was archived, paused/staged, OR demoted
                // `Alerting -> Live` AFTER an alert row was already inserted on an earlier attempt,
                // check for an existing durable PG alert FIRST and recover any unfinished review
                // row, linked class 2004 finding (`alert:{id}`), and case/webhook hooks under the
                // alert's identity instead of switching to a Live key!
                if (rule.archived
                    || matches!(rule.mode, RuleMode::Staging | RuleMode::Paused | RuleMode::Live))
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
                            Ok(Some(existing_alert))
                                if rule.archived
                                    || rule.mode != RuleMode::Live
                                    || alert_matches_signal_for_live_demotion_recovery(
                                        &existing_alert,
                                        &sig.matched_event,
                                    ) =>
                            {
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
                            Ok(Some(_)) | Ok(None) => {}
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
                pg_wave_row_ids.push(row_id);
                pg_wave_items.push(StagedTier0WaveItem {
                    rule: rule.clone(),
                    plan,
                    pending_claim,
                    signal_identity: pg_signal_identity,
                    tenant_norm: sig_tenant_norm,
                    gdpr_gen: sig_gdpr_gen,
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
            if pg_node_urls.contains(ep_norm) {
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
                    .client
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
                    if let Ok(mut guard) = ep.last_rules_fingerprint.lock() {
                        *guard = None;
                    }
                    page = match ep
                        .client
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
                        if is_tier0_throttle_warning_signal(sig) {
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

                for sig in &mut page.signals {
                    // A4.6 + P1-06: Recognize synthetic Tier-0 flood breaker meta warning signals
                    // rather than misclassifying them as `rule_missing`, and durably persist the
                    // reconciliation gap BEFORE advancing `durable_seq` / HTTP cursor!
                    if is_tier0_throttle_warning_signal(sig) {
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
                        .scrub_or_fence_tier0_signal_cached(sig, &mut gdpr_cache, true)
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

                    // P1-05 / NEW-P1-06: Recover unfinished obligations if the rule was archived,
                    // paused/staged, OR demoted `Alerting -> Live` after an alert row was already
                    // persisted, keeping the alert's deterministic identity (`alert:{id}`) instead
                    // of switching to a Live key!
                    if (rule.archived
                        || matches!(
                            rule.mode,
                            RuleMode::Staging | RuleMode::Paused | RuleMode::Live
                        ))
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
                                sig,
                                global_weight,
                                now,
                            )
                        };
                        if let Some(ev_hash) = recovery_plan.dedup_hash.as_deref() {
                            match lookup_existing_alert(&self.pg_pool, rule.id, ev_hash).await {
                                Ok(Some(existing_alert))
                                    if rule.archived
                                        || rule.mode != RuleMode::Live
                                        || alert_matches_signal_for_live_demotion_recovery(
                                            &existing_alert,
                                            &sig.matched_event,
                                        ) =>
                                {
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
                                Ok(Some(_)) | Ok(None) => {}
                                Err(err) => {
                                    tracing::warn!(
                                        endpoint = %ep.endpoint_url,
                                        rule_id = %rule.id,
                                        error = %err,
                                        "Transient PG error checking existing alert for archived/disabled/live rule; holding HTTP watermark"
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
                        eval.evaluate_tier0_signal_uncommitted(rule, sig, global_weight, now)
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
                                    sig,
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
                    ep_wave_items.push(StagedTier0WaveItem {
                        rule: rule.clone(),
                        plan,
                        pending_claim,
                        signal_identity: ep_signal_identity,
                        tenant_norm: sig_tenant_norm,
                        gdpr_gen: sig_gdpr_gen,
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
                    if let Ok(status) = ep.client.status().await {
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
        self.drain_pending_alert_hooks(&rules_by_id, &rule_repo).await;

        // Emit batched OCSF 1.10.0 `class_uid = 2004` findings back into `nanostore` (with bounded retry + buffer).
        report.findings_emitted = self.flush_findings_2004(pending_findings).await;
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
                            buffer_review_events(&mut review_rows, rule, &plan.matched_events);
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
                            buffer_review_events(&mut review_rows, rule, &plan.matched_events);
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

    /// Apply the per-rule scheduled-run `2004` finding rate cap ([`super::finding_breaker`]).
    pub(crate) fn apply_finding_rate_cap(
        &self,
        pending: &mut HashMap<Option<String>, Vec<Value>>,
        now_ms: i64,
    ) -> Vec<super::finding_breaker::SuppressedRuleFindings> {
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
    async fn scrub_or_fence_tier0_signal(
        &self,
        sig: &mut Tier0Signal,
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
    async fn scrub_or_fence_tier0_signal_cached(
        &self,
        sig: &mut Tier0Signal,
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
                return ApplyPlanOutcome::Committed;
            }
            NanoSignalOutcome::AlertReady => {}
        }

        // Alerting path: build bounded alert payload with RBAC provenance preserved.
        let new_alert = build_bounded_new_alert(rule, &plan, match_count_i64);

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
    #[cfg(test)]
    async fn dispatch_pending_alert_hooks_idempotent(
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
    async fn drain_pending_alert_hooks(
        &self,
        rules_by_id: &HashMap<String, &DetectionRule>,
        rule_repo: &DetectionRuleRepository,
    ) {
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
                return;
            }
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "Skipped independent nanostore_alert_hook_outbox sweep due to transient PG error"
                );
                return;
            }
        };

        if claimed_rows.is_empty() {
            return;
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
                return;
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
            return;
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

    async fn flush_findings_2004_with_limits(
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
                            .client
                            .ingest_ocsf_events("signals", tenant_hdr.as_deref(), &payload_values)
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

fn is_http_413_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string();
    msg.contains("returned HTTP 413") || msg.contains("413 Payload Too Large")
}

/// Extract a minimum retry delay (ms) when `nano/spool` returns an in-flight `409 Conflict`
/// (`"still being written"`) or an explicit `[retry_after=Ns]` hint from `Tier0IngestClient`.
fn retry_floor_ms_for_ingest_error(err: &anyhow::Error) -> Option<u64> {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    let retry_after_ms = msg.find("[retry_after=").and_then(|start| {
        let rest = &msg[start + "[retry_after=".len()..];
        let end = rest.find("s]")?;
        rest[..end]
            .trim()
            .parse::<u64>()
            .ok()
            .map(|secs| secs.clamp(1, 5).saturating_mul(1_000))
    });
    let is_inflight_409 = (lower.contains("returned http 409") || lower.contains("409 conflict"))
        && (retry_after_ms.is_some() || lower.contains("still being written"));
    if is_inflight_409 {
        Some(retry_after_ms.unwrap_or(1_000).clamp(1_000, 5_000))
    } else {
        retry_after_ms
    }
}

fn findings_retry_delay_ms(
    attempt: usize,
    base_backoff_ms: u64,
    floor_override_ms: Option<u64>,
) -> u64 {
    if attempt == 0 || base_backoff_ms == 0 {
        return 0;
    }
    let shift = (attempt - 1).min(4) as u32;
    let exp_ms = base_backoff_ms.saturating_mul(1u64 << shift);
    match floor_override_ms {
        Some(floor_ms) => exp_ms.max(floor_ms).min(5_000),
        None => exp_ms,
    }
}

#[cfg(test)]
fn chunk_findings_by_count_and_bytes(
    items: Vec<(Option<i64>, Value)>,
    max_items: usize,
    max_bytes: usize,
) -> VecDeque<(Vec<(Option<i64>, Value)>, bool)> {
    let mut chunks = VecDeque::new();
    let mut cur: Vec<(Option<i64>, Value)> = Vec::new();
    let mut cur_bytes: usize = 2; // JSON array `[]`

    for (id, finding) in items {
        let item_bytes = serde_json::to_vec(&finding).map(|v| v.len()).unwrap_or(0);
        let sep = usize::from(!cur.is_empty());
        if !cur.is_empty()
            && (cur.len() >= max_items || cur_bytes.saturating_add(item_bytes + sep) > max_bytes)
        {
            chunks.push_back((std::mem::take(&mut cur), false));
            cur_bytes = 2;
        }
        cur_bytes = cur_bytes.saturating_add(item_bytes + usize::from(!cur.is_empty()));
        cur.push((id, finding));
    }
    if !cur.is_empty() {
        chunks.push_back((cur, false));
    }
    chunks
}

/// Individual OCSF `class_uid = 2004` outbox item carrying its own per-item
/// `verified_gdpr_generation` (`R2-03`) so scrubbing/dropping one chunk after a tenant GDPR
/// generation advance can NEVER authorize a different stale chunk for the same tenant!
#[derive(Debug, Clone)]
struct OutboxChunkItem {
    outbox_id: Option<i64>,
    dedup_key: Option<String>,
    finding: Value,
    verified_gdpr_generation: Option<u64>,
}

#[inline]
fn finding_event_time_ms(finding: &Value) -> i64 {
    finding
        .get("time")
        .and_then(Value::as_i64)
        .or_else(|| finding.get("event_time_ms").and_then(Value::as_i64))
        .or_else(|| {
            finding
                .get("unmapped")
                .and_then(|u| u.get("event_time_ms"))
                .and_then(Value::as_i64)
        })
        .unwrap_or(0)
}

/// Chunk class 2004 findings for HTTP delivery while guaranteeing per-finding idempotency keys
/// for durable outbox items (`P1-05`) and preserving per-item `verified_gdpr_generation` (`R2-03`).
///
/// Any item backed by a durable PostgreSQL outbox row (`outbox_id.is_some()`) or carrying a
/// deterministic `dedup_key` is emitted in its own 1-item chunk so `Tier0IngestClient::ingest_ocsf_events`
/// computes a per-finding deterministic `Idempotency-Key` that NEVER changes when new rows arrive
/// and regroup after a crash (preventing double-ingestion of `A` when `A + B` retry together!).
/// Unkeyed in-memory items still batch up to `(max_items, max_bytes)`.
fn chunk_outbox_items_with_per_finding_idempotency(
    items: Vec<OutboxChunkItem>,
    max_items: usize,
    max_bytes: usize,
) -> VecDeque<(Vec<OutboxChunkItem>, bool)> {
    let mut chunks = VecDeque::new();
    let mut cur: Vec<OutboxChunkItem> = Vec::new();
    let mut cur_bytes: usize = 2; // JSON array `[]`

    for item in items {
        if item.outbox_id.is_some() || item.dedup_key.is_some() {
            if !cur.is_empty() {
                chunks.push_back((std::mem::take(&mut cur), false));
                cur_bytes = 2;
            }
            chunks.push_back((vec![item], false));
            continue;
        }
        let item_bytes = serde_json::to_vec(&item.finding).map(|v| v.len()).unwrap_or(0);
        let sep = usize::from(!cur.is_empty());
        if !cur.is_empty()
            && (cur.len() >= max_items || cur_bytes.saturating_add(item_bytes + sep) > max_bytes)
        {
            chunks.push_back((std::mem::take(&mut cur), false));
            cur_bytes = 2;
        }
        cur_bytes = cur_bytes.saturating_add(item_bytes + usize::from(!cur.is_empty()));
        cur.push(item);
    }
    if !cur.is_empty() {
        chunks.push_back((cur, false));
    }
    chunks
}

fn truncate_str_to_bytes(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

fn truncate_oversize_finding(finding: &mut Value, target_max_bytes: usize) -> bool {
    let before_len = serde_json::to_vec(finding).map(|v| v.len()).unwrap_or(0);
    let Some(obj) = finding.as_object_mut() else {
        return false;
    };
    const HEAVY_FIELDS: &[&str] = &[
        "raw_data",
        "evidences",
        "observables",
        "resources",
        "unmapped",
        "enrichments",
        "attacks",
        "malware",
    ];
    for key in HEAVY_FIELDS {
        obj.remove(*key);
    }
    obj.insert("_nano_truncated".to_string(), Value::Bool(true));
    obj.insert(
        "_nano_original_bytes".to_string(),
        Value::from(before_len as u64),
    );

    let after_heavy = serde_json::to_vec(&Value::Object(obj.clone()))
        .map(|v| v.len())
        .unwrap_or(before_len);
    if after_heavy > target_max_bytes.saturating_sub(256) || after_heavy >= before_len {
        const KEEP_CORE: &[&str] = &[
            "class_uid",
            "time",
            "severity_id",
            "activity_id",
            "category_uid",
            "type_uid",
            "status_id",
            "message",
            "metadata",
            "finding_info",
            "_nano_truncated",
            "_nano_original_bytes",
        ];
        obj.retain(|k, _| KEEP_CORE.contains(&k.as_str()));
        for val in obj.values_mut() {
            match val {
                Value::String(s) => truncate_str_to_bytes(s, 1024),
                Value::Object(sub) => {
                    for sv in sub.values_mut() {
                        if let Value::String(s) = sv {
                            truncate_str_to_bytes(s, 1024);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let after_len = serde_json::to_vec(finding).map(|v| v.len()).unwrap_or(before_len);
    after_len < before_len
}

/// Quiet-period save interval for `durable_through_ms` (review P1-3).
const TIER0_QUIET_PERSIST_MS: i64 = 60_000;

/// Load the global `risk_weight` multiplier from PostgreSQL `system_settings` (default `1.0`).
pub async fn load_global_risk_weight(pool: &PgPool) -> f64 {
    match sqlx::query_scalar::<_, f64>(
        "SELECT COALESCE(risk_weight, 1.0)::float8 FROM system_settings WHERE id = 'default'",
    )
    .fetch_optional(pool)
    .await
    {
        Ok(Some(w)) => w.clamp(0.0, 1.0),
        Ok(None) => 1.0,
        Err(err) => {
            tracing::debug!(error = %err, "Could not load system_settings.risk_weight; defaulting to 1.0");
            1.0
        }
    }
}

fn buffer_review_events(
    rows: &mut Vec<(DetectionRule, Vec<Value>)>,
    rule: &DetectionRule,
    events: &[Value],
) {
    if events.is_empty() {
        return;
    }
    match rule.alert_mode {
        AlertMode::Grouped => {
            if let Some((_, existing)) = rows.iter_mut().find(|(r, _)| r.id == rule.id) {
                existing.extend(events.iter().cloned());
            } else {
                rows.push((rule.clone(), events.to_vec()));
            }
        }
        AlertMode::PerEvent => {
            for ev in events {
                rows.push((rule.clone(), vec![ev.clone()]));
            }
        }
    }
}

struct PreparedReviewRow {
    rule_id: Uuid,
    rule_name: String,
    severity_str: &'static str,
    matched_events: Value,
    event_count: i32,
    event_hash: String,
    source_types: Vec<String>,
}

fn prepare_review_row(rule: &DetectionRule, events: &[Value]) -> Option<PreparedReviewRow> {
    if events.is_empty() {
        return None;
    }
    let event_count = i32::try_from(events.len()).unwrap_or(i32::MAX);
    let severity_str = severity_label(rule.severity);
    let bounded = bound_match_events(events);
    let mut matched_events = Value::Array(bounded.events);
    sanitize_json_for_pg(&mut matched_events);
    let source_types: Vec<String> = distinct_source_types_of(events)
        .into_iter()
        .map(|st| pg_safe_str(&st).into_owned())
        .collect();
    let event_hash = compute_event_hash_of(events);
    Some(PreparedReviewRow {
        rule_id: rule.id,
        rule_name: rule.name.clone(),
        severity_str,
        matched_events,
        event_count,
        event_hash,
        source_types,
    })
}

fn build_batch_review_rows_insert(
    rows: &[PreparedReviewRow],
) -> sqlx::QueryBuilder<sqlx::Postgres> {
    let mut qb = sqlx::QueryBuilder::new(
        "INSERT INTO detection_matches \
         (rule_id, rule_name, severity, matched_events, event_count, event_hash, source_types) ",
    );
    qb.push_values(rows, |mut b, row| {
        b.push_bind(row.rule_id)
            .push_bind(&row.rule_name)
            .push_bind(row.severity_str)
            .push_bind(&row.matched_events)
            .push_bind(row.event_count)
            .push_bind(&row.event_hash)
            .push_bind(&row.source_types);
    });
    qb.push(" ON CONFLICT (rule_id, event_hash) DO NOTHING");
    qb
}

async fn flush_review_rows(pool: &PgPool, rows: Vec<(DetectionRule, Vec<Value>)>) {
    if rows.is_empty() {
        return;
    }
    let mut prepared: Vec<PreparedReviewRow> = Vec::with_capacity(rows.len());
    let mut seen: HashSet<(Uuid, String)> = HashSet::with_capacity(rows.len());
    for (rule, events) in &rows {
        if let Some(item) = prepare_review_row(rule, events) {
            if seen.insert((item.rule_id, item.event_hash.clone())) {
                prepared.push(item);
            }
        }
    }
    if prepared.is_empty() {
        return;
    }

    for chunk in prepared.chunks(REVIEW_ROW_BATCH_CHUNK_SIZE) {
        let mut qb = build_batch_review_rows_insert(chunk);
        match qb.build().execute(pool).await {
            Ok(_) => {}
            Err(err)
                if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
            {
                tracing::debug!(
                    "detection_matches table absent (42P01); skipping review row batch persistence"
                );
                return;
            }
            Err(err) if is_pool_or_io_error(&err) => {
                tracing::warn!(
                    count = chunk.len(),
                    error = %err,
                    "Transient PostgreSQL error flushing detection_matches review batch"
                );
                return;
            }
            Err(_) => {
                // Fall back to per-row insert so one bad row never drops sibling review rows.
                for item in chunk {
                    if let Err(err) = sqlx::query(
                        r#"
                        INSERT INTO detection_matches
                            (rule_id, rule_name, severity, matched_events, event_count, event_hash, source_types)
                        VALUES ($1, $2, $3, $4, $5, $6, $7)
                        ON CONFLICT (rule_id, event_hash) DO NOTHING
                        "#,
                    )
                    .bind(item.rule_id)
                    .bind(&item.rule_name)
                    .bind(item.severity_str)
                    .bind(&item.matched_events)
                    .bind(item.event_count)
                    .bind(&item.event_hash)
                    .bind(&item.source_types)
                    .execute(pool)
                    .await
                    {
                        tracing::warn!(
                            rule_id = %item.rule_id,
                            error = %err,
                            "Failed to persist nanostore detection_matches review row"
                        );
                    }
                }
            }
        }
    }
}

/// Stamp a deterministic string UID onto an OCSF `class_uid = 2004` finding (`metadata.uid` &
/// `finding_info.uid`) so retries after crash compute identical `Idempotency-Key`s (`P1-05`).
fn stamp_finding_uid_str(finding: &mut Value, uid: &str) {
    if let Some(obj) = finding.as_object_mut() {
        if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.insert("uid".to_string(), json!(uid));
        }
        if let Some(fi) = obj.get_mut("finding_info").and_then(Value::as_object_mut) {
            fi.insert("uid".to_string(), json!(uid));
        }
    }
}

/// Stamp a PostgreSQL alert UUID onto an OCSF `class_uid = 2004` finding (`metadata.uid` &
/// `finding_info.uid`) for exact cross-linking between alerts and findings.
fn stamp_alert_uid_on_finding(finding: &mut Value, alert_id: Uuid) {
    let alert_uid = alert_id.to_string();
    stamp_finding_uid_str(finding, &alert_uid);
}

/// Deterministic dedup key for `RuleMode::Live` findings stored in `nanostore_findings_outbox`
/// (`P1-05`) so replays after crash never emit duplicate findings.
fn live_finding_dedup_key(
    signal_identity: Option<&str>,
    rule_id: Uuid,
    dedup_hash: Option<&str>,
) -> String {
    if let Some(identity) = signal_identity.map(str::trim).filter(|s| !s.is_empty()) {
        format!("live:{identity}")
    } else if let Some(hash) = dedup_hash.map(str::trim).filter(|s| !s.is_empty()) {
        format!("live:{rule_id}:{hash}")
    } else {
        format!("live:{rule_id}:{}", Uuid::now_v7())
    }
}

/// Atomically upsert a pending Tier-0 gap inside an active PostgreSQL transaction (`P1-06`),
/// bumping monotonic `generation` and clearing any bounded `gap_end_ms`, with an N-1 SAVEPOINT
/// fallback when pre-migration-427 schemas lack `gap_end_ms` / `generation`.
async fn upsert_tier0_gap_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    gap_start_ms: i64,
    reason: &str,
) -> Result<()> {
    sqlx::query("SAVEPOINT sp_upsert_tier0_gap")
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow!("create savepoint for tier0 gap upsert: {e}"))?;
    let res = sqlx::query(
        r#"
        INSERT INTO nanostore_tier0_reconcile_gaps
            (id, gap_start_ms, gap_end_ms, reason, generation, detected_at, reconciled_at)
        VALUES ('default', $1, NULL, $2, 1, NOW(), NULL)
        ON CONFLICT (id) DO UPDATE SET
            gap_start_ms = CASE
                WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL
                THEN LEAST(nanostore_tier0_reconcile_gaps.gap_start_ms, EXCLUDED.gap_start_ms)
                ELSE EXCLUDED.gap_start_ms
            END,
            gap_end_ms = NULL,
            generation = nanostore_tier0_reconcile_gaps.generation + 1,
            reason = CASE
                WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL
                     AND position(EXCLUDED.reason in nanostore_tier0_reconcile_gaps.reason) = 0
                THEN left(nanostore_tier0_reconcile_gaps.reason || ',' || EXCLUDED.reason, 512)
                ELSE EXCLUDED.reason
            END,
            detected_at = NOW(),
            reconciled_at = NULL
        "#,
    )
    .bind(gap_start_ms)
    .bind(reason)
    .execute(&mut **tx)
    .await;
    match res {
        Ok(_) => {
            let _ = sqlx::query("RELEASE SAVEPOINT sp_upsert_tier0_gap")
                .execute(&mut **tx)
                .await;
            Ok(())
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
        {
            sqlx::query("ROLLBACK TO SAVEPOINT sp_upsert_tier0_gap")
                .execute(&mut **tx)
                .await
                .map_err(|e| anyhow!("rollback savepoint for legacy tier0 gap upsert: {e}"))?;
            sqlx::query(
                r#"
                INSERT INTO nanostore_tier0_reconcile_gaps
                    (id, gap_start_ms, reason, detected_at, reconciled_at)
                VALUES ('default', $1, $2, NOW(), NULL)
                ON CONFLICT (id) DO UPDATE SET
                    gap_start_ms = CASE
                        WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL
                        THEN LEAST(nanostore_tier0_reconcile_gaps.gap_start_ms, EXCLUDED.gap_start_ms)
                        ELSE EXCLUDED.gap_start_ms
                    END,
                    reason = CASE
                        WHEN nanostore_tier0_reconcile_gaps.reconciled_at IS NULL
                             AND position(EXCLUDED.reason in nanostore_tier0_reconcile_gaps.reason) = 0
                        THEN left(nanostore_tier0_reconcile_gaps.reason || ',' || EXCLUDED.reason, 512)
                        ELSE EXCLUDED.reason
                    END,
                    detected_at = NOW(),
                    reconciled_at = NULL
                "#,
            )
            .bind(gap_start_ms)
            .bind(reason)
            .execute(&mut **tx)
            .await
            .map_err(|e| anyhow!("legacy upsert_tier0_gap_in_tx failed: {e}"))?;
            Ok(())
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_upsert_tier0_gap")
                .execute(&mut **tx)
                .await;
            Err(anyhow!("upsert_tier0_gap_in_tx failed: {err}"))
        }
    }
}

fn build_batch_alerts_insert(
    rows: &[&PreparedAlertRow],
) -> sqlx::QueryBuilder<sqlx::Postgres> {
    let mut qb = sqlx::QueryBuilder::new(
        "INSERT INTO alerts \
         (rule_id, severity, matched_events, event_hash, kind, source_id, matched_event_count, source_types) ",
    );
    qb.push_values(rows, |mut b, row| {
        b.push_bind(row.rule_id)
            .push_bind(row.severity)
            .push_bind(&row.matched_events)
            .push_bind(&row.event_hash)
            .push_bind("detection")
            .push_bind(&row.source_id)
            .push_bind(row.match_count_col)
            .push_bind(&row.source_types);
    });
    qb.push(
        " ON CONFLICT (rule_id, event_hash) WHERE event_hash IS NOT NULL DO NOTHING RETURNING *",
    );
    qb
}

async fn batch_insert_alerts_on_pool(
    pool: &PgPool,
    rows: &[&PreparedAlertRow],
) -> std::result::Result<Vec<Alert>, sqlx::Error> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut qb = build_batch_alerts_insert(rows);
    qb.build_query_as::<Alert>().fetch_all(pool).await
}

async fn batch_insert_alerts_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    rows: &[PreparedAlertRow],
) -> std::result::Result<Vec<Alert>, sqlx::Error> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let refs: Vec<&PreparedAlertRow> = rows.iter().collect();
    let mut qb = build_batch_alerts_insert(&refs);
    qb.build_query_as::<Alert>().fetch_all(&mut **tx).await
}

/// Batch-persist `detection_matches` review rows inside an active transaction (tolerating `42P01`
/// via SAVEPOINT just like [`persist_review_row_durable_in_tx`]).
async fn batch_persist_review_rows_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    items: &[(&DetectionRule, &[Value])],
) -> Result<()> {
    let mut prepared: Vec<PreparedReviewRow> = Vec::new();
    let mut seen: HashSet<(Uuid, String)> = HashSet::new();
    for &(rule, events) in items {
        if events.is_empty() {
            continue;
        }
        match rule.alert_mode {
            AlertMode::Grouped => {
                if let Some(row) = prepare_review_row(rule, events) {
                    if seen.insert((row.rule_id, row.event_hash.clone())) {
                        prepared.push(row);
                    }
                }
            }
            AlertMode::PerEvent => {
                for ev in events {
                    if let Some(row) = prepare_review_row(rule, std::slice::from_ref(ev)) {
                        if seen.insert((row.rule_id, row.event_hash.clone())) {
                            prepared.push(row);
                        }
                    }
                }
            }
        }
    }
    if prepared.is_empty() {
        return Ok(());
    }

    for chunk in prepared.chunks(REVIEW_ROW_BATCH_CHUNK_SIZE) {
        sqlx::query("SAVEPOINT sp_review_rows_batch")
            .execute(&mut **tx)
            .await
            .map_err(|e| anyhow::Error::new(e).context("savepoint for review rows batch"))?;
        let mut qb = build_batch_review_rows_insert(chunk);
        match qb.build().execute(&mut **tx).await {
            Ok(_) => {
                let _ = sqlx::query("RELEASE SAVEPOINT sp_review_rows_batch")
                    .execute(&mut **tx)
                    .await;
            }
            Err(err)
                if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
            {
                let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_review_rows_batch")
                    .execute(&mut **tx)
                    .await;
                return Ok(());
            }
            Err(err) => {
                let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_review_rows_batch")
                    .execute(&mut **tx)
                    .await;
                return Err(
                    anyhow::Error::new(err).context("batch_persist_review_rows_in_tx failed")
                );
            }
        }
    }
    Ok(())
}

/// Batch-persist uniquely-keyed class 2004 findings into `nanostore_findings_outbox` inside an
/// active transaction (`NEW-P1-04`, `P1-05`), acquiring sorted `pg_advisory_xact_lock`s in ONE
/// query and checking `nanostore_findings_delivery_receipts` in ONE `UNNEST` insert (falling back
/// to per-item `persist_finding_outbox_idempotent_in_tx` on N-1 pre-migration-427 schemas).
async fn batch_persist_findings_outbox_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    items: &[(Option<String>, Value, String, Option<Uuid>)],
) -> Result<bool> {
    if items.is_empty() {
        return Ok(false);
    }

    let mut deduped: BTreeMap<String, (Option<String>, Value, Option<Uuid>)> = BTreeMap::new();
    for (tenant_hdr, finding, dedup_key, alert_id) in items {
        deduped.entry(dedup_key.clone()).or_insert_with(|| {
            let mut safe = finding.clone();
            sanitize_json_for_pg(&mut safe);
            (tenant_hdr.clone(), safe, *alert_id)
        });
    }

    let mut keys: Vec<String> = Vec::with_capacity(deduped.len());
    let mut tenants: Vec<Option<String>> = Vec::with_capacity(deduped.len());
    let mut findings: Vec<Value> = Vec::with_capacity(deduped.len());
    let mut alert_ids: Vec<Option<Uuid>> = Vec::with_capacity(deduped.len());
    for (k, (t, f, a)) in deduped {
        keys.push(k);
        tenants.push(t);
        findings.push(f);
        alert_ids.push(a);
    }

    // Materialize and sort by the exact `bigint` advisory lock key (matching
    // `delete_findings_outbox_on` lock order) so PostgreSQL evaluates `ORDER BY` strictly BEFORE
    // acquiring `pg_advisory_xact_lock` (`Wave 2 P1 #5`).
    sqlx::query(
        "WITH ordered AS MATERIALIZED ( \
             SELECT DISTINCT hashtextextended(k, 1312902735) AS lock_key \
             FROM UNNEST($1::text[]) AS k \
             ORDER BY lock_key \
         ) \
         SELECT pg_advisory_xact_lock(lock_key) FROM ordered",
    )
    .bind(&keys)
    .execute(&mut **tx)
    .await
    .map_err(|e| anyhow::Error::new(e).context("batch lock dedup_keys for finding outbox insert"))?;

    sqlx::query("SAVEPOINT sp_finding_outbox_batch")
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow::Error::new(e).context("savepoint for finding outbox batch"))?;

    let res = sqlx::query(
        r#"
        INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key, alert_id)
        SELECT v.tenant_hdr, v.finding, v.dedup_key, v.alert_id
        FROM UNNEST($1::text[], $2::jsonb[], $3::text[], $4::uuid[])
             AS v(tenant_hdr, finding, dedup_key, alert_id)
        WHERE NOT EXISTS (
            SELECT 1 FROM nanostore_findings_delivery_receipts r
            WHERE r.dedup_key = v.dedup_key
        )
        ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING
        "#,
    )
    .bind(&tenants)
    .bind(&findings)
    .bind(&keys)
    .bind(&alert_ids)
    .execute(&mut **tx)
    .await;

    match res {
        Ok(done) => {
            let _ = sqlx::query("RELEASE SAVEPOINT sp_finding_outbox_batch")
                .execute(&mut **tx)
                .await;
            Ok(done.rows_affected() > 0)
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err)
                || nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
        {
            sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_batch")
                .execute(&mut **tx)
                .await
                .map_err(|e| {
                    anyhow::Error::new(e).context("rollback savepoint sp_finding_outbox_batch")
                })?;
            let mut any_inserted = false;
            for (((t, f), k), a) in tenants
                .iter()
                .zip(findings.iter())
                .zip(keys.iter())
                .zip(alert_ids.iter())
            {
                if persist_finding_outbox_idempotent_in_tx(tx, t.as_deref(), f, k, *a).await? {
                    any_inserted = true;
                }
            }
            Ok(any_inserted)
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_batch")
                .execute(&mut **tx)
                .await;
            Err(anyhow::Error::new(err).context("batch_persist_findings_outbox_in_tx failed"))
        }
    }
}

/// Batch-record durable post-alert hook obligations inside an active transaction (`NEW-P1-06`),
/// tolerating missing `nanostore_alert_hook_outbox` (`42P01`) via SAVEPOINT.
async fn batch_record_alert_hook_obligations_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    pairs: &[(Uuid, Uuid)],
) -> Result<()> {
    if pairs.is_empty() {
        return Ok(());
    }
    let alert_ids: Vec<Uuid> = pairs.iter().map(|(a, _)| *a).collect();
    let rule_ids: Vec<Uuid> = pairs.iter().map(|(_, r)| *r).collect();

    sqlx::query("SAVEPOINT sp_alert_hook_outbox_batch")
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow::Error::new(e).context("savepoint for alert hook outbox batch"))?;
    let res = sqlx::query(
        r#"
        INSERT INTO nanostore_alert_hook_outbox (alert_id, rule_id)
        SELECT v.alert_id, v.rule_id
        FROM UNNEST($1::uuid[], $2::uuid[]) AS v(alert_id, rule_id)
        ON CONFLICT (alert_id) DO NOTHING
        "#,
    )
    .bind(&alert_ids)
    .bind(&rule_ids)
    .execute(&mut **tx)
    .await;
    match res {
        Ok(_) => {
            let _ = sqlx::query("RELEASE SAVEPOINT sp_alert_hook_outbox_batch")
                .execute(&mut **tx)
                .await;
            Ok(())
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
        {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_alert_hook_outbox_batch")
                .execute(&mut **tx)
                .await;
            Ok(())
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_alert_hook_outbox_batch")
                .execute(&mut **tx)
                .await;
            Err(
                anyhow::Error::new(err)
                    .context("batch_record_alert_hook_obligations_in_tx failed"),
            )
        }
    }
}

/// Batch-load detection rules by UUIDs in a single query (`WHERE id = ANY($1)`).
async fn batch_preload_rules(
    pool: &PgPool,
    missing_uuids: &[Uuid],
) -> std::result::Result<HashMap<Uuid, DetectionRule>, sqlx::Error> {
    if missing_uuids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query_as::<_, DetectionRule>(
        "SELECT * FROM detection_rules WHERE id = ANY($1)",
    )
    .bind(missing_uuids)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|r| (r.id, r)).collect())
}

/// Insert a detection alert atomically inside an active PostgreSQL transaction (`P0-09`, `P1-05`).
/// Returns `Ok(Ok(alert))` on fresh insert, `Ok(Err((rule_id, event_hash)))` on dedup conflict,
/// or `Err` on DB error.
async fn insert_alert_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    alert: &NewAlert,
) -> Result<std::result::Result<Alert, (Uuid, String)>> {
    let mut matched_events = alert.matched_events.clone();
    sanitize_json_for_pg(&mut matched_events);
    let events_slice: Vec<Value> = match &matched_events {
        Value::Array(arr) => arr.clone(),
        other => vec![other.clone()],
    };
    let source_types: Vec<String> = distinct_source_types_of(&events_slice)
        .into_iter()
        .map(|s| pg_safe_str(&s).into_owned())
        .collect();
    let event_hash = alert
        .event_hash
        .clone()
        .unwrap_or_else(|| compute_event_hash_of(&events_slice));
    let match_count_col: Option<i32> = alert
        .match_count
        .map(|c| i32::try_from(c).unwrap_or(i32::MAX));
    let source_id = alert.rule_id.to_string();

    let res = sqlx::query_as::<_, Alert>(
        r#"
        INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind, source_id, matched_event_count, source_types)
        VALUES ($1, $2, $3, $4, 'detection', $5, $6, $7)
        ON CONFLICT (rule_id, event_hash) WHERE event_hash IS NOT NULL DO NOTHING
        RETURNING *
        "#,
    )
    .bind(alert.rule_id)
    .bind(alert.severity)
    .bind(&matched_events)
    .bind(&event_hash)
    .bind(&source_id)
    .bind(match_count_col)
    .bind(&source_types)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| anyhow::Error::new(e).context("insert_alert_in_tx failed"))?;

    match res {
        Some(created) => Ok(Ok(created)),
        None => Ok(Err((alert.rule_id, event_hash))),
    }
}

/// Look up an existing [`Alert`] by `(rule_id, event_hash)` inside an active transaction (`P1-05`,
/// `NEW-P1-06`).
async fn lookup_existing_alert_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    rule_id: Uuid,
    event_hash: &str,
) -> Result<Option<Alert>> {
    sqlx::query_as::<_, Alert>(
        "SELECT * FROM alerts WHERE rule_id = $1 AND event_hash = $2 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(rule_id)
    .bind(event_hash)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| anyhow!("lookup_existing_alert_in_tx failed: {e}"))
}

/// Look up an existing [`Alert`] by `(rule_id, event_hash)` on a pool (used to recover obligations
/// when a rule was archived/disabled after alert insert, `P1-05`).
///
/// For `Alerting -> Live` demotion recovery, verifies that `existing_alert.matched_events`
/// actually contains this exact signal's sanitized `matched_event` payload so a distinct new
/// event arriving later in the same grouping window under `RuleMode::Live` is NEVER swallowed by
/// an earlier Alerting receipt (`P1-05` grouped-alert guard).
fn alert_matches_signal_for_live_demotion_recovery(
    existing_alert: &Alert,
    sig_matched_event: &Value,
) -> bool {
    let mut sanitized_sig = sig_matched_event.clone();
    sanitize_json_for_pg(&mut sanitized_sig);
    match &existing_alert.matched_events {
        Value::Array(items) => items.iter().any(|ev| ev == &sanitized_sig || ev == sig_matched_event),
        other => other == &sanitized_sig || other == sig_matched_event,
    }
}

async fn lookup_existing_alert(
    pool: &PgPool,
    rule_id: Uuid,
    event_hash: &str,
) -> Result<Option<Alert>> {
    sqlx::query_as::<_, Alert>(
        "SELECT * FROM alerts WHERE rule_id = $1 AND event_hash = $2 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(rule_id)
    .bind(event_hash)
    .fetch_optional(pool)
    .await
    .map_err(|e| anyhow!("lookup_existing_alert failed: {e}"))
}

/// Idempotently enqueue a uniquely-keyed class 2004 finding inside an active transaction
/// (`NEW-P1-04`, `P1-05`), checking BOTH `nanostore_findings_delivery_receipts` and
/// `nanostore_findings_outbox` under a transaction-scoped advisory lock on `dedup_key`!
async fn persist_finding_outbox_idempotent_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_hdr: Option<&str>,
    finding: &Value,
    dedup_key: &str,
    alert_id: Option<Uuid>,
) -> Result<bool> {
    let mut safe_finding = finding.clone();
    sanitize_json_for_pg(&mut safe_finding);

    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 1312902735))")
        .bind(dedup_key)
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow!("lock dedup_key for finding outbox insert: {e}"))?;

    sqlx::query("SAVEPOINT sp_finding_outbox_insert")
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow!("savepoint for finding outbox insert: {e}"))?;

    let res = sqlx::query(
        r#"
        INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key, alert_id)
        SELECT $1, $2, $3, $4
        WHERE NOT EXISTS (
            SELECT 1 FROM nanostore_findings_delivery_receipts WHERE dedup_key = $3
        )
        ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING
        "#,
    )
    .bind(tenant_hdr)
    .bind(&safe_finding)
    .bind(dedup_key)
    .bind(alert_id)
    .execute(&mut **tx)
    .await;

    match res {
        Ok(done) => {
            let _ = sqlx::query("RELEASE SAVEPOINT sp_finding_outbox_insert")
                .execute(&mut **tx)
                .await;
            Ok(done.rows_affected() > 0)
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
        {
            sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_insert")
                .execute(&mut **tx)
                .await
                .map_err(|e| anyhow!("rollback savepoint sp_finding_outbox_insert: {e}"))?;
            let fallback_keyed = sqlx::query(
                r#"
                INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key, alert_id)
                VALUES ($1, $2, $3, $4)
                ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING
                "#,
            )
            .bind(tenant_hdr)
            .bind(&safe_finding)
            .bind(dedup_key)
            .bind(alert_id)
            .execute(&mut **tx)
            .await;
            match fallback_keyed {
                Ok(done) => {
                    let _ = sqlx::query("RELEASE SAVEPOINT sp_finding_outbox_insert")
                        .execute(&mut **tx)
                        .await;
                    Ok(done.rows_affected() > 0)
                }
                Err(col_err)
                    if nanosiem_core::nanostore_control_plane::is_undefined_column_error(
                        &col_err,
                    ) =>
                {
                    sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_insert")
                        .execute(&mut **tx)
                        .await
                        .map_err(|e| anyhow!("rollback savepoint sp_finding_outbox_insert: {e}"))?;
                    sqlx::query(
                        "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding) VALUES ($1, $2)",
                    )
                    .bind(tenant_hdr)
                    .bind(&safe_finding)
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| anyhow!("legacy findings outbox insert failed: {e}"))?;
                    Ok(true)
                }
                Err(other) => {
                    let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_insert")
                        .execute(&mut **tx)
                        .await;
                    Err(anyhow!(
                        "persist_finding_outbox_idempotent_in_tx fallback failed: {other}"
                    ))
                }
            }
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_column_error(&err) =>
        {
            sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_insert")
                .execute(&mut **tx)
                .await
                .map_err(|e| anyhow!("rollback savepoint sp_finding_outbox_insert: {e}"))?;
            sqlx::query(
                "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding) VALUES ($1, $2)",
            )
            .bind(tenant_hdr)
            .bind(&safe_finding)
            .execute(&mut **tx)
            .await
            .map_err(|e| anyhow!("legacy findings outbox insert failed: {e}"))?;
            Ok(true)
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_finding_outbox_insert")
                .execute(&mut **tx)
                .await;
            Err(anyhow!(
                "persist_finding_outbox_idempotent_in_tx failed: {err}"
            ))
        }
    }
}

/// Record a durable post-alert hook obligation inside the alert transaction (`NEW-P1-06`).
/// Tolerates missing `nanostore_alert_hook_outbox` (`42P01`) on N-1 pre-migration-427 schemas
/// via SAVEPOINT.
async fn record_alert_hook_obligation_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    alert_id: Uuid,
    rule_id: Uuid,
) -> Result<()> {
    sqlx::query("SAVEPOINT sp_alert_hook_outbox")
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow!("savepoint for alert hook outbox: {e}"))?;
    let res = sqlx::query(
        r#"
        INSERT INTO nanostore_alert_hook_outbox (alert_id, rule_id)
        VALUES ($1, $2)
        ON CONFLICT (alert_id) DO NOTHING
        "#,
    )
    .bind(alert_id)
    .bind(rule_id)
    .execute(&mut **tx)
    .await;
    match res {
        Ok(_) => {
            let _ = sqlx::query("RELEASE SAVEPOINT sp_alert_hook_outbox")
                .execute(&mut **tx)
                .await;
            Ok(())
        }
        Err(err)
            if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
        {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_alert_hook_outbox")
                .execute(&mut **tx)
                .await;
            Ok(())
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_alert_hook_outbox")
                .execute(&mut **tx)
                .await;
            Err(anyhow!("record_alert_hook_obligation_in_tx failed: {err}"))
        }
    }
}

/// Persist `detection_matches` review row(s) durably inside an active PostgreSQL transaction
/// (`P1-05`, `P0-09`). Uses a SAVEPOINT to tolerate missing `detection_matches` (`42P01`) on
/// minimal schemas while propagating real DB errors so the caller rolls back and retries!
async fn persist_review_row_durable_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    rule: &DetectionRule,
    events: &[Value],
) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let chunks: Vec<&[Value]> = match rule.alert_mode {
        AlertMode::Grouped => vec![events],
        AlertMode::PerEvent => events.iter().map(std::slice::from_ref).collect(),
    };
    for slice in chunks {
        sqlx::query("SAVEPOINT sp_review_row")
            .execute(&mut **tx)
            .await
            .map_err(|e| anyhow!("savepoint for review row: {e}"))?;
        let event_count = i32::try_from(slice.len()).unwrap_or(i32::MAX);
        let severity_str = severity_label(rule.severity);
        let bounded = bound_match_events(slice);
        let mut matched_events = Value::Array(bounded.events);
        sanitize_json_for_pg(&mut matched_events);
        let source_types: Vec<String> = distinct_source_types_of(slice)
            .into_iter()
            .map(|st| pg_safe_str(&st).into_owned())
            .collect();
        let event_hash = compute_event_hash_of(slice);

        let res = sqlx::query(
            r#"
            INSERT INTO detection_matches
                (rule_id, rule_name, severity, matched_events, event_count, event_hash, source_types)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (rule_id, event_hash) DO NOTHING
            "#,
        )
        .bind(rule.id)
        .bind(&rule.name)
        .bind(severity_str)
        .bind(matched_events)
        .bind(event_count)
        .bind(event_hash)
        .bind(source_types)
        .execute(&mut **tx)
        .await;

        match res {
            Ok(_) => {
                let _ = sqlx::query("RELEASE SAVEPOINT sp_review_row")
                    .execute(&mut **tx)
                    .await;
            }
            Err(err)
                if nanosiem_core::nanostore_control_plane::is_undefined_table_error(&err) =>
            {
                let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_review_row")
                    .execute(&mut **tx)
                    .await;
                tracing::debug!(
                    rule_id = %rule.id,
                    "detection_matches table absent (42P01); skipping review row persistence"
                );
                return Ok(());
            }
            Err(err) => {
                let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_review_row")
                    .execute(&mut **tx)
                    .await;
                return Err(anyhow!("persist_review_row_durable_in_tx failed: {err}"));
            }
        }
    }
    Ok(())
}

async fn store_nano_detection_match_sqlx(
    pool: &PgPool,
    rule: &DetectionRule,
    events: &[Value],
) -> std::result::Result<(), sqlx::Error> {
    if events.is_empty() {
        return Ok(());
    }
    let event_count = i32::try_from(events.len()).unwrap_or(i32::MAX);
    let severity_str = severity_label(rule.severity);
    let bounded = bound_match_events(events);
    let mut matched_events = Value::Array(bounded.events);
    sanitize_json_for_pg(&mut matched_events);

    let source_types: Vec<String> = distinct_source_types_of(events)
        .into_iter()
        .map(|st| pg_safe_str(&st).into_owned())
        .collect();
    let event_hash = compute_event_hash_of(events);

    sqlx::query(
        r#"
        INSERT INTO detection_matches
            (rule_id, rule_name, severity, matched_events, event_count, event_hash, source_types)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (rule_id, event_hash) DO NOTHING
        "#,
    )
    .bind(rule.id)
    .bind(&rule.name)
    .bind(severity_str)
    .bind(matched_events)
    .bind(event_count)
    .bind(event_hash)
    .bind(source_types)
    .execute(pool)
    .await?;
    Ok(())
}

/// Persist a bounded, U+0000-sanitized, RBAC-`source_types`-stamped `detection_matches` row
/// matching `nanosiem_core::detection::service::helpers::store_detection_match_with_pool`.
pub async fn store_nano_detection_match(
    pool: &PgPool,
    rule: &DetectionRule,
    events: &[Value],
) -> Result<()> {
    store_nano_detection_match_sqlx(pool, rule, events)
        .await
        .map_err(|e| anyhow!("store_nano_detection_match failed: {e}"))
}

/// Discover distinct live IOC feed names observed in `nanostore` OCSF segments under fail-closed
/// [`ScopeSet`] RBAC (used by `GET /api/rules/retro-hunt/feeds` in zero-ClickHouse mode).
/// Default lookback window (days) for IOC feed name discovery (`GET /api/rules/retro-hunt/feeds`),
/// preventing all-time uncached full-store scans (Carbon #480 #3).
const IOC_FEED_DISCOVERY_LOOKBACK_DAYS: i64 = 30;

pub async fn list_nano_ioc_feed_names(
    backend: &Arc<super::backend::NanoOcsfBackend>,
    scope: &ScopeSet,
) -> Result<Vec<String>> {
    use nano_spool::query::gear1::QueryCancelContext;
    use nano_spool::query::{optimize_plan, NplPlan, PipeStage};
    use nano_spool::types::FilterExpr;

    let cancel = Arc::new(super::agentlane::AgentLaneCancelToken::new());
    let mut drop_cancel = super::CancelTokenDropGuard::new(Some(Arc::clone(&cancel)));
    let lane_permit = backend
        .lane_controller()
        .acquire(super::lanes::QueryLane::Interactive, Some(cancel.as_ref()))
        .await
        .map_err(|e| anyhow!("list_nano_ioc_feed_names admission failed: {e}"))?;

    let this = Arc::clone(backend);
    let scope = scope.clone();
    let worker_cancel = Arc::clone(&cancel);

    let res = tokio::task::spawn_blocking(move || {
        let _lane_permit = lane_permit;
        if worker_cancel.is_cancelled() {
            return Err(anyhow!("list_nano_ioc_feed_names cancelled"));
        }
        let _ = this.store().refresh_if_changed();
        let snap = this.store().snapshot();
        if snap.segments.is_empty() {
            return Ok(Vec::new());
        }
        let rbac = this.scope_set_to_rbac_for_snapshot(&scope, &snap);
        let lookback_ms =
            (Utc::now() - chrono::Duration::days(IOC_FEED_DISCOVERY_LOOKBACK_DAYS))
                .timestamp_millis();
        // Carbon #480 #3: route through `resolve_segments_for_query_with_hints_and_cancel`
        // (uses bounded LRU reader cache + finite lookback window instead of opening 100% of
        // all-time segments uncached).
        let active_segs = this
            .resolve_segments_for_query_with_hints_and_cancel(
                &snap,
                &rbac,
                None,
                None,
                Some(lookback_ms),
                None,
                Some(&worker_cancel),
            )
            .map_err(|e| anyhow!("list_nano_ioc_feed_names segment resolve failed: {e}"))?
            .segments;
        if active_segs.is_empty() {
            return Ok(Vec::new());
        }
        let plan = optimize_plan(NplPlan {
            search: FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: nano_spool::types::CmpOp::Gte,
                value: lookback_ms.to_string(),
            },
            stages: vec![
                PipeStage::Head(25_000),
                PipeStage::Table(vec![
                    "enrichments.ioc_feed".to_string(),
                    "enrichments.ioc_source".to_string(),
                    "enrichments.provider".to_string(),
                    "unmapped.ioc_feed".to_string(),
                    "unmapped.enrichment_name".to_string(),
                ]),
            ],
        });
        let qctx = QueryCancelContext::with_cancel_flag(worker_cancel.cancel_flag_arc());
        let qctx_cb = qctx.clone();
        let _cb_guard = worker_cancel.register_scoped_interrupt(move || qctx_cb.cancel());
        let (qres, _) = this
            .engine()
            .execute_plan_with_cancel(&plan, &active_segs, &rbac, None, Some(&qctx))?;
        let mut feeds = BTreeSet::new();
        for row in qres.rows {
            for col in [
                "enrichments.ioc_feed",
                "enrichments.ioc_source",
                "enrichments.provider",
                "unmapped.ioc_feed",
                "unmapped.enrichment_name",
            ] {
                if let Some(val) = row.get(col) {
                    collect_feed_values(val, &mut feeds);
                }
            }
        }
        Ok(feeds.into_iter().take(500).collect())
    })
    .await
    .map_err(|e| anyhow!("list_nano_ioc_feed_names worker failed: {e}"))?;
    drop_cancel.disarm();
    res
}

fn collect_feed_values(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::String(s) => {
            for part in s.split(',') {
                let t = part.trim();
                if !t.is_empty() {
                    out.insert(t.to_string());
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_feed_values(item, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use nano_spool::detection::Tier0SignalRingBuffer;
    use nano_spool::ingest::server::{serve_with_config, IngestServerConfig};
    use nano_spool::ingest::ParserRegistry;
    use nanosiem_core::detection::risk::RiskModifier;
    use nanosiem_core::models::detection_rule::AiTriageHints;

    fn sample_rule(mode: RuleMode, alert_mode: AlertMode, detection_mode: DetectionMode) -> DetectionRule {
        DetectionRule {
            id: Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap(),
            name: "Mimikatz Credential Dump".to_string(),
            description: None,
            query: r#"class_uid=1007 process.name="mimikatz.exe""#.to_string(),
            severity: Severity::High,
            mitre_tactics: vec!["TA0006".to_string()],
            mitre_techniques: vec!["T1003".to_string()],
            schedule_cron: None,
            mode,
            narrative: None,
            reference_url: None,
            author: None,
            tags: vec![],
            ai_generated: false,
            realtime_enabled: detection_mode == DetectionMode::RealTime,
            detection_mode,
            materialized_view_name: None,
            risk_score: Some(80),
            risk_entity_field: Some("src_endpoint.ip".to_string()),
            risk_modifiers: sqlx::types::Json(vec![RiskModifier {
                condition: "process.name = mimikatz.exe".to_string(),
                score: 95,
            }]),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(AiTriageHints::default()),
            lookback_minutes: Some(15),
            dataset: None,
            auto_tuning_enabled: false,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".to_string(),
            case_assigned_group: None,
            alert_mode,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".to_string(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
        }
    }

    fn sample_signal(seq: u64, event_time_ms: i64, src_ip: &str, rule_id: Uuid) -> Tier0Signal {
        Tier0Signal {
            seq,
            event_id: Uuid::now_v7().to_string(),
            tenant_id: "default".to_string(),
            source_type: "windows_sysmon".to_string(),
            class_uid: 1007,
            ocsf_version: "1.10.0".to_string(),
            event_time_ms,
            ingest_time_ms: event_time_ms + 5,
            rule_id: rule_uuid_to_tier0_id(rule_id),
            rule_uid: rule_id.to_string(),
            rule_name: "Mimikatz Credential Dump".to_string(),
            severity: "high".to_string(),
            matched_event: json!({
                "class_uid": 1007,
                "source_type": "windows_sysmon",
                "src_endpoint": { "ip": src_ip },
                "device": { "hostname": "wkstn-01" },
                "process": { "name": "mimikatz.exe", "cmd_line": "mimikatz.exe sekurlsa::logonpasswords" },
                "metadata": { "version": "1.10.0" }
            }),
        }
    }

    #[test]
    fn builds_tier0_specs_only_for_active_stateless_realtime_log_rules() {
        let rt_ok = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);

        let mut rt_live = sample_rule(RuleMode::Live, AlertMode::Grouped, DetectionMode::RealTime);
        rt_live.id = Uuid::new_v4();

        let mut rt_staging = sample_rule(RuleMode::Staging, AlertMode::Grouped, DetectionMode::RealTime);
        rt_staging.id = Uuid::new_v4();

        let mut rt_archived = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        rt_archived.id = Uuid::new_v4();
        rt_archived.archived = true;

        let mut rt_stateful = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        rt_stateful.id = Uuid::new_v4();
        rt_stateful.query = "class_uid=3002 status_id=2 | stats count by src_endpoint.ip".to_string();

        let mut sched = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        sched.id = Uuid::new_v4();

        let mut non_logs = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        non_logs.id = Uuid::new_v4();
        non_logs.dataset = Some("risk".to_string());

        let specs = build_tier0_rule_specs(&[
            rt_ok.clone(),
            rt_live.clone(),
            rt_staging,
            rt_archived,
            rt_stateful,
            sched,
            non_logs,
        ]);
        assert_eq!(specs.len(), 2);
        let uids: Vec<&str> = specs.iter().map(|s| s.rule_uid.as_str()).collect();
        assert!(uids.contains(&rt_ok.id.to_string().as_str()));
        assert!(uids.contains(&rt_live.id.to_string().as_str()));
        assert_eq!(tier0_rules_fingerprint(&specs), tier0_rules_fingerprint(&specs));
    }

    #[test]
    fn evaluator_enforces_modes_suppression_window_namespace_isolation_and_risk_weight() {
        let mut eval = NanoSignalEvaluator::new(60, 1024);
        let now = Utc.with_ymd_and_hms(2026, 11, 27, 10, 0, 10).unwrap();
        let t0 = Utc.with_ymd_and_hms(2026, 11, 27, 10, 0, 5).unwrap().timestamp_millis();
        let t1_same_bucket = Utc.with_ymd_and_hms(2026, 11, 27, 10, 0, 55).unwrap().timestamp_millis();
        let t2_next_bucket = Utc.with_ymd_and_hms(2026, 11, 27, 10, 1, 5).unwrap().timestamp_millis();

        // 1. Staging / Paused / Archived are skipped cleanly
        let staging = sample_rule(RuleMode::Staging, AlertMode::Grouped, DetectionMode::RealTime);
        assert_eq!(
            eval.evaluate_tier0_signal(&staging, &sample_signal(1, t0, "10.0.0.1", staging.id), 1.0, now).outcome,
            NanoSignalOutcome::ModeSkipped
        );
        let mut archived = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        archived.archived = true;
        assert_eq!(
            eval.evaluate_tier0_signal(&archived, &sample_signal(2, t0, "10.0.0.1", archived.id), 1.0, now).outcome,
            NanoSignalOutcome::RuleMissing
        );

        // 2. Live bake-in emits LiveMatchReady (OCSF 2004 finding, signal_type="detection_match")
        //    and does NOT suppress Alerting after promotion (audit D17 namespace isolation!)
        let live_rule = sample_rule(RuleMode::Live, AlertMode::Grouped, DetectionMode::RealTime);
        let live_plan = eval.evaluate_tier0_signal(
            &live_rule,
            &sample_signal(3, t0, "10.0.0.9", live_rule.id),
            0.5,
            now,
        );
        assert_eq!(live_plan.outcome, NanoSignalOutcome::LiveMatchReady);
        let live_finding = live_plan.finding_2004.expect("live finding 2004 must be emitted");
        assert!(live_finding.get("unmapped").is_none(), "expected zero unmapped keys: {live_finding:#}");
        assert_eq!(live_finding["class_uid"], 2004);
        assert_eq!(live_finding["source_type"], "signals");
        assert_eq!(live_finding["metadata"]["version"], "1.10.0");
        assert_eq!(live_finding["metadata"]["log_source"], "signals");
        assert_eq!(live_finding["metadata"]["log_name"], "signals");
        assert_eq!(live_finding["finding_info"]["types"], json!(["detection_match"]));
        assert_eq!(live_finding["finding_info"]["analytic"]["state_id"], 3);
        assert_eq!(live_finding["finding_info"]["analytic"]["state"], "Experimental");
        assert_eq!(live_finding["resources"][0]["uid"], "10.0.0.9");
        assert_eq!(live_finding["resources"][0]["type"], "ip");
        assert_eq!(live_finding["resources"][0]["ip"], "10.0.0.9");
        assert_eq!(live_finding["observables"][0]["value"], "10.0.0.9");
        assert_eq!(live_finding["observables"][0]["type_id"], 2);
        assert_eq!(live_finding["observables"][0]["type"], "IP Address");
        assert_eq!(
            live_finding["finding_info"]["data_sources"],
            json!(["windows_sysmon"])
        );
        // Modifier (score=95) * global_weight(0.5) => weighted score 48 (rounded),
        // while P2-7 stamps risk_score = 0 on RuleMode::Live bake-in 2004 findings!
        assert_eq!(live_plan.risk_result.raw_score, 95);
        assert_eq!(live_plan.risk_result.weighted_score, 48);
        assert_eq!(live_finding["risk_score"], 0);
        assert_eq!(live_finding["risk_level_id"], 0);
        assert_eq!(live_finding["risk_level"], "Info");

        // 3. Alerting + Grouped on the SAME (rule, entity, bucket) MUST still fire (namespace isolated)
        let alert_rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let p1 = eval.evaluate_tier0_signal(
            &alert_rule,
            &sample_signal(4, t0, "10.0.0.9", alert_rule.id),
            1.0,
            now,
        );
        assert_eq!(p1.outcome, NanoSignalOutcome::AlertReady);
        assert_eq!(p1.risk_result.weighted_score, 95);
        let f1 = p1.finding_2004.expect("alert finding 2004 must be emitted");
        assert!(f1.get("unmapped").is_none());
        assert_eq!(f1["finding_info"]["analytic"]["algorithm"], "nanostore_realtime");
        assert_eq!(f1["finding_info"]["analytic"]["state_id"], 1);
        assert_eq!(f1["finding_info"]["analytic"]["state"], "Active");
        assert_eq!(f1["finding_info"]["types"], json!(["alert"]));
        assert_eq!(f1["risk_level_id"], 4);
        assert_eq!(f1["risk_level"], "Critical");

        // 4. Repeat signal for same (rule, entity, bucket) is suppressed (`WindowDeduped`)
        let p2 = eval.evaluate_tier0_signal(
            &alert_rule,
            &sample_signal(5, t1_same_bucket, "10.0.0.9", alert_rule.id),
            1.0,
            now,
        );
        assert_eq!(p2.outcome, NanoSignalOutcome::WindowDeduped);
        assert!(p2.finding_2004.is_none());

        // 5. Different entity in the same bucket fires independently
        let p3 = eval.evaluate_tier0_signal(
            &alert_rule,
            &sample_signal(6, t1_same_bucket, "10.0.0.10", alert_rule.id),
            1.0,
            now,
        );
        assert_eq!(p3.outcome, NanoSignalOutcome::AlertReady);

        // 6. Next bucket (60s later) re-emits for original entity
        let p4 = eval.evaluate_tier0_signal(
            &alert_rule,
            &sample_signal(7, t2_next_bucket, "10.0.0.9", alert_rule.id),
            1.0,
            Utc.with_ymd_and_hms(2026, 11, 27, 10, 1, 10).unwrap(),
        );
        assert_eq!(p4.outcome, NanoSignalOutcome::AlertReady);

        // 7. PerEvent rules never window-suppress distinct events
        let per_event = sample_rule(RuleMode::Alerting, AlertMode::PerEvent, DetectionMode::RealTime);
        let pe1 = eval.evaluate_tier0_signal(
            &per_event,
            &sample_signal(8, t0, "10.0.0.9", per_event.id),
            1.0,
            now,
        );
        let pe2 = eval.evaluate_tier0_signal(
            &per_event,
            &sample_signal(9, t1_same_bucket, "10.0.0.9", per_event.id),
            1.0,
            now,
        );
        assert_eq!(pe1.outcome, NanoSignalOutcome::AlertReady);
        assert_eq!(pe2.outcome, NanoSignalOutcome::AlertReady);
    }

    #[tokio::test]
    async fn live_tier0_ingest_to_evaluator_to_ocsf_2004_round_trip_without_clickhouse() {
        let registry = Arc::new(ParserRegistry::new());
        let ingested_2004: Arc<Mutex<Vec<nano_spool::types::OcsfRecord>>> =
            Arc::new(Mutex::new(Vec::new()));
        let cap = Arc::clone(&ingested_2004);
        let sink: nano_spool::ingest::server::IngestSink = Arc::new(move |recs| {
            cap.lock().unwrap().extend(recs);
        });

        let test_ingest_tok = "test-tier0-ingest-token".to_string();
        let test_internal_tok = "test-tier0-internal-token".to_string();
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            Some(sink),
            IngestServerConfig {
                tier0_ring: Some(Arc::new(Tier0SignalRingBuffer::with_capacity(64))),
                ingest_tokens: vec![test_ingest_tok.clone()],
                internal_control_token: Some(test_internal_tok.clone()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();

        let client = Tier0IngestClient::from_ingest_url(&format!("{}/ingest", handle.base_url()))
            .unwrap()
            .with_ingest_token(Some(test_ingest_tok))
            .with_internal_control_token(Some(test_internal_tok));
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let specs = build_tier0_rule_specs(std::slice::from_ref(&rule));
        let load_rep = client.sync_rules(&specs).await.unwrap();
        assert_eq!(load_rep.loaded, 1);

        // Ingest an OCSF 1.10.0 event matching the Tier-0 rule
        let ev = json!({
            "class_uid": 1007,
            "category_uid": 1,
            "activity_id": 1,
            "type_uid": 100701,
            "time": Utc::now().timestamp_millis(),
            "metadata": { "version": "1.10.0", "log_source": "windows_sysmon" },
            "src_endpoint": { "ip": "198.51.100.77" },
            "process": { "name": "mimikatz.exe" },
            "source_type": "windows_sysmon"
        });
        client
            .ingest_ocsf_events("windows_sysmon", None, &[ev])
            .await
            .unwrap();

        // Drain signal -> evaluate -> emit OCSF 1.10.0 class_uid=2004 finding back into nanostore
        let page = client.drain_signals(0, 50).await.unwrap();
        assert_eq!(page.signals.len(), 1);
        let mut evaluator = NanoSignalEvaluator::new(60, 128);
        let plan = evaluator.evaluate_tier0_signal(&rule, &page.signals[0], 1.0, Utc::now());
        assert_eq!(plan.outcome, NanoSignalOutcome::AlertReady);
        let finding = plan.finding_2004.expect("expected 2004 finding");
        assert_eq!(finding["class_uid"], 2004);
        assert_eq!(finding["metadata"]["version"], "1.10.0");

        client
            .ingest_ocsf_events("signals", None, std::slice::from_ref(&finding))
            .await
            .unwrap();

        // Confirm finding landed in sink AND did NOT loop back into Tier-0 signals
        let after = client.drain_signals(page.next_seq, 50).await.unwrap();
        assert!(after.signals.is_empty(), "2004 finding must not re-trigger Tier-0");
        let recs = ingested_2004.lock().unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].class_uid, 1007);
        assert_eq!(recs[1].class_uid, 2004);
        assert_eq!(recs[1].source_type, "signals");

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn p1_8_p1_9_p2_7_tenant_dedup_multi_endpoint_drain_and_transient_pg_retry() {
        // 1. P1-8: compute_signal_dedup_hash MUST isolate distinct tenants
        let rid = Uuid::now_v7();
        let h_a = compute_signal_dedup_hash("alert", Some("tenant-a"), rid, "src_endpoint.ip", "10.0.0.1", 60_000);
        let h_b = compute_signal_dedup_hash("alert", Some("tenant-b"), rid, "src_endpoint.ip", "10.0.0.1", 60_000);
        let h_def1 = compute_signal_dedup_hash("alert", None, rid, "src_endpoint.ip", "10.0.0.1", 60_000);
        let h_def2 = compute_signal_dedup_hash("alert", Some("default"), rid, "src_endpoint.ip", "10.0.0.1", 60_000);
        assert_ne!(h_a, h_b, "Tenant A and Tenant B MUST have distinct dedup hashes");
        assert_eq!(h_def1, h_def2, "None and 'default' normalize identically");

        // Multi-tenant Grouped evaluation: Tenant A MUST NOT suppress Tenant B!
        // (Mythos f026: a rule is pinned to ONE tenant, so the same rule id is pinned per tenant.)
        let mut eval = NanoSignalEvaluator::new(60, 64);
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let mut rule_a = rule.clone();
        rule_a.tags = vec!["tenant:tenant-a".to_string()];
        let mut rule_b = rule.clone();
        rule_b.tags = vec!["tenant:tenant-b".to_string()];
        let now = Utc.with_ymd_and_hms(2026, 11, 27, 10, 0, 10).unwrap();
        let t0 = now.timestamp_millis();
        let mut sig_a = sample_signal(1, t0, "10.0.0.1", rule.id);
        sig_a.tenant_id = "tenant-a".to_string();
        let mut sig_b = sample_signal(2, t0, "10.0.0.1", rule.id);
        sig_b.tenant_id = "tenant-b".to_string();
        assert_eq!(eval.evaluate_tier0_signal(&rule_a, &sig_a, 1.0, now).outcome, NanoSignalOutcome::AlertReady);
        assert_eq!(eval.evaluate_tier0_signal(&rule_b, &sig_b, 1.0, now).outcome, NanoSignalOutcome::AlertReady);

        // 2. P1-9: parse_nano_ocsf_ingest_urls parses comma/whitespace-separated deduplicated URLs
        let parsed_urls = parse_nano_ocsf_ingest_urls(
            "http://ingest-1:18080/ , http://ingest-2:18080\nhttp://ingest-1:18080",
        );
        assert_eq!(
            parsed_urls,
            vec!["http://ingest-1:18080", "http://ingest-2:18080"]
        );

        // 3. P1-9: Multi-endpoint fan-out sync + drain-to-caught-up across >1 page per endpoint
        //    + uncommitted suppression & held watermark on transient PG failure!
        let test_ingest_tok = "test-multi-ingest-token".to_string();
        let test_internal_tok = "test-multi-internal-token".to_string();
        let h1 = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                tier0_ring: Some(Arc::new(Tier0SignalRingBuffer::with_capacity(64))),
                ingest_tokens: vec![test_ingest_tok.clone()],
                internal_control_token: Some(test_internal_tok.clone()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let h2 = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                tier0_ring: Some(Arc::new(Tier0SignalRingBuffer::with_capacity(64))),
                ingest_tokens: vec![test_ingest_tok.clone()],
                internal_control_token: Some(test_internal_tok.clone()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();

        let c1 = Tier0IngestClient::from_ingest_url(&format!("{}/ingest", h1.base_url()))
            .unwrap()
            .with_ingest_token(Some(test_ingest_tok.clone()))
            .with_internal_control_token(Some(test_internal_tok.clone()));
        let c2 = Tier0IngestClient::from_ingest_url(&format!("{}/ingest", h2.base_url()))
            .unwrap()
            .with_ingest_token(Some(test_ingest_tok.clone()))
            .with_internal_control_token(Some(test_internal_tok.clone()));

        // Lazy PG pool pointing at closed port: simulates transient PG outage on `alert_repo.create`!
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();

        let mut cfg = NanoSignalProcessorConfig::default();
        cfg.drain_batch_size = 2; // Force multi-page drain-to-caught-up loop!
        cfg.ingest_url = None;
        cfg.ingest_urls.clear();

        let proc = NanoSignalProcessor::new(dead_pg, cfg).with_ingest_clients(vec![
            Tier0IngestClient::from_ingest_url(&format!("{}/ingest", h1.base_url()))
                .unwrap()
                .with_ingest_token(Some(test_ingest_tok.clone()))
                .with_internal_control_token(Some(test_internal_tok.clone())),
            Tier0IngestClient::from_ingest_url(&format!("{}/ingest", h2.base_url()))
                .unwrap()
                .with_ingest_token(Some(test_ingest_tok))
                .with_internal_control_token(Some(test_internal_tok)),
        ]);
        assert_eq!(proc.endpoint_count(), 2);

        // Phase A (P0-09 + P1-05): With PG unavailable, HTTP Live mode MUST fail closed and
        // MUST NOT swallow outbox/GDPR errors or advance watermarks across either endpoint!
        let live_rule = sample_rule(RuleMode::Live, AlertMode::PerEvent, DetectionMode::RealTime);
        proc.sync_tier0_rules(std::slice::from_ref(&live_rule), true)
            .await
            .unwrap();

        let mk_ev = |ip: &str| {
            json!({
                "class_uid": 1007,
                "category_uid": 1,
                "activity_id": 1,
                "type_uid": 100701,
                "time": Utc::now().timestamp_millis(),
                "metadata": { "version": "1.10.0", "log_source": "windows_sysmon" },
                "src_endpoint": { "ip": ip },
                "process": { "name": "mimikatz.exe" },
                "source_type": "windows_sysmon"
            })
        };
        c1.ingest_ocsf_events("windows_sysmon", None, &[mk_ev("10.0.0.1"), mk_ev("10.0.0.2"), mk_ev("10.0.0.3")])
            .await
            .unwrap();
        c2.ingest_ocsf_events("windows_sysmon", None, &[mk_ev("10.0.1.1"), mk_ev("10.0.1.2")])
            .await
            .unwrap();

        let rep = proc
            .drain_and_process_once(std::slice::from_ref(&live_rule))
            .await
            .unwrap();
        assert_eq!(
            rep.live_matches_recorded, 0,
            "P1-05: HTTP Live mode must NOT advance without durable PG persistence"
        );
        assert!(
            rep.pg_transient_errors >= 2,
            "both endpoints must surface transient PG error: {rep:?}"
        );
        assert_eq!(
            proc.endpoint_last_seq(&h1.base_url()),
            Some(0),
            "P1-05: ep1 watermark must hold at 0 when PG outbox/GDPR check fails"
        );
        assert_eq!(
            proc.endpoint_last_seq(&h2.base_url()),
            Some(0),
            "P1-05: ep2 watermark must hold at 0 when PG outbox/GDPR check fails"
        );

        // Phase B: Alerting + Grouped rule hitting transient PG error MUST NOT commit suppression
        // and MUST NOT advance `endpoint_last_seq` past the failed signal!
        let alert_rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        proc.sync_tier0_rules(std::slice::from_ref(&alert_rule), true)
            .await
            .unwrap();
        c1.ingest_ocsf_events("windows_sysmon", None, &[mk_ev("10.0.9.9")])
            .await
            .unwrap();

        let cache_before = proc.suppression_cache_len();
        let rep_fail = proc
            .drain_and_process_once(std::slice::from_ref(&alert_rule))
            .await
            .unwrap();
        assert!(rep_fail.pg_transient_errors >= 1);
        assert_eq!(rep_fail.alerts_created, 0);
        assert_eq!(
            proc.suppression_cache_len(),
            cache_before,
            "P1-9: suppression cache MUST NOT be poisoned on transient PG failure"
        );
        assert_eq!(
            proc.endpoint_last_seq(&h1.base_url()),
            Some(0),
            "P1-9: watermark MUST NOT advance past unpersisted signal"
        );

        h1.shutdown().await;
        h2.shutdown().await;
    }

    /// R3-a5-12: a signal whose rule is not in the synced set is looked up in Postgres. A
    /// Postgres error there is transient: the watermark holds and nothing counts as
    /// `rule_missing` (it used to skip the signal for good).
    #[tokio::test]
    async fn r3_tier0_rule_lookup_pg_error_holds_the_watermark() {
        let ingest_tok = "r3-a5-12-ingest".to_string();
        let internal_tok = "r3-a5-12-internal".to_string();
        let h = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                tier0_ring: Some(Arc::new(Tier0SignalRingBuffer::with_capacity(64))),
                ingest_tokens: vec![ingest_tok.clone()],
                internal_control_token: Some(internal_tok.clone()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let client = || {
            Tier0IngestClient::from_ingest_url(&format!("{}/ingest", h.base_url()))
                .unwrap()
                .with_ingest_token(Some(ingest_tok.clone()))
                .with_internal_control_token(Some(internal_tok.clone()))
        };
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let mut cfg = NanoSignalProcessorConfig::default();
        cfg.ingest_url = None;
        cfg.ingest_urls.clear();
        let proc = NanoSignalProcessor::new(dead_pg, cfg).with_ingest_clients(vec![client()]);
        let rule = sample_rule(RuleMode::Live, AlertMode::PerEvent, DetectionMode::RealTime);
        proc.sync_tier0_rules(std::slice::from_ref(&rule), true).await.unwrap();
        let ev = json!({
            "class_uid": 1007, "category_uid": 1, "activity_id": 1, "type_uid": 100701,
            "time": Utc::now().timestamp_millis(),
            "metadata": { "version": "1.10.0", "log_source": "windows_sysmon" },
            "src_endpoint": { "ip": "10.0.0.1" },
            "process": { "name": "mimikatz.exe" },
            "source_type": "windows_sysmon"
        });
        client().ingest_ocsf_events("windows_sysmon", None, &[ev]).await.unwrap();
        // The rule is unknown to this drain (deleted from the synced set), so it is looked up.
        let rep = proc.drain_and_process_once(&[]).await.unwrap();
        assert_eq!(rep.rule_missing, 0, "a Postgres error is not a missing rule");
        assert!(rep.pg_transient_errors >= 1, "{rep:?}");
        assert_eq!(proc.endpoint_last_seq(&h.base_url()).unwrap_or(0), 0, "watermark held");
        h.shutdown().await;
    }

    #[test]
    fn tier0_stateless_piped_risk_rule_scores_and_emits_2004_finding() {
        use nano_spool::detection::{Tier0DetectionEngine, Tier0SignalRingBuffer};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        let cs_query = r#"class_uid=1007
| where metadata.log_source="windows_sysmon" OR metadata.log_source="endpoint_edr"
| where process.cmd_line CONTAINS "\\MSSE-" OR process.cmd_line CONTAINS "\\postex_" OR process.cmd_line CONTAINS "\\status_" OR process.cmd_line CONTAINS "\\msagent_" OR process.cmd_line CONTAINS "\\postex_ssh_"
| eval esc_default_cs_named_pipe=(lower(process.cmd_line) CONTAINS "\\msse-" AND lower(process.cmd_line) CONTAINS "\\pipe\\")
| risk score=min(100, 90 + if(esc_default_cs_named_pipe, 5, 0)) entity=device.hostname factor=concat("Cobalt Strike indicators", if(esc_default_cs_named_pipe, "; Default CS named pipe", ""))
| table time, device.hostname, actor.user.name, process.name, process.cmd_line, risk_score, risk_factors"#;

        let mut cs_rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        cs_rule.name = "cobalt_strike_indicators".to_string();
        cs_rule.query = cs_query.to_string();
        cs_rule.risk_score = None;
        cs_rule.risk_entity_field = None;
        cs_rule.risk_modifiers = sqlx::types::Json(vec![]);

        // Must be classified as Tier-0 real-time eligible and included in Tier-0 specs.
        assert!(is_tier0_realtime_eligible(&cs_rule));
        let specs = build_tier0_rule_specs(std::slice::from_ref(&cs_rule));
        assert_eq!(specs.len(), 1);

        let (engine, report) = Tier0DetectionEngine::with_rules(specs).unwrap();
        assert_eq!(report.loaded, 1);
        assert!(report.errors.is_empty());

        let now = Utc.with_ymd_and_hms(2026, 11, 27, 15, 0, 0).unwrap();
        let ts_ms = now.timestamp_millis();
        let rec = OcsfRecord {
            id: mint_uuidv8(ts_ms, 1007, 1, 99),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 3,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 7,
            source_type: "windows_sysmon".to_string(),
            payload: json!({
                "class_uid": 1007,
                "metadata": { "log_source": "windows_sysmon", "version": "1.10.0" },
                "device": { "hostname": "WIN-BEACON-01" },
                "actor": { "user": { "name": "corp\\svc_deploy" } },
                "process": {
                    "name": "cmd.exe",
                    "cmd_line": "cmd.exe /c echo test > \\\\.\\pipe\\MSSE-4192-server"
                }
            }),
            wire_bytes: 320,
            matched_rule_ids: Vec::new(),
        };

        // Production ingest always evaluates per tenant (Mythos f026: rules are tenant-pinned).
        let matches = engine
            .evaluate_batch_for_tenant(&crate::middleware::resolve_default_tenant_id(), std::slice::from_ref(&rec));
        assert_eq!(matches.len(), 1);
        let ring = Tier0SignalRingBuffer::with_capacity(64);
        assert_eq!(ring.push_matches("default", std::slice::from_ref(&rec), &matches), 1);
        let drained = ring.drain_since(0, 10);
        assert_eq!(drained.signals.len(), 1);

        let mut eval = NanoSignalEvaluator::new(60, 1024);
        let plan = eval.evaluate_tier0_signal(&cs_rule, &drained.signals[0], 1.0, now);
        assert_eq!(plan.outcome, NanoSignalOutcome::AlertReady);
        assert_eq!(plan.risk_result.raw_score, 95);
        assert_eq!(plan.risk_result.weighted_score, 95);
        assert_eq!(plan.risk_result.entity, "WIN-BEACON-01");
        assert_eq!(plan.risk_result.entity_field.as_deref(), Some("device.hostname"));
        assert_eq!(plan.risk_entity_type, "hostname");
        assert_eq!(
            plan.risk_result.factors,
            vec!["Cobalt Strike indicators; Default CS named pipe".to_string()]
        );
        let finding = plan.finding_2004.expect("OCSF 2004 finding expected");
        assert!(finding.get("unmapped").is_none());
        assert_eq!(finding["source_type"], "signals");
        assert_eq!(finding["risk_score"], 95);
        assert_eq!(finding["risk_level_id"], 4);
        assert_eq!(finding["risk_level"], "Critical");
        assert_eq!(finding["resources"][0]["uid"], "WIN-BEACON-01");
        assert_eq!(finding["resources"][0]["type"], "hostname");
        assert_eq!(finding["resources"][0]["hostname"], "WIN-BEACON-01");
        assert_eq!(finding["observables"][0]["name"], "device.hostname");
        assert_eq!(finding["observables"][0]["value"], "WIN-BEACON-01");
        assert_eq!(finding["observables"][0]["type_id"], 1);
        assert_eq!(finding["observables"][0]["type"], "Hostname");
        assert_eq!(
            finding["risk_details"],
            "Cobalt Strike indicators; Default CS named pipe"
        );
        assert_eq!(
            finding["finding_info"]["analytic"]["algorithm"],
            "nanostore_realtime"
        );
    }

    #[test]
    fn tier1_truncated_scan_stamps_finding_loudly_and_breaker_caps_scheduled_findings() {
        let now = Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap();
        let ts_ms = now.timestamp_millis();
        let mut rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        rule.name = "accumulated_risk_threshold_exceeded".to_string();
        let alert = NanoDetectionAlert {
            rule_id: rule.id.to_string(),
            rule_name: rule.name.clone(),
            tenant_id: None,
            severity: "high".to_string(),
            entity_key: "alice".to_string(),
            match_count: 1,
            window_start_ms: ts_ms - 60_000,
            window_end_ms: ts_ms,
            window_bucket_start_ms: ts_ms - 60_000,
            dedup_hash: "dedup-trunc".to_string(),
            is_late_arrival_backcheck: false,
            matched_rows: vec![json!({ "risk_entity": "alice", "raw_risk_score": 120 })],
            scan_truncated: true,
        };
        let mut eval = NanoSignalEvaluator::new(60, 1024);
        let plan = eval.evaluate_tier1_alert(&rule, &alert, 1.0, now);
        let finding = plan.finding_2004.expect("2004 finding expected");
        assert_eq!(finding["unmapped"]["nano_scan_truncated"], json!(true));
        assert!(finding["metadata"]["labels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l == "scan_truncated"));
        let matched = alert.to_matched_events_json();
        assert_eq!(matched[0]["_nano_scan_truncated"], json!(true));

        // A non-truncated alert stays clean.
        let clean = NanoDetectionAlert { scan_truncated: false, dedup_hash: "d2".into(), ..alert.clone() };
        let mut eval2 = NanoSignalEvaluator::new(60, 1024);
        let f2 = eval2.evaluate_tier1_alert(&rule, &clean, 1.0, now).finding_2004.unwrap();
        assert!(f2.get("unmapped").and_then(|u| u.get("nano_scan_truncated")).is_none());

        // Breaker on the scheduled path: 1,200 findings from one rule -> 500 + 1 summary.
        let breaker = crate::nano_ocsf::finding_breaker::FindingRateBreaker::new(
            crate::nano_ocsf::finding_breaker::FindingRateBreakerConfig::default(),
        );
        let mut pending: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        pending.insert(None, (0..1_200).map(|_| finding.clone()).collect());
        let capped = breaker.apply(&mut pending, ts_ms);
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].suppressed, 700);
        assert_eq!(pending[&None].len(), 501);
    }

    #[test]
    fn f07_f08_tier1_max_row_entity_type_and_factors_alignment_and_empty_score_fallback() {
        let now = Utc.with_ymd_and_hms(2026, 11, 27, 15, 30, 0).unwrap();
        let ts_ms = now.timestamp_millis();
        let mut rba_rule =
            sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        rba_rule.risk_score = Some(55);
        rba_rule.risk_entity_field = Some("device.hostname".to_string());
        rba_rule.risk_modifiers = sqlx::types::Json(vec![]);

        // 1. F-07: Event 0 has lower risk (ip) and Event 1 has highest risk (user + chained `\u{1f}` factors).
        //    Winner (Event 1) must supply score, entity, explicit entity_type, AND finding risk_factors!
        let alert_multi = NanoDetectionAlert {
            rule_id: rba_rule.id.to_string(),
            rule_name: rba_rule.name.clone(),
            tenant_id: None,
            severity: "high".to_string(),
            entity_key: "10.0.0.1".to_string(),
            match_count: 2,
            window_start_ms: ts_ms - 60_000,
            window_end_ms: ts_ms,
            window_bucket_start_ms: ts_ms - 60_000,
            dedup_hash: "dedup-f07-multi".to_string(),
            is_late_arrival_backcheck: false,
            matched_rows: vec![
                json!({
                    "raw_risk_score": 40,
                    "risk_entity": "10.0.0.1",
                    "risk_entity_type": "ip",
                    "risk_factors": "Low priority factor",
                    "source_type": "windows_sysmon",
                }),
                json!({
                    "raw_risk_score": 95,
                    "risk_entity": "alice",
                    "risk_entity_type": "user",
                    "risk_factors": "Encoded command\u{1f}Escalated",
                    "source_type": "windows_sysmon",
                }),
            ],
            scan_truncated: false,
        };

        let mut eval = NanoSignalEvaluator::new(60, 1024);
        let plan = eval.evaluate_tier1_alert(&rba_rule, &alert_multi, 1.0, now);
        assert_eq!(plan.outcome, NanoSignalOutcome::AlertReady);
        assert_eq!(plan.risk_result.raw_score, 95);
        assert_eq!(plan.risk_result.weighted_score, 95);
        assert_eq!(plan.risk_result.entity, "alice");
        assert_eq!(plan.risk_entity_type, "user");
        assert_eq!(
            plan.risk_result.factors,
            vec!["Encoded command".to_string(), "Escalated".to_string()]
        );
        let finding = plan.finding_2004.expect("2004 finding expected");
        assert!(finding.get("unmapped").is_none());
        assert_eq!(finding["resources"][0]["uid"], "alice");
        assert_eq!(finding["resources"][0]["type"], "user");
        assert_eq!(finding["resources"][0]["user"]["name"], "alice");
        assert_eq!(finding["observables"][0]["value"], "alice");
        assert_eq!(finding["observables"][0]["type_id"], 4);
        assert_eq!(finding["observables"][0]["type"], "User Name");
        assert_eq!(finding["risk_details"], "Encoded command; Escalated");

        // 2. F-07: When the winning highest-risk event omits `risk_entity_type`, do NOT borrow
        //    an unrelated lower-risk event's `risk_entity_type`.
        let alert_no_type_on_winner = NanoDetectionAlert {
            dedup_hash: "dedup-f07-infer".to_string(),
            matched_rows: vec![
                json!({
                    "raw_risk_score": 30,
                    "risk_entity": "10.0.0.2",
                    "risk_entity_type": "ip",
                    "risk_factors": "Low factor",
                }),
                json!({
                    "raw_risk_score": 88,
                    "risk_entity": "bob@example.com",
                    "risk_factors": "High factor",
                }),
            ],
            ..alert_multi.clone()
        };
        let plan2 = eval.evaluate_tier1_alert(&rba_rule, &alert_no_type_on_winner, 1.0, now);
        assert_eq!(plan2.risk_result.entity, "bob@example.com");
        assert_eq!(
            plan2.risk_entity_type, "email",
            "must infer from winning entity, never borrow lower-risk row's ip type"
        );
        let finding2 = plan2.finding_2004.as_ref().unwrap();
        assert!(finding2.get("unmapped").is_none());
        assert_eq!(finding2["risk_details"], "High factor");
        assert_eq!(finding2["observables"][0]["type_id"], 5);
        assert_eq!(finding2["observables"][0]["type"], "Email Address");

        // 3. F-08 (Audit D10): Empty string `raw_risk_score: ""` (Gear-2 SQL NULL) falls back
        //    cleanly to the static rule risk_score (55) instead of misdetecting a query score.
        let alert_empty_score = NanoDetectionAlert {
            dedup_hash: "dedup-f08-empty".to_string(),
            matched_rows: vec![json!({
                "raw_risk_score": "",
                "device.hostname": "SRV-FALLBACK-01",
            })],
            ..alert_multi
        };
        let plan3 = eval.evaluate_tier1_alert(&rba_rule, &alert_empty_score, 1.0, now);
        assert_eq!(plan3.risk_result.raw_score, 55);
        assert_eq!(plan3.risk_result.weighted_score, 55);
        assert_eq!(plan3.risk_result.entity, "SRV-FALLBACK-01");
    }

    #[tokio::test]
    async fn a4_2_and_a4_6_drain_records_tier0_gaps_on_boot_reset_ring_eviction_and_throttle() {
        use axum::{extract::State, routing::get, Json, Router};
        use nano_spool::detection::{
            Tier0RuleFloodBreaker, Tier0SignalsResponse, Tier0StatusResponse, Tier0ThrottleWarning,
        };

        #[derive(Clone)]
        struct MockState {
            responses: Arc<Mutex<VecDeque<Tier0SignalsResponse>>>,
        }

        let warn = Tier0ThrottleWarning {
            tenant_id: "acme".to_string(),
            rule_id: "r-loud".to_string(),
            rule_name: "Loud Rule".to_string(),
            max_signals_per_rule_per_min: 600,
            suppressed_in_window: 12,
            overflow: false,
            transitioned: true,
        };
        let mut synth_sig =
            Tier0RuleFloodBreaker::to_synthetic_warning_signal(&warn, Utc::now().timestamp_millis());
        synth_sig.seq = 21;

        let queue = VecDeque::from(vec![
            // Tick 1: healthy boot-a at seq 5.
            Tier0SignalsResponse {
                boot_id: "boot-a".to_string(),
                signals: Vec::new(),
                next_seq: 5,
                latest_seq: 5,
                oldest_seq: Some(1),
                dropped_total: 0, max_evicted_seq: 0,
                buffered: 0,
                capacity: 64,
                signals_throttled: false,
                signals_suppressed_total: 0,
                throttled_rules: Vec::new(),
            },
            // Tick 2 (initial poll): boot-b (restart detected!).
            Tier0SignalsResponse {
                boot_id: "boot-b".to_string(),
                signals: Vec::new(),
                next_seq: 0,
                latest_seq: 2,
                oldest_seq: Some(1),
                dropped_total: 0, max_evicted_seq: 0,
                buffered: 0,
                capacity: 64,
                signals_throttled: false,
                signals_suppressed_total: 0,
                throttled_rules: Vec::new(),
            },
            // Tick 2 (re-poll from 0 after rewind): empty.
            Tier0SignalsResponse {
                boot_id: "boot-b".to_string(),
                signals: Vec::new(),
                next_seq: 2,
                latest_seq: 2,
                oldest_seq: Some(1),
                dropped_total: 0, max_evicted_seq: 0,
                buffered: 0,
                capacity: 64,
                signals_throttled: false,
                signals_suppressed_total: 0,
                throttled_rules: Vec::new(),
            },
            // Tick 3: ring eviction gap (oldest_seq=20 > since_seq=2+1) + synthetic throttle warning signal!
            Tier0SignalsResponse {
                boot_id: "boot-b".to_string(),
                signals: vec![synth_sig],
                next_seq: 21,
                latest_seq: 21,
                oldest_seq: Some(20),
                dropped_total: 17, max_evicted_seq: 0,
                buffered: 2,
                capacity: 64,
                signals_throttled: true,
                signals_suppressed_total: 12,
                throttled_rules: vec!["acme:r-loud".to_string()],
            },
        ]);

        let st = MockState {
            responses: Arc::new(Mutex::new(queue)),
        };
        let app = Router::new()
            .route(
                "/internal/detections/tier0/signals",
                get(|State(s): State<MockState>| async move {
                    let next = s
                        .responses
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or_default();
                    Json(next)
                }),
            )
            .route(
                "/internal/detections/tier0/status",
                get(|| async move { Json(Tier0StatusResponse::default()) }),
            )
            .with_state(st);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();
        let client = Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap();
        let processor = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default())
            .with_ingest_client(client);

        // Tick 1: establishes boot-a and seq=5, no gap.
        let r1 = processor.drain_and_process_once(&[]).await.unwrap();
        assert!(!r1.tier0_gap_detected);
        assert_eq!(r1.boot_id_reset_events, 0);
        assert!(processor.pending_tier0_gap_in_memory().is_none());

        // Tick 2: boot-a -> boot-b restart records durable Tier-0 gap!
        let r2 = processor.drain_and_process_once(&[]).await.unwrap();
        assert_eq!(r2.boot_id_reset_events, 1);
        assert!(r2.tier0_gap_detected);
        assert!(r2.tier0_gap_start_ms.is_some());
        let (gap_ms, reason) = processor
            .pending_tier0_gap_in_memory()
            .expect("boot_id change must record pending Tier-0 gap");
        assert!(gap_ms > 0);
        assert!(reason.contains("tier0_boot_id_reset"));

        // Clear after simulated reconciliation.
        processor.clear_tier0_gap_in_memory();
        assert!(processor.pending_tier0_gap_in_memory().is_none());

        // Tick 3: ring eviction gap + synthetic throttle warning signal!
        let r3 = processor.drain_and_process_once(&[]).await.unwrap();
        assert_eq!(r3.ring_gap_events, 1);
        assert_eq!(r3.throttled_events, 1);
        assert_eq!(
            r3.rule_missing, 0,
            "synthetic throttle warning signal must NOT be counted as rule_missing"
        );
        assert!(r3.tier0_gap_detected);
        assert!(r3.throttled_rules.iter().any(|x| x == "acme:r-loud"));
        let (_, r3_reason) = processor
            .pending_tier0_gap_in_memory()
            .expect("ring gap + throttle must record pending Tier-0 gap");
        assert!(r3_reason.contains("tier0_ring_eviction_gap"));
        assert!(r3_reason.contains("tier0_flood_breaker_throttled"));

        srv.abort();
    }

    async fn quiet_tier0_mock() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use axum::{routing::get, Json, Router};
        use nano_spool::detection::{Tier0SignalsResponse, Tier0StatusResponse};
        let app = Router::new()
            .route(
                "/internal/detections/tier0/signals",
                get(|| async move {
                    Json(Tier0SignalsResponse {
                        boot_id: "boot-quiet".to_string(),
                        signals: Vec::new(),
                        next_seq: 5,
                        latest_seq: 5,
                        oldest_seq: Some(1),
                        capacity: 64,
                        ..Default::default()
                    })
                }),
            )
            .route(
                "/internal/detections/tier0/status",
                get(|| async move { Json(Tier0StatusResponse::default()) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, srv)
    }

    #[tokio::test]
    async fn r2_p1_3_unhydrated_caught_up_drain_does_not_advance_through_time() {
        let (addr, srv) = quiet_tier0_mock().await;
        // Postgres is down at startup: the saved watermark cannot be loaded.
        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();
        let processor = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default())
            .with_ingest_client(
                Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap(),
            );
        for _ in 0..2 {
            let _ = processor.drain_and_process_once(&[]).await;
        }
        assert_eq!(
            processor.tier0_durable_through_ms(),
            Some(0),
            "a caught-up page before hydration must not move the through-time past a saved gap"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn r2_p1_3_quiet_drain_persists_through_time_without_seq_change() {
        let Ok(url) = std::env::var("R2FIX_PG_URL") else {
            eprintln!("skipped: set R2FIX_PG_URL to a throwaway Postgres");
            return;
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_tier0_watermarks")
            .execute(&pool)
            .await;
        let (addr, srv) = quiet_tier0_mock().await;
        let processor = NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
            .with_ingest_client(
                Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap(),
            );
        let before = Utc::now().timestamp_millis();
        processor.drain_and_process_once(&[]).await.unwrap();
        processor.drain_and_process_once(&[]).await.unwrap();
        let saved: i64 = sqlx::query_scalar(
            "SELECT durable_through_ms FROM nanostore_tier0_watermarks WHERE endpoint_url = $1",
        )
        .bind(format!("http://{addr}"))
        .fetch_optional(&pool)
        .await
        .unwrap()
        .expect("a quiet endpoint must still get its through-time saved");
        assert!(saved >= before - 1_000, "saved={saved} before={before}");
        srv.abort();
    }

    #[tokio::test]
    async fn r2_a4_3_findings_outbox_survives_processor_restart() {
        use axum::{extract::State, http::StatusCode, routing::post, Router};
        let Ok(url) = std::env::var("R2FIX_PG_URL") else {
            eprintln!("skipped: set R2FIX_PG_URL to a throwaway Postgres");
            return;
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_findings_outbox").execute(&pool).await;

        let up = Arc::new(Mutex::new(false));
        let received = Arc::new(Mutex::new(Vec::<Value>::new()));
        let app = Router::new()
            .route(
                "/ingest",
                post(
                    |State((up, recv)): State<(Arc<Mutex<bool>>, Arc<Mutex<Vec<Value>>>)>,
                     axum::Json(body): axum::Json<Vec<Value>>| async move {
                        if !*up.lock().unwrap() {
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        recv.lock().unwrap().extend(body);
                        StatusCode::OK
                    },
                ),
            )
            .with_state((Arc::clone(&up), Arc::clone(&received)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let mk = || {
            NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
                .with_ingest_client(
                    Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap(),
                )
                .with_findings_retry_policy(1, 1, 16)
        };

        // Endpoint down: findings go to the Postgres outbox, not memory.
        let p1 = mk();
        let mut batch: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        batch.insert(Some("tenant-a".into()), vec![json!({"class_uid": 2004, "seq": 1}), json!({"class_uid": 2004, "seq": 2})]);
        assert_eq!(p1.flush_findings_2004(batch).await, 0);
        assert_eq!(p1.pending_findings_retry_len(), 0, "stored durably, not in memory");
        drop(p1); // API restart

        // New processor, endpoint back: the outbox is delivered once and cleared.
        *up.lock().unwrap() = true;
        // Review P1-2: an empty Tier-1 tick (memory queue 0 after the restart) must still drain it.
        let p2 = mk();
        assert_eq!(p2.pending_findings_retry_len(), 0);
        assert!(p2.findings_outbox_maybe_rows(), "unknown at boot");
        let rep = p2.process_tier1_alerts(&HashMap::new(), &[]).await;
        assert_eq!(rep.findings_emitted, 2);
        assert!(!p2.findings_outbox_maybe_rows(), "cleared after a full drain");
        let rep = p2.process_tier1_alerts(&HashMap::new(), &[]).await;
        assert_eq!(rep.findings_emitted, 0, "delivered rows are removed");
        let got = received.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        srv.abort();
    }

    #[tokio::test]
    async fn a4_3_tier1_transient_pg_error_is_counted_and_findings_2004_retry_buffer_recovers() {
        use axum::{extract::State, http::StatusCode, routing::post, Router};

        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();

        // 1. Verify `process_tier1_alerts` reports `failed_alerts` + `transient_errors` + `failed_rule_ids`
        //    whenever `alert_repo.create` hits a transient PostgreSQL failure!
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        let mut rules_by_id = HashMap::new();
        rules_by_id.insert(rule.id.to_string(), &rule);
        let now_ms = Utc::now().timestamp_millis();
        let alert = NanoDetectionAlert {
            rule_id: rule.id.to_string(),
            rule_name: rule.name.clone(),
            tenant_id: None,
            severity: "high".to_string(),
            entity_key: "src_endpoint.ip=10.1.1.1".to_string(),
            match_count: 1,
            window_start_ms: now_ms - 60_000,
            window_end_ms: now_ms,
            window_bucket_start_ms: now_ms - 60_000,
            dedup_hash: "a4_3_transient_pg_hash".to_string(),
            is_late_arrival_backcheck: false,
            matched_rows: vec![json!({
                "class_uid": 1007,
                "src_endpoint.ip": "10.1.1.1",
                "process.name": "mimikatz.exe",
            })],
            scan_truncated: false,
        };

        let proc_pg_fail =
            NanoSignalProcessor::new(lazy_pool.clone(), NanoSignalProcessorConfig::default());
        let batch_rep = proc_pg_fail
            .process_tier1_alerts(&rules_by_id, std::slice::from_ref(&alert))
            .await;
        assert_eq!(batch_rep.alerts_created, 0);
        assert_eq!(batch_rep.failed_alerts, 1);
        assert_eq!(batch_rep.transient_errors, 1);
        assert!(batch_rep.failed_rule_ids.contains(&rule.id.to_string()));

        // 2. Verify `flush_findings_2004` retries with backoff, retains in bounded retry buffer on
        //    sustained failure (respecting buffer cap), and drains cleanly on next tick once healthy!
        let fail_remaining = Arc::new(Mutex::new(3u64));
        let received = Arc::new(Mutex::new(Vec::<Value>::new()));
        let st_fail = Arc::clone(&fail_remaining);
        let st_recv = Arc::clone(&received);

        let app = Router::new()
            .route(
                "/ingest",
                post(
                    |State((rem, recv)): State<(Arc<Mutex<u64>>, Arc<Mutex<Vec<Value>>>)>,
                     axum::Json(body): axum::Json<Vec<Value>>| async move {
                        let should_fail = {
                            let mut guard = rem.lock().unwrap();
                            if *guard > 0 {
                                *guard -= 1;
                                true
                            } else {
                                false
                            }
                        };
                        if should_fail {
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        recv.lock().unwrap().extend(body);
                        StatusCode::OK
                    },
                ),
            )
            .with_state((st_fail, st_recv));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap();
        // Configure 2 attempts (1ms backoff) and cap=2 so first tick fails both attempts and buffers 2 newest of 3!
        let proc_retry = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default())
            .with_ingest_client(client)
            .with_findings_retry_policy(2, 1, 2);

        let mut batch1: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        batch1.insert(
            None,
            vec![
                json!({ "class_uid": 2004, "seq": 1 }),
                json!({ "class_uid": 2004, "seq": 2 }),
                json!({ "class_uid": 2004, "seq": 3 }),
            ],
        );
        // Server rejects 3 calls: attempt 1 & 2 fail (rem goes 3->1), 2 newest buffered, 1 dropped on cap=2.
        let emitted1 = proc_retry.flush_findings_2004(batch1).await;
        assert_eq!(emitted1, 0);
        assert_eq!(proc_retry.pending_findings_retry_len(), 2);
        assert_eq!(proc_retry.findings_retry_dropped_total(), 1);

        // Next tick with empty fresh map: attempt 1 fails (rem goes 1->0), attempt 2 succeeds and delivers both!
        let emitted2 = proc_retry.flush_findings_2004(HashMap::new()).await;
        assert_eq!(emitted2, 2);
        assert_eq!(proc_retry.pending_findings_retry_len(), 0);
        let delivered = received.lock().unwrap();
        assert_eq!(delivered.len(), 2);
        assert_eq!(delivered[0]["seq"], 2);
        assert_eq!(delivered[1]["seq"], 3);

        srv.abort();
    }

    #[tokio::test]
    async fn d30_9_findings_outbox_chunking_partial_delivery_and_413_dead_letter() {
        use axum::{body::Bytes, extract::State, http::StatusCode, routing::post, Router};

        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();

        // Server enforces a strict 64 KiB body limit (returning HTTP 413 above that) AND records
        // each individual POST chunk size & body; also supports failing chunk #2 transiently.
        #[derive(Default)]
        struct ServerState {
            chunk_sizes: Vec<usize>,
            chunk_bytes: Vec<usize>,
            received: Vec<Value>,
            max_body_bytes: usize,
            reject_413_always_tag: Option<String>,
            fail_on_call_idx: Option<usize>,
            calls: usize,
        }
        let st = Arc::new(Mutex::new(ServerState {
            max_body_bytes: 64 * 1024,
            reject_413_always_tag: Some("untruncatable-413".to_string()),
            ..ServerState::default()
        }));

        let app = Router::new()
            .route(
                "/ingest",
                post(
                    |State(state): State<Arc<Mutex<ServerState>>>, body: Bytes| async move {
                        let mut g = state.lock().unwrap();
                        let call_idx = g.calls;
                        g.calls += 1;
                        if g.fail_on_call_idx == Some(call_idx) {
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        if body.len() > g.max_body_bytes {
                            return StatusCode::PAYLOAD_TOO_LARGE;
                        }
                        let parsed: Vec<Value> = serde_json::from_slice(&body).unwrap();
                        if let Some(ref tag) = g.reject_413_always_tag {
                            if parsed.iter().any(|v| {
                                v.pointer("/finding_info/uid").and_then(Value::as_str)
                                    == Some(tag.as_str())
                            }) {
                                return StatusCode::PAYLOAD_TOO_LARGE;
                            }
                        }
                        g.chunk_sizes.push(parsed.len());
                        g.chunk_bytes.push(body.len());
                        g.received.extend(parsed);
                        StatusCode::OK
                    },
                ),
            )
            .with_state(Arc::clone(&st));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap();
        let proc = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default())
            .with_ingest_client(client)
            .with_findings_retry_policy(1, 1, 1024);

        // 1. 600 small findings -> must chunk at <= 250 items/POST (250 + 250 + 100 = 3 POSTs)!
        let mut batch_600: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        batch_600.insert(
            Some("tenant-a".into()),
            (0..600)
                .map(|i| json!({ "class_uid": 2004, "seq": i }))
                .collect(),
        );
        let emitted = proc.flush_findings_2004(batch_600).await;
        assert_eq!(emitted, 600);
        {
            let g = st.lock().unwrap();
            assert_eq!(g.chunk_sizes, vec![250, 250, 100]);
            assert_eq!(g.received.len(), 600);
        }

        // 2. Oversized finding with giant `raw_data` (>64 KiB server limit) + un-truncatable 413
        //    poison finding + healthy neighbor:
        //    - Multi-item chunk gets 413 -> splits cleanly
        //    - Giant `raw_data` finding truncates & delivers!
        //    - Un-truncatable `dead_tag` finding dead-letters (NOT requeued!)
        //    - Healthy neighbor delivers cleanly!
        {
            let mut g = st.lock().unwrap();
            g.chunk_sizes.clear();
            g.chunk_bytes.clear();
            g.received.clear();
        }
        let mut batch_413: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        batch_413.insert(
            Some("tenant-b".into()),
            vec![
                json!({
                    "class_uid": 2004,
                    "finding_info": { "uid": "oversize-truncatable" },
                    "raw_data": "X".repeat(90 * 1024),
                }),
                json!({
                    "class_uid": 2004,
                    "finding_info": { "uid": "untruncatable-413" },
                    "message": "small but server always 413s",
                }),
                json!({
                    "class_uid": 2004,
                    "finding_info": { "uid": "healthy-neighbor" },
                }),
            ],
        );
        let emitted_413 = proc.flush_findings_2004(batch_413).await;
        assert_eq!(emitted_413, 2, "truncatable oversize + healthy neighbor must deliver while poison 413 dead-letters");
        assert_eq!(
            proc.pending_findings_retry_len(),
            0,
            "dead-lettered 413 finding must NEVER be requeued to deadlock the outbox"
        );
        {
            let g = st.lock().unwrap();
            let uids: Vec<&str> = g
                .received
                .iter()
                .filter_map(|v| v.pointer("/finding_info/uid").and_then(Value::as_str))
                .collect();
            assert!(uids.contains(&"oversize-truncatable"));
            assert!(uids.contains(&"healthy-neighbor"));
            assert!(!uids.contains(&"untruncatable-413"));
            let trunc_row = g
                .received
                .iter()
                .find(|v| {
                    v.pointer("/finding_info/uid").and_then(Value::as_str)
                        == Some("oversize-truncatable")
                })
                .unwrap();
            assert_eq!(trunc_row.get("_nano_truncated"), Some(&Value::Bool(true)));
        }

        // 2b. Byte-budget chunking (`chunk_findings_by_count_and_bytes`) enforces <= 4 MiB ceiling!
        let big_items: Vec<(Option<i64>, Value)> = (0..10)
            .map(|i| {
                (
                    Some(i as i64),
                    json!({ "class_uid": 2004, "blob": "A".repeat(1024 * 1024) }),
                )
            })
            .collect();
        let byte_chunks = chunk_findings_by_count_and_bytes(big_items, 250, 4 * 1024 * 1024);
        assert!(
            byte_chunks.len() >= 3,
            "10 x 1 MiB findings must split into >=3 chunks under 4 MiB byte cap, got {}",
            byte_chunks.len()
        );
        for (c, _) in &byte_chunks {
            let payload: Vec<&Value> = c.iter().map(|(_, v)| v).collect();
            let bytes = serde_json::to_vec(&payload).unwrap().len();
            assert!(
                bytes <= 4 * 1024 * 1024,
                "each chunk must stay <= 4 MiB, got {bytes}"
            );
        }

        // 3. Partial delivery across chunks: 500 small findings (2 chunks of 250); chunk 1 succeeds,
        //    chunk 2 fails 503 -> 250 emitted, ONLY 250 remaining requeued (no duplicate chunk 1!).
        {
            let mut g = st.lock().unwrap();
            g.chunk_sizes.clear();
            g.received.clear();
            g.calls = 0;
            g.fail_on_call_idx = Some(1); // fail 2nd POST
        }
        let mut batch_partial: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        batch_partial.insert(
            Some("tenant-c".into()),
            (0..500)
                .map(|i| json!({ "class_uid": 2004, "seq": i }))
                .collect(),
        );
        let emitted_partial = proc.flush_findings_2004(batch_partial).await;
        assert_eq!(emitted_partial, 250);
        assert_eq!(proc.pending_findings_retry_len(), 250);

        // Next tick with server healthy drains the remaining 250!
        st.lock().unwrap().fail_on_call_idx = None;
        let emitted_rest = proc.flush_findings_2004(HashMap::new()).await;
        assert_eq!(emitted_rest, 250);
        assert_eq!(proc.pending_findings_retry_len(), 0);
        assert_eq!(st.lock().unwrap().received.len(), 500);

        srv.abort();
    }

    // ---- Mythos f026: real-time rules and alerts are tenant-scoped ----

    #[test]
    fn f026_untagged_rule_spec_is_pinned_to_the_deployment_tenant_not_global() {
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let specs = build_tier0_rule_specs(std::slice::from_ref(&rule));
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0].tenant_id.as_deref(),
            Some(crate::middleware::resolve_default_tenant_id().as_str()),
            "an untagged rule must never be `None` (= every tenant)"
        );
        let mut tagged = rule.clone();
        tagged.tags = vec![" TENANT: acme ".to_string()];
        let specs = build_tier0_rule_specs(std::slice::from_ref(&tagged));
        assert_eq!(specs[0].tenant_id.as_deref(), Some("acme"));
    }

    #[test]
    fn f026_tier0_engine_does_not_evaluate_untagged_rule_on_foreign_tenant() {
        use nano_spool::detection::Tier0DetectionEngine;
        let mut rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        rule.query = "class_uid=1007".to_string();
        assert!(is_tier0_realtime_eligible(&rule));
        let specs = build_tier0_rule_specs(std::slice::from_ref(&rule));
        let (engine, report) = Tier0DetectionEngine::with_rules(specs).unwrap();
        assert_eq!(report.loaded, 1);
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        let ts_ms = Utc::now().timestamp_millis();
        let rec = OcsfRecord {
            id: mint_uuidv8(ts_ms, 1007, 1, 7),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 1,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 7,
            source_type: "windows_sysmon".to_string(),
            payload: json!({"class_uid": 1007, "metadata": {"log_source": "windows_sysmon"}}),
            wire_bytes: 64,
            matched_rule_ids: Vec::new(),
        };
        let own = engine.evaluate_batch_for_tenant(
            &crate::middleware::resolve_default_tenant_id(),
            std::slice::from_ref(&rec),
        );
        assert_eq!(own.len(), 1, "rule still fires on the deployment's own tenant");
        let foreign = engine.evaluate_batch_for_tenant("tenant-other-f026", std::slice::from_ref(&rec));
        assert!(foreign.is_empty(), "deployment rule must not fire on another tenant's events");
    }

    #[test]
    fn f026_cross_tenant_signal_never_becomes_an_alert_or_finding() {
        let mut eval = NanoSignalEvaluator::new(60, 64);
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let now = Utc::now();
        let mut sig = sample_signal(1, now.timestamp_millis(), "10.0.0.9", rule.id);
        sig.tenant_id = "tenant-victim".to_string();
        let plan = eval.evaluate_tier0_signal(&rule, &sig, 1.0, now);
        assert_eq!(plan.outcome, NanoSignalOutcome::RuleMissing);
        assert!(plan.finding_2004.is_none());
        assert!(plan.matched_events.is_empty(), "no foreign event may reach the PG alert");

        // A rule pinned to tenant A refuses tenant B's signal, accepts tenant A's.
        let mut pinned = rule.clone();
        pinned.tags = vec!["tenant:tenant-a".to_string()];
        sig.tenant_id = "tenant-b".to_string();
        assert_eq!(
            eval.evaluate_tier0_signal(&pinned, &sig, 1.0, now).outcome,
            NanoSignalOutcome::RuleMissing
        );
        sig.tenant_id = "tenant-a".to_string();
        assert_eq!(
            eval.evaluate_tier0_signal(&pinned, &sig, 1.0, now).outcome,
            NanoSignalOutcome::AlertReady
        );
    }

    #[test]
    fn f026_single_tenant_default_signal_still_alerts() {
        let mut eval = NanoSignalEvaluator::new(60, 64);
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let now = Utc::now();
        let mut sig = sample_signal(1, now.timestamp_millis(), "10.0.0.10", rule.id);
        sig.tenant_id = crate::middleware::resolve_default_tenant_id();
        assert_eq!(
            eval.evaluate_tier0_signal(&rule, &sig, 1.0, now).outcome,
            NanoSignalOutcome::AlertReady
        );
        assert!(signal_tenant_in_rule_scope(&rule, &sig.tenant_id));
    }

    #[test]
    fn rc3_ws3_mixed_case_tenant_rule_evaluates_to_alert_ready_for_acme_and_mixed_case_signal() {
        let mut eval = NanoSignalEvaluator::new(60, 64);
        let mut pinned = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        pinned.tags = vec!["tenant:Acme".to_string()];
        let now = Utc::now();

        // Both a pre-upgrade mixed-case `"Acme"` signal AND a normalized `"acme"` signal must
        // pass the rule-tenant gate and become `AlertReady`, while `"globex"` is refused.
        let mut sig_mixed = sample_signal(1, now.timestamp_millis(), "10.0.0.10", pinned.id);
        sig_mixed.tenant_id = "Acme".to_string();
        assert!(signal_tenant_in_rule_scope(&pinned, &sig_mixed.tenant_id));
        assert_eq!(
            eval.evaluate_tier0_signal(&pinned, &sig_mixed, 1.0, now).outcome,
            NanoSignalOutcome::AlertReady
        );

        let mut sig_lower = sample_signal(2, now.timestamp_millis() + 1, "10.0.0.11", pinned.id);
        sig_lower.tenant_id = "acme".to_string();
        assert!(signal_tenant_in_rule_scope(&pinned, &sig_lower.tenant_id));
        assert_eq!(
            eval.evaluate_tier0_signal(&pinned, &sig_lower, 1.0, now).outcome,
            NanoSignalOutcome::AlertReady
        );

        let mut sig_foreign = sample_signal(3, now.timestamp_millis() + 2, "10.0.0.12", pinned.id);
        sig_foreign.tenant_id = "globex".to_string();
        assert!(!signal_tenant_in_rule_scope(&pinned, &sig_foreign.tenant_id));
        assert_eq!(
            eval.evaluate_tier0_signal(&pinned, &sig_foreign, 1.0, now).outcome,
            NanoSignalOutcome::RuleMissing
        );
    }

    #[test]
    fn findings_retry_honors_inflight_409_and_retry_after_floor() {
        let err_409_ra = anyhow!(
            "POST http://nano-spool:18080/ingest returned HTTP 409 Conflict [retry_after=1s]: \
             {{\"text\":\"A request with this Idempotency-Key is still being written; retry shortly\"}}"
        );
        let floor = retry_floor_ms_for_ingest_error(&err_409_ra);
        assert_eq!(floor, Some(1_000));
        assert_eq!(findings_retry_delay_ms(1, 50, floor), 1_000);
        assert_eq!(findings_retry_delay_ms(2, 50, floor), 1_000);
        // Unit tests with base_backoff_ms == 0 remain instant.
        assert_eq!(findings_retry_delay_ms(1, 0, floor), 0);

        let err_409_body_only = anyhow!(
            "POST http://nano-spool:18080/ingest returned HTTP 409 Conflict: still being written"
        );
        assert_eq!(retry_floor_ms_for_ingest_error(&err_409_body_only), Some(1_000));

        let err_429_ra = anyhow!(
            "POST http://nano-spool:18080/ingest returned HTTP 429 Too Many Requests [retry_after=3s]: busy"
        );
        assert_eq!(retry_floor_ms_for_ingest_error(&err_429_ra), Some(3_000));
        assert_eq!(
            findings_retry_delay_ms(1, 50, retry_floor_ms_for_ingest_error(&err_429_ra)),
            3_000
        );

        let err_409_mismatch = anyhow!(
            "POST http://nano-spool:18080/ingest returned HTTP 409 Conflict: different request body"
        );
        assert_eq!(retry_floor_ms_for_ingest_error(&err_409_mismatch), None);
        assert_eq!(findings_retry_delay_ms(1, 50, None), 50);
    }

    #[test]
    fn wave2_p0_2_tier0_and_tier1_realtime_share_dedup_hash_and_suppress_safety_net_double_fire() {
        // P0 #2: Tier-0 real-time signal evaluation and Tier-1 15-minute safety-net evaluation
        // MUST compute byte-identical dedup hashes for `DetectionMode::RealTime` rules (both
        // `AlertMode::Grouped` and `AlertMode::PerEvent`, and both `Alerting` and `Live` modes)
        // so the shared `NanoSignalEvaluator` suppresses double-fires while still letting genuinely
        // missed events in other buckets / entities / event IDs fire cleanly.
        let suppression_secs = 300u64;
        let mut eval = NanoSignalEvaluator::new(suppression_secs, 64);

        let base_ts = chrono::DateTime::from_timestamp(1_780_000_200, 0).unwrap();
        let safety_net_ts = base_ts + chrono::Duration::minutes(14);
        let tenant = crate::middleware::resolve_default_tenant_id();

        // --- Case 1: AlertMode::Grouped + RuleMode::Alerting ---
        let rule_grouped =
            sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let mut sig = sample_signal(1, base_ts.timestamp_millis(), "10.0.0.9", rule_grouped.id);
        sig.tenant_id = tenant.clone();
        let plan_t0 = eval.evaluate_tier0_signal(&rule_grouped, &sig, 1.0, base_ts);
        assert_eq!(plan_t0.outcome, NanoSignalOutcome::AlertReady);

        // Tier-1 safety-net scans the columnar row (flattened dotted keys!) 14 minutes later.
        let tier1_alert = NanoDetectionAlert {
            rule_id: rule_grouped.id.to_string(),
            rule_name: rule_grouped.name.clone(),
            tenant_id: Some(tenant.clone()),
            severity: "high".to_string(),
            entity_key: "src_endpoint.ip=10.0.0.9".to_string(),
            match_count: 1,
            window_start_ms: (base_ts - chrono::Duration::minutes(15)).timestamp_millis(),
            window_end_ms: safety_net_ts.timestamp_millis(),
            window_bucket_start_ms: (base_ts.timestamp_millis() / 300_000) * 300_000,
            dedup_hash: "ignored-raw-tier1-hash".to_string(),
            is_late_arrival_backcheck: false,
            matched_rows: vec![json!({
                "_id": sig.event_id,
                "event_time_ms": base_ts.timestamp_millis(),
                "class_uid": 1007,
                "source_type": "windows_sysmon",
                "src_endpoint.ip": "10.0.0.9",
                "device.hostname": "wkstn-01",
                "process.name": "mimikatz.exe",
            })],
            scan_truncated: false,
        };
        let plan_t1 = eval.evaluate_tier1_alert(&rule_grouped, &tier1_alert, 1.0, safety_net_ts);
        assert_eq!(
            plan_t1.dedup_hash, plan_t0.dedup_hash,
            "Tier-0 and Tier-1 RealTime Grouped dedup hashes MUST be byte-identical"
        );
        assert_eq!(
            plan_t1.outcome,
            NanoSignalOutcome::WindowDeduped,
            "15-minute Tier-1 safety-net must NOT double-fire an event already seen in Tier-0"
        );
        assert!(plan_t1.finding_2004.is_none());

        // A genuinely missed event on a DIFFERENT entity in the same window MUST still fire.
        let mut missed_entity_alert = tier1_alert.clone();
        missed_entity_alert.entity_key = "src_endpoint.ip=10.0.0.99".to_string();
        missed_entity_alert.matched_rows = vec![json!({
            "_id": Uuid::now_v7().to_string(),
            "event_time_ms": base_ts.timestamp_millis(),
            "class_uid": 1007,
            "source_type": "windows_sysmon",
            "src_endpoint.ip": "10.0.0.99",
            "process.name": "mimikatz.exe",
        })];
        let plan_missed =
            eval.evaluate_tier1_alert(&rule_grouped, &missed_entity_alert, 1.0, safety_net_ts);
        assert_eq!(plan_missed.outcome, NanoSignalOutcome::AlertReady);
        assert_ne!(plan_missed.dedup_hash, plan_t0.dedup_hash);

        // --- Case 2: RuleMode::Live (no alert suppression, still MUST NOT emit 2x 2004 findings!) ---
        let mut rule_live =
            sample_rule(RuleMode::Live, AlertMode::Grouped, DetectionMode::RealTime);
        rule_live.id = Uuid::now_v7();
        let mut sig_live = sample_signal(2, base_ts.timestamp_millis(), "10.0.0.15", rule_live.id);
        sig_live.tenant_id = tenant.clone();
        let live_t0 = eval.evaluate_tier0_signal(&rule_live, &sig_live, 1.0, base_ts);
        assert_eq!(live_t0.outcome, NanoSignalOutcome::LiveMatchReady);
        assert!(live_t0.finding_2004.is_some());

        let live_alert = NanoDetectionAlert {
            rule_id: rule_live.id.to_string(),
            rule_name: rule_live.name.clone(),
            tenant_id: Some(tenant.clone()),
            severity: "high".to_string(),
            entity_key: "src_endpoint.ip=10.0.0.15".to_string(),
            match_count: 1,
            window_start_ms: (base_ts - chrono::Duration::minutes(15)).timestamp_millis(),
            window_end_ms: safety_net_ts.timestamp_millis(),
            window_bucket_start_ms: (base_ts.timestamp_millis() / 300_000) * 300_000,
            dedup_hash: "ignored".to_string(),
            is_late_arrival_backcheck: false,
            matched_rows: vec![json!({
                "_id": sig_live.event_id,
                "event_time_ms": base_ts.timestamp_millis(),
                "class_uid": 1007,
                "source_type": "windows_sysmon",
                "src_endpoint.ip": "10.0.0.15",
                "process.name": "mimikatz.exe",
            })],
            scan_truncated: false,
        };
        let live_t1 = eval.evaluate_tier1_alert(&rule_live, &live_alert, 1.0, safety_net_ts);
        assert_eq!(live_t1.dedup_hash, live_t0.dedup_hash);
        assert_eq!(
            live_t1.outcome,
            NanoSignalOutcome::WindowDeduped,
            "RuleMode::Live safety-net must NOT double-emit 2004 findings / 2x risk score"
        );
        assert!(live_t1.finding_2004.is_none());

        // --- Case 3: AlertMode::PerEvent ---
        let mut rule_pe =
            sample_rule(RuleMode::Alerting, AlertMode::PerEvent, DetectionMode::RealTime);
        rule_pe.id = Uuid::now_v7();
        let mut sig_pe = sample_signal(3, base_ts.timestamp_millis(), "10.0.0.21", rule_pe.id);
        sig_pe.tenant_id = tenant.clone();
        let pe_t0 = eval.evaluate_tier0_signal(&rule_pe, &sig_pe, 1.0, base_ts);
        assert_eq!(pe_t0.outcome, NanoSignalOutcome::AlertReady);

        let pe_alert_same = NanoDetectionAlert {
            rule_id: rule_pe.id.to_string(),
            rule_name: rule_pe.name.clone(),
            tenant_id: Some(tenant.clone()),
            severity: "high".to_string(),
            entity_key: "src_endpoint.ip=10.0.0.21".to_string(),
            match_count: 1,
            window_start_ms: (base_ts - chrono::Duration::minutes(15)).timestamp_millis(),
            window_end_ms: safety_net_ts.timestamp_millis(),
            window_bucket_start_ms: (base_ts.timestamp_millis() / 300_000) * 300_000,
            dedup_hash: "ignored".to_string(),
            is_late_arrival_backcheck: false,
            matched_rows: vec![json!({
                "_id": sig_pe.event_id,
                "event_time_ms": base_ts.timestamp_millis(),
                "class_uid": 1007,
                "source_type": "windows_sysmon",
                "src_endpoint.ip": "10.0.0.21",
                "process.name": "mimikatz.exe",
            })],
            scan_truncated: false,
        };
        let pe_t1_same = eval.evaluate_tier1_alert(&rule_pe, &pe_alert_same, 1.0, safety_net_ts);
        assert_eq!(pe_t1_same.dedup_hash, pe_t0.dedup_hash);
        assert_eq!(pe_t1_same.outcome, NanoSignalOutcome::WindowDeduped);

        // Second distinct event_id for the SAME entity in the SAME bucket MUST fire in PerEvent mode!
        let mut pe_alert_other = pe_alert_same;
        pe_alert_other.matched_rows = vec![json!({
            "_id": Uuid::now_v7().to_string(),
            "event_time_ms": base_ts.timestamp_millis() + 1_000,
            "class_uid": 1007,
            "source_type": "windows_sysmon",
            "src_endpoint.ip": "10.0.0.21",
            "process.name": "mimikatz.exe",
        })];
        let pe_t1_other =
            eval.evaluate_tier1_alert(&rule_pe, &pe_alert_other, 1.0, safety_net_ts);
        assert_eq!(pe_t1_other.outcome, NanoSignalOutcome::AlertReady);
        assert_ne!(pe_t1_other.dedup_hash, pe_t0.dedup_hash);
    }

    #[test]
    fn wave2_p1_11_rule_tenant_scope_with_fallback_accepts_colon_and_equals() {
        let mut rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        assert_eq!(rule_tenant_scope_with_fallback(&rule, "prod-tenant"), "prod-tenant");

        rule.tags = vec!["env:prod".to_string(), "tenant:acme".to_string()];
        assert_eq!(rule_tenant_scope_with_fallback(&rule, "prod-tenant"), "acme");

        rule.tags = vec![" TENANT = beta-corp ".to_string()];
        assert_eq!(rule_tenant_scope_with_fallback(&rule, "prod-tenant"), "beta-corp");
    }

    #[test]
    fn p0_1_rule_tenant_scope_and_reserved_tag_validator_have_zero_parser_differential() {
        use nanosiem_core::auth::{
            is_reserved_tenant_tag, reconcile_rule_tags_for_create, INVALID_TENANT_SENTINEL,
        };

        let mut rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        let fallback = "prod-fallback";

        // Every tag the consumer recognizes as a reserved tenant scope MUST ALSO be
        // flagged by `is_reserved_tenant_tag` and rejected for non-platform callers.
        let cases: &[(&str, bool, &str)] = &[
            ("tenant:victim", true, "victim"),
            ("tenant=victim", true, "victim"),
            ("tenant :victim", true, "victim"),
            ("tenant  =victim", true, "victim"),
            ("TENANT\t:victim", true, "victim"),
            (" TENANT = beta-corp ", true, "beta-corp"),
            ("tenant:", true, INVALID_TENANT_SENTINEL),
            ("tenant :", true, INVALID_TENANT_SENTINEL),
            ("tenant=", true, INVALID_TENANT_SENTINEL),
            ("tenant=..", true, INVALID_TENANT_SENTINEL),
            ("tenant:a/b", true, INVALID_TENANT_SENTINEL),
            ("tenant:a b", true, INVALID_TENANT_SENTINEL),
            ("tenant:__invalid_tenant__", true, INVALID_TENANT_SENTINEL),
            // Non-reserved ordinary tags must fall through to fallback on BOTH sides.
            ("tenants:list", false, fallback),
            ("env:prod", false, fallback),
            ("my-tenant:acme", false, fallback),
        ];

        for &(tag, expected_reserved, expected_scope) in cases {
            assert_eq!(
                is_reserved_tenant_tag(tag),
                expected_reserved,
                "is_reserved_tenant_tag({tag:?})"
            );

            // Non-platform unscoped caller validation must reject iff reserved.
            let non_platform =
                reconcile_rule_tags_for_create(Some(vec![tag.to_string()]), None, false);
            assert_eq!(
                non_platform.is_err(),
                expected_reserved,
                "non-platform create validation parity for {tag:?}"
            );

            // Consumer (`rule_tenant_scope_with_fallback`) must agree 100%.
            rule.tags = vec![tag.to_string()];
            assert_eq!(
                rule_tenant_scope_with_fallback(&rule, fallback),
                expected_scope,
                "rule_tenant_scope_with_fallback({tag:?})"
            );

            // Fail-closed sentinel rules must NEVER match any signal (even spoofed sentinel).
            if expected_scope == INVALID_TENANT_SENTINEL {
                assert_eq!(rule_tenant_scope(&rule), INVALID_TENANT_SENTINEL);
                assert!(!signal_tenant_in_rule_scope(&rule, fallback));
                assert!(!signal_tenant_in_rule_scope(&rule, INVALID_TENANT_SENTINEL));
            }
        }

        // Conflicting reserved tags across whitespace/delimiter variants fail closed on BOTH sides.
        for conflict in [
            vec!["tenant:acme".to_string(), "tenant:globex".to_string()],
            vec!["tenant:acme".to_string(), "tenant :globex".to_string()],
            vec!["tenant:acme".to_string(), "TENANT\t=..".to_string()],
        ] {
            assert!(
                reconcile_rule_tags_for_create(Some(conflict.clone()), None, true).is_err(),
                "platform admin create must reject conflicting/malformed tags {conflict:?}"
            );
            rule.tags = conflict.clone();
            assert_eq!(
                rule_tenant_scope_with_fallback(&rule, fallback),
                INVALID_TENANT_SENTINEL,
                "consumer must fail closed for {conflict:?}"
            );
            assert!(!signal_tenant_in_rule_scope(&rule, "acme"));
            assert!(!signal_tenant_in_rule_scope(&rule, INVALID_TENANT_SENTINEL));
        }
    }

    #[tokio::test]
    async fn wave2_p1_12_process_tier1_alerts_drains_retry_buffer_on_quiet_tick() {
        use axum::{extract::State, http::StatusCode, routing::post, Router};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct MockState {
            fail: AtomicBool,
            received: AtomicUsize,
        }
        let st = Arc::new(MockState {
            fail: AtomicBool::new(true),
            received: AtomicUsize::new(0),
        });
        let app = Router::new()
            .route(
                "/ingest",
                post(|State(s): State<Arc<MockState>>, body: String| async move {
                    if s.fail.load(Ordering::SeqCst) {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    let count = serde_json::from_str::<Vec<Value>>(&body)
                        .map(|v| v.len())
                        .unwrap_or(1);
                    s.received.fetch_add(count, Ordering::SeqCst);
                    StatusCode::OK
                }),
            )
            .with_state(Arc::clone(&st));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();
        let client = Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap();
        let proc = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default())
            .with_ingest_client(client)
            .with_findings_retry_policy(1, 0, 100);

        // Step 1: initial flush fails -> finding is buffered in `pending_findings_retry`.
        let mut pending: HashMap<Option<String>, Vec<Value>> = HashMap::new();
        pending.insert(
            Some("default".to_string()),
            vec![json!({"class_uid": 2004, "finding_info": {"uid": "quiet-drain-1"}})],
        );
        let emitted1 = proc.flush_findings_2004(pending).await;
        assert_eq!(emitted1, 0);
        assert_eq!(proc.pending_findings_retry_len(), 1);

        // Step 2: ingest recovers; a QUIET Tier-1 tick (`alerts = &[]`) MUST drain the retry buffer!
        st.fail.store(false, Ordering::SeqCst);
        let rep = proc.process_tier1_alerts(&HashMap::new(), &[]).await;
        assert_eq!(rep.findings_emitted, 1);
        assert_eq!(proc.pending_findings_retry_len(), 0);
        assert_eq!(st.received.load(Ordering::SeqCst), 1);

        srv.abort();
    }

    #[tokio::test]
    async fn astra_p1_06_gap_reconciliation_preserves_concurrent_earlier_marker_and_narrows_horizon_clamp() {
        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();
        let proc = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default());

        // Scenario A: Concurrent earlier gap marker B arrives while sweep A is in flight.
        let t_a = 1_700_000_100_000i64;
        let t_b = 1_700_000_050_000i64;
        let sweep_end = 1_700_000_200_000i64;
        proc.record_tier0_gap_in_memory(t_a, "gap_a");
        let snap_a = proc
            .pending_tier0_gap_state_in_memory()
            .expect("gap A should be pending");
        assert_eq!(snap_a.gap_start_ms, t_a);

        // Concurrent earlier gap B arrives before sweep A completes.
        proc.record_tier0_gap_in_memory(t_b, "gap_b_earlier");
        let cleared = proc
            .mark_tier0_gap_interval_reconciled(&snap_a, t_a, sweep_end)
            .await;
        assert!(
            !cleared,
            "P1-06: sweep A must NOT clear gap state after concurrent earlier marker B bumped generation"
        );
        let still_pending = proc
            .pending_tier0_gap_state_in_memory()
            .expect("gap B must remain pending");
        assert_eq!(still_pending.gap_start_ms, t_b);
        assert!(still_pending.reason.contains("gap_b_earlier"));
        assert!(still_pending.gap_end_ms.is_none());

        // Scenario B: 25-hour gap clamped to a 24-hour sweep horizon must NOT be cleared;
        // it must narrow `gap_end_ms` to the uncovered 1-hour prefix + overlap buffer so a
        // subsequent bounded pass finishes the prefix cleanly.
        proc.clear_tier0_gap_in_memory();
        let hour_ms = 3_600_000i64;
        let gap_start = 1_700_000_000_000i64;
        let now_25h = gap_start + 25 * hour_ms;
        let clamped_from = gap_start + hour_ms;
        proc.record_tier0_gap_in_memory(gap_start, "outage_25h");
        let snap_1 = proc
            .pending_tier0_gap_state_in_memory()
            .expect("25h gap must be pending");

        let cleared_pass1 = proc
            .mark_tier0_gap_interval_reconciled(&snap_1, clamped_from, now_25h)
            .await;
        assert!(
            !cleared_pass1,
            "P1-06: >24h clamped sweep must NOT clear the uncovered [gap_start, horizon_floor] prefix"
        );
        let narrowed = proc
            .pending_tier0_gap_state_in_memory()
            .expect("uncovered prefix must remain pending after clamped pass 1");
        assert_eq!(narrowed.gap_start_ms, gap_start);
        let expected_narrowed_end =
            clamped_from + super::super::detections::WATERMARK_OVERLAP_BUFFER_MS;
        assert_eq!(narrowed.gap_end_ms, Some(expected_narrowed_end));
        assert!(narrowed.mem_generation > snap_1.mem_generation);

        // Pass 2 covers [gap_start, narrowed_end] with zero clamp and clears the gap completely.
        let cleared_pass2 = proc
            .mark_tier0_gap_interval_reconciled(&narrowed, gap_start, expected_narrowed_end)
            .await;
        assert!(
            cleared_pass2,
            "P1-06: second bounded pass covering the remaining prefix must clear the gap"
        );
        assert!(
            proc.pending_tier0_gap_state_in_memory().is_none(),
            "gap must be completely cleared once all prefixes are covered"
        );
    }

    #[tokio::test]
    async fn astra_p0_09_gdpr_rule_fences_inflight_tier0_signal_drop_and_redact() {
        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();
        let proc = NanoSignalProcessor::new(lazy_pool, NanoSignalProcessorConfig::default());

        let rule_id = Uuid::now_v7();
        let base_ts = Utc::now().timestamp_millis();
        let mut sig = sample_signal(1, base_ts, "alice@example.com", rule_id);
        sig.tenant_id = "acme".to_string();
        sig.matched_event = json!({
            "_id": "ev-1",
            "user": { "email_addr": "alice@example.com" },
            "src_endpoint": { "ip": "10.0.0.5" },
        });

        let subject = "alice@example.com";
        let subject_sha = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(subject.as_bytes());
            hex::encode(h.finalize())
        };

        // 1. drop_matching_rows rule drops the in-flight signal completely (`Ok(None)`).
        let mut gens = HashMap::from([("acme".to_string(), 1i64)]);
        let mut drop_rules = HashMap::from([(
            "acme".to_string(),
            vec![nanosiem_core::gdpr::nanostore_jobs::GdprJobSubjectRule {
                job_id: Uuid::now_v7(),
                request_id: Uuid::now_v7(),
                tenant_id: "acme".to_string(),
                subject_sha256: subject_sha.clone(),
                subject_len: subject.len(),
                mode: "drop_matching_rows".to_string(),
                plaintext_subject: Some(subject.to_string()),
                created_at_ms: base_ts + 1_000,
            }],
        )]);
        let mut drop_sig = sig.clone();
        let res = proc
            .scrub_or_fence_tier0_signal(&mut drop_sig, &mut gens, &mut drop_rules, false)
            .await
            .unwrap();
        assert!(
            res.is_none(),
            "P0-09 Part C: drop_matching_rows GDPR rule must drop matching in-flight Tier-0 signal"
        );

        // 2. redact_matching_fields rule scrubs PII from matched_event.
        let mut redact_rules = HashMap::from([(
            "acme".to_string(),
            vec![nanosiem_core::gdpr::nanostore_jobs::GdprJobSubjectRule {
                job_id: Uuid::now_v7(),
                request_id: Uuid::now_v7(),
                tenant_id: "acme".to_string(),
                subject_sha256: subject_sha,
                subject_len: subject.len(),
                mode: "redact_matching_fields".to_string(),
                plaintext_subject: Some(subject.to_string()),
                created_at_ms: base_ts + 1_000,
            }],
        )]);
        let mut redact_sig = sig.clone();
        let res = proc
            .scrub_or_fence_tier0_signal(&mut redact_sig, &mut gens, &mut redact_rules, false)
            .await
            .unwrap();
        assert!(
            res.is_some(),
            "redact_matching_fields keeps scrubbed signal"
        );
        let serialized = serde_json::to_string(&redact_sig).unwrap();
        assert!(
            !serialized.contains("alice@example.com"),
            "P0-09 Part C: erased subject PII must not survive in scrubbed signal: {serialized}"
        );
    }

    #[test]
    fn astra_p1_05_live_dedup_key_is_deterministic_and_alert_uid_stamps_finding() {
        let rule_id = Uuid::now_v7();
        let alert_id = Uuid::now_v7();
        let k1 = live_finding_dedup_key(Some("pg:node-a:boot-1:42:rule"), rule_id, Some("h"));
        let k2 = live_finding_dedup_key(Some("pg:node-a:boot-1:42:rule"), rule_id, Some("h"));
        assert_eq!(k1, k2);
        assert_eq!(k1, "live:pg:node-a:boot-1:42:rule");

        let mut finding = json!({
            "class_uid": 2004,
            "metadata": { "uid": "temp" },
            "finding_info": { "uid": "temp" },
        });
        stamp_alert_uid_on_finding(&mut finding, alert_id);
        assert_eq!(finding["metadata"]["uid"], alert_id.to_string());
        assert_eq!(finding["finding_info"]["uid"], alert_id.to_string());
    }

    #[tokio::test]
    async fn astra_p1_05_p1_06_p0_09_pg_end_to_end_crash_recovery_gap_and_gdpr_fence() {
        let Ok(url) = std::env::var("R2FIX_PG_URL") else {
            return;
        };
        use axum::{extract::State, http::StatusCode, routing::post, Router};

        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .unwrap();

        // Ensure minimal required tables exist in the throwaway test DB.
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS alerts (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new',
                disposition TEXT,
                matched_events JSONB NOT NULL DEFAULT '[]'::jsonb,
                assigned_to TEXT,
                acknowledged_by TEXT,
                acknowledged_at TIMESTAMPTZ,
                closed_by TEXT,
                closed_at TIMESTAMPTZ,
                event_hash TEXT,
                kind TEXT NOT NULL DEFAULT 'detection',
                source_id TEXT,
                matched_event_count INTEGER,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let _ = sqlx::query(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_rule_event_hash_test \
             ON alerts (rule_id, event_hash) WHERE event_hash IS NOT NULL",
        )
        .execute(&pool)
        .await;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS detection_matches (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                matched_events JSONB NOT NULL,
                event_count INTEGER NOT NULL,
                event_hash TEXT NOT NULL,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE (rule_id, event_hash)
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_findings_outbox")
            .execute(&pool)
            .await;
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_findings_delivery_receipts")
            .execute(&pool)
            .await;
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_alert_hook_outbox")
            .execute(&pool)
            .await;
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_tier0_reconcile_gaps")
            .execute(&pool)
            .await;
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_tier0_signals")
            .execute(&pool)
            .await;
        let _ = sqlx::query("DROP TABLE IF EXISTS nanostore_gdpr_tenant_generations")
            .execute(&pool)
            .await;

        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_signals (
                id BIGSERIAL PRIMARY KEY,
                node_id TEXT NOT NULL,
                boot_id TEXT NOT NULL DEFAULT '',
                ring_seq BIGINT NOT NULL DEFAULT 0,
                is_gap_marker BOOLEAN NOT NULL DEFAULT FALSE,
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                claimed_until TIMESTAMPTZ,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        // Mock nanostore ingest server to observe delivered class 2004 findings.
        let received = Arc::new(Mutex::new(Vec::<Value>::new()));
        let allow_ingest = Arc::new(AtomicBool::new(false));
        let app = Router::new()
            .route(
                "/internal/detections/tier0/signals",
                axum::routing::get(|| async {
                    axum::Json(json!({
                        "boot_id": "boot-1",
                        "signals": [],
                        "next_seq": 0,
                        "latest_seq": 0,
                        "oldest_seq": null,
                        "dropped_total": 0,
                        "buffered": 0
                    }))
                }),
            )
            .route(
                "/ingest",
                post(
                    |State((allow, recv)): State<(Arc<AtomicBool>, Arc<Mutex<Vec<Value>>>)>,
                     axum::Json(body): axum::Json<Vec<Value>>| async move {
                        if !allow.load(Ordering::Acquire) {
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        recv.lock().unwrap().extend(body);
                        StatusCode::OK
                    },
                ),
            )
            .with_state((Arc::clone(&allow_ingest), Arc::clone(&received)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mk_proc = || {
            NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
                .with_ingest_client(
                    Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap(),
                )
                .with_findings_retry_policy(1, 0, 100)
        };

        // --- P1-05 Test 1: Crash after alert insert BEFORE finding outbox insert -> DuplicateAlert replay reconstructs & delivers EXACTLY 1 linked finding ---
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let base_ts = Utc::now().timestamp_millis();
        let sig = sample_signal(101, base_ts, "10.9.9.9", rule.id);

        // Pre-insert the alert row with the exact dedup hash (simulating crash after alert insert, before outbox write).
        let proc1 = mk_proc();
        let eval_plan = {
            let mut eval = proc1.evaluator.lock().unwrap();
            eval.evaluate_tier0_signal_uncommitted(&rule, &sig, 1.0, Utc::now())
        };
        let _ = sqlx::query("DELETE FROM alerts WHERE rule_id = $1")
            .bind(rule.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM detection_matches WHERE rule_id = $1")
            .bind(rule.id)
            .execute(&pool)
            .await;
        let pre_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', '[]'::jsonb, $2, 'detection') RETURNING id",
        )
        .bind(rule.id)
        .bind(eval_plan.dedup_hash.as_deref())
        .fetch_one(&pool)
        .await
        .unwrap();

        // Enqueue the Tier-0 signal in PG; ingest endpoint is DOWN so flush cannot deliver yet.
        let sig_json = serde_json::to_value(&sig).unwrap();
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 101, FALSE, $1)",
        )
        .bind(&sig_json)
        .execute(&pool)
        .await
        .unwrap();

        let rep1 = proc1.drain_and_process_once(&[rule.clone()]).await.unwrap();
        assert_eq!(rep1.pg_deduped, 1, "must hit DuplicateAlert path");
        assert_eq!(rep1.findings_emitted, 0, "ingest is down during simulated crash");
        let remaining_queue: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM nanostore_tier0_signals")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining_queue, 0, "signal acked only AFTER durable outbox + review persist");
        let review_rows_cnt: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM detection_matches WHERE rule_id = $1")
                .bind(rule.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(review_rows_cnt, 1, "review row persisted durably on DuplicateAlert recovery");
        drop(proc1); // Simulate API pod crash/restart BEFORE HTTP flush!

        // Restart: bring ingest UP, drain outbox -> MUST deliver EXACTLY 1 finding linked to pre_alert_id.
        allow_ingest.store(true, Ordering::Release);
        let proc2 = mk_proc();
        let rep2 = proc2.process_tier1_alerts(&HashMap::new(), &[]).await;
        assert_eq!(rep2.findings_emitted, 1, "restarted worker must deliver durable outbox finding");
        {
            let got = received.lock().unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(
                got[0]["finding_info"]["uid"],
                pre_alert_id.to_string(),
                "reconstructed finding must be linked to existing alert UUID"
            );
        }

        // Re-enqueue the exact same signal -> DuplicateAlert hits ON CONFLICT (dedup_key) DO NOTHING -> ZERO duplicate findings!
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 101, FALSE, $1)",
        )
        .bind(&sig_json)
        .execute(&pool)
        .await
        .unwrap();
        let rep3 = proc2.drain_and_process_once(&[rule.clone()]).await.unwrap();
        assert_eq!(rep3.findings_emitted, 0, "delivered dedup_key must prevent duplicate finding emission");
        assert_eq!(received.lock().unwrap().len(), 1);

        // --- P1-06 PG Test: Concurrent earlier gap marker & >24h horizon clamp in PostgreSQL ---
        let t_a = 1_700_000_100_000i64;
        let t_b = 1_700_000_050_000i64;
        proc2.persist_tier0_gap(t_a, "pg_gap_a").await;
        let snap_a = proc2.load_pending_tier0_gap_state().await.unwrap();
        assert!(snap_a.db_generation.is_some());
        proc2.persist_tier0_gap(t_b, "pg_gap_b").await;
        let cleared = proc2
            .mark_tier0_gap_interval_reconciled(&snap_a, t_a, t_a + 60_000)
            .await;
        assert!(!cleared, "PG generation fence must reject stale clear when earlier marker arrived");
        let after = proc2.load_pending_tier0_gap_state().await.unwrap();
        assert_eq!(after.gap_start_ms, t_b);

        srv.abort();
    }

    /// R2-Track 5 `P1-06`: Delayed gap markers (>24h old) MUST preserve their true unclamped
    /// `gap_start_ms` (never clamped to 24h), and `transfer_pg_tier0_gap_marker_atomic` MUST
    /// fail when PG is unavailable so callers never ack a gap marker without persisting the gap.
    #[tokio::test]
    async fn r2_p1_06_unclamped_25h_gap_start_and_failed_gap_persist_defers_ack() {
        let now_ms = 1_750_000_000_000i64;
        let twenty_five_hours_ms = 25 * 3_600_000i64;
        let orig_gap_ms = now_ms - twenty_five_hours_ms;
        let computed = estimate_tier0_gap_start_ms(orig_gap_ms, now_ms);
        assert_eq!(
            computed,
            orig_gap_ms - TIER0_GAP_OVERLAP_MS,
            "P1-06: 25h-old gap start must NOT be clamped to 24h"
        );

        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();
        let proc = NanoSignalProcessor::new(dead_pg, NanoSignalProcessorConfig::default());
        assert!(
            proc.transfer_pg_tier0_gap_marker_atomic(42, computed, "delayed_25h_outage")
                .await
                .is_err(),
            "P1-06: failed PG gap persistence must return Err so queue row is NOT acknowledged"
        );
    }

    /// R2-Track 5 `P0-09`: When initial GDPR rules loading fails (cache unset),
    /// `scrub_or_fence_tier0_signal` MUST NOT cache a generation with an empty rule set and
    /// MUST fail closed!
    #[tokio::test]
    async fn r2_p0_09_failed_gdpr_rule_load_never_caches_empty_rules() {
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/nonexistent")
            .unwrap();
        let proc = NanoSignalProcessor::new(dead_pg, NanoSignalProcessorConfig::default());
        let mut sig = sample_signal(1, Utc::now().timestamp_millis(), "10.1.2.3", Uuid::now_v7());
        sig.tenant_id = "acme".to_string();
        let mut gdpr_gens: HashMap<String, i64> = HashMap::new();
        let mut gdpr_rules = HashMap::new();

        let err = proc
            .scrub_or_fence_tier0_signal(&mut sig, &mut gdpr_gens, &mut gdpr_rules, true)
            .await
            .expect_err("failed PG GDPR lookup must fail closed");
        assert!(err.to_string().contains("acme"));
        assert!(
            !gdpr_gens.contains_key("acme"),
            "P0-09: failed GDPR load must NOT populate gdpr_gens cache with empty rules"
        );

        // Even with fail_closed_on_pg_err = false, an UNSET cache entry must still fail closed!
        assert!(
            proc.scrub_or_fence_tier0_signal(&mut sig, &mut gdpr_gens, &mut gdpr_rules, false)
                .await
                .is_err(),
            "P0-09: unset GDPR cache entry must fail closed on PG error"
        );
        assert!(!gdpr_gens.contains_key("acme"));
    }

    /// R2-Track 5 `P1-05`: Durable outbox items are chunked individually so regrouping `A` with
    /// newly arrived `B` after a crash NEVER alters `A`'s `Idempotency-Key`!
    #[tokio::test]
    async fn r2_p1_05_regrouped_outbox_retry_preserves_per_finding_idempotency_key() {
        use axum::{extract::State, http::{HeaderMap, StatusCode}, routing::post, Router};

        let items = vec![
            OutboxChunkItem {
                outbox_id: Some(10i64),
                dedup_key: Some("alert:aaa".to_string()),
                finding: json!({"id": "A"}),
                verified_gdpr_generation: Some(1),
            },
            OutboxChunkItem {
                outbox_id: Some(11i64),
                dedup_key: Some("alert:bbb".to_string()),
                finding: json!({"id": "B"}),
                verified_gdpr_generation: Some(1),
            },
            OutboxChunkItem {
                outbox_id: None,
                dedup_key: None,
                finding: json!({"id": "mem1"}),
                verified_gdpr_generation: Some(1),
            },
            OutboxChunkItem {
                outbox_id: None,
                dedup_key: None,
                finding: json!({"id": "mem2"}),
                verified_gdpr_generation: Some(1),
            },
        ];
        let chunks = chunk_outbox_items_with_per_finding_idempotency(items, 250, 4 * 1024 * 1024);
        assert_eq!(chunks.len(), 3, "durable items A & B must each be 1-item chunks; unkeyed items batch");
        assert_eq!(chunks[0].0.len(), 1);
        assert_eq!(chunks[0].0[0].dedup_key.as_deref(), Some("alert:aaa"));
        assert_eq!(chunks[1].0.len(), 1);
        assert_eq!(chunks[1].0[0].dedup_key.as_deref(), Some("alert:bbb"));
        assert_eq!(chunks[2].0.len(), 2);

        // Verify `Tier0IngestClient::ingest_ocsf_events` produces byte-identical Idempotency-Key
        // for finding A whether posted alone or alongside B when sent via per-finding chunks.
        let keys: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route(
                "/ingest",
                post(
                    |State(ks): State<Arc<Mutex<Vec<(String, String)>>>>,
                     headers: HeaderMap,
                     axum::Json(body): axum::Json<Vec<Value>>| async move {
                        let idk = headers
                            .get("idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let tag = body[0]["finding_info"]["uid"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        ks.lock().unwrap().push((tag, idk));
                        StatusCode::OK
                    },
                ),
            )
            .with_state(Arc::clone(&keys));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap();
        let finding_a = json!({"class_uid": 2004, "finding_info": {"uid": "alert-A"}});
        let finding_b = json!({"class_uid": 2004, "finding_info": {"uid": "alert-B"}});
        client
            .ingest_ocsf_events("signals", Some("acme"), std::slice::from_ref(&finding_a))
            .await
            .unwrap();
        client
            .ingest_ocsf_events("signals", Some("acme"), std::slice::from_ref(&finding_a))
            .await
            .unwrap();
        client
            .ingest_ocsf_events("signals", Some("acme"), std::slice::from_ref(&finding_b))
            .await
            .unwrap();
        let recorded = keys.lock().unwrap().clone();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0].0, "alert-A");
        assert_eq!(recorded[1].0, "alert-A");
        assert!(!recorded[0].1.is_empty());
        assert_eq!(recorded[0].1, recorded[1].1, "retry of A must keep identical Idempotency-Key");
        assert_ne!(recorded[0].1, recorded[2].1, "distinct finding B gets distinct Idempotency-Key");

        srv.abort();
    }

    /// R2-Track 5 comprehensive PostgreSQL integration test covering:
    /// - `NEW-P1-04`: Migration 427 idempotency, `rc.17` outbox SELECT returning 0 delivered rows,
    ///   separate `nanostore_findings_delivery_receipts`, and `BEFORE UPDATE` legacy gap trigger
    /// - `NEW-P1-05`: Corrupt signal JSON recording a reconciliation gap BEFORE atomic removal
    /// - `P1-05` & `NEW-P1-06`: Duplicate-alert retry executing unfinished case/webhook hooks ONCE,
    ///   and rule archived AFTER alert insert STILL running recovery
    /// - `P0-09`: Outbox POST retry re-checking tenant GDPR generation after backoff and dropping
    ///   a newly erased finding before sending attempt #2!
    #[tokio::test]
    async fn r2_pg_track5_migration427_receipts_hooks_archived_rule_corrupt_signal_and_gdpr_retry() {
        let Ok(url) = std::env::var("R2FIX_PG_URL") else {
            return;
        };
        use axum::{extract::State, http::{HeaderMap, StatusCode}, routing::post, Router};
        use nanosiem_core::extensions::{
            AlertCasePermissions, AlertGrouped, CaseGroupingHook, ExtensionError,
        };
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::atomic::AtomicUsize;

        struct CountingCaseHook {
            calls: Arc<Mutex<Vec<Uuid>>>,
        }
        impl CaseGroupingHook for CountingCaseHook {
            fn group_alert<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                alert: &'life1 Alert,
                _rule_name: Option<&'life2 str>,
                _permissions: Option<AlertCasePermissions>,
            ) -> Pin<
                Box<
                    dyn Future<Output = std::result::Result<Option<AlertGrouped>, ExtensionError>>
                        + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                let id = alert.id;
                let calls = Arc::clone(&self.calls);
                Box::pin(async move {
                    calls.lock().unwrap().push(id);
                    Ok(Some(AlertGrouped {
                        case_id: Uuid::now_v7(),
                        case_number: 1,
                        is_new_case: true,
                        notebook_id: None,
                    }))
                })
            }
        }

        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(6)
            .connect(&url)
            .await
            .unwrap();

        // Clean slate for all Track-5 tables (including prior test alerts/review rows).
        let _ = sqlx::query("TRUNCATE TABLE alerts, detection_matches")
            .execute(&pool)
            .await;
        for stmt in [
            "DROP TABLE IF EXISTS nanostore_findings_outbox CASCADE",
            "DROP TABLE IF EXISTS nanostore_findings_delivery_receipts CASCADE",
            "DROP TABLE IF EXISTS nanostore_alert_hook_outbox CASCADE",
            "DROP TABLE IF EXISTS nanostore_tier0_reconcile_gaps CASCADE",
            "DROP TABLE IF EXISTS nanostore_tier0_signals CASCADE",
            "DROP TABLE IF EXISTS nanostore_gdpr_tenant_generations CASCADE",
            "DROP TABLE IF EXISTS nanostore_gdpr_erase_jobs CASCADE",
        ] {
            let _ = sqlx::query(stmt).execute(&pool).await;
        }

        // Create pre-427 base tables matching migrations 413/415/424.
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS alerts (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new',
                disposition TEXT,
                matched_events JSONB NOT NULL DEFAULT '[]'::jsonb,
                assigned_to TEXT,
                acknowledged_by TEXT,
                acknowledged_at TIMESTAMPTZ,
                closed_by TEXT,
                closed_at TIMESTAMPTZ,
                event_hash TEXT,
                kind TEXT NOT NULL DEFAULT 'detection',
                source_id TEXT,
                matched_event_count INTEGER,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let _ = sqlx::query(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_rule_event_hash_r2 \
             ON alerts (rule_id, event_hash) WHERE event_hash IS NOT NULL",
        )
        .execute(&pool)
        .await;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS detection_matches (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                matched_events JSONB NOT NULL,
                event_count INTEGER NOT NULL,
                event_hash TEXT NOT NULL,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE (rule_id, event_hash)
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_findings_outbox (
                id BIGSERIAL PRIMARY KEY,
                tenant_hdr TEXT,
                finding JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_reconcile_gaps (
                id TEXT PRIMARY KEY,
                gap_start_ms BIGINT NOT NULL,
                reason TEXT NOT NULL,
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                reconciled_at TIMESTAMPTZ
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_signals (
                id BIGSERIAL PRIMARY KEY,
                node_id TEXT NOT NULL,
                boot_id TEXT NOT NULL DEFAULT '',
                ring_seq BIGINT NOT NULL DEFAULT 0,
                is_gap_marker BOOLEAN NOT NULL DEFAULT FALSE,
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                claimed_until TIMESTAMPTZ,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_gdpr_erase_jobs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                request_id UUID NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                subject_sha256 TEXT NOT NULL,
                subject_len INTEGER NOT NULL DEFAULT 0,
                mode TEXT NOT NULL DEFAULT 'drop_matching_rows',
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                lease_until TIMESTAMPTZ,
                last_error TEXT,
                receipt JSONB,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        // 1. Apply Migration 427 TWICE to prove full SQL idempotency!
        let mig427_sql = include_str!("../../../migrations/postgres/427_signals_outbox_and_gap_generation.sql");
        for run in 1..=2 {
            sqlx::raw_sql(mig427_sql)
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("Migration 427 SQL failed on run {run}: {e}"));
        }

        // 2. NEW-P1-04 Legacy Gap Trigger verification:
        let now_ms = Utc::now().timestamp_millis();
        let t_old = now_ms - 30 * 3_600_000;
        let t_end = now_ms - 24 * 3_600_000;
        sqlx::query(
            "INSERT INTO nanostore_tier0_reconcile_gaps (id, gap_start_ms, gap_end_ms, reason, generation, reconciled_at) \
             VALUES ('default', $1, $2, 'narrowed_30h', 5, NULL)",
        )
        .bind(t_old)
        .bind(t_end)
        .execute(&pool)
        .await
        .unwrap();
        // Legacy rc.17 clearer attempts to set reconciled_at = NOW() without bumping generation ->
        // trigger MUST preserve the narrowed uncovered suffix (`reconciled_at IS NULL`)!
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET reconciled_at = NOW() \
             WHERE id = 'default' AND reconciled_at IS NULL",
        )
        .execute(&pool)
        .await
        .unwrap();
        let (reconciled_after_legacy_clear, gen_after_clear, end_after_clear): (
            Option<DateTime<Utc>>,
            i64,
            Option<i64>,
        ) = sqlx::query_as(
            "SELECT reconciled_at, generation, gap_end_ms FROM nanostore_tier0_reconcile_gaps WHERE id = 'default'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            reconciled_after_legacy_clear.is_none(),
            "NEW-P1-04 trigger must prevent legacy rc.17 clearer from clearing a narrowed gap!"
        );
        assert_eq!(end_after_clear, Some(t_end));
        assert!(gen_after_clear >= 5);

        // Legacy rc.17 writer re-opens / shifts gap_start_ms without advancing generation ->
        // trigger MUST bump generation AND clear gap_end_ms to NULL!
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET gap_start_ms = LEAST(gap_start_ms, $1), reason = 'legacy_rc17_gap', reconciled_at = NULL \
             WHERE id = 'default'",
        )
        .bind(t_old - 60_000)
        .execute(&pool)
        .await
        .unwrap();
        let (gen_after_legacy_write, end_after_write): (i64, Option<i64>) = sqlx::query_as(
            "SELECT generation, gap_end_ms FROM nanostore_tier0_reconcile_gaps WHERE id = 'default'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            gen_after_legacy_write > gen_after_clear,
            "NEW-P1-04 trigger must bump generation on legacy rc.17 gap write"
        );
        assert!(
            end_after_write.is_none(),
            "NEW-P1-04 trigger must reset gap_end_ms=NULL on legacy rc.17 gap write"
        );
        sqlx::query("DELETE FROM nanostore_tier0_reconcile_gaps")
            .execute(&pool)
            .await
            .unwrap();

        // 3. Mock HTTP ingest server observing findings & Idempotency-Keys, plus supporting
        //    on-the-fly GDPR injection between retry attempt 1 and attempt 2!
        #[derive(Clone)]
        struct IngestMockState {
            received: Arc<Mutex<Vec<(String, Vec<Value>)>>>,
            fail_next_n: Arc<AtomicUsize>,
            on_first_503_gdpr_pool: Option<PgPool>,
            inject_gdpr_on_503: Arc<AtomicBool>,
        }
        let mock_state = IngestMockState {
            received: Arc::new(Mutex::new(Vec::new())),
            fail_next_n: Arc::new(AtomicUsize::new(0)),
            on_first_503_gdpr_pool: Some(pool.clone()),
            inject_gdpr_on_503: Arc::new(AtomicBool::new(false)),
        };
        let app = Router::new()
            .route(
                "/internal/detections/tier0/signals",
                axum::routing::get(|| async {
                    axum::Json(json!({
                        "boot_id": "boot-r2",
                        "signals": [],
                        "next_seq": 0,
                        "latest_seq": 0,
                        "oldest_seq": null,
                        "dropped_total": 0,
                        "buffered": 0
                    }))
                }),
            )
            .route(
                "/ingest",
                post(
                    |State(st): State<IngestMockState>,
                     headers: HeaderMap,
                     axum::Json(body): axum::Json<Vec<Value>>| async move {
                        let rem = st.fail_next_n.load(Ordering::Acquire);
                        if rem > 0 {
                            st.fail_next_n.fetch_sub(1, Ordering::AcqRel);
                            if st.inject_gdpr_on_503.swap(false, Ordering::AcqRel) {
                                if let Some(ref pg) = st.on_first_503_gdpr_pool {
                                    // Inject an active GDPR drop_matching_rows job for "bob@erased.test"
                                    // in tenant "acme" AND bump nanostore_gdpr_tenant_generations!
                                    let subj = "bob@erased.test";
                                    let sha = nanosiem_core::gdpr::nanostore_jobs::subject_sha256(subj);
                                    let _ = sqlx::query(
                                        "INSERT INTO nanostore_gdpr_erase_jobs \
                                             (request_id, tenant_id, subject_sha256, subject_len, mode, status) \
                                         VALUES ($1, 'acme', $2, $3, 'drop_matching_rows', 'pending')",
                                    )
                                    .bind(Uuid::now_v7())
                                    .bind(&sha)
                                    .bind(subj.len() as i32)
                                    .execute(pg)
                                    .await;
                                    let _ = nanosiem_core::gdpr::nanostore_jobs::bump_tenant_gdpr_generation(
                                        pg,
                                        "acme",
                                    )
                                    .await;
                                }
                            }
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        let idk = headers
                            .get("idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        st.received.lock().unwrap().push((idk, body));
                        StatusCode::OK
                    },
                ),
            )
            .with_state(mock_state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let case_calls = Arc::new(Mutex::new(Vec::<Uuid>::new()));
        let mk_proc = |retries: usize, backoff_ms: u64| {
            NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
                .with_ingest_client(
                    Tier0IngestClient::from_ingest_url(&format!("http://{addr}/ingest")).unwrap(),
                )
                .with_findings_retry_policy(retries, backoff_ms, 100)
                .with_case_grouping(Arc::new(CountingCaseHook {
                    calls: Arc::clone(&case_calls),
                }))
        };

        // 4. NEW-P1-05: Corrupt signal JSON in PG queue MUST record a reconciliation gap BEFORE removal!
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 1, FALSE, '{\"corrupt\": true}'::jsonb)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let proc_corrupt = mk_proc(1, 0);
        let rep_corrupt = proc_corrupt.drain_and_process_once(&[]).await.unwrap();
        assert!(rep_corrupt.tier0_gap_detected, "corrupt signal must record gap");
        let gap_reason: String = sqlx::query_scalar(
            "SELECT reason FROM nanostore_tier0_reconcile_gaps WHERE id = 'default' AND reconciled_at IS NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(gap_reason.contains("tier0_pg_signal_malformed_payload"), "got {gap_reason}");
        let sig_left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nanostore_tier0_signals")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(sig_left, 0, "corrupt signal atomically deleted after gap persisted");

        // 5. NEW-P1-06 + NEW-P1-04: Duplicate-alert retry executes unfinished case hook ONCE,
        //    AND rc.17 outbox SELECT returns 0 delivered rows after flush!
        let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let sig = sample_signal(10, now_ms, "10.20.30.40", rule.id);
        let eval_plan = {
            let mut eval = proc_corrupt.evaluator.lock().unwrap();
            eval.evaluate_tier0_signal_uncommitted(&rule, &sig, 1.0, Utc::now())
        };
        let _ = sqlx::query("DELETE FROM alerts WHERE rule_id = $1")
            .bind(rule.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM detection_matches WHERE rule_id = $1")
            .bind(rule.id)
            .execute(&pool)
            .await;
        let pre_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', '[]'::jsonb, $2, 'detection') RETURNING id",
        )
        .bind(rule.id)
        .bind(eval_plan.dedup_hash.as_deref())
        .fetch_one(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 10, FALSE, $1)",
        )
        .bind(serde_json::to_value(&sig).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let rep_dup = proc_corrupt
            .drain_and_process_once(std::slice::from_ref(&rule))
            .await
            .unwrap();
        assert_eq!(rep_dup.pg_deduped, 1);
        assert_eq!(rep_dup.findings_emitted, 1);
        assert_eq!(
            *case_calls.lock().unwrap(),
            vec![pre_alert_id],
            "NEW-P1-06: DuplicateAlert retry MUST execute unfinished case-grouping hook!"
        );

        // Verify rc.17 legacy outbox SELECT sees ZERO rows while receipts table holds `alert:{id}`!
        let rc17_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM (SELECT id, tenant_hdr, finding FROM nanostore_findings_outbox ORDER BY id LIMIT 1000) sub",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            rc17_rows, 0,
            "NEW-P1-04: rc.17 outbox SELECT MUST see 0 delivered rows (no '{{}}' placeholders!)"
        );
        let receipt_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM nanostore_findings_delivery_receipts WHERE dedup_key = $1)",
        )
        .bind(format!("alert:{pre_alert_id}"))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(receipt_exists, "NEW-P1-04: delivery receipt must exist in separate table");

        // Replay the exact same signal AGAIN -> hooks MUST NOT double-fire AND 0 duplicate findings!
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 10, FALSE, $1)",
        )
        .bind(serde_json::to_value(&sig).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let rep_dup2 = proc_corrupt
            .drain_and_process_once(std::slice::from_ref(&rule))
            .await
            .unwrap();
        assert_eq!(rep_dup2.findings_emitted, 0, "receipt prevents duplicate finding");
        assert_eq!(
            case_calls.lock().unwrap().len(),
            1,
            "NEW-P1-06: already-dispatched hook MUST NOT fire twice on replay"
        );

        // 6. P1-05: Rule archived AFTER alert insert STILL recovers review row, finding & hooks!
        let mut archived_rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let sig_arch = sample_signal(20, now_ms, "10.99.88.77", archived_rule.id);
        let arch_plan = {
            let mut eval = proc_corrupt.evaluator.lock().unwrap();
            eval.evaluate_tier0_signal_uncommitted(&archived_rule, &sig_arch, 1.0, Utc::now())
        };
        let arch_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', '[]'::jsonb, $2, 'detection') RETURNING id",
        )
        .bind(archived_rule.id)
        .bind(arch_plan.dedup_hash.as_deref())
        .fetch_one(&pool)
        .await
        .unwrap();
        // Now archive the rule (and also test paused mode!) before the signal is retried!
        archived_rule.archived = true;
        archived_rule.mode = RuleMode::Paused;
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 20, FALSE, $1)",
        )
        .bind(serde_json::to_value(&sig_arch).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let rep_arch = proc_corrupt
            .drain_and_process_once(std::slice::from_ref(&archived_rule))
            .await
            .unwrap();
        assert_eq!(rep_arch.pg_deduped, 1, "P1-05: archived/paused rule with existing alert must recover");
        assert_eq!(rep_arch.findings_emitted, 1, "P1-05: archived rule recovery must emit linked finding");
        assert_eq!(
            case_calls.lock().unwrap().last().copied(),
            Some(arch_alert_id),
            "P1-05 / NEW-P1-06: archived rule recovery must execute unfinished case hook"
        );

        // 7. P0-09: Outbox POST retry re-checks tenant GDPR generation after backoff and DROPS
        //    a newly erased finding BEFORE attempt #2!
        let before_count = mock_state.received.lock().unwrap().len();
        sqlx::query(
            "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key) \
             VALUES ('acme', $1, 'live:gdpr-retry-drop-1')",
        )
        .bind(json!({
            "class_uid": 2004,
            "time": now_ms - 1_000,
            "finding_info": { "uid": "live:gdpr-retry-drop-1" },
            "evidences": [{ "user": { "email_addr": "bob@erased.test" } }]
        }))
        .execute(&pool)
        .await
        .unwrap();
        mock_state.fail_next_n.store(1, Ordering::Release);
        mock_state.inject_gdpr_on_503.store(true, Ordering::Release);
        let proc_gdpr_retry = mk_proc(3, 5);
        let emitted_after_gdpr = proc_gdpr_retry.flush_findings_2004(HashMap::new()).await;
        assert_eq!(
            emitted_after_gdpr, 0,
            "P0-09: retry after backoff MUST detect GDPR generation bump and drop erased finding"
        );
        assert_eq!(
            mock_state.received.lock().unwrap().len(),
            before_count,
            "P0-09: erased finding must NEVER be delivered to ingest on retry attempt #2"
        );
        let outbox_remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM nanostore_findings_outbox")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(outbox_remaining, 0, "dropped outbox finding must be deleted cleanly");

        srv.abort();
    }

    /// Round-3 Track 4 comprehensive live-PG regression test closing:
    /// - `R2-03` (P0): Per-item `verified_gdpr_generation` across multi-chunk outbox flush
    ///   (both mid-chunk-1 HTTP bump AND pre-chunk-1 bump where chunk 1 drops itself -> chunk 2
    ///   MUST STILL detect `g < g+1`, refresh/re-scrub/drop itself before POST!).
    /// - `NEW-P1-04`: `BEFORE DELETE ON nanostore_findings_outbox` trigger records receipt even on
    ///   plain legacy `DELETE FROM nanostore_findings_outbox WHERE id = $1`, AND Astra's exact
    ///   5-step gap widening sequence blocks stale legacy clears while HEAD CAS clear succeeds!
    /// - `P1-05` residual: Rule demoted `Alerting -> Live` AFTER PG alert insert still recovers
    ///   under `alert:{id}` (never creates a `live:` finding or skips hooks!).
    /// - `NEW-P1-06` residual: Atomic `claimed_at` lease prevents two concurrent readers from
    ///   double-sending alert hooks, and `drain_pending_alert_hooks` recovers stranded rows!
    /// - `P1-06` residual: HTTP ring flood-breaker throttle warning holds HTTP cursor if PG gap
    ///   persist fails and advances cursor strictly AFTER persisting durable PG gap!
    #[tokio::test]
    async fn astra_r3_t4_pg_r2_03_p1_05_p1_06_new_p1_04_new_p1_06_hardening() {
        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::post;
        use axum::Router;
        use nano_spool::detection::{Tier0SignalRingBuffer, Tier0ThrottleWarning};
        use nano_spool::ingest::{serve_with_config, IngestServerConfig};
        use nanosiem_core::extensions::{
            AlertCasePermissions, AlertGrouped, CaseGroupingHook, ExtensionError,
        };
        use nanosiem_core::gdpr::nanostore_jobs::{
            bump_tenant_gdpr_generation, ensure_tenant_generations_table, subject_sha256,
        };
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::atomic::AtomicUsize;

        let Ok(url) = std::env::var("R2FIX_PG_URL") else {
            return;
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(8)
            .connect(&url)
            .await
            .unwrap();

        let _ = sqlx::query("TRUNCATE TABLE alerts, detection_matches")
            .execute(&pool)
            .await;
        for stmt in [
            "DROP TABLE IF EXISTS nanostore_findings_outbox CASCADE",
            "DROP TABLE IF EXISTS nanostore_findings_delivery_receipts CASCADE",
            "DROP TABLE IF EXISTS nanostore_alert_hook_outbox CASCADE",
            "DROP TABLE IF EXISTS nanostore_tier0_reconcile_gaps CASCADE",
            "DROP TABLE IF EXISTS nanostore_tier0_signals CASCADE",
            "DROP TABLE IF EXISTS nanostore_tier0_endpoints CASCADE",
            "DROP TABLE IF EXISTS nanostore_gdpr_erase_jobs CASCADE",
            "DROP TABLE IF EXISTS nanostore_gdpr_tenant_generations CASCADE",
            "DROP TABLE IF EXISTS gdpr_erasure_tombstones CASCADE",
        ] {
            let _ = sqlx::query(stmt).execute(&pool).await;
        }

        // Base schema matching pre-427 tables.
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS alerts (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new',
                disposition TEXT,
                matched_events JSONB NOT NULL DEFAULT '[]'::jsonb,
                assigned_to TEXT,
                acknowledged_by TEXT,
                acknowledged_at TIMESTAMPTZ,
                closed_by TEXT,
                closed_at TIMESTAMPTZ,
                event_hash TEXT,
                kind TEXT NOT NULL DEFAULT 'detection',
                source_id TEXT,
                matched_event_count INTEGER,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let _ = sqlx::query(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_rule_event_hash_r3 \
             ON alerts (rule_id, event_hash) WHERE event_hash IS NOT NULL",
        )
        .execute(&pool)
        .await;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS detection_rules (
                id UUID PRIMARY KEY,
                name TEXT NOT NULL,
                query TEXT NOT NULL DEFAULT ''
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS alert_triage_results (
                alert_id UUID NOT NULL,
                verdict_type TEXT,
                confidence REAL,
                verdict JSONB,
                status TEXT NOT NULL DEFAULT 'completed',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS detection_matches (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                rule_id UUID NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                matched_events JSONB NOT NULL,
                event_count INTEGER NOT NULL,
                event_hash TEXT NOT NULL,
                source_types TEXT[] NOT NULL DEFAULT '{}'::text[],
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE (rule_id, event_hash)
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_findings_outbox (
                id BIGSERIAL PRIMARY KEY,
                tenant_hdr TEXT,
                finding JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_reconcile_gaps (
                id TEXT PRIMARY KEY,
                gap_start_ms BIGINT NOT NULL,
                reason TEXT NOT NULL,
                detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                reconciled_at TIMESTAMPTZ
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_tier0_signals (
                id BIGSERIAL PRIMARY KEY,
                node_id TEXT NOT NULL,
                boot_id TEXT NOT NULL DEFAULT '',
                ring_seq BIGINT NOT NULL DEFAULT 0,
                is_gap_marker BOOLEAN NOT NULL DEFAULT FALSE,
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                claimed_until TIMESTAMPTZ,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE nanostore_gdpr_erase_jobs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                request_id UUID NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                subject_sha256 TEXT NOT NULL,
                subject_len INTEGER NOT NULL DEFAULT 0,
                mode TEXT NOT NULL DEFAULT 'drop_matching_rows',
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                lease_until TIMESTAMPTZ,
                last_error TEXT,
                receipt JSONB,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            CREATE TABLE gdpr_erasure_tombstones (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                request_id UUID NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'default',
                subject_identifier TEXT NOT NULL,
                subject_type TEXT NOT NULL DEFAULT 'email',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        // Apply Migration 427 twice (idempotency proof).
        let mig427_sql =
            include_str!("../../../migrations/postgres/427_signals_outbox_and_gap_generation.sql");
        for run in 1..=2 {
            sqlx::raw_sql(mig427_sql)
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("Migration 427 SQL failed on run {run}: {e}"));
        }
        ensure_tenant_generations_table(&pool).await.unwrap();

        let now_ms = Utc::now().timestamp_millis();

        // ------------------------------------------------------------------
        // 1. NEW-P1-04 (a): Legacy plain `DELETE FROM nanostore_findings_outbox WHERE id = $1`
        //    MUST automatically record a receipt in `nanostore_findings_delivery_receipts`!
        // ------------------------------------------------------------------
        let legacy_alert_id = Uuid::now_v7();
        let legacy_row_id: i64 = sqlx::query_scalar(
            "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key, alert_id) \
             VALUES ('acme', '{\"class_uid\": 2004}'::jsonb, 'alert:legacy-rc17-del', $1) RETURNING id",
        )
        .bind(legacy_alert_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query("DELETE FROM nanostore_findings_outbox WHERE id = $1")
            .bind(legacy_row_id)
            .execute(&pool)
            .await
            .unwrap();
        let (rec_alert, rec_tenant): (Option<Uuid>, String) = sqlx::query_as(
            "SELECT alert_id, tenant_id FROM nanostore_findings_delivery_receipts \
             WHERE dedup_key = 'alert:legacy-rc17-del'",
        )
        .fetch_one(&pool)
        .await
        .expect("NEW-P1-04: BEFORE DELETE trigger must auto-record delivery receipt on legacy DELETE");
        assert_eq!(rec_alert, Some(legacy_alert_id));
        assert_eq!(rec_tenant, "acme");

        // ------------------------------------------------------------------
        // 2. NEW-P1-04 (b): Astra's 5-step gap widening sequence blocks stale legacy clears!
        // ------------------------------------------------------------------
        let t_2h = now_ms - 2 * 3_600_000;
        let t_1h = now_ms - 3_600_000;
        let t_30m = now_ms - 1_800_000;
        // Step 1: HEAD inserts open gap [-1h, -30m] (gen 1), then Step 2: HEAD CAS clears (gen 2)
        sqlx::query(
            "INSERT INTO nanostore_tier0_reconcile_gaps \
                 (id, gap_start_ms, gap_end_ms, reason, generation, reconciled_at) \
             VALUES ('default', $1, $2, 'step1', 1, NULL)",
        )
        .bind(t_1h)
        .bind(t_30m)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET reconciled_at = NOW(), generation = generation + 1 \
             WHERE id = 'default' AND generation = 1",
        )
        .execute(&pool)
        .await
        .unwrap();
        // Step 3: Legacy N-1 reopens gap without bumping generation
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET gap_start_ms = $1, reason = 'legacy_reopen', detected_at = NOW(), reconciled_at = NULL \
             WHERE id = 'default'",
        )
        .bind(t_1h)
        .execute(&pool)
        .await
        .unwrap();
        // Step 4: HEAD widens open gap back to -2h (generation = generation + 1)
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET gap_start_ms = LEAST(gap_start_ms, $1), gap_end_ms = NULL, \
                 generation = generation + 1, reconciled_at = NULL \
             WHERE id = 'default'",
        )
        .bind(t_2h)
        .execute(&pool)
        .await
        .unwrap();
        // Step 5: Stale legacy N-1 clear (no generation CAS) MUST BE BLOCKED!
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET reconciled_at = NOW() \
             WHERE id = 'default' AND reconciled_at IS NULL",
        )
        .execute(&pool)
        .await
        .unwrap();
        let (gap_start_after_stale, rec_after_stale, gen_after_stale): (
            i64,
            Option<DateTime<Utc>>,
            i64,
        ) = sqlx::query_as(
            "SELECT gap_start_ms, reconciled_at, generation \
             FROM nanostore_tier0_reconcile_gaps WHERE id = 'default'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(gap_start_after_stale, t_2h);
        assert!(
            rec_after_stale.is_none(),
            "NEW-P1-04: stale legacy clear MUST NOT wipe HEAD-widened gap!"
        );
        // Step 6: HEAD CAS clear with matching generation closes cleanly.
        sqlx::query(
            "UPDATE nanostore_tier0_reconcile_gaps \
             SET reconciled_at = NOW(), generation = generation + 1 \
             WHERE id = 'default' AND generation = $1",
        )
        .bind(gen_after_stale)
        .execute(&pool)
        .await
        .unwrap();
        let rec_after_cas: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT reconciled_at FROM nanostore_tier0_reconcile_gaps WHERE id = 'default'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(rec_after_cas.is_some(), "HEAD CAS clear must close gap");

        // ------------------------------------------------------------------
        // 3. R2-03 (P0): Two outbox chunks for tenant `acme` with GDPR generation bump
        //    between chunk 1 and chunk 2 (BOTH mid-chunk-1 POST AND chunk-1 retry drop!).
        // ------------------------------------------------------------------
        #[derive(Clone)]
        struct R203MockState {
            received: Arc<Mutex<Vec<(String, String)>>>,
            pg: sqlx::PgPool,
            on_first_503_bump_pair: Arc<AtomicBool>,
            on_next_ok_bump_chunk2: Arc<AtomicBool>,
        }
        let r203_state = R203MockState {
            received: Arc::new(Mutex::new(Vec::new())),
            pg: pool.clone(),
            on_first_503_bump_pair: Arc::new(AtomicBool::new(false)),
            on_next_ok_bump_chunk2: Arc::new(AtomicBool::new(false)),
        };

        let r203_app = Router::new()
            .route(
                "/ingest",
                post(
                    |State(st): State<R203MockState>, headers: HeaderMap, body: String| async move {
                        if st
                            .on_first_503_bump_pair
                            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            // Inject drop rule for `alice@r203.test` + redact rule for `bob@r203.test`
                            // and bump tenant `acme` generation `g -> g+1`!
                            for (subj, mode) in [
                                ("alice@r203.test", "drop_matching_rows"),
                                ("bob@r203.test", "redact_fields"),
                            ] {
                                let req_id = Uuid::now_v7();
                                let sha = subject_sha256(subj);
                                let _ = sqlx::query(
                                    "INSERT INTO gdpr_erasure_tombstones (request_id, tenant_id, subject_identifier, subject_type) \
                                     VALUES ($1, 'acme', $2, 'email')",
                                )
                                .bind(req_id)
                                .bind(subj)
                                .execute(&st.pg)
                                .await;
                                let _ = sqlx::query(
                                    "INSERT INTO nanostore_gdpr_erase_jobs (request_id, tenant_id, subject_sha256, subject_len, mode, status) \
                                     VALUES ($1, 'acme', $2, $3, $4, 'pending')",
                                )
                                .bind(req_id)
                                .bind(&sha)
                                .bind(subj.len() as i32)
                                .bind(mode)
                                .execute(&st.pg)
                                .await;
                            }
                            let _ = bump_tenant_gdpr_generation(&st.pg, "acme").await;
                            return StatusCode::SERVICE_UNAVAILABLE;
                        }
                        if st
                            .on_next_ok_bump_chunk2
                            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            // Chunk 1 succeeded; while its HTTP handler runs, erase `chunk2-pii@r203.test`
                            // and bump generation `g -> g+1` before chunk 2 is sent!
                            let req_id = Uuid::now_v7();
                            let subj = "chunk2-pii@r203.test";
                            let sha = subject_sha256(subj);
                            let _ = sqlx::query(
                                "INSERT INTO gdpr_erasure_tombstones (request_id, tenant_id, subject_identifier, subject_type) \
                                 VALUES ($1, 'acme', $2, 'email')",
                            )
                            .bind(req_id)
                            .bind(subj)
                            .execute(&st.pg)
                            .await;
                            let _ = sqlx::query(
                                "INSERT INTO nanostore_gdpr_erase_jobs (request_id, tenant_id, subject_sha256, subject_len, mode, status) \
                                 VALUES ($1, 'acme', $2, $3, 'drop_matching_rows', 'pending')",
                            )
                            .bind(req_id)
                            .bind(&sha)
                            .bind(subj.len() as i32)
                            .execute(&st.pg)
                            .await;
                            let _ = bump_tenant_gdpr_generation(&st.pg, "acme").await;
                        }
                        let idk = headers
                            .get("idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        st.received.lock().unwrap().push((idk, body));
                        StatusCode::OK
                    },
                ),
            )
            .with_state(r203_state.clone());
        let r203_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r203_addr = r203_listener.local_addr().unwrap();
        let r203_srv = tokio::spawn(async move {
            let _ = axum::serve(r203_listener, r203_app).await;
        });

        struct SlowCountingCaseHook {
            calls: Arc<Mutex<Vec<Uuid>>>,
            delay_ms: u64,
        }
        impl CaseGroupingHook for SlowCountingCaseHook {
            fn group_alert<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                alert: &'life1 Alert,
                _rule_name: Option<&'life2 str>,
                _permissions: Option<AlertCasePermissions>,
            ) -> Pin<
                Box<
                    dyn Future<Output = std::result::Result<Option<AlertGrouped>, ExtensionError>>
                        + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                let id = alert.id;
                let delay_ms = self.delay_ms;
                let calls = Arc::clone(&self.calls);
                Box::pin(async move {
                    if delay_ms > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    }
                    calls.lock().unwrap().push(id);
                    Ok(Some(AlertGrouped {
                        case_id: Uuid::now_v7(),
                        case_number: 1,
                        is_new_case: true,
                        notebook_id: None,
                    }))
                })
            }
        }

        let hook_calls = Arc::new(Mutex::new(Vec::<Uuid>::new()));
        let mk_r203_proc = |delay_ms: u64| {
            NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
                .with_ingest_client(
                    Tier0IngestClient::from_ingest_url(&format!("http://{r203_addr}/ingest"))
                        .unwrap(),
                )
                .with_findings_retry_policy(3, 5, 100)
                .with_case_grouping(Arc::new(SlowCountingCaseHook {
                    calls: Arc::clone(&hook_calls),
                    delay_ms,
                }))
        };

        // Case A: Mid-chunk-1 HTTP POST bumps generation -> chunk 2 MUST drop itself before POST!
        for (dk, payload) in [
            (
                "live:r203-a-chunk1",
                json!({
                    "class_uid": 2004,
                    "time": now_ms - 5_000,
                    "finding_info": { "uid": "live:r203-a-chunk1" },
                    "evidences": [{ "unmapped": { "id": "innocent-a@r203.test" } }]
                }),
            ),
            (
                "live:r203-a-chunk2",
                json!({
                    "class_uid": 2004,
                    "time": now_ms - 4_000,
                    "finding_info": { "uid": "live:r203-a-chunk2" },
                    "evidences": [{ "unmapped": { "id": "chunk2-pii@r203.test" } }]
                }),
            ),
        ] {
            sqlx::query(
                "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key) \
                 VALUES ('acme', $1, $2)",
            )
            .bind(payload)
            .bind(dk)
            .execute(&pool)
            .await
            .unwrap();
        }
        r203_state
            .on_next_ok_bump_chunk2
            .store(true, Ordering::Release);
        let proc_a = mk_r203_proc(0);
        let emitted_a = proc_a
            .flush_findings_2004_with_limits(HashMap::new(), 1, 1024 * 1024)
            .await;
        assert_eq!(emitted_a, 1, "R2-03 Case A: only chunk 1 should be emitted");
        {
            let got = r203_state.received.lock().unwrap();
            assert_eq!(got.len(), 1);
            assert!(got[0].1.contains("innocent-a@r203.test"));
            assert!(
                !got[0].1.contains("chunk2-pii@r203.test"),
                "R2-03 Case A: erased chunk 2 MUST NEVER reach ingest!"
            );
        }

        // Case B (exact Astra shared-`checked_gen` trap!):
        // Chunk 1 (`alice@r203.test`) gets 503 -> bump `g -> g+1` -> chunk 1 drops itself!
        // Chunk 2 (`alice@r203.test`) MUST STILL drop itself (NOT skip scrub!), AND
        // Chunk 3 (`bob@r203.test` in `unmapped.id`) MUST redact itself before POST!
        r203_state.received.lock().unwrap().clear();
        for (dk, email) in [
            ("live:r203-b-chunk1", "alice@r203.test"),
            ("live:r203-b-chunk2", "alice@r203.test"),
            ("live:r203-b-chunk3", "bob@r203.test"),
        ] {
            sqlx::query(
                "INSERT INTO nanostore_findings_outbox (tenant_hdr, finding, dedup_key) \
                 VALUES ('acme', $1, $2)",
            )
            .bind(json!({
                "class_uid": 2004,
                "time": now_ms - 3_000,
                "finding_info": { "uid": dk },
                "evidences": [{ "unmapped": { "id": email } }]
            }))
            .bind(dk)
            .execute(&pool)
            .await
            .unwrap();
        }
        r203_state
            .on_first_503_bump_pair
            .store(true, Ordering::Release);
        let emitted_b = proc_a
            .flush_findings_2004_with_limits(HashMap::new(), 1, 1024 * 1024)
            .await;
        assert_eq!(
            emitted_b, 1,
            "R2-03 Case B: chunk 1 & chunk 2 must BOTH drop; only redacted chunk 3 delivered"
        );
        {
            let got = r203_state.received.lock().unwrap();
            assert_eq!(got.len(), 1, "only chunk 3 should reach ingest, got: {got:?}");
            assert!(
                !got[0].1.contains("alice@r203.test"),
                "R2-03 Case B: chunk 2 MUST NOT leak alice@r203.test after chunk 1 dropped!"
            );
            assert!(
                !got[0].1.contains("bob@r203.test"),
                "R2-03 Case B: chunk 3 MUST redact bob@r203.test in nested unmapped.id!"
            );
            assert!(
                got[0]
                    .1
                    .contains(nanosiem_core::search::external_executor::GDPR_REDACTED_PLACEHOLDER),
                "chunk 3 should carry redacted placeholder: {}",
                got[0].1
            );
        }

        // ------------------------------------------------------------------
        // 4. P1-05 residual: Rule demoted `Alerting -> Live` AFTER PG alert insert MUST still
        //    recover under `alert:{id}` (NOT take the `live:` branch)!
        // ------------------------------------------------------------------
        let live_receipt_cnt_before: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM nanostore_findings_delivery_receipts WHERE dedup_key LIKE 'live:%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        hook_calls.lock().unwrap().clear();
        let mut demoted_rule =
            sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let sig_demoted = sample_signal(77, now_ms, "10.77.77.77", demoted_rule.id);
        let demoted_plan = {
            let mut eval = proc_a.evaluator.lock().unwrap();
            eval.evaluate_tier0_signal_uncommitted(&demoted_rule, &sig_demoted, 1.0, Utc::now())
        };
        let pre_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', '[]'::jsonb, $2, 'detection') RETURNING id",
        )
        .bind(demoted_rule.id)
        .bind(demoted_plan.dedup_hash.as_deref())
        .fetch_one(&pool)
        .await
        .unwrap();
        // Demote rule from Alerting -> Live before signal retry!
        demoted_rule.mode = RuleMode::Live;
        sqlx::query(
            "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, is_gap_marker, payload_json) \
             VALUES ('node-1', 'boot-1', 77, FALSE, $1)",
        )
        .bind(serde_json::to_value(&sig_demoted).unwrap())
        .execute(&pool)
        .await
        .unwrap();

        let rep_demoted = proc_a
            .drain_and_process_once(std::slice::from_ref(&demoted_rule))
            .await
            .unwrap();
        assert_eq!(
            rep_demoted.pg_deduped, 1,
            "P1-05: Alerting->Live demoted rule with existing PG alert MUST take alert recovery"
        );
        assert_eq!(
            rep_demoted.live_matches_recorded, 0,
            "P1-05: Alerting->Live demoted rule MUST NOT emit a duplicate live match for existing alert"
        );
        assert_eq!(rep_demoted.findings_emitted, 1);
        assert_eq!(*hook_calls.lock().unwrap(), vec![pre_alert_id]);
        let alert_receipt_ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM nanostore_findings_delivery_receipts WHERE dedup_key = $1)",
        )
        .bind(format!("alert:{pre_alert_id}"))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(alert_receipt_ok, "P1-05: recovery must record alert:{pre_alert_id} receipt");
        let live_receipt_cnt: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM nanostore_findings_delivery_receipts WHERE dedup_key LIKE 'live:%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            live_receipt_cnt, live_receipt_cnt_before,
            "P1-05: zero new live: receipts may be created for an Alerting->Live demoted alert"
        );

        // ------------------------------------------------------------------
        // 5. NEW-P1-06 residual: Atomic `claimed_at` prevents concurrent double-send AND
        //    `drain_pending_alert_hooks` recovers stranded pending obligations!
        // ------------------------------------------------------------------
        hook_calls.lock().unwrap().clear();
        let conc_rule =
            sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
        let conc_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', '[]'::jsonb, 'conc-hook-hash', 'detection') RETURNING id",
        )
        .bind(conc_rule.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO nanostore_alert_hook_outbox (alert_id, rule_id) VALUES ($1, $2)",
        )
        .bind(conc_alert_id)
        .bind(conc_rule.id)
        .execute(&pool)
        .await
        .unwrap();
        let alert_repo = AlertRepository::new(pool.clone());
        let empty_allowed = std::collections::BTreeSet::new();
        let conc_alert = alert_repo
            .find_by_id(conc_alert_id, &empty_allowed)
            .await
            .unwrap();
        let rule_repo = DetectionRuleRepository::new(pool.clone());

        let proc_slow1 = Arc::new(mk_r203_proc(120));
        let proc_slow2 = Arc::new(mk_r203_proc(120));
        let (res1, res2) = tokio::join!(
            proc_slow1.dispatch_pending_alert_hooks_idempotent(
                &conc_rule,
                &rule_repo,
                &conc_alert,
                false
            ),
            proc_slow2.dispatch_pending_alert_hooks_idempotent(
                &conc_rule,
                &rule_repo,
                &conc_alert,
                false
            ),
        );
        let ok_count = usize::from(res1.is_ok()) + usize::from(res2.is_ok());
        let err_count = usize::from(res1.is_err()) + usize::from(res2.is_err());
        assert_eq!(
            (ok_count, err_count),
            (1, 1),
            "NEW-P1-06: exactly one concurrent worker may win claim; loser must get Err (res1={res1:?}, res2={res2:?})"
        );
        assert_eq!(
            hook_calls.lock().unwrap().len(),
            1,
            "NEW-P1-06: concurrent hook dispatch MUST NOT double-send!"
        );

        // Stranded pending hook row is recovered automatically by `drain_pending_alert_hooks`!
        let stranded_alert_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, kind) \
             VALUES ($1, 'high', '[]'::jsonb, 'stranded-hook-hash', 'detection') RETURNING id",
        )
        .bind(conc_rule.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO nanostore_alert_hook_outbox (alert_id, rule_id) VALUES ($1, $2)",
        )
        .bind(stranded_alert_id)
        .bind(conc_rule.id)
        .execute(&pool)
        .await
        .unwrap();
        let mut rules_by_id = HashMap::new();
        rules_by_id.insert(conc_rule.id.to_string(), &conc_rule);
        proc_a
            .drain_pending_alert_hooks(&rules_by_id, &rule_repo)
            .await;
        assert!(
            hook_calls.lock().unwrap().contains(&stranded_alert_id),
            "NEW-P1-06: stranded pending hook must be drained"
        );

        // ------------------------------------------------------------------
        // 6. P1-06 residual: HTTP ring flood-breaker warning persists gap BEFORE advancing cursor!
        // ------------------------------------------------------------------
        let _ = sqlx::query("DELETE FROM nanostore_tier0_reconcile_gaps")
            .execute(&pool)
            .await;
        let ring = Arc::new(Tier0SignalRingBuffer::with_capacity(16));
        let throttle_warn = Tier0ThrottleWarning {
            tenant_id: "default".to_string(),
            rule_id: "rule-noisy-1".to_string(),
            rule_name: "Noisy Rule".to_string(),
            max_signals_per_rule_per_min: 100,
            suppressed_in_window: 42,
            overflow: false,
            transitioned: true,
        };
        let pushed_sig = ring.push_throttle_warning_signal(&throttle_warn, now_ms - 5_000);
        let pushed_seq = pushed_sig.seq;
        assert!(pushed_seq >= 1);

        let ring_srv = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                tier0_ring: Some(Arc::clone(&ring)),
                ingest_tokens: vec!["tok-p106".to_string()],
                internal_control_token: Some("int-p106".to_string()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();

        let mk_ring_client = || {
            Tier0IngestClient::from_ingest_url(&format!("{}/ingest", ring_srv.base_url()))
                .unwrap()
                .with_ingest_token(Some("tok-p106".to_string()))
                .with_internal_control_token(Some("int-p106".to_string()))
        };

        // First drain with unreachable PG pool -> MUST hold HTTP cursor at 0 (not advance)!
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let proc_dead = NanoSignalProcessor::new(dead_pg, NanoSignalProcessorConfig::default())
            .with_ingest_clients(vec![mk_ring_client()]);
        let rep_dead = proc_dead.drain_and_process_once(&[]).await.unwrap();
        assert!(rep_dead.tier0_gap_detected);
        assert_eq!(
            proc_dead.last_seq(),
            0,
            "P1-06: HTTP ring cursor MUST NOT advance when flood-breaker gap PG persist fails!"
        );

        // Next drain with healthy PG pool -> persists gap FIRST, then advances cursor to `pushed_seq`!
        let proc_live = NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
            .with_ingest_clients(vec![mk_ring_client()]);
        let rep_live = proc_live.drain_and_process_once(&[]).await.unwrap();
        assert!(rep_live.tier0_gap_detected);
        assert_eq!(
            proc_live.last_seq(),
            pushed_seq,
            "P1-06: HTTP ring cursor advances strictly AFTER durable PG gap is persisted"
        );
        let persisted_gap_reason: String = sqlx::query_scalar(
            "SELECT reason FROM nanostore_tier0_reconcile_gaps WHERE id = 'default' AND reconciled_at IS NULL",
        )
        .fetch_one(&pool)
        .await
        .expect("P1-06: durable flood-breaker gap must be persisted in PG");
        assert!(
            persisted_gap_reason.contains("tier0_flood_breaker_throttled"),
            "got {persisted_gap_reason}"
        );
        let _ = AtomicUsize::new(0);

        ring_srv.shutdown().await;
        r203_srv.abort();
    }

    #[test]
    fn wave2_coalesced_rule_stats_aggregates_alerting_and_live_deltas_per_rule_and_date() {
        let mut stats = CoalescedRuleStats::default();
        assert!(stats.is_empty());

        let r1 = Uuid::new_v4();
        let r2 = Uuid::new_v4();
        let d1 = chrono::NaiveDate::from_ymd_opt(2026, 4, 1).unwrap();
        let d2 = chrono::NaiveDate::from_ymd_opt(2026, 4, 2).unwrap();

        // Alerting updates total_matches and daily (match_count, alert_count), NOT live_matches.
        stats.record_alerting(r1, d1, 3, 1);
        stats.record_alerting(r1, d1, 5, 2);
        stats.record_alerting(r1, d2, 2, 1);
        // Live updates total_matches, live_matches, and daily match_count (alert_count = 0).
        stats.record_live(r1, d1, 4);
        stats.record_live(r2, d1, 7);
        // Zero / negative inputs are ignored cleanly.
        stats.record_alerting(r2, d2, 0, 0);
        stats.record_live(r2, d2, -5);

        assert!(!stats.is_empty());
        assert_eq!(stats.match_stats.get(&r1), Some(&(14, 4)));
        assert_eq!(stats.match_stats.get(&r2), Some(&(7, 7)));
        assert_eq!(stats.daily_stats.get(&(r1, d1)), Some(&(12, 3)));
        assert_eq!(stats.daily_stats.get(&(r1, d2)), Some(&(2, 1)));
        assert_eq!(stats.daily_stats.get(&(r2, d1)), Some(&(7, 0)));
        assert!(!stats.daily_stats.contains_key(&(r2, d2)));
    }

    #[test]
    fn wave2_webhook_cache_filter_skips_unmatched_and_matches_subscribed_alerts() {
        let now = Utc::now();
        let target_rule = Uuid::new_v4();
        let other_rule = Uuid::new_v4();

        let mk_hook = |event_types: Vec<&str>,
                       rule_filter: Option<Vec<Uuid>>,
                       severity_filter: Option<Vec<&str>>| {
            Webhook {
                id: Uuid::new_v4(),
                name: "test-hook".to_string(),
                url: "https://hooks.example.test/webhook".to_string(),
                url_encrypted: None,
                url_host: Some("hooks.example.test".to_string()),
                headers_encrypted: None,
                secret_encrypted: None,
                severity_filter: severity_filter
                    .map(|v| v.into_iter().map(str::to_string).collect()),
                event_types: event_types.into_iter().map(str::to_string).collect(),
                channel_type: "generic".to_string(),
                channel_config: json!({}),
                rule_filter,
                health_category_filter: None,
                health_resource_filter: None,
                enabled: true,
                created_at: now,
                updated_at: now,
            }
        };

        assert!(!any_cached_webhook_matches_alert(
            &[],
            "detection",
            target_rule,
            "high"
        ));

        let obs_only = mk_hook(vec!["obs_alert"], None, None);
        let wrong_rule = mk_hook(vec!["siem_alert"], Some(vec![other_rule]), None);
        let critical_only = mk_hook(vec!["siem_alert"], None, Some(vec!["critical"]));

        // None of the 3 hooks match a high-severity detection alert for `target_rule`.
        assert!(!any_cached_webhook_matches_alert(
            &[obs_only.clone(), wrong_rule.clone(), critical_only.clone()],
            "detection",
            target_rule,
            "high"
        ));

        // Critical severity matches `critical_only`.
        assert!(any_cached_webhook_matches_alert(
            &[obs_only.clone(), wrong_rule.clone(), critical_only.clone()],
            "detection",
            target_rule,
            "critical"
        ));

        // Explicit rule match succeeds.
        let matching_rule = mk_hook(
            vec!["siem_alert"],
            Some(vec![target_rule]),
            Some(vec!["high", "critical"]),
        );
        assert!(any_cached_webhook_matches_alert(
            &[obs_only, wrong_rule, matching_rule],
            "detection",
            target_rule,
            "high"
        ));
    }

    #[test]
    fn wave2_entity_lane_partitioning_and_hook_concurrency_bounds() {
        assert_eq!(resolve_alert_hook_concurrency(1), 1);
        assert_eq!(resolve_alert_hook_concurrency(2), 1);
        assert_eq!(resolve_alert_hook_concurrency(4), 1);
        assert_eq!(resolve_alert_hook_concurrency(8), 2);
        assert_eq!(resolve_alert_hook_concurrency(16), 4);
        assert_eq!(resolve_alert_hook_concurrency(20), 5);
        assert_eq!(resolve_alert_hook_concurrency(25), 6);
        assert_eq!(resolve_alert_hook_concurrency(32), 8);
        assert_eq!(resolve_alert_hook_concurrency(100), 8);

        let mut r1 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        r1.id = Uuid::new_v4();
        let mut r2 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        r2.id = Uuid::new_v4();
        let mut r3 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        r3.id = Uuid::new_v4();
        let mut r4 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        r4.id = Uuid::new_v4();

        let mk_alert = |rule: &DetectionRule, matched_events: Value| Alert {
            id: Uuid::new_v4(),
            rule_id: Some(rule.id),
            rule_name: Some(rule.name.clone()),
            rule_query: Some(rule.query.clone()),
            severity: Severity::High,
            status: nanosiem_core::models::AlertStatus::New,
            disposition: None,
            matched_events,
            matched_event_count: Some(1),
            event_hash: None,
            assigned_to: None,
            assigned_by: None,
            assigned_at: None,
            assignee_name: None,
            acknowledged_by: None,
            acknowledged_at: None,
            closed_by: None,
            closed_at: None,
            created_at: Utc::now(),
            triage_verdict: None,
            triage_confidence: None,
            triage_verdict_details: None,
            case_id: None,
            kind: "detection".to_string(),
            source_id: Some(rule.id.to_string()),
            source_types: vec![],
        };

        // Two alerts from DIFFERENT rules with DIFFERENT `src_endpoint.ip` that share the SAME
        // `device.hostname` MUST land in the same connected lane (prevents host-grouping races)!
        let a1 = mk_alert(
            &r1,
            json!([{ "src_endpoint": { "ip": "10.0.0.1" }, "device": { "hostname": "WKSTN-01" } }]),
        );
        let a2 = mk_alert(
            &r2,
            json!([{ "src_endpoint": { "ip": "10.0.0.2" }, "device": { "hostname": "wkstn-01" } }]),
        );
        // Transitive link: shares `10.0.0.2` with a2 and adds user `alice`.
        let a3 = mk_alert(
            &r3,
            json!([{ "src_endpoint": { "ip": "10.0.0.2" }, "actor": { "user": { "name": "alice" } } }]),
        );
        // Completely disjoint alert (distinct rule, IP, host, user) -> runs in parallel lane!
        let a4 = mk_alert(
            &r4,
            json!([{ "src_endpoint": { "ip": "192.168.9.9" }, "device": { "hostname": "srv-99" }, "actor": { "user": { "name": "bob" } } }]),
        );

        let keys_a1 = alert_grouping_keys(&r1, &a1);
        assert!(keys_a1.contains(&"host:wkstn-01".to_string()), "got {keys_a1:?}");
        assert!(keys_a1.contains(&"ip:10.0.0.1".to_string()), "got {keys_a1:?}");
        assert!(keys_a1.contains(&format!("rule:{}", r1.id)), "got {keys_a1:?}");

        let items = vec![
            (1usize, alert_grouping_keys(&r1, &a1)),
            (4usize, alert_grouping_keys(&r4, &a4)),
            (2usize, alert_grouping_keys(&r2, &a2)),
            (3usize, alert_grouping_keys(&r3, &a3)),
        ];
        let lanes = partition_into_connected_lanes(items, |(_, keys)| keys.clone());
        assert_eq!(lanes.len(), 2, "connected component {{1,2,3}} + disjoint {{4}} -> 2 lanes");
        // Arrival order is strictly preserved inside every lane.
        assert_eq!(
            lanes[0].iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
            vec![1, 2, 3],
            "alerts sharing host/IP transitively must serialize in original order"
        );
        assert_eq!(
            lanes[1].iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
            vec![4],
            "disjoint entity/rule alert must split into an independent parallel lane"
        );
    }

    #[test]
    fn wave2_tier0_live_mode_wave_cooldown_suppresses_within_window() {
        let mut live_rule = sample_rule(RuleMode::Live, AlertMode::Grouped, DetectionMode::RealTime);
        live_rule.alert_cooldown_minutes = Some(5);
        let now = Utc::now();
        let now_ms = now.timestamp_millis();

        let s1 = sample_signal(1, now_ms, "10.0.0.42", live_rule.id);
        let s2 = sample_signal(2, now_ms + 1_000, "10.0.0.42", live_rule.id);

        let mut eval = NanoSignalEvaluator::new(300, 1024);
        let mut plan1 = eval.evaluate_tier0_signal_uncommitted(&live_rule, &s1, 1.0, now);
        assert_eq!(plan1.outcome, NanoSignalOutcome::LiveMatchReady);
        let claim1 = plan1
            .pending_suppression_claim
            .take()
            .expect("LiveMatchReady must produce a suppression claim for wave cooldown tracking");

        // Simulating Wave 2 P1 #3: wave cooldown tracking registers `LiveMatchReady` key, forcing
        // flush + suppression commit BEFORE evaluating the second colliding live signal.
        let mut wave_cooldown_keys: HashSet<String> = HashSet::new();
        if matches!(
            plan1.outcome,
            NanoSignalOutcome::AlertReady | NanoSignalOutcome::LiveMatchReady
        ) {
            wave_cooldown_keys.insert(claim1.0.clone());
        }

        let probe_plan2 = eval.evaluate_tier0_signal_uncommitted(&live_rule, &s2, 1.0, now);
        assert!(
            probe_plan2
                .pending_suppression_claim
                .as_ref()
                .is_some_and(|(k, _)| wave_cooldown_keys.contains(k)),
            "second colliding Live signal must detect in-flight wave cooldown key"
        );

        // Once the first wave commits suppression, re-evaluation suppresses s2 cleanly.
        eval.commit_suppression(claim1);
        let plan2 = eval.evaluate_tier0_signal_uncommitted(&live_rule, &s2, 1.0, now);
        assert_eq!(plan2.outcome, NanoSignalOutcome::WindowDeduped);
    }

    #[tokio::test]
    async fn wave2_gdpr_batch_cache_reuses_snapshot_without_pg_and_invalidates_cleanly() {
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(80))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let proc = NanoSignalProcessor::new(dead_pg, NanoSignalProcessorConfig::default());

        let now_ms = Utc::now().timestamp_millis();
        let rule_id = Uuid::new_v4();
        let subject = "victim@example.com";
        let subject_sha = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(subject.as_bytes());
            hex::encode(h.finalize())
        };
        let mut cache = GdprBatchCache {
            snapshot_loaded: true,
            attempted_load: true,
            gens: HashMap::from([("default".to_string(), 7i64)]),
            rules_by_tenant: HashMap::from([(
                "default".to_string(),
                vec![nanosiem_core::gdpr::nanostore_jobs::GdprJobSubjectRule {
                    job_id: Uuid::new_v4(),
                    request_id: Uuid::new_v4(),
                    tenant_id: "default".to_string(),
                    subject_sha256: subject_sha,
                    subject_len: subject.len(),
                    plaintext_subject: Some(subject.to_string()),
                    mode: "drop_matching_rows".to_string(),
                    created_at_ms: now_ms + 60_000,
                }],
            )]),
        };

        // Benign signal returns cached generation 7 without touching PG.
        let mut benign = sample_signal(1, now_ms, "10.0.0.5", rule_id);
        let gen = proc
            .scrub_or_fence_tier0_signal_cached(&mut benign, &mut cache, true)
            .await
            .expect("cached GDPR snapshot should not hit PG");
        assert_eq!(gen, Some(7));

        // Signal matching erased subject is dropped in memory without hitting PG.
        let mut erased = sample_signal(2, now_ms, "10.0.0.6", rule_id);
        erased.matched_event["actor"] = json!({ "user": { "email_addr": "victim@example.com" } });
        let dropped = proc
            .scrub_or_fence_tier0_signal_cached(&mut erased, &mut cache, true)
            .await
            .expect("cached GDPR scrub should succeed in memory");
        assert_eq!(dropped, None, "matching drop_row subject must be dropped");

        // After invalidation, fail-closed mode must hit PG and return Err on dead pool.
        cache.invalidate();
        assert!(!cache.snapshot_loaded);
        let mut after_inv = sample_signal(3, now_ms, "10.0.0.7", rule_id);
        let res = proc
            .scrub_or_fence_tier0_signal_cached(&mut after_inv, &mut cache, true)
            .await;
        assert!(
            res.is_err(),
            "invalidated GDPR cache must fail closed when PG is unreachable"
        );
    }

    #[tokio::test]
    async fn wave2_tier1_batch_error_isolation_fast_fails_pool_error() {
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(80))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let proc = NanoSignalProcessor::new(dead_pg, NanoSignalProcessorConfig::default());

        let mut r1 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        r1.id = Uuid::new_v4();
        let mut r2 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        r2.id = Uuid::new_v4();

        let mut rules_by_id: HashMap<String, &DetectionRule> = HashMap::new();
        rules_by_id.insert(r1.id.to_string(), &r1);
        rules_by_id.insert(r2.id.to_string(), &r2);

        let now_ms = Utc::now().timestamp_millis();
        let mk_t1 = |rule: &DetectionRule, entity: &str, hash: &str| NanoDetectionAlert {
            rule_id: rule.id.to_string(),
            rule_name: rule.name.clone(),
            tenant_id: None,
            severity: "high".to_string(),
            entity_key: entity.to_string(),
            match_count: 1,
            window_start_ms: now_ms - 60_000,
            window_end_ms: now_ms,
            window_bucket_start_ms: now_ms - 60_000,
            dedup_hash: hash.to_string(),
            is_late_arrival_backcheck: false,
            matched_rows: vec![json!({ "src_endpoint": { "ip": entity } })],
            scan_truncated: false,
        };
        // Include a 4th alert colliding on `(r1, 10.1.0.1)` so it is deferred into wave 2, plus
        // an exact intra-wave duplicate of `(r2, h3)` — on PG pool/IO outage (`P1 #9`), wave 1
        // must fast-fail ALL waves & intra-wave dups immediately without re-hitting the dead pool.
        let alerts = vec![
            mk_t1(&r1, "10.1.0.1", "h1"),
            mk_t1(&r1, "10.1.0.2", "h2"),
            mk_t1(&r2, "10.1.0.3", "h3"),
            mk_t1(&r2, "10.1.0.3", "h3"),
            mk_t1(&r1, "10.1.0.1", "h4-deferred-wave"),
        ];

        let report = proc.process_tier1_alerts(&rules_by_id, &alerts).await;
        assert_eq!(report.alerts_created, 0);
        assert_eq!(report.failed_alerts, 5);
        assert!(report.transient_errors >= 5);
        assert!(report.failed_rule_ids.contains(&r1.id.to_string()));
        assert!(report.failed_rule_ids.contains(&r2.id.to_string()));
    }

    #[tokio::test]
    async fn fable_r1_p2_5_batch_hook_cache_preload_does_not_cache_transient_webhook_err() {
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(80))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let enc = nanosiem_core::crypto::EncryptionService::new(b"0123456789abcdef0123456789abcdef");
        let ws = WebhookService::new(nanosiem_core::webhooks::WebhookRepository::with_encryption(
            dead_pg.clone(),
            enc,
        ));
        let rule_repo = DetectionRuleRepository::new(dead_pg.clone());
        let sem = Arc::new(tokio::sync::Semaphore::new(resolve_alert_hook_concurrency(20)));
        let mut r_group =
            sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        r_group.id = Uuid::new_v4();
        r_group.case_visibility = "group".to_string();

        // Preload against an unreachable pool must store `None` (uncached), NEVER a sticky Err,
        // so downstream per-alert dispatch retries live lookup cleanly, and must release every
        // `alert_hook_sem` permit cleanly on completion.
        let cache = BatchHookCache::preload(Some(&ws), &rule_repo, 20, &sem, [&r_group]).await;
        assert!(
            cache.enabled_webhooks.is_none(),
            "transient list_enabled error must NOT be cached across the batch"
        );
        #[cfg(feature = "enterprise")]
        assert!(
            cache.case_groups_by_rule.is_empty(),
            "transient get_case_groups error must NOT be cached as empty groups"
        );
        assert_eq!(
            sem.available_permits(),
            resolve_alert_hook_concurrency(20),
            "all alert_hook_sem permits must be released after preload"
        );
    }

    #[tokio::test]
    async fn fable_r1_p2_3_cross_call_inflight_cooldown_keys_prevent_concurrent_double_alert() {
        let dead_pg = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(80))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let proc = Arc::new(NanoSignalProcessor::new(
            dead_pg,
            NanoSignalProcessorConfig::default(),
        ));

        let mut rule =
            sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
        rule.id = Uuid::new_v4();
        rule.alert_cooldown_minutes = Some(5);

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let alert = NanoDetectionAlert {
            rule_id: rule.id.to_string(),
            rule_name: rule.name.clone(),
            tenant_id: None,
            severity: "high".to_string(),
            entity_key: "10.9.8.7".to_string(),
            match_count: 1,
            window_start_ms: now_ms - 60_000,
            window_end_ms: now_ms,
            window_bucket_start_ms: now_ms - 60_000,
            dedup_hash: "h-cross-call".to_string(),
            is_late_arrival_backcheck: false,
            matched_rows: vec![json!({ "src_endpoint": { "ip": "10.9.8.7" } })],
            scan_truncated: false,
        };

        // Compute the exact suppression key that `process_tier1_alerts` will generate for this alert.
        let (key, claim_ts) = {
            let mut eval = proc.evaluator.lock().unwrap();
            let plan = eval.evaluate_tier1_alert_uncommitted(&rule, &alert, 1.0, now);
            plan.pending_suppression_claim
                .expect("alert_cooldown_minutes=5 must produce a suppression claim")
        };

        // Simulate Caller 1 holding the cooldown key in-flight while persisting to Postgres.
        let holder_guard = InflightCooldownKeysGuard {
            keys: vec![key.clone()],
            set: Arc::clone(&proc.inflight_cooldown_keys),
            notify: Arc::clone(&proc.inflight_cooldown_notify),
        };
        proc.inflight_cooldown_keys
            .lock()
            .unwrap()
            .insert(key.clone());

        // Spawn Caller 2 concurrently with the exact same rule/entity. Because Caller 1 holds
        // `key`, Caller 2 MUST wait instead of racing past the in-memory cooldown and hitting PG.
        let proc_c = Arc::clone(&proc);
        let rule_c = rule.clone();
        let alert_c = alert.clone();
        let caller2 = tokio::spawn(async move {
            let mut rules_by_id: HashMap<String, &DetectionRule> = HashMap::new();
            rules_by_id.insert(rule_c.id.to_string(), &rule_c);
            proc_c.process_tier1_alerts(&rules_by_id, &[alert_c]).await
        });

        // Give Caller 2 time to inspect `inflight_cooldown_keys` and park on `Notify`.
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(
            !caller2.is_finished(),
            "concurrent caller 2 must block while caller 1 holds the cooldown key in-flight"
        );

        // Caller 1 finishes PG persistence, commits suppression, and drops its RAII guard.
        {
            let mut eval = proc.evaluator.lock().unwrap();
            eval.commit_suppression((key.clone(), claim_ts));
        }
        drop(holder_guard);

        // Caller 2 wakes up immediately, observes the committed cooldown (`WindowDeduped`),
        // and NEVER touches PG (zero failed_alerts even on a dead pool!).
        let report2 = tokio::time::timeout(std::time::Duration::from_secs(2), caller2)
            .await
            .expect("caller 2 must wake promptly when holder guard drops")
            .expect("caller 2 task must not panic");
        assert_eq!(report2.window_deduped, 1);
        assert_eq!(report2.alerts_created, 0);
        assert_eq!(report2.failed_alerts, 0);
        assert!(
            proc.inflight_cooldown_keys.lock().unwrap().is_empty(),
            "inflight_cooldown_keys must be empty after guard drop"
        );
    }
}
