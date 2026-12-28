// SPDX-License-Identifier: AGPL-3.0-or-later

//! Storage-agnostic rule tier eligibility, tenant scoping, dedup hashing, suppression window
//! policy, gap start estimation, and configuration for the native signal engine (NAN-6143).

use nanosiem_core::db::repository::alerts::compute_event_hash_of;
use nanosiem_core::engine_support::{is_auto_or_empty, RuntimeResourceBudget};
use nanosiem_core::gdpr::nanostore_jobs::normalize_gdpr_tenant;
use nanosiem_core::models::{DetectionMode, DetectionRule, RuleMode, Severity};
use nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id;
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Default `nanostore` HTTP ingest endpoint when `NANO_OCSF_DATA_DIR` is active
/// and `NANO_OCSF_INGEST_URL` is not explicitly overridden.
pub const DEFAULT_NANO_OCSF_INGEST_URL: &str = "http://127.0.0.1:18080/ingest";

/// Default Tier-0 signal drain interval in milliseconds (`250 ms` for real-time responsiveness).
pub const DEFAULT_SIGNAL_POLL_INTERVAL_MS: u64 = 250;
/// Default Tier-0 rule sync cadence in seconds (`5 s`, plus immediate sync on rule changes).
pub const DEFAULT_TIER0_RULE_SYNC_SECS: u64 = 5;
/// Default Grouped real-time suppression window in seconds (matches `SignalProcessor`'s 60s bucket).
pub const DEFAULT_SUPPRESSION_WINDOW_SECS: u64 = 60;
/// Default capacity of the bounded in-memory suppression & dedup cache.
pub const DEFAULT_SIGNAL_DEDUP_CACHE_CAPACITY: usize = 100_000;

/// Default maximum Tier-0 signals requested per drain call (mirrors `nano_spool::detection::DEFAULT_TIER0_DRAIN_LIMIT`).
pub const DEFAULT_TIER0_DRAIN_LIMIT: usize = 500;
/// Hard ceiling on Tier-0 signals requested per drain call (mirrors `nano_spool::detection::MAX_TIER0_DRAIN_LIMIT`).
pub const MAX_TIER0_DRAIN_LIMIT: usize = 2_000;

/// Synthetic `rule_uid` stamped on Tier-0 flood-breaker throttle meta warnings (`A4.6`).
pub const TIER0_THROTTLE_WARNING_RULE_UID: &str = "__tier0_flood_breaker_warning__";

/// Default fallback lookback (15 minutes) used when estimating a Tier-0 gap start before the first
/// successful drain timestamp was recorded (`A4.2`).
pub(crate) const DEFAULT_TIER0_GAP_FALLBACK_MS: i64 = 15 * 60 * 1_000;
/// Safety overlap behind the last healthy drain timestamp when computing a Tier-0 gap start (`A4.2`).
pub(crate) const TIER0_GAP_OVERLAP_MS: i64 = 5_000;
/// Overlap buffer used when narrowing bounded Tier-0 catch-up gap intervals (`P1-06`).
pub(crate) const WATERMARK_OVERLAP_BUFFER_MS: i64 = 5_000;

/// Default bounded retry attempts for posting OCSF `2004` Detection Findings (`A4.3`).
pub const DEFAULT_FINDINGS_RETRY_ATTEMPTS: usize = 3;
/// Default initial backoff (ms) between retries when posting OCSF `2004` Detection Findings (`A4.3`).
pub const DEFAULT_FINDINGS_RETRY_BASE_BACKOFF_MS: u64 = 50;
/// Default bounded in-memory retry buffer capacity for unsent OCSF `2004` Detection Findings (`A4.3`).
pub const DEFAULT_PENDING_FINDINGS_RETRY_CAP: usize = 4_096;
/// Default cumulative estimated byte cap (`16 MiB`) for the in-memory findings retry buffer so an
/// ingest outage cannot accumulate hundreds of MiB of unsent `2004` JSONs in `nanosiem-jobs`.
pub const DEFAULT_PENDING_FINDINGS_RETRY_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Minimum in-memory suppression retention (30 minutes) for RealTime signal hashes whose bucket
/// timestamp or event ID is already encoded inside the hash, ensuring the 15-minute Tier-1
/// periodic safety-net sweep (`NANO_TIER0_SAFETY_RECONCILE_SECS=900`) never double-fires even
/// for `RuleMode::Live` rules (which do not insert into PostgreSQL `alerts`).
pub(crate) const REALTIME_SAFETY_NET_SUPPRESSION_FLOOR_MS: i64 = 30 * 60 * 1_000;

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

/// Resolve the primary `nanostore` HTTP ingest URL from environment variables, normalizing bare
/// base URLs to `/ingest` when configured via `NANO_OCSF_INGEST_URLS`.
pub(crate) fn resolve_primary_nano_ocsf_ingest_url() -> Option<String> {
    if let Ok(raw_list) = std::env::var("NANO_OCSF_INGEST_URLS") {
        for part in raw_list.split(|c: char| c == ',' || c.is_whitespace()) {
            let trimmed = part.trim().trim_end_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let normalized = if trimmed.ends_with("/ingest") {
                trimmed.to_string()
            } else if let Some(base) = trimmed.strip_suffix("/health") {
                format!("{base}/ingest")
            } else {
                format!("{trimmed}/ingest")
            };
            return Some(normalized);
        }
    }
    if let Ok(url) = std::env::var("NANO_OCSF_INGEST_URL") {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(dir) = std::env::var("NANO_OCSF_DATA_DIR") {
        if !dir.trim().is_empty() {
            return Some(DEFAULT_NANO_OCSF_INGEST_URL.to_string());
        }
    }
    None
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
    resolve_primary_nano_ocsf_ingest_url().into_iter().collect()
}

/// Configuration for [`super::NanoSignalEngine`] and `NanoSignalProcessor`.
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
    /// Load configuration from environment variables and [`RuntimeResourceBudget`]
    /// with safe clamped defaults.
    pub fn from_env() -> Self {
        let poll_interval_ms = std::env::var("NANO_OCSF_SIGNAL_POLL_INTERVAL_MS")
            .ok()
            .filter(|v| !is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_SIGNAL_POLL_INTERVAL_MS)
            .clamp(25, 30_000);
        let rule_sync_interval_secs = std::env::var("NANO_OCSF_TIER0_RULE_SYNC_SECS")
            .ok()
            .filter(|v| !is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_TIER0_RULE_SYNC_SECS)
            .clamp(1, 300);
        let drain_batch_size = std::env::var("NANO_OCSF_SIGNAL_BATCH_SIZE")
            .ok()
            .filter(|v| !is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_TIER0_DRAIN_LIMIT)
            .clamp(1, MAX_TIER0_DRAIN_LIMIT);
        let default_suppression_window_secs = std::env::var("NANO_OCSF_SIGNAL_SUPPRESSION_SECS")
            .ok()
            .filter(|v| !is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_SUPPRESSION_WINDOW_SECS)
            .max(1);
        let dedup_cache_capacity = std::env::var("NANO_OCSF_SIGNAL_DEDUP_CACHE_CAPACITY")
            .ok()
            .filter(|v| !is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or_else(|| {
                RuntimeResourceBudget::detect()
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

/// Rule-metadata eligibility check for Tier-0 real-time execution (independent of storage query
/// classification): active (`Live` or `Alerting`), non-archived, non-retro-hunt, `logs` dataset,
/// and `RealTime` detection mode.
pub fn is_tier0_realtime_rule_eligible(rule: &DetectionRule) -> bool {
    if rule.archived || rule.is_retro_hunt() {
        return false;
    }
    if !matches!(rule.mode, RuleMode::Live | RuleMode::Alerting) {
        return false;
    }
    if rule.detection_mode != DetectionMode::RealTime {
        return false;
    }
    rule.dataset
        .as_deref()
        .is_none_or(|d| d.trim().is_empty() || d.eq_ignore_ascii_case("logs"))
}

/// Returns `true` when `rule` passes [`is_tier0_realtime_rule_eligible`] AND the backend query
/// classifier confirms `rule.query` is stateless Tier-0 real-time eligible.
pub fn is_tier0_realtime_eligible_with<F>(rule: &DetectionRule, is_stateless_query: F) -> bool
where
    F: FnOnce(&str) -> bool,
{
    is_tier0_realtime_rule_eligible(rule) && is_stateless_query(&rule.query)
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

/// Log a structured warning (once per rule ID, bounded set) when a detection rule
/// carries malformed or conflicting reserved `tenant:` / `tenant=` tags and fails
/// closed to [`nanosiem_core::auth::INVALID_TENANT_SENTINEL`], so misconfigured or
/// legacy rules are observable without flooding hot signal loops.
fn warn_invalid_rule_tenant_tags_once(rule: &DetectionRule) {
    static WARNED_RULES: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<Uuid>>> =
        std::sync::OnceLock::new();
    const MAX_TRACKED_RULES: usize = 1024;

    let cache =
        WARNED_RULES.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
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
        Some(t) => normalize_gdpr_tenant(&t),
        None => normalize_gdpr_tenant(&resolve_default_gdpr_tenant_id()),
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
        Some(t) => normalize_gdpr_tenant(&t),
        None => {
            let trimmed = deployment_tenant_id.trim();
            let raw = if trimmed.is_empty() {
                resolve_default_gdpr_tenant_id()
            } else {
                trimmed.to_string()
            };
            normalize_gdpr_tenant(&raw)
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
        && normalize_gdpr_tenant(signal_tenant).eq_ignore_ascii_case(&scope)
}

/// Align `ts_ms` down to its deterministic `lookback_ms` bucket start.
#[inline]
pub fn bucket_floor_ms(ts_ms: i64, lookback_ms: i64) -> i64 {
    let span = lookback_ms.max(1);
    ts_ms.div_euclid(span).saturating_mul(span)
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

/// Deterministic dedup key for `RuleMode::Live` findings stored in `nanostore_findings_outbox`
/// (`P1-05`) so replays after crash never emit duplicate findings.
pub fn live_finding_dedup_key(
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
