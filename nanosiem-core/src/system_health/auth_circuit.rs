// SPDX-License-Identifier: AGPL-3.0-or-later

//! Credential expiry headroom tracking, consecutive `401`/`403` auth circuit
//! breakers, and bounded poison-pill tracking.
//!
//! Designed to prevent two silent production outage patterns observed at
//! multi-TB/day scale:
//! 1. OAuth / API credentials expiring without advance warning -> hours of
//!    broken hunts, scoring, or collectors.
//! 2. Expired/revoked credentials or malformed poison batches retrying in tight
//!    loops for days (23,000+ auth errors over 8 days).

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use super::freshness::{sanitize_metric_label, truncate_utf8};
use super::types::{HealthCategory, HealthSeverity, PublishHealthEvent};

/// Default consecutive `401`/`403` failures before the auth circuit opens.
pub const DEFAULT_AUTH_CIRCUIT_THRESHOLD: u32 = 5;
/// Default open-circuit cooldown before allowing a single half-open probe (15 minutes).
pub const DEFAULT_AUTH_CIRCUIT_COOLDOWN_SECS: u64 = 15 * 60;
/// Maximum tracked integrations per [`AuthCircuitRegistry`] to guarantee bounded memory.
pub const MAX_AUTH_CIRCUIT_ENTRIES: usize = 1024;

/// Default credential expiry warning headroom: 7 days before `expires_at`.
pub const DEFAULT_CREDENTIAL_WARN_DAYS: i64 = 7;
/// Default credential expiry high-severity alert headroom: 24 hours before `expires_at`.
pub const DEFAULT_CREDENTIAL_ALERT_HOURS: i64 = 24;
/// Suppress pre-expiry `Warn`/`Alert` noise for intentionally short-lived keys
/// whose total lifetime (`expires_at - created_at`) is under 48 hours.
pub const DEFAULT_CREDENTIAL_SHORT_LIVED_SUPPRESS_HOURS: i64 = 48;
/// Stop permanently paging `Critical` on ancient keys expired more than 30 days ago.
pub const DEFAULT_CREDENTIAL_POST_EXPIRY_GRACE_DAYS: i64 = 30;

/// Default poison-pill dead-letter cap when a message/batch fails deterministically.
pub const DEFAULT_POISON_MAX_ATTEMPTS: u32 = 5;
/// Maximum tracked keys in a [`PoisonPillTracker`] to guarantee bounded memory.
pub const MAX_POISON_TRACKER_ENTRIES: usize = 4096;

const MAX_ERROR_SUMMARY_BYTES: usize = 256;

/// Returns `true` for HTTP authentication/authorization failure statuses (`401` / `403`).
pub fn is_auth_status_code(status: u16) -> bool {
    matches!(status, 401 | 403)
}

/// Returns `true` when `haystack` contains `needle` with non-digit boundaries on
/// any leading/trailing ASCII digit of `needle`, so `"code 4012"` or `"4030"`
/// never false-matches `"code 401"` / `"403"`.
fn contains_digit_bounded(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let n_bytes = needle.as_bytes();
    if n_bytes.is_empty() || n_bytes.len() > bytes.len() {
        return false;
    }
    let starts_with_digit = n_bytes[0].is_ascii_digit();
    let ends_with_digit = n_bytes[n_bytes.len() - 1].is_ascii_digit();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + n_bytes.len();
        let left_ok = !starts_with_digit || idx == 0 || !bytes[idx - 1].is_ascii_digit();
        let right_ok = !ends_with_digit || end == bytes.len() || !bytes[end].is_ascii_digit();
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// Best-effort extraction of an HTTP `401` or `403` auth failure from a redacted
/// integration/sandbox error string (used by callers whose underlying runtime
/// surfaces HTTP errors as formatted strings).
pub fn extract_auth_status_from_error(message: &str) -> Option<u16> {
    let lower = message.to_ascii_lowercase();
    // Require HTTP/status/auth framing AND non-digit boundaries around `401`/`403`
    // so vendor error codes (`code 4012`, `4030`), UUIDs, byte counts, ports, or
    // timestamps never false-trigger.
    for (code, phrases) in [
        (
            401u16,
            [
                "http 401",
                "status 401",
                "status=401",
                "status: 401",
                "status code 401",
                "401 unauthorized",
                "(401)",
                "code 401",
            ]
            .as_slice(),
        ),
        (
            403u16,
            [
                "http 403",
                "status 403",
                "status=403",
                "status: 403",
                "status code 403",
                "403 forbidden",
                "(403)",
                "code 403",
            ]
            .as_slice(),
        ),
    ] {
        if phrases.iter().any(|p| contains_digit_bounded(&lower, p)) {
            return Some(code);
        }
    }
    if lower.contains("authenticationfailed") || lower.contains("authentication failed") {
        return Some(401);
    }
    None
}

/// Configuration for [`AuthCircuitRegistry`] / [`AuthCircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthCircuitConfig {
    /// Consecutive `401`/`403` errors required to trip the circuit open (default `5`).
    pub failure_threshold: u32,
    /// Duration the circuit stays open before permitting a single half-open probe.
    pub cooldown: Duration,
    /// Hard cap on tracked integration entries to bound memory.
    pub max_entries: usize,
}

impl Default for AuthCircuitConfig {
    fn default() -> Self {
        Self {
            failure_threshold: DEFAULT_AUTH_CIRCUIT_THRESHOLD,
            cooldown: Duration::from_secs(DEFAULT_AUTH_CIRCUIT_COOLDOWN_SECS),
            max_entries: MAX_AUTH_CIRCUIT_ENTRIES,
        }
    }
}

impl AuthCircuitConfig {
    /// Load overrides from `NANO_AUTH_CIRCUIT_THRESHOLD` and `NANO_AUTH_CIRCUIT_COOLDOWN_SECS`.
    pub fn from_env() -> Self {
        let failure_threshold = std::env::var("NANO_AUTH_CIRCUIT_THRESHOLD")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .map(|v| v.clamp(1, 100))
            .unwrap_or(DEFAULT_AUTH_CIRCUIT_THRESHOLD);
        let cooldown_secs = std::env::var("NANO_AUTH_CIRCUIT_COOLDOWN_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|v| v.clamp(10, 86_400))
            .unwrap_or(DEFAULT_AUTH_CIRCUIT_COOLDOWN_SECS);
        Self {
            failure_threshold,
            cooldown: Duration::from_secs(cooldown_secs),
            max_entries: MAX_AUTH_CIRCUIT_ENTRIES,
        }
    }
}

/// Result of checking whether an outbound call may proceed through an [`AuthCircuitRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthCircuitDecision {
    /// Circuit is closed (or auto-reset because the credential fingerprint changed).
    Allow,
    /// Cooldown elapsed; this single caller is elected to run a half-open recovery probe.
    AllowHalfOpenProbe,
    /// Circuit is open; caller MUST skip the outbound request to prevent a retry storm.
    Blocked {
        opened_at: DateTime<Utc>,
        retry_after_secs: u64,
        consecutive_failures: u32,
        last_status_code: Option<u16>,
    },
}

impl AuthCircuitDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow | Self::AllowHalfOpenProbe)
    }
}

/// Outcome of recording a `401`/`403` failure in an [`AuthCircuitRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthFailureOutcome {
    /// Ignored because `status_code` is not `401` or `403`.
    IgnoredNonAuth,
    /// Auth failure recorded; circuit remains closed.
    Recorded {
        consecutive_failures: u32,
        remaining_before_open: u32,
    },
    /// Threshold reached; circuit is now open.
    CircuitOpened {
        /// `true` on the transition from closed -> open (emit alert once).
        just_opened: bool,
        consecutive_failures: u32,
        status_code: u16,
    },
}

/// Public snapshot of one integration's auth circuit state (never contains secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthCircuitSnapshot {
    pub integration: String,
    pub display_name: String,
    pub is_open: bool,
    pub consecutive_auth_failures: u32,
    pub opened_at: Option<DateTime<Utc>>,
    pub last_failure_at: Option<DateTime<Utc>>,
    pub last_status_code: Option<u16>,
    pub last_error_summary: Option<String>,
    pub suppressed_calls: u64,
}

impl AuthCircuitSnapshot {
    /// Stable dedup key for `SystemHealthRepository`.
    pub fn dedup_key(&self) -> String {
        format!(
            "credential:auth_circuit:{}",
            sanitize_metric_label(&self.integration)
        )
    }

    /// Build a deduplicated `PublishHealthEvent` when this circuit is open.
    pub fn to_health_event(&self, source: &str) -> Option<PublishHealthEvent> {
        if !self.is_open {
            return None;
        }
        let status_text = self
            .last_status_code
            .map(|c| format!("HTTP {c}"))
            .unwrap_or_else(|| "HTTP 401/403".to_string());
        let err_detail = self
            .last_error_summary
            .as_deref()
            .map(|e| format!(" Last error: {e}"))
            .unwrap_or_default();
        let mut event = PublishHealthEvent::new(
            self.dedup_key(),
            HealthCategory::Credential,
            HealthSeverity::Critical,
            format!("Auth circuit open: {}", self.display_name),
            format!(
                "Outbound calls for '{}' were paused after {} consecutive {} authentication failures (suppressed calls: {}).{err_detail}",
                self.display_name,
                self.consecutive_auth_failures,
                status_text,
                self.suppressed_calls
            ),
            "credential_circuit",
            source,
        );
        event.resource_id = Some(self.integration.clone());
        event.resource_name = Some(self.display_name.clone());
        event.diagnostic_context = serde_json::json!({
            "integration": self.integration,
            "consecutive_auth_failures": self.consecutive_auth_failures,
            "last_status_code": self.last_status_code,
            "opened_at": self.opened_at,
            "suppressed_calls": self.suppressed_calls,
        });
        event.remediation = Some(
            "Rotate or update the expired/revoked credential or OAuth grant for this integration. The circuit breaker resets automatically as soon as the credential is updated or a probe succeeds."
                .to_string(),
        );
        Some(event)
    }
}

#[derive(Debug, Clone)]
struct CircuitEntry {
    display_name: String,
    consecutive_auth_failures: u32,
    opened_at: Option<DateTime<Utc>>,
    last_failure_at: Option<DateTime<Utc>>,
    last_activity_at: DateTime<Utc>,
    last_status_code: Option<u16>,
    last_error_summary: Option<String>,
    /// Non-secret version/timestamp/hash fingerprint so credential updates
    /// immediately reset an open circuit.
    credential_fingerprint: Option<String>,
    /// Timestamp when the active half-open recovery probe started. Using a
    /// bounded lease rather than a bare bool guarantees that a cancelled or
    /// panicking Tokio task can never wedge the circuit in half-open forever.
    half_open_probe_started_at: Option<DateTime<Utc>>,
    suppressed_calls: u64,
    /// True once this integration has opened a PG health event (even if
    /// `allow_request` auto-reset RAM on credential rotation before a
    /// subsequent call succeeded), so the next `record_success` guarantees
    /// PostgreSQL resolution.
    pending_pg_resolution: bool,
}

impl CircuitEntry {
    fn new(display_name: &str, now: DateTime<Utc>, fingerprint: Option<&str>) -> Self {
        Self {
            display_name: display_name.to_string(),
            consecutive_auth_failures: 0,
            opened_at: None,
            last_failure_at: None,
            last_activity_at: now,
            last_status_code: None,
            last_error_summary: None,
            credential_fingerprint: fingerprint.map(str::to_string),
            half_open_probe_started_at: None,
            suppressed_calls: 0,
            pending_pg_resolution: false,
        }
    }

    fn is_open(&self) -> bool {
        self.opened_at.is_some()
    }

    fn probe_in_flight(&self, now: DateTime<Utc>, probe_lease_secs: u64) -> bool {
        self.half_open_probe_started_at.is_some_and(|started| {
            let elapsed = now.signed_duration_since(started).num_seconds().max(0) as u64;
            elapsed < probe_lease_secs
        })
    }

    fn reset(&mut self, now: DateTime<Utc>, new_fingerprint: Option<&str>) -> bool {
        let was_open = self.opened_at.is_some();
        self.consecutive_auth_failures = 0;
        self.opened_at = None;
        self.last_status_code = None;
        self.last_error_summary = None;
        self.half_open_probe_started_at = None;
        self.suppressed_calls = 0;
        self.last_activity_at = now;
        if let Some(fp) = new_fingerprint {
            self.credential_fingerprint = Some(fp.to_string());
        }
        was_open
    }
}

/// Multi-integration consecutive-`401`/`403` circuit breaker registry with bounded
/// capacity, automatic credential-rotation reset, half-open recovery probing,
/// and Prometheus `nano_auth_circuit_open{integration=...}` gauges.
pub struct AuthCircuitRegistry {
    config: AuthCircuitConfig,
    entries: Mutex<BTreeMap<String, CircuitEntry>>,
}

impl Default for AuthCircuitRegistry {
    fn default() -> Self {
        Self::new(AuthCircuitConfig::from_env())
    }
}

impl AuthCircuitRegistry {
    pub fn new(config: AuthCircuitConfig) -> Self {
        Self {
            config: AuthCircuitConfig {
                failure_threshold: config.failure_threshold.max(1),
                cooldown: config.cooldown.max(Duration::from_secs(1)),
                max_entries: config.max_entries.max(16),
            },
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn config(&self) -> AuthCircuitConfig {
        self.config
    }

    fn ensure_capacity(map: &mut BTreeMap<String, CircuitEntry>, max_entries: usize, incoming: &str) {
        if map.contains_key(incoming) || map.len() < max_entries {
            return;
        }
        // Prefer evicting closed entries with oldest activity before touching open circuits.
        let victim = map
            .iter()
            .filter(|(_, e)| !e.is_open())
            .min_by_key(|(_, e)| e.last_activity_at)
            .map(|(k, _)| k.clone())
            .or_else(|| {
                map.iter()
                    .min_by_key(|(_, e)| e.last_activity_at)
                    .map(|(k, _)| k.clone())
            });
        if let Some(key) = victim {
            map.remove(&key);
        }
    }

    /// Check whether an outbound call for `integration` is permitted at `now`.
    ///
    /// If `credential_fingerprint` is provided and differs from the fingerprint
    /// observed when the circuit tripped (e.g., credential version or `updated_at`
    /// changed after operator rotation), the circuit auto-resets immediately.
    pub fn allow_request(
        &self,
        integration: &str,
        now: DateTime<Utc>,
        credential_fingerprint: Option<&str>,
    ) -> AuthCircuitDecision {
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = map.get_mut(integration) else {
            return AuthCircuitDecision::Allow;
        };

        // Auto-reset immediately on credential rotation / update.
        if let Some(fp) = credential_fingerprint {
            if entry
                .credential_fingerprint
                .as_deref()
                .is_some_and(|prev| prev != fp)
            {
                let was_open = entry.reset(now, Some(fp));
                if was_open {
                    entry.pending_pg_resolution = true;
                    let label = sanitize_metric_label(integration);
                    metrics::gauge!("nano_auth_circuit_open", "integration" => label).set(0.0);
                    info!(
                        integration = %integration,
                        "Auth circuit auto-reset after credential update"
                    );
                }
                return AuthCircuitDecision::Allow;
            }
            if entry.credential_fingerprint.is_none() {
                entry.credential_fingerprint = Some(fp.to_string());
            }
        }

        let Some(opened_at) = entry.opened_at else {
            return AuthCircuitDecision::Allow;
        };

        let elapsed_secs = now.signed_duration_since(opened_at).num_seconds().max(0) as u64;
        let cooldown_secs = self.config.cooldown.as_secs();
        let probe_lease_secs = cooldown_secs.clamp(1, 300);
        if elapsed_secs >= cooldown_secs && !entry.probe_in_flight(now, probe_lease_secs) {
            entry.half_open_probe_started_at = Some(now);
            entry.last_activity_at = now;
            return AuthCircuitDecision::AllowHalfOpenProbe;
        }

        entry.suppressed_calls = entry.suppressed_calls.saturating_add(1);
        entry.last_activity_at = now;
        let label = sanitize_metric_label(integration);
        metrics::counter!("nano_auth_circuit_suppressed_total", "integration" => label)
            .increment(1);
        let retry_after_secs = cooldown_secs.saturating_sub(elapsed_secs).max(1);
        AuthCircuitDecision::Blocked {
            opened_at,
            retry_after_secs,
            consecutive_failures: entry.consecutive_auth_failures,
            last_status_code: entry.last_status_code,
        }
    }

    /// Record an HTTP response status on an auth failure (`401` or `403`).
    pub fn record_auth_failure(
        &self,
        integration: &str,
        display_name: &str,
        status_code: u16,
        reason: &str,
        now: DateTime<Utc>,
        credential_fingerprint: Option<&str>,
    ) -> AuthFailureOutcome {
        if !is_auth_status_code(status_code) {
            self.record_non_auth_error(integration, now);
            return AuthFailureOutcome::IgnoredNonAuth;
        }

        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::ensure_capacity(&mut map, self.config.max_entries, integration);
        let entry = map
            .entry(integration.to_string())
            .or_insert_with(|| CircuitEntry::new(display_name, now, credential_fingerprint));
        entry.display_name = display_name.to_string();
        entry.last_activity_at = now;
        entry.last_failure_at = Some(now);
        entry.last_status_code = Some(status_code);
        entry.last_error_summary = Some(truncate_utf8(reason, MAX_ERROR_SUMMARY_BYTES));
        entry.half_open_probe_started_at = None;
        if let Some(fp) = credential_fingerprint {
            entry.credential_fingerprint = Some(fp.to_string());
        }
        entry.consecutive_auth_failures = entry.consecutive_auth_failures.saturating_add(1);

        let label = sanitize_metric_label(integration);
        if entry.consecutive_auth_failures >= self.config.failure_threshold {
            let just_opened = entry.opened_at.is_none();
            entry.opened_at = Some(now);
            entry.pending_pg_resolution = true;
            metrics::gauge!("nano_auth_circuit_open", "integration" => label.clone()).set(1.0);
            if just_opened {
                metrics::counter!("nano_auth_circuit_trips_total", "integration" => label)
                    .increment(1);
                error!(
                    integration = %integration,
                    display_name = %display_name,
                    status_code,
                    consecutive_failures = entry.consecutive_auth_failures,
                    cooldown_secs = self.config.cooldown.as_secs(),
                    "Auth circuit breaker OPENED after consecutive 401/403 failures; pausing retries until cooldown or credential rotation"
                );
            } else {
                warn!(
                    integration = %integration,
                    display_name = %display_name,
                    status_code,
                    consecutive_failures = entry.consecutive_auth_failures,
                    "Auth circuit breaker half-open probe failed with 401/403; extending cooldown"
                );
            }
            AuthFailureOutcome::CircuitOpened {
                just_opened,
                consecutive_failures: entry.consecutive_auth_failures,
                status_code,
            }
        } else {
            metrics::gauge!("nano_auth_circuit_open", "integration" => label).set(0.0);
            let remaining = self
                .config
                .failure_threshold
                .saturating_sub(entry.consecutive_auth_failures);
            AuthFailureOutcome::Recorded {
                consecutive_failures: entry.consecutive_auth_failures,
                remaining_before_open: remaining,
            }
        }
    }

    /// Release any in-flight half-open probe flag after a non-auth failure (e.g. timeout/5xx)
    /// without resetting an open circuit or incrementing consecutive auth failures.
    pub fn record_non_auth_error(&self, integration: &str, now: DateTime<Utc>) {
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = map.get_mut(integration) {
            entry.half_open_probe_started_at = None;
            entry.last_activity_at = now;
        }
    }

    /// Record a successful authenticated call, closing any open circuit and
    /// clearing the failure streak. Returns `true` if the circuit was open.
    pub fn record_success(
        &self,
        integration: &str,
        now: DateTime<Utc>,
        credential_fingerprint: Option<&str>,
    ) -> bool {
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = map.get_mut(integration) else {
            return false;
        };
        let was_open = entry.reset(now, credential_fingerprint);
        let needs_pg_resolve = was_open || entry.pending_pg_resolution;
        entry.pending_pg_resolution = false;
        let label = sanitize_metric_label(integration);
        metrics::gauge!("nano_auth_circuit_open", "integration" => label).set(0.0);
        if was_open {
            info!(
                integration = %integration,
                "Auth circuit breaker CLOSED after successful authenticated call"
            );
        }
        needs_pg_resolve
    }

    /// Explicitly reset an integration's circuit after an operator rotates/updates
    /// its credential. Returns `true` if the circuit had been open.
    pub fn reset_on_credential_update(&self, integration: &str, now: DateTime<Utc>) -> bool {
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = map.get_mut(integration) else {
            return false;
        };
        let was_open = entry.reset(now, None);
        entry.credential_fingerprint = None;
        let label = sanitize_metric_label(integration);
        metrics::gauge!("nano_auth_circuit_open", "integration" => label).set(0.0);
        if was_open {
            info!(
                integration = %integration,
                "Auth circuit breaker manually reset after credential update"
            );
        }
        was_open
    }

    /// Explicitly reset every tracked integration whose key starts with `prefix`
    /// (for example `soar:<conn_id>:` or `ai_provider:<provider>:`) after an
    /// operator rotates credentials or runs an explicit test connection.
    /// Returns the integration keys that transitioned from open -> closed.
    pub fn reset_prefix_on_credential_update(
        &self,
        prefix: &str,
        now: DateTime<Utc>,
    ) -> Vec<String> {
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut closed = Vec::new();
        for (integration, entry) in map.iter_mut() {
            if integration == prefix || integration.starts_with(prefix) {
                let was_open = entry.reset(now, None);
                entry.credential_fingerprint = None;
                let label = sanitize_metric_label(integration);
                metrics::gauge!("nano_auth_circuit_open", "integration" => label).set(0.0);
                if was_open {
                    info!(
                        integration = %integration,
                        "Auth circuit breaker manually reset after credential update"
                    );
                    closed.push(integration.clone());
                }
            }
        }
        closed
    }

    /// Return a snapshot for a single tracked integration, if present.
    pub fn snapshot_for(&self, integration: &str) -> Option<AuthCircuitSnapshot> {
        let map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(integration).map(|e| AuthCircuitSnapshot {
            integration: integration.to_string(),
            display_name: e.display_name.clone(),
            is_open: e.is_open(),
            consecutive_auth_failures: e.consecutive_auth_failures,
            opened_at: e.opened_at,
            last_failure_at: e.last_failure_at,
            last_status_code: e.last_status_code,
            last_error_summary: e.last_error_summary.clone(),
            suppressed_calls: e.suppressed_calls,
        })
    }

    /// Return whether `integration` currently has an open circuit.
    pub fn is_open(&self, integration: &str) -> bool {
        let map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(integration).is_some_and(CircuitEntry::is_open)
    }

    /// Snapshot all tracked circuit states and refresh Prometheus gauges.
    pub fn snapshot(&self) -> Vec<AuthCircuitSnapshot> {
        let map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.iter()
            .map(|(integration, e)| {
                let label = sanitize_metric_label(integration);
                metrics::gauge!("nano_auth_circuit_open", "integration" => label)
                    .set(if e.is_open() { 1.0 } else { 0.0 });
                AuthCircuitSnapshot {
                    integration: integration.clone(),
                    display_name: e.display_name.clone(),
                    is_open: e.is_open(),
                    consecutive_auth_failures: e.consecutive_auth_failures,
                    opened_at: e.opened_at,
                    last_failure_at: e.last_failure_at,
                    last_status_code: e.last_status_code,
                    last_error_summary: e.last_error_summary.clone(),
                    suppressed_calls: e.suppressed_calls,
                }
            })
            .collect()
    }

    /// Prune circuit entries matching `prefix` that are no longer in `live_keys`
    /// (e.g. a deleted or disabled webhook, collector, custom enrichment, or AI
    /// provider). Clears `nano_auth_circuit_open` to `0.0` before removal so
    /// deleted resources do not alert forever until restart.
    pub fn remove_stale_with_prefix(
        &self,
        prefix: &str,
        live_keys: &std::collections::BTreeSet<String>,
    ) -> usize {
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let stale: Vec<String> = map
            .keys()
            .filter(|k| k.starts_with(prefix) && !live_keys.contains(*k))
            .cloned()
            .collect();
        for key in &stale {
            let label = sanitize_metric_label(key);
            metrics::gauge!("nano_auth_circuit_open", "integration" => label).set(0.0);
            map.remove(key);
        }
        stale.len()
    }
}

/// Dedicated single-integration auth circuit breaker (ergonomic wrapper around
/// [`AuthCircuitRegistry`] for single-source workers such as cloud-pull drivers).
pub struct AuthCircuitBreaker {
    integration: String,
    display_name: String,
    registry: AuthCircuitRegistry,
}

impl AuthCircuitBreaker {
    pub fn new(
        integration: impl Into<String>,
        display_name: impl Into<String>,
        config: AuthCircuitConfig,
    ) -> Self {
        Self {
            integration: integration.into(),
            display_name: display_name.into(),
            registry: AuthCircuitRegistry::new(config),
        }
    }

    pub fn allow_request(
        &self,
        now: DateTime<Utc>,
        credential_fingerprint: Option<&str>,
    ) -> AuthCircuitDecision {
        self.registry
            .allow_request(&self.integration, now, credential_fingerprint)
    }

    pub fn record_auth_failure(
        &self,
        status_code: u16,
        reason: &str,
        now: DateTime<Utc>,
        credential_fingerprint: Option<&str>,
    ) -> AuthFailureOutcome {
        self.registry.record_auth_failure(
            &self.integration,
            &self.display_name,
            status_code,
            reason,
            now,
            credential_fingerprint,
        )
    }

    pub fn record_non_auth_error(&self, now: DateTime<Utc>) {
        self.registry.record_non_auth_error(&self.integration, now);
    }

    pub fn record_success(
        &self,
        now: DateTime<Utc>,
        credential_fingerprint: Option<&str>,
    ) -> bool {
        self.registry
            .record_success(&self.integration, now, credential_fingerprint)
    }

    pub fn reset_on_credential_update(&self, now: DateTime<Utc>) -> bool {
        self.registry
            .reset_on_credential_update(&self.integration, now)
    }

    pub fn is_open(&self) -> bool {
        self.registry.is_open(&self.integration)
    }

    pub fn cooldown(&self) -> Duration {
        self.registry.config().cooldown
    }
}

/// Process-wide shared [`AuthCircuitRegistry`] used by schedulers, webhooks,
/// SOAR actions, AI provider clients, and synced periodically to system health.
pub fn global_auth_circuit_registry() -> &'static AuthCircuitRegistry {
    static REGISTRY: OnceLock<AuthCircuitRegistry> = OnceLock::new();
    REGISTRY.get_or_init(AuthCircuitRegistry::default)
}

fn global_health_pool_cell() -> &'static std::sync::RwLock<Option<sqlx::PgPool>> {
    static POOL: OnceLock<std::sync::RwLock<Option<sqlx::PgPool>>> = OnceLock::new();
    POOL.get_or_init(|| std::sync::RwLock::new(None))
}

/// Register the process's PostgreSQL pool so components that do not hold a
/// `PgPool` directly (such as `AiGatewayClient`) can still publish and resolve
/// `credential:auth_circuit:*` health events durably across processes.
pub fn install_global_health_pool(pool: sqlx::PgPool) {
    if let Ok(mut guard) = global_health_pool_cell().write() {
        *guard = Some(pool);
    }
}

/// Return the process's registered PostgreSQL health pool, if installed.
pub fn global_health_pool() -> Option<sqlx::PgPool> {
    global_health_pool_cell()
        .read()
        .ok()
        .and_then(|guard| guard.clone())
}

/// Stable `system_health_events.dedup_key` for an integration's auth circuit breaker.
pub fn auth_circuit_dedup_key(integration: &str) -> String {
    format!(
        "credential:auth_circuit:{}",
        sanitize_metric_label(integration)
    )
}

fn pg_clean_resolve_cache() -> &'static Mutex<BTreeMap<String, std::time::Instant>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, std::time::Instant>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

const PG_CLEAN_RECONCILE_TTL: Duration = Duration::from_secs(300);

/// Publish a deduplicated `Critical` health event to PostgreSQL immediately
/// when an auth circuit transitions closed -> open (`just_opened == true`), so
/// alerts survive across separate OS processes (`nanosiem-api`, `nanosiem-jobs`,
/// `nano-connector-runner`).
pub async fn publish_auth_circuit_if_opened(
    pool: &sqlx::PgPool,
    registry: &AuthCircuitRegistry,
    integration: &str,
    outcome: &AuthFailureOutcome,
    source: &str,
) {
    if !matches!(
        outcome,
        AuthFailureOutcome::CircuitOpened {
            just_opened: true,
            ..
        }
    ) {
        return;
    }
    if let Ok(mut cache) = pg_clean_resolve_cache().lock() {
        cache.remove(integration);
    }
    let Some(snap) = registry.snapshot_for(integration) else {
        return;
    };
    let Some(event) = snap.to_health_event(source) else {
        return;
    };
    let repo = super::repository::SystemHealthRepository::new(pool.clone());
    if let Err(err) = repo.publish(&event).await {
        tracing::debug!(
            integration = %integration,
            error = %err,
            "Best-effort PG publish for opened auth circuit failed"
        );
    }
}

/// Resolve an integration's `credential:auth_circuit:*` event in PostgreSQL
/// when a successful call or credential rotation transitions `was_open == true`,
/// or periodically (every 5m / on first success after process restart) so an
/// alert opened by a different replica or prior process lifetime self-heals on
/// recovery without spamming PostgreSQL on every healthy call.
pub async fn resolve_auth_circuit_if_closed(
    pool: &sqlx::PgPool,
    integration: &str,
    was_open: bool,
) {
    if !was_open {
        let now = std::time::Instant::now();
        let should_probe_pg = match pg_clean_resolve_cache().lock() {
            Ok(mut cache) => {
                if cache
                    .get(integration)
                    .is_some_and(|seen| now.duration_since(*seen) < PG_CLEAN_RECONCILE_TTL)
                {
                    false
                } else {
                    if cache.len() >= MAX_AUTH_CIRCUIT_ENTRIES {
                        cache.retain(|_, seen| now.duration_since(*seen) < PG_CLEAN_RECONCILE_TTL);
                        if cache.len() >= MAX_AUTH_CIRCUIT_ENTRIES {
                            cache.clear();
                        }
                    }
                    cache.insert(integration.to_string(), now);
                    true
                }
            }
            Err(_) => false,
        };
        if !should_probe_pg {
            return;
        }
    }
    let repo = super::repository::SystemHealthRepository::new(pool.clone());
    let key = auth_circuit_dedup_key(integration);
    match repo.resolve_by_dedup_key(&key).await {
        Ok(_) => {
            if let Ok(mut cache) = pg_clean_resolve_cache().lock() {
                cache.insert(integration.to_string(), std::time::Instant::now());
            }
        }
        Err(err) => {
            if let Ok(mut cache) = pg_clean_resolve_cache().lock() {
                cache.remove(integration);
            }
            tracing::debug!(
                integration = %integration,
                error = %err,
                "Best-effort PG resolve for closed auth circuit failed"
            );
        }
    }
}

/// Resolve multiple closed auth circuit keys in PostgreSQL.
pub async fn resolve_auth_circuits(pool: &sqlx::PgPool, integrations: &[String]) {
    if integrations.is_empty() {
        return;
    }
    let repo = super::repository::SystemHealthRepository::new(pool.clone());
    for integration in integrations {
        let key = auth_circuit_dedup_key(integration);
        if let Err(err) = repo.resolve_by_dedup_key(&key).await {
            tracing::debug!(
                integration = %integration,
                error = %err,
                "Best-effort PG resolve for reset auth circuit failed"
            );
        }
    }
}

/// Build and validate the PostgreSQL `dedup_key` prefix for
/// [`resolve_auth_circuit_prefix`].
///
/// Enforces the repository's colon-boundary invariant (`validate_resolve_prefix`),
/// requiring `integration_prefix` to end with `:` (e.g. `"ai_provider:openai:"`,
/// `"soar:<uuid>:"`, `"cloud_pull:<uuid>:"`) so bulk resolution can never bleed
/// across sibling integrations.
pub fn validate_auth_circuit_resolve_prefix(
    integration_prefix: &str,
) -> Result<String, super::SystemHealthError> {
    let dedup_prefix = auth_circuit_dedup_key(integration_prefix);
    super::repository::validate_resolve_prefix(&dedup_prefix)?;
    Ok(dedup_prefix)
}

/// Resolve every active PG `credential:auth_circuit:<integration_prefix>*` alert
/// (e.g. `soar:<connection_id>:`, `ai_provider:<provider>:`, `cloud_pull:<id>:`)
/// after a passing operator connection test or source removal, including alerts
/// opened by another replica or prior process lifetime.
pub async fn resolve_auth_circuit_prefix(pool: &sqlx::PgPool, integration_prefix: &str) {
    let dedup_prefix = match validate_auth_circuit_resolve_prefix(integration_prefix) {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!(
                integration_prefix = %integration_prefix,
                error = %err,
                "Refusing invalid auth circuit resolve prefix (must end with ':')"
            );
            return;
        }
    };
    let repo = super::repository::SystemHealthRepository::new(pool.clone());
    if let Err(err) = repo.resolve_by_dedup_key_prefix(&dedup_prefix).await {
        tracing::debug!(
            integration_prefix = %integration_prefix,
            error = %err,
            "Best-effort PG prefix resolve for auth circuits failed"
        );
    }
}

// =============================================================================
// Credential Expiry Headroom Tracker
// =============================================================================

/// Configurable expiry warning/alert headroom windows before `expires_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialExpiryConfig {
    /// Emit warning (`Medium`) when remaining lifetime <= `warn_headroom_secs` (default 7d).
    pub warn_headroom_secs: i64,
    /// Emit urgent alert (`High`) when remaining lifetime <= `alert_headroom_secs` (default 24h).
    pub alert_headroom_secs: i64,
    /// Suppress pre-expiry `Warn`/`Alert` for intentionally short-lived credentials whose
    /// total lifetime (`expires_at - created_at`) is shorter than this window (default 48h).
    pub short_lived_suppress_secs: i64,
    /// Stop emitting permanent `Critical` alerts once a credential has been expired for
    /// longer than this grace window (default 30d).
    pub post_expiry_grace_secs: i64,
}

impl Default for CredentialExpiryConfig {
    fn default() -> Self {
        Self {
            warn_headroom_secs: DEFAULT_CREDENTIAL_WARN_DAYS * 86_400,
            alert_headroom_secs: DEFAULT_CREDENTIAL_ALERT_HOURS * 3600,
            short_lived_suppress_secs: DEFAULT_CREDENTIAL_SHORT_LIVED_SUPPRESS_HOURS * 3600,
            post_expiry_grace_secs: DEFAULT_CREDENTIAL_POST_EXPIRY_GRACE_DAYS * 86_400,
        }
    }
}

impl CredentialExpiryConfig {
    /// Load overrides from `NANO_CREDENTIAL_EXPIRY_WARN_DAYS`,
    /// `NANO_CREDENTIAL_EXPIRY_ALERT_HOURS`,
    /// `NANO_CREDENTIAL_SHORT_LIVED_SUPPRESS_HOURS`, and
    /// `NANO_CREDENTIAL_POST_EXPIRY_GRACE_DAYS`.
    pub fn from_env() -> Self {
        let warn_days = std::env::var("NANO_CREDENTIAL_EXPIRY_WARN_DAYS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .map(|v| v.clamp(1, 365))
            .unwrap_or(DEFAULT_CREDENTIAL_WARN_DAYS);
        let alert_hours = std::env::var("NANO_CREDENTIAL_EXPIRY_ALERT_HOURS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .map(|v| v.clamp(1, 24 * 365))
            .unwrap_or(DEFAULT_CREDENTIAL_ALERT_HOURS);
        let short_lived_hours = std::env::var("NANO_CREDENTIAL_SHORT_LIVED_SUPPRESS_HOURS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .map(|v| v.clamp(0, 24 * 30))
            .unwrap_or(DEFAULT_CREDENTIAL_SHORT_LIVED_SUPPRESS_HOURS);
        let post_expiry_days = std::env::var("NANO_CREDENTIAL_POST_EXPIRY_GRACE_DAYS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .map(|v| v.clamp(1, 3650))
            .unwrap_or(DEFAULT_CREDENTIAL_POST_EXPIRY_GRACE_DAYS);
        let alert_secs = alert_hours * 3600;
        let warn_secs = (warn_days * 86_400).max(alert_secs);
        Self {
            warn_headroom_secs: warn_secs,
            alert_headroom_secs: alert_secs,
            short_lived_suppress_secs: short_lived_hours * 3600,
            post_expiry_grace_secs: post_expiry_days * 86_400,
        }
    }
}

/// Expiry headroom state of one credential (never holds secret material).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CredentialExpiryStatus {
    NoExpiry,
    Healthy { remaining_secs: i64 },
    /// Remaining lifetime <= 7d (configurable) and > 24h.
    Warn { remaining_secs: i64 },
    /// Remaining lifetime <= 24h (configurable) and > 0.
    Alert { remaining_secs: i64 },
    /// `expires_at <= now` within the active post-expiry alert grace window.
    Expired { expired_for_secs: i64 },
    /// Expired longer than `post_expiry_grace_secs` (default 30d); suppressed from permanent paging.
    StaleExpired { expired_for_secs: i64 },
}

/// Metadata descriptor of a credential checked for expiry headroom.
#[derive(Debug, Clone)]
pub struct CredentialExpiryTarget {
    pub kind: String,
    pub id: String,
    pub display_name: String,
    pub provider: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Evaluation result for one credential's expiry headroom.
#[derive(Debug, Clone)]
pub struct CredentialExpiryEvaluation {
    pub kind: String,
    pub id: String,
    pub display_name: String,
    pub provider: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub status: CredentialExpiryStatus,
    pub severity: Option<HealthSeverity>,
}

impl CredentialExpiryEvaluation {
    pub fn dedup_key(&self) -> String {
        format!(
            "credential:expiry:{}:{}",
            sanitize_metric_label(&self.kind),
            sanitize_metric_label(&self.id)
        )
    }

    pub fn requires_alert(&self) -> bool {
        self.severity.is_some()
    }

    pub fn to_health_event(&self, source: &str) -> Option<PublishHealthEvent> {
        let severity = self.severity?;
        let expires_str = self
            .expires_at
            .map(|t| t.to_rfc3339())
            .unwrap_or_else(|| "unknown".to_string());
        let (title, summary) = match self.status {
            CredentialExpiryStatus::Expired { expired_for_secs } => (
                format!("Credential expired: {}", self.display_name),
                format!(
                    "{} credential '{}' expired {} ago (at {}). Dependent integrations or jobs may now fail with 401/403.",
                    self.kind,
                    self.display_name,
                    format_remaining(expired_for_secs),
                    expires_str
                ),
            ),
            CredentialExpiryStatus::Alert { remaining_secs } => (
                format!("Credential expires within 24h: {}", self.display_name),
                format!(
                    "{} credential '{}' expires in {} (at {}). Rotate immediately to prevent outage.",
                    self.kind,
                    self.display_name,
                    format_remaining(remaining_secs),
                    expires_str
                ),
            ),
            CredentialExpiryStatus::Warn { remaining_secs } => (
                format!("Credential expiring soon: {}", self.display_name),
                format!(
                    "{} credential '{}' expires in {} (at {}). Schedule rotation before expiry.",
                    self.kind,
                    self.display_name,
                    format_remaining(remaining_secs),
                    expires_str
                ),
            ),
            CredentialExpiryStatus::NoExpiry
            | CredentialExpiryStatus::Healthy { .. }
            | CredentialExpiryStatus::StaleExpired { .. } => {
                return None;
            }
        };

        let mut event = PublishHealthEvent::new(
            self.dedup_key(),
            HealthCategory::Credential,
            severity,
            title,
            summary,
            "credential",
            source,
        );
        event.resource_id = Some(self.id.clone());
        event.resource_name = Some(self.display_name.clone());
        event.diagnostic_context = serde_json::json!({
            "credential_kind": self.kind,
            "credential_id": self.id,
            "provider": self.provider,
            "expires_at": self.expires_at,
            "status": self.status,
        });
        event.remediation = Some(
            "Rotate this credential in nano Settings -> Credentials (or API Keys / AI Providers) and update its expiry deadline."
                .to_string(),
        );
        Some(event)
    }
}

/// Evaluate a credential's expiry headroom against `config` at `now` and emit
/// `nano_credential_expiry_remaining_seconds{kind=...,credential=...}`.
pub fn evaluate_credential_expiry(
    target: &CredentialExpiryTarget,
    config: &CredentialExpiryConfig,
    now: DateTime<Utc>,
) -> CredentialExpiryEvaluation {
    let (status, severity) = match target.expires_at {
        None => (CredentialExpiryStatus::NoExpiry, None),
        Some(expires_at) => {
            let remaining_secs = expires_at.signed_duration_since(now).num_seconds();
            let kind_label = sanitize_metric_label(&target.kind);
            let cred_label = sanitize_metric_label(&target.id);
            metrics::gauge!(
                "nano_credential_expiry_remaining_seconds",
                "kind" => kind_label,
                "credential" => cred_label
            )
            .set(remaining_secs.max(0) as f64);

            if remaining_secs <= 0 {
                let expired_for_secs = remaining_secs.unsigned_abs() as i64;
                if expired_for_secs > config.post_expiry_grace_secs {
                    (CredentialExpiryStatus::StaleExpired { expired_for_secs }, None)
                } else {
                    (
                        CredentialExpiryStatus::Expired { expired_for_secs },
                        Some(HealthSeverity::Critical),
                    )
                }
            } else {
                let short_lived = target.created_at.is_some_and(|created| {
                    let total_lifetime = expires_at.signed_duration_since(created).num_seconds();
                    total_lifetime > 0 && total_lifetime < config.short_lived_suppress_secs
                });
                if short_lived {
                    (CredentialExpiryStatus::Healthy { remaining_secs }, None)
                } else if remaining_secs <= config.alert_headroom_secs {
                    (
                        CredentialExpiryStatus::Alert { remaining_secs },
                        Some(HealthSeverity::High),
                    )
                } else if remaining_secs <= config.warn_headroom_secs {
                    (
                        CredentialExpiryStatus::Warn { remaining_secs },
                        Some(HealthSeverity::Medium),
                    )
                } else {
                    (CredentialExpiryStatus::Healthy { remaining_secs }, None)
                }
            }
        }
    };

    CredentialExpiryEvaluation {
        kind: target.kind.clone(),
        id: target.id.clone(),
        display_name: target.display_name.clone(),
        provider: target.provider.clone(),
        expires_at: target.expires_at,
        status,
        severity,
    }
}

fn format_remaining(secs: i64) -> String {
    let s = secs.max(0);
    if s >= 86_400 {
        let days = s / 86_400;
        let hours = (s % 86_400) / 3600;
        if hours > 0 {
            format!("{days}d {hours}h")
        } else {
            format!("{days}d")
        }
    } else if s >= 3600 {
        let hours = s / 3600;
        let mins = (s % 3600) / 60;
        if mins > 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{hours}h")
        }
    } else if s >= 60 {
        format!("{}m", s / 60)
    } else {
        format!("{s}s")
    }
}

// =============================================================================
// Bounded Poison-Pill / Dead-Letter Cap Tracker
// =============================================================================

/// Verdict returned by [`PoisonPillTracker::record_failure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoisonVerdict {
    /// Item still has retry budget remaining.
    Retry { attempts: u32, max_attempts: u32 },
    /// Item hit the dead-letter cap and MUST be quarantined/discarded cleanly
    /// rather than retried indefinitely.
    DeadLetter { attempts: u32, max_attempts: u32 },
}

#[derive(Debug, Clone)]
struct PoisonEntry {
    attempts: u32,
    last_seen: DateTime<Utc>,
}

/// Bounded in-memory poison-pill tracker for pollers/queues whose upstream
/// broker does not guarantee a redrive/dead-letter queue (e.g. SQS/S3/PubSub).
pub struct PoisonPillTracker {
    queue_name: String,
    max_attempts: u32,
    max_entries: usize,
    ttl_secs: i64,
    entries: Mutex<BTreeMap<String, PoisonEntry>>,
}

impl PoisonPillTracker {
    pub fn new(queue_name: impl Into<String>, max_attempts: u32) -> Self {
        Self::with_bounds(
            queue_name,
            max_attempts,
            MAX_POISON_TRACKER_ENTRIES,
            24 * 3600,
        )
    }

    pub fn with_bounds(
        queue_name: impl Into<String>,
        max_attempts: u32,
        max_entries: usize,
        ttl_secs: i64,
    ) -> Self {
        Self {
            queue_name: queue_name.into(),
            max_attempts: max_attempts.max(1),
            max_entries: max_entries.max(16),
            ttl_secs: ttl_secs.max(60),
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// Record a deterministic failure for `item_key` at `now`.
    ///
    /// When `attempts >= max_attempts`, removes the key from active tracking,
    /// increments `nano_poison_batch_dead_letter_total{queue=...}`, and returns
    /// [`PoisonVerdict::DeadLetter`].
    pub fn record_failure(&self, item_key: &str, now: DateTime<Utc>) -> PoisonVerdict {
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cutoff = now - chrono::Duration::seconds(self.ttl_secs);
        map.retain(|_, v| v.last_seen >= cutoff);

        if !map.contains_key(item_key) && map.len() >= self.max_entries {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, v)| v.last_seen)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }

        let entry = map.entry(item_key.to_string()).or_insert(PoisonEntry {
            attempts: 0,
            last_seen: now,
        });
        entry.attempts = entry.attempts.saturating_add(1);
        entry.last_seen = now;
        let attempts = entry.attempts;

        if attempts >= self.max_attempts {
            map.remove(item_key);
            let label = sanitize_metric_label(&self.queue_name);
            metrics::counter!("nano_poison_batch_dead_letter_total", "queue" => label)
                .increment(1);
            PoisonVerdict::DeadLetter {
                attempts,
                max_attempts: self.max_attempts,
            }
        } else {
            PoisonVerdict::Retry {
                attempts,
                max_attempts: self.max_attempts,
            }
        }
    }

    /// Clear failure tracking for `item_key` after successful processing.
    pub fn record_success(&self, item_key: &str) {
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.remove(item_key);
    }

    pub fn tracked_len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    #[test]
    fn auth_circuit_opens_after_five_consecutive_401_403_and_auto_resets_on_update_or_success() {
        let registry = AuthCircuitRegistry::new(AuthCircuitConfig {
            failure_threshold: 5,
            cooldown: Duration::from_secs(900),
            max_entries: 64,
        });
        let t0 = Utc::now();
        let fp_v1 = Some("cred-v1");

        // Failures 1..=4 keep the circuit closed.
        for i in 1..=4 {
            assert_eq!(
                registry.allow_request("ai_provider:openai", t0, fp_v1),
                AuthCircuitDecision::Allow
            );
            let status = if i % 2 == 0 { 403 } else { 401 };
            let out = registry.record_auth_failure(
                "ai_provider:openai",
                "OpenAI",
                status,
                "invalid token",
                t0 + ChronoDuration::seconds(i as i64),
                fp_v1,
            );
            assert_eq!(
                out,
                AuthFailureOutcome::Recorded {
                    consecutive_failures: i,
                    remaining_before_open: 5 - i,
                }
            );
            assert!(!registry.is_open("ai_provider:openai"));
        }

        // 5th consecutive 401/403 opens the circuit!
        let opened = registry.record_auth_failure(
            "ai_provider:openai",
            "OpenAI",
            401,
            "expired oauth token",
            t0 + ChronoDuration::seconds(5),
            fp_v1,
        );
        assert_eq!(
            opened,
            AuthFailureOutcome::CircuitOpened {
                just_opened: true,
                consecutive_failures: 5,
                status_code: 401,
            }
        );
        assert!(registry.is_open("ai_provider:openai"));

        // Requests during cooldown are blocked (stopping retry storms).
        let blocked = registry.allow_request(
            "ai_provider:openai",
            t0 + ChronoDuration::seconds(60),
            fp_v1,
        );
        assert!(matches!(
            blocked,
            AuthCircuitDecision::Blocked {
                consecutive_failures: 5,
                last_status_code: Some(401),
                ..
            }
        ));

        // Credential fingerprint change auto-resets the circuit immediately!
        let after_rotate = registry.allow_request(
            "ai_provider:openai",
            t0 + ChronoDuration::seconds(65),
            Some("cred-v2"),
        );
        assert_eq!(after_rotate, AuthCircuitDecision::Allow);
        assert!(!registry.is_open("ai_provider:openai"));

        // Re-trip to test cooldown half-open probe + auto-reset on success.
        for i in 0..5 {
            registry.record_auth_failure(
                "ai_provider:openai",
                "OpenAI",
                403,
                "forbidden",
                t0 + ChronoDuration::seconds(100 + i),
                Some("cred-v2"),
            );
        }
        assert!(registry.is_open("ai_provider:openai"));

        // After cooldown, exactly one caller gets AllowHalfOpenProbe; concurrent callers stay blocked.
        let t_probe = t0 + ChronoDuration::seconds(105 + 900);
        assert_eq!(
            registry.allow_request("ai_provider:openai", t_probe, Some("cred-v2")),
            AuthCircuitDecision::AllowHalfOpenProbe
        );
        assert!(matches!(
            registry.allow_request("ai_provider:openai", t_probe, Some("cred-v2")),
            AuthCircuitDecision::Blocked { .. }
        ));

        // Probe succeeds -> circuit closes automatically.
        assert!(registry.record_success("ai_provider:openai", t_probe, Some("cred-v2")));
        assert!(!registry.is_open("ai_provider:openai"));
        assert_eq!(
            registry.allow_request("ai_provider:openai", t_probe, Some("cred-v2")),
            AuthCircuitDecision::Allow
        );
    }

    #[test]
    fn non_auth_errors_never_trip_circuit_and_release_half_open_probe() {
        let registry = AuthCircuitRegistry::new(AuthCircuitConfig {
            failure_threshold: 2,
            cooldown: Duration::from_secs(60),
            max_entries: 16,
        });
        let t0 = Utc::now();
        for _ in 0..10 {
            let out = registry.record_auth_failure("webhook:1", "PagerDuty", 503, "unavailable", t0, None);
            assert_eq!(out, AuthFailureOutcome::IgnoredNonAuth);
        }
        assert!(!registry.is_open("webhook:1"));

        // Trip with 2x 401, enter half-open, hit transient 503 -> probe lock released cleanly.
        registry.record_auth_failure("webhook:1", "PagerDuty", 401, "unauth", t0, None);
        registry.record_auth_failure("webhook:1", "PagerDuty", 401, "unauth", t0, None);
        let t_probe = t0 + ChronoDuration::seconds(61);
        assert_eq!(
            registry.allow_request("webhook:1", t_probe, None),
            AuthCircuitDecision::AllowHalfOpenProbe
        );
        registry.record_non_auth_error("webhook:1", t_probe);
        assert_eq!(
            registry.allow_request("webhook:1", t_probe, None),
            AuthCircuitDecision::AllowHalfOpenProbe
        );
    }

    #[test]
    fn credential_expiry_warns_at_7d_alerts_at_24h_and_critical_when_expired() {
        let cfg = CredentialExpiryConfig::default();
        let now = Utc::now();

        let make = |expires_at| CredentialExpiryTarget {
            kind: "cloud_credential".to_string(),
            id: "cred-123".to_string(),
            display_name: "AWS Prod".to_string(),
            provider: Some("aws".to_string()),
            created_at: Some(now - ChronoDuration::days(60)),
            expires_at,
        };

        // >7d -> Healthy (no alert)
        let ok = evaluate_credential_expiry(&make(Some(now + ChronoDuration::days(10))), &cfg, now);
        assert!(matches!(ok.status, CredentialExpiryStatus::Healthy { .. }));
        assert_eq!(ok.severity, None);

        // 5d -> Warn (Medium)
        let warn_eval =
            evaluate_credential_expiry(&make(Some(now + ChronoDuration::days(5))), &cfg, now);
        assert!(matches!(warn_eval.status, CredentialExpiryStatus::Warn { .. }));
        assert_eq!(warn_eval.severity, Some(HealthSeverity::Medium));
        let warn_evt = warn_eval.to_health_event("freshness_monitor").unwrap();
        assert_eq!(warn_evt.category, HealthCategory::Credential);
        assert_eq!(warn_evt.dedup_key, "credential:expiry:cloud_credential:cred-123");

        // 12h -> Alert (High)
        let alert_eval =
            evaluate_credential_expiry(&make(Some(now + ChronoDuration::hours(12))), &cfg, now);
        assert!(matches!(alert_eval.status, CredentialExpiryStatus::Alert { .. }));
        assert_eq!(alert_eval.severity, Some(HealthSeverity::High));

        // Expired -> Critical
        let exp_eval =
            evaluate_credential_expiry(&make(Some(now - ChronoDuration::hours(2))), &cfg, now);
        assert!(matches!(exp_eval.status, CredentialExpiryStatus::Expired { .. }));
        assert_eq!(exp_eval.severity, Some(HealthSeverity::Critical));
    }

    #[test]
    fn poison_pill_tracker_quarantines_cleanly_at_cap_and_bounds_memory() {
        let tracker = PoisonPillTracker::with_bounds("aws_s3", 5, 16, 3600);
        let now = Utc::now();

        for i in 1..=4 {
            assert_eq!(
                tracker.record_failure("msg-poison-1", now),
                PoisonVerdict::Retry {
                    attempts: i,
                    max_attempts: 5
                }
            );
        }
        assert_eq!(
            tracker.record_failure("msg-poison-1", now),
            PoisonVerdict::DeadLetter {
                attempts: 5,
                max_attempts: 5
            }
        );
        // Key removed once dead-lettered.
        assert_eq!(tracker.tracked_len(), 0);

        // Bounded capacity prevents memory growth.
        for i in 0..40 {
            let _ = tracker.record_failure(&format!("msg-{i}"), now + ChronoDuration::seconds(i));
        }
        assert!(tracker.tracked_len() <= 16);
    }

    #[test]
    fn extract_auth_status_avoids_false_positives_on_uuids_and_ports() {
        assert_eq!(extract_auth_status_from_error("HTTP 401 Unauthorized"), Some(401));
        assert_eq!(extract_auth_status_from_error("vendor returned status=403 forbidden"), Some(403));
        assert_eq!(extract_auth_status_from_error("AuthenticationFailed: bad key"), Some(401));
        assert_eq!(extract_auth_status_from_error("vendor error code 401: invalid token"), Some(401));
        assert_eq!(
            extract_auth_status_from_error("vendor error code 4012: bad page token"),
            None
        );
        assert_eq!(
            extract_auth_status_from_error("vendor status 4030 rate limit"),
            None
        );
        assert_eq!(
            extract_auth_status_from_error("http 40100 bad request"),
            None
        );
        assert_eq!(
            extract_auth_status_from_error("connection timeout on port 40123 for id 40301"),
            None
        );
    }

    #[test]
    fn short_lived_and_stale_expired_credentials_do_not_page_noisily() {
        let cfg = CredentialExpiryConfig::default();
        let now = Utc::now();

        // Intentionally short-lived 12h ephemeral API key: expires in 6h -> suppressed (Healthy).
        let ephemeral = evaluate_credential_expiry(
            &CredentialExpiryTarget {
                kind: "api_key".to_string(),
                id: "ephemeral-1".to_string(),
                display_name: "CI Short-Lived Key".to_string(),
                provider: None,
                created_at: Some(now - ChronoDuration::hours(6)),
                expires_at: Some(now + ChronoDuration::hours(6)),
            },
            &cfg,
            now,
        );
        assert!(matches!(ephemeral.status, CredentialExpiryStatus::Healthy { .. }));
        assert!(ephemeral.severity.is_none());

        // Ancient key expired 45 days ago -> StaleExpired (no permanent Critical page).
        let ancient = evaluate_credential_expiry(
            &CredentialExpiryTarget {
                kind: "api_key".to_string(),
                id: "old-key-1".to_string(),
                display_name: "Old Unused Key".to_string(),
                provider: None,
                created_at: Some(now - ChronoDuration::days(120)),
                expires_at: Some(now - ChronoDuration::days(45)),
            },
            &cfg,
            now,
        );
        assert!(matches!(ancient.status, CredentialExpiryStatus::StaleExpired { .. }));
        assert!(ancient.severity.is_none());
        assert!(ancient.to_health_event("freshness_monitor").is_none());
    }

    #[test]
    fn half_open_probe_lease_self_heals_if_probe_task_is_cancelled() {
        let reg = AuthCircuitRegistry::new(AuthCircuitConfig {
            failure_threshold: 2,
            cooldown: Duration::from_secs(60),
            max_entries: 32,
        });
        let t0 = Utc::now();
        for i in 0..2 {
            reg.record_auth_failure(
                "connector:cancel-test",
                "Cancel Test",
                401,
                "expired token",
                t0 + ChronoDuration::seconds(i),
                Some("fp-1"),
            );
        }
        assert!(reg.is_open("connector:cancel-test"));

        // After cooldown, one probe is allowed.
        let t_probe = t0 + ChronoDuration::seconds(65);
        assert_eq!(
            reg.allow_request("connector:cancel-test", t_probe, Some("fp-1")),
            AuthCircuitDecision::AllowHalfOpenProbe
        );
        // Concurrent caller while probe is in flight is blocked.
        assert!(matches!(
            reg.allow_request(
                "connector:cancel-test",
                t_probe + ChronoDuration::seconds(10),
                Some("fp-1")
            ),
            AuthCircuitDecision::Blocked { .. }
        ));
        // If that probe task was aborted/cancelled and never reported back, once the
        // bounded probe lease expires (60s here), a fresh probe is automatically allowed.
        assert_eq!(
            reg.allow_request(
                "connector:cancel-test",
                t_probe + ChronoDuration::seconds(61),
                Some("fp-1")
            ),
            AuthCircuitDecision::AllowHalfOpenProbe
        );
    }

    #[test]
    fn remove_stale_with_prefix_clears_deleted_or_disabled_circuits() {
        let reg = AuthCircuitRegistry::new(AuthCircuitConfig {
            failure_threshold: 2,
            cooldown: Duration::from_secs(60),
            max_entries: 32,
        });
        let now = Utc::now();
        for key in ["webhook:deleted", "webhook:live", "ai_provider:openai"] {
            for i in 0..2 {
                reg.record_auth_failure(
                    key,
                    key,
                    401,
                    "unauthorized",
                    now + ChronoDuration::seconds(i),
                    None,
                );
            }
        }
        assert!(reg.is_open("webhook:deleted"));
        assert!(reg.is_open("webhook:live"));
        assert!(reg.is_open("ai_provider:openai"));

        let live: std::collections::BTreeSet<String> =
            ["webhook:live".to_string()].into_iter().collect();
        let removed = reg.remove_stale_with_prefix("webhook:", &live);
        assert_eq!(removed, 1);
        assert!(!reg.is_open("webhook:deleted"));
        assert!(reg.is_open("webhook:live"));
        assert!(reg.is_open("ai_provider:openai"));
    }

    #[test]
    fn validate_auth_circuit_resolve_prefix_enforces_colon_boundary_for_ai_soar_and_cloud_pull() {
        // Bare provider key without trailing ':' MUST be rejected so it cannot match sibling providers.
        assert!(
            validate_auth_circuit_resolve_prefix("ai_provider:openai").is_err(),
            "missing trailing ':' must be rejected by validate_resolve_prefix"
        );

        // AI provider child prefix passes validation and matches model-scoped keys only.
        let ai_prefix = validate_auth_circuit_resolve_prefix("ai_provider:openai:")
            .expect("colon-terminated AI prefix must validate");
        assert_eq!(ai_prefix, "credential:auth_circuit:ai_provider:openai:");
        assert!(auth_circuit_dedup_key("ai_provider:openai:model:gpt-4").starts_with(&ai_prefix));
        assert!(
            !auth_circuit_dedup_key("ai_provider:openai_azure:model:gpt-4").starts_with(&ai_prefix),
            "prefix must never bleed into sibling provider names"
        );

        // SOAR connection prefix passes validation and matches action-scoped keys.
        let conn_id = uuid::Uuid::new_v4();
        let soar_prefix = validate_auth_circuit_resolve_prefix(&format!("soar:{conn_id}:"))
            .expect("colon-terminated SOAR prefix must validate");
        assert!(auth_circuit_dedup_key(&format!("soar:{conn_id}:block_ip")).starts_with(&soar_prefix));

        // Cloud pull child prefix passes validation and matches `:hec` child key.
        let src_id = uuid::Uuid::new_v4();
        let cp_prefix = validate_auth_circuit_resolve_prefix(&format!("cloud_pull:{src_id}:"))
            .expect("colon-terminated cloud_pull prefix must validate");
        assert!(auth_circuit_dedup_key(&format!("cloud_pull:{src_id}:hec")).starts_with(&cp_prefix));
    }
}
