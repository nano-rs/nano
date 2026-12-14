// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6091 (Part B): Scheduled Detection Rule Auto-Throttle Circuit Breaker
//! and Case Storm Roll-Up Breaker.
//!
//! Mirrors SOAR's `limits.rs` misfire breaker for scheduled detection rules and
//! auto-grouped case creation without introducing any ClickHouse dependency:
//!
//! 1. [`RuleCircuitBreaker`] (and its string-keyed counterpart
//!    [`StringRuleCircuitBreaker`] used by `NanoOcsfDetectionRunner`):
//!    - Trips a single spiraling rule into `SoftPaused { until, reason,
//!      consecutive_failures, consecutive_storms }` when it hits
//!      `max_consecutive_failures` (`NANO_DETECTION_BREAKER_FAILURES`, default
//!      `5`) OR `max_consecutive_storms` (`NANO_DETECTION_BREAKER_STORMS`,
//!      default `3` consecutive cycles hitting `max_events_per_alert` /
//!      `PARTIAL` overflow).
//!    - While `SoftPaused`, ONLY that spiraling rule is skipped cleanly with a
//!      structured warning (zero impact on sibling rules).
//!    - Self-clearing cooldown (`NANO_DETECTION_BREAKER_COOLDOWN_SECS`, default
//!      `900s` = 15m): once `until` passes, the rule automatically enters a
//!      single-flight `HalfOpenProbe` and self-clears back to `Closed` on a
//!      clean run (or immediately re-trips on error/storm).
//!    - Exposes [`RuleCircuitBreaker::resume_rule`] and
//!      [`RuleCircuitBreaker::snapshot`] for admin & health visibility.
//!
//! 2. [`CaseStormBreaker`]:
//!    - Tracks brand-new cases created per `(tenant_or_global, rule_id)` in a
//!      rolling 15-minute window (`NANO_CASE_STORM_MAX_PER_RULE_15M`, default
//!      `20` new cases per rule per 15 minutes).
//!    - Once a single rule creates `20` brand-new cases within the rolling
//!      15-minute window, alerts #21..#500 do NOT create individual cases;
//!      instead they route into ONE deterministic storm roll-up case
//!      (`"[Alert Storm] {rule_name} — auto-throttled"`) and increment its
//!      rolled-up/suppressed count.
//!    - Self-clearing: once the rolling 15-minute window clears below the cap,
//!      normal per-entity case creation resumes automatically.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};
use uuid::Uuid;

#[cfg(feature = "enterprise")]
use crate::auth::source_scope_resolver::SourceScopeResolver;
#[cfg(feature = "enterprise")]
use crate::db::repository::cases::{CaseRepositoryError, GroupingReusePolicy};
#[cfg(feature = "enterprise")]
use crate::db::repository::CaseRepository;
use crate::extensions::{AlertCasePermissions, AlertGrouped, CaseGroupingHook, ExtensionError};
#[cfg(feature = "enterprise")]
use crate::models::case::{AddAlertToCase, GroupingType, NewCase, UpdateCase};
use crate::models::Alert;
use crate::system_health::{HealthCategory, HealthSeverity, PublishHealthEvent};
use crate::text_bounds::single_line;

/// Env var for consecutive execution errors/timeouts before tripping a rule breaker.
pub const ENV_BREAKER_FAILURES: &str = "NANO_DETECTION_BREAKER_FAILURES";
/// Env var for consecutive `max_events_per_alert` / `PARTIAL` overflow cycles before tripping.
pub const ENV_BREAKER_STORMS: &str = "NANO_DETECTION_BREAKER_STORMS";
/// Env var for soft-pause cooldown duration in seconds.
pub const ENV_BREAKER_COOLDOWN_SECS: &str = "NANO_DETECTION_BREAKER_COOLDOWN_SECS";

/// Default consecutive failures threshold (mirrors SOAR `DEFAULT_BREAKER_FAILURES = 5`).
pub const DEFAULT_BREAKER_MAX_CONSECUTIVE_FAILURES: u32 = 5;
/// Default consecutive storm/overflow cycles threshold.
pub const DEFAULT_BREAKER_MAX_CONSECUTIVE_STORMS: u32 = 3;
/// Default self-clearing soft-pause cooldown (15 minutes).
pub const DEFAULT_BREAKER_COOLDOWN_SECS: u64 = 900;

/// Env var for maximum brand-new cases per rule per rolling 15-minute window.
pub const ENV_CASE_STORM_MAX_PER_RULE_15M: &str = "NANO_CASE_STORM_MAX_PER_RULE_15M";
/// Optional env var for the rolling case storm window length in seconds.
pub const ENV_CASE_STORM_WINDOW_SECS: &str = "NANO_CASE_STORM_WINDOW_SECS";

/// Default max brand-new cases per rule per rolling 15-minute window.
pub const DEFAULT_CASE_STORM_MAX_PER_RULE_15M: usize = 20;
/// Default rolling window for case storm detection (15 minutes).
pub const DEFAULT_CASE_STORM_WINDOW_SECS: u64 = 900;

/// Upper bound on tracked entries in memory before pruning idle/oldest entries.
const MAX_TRACKED_BREAKER_ENTRIES: usize = 50_000;

/// Audit action names mirroring SOAR's `limits.rs` breaker conventions.
pub const AUDIT_RULE_BREAKER_TRIPPED: &str = "detection_rule_circuit_breaker_tripped";
pub const AUDIT_RULE_BREAKER_RECOVERED: &str = "detection_rule_circuit_breaker_recovered";
pub const AUDIT_RULE_BREAKER_RESUMED: &str = "detection_rule_circuit_breaker_resumed";
pub const AUDIT_CASE_STORM_TRIPPED: &str = "detection_case_storm_breaker_tripped";
pub const AUDIT_CASE_STORM_RECOVERED: &str = "detection_case_storm_breaker_recovered";

// ============================================================================
// Scheduled Detection Rule Auto-Throttle Circuit Breaker
// ============================================================================

/// Configuration for [`RuleCircuitBreaker`] / [`KeyedRuleCircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCircuitBreakerConfig {
    /// Consecutive execution errors/timeouts before soft-pausing a rule (default `5`).
    pub max_consecutive_failures: u32,
    /// Consecutive `max_events_per_alert` / `PARTIAL` overflow runs before soft-pausing (default `3`).
    pub max_consecutive_storms: u32,
    /// Self-clearing soft-pause cooldown in seconds before entering half-open probe (default `900` = 15m).
    pub cooldown_secs: u64,
}

impl Default for RuleCircuitBreakerConfig {
    fn default() -> Self {
        Self {
            max_consecutive_failures: DEFAULT_BREAKER_MAX_CONSECUTIVE_FAILURES,
            max_consecutive_storms: DEFAULT_BREAKER_MAX_CONSECUTIVE_STORMS,
            cooldown_secs: DEFAULT_BREAKER_COOLDOWN_SECS,
        }
    }
}

impl RuleCircuitBreakerConfig {
    /// Load thresholds from environment variables with canonical defaults (`5`, `3`, `900s`).
    pub fn from_env() -> Self {
        Self::parse_env(
            std::env::var(ENV_BREAKER_FAILURES).ok().as_deref(),
            std::env::var(ENV_BREAKER_STORMS).ok().as_deref(),
            std::env::var(ENV_BREAKER_COOLDOWN_SECS).ok().as_deref(),
        )
    }

    pub(crate) fn parse_env(
        failures: Option<&str>,
        storms: Option<&str>,
        cooldown_secs: Option<&str>,
    ) -> Self {
        let max_consecutive_failures = failures
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_BREAKER_MAX_CONSECUTIVE_FAILURES);
        let max_consecutive_storms = storms
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_BREAKER_MAX_CONSECUTIVE_STORMS);
        let cooldown_secs = cooldown_secs
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_BREAKER_COOLDOWN_SECS);
        Self {
            max_consecutive_failures,
            max_consecutive_storms,
            cooldown_secs,
        }
    }

    pub fn with_max_consecutive_failures(mut self, n: u32) -> Self {
        self.max_consecutive_failures = n.max(1);
        self
    }

    pub fn with_max_consecutive_storms(mut self, n: u32) -> Self {
        self.max_consecutive_storms = n.max(1);
        self
    }

    pub fn with_cooldown_secs(mut self, secs: u64) -> Self {
        self.cooldown_secs = secs.max(1);
        self
    }

    fn cooldown_duration(self) -> Duration {
        Duration::seconds(i64::try_from(self.cooldown_secs.max(1)).unwrap_or(i64::MAX))
    }
}

/// Reason a rule tripped into `SoftPaused`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerTripReason {
    ConsecutiveFailures,
    ConsecutiveStorms,
}

impl BreakerTripReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConsecutiveFailures => "consecutive_failures",
            Self::ConsecutiveStorms => "consecutive_storms",
        }
    }
}

impl std::fmt::Display for BreakerTripReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-rule circuit breaker state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RuleBreakerState {
    Closed {
        consecutive_failures: u32,
        consecutive_storms: u32,
    },
    SoftPaused {
        until: DateTime<Utc>,
        reason: BreakerTripReason,
        consecutive_failures: u32,
        consecutive_storms: u32,
    },
    HalfOpenProbe {
        reason: BreakerTripReason,
        consecutive_failures: u32,
        consecutive_storms: u32,
        probe_started_at: DateTime<Utc>,
    },
}

/// Result of checking whether a rule may execute in the current cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakerAdmission {
    /// Healthy / closed: run normally.
    Admit,
    /// Cooldown elapsed: run a single-flight half-open probe.
    HalfOpenProbe { previous_reason: BreakerTripReason },
    /// Soft-paused (or another half-open probe is currently in flight): skip cleanly.
    Skipped {
        until: DateTime<Utc>,
        reason: BreakerTripReason,
        consecutive_failures: u32,
        consecutive_storms: u32,
    },
}

/// Transition reported after recording a run outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakerTransition {
    /// No trip or recovery boundary crossed.
    Unchanged,
    /// Rule just entered (or re-entered from half-open probe) `SoftPaused`.
    Tripped {
        until: DateTime<Utc>,
        reason: BreakerTripReason,
        consecutive_failures: u32,
        consecutive_storms: u32,
        re_tripped: bool,
    },
    /// Rule passed its half-open probe (or cleared from pause) and returned to `Closed`.
    AutoRecovered { previous_reason: BreakerTripReason },
}

#[derive(Debug, Clone)]
struct RuleBreakerEntry {
    state: RuleBreakerState,
    total_trips: u64,
    skipped_runs: u64,
    last_tripped_at: Option<DateTime<Utc>>,
    last_updated_at: DateTime<Utc>,
}

/// Read-only snapshot row for admin & health visibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyedBreakerSnapshotEntry<K> {
    pub rule_id: K,
    pub state: RuleBreakerState,
    pub is_soft_paused: bool,
    pub is_half_open_probe: bool,
    pub paused_until: Option<DateTime<Utc>>,
    pub reason: Option<BreakerTripReason>,
    pub consecutive_failures: u32,
    pub consecutive_storms: u32,
    pub total_trips: u64,
    pub skipped_runs: u64,
    pub last_tripped_at: Option<DateTime<Utc>>,
}

/// UUID-keyed snapshot entry returned by [`RuleCircuitBreaker::snapshot`].
pub type RuleBreakerSnapshotEntry = KeyedBreakerSnapshotEntry<Uuid>;

/// String-keyed circuit breaker shared with `NanoOcsfDetectionRunner`.
pub type StringRuleCircuitBreaker = KeyedRuleCircuitBreaker<String>;

/// Thread-safe, `Clone`-shared per-rule circuit breaker parameterized by rule key.
#[derive(Debug)]
pub struct KeyedRuleCircuitBreaker<K> {
    config: RuleCircuitBreakerConfig,
    entries: Arc<Mutex<HashMap<K, RuleBreakerEntry>>>,
}

impl<K> Clone for KeyedRuleCircuitBreaker<K> {
    fn clone(&self) -> Self {
        Self {
            config: self.config,
            entries: Arc::clone(&self.entries),
        }
    }
}

impl<K: Eq + Hash + Clone + Ord> Default for KeyedRuleCircuitBreaker<K> {
    fn default() -> Self {
        Self::new(RuleCircuitBreakerConfig::default())
    }
}

impl<K: Eq + Hash + Clone + Ord> KeyedRuleCircuitBreaker<K> {
    pub fn new(config: RuleCircuitBreakerConfig) -> Self {
        Self {
            config: RuleCircuitBreakerConfig {
                max_consecutive_failures: config.max_consecutive_failures.max(1),
                max_consecutive_storms: config.max_consecutive_storms.max(1),
                cooldown_secs: config.cooldown_secs.max(1),
            },
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn from_env() -> Self {
        Self::new(RuleCircuitBreakerConfig::from_env())
    }

    pub fn config(&self) -> RuleCircuitBreakerConfig {
        self.config
    }

    /// Check whether `rule_id` should execute now (`Utc::now()`).
    pub fn check_admission(&self, rule_id: &K) -> BreakerAdmission {
        self.check_admission_at(rule_id, Utc::now())
    }

    /// Deterministic timestamp variant of [`Self::check_admission`].
    pub fn check_admission_at(&self, rule_id: &K, now: DateTime<Utc>) -> BreakerAdmission {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = map.get_mut(rule_id) else {
            return BreakerAdmission::Admit;
        };

        match entry.state.clone() {
            RuleBreakerState::Closed { .. } => BreakerAdmission::Admit,
            RuleBreakerState::SoftPaused {
                until,
                reason,
                consecutive_failures,
                consecutive_storms,
            } => {
                if now < until {
                    entry.skipped_runs = entry.skipped_runs.saturating_add(1);
                    entry.last_updated_at = now;
                    BreakerAdmission::Skipped {
                        until,
                        reason,
                        consecutive_failures,
                        consecutive_storms,
                    }
                } else {
                    // Self-clearing cooldown elapsed: transition to single-flight half-open probe.
                    entry.state = RuleBreakerState::HalfOpenProbe {
                        reason,
                        consecutive_failures,
                        consecutive_storms,
                        probe_started_at: now,
                    };
                    entry.last_updated_at = now;
                    BreakerAdmission::HalfOpenProbe {
                        previous_reason: reason,
                    }
                }
            }
            RuleBreakerState::HalfOpenProbe {
                reason,
                consecutive_failures,
                consecutive_storms,
                probe_started_at,
            } => {
                let stale_deadline = probe_started_at + self.config.cooldown_duration();
                if now < stale_deadline {
                    // Another probe for this rule is already in flight; prevent thundering herd.
                    entry.skipped_runs = entry.skipped_runs.saturating_add(1);
                    entry.last_updated_at = now;
                    BreakerAdmission::Skipped {
                        until: stale_deadline,
                        reason,
                        consecutive_failures,
                        consecutive_storms,
                    }
                } else {
                    // Previous probe never reported back (e.g. task cancelled/panicked); allow fresh probe.
                    entry.state = RuleBreakerState::HalfOpenProbe {
                        reason,
                        consecutive_failures,
                        consecutive_storms,
                        probe_started_at: now,
                    };
                    entry.last_updated_at = now;
                    BreakerAdmission::HalfOpenProbe {
                        previous_reason: reason,
                    }
                }
            }
        }
    }

    /// Record a clean (non-failing, non-overflowing) execution at `Utc::now()`.
    pub fn record_success(&self, rule_id: &K) -> BreakerTransition {
        self.record_success_at(rule_id, Utc::now())
    }

    /// Deterministic timestamp variant of [`Self::record_success`].
    pub fn record_success_at(&self, rule_id: &K, _now: DateTime<Utc>) -> BreakerTransition {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let Some(prev) = map.remove(rule_id) else {
            return BreakerTransition::Unchanged;
        };
        match prev.state {
            RuleBreakerState::HalfOpenProbe { reason, .. }
            | RuleBreakerState::SoftPaused { reason, .. } => BreakerTransition::AutoRecovered {
                previous_reason: reason,
            },
            RuleBreakerState::Closed { .. } => BreakerTransition::Unchanged,
        }
    }

    /// Record an execution error or timeout at `Utc::now()`.
    pub fn record_failure(&self, rule_id: K) -> BreakerTransition {
        self.record_failure_at(rule_id, Utc::now())
    }

    /// Deterministic timestamp variant of [`Self::record_failure`].
    pub fn record_failure_at(&self, rule_id: K, now: DateTime<Utc>) -> BreakerTransition {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        prune_breaker_entries_if_oversized(&mut map, now);
        let cooldown = self.config.cooldown_duration();
        let entry = map.entry(rule_id).or_insert_with(|| RuleBreakerEntry {
            state: RuleBreakerState::Closed {
                consecutive_failures: 0,
                consecutive_storms: 0,
            },
            total_trips: 0,
            skipped_runs: 0,
            last_tripped_at: None,
            last_updated_at: now,
        });
        entry.last_updated_at = now;

        match entry.state.clone() {
            RuleBreakerState::Closed {
                consecutive_failures,
                ..
            } => {
                let failures = consecutive_failures.saturating_add(1);
                if failures >= self.config.max_consecutive_failures {
                    let until = now + cooldown;
                    entry.state = RuleBreakerState::SoftPaused {
                        until,
                        reason: BreakerTripReason::ConsecutiveFailures,
                        consecutive_failures: failures,
                        consecutive_storms: 0,
                    };
                    entry.total_trips = entry.total_trips.saturating_add(1);
                    entry.last_tripped_at = Some(now);
                    BreakerTransition::Tripped {
                        until,
                        reason: BreakerTripReason::ConsecutiveFailures,
                        consecutive_failures: failures,
                        consecutive_storms: 0,
                        re_tripped: false,
                    }
                } else {
                    entry.state = RuleBreakerState::Closed {
                        consecutive_failures: failures,
                        consecutive_storms: 0,
                    };
                    BreakerTransition::Unchanged
                }
            }
            RuleBreakerState::HalfOpenProbe {
                consecutive_failures,
                ..
            }
            | RuleBreakerState::SoftPaused {
                consecutive_failures,
                ..
            } => {
                let failures = consecutive_failures.saturating_add(1);
                let until = now + cooldown;
                entry.state = RuleBreakerState::SoftPaused {
                    until,
                    reason: BreakerTripReason::ConsecutiveFailures,
                    consecutive_failures: failures,
                    consecutive_storms: 0,
                };
                entry.total_trips = entry.total_trips.saturating_add(1);
                entry.last_tripped_at = Some(now);
                BreakerTransition::Tripped {
                    until,
                    reason: BreakerTripReason::ConsecutiveFailures,
                    consecutive_failures: failures,
                    consecutive_storms: 0,
                    re_tripped: true,
                }
            }
        }
    }

    /// Record a storm / overflow cycle (`max_events_per_alert` or `PARTIAL` overflow) at `Utc::now()`.
    pub fn record_storm(&self, rule_id: K) -> BreakerTransition {
        self.record_storm_at(rule_id, Utc::now())
    }

    /// Deterministic timestamp variant of [`Self::record_storm`].
    pub fn record_storm_at(&self, rule_id: K, now: DateTime<Utc>) -> BreakerTransition {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        prune_breaker_entries_if_oversized(&mut map, now);
        let cooldown = self.config.cooldown_duration();
        let entry = map.entry(rule_id).or_insert_with(|| RuleBreakerEntry {
            state: RuleBreakerState::Closed {
                consecutive_failures: 0,
                consecutive_storms: 0,
            },
            total_trips: 0,
            skipped_runs: 0,
            last_tripped_at: None,
            last_updated_at: now,
        });
        entry.last_updated_at = now;

        match entry.state.clone() {
            RuleBreakerState::Closed {
                consecutive_storms, ..
            } => {
                let storms = consecutive_storms.saturating_add(1);
                if storms >= self.config.max_consecutive_storms {
                    let until = now + cooldown;
                    entry.state = RuleBreakerState::SoftPaused {
                        until,
                        reason: BreakerTripReason::ConsecutiveStorms,
                        consecutive_failures: 0,
                        consecutive_storms: storms,
                    };
                    entry.total_trips = entry.total_trips.saturating_add(1);
                    entry.last_tripped_at = Some(now);
                    BreakerTransition::Tripped {
                        until,
                        reason: BreakerTripReason::ConsecutiveStorms,
                        consecutive_failures: 0,
                        consecutive_storms: storms,
                        re_tripped: false,
                    }
                } else {
                    entry.state = RuleBreakerState::Closed {
                        consecutive_failures: 0,
                        consecutive_storms: storms,
                    };
                    BreakerTransition::Unchanged
                }
            }
            RuleBreakerState::HalfOpenProbe {
                consecutive_storms, ..
            }
            | RuleBreakerState::SoftPaused {
                consecutive_storms, ..
            } => {
                let storms = consecutive_storms.saturating_add(1);
                let until = now + cooldown;
                entry.state = RuleBreakerState::SoftPaused {
                    until,
                    reason: BreakerTripReason::ConsecutiveStorms,
                    consecutive_failures: 0,
                    consecutive_storms: storms,
                };
                entry.total_trips = entry.total_trips.saturating_add(1);
                entry.last_tripped_at = Some(now);
                BreakerTransition::Tripped {
                    until,
                    reason: BreakerTripReason::ConsecutiveStorms,
                    consecutive_failures: 0,
                    consecutive_storms: storms,
                    re_tripped: true,
                }
            }
        }
    }

    /// Manually resume a soft-paused (or tracked) rule immediately, clearing its streaks.
    /// Returns the previous [`RuleBreakerState`] if the rule was tracked.
    pub fn resume_rule(&self, rule_id: &K) -> Option<RuleBreakerState> {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(rule_id).map(|e| e.state)
    }

    /// Snapshot all tracked rules for admin/health inspection at `Utc::now()`.
    pub fn snapshot(&self) -> Vec<KeyedBreakerSnapshotEntry<K>> {
        self.snapshot_at(Utc::now())
    }

    /// Deterministic timestamp variant of [`Self::snapshot`].
    pub fn snapshot_at(&self, now: DateTime<Utc>) -> Vec<KeyedBreakerSnapshotEntry<K>> {
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut rows: Vec<KeyedBreakerSnapshotEntry<K>> = map
            .iter()
            .map(|(rule_id, entry)| {
                let (
                    is_soft_paused,
                    is_half_open_probe,
                    paused_until,
                    reason,
                    consecutive_failures,
                    consecutive_storms,
                ) = match &entry.state {
                    RuleBreakerState::Closed {
                        consecutive_failures,
                        consecutive_storms,
                    } => (
                        false,
                        false,
                        None,
                        None,
                        *consecutive_failures,
                        *consecutive_storms,
                    ),
                    RuleBreakerState::SoftPaused {
                        until,
                        reason,
                        consecutive_failures,
                        consecutive_storms,
                    } => (
                        now < *until,
                        false,
                        Some(*until),
                        Some(*reason),
                        *consecutive_failures,
                        *consecutive_storms,
                    ),
                    RuleBreakerState::HalfOpenProbe {
                        reason,
                        consecutive_failures,
                        consecutive_storms,
                        ..
                    } => (
                        false,
                        true,
                        None,
                        Some(*reason),
                        *consecutive_failures,
                        *consecutive_storms,
                    ),
                };
                KeyedBreakerSnapshotEntry {
                    rule_id: rule_id.clone(),
                    state: entry.state.clone(),
                    is_soft_paused,
                    is_half_open_probe,
                    paused_until,
                    reason,
                    consecutive_failures,
                    consecutive_storms,
                    total_trips: entry.total_trips,
                    skipped_runs: entry.skipped_runs,
                    last_tripped_at: entry.last_tripped_at,
                }
            })
            .collect();
        rows.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
        rows
    }

    /// Number of currently tracked (unhealthy / paused / probing) rules.
    pub fn tracked_len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

fn prune_breaker_entries_if_oversized<K: Eq + Hash + Clone>(
    map: &mut HashMap<K, RuleBreakerEntry>,
    now: DateTime<Utc>,
) {
    if map.len() < MAX_TRACKED_BREAKER_ENTRIES {
        return;
    }
    // First remove expired SoftPaused / Closed entries older than 24h.
    let stale_cutoff = now - Duration::hours(24);
    map.retain(|_, e| e.last_updated_at >= stale_cutoff);
    if map.len() < MAX_TRACKED_BREAKER_ENTRIES {
        return;
    }
    // Fallback: evict oldest 10% by last_updated_at.
    let mut keys_by_age: Vec<(DateTime<Utc>, K)> = map
        .iter()
        .map(|(k, v)| (v.last_updated_at, k.clone()))
        .collect();
    keys_by_age.sort_by_key(|(ts, _)| *ts);
    let drop_n = (map.len() / 10).max(1);
    for (_, k) in keys_by_age.into_iter().take(drop_n) {
        map.remove(&k);
    }
}

/// Thread-safe scheduled detection rule circuit breaker keyed by `rule_id: Uuid`.
#[derive(Debug, Clone, Default)]
pub struct RuleCircuitBreaker {
    inner: KeyedRuleCircuitBreaker<Uuid>,
}

impl RuleCircuitBreaker {
    pub fn new(config: RuleCircuitBreakerConfig) -> Self {
        Self {
            inner: KeyedRuleCircuitBreaker::new(config),
        }
    }

    pub fn from_env() -> Self {
        Self {
            inner: KeyedRuleCircuitBreaker::from_env(),
        }
    }

    pub fn config(&self) -> RuleCircuitBreakerConfig {
        self.inner.config()
    }

    pub fn check_admission(&self, rule_id: Uuid) -> BreakerAdmission {
        self.inner.check_admission(&rule_id)
    }

    pub fn check_admission_at(&self, rule_id: Uuid, now: DateTime<Utc>) -> BreakerAdmission {
        self.inner.check_admission_at(&rule_id, now)
    }

    pub fn record_success(&self, rule_id: Uuid) -> BreakerTransition {
        self.inner.record_success(&rule_id)
    }

    pub fn record_success_at(&self, rule_id: Uuid, now: DateTime<Utc>) -> BreakerTransition {
        self.inner.record_success_at(&rule_id, now)
    }

    pub fn record_failure(&self, rule_id: Uuid) -> BreakerTransition {
        self.inner.record_failure(rule_id)
    }

    pub fn record_failure_at(&self, rule_id: Uuid, now: DateTime<Utc>) -> BreakerTransition {
        self.inner.record_failure_at(rule_id, now)
    }

    pub fn record_storm(&self, rule_id: Uuid) -> BreakerTransition {
        self.inner.record_storm(rule_id)
    }

    pub fn record_storm_at(&self, rule_id: Uuid, now: DateTime<Utc>) -> BreakerTransition {
        self.inner.record_storm_at(rule_id, now)
    }

    pub fn resume_rule(&self, rule_id: Uuid) -> Option<RuleBreakerState> {
        self.inner.resume_rule(&rule_id)
    }

    pub fn snapshot(&self) -> Vec<RuleBreakerSnapshotEntry> {
        self.inner.snapshot()
    }

    pub fn snapshot_at(&self, now: DateTime<Utc>) -> Vec<RuleBreakerSnapshotEntry> {
        self.inner.snapshot_at(now)
    }

    pub fn tracked_len(&self) -> usize {
        self.inner.tracked_len()
    }
}

/// Stable `SystemHealth` dedup key for a detection rule's circuit breaker condition.
pub fn rule_breaker_health_dedup_key(rule_id: Uuid) -> String {
    format!("detection_rule:{rule_id}:circuit_breaker")
}

/// Build the deduped `SystemHealth` event emitted when a detection rule trips its breaker.
pub fn build_rule_breaker_health_event(
    rule_id: Uuid,
    rule_name: &str,
    reason: BreakerTripReason,
    until: DateTime<Utc>,
    consecutive_failures: u32,
    consecutive_storms: u32,
    detail: Option<&str>,
) -> PublishHealthEvent {
    let clean_name = single_line(rule_name);
    let display_name = if clean_name.is_empty() {
        rule_id.to_string()
    } else {
        clean_name
    };
    let summary = match reason {
        BreakerTripReason::ConsecutiveFailures => format!(
            "Scheduled detection rule '{}' soft-paused until {} after {} consecutive execution failures/timeouts{}. Other rules continue running normally.",
            display_name,
            until.to_rfc3339(),
            consecutive_failures,
            detail
                .filter(|d| !d.is_empty())
                .map(|d| format!(" ({d})"))
                .unwrap_or_default()
        ),
        BreakerTripReason::ConsecutiveStorms => format!(
            "Scheduled detection rule '{}' soft-paused until {} after {} consecutive alert-storm/PARTIAL overflow cycles{}. Other rules continue running normally.",
            display_name,
            until.to_rfc3339(),
            consecutive_storms,
            detail
                .filter(|d| !d.is_empty())
                .map(|d| format!(" ({d})"))
                .unwrap_or_default()
        ),
    };
    let mut event = PublishHealthEvent::new(
        rule_breaker_health_dedup_key(rule_id),
        HealthCategory::Service,
        HealthSeverity::High,
        format!("Detection rule auto-paused: {display_name}"),
        summary,
        "detection_rule",
        "detection_circuit_breaker",
    );
    event.resource_id = Some(rule_id.to_string());
    event.resource_name = Some(display_name);
    event.diagnostic_context = serde_json::json!({
        "rule_id": rule_id,
        "reason": reason.as_str(),
        "paused_until": until.to_rfc3339(),
        "consecutive_failures": consecutive_failures,
        "consecutive_storms": consecutive_storms,
        "detail": detail,
        "automatic": true,
    });
    event.remediation = Some(
        "Review the rule query for syntax/runtime errors or overly broad filters. The circuit breaker will automatically run a half-open probe after the cooldown window, or an admin can manually resume the rule."
            .to_string(),
    );
    event
}

// ============================================================================
// Case Storm Roll-Up Breaker
// ============================================================================

/// Configuration for [`CaseStormBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseStormBreakerConfig {
    /// Maximum brand-new cases allowed per `(tenant_or_global, rule_id)` within
    /// `window_secs` before overflow alerts route into a single roll-up case.
    /// `0` disables case storm throttling. Default: `20`.
    pub max_new_cases_per_window: usize,
    /// Rolling window duration in seconds. Default: `900` (15 minutes).
    pub window_secs: u64,
}

impl Default for CaseStormBreakerConfig {
    fn default() -> Self {
        Self {
            max_new_cases_per_window: DEFAULT_CASE_STORM_MAX_PER_RULE_15M,
            window_secs: DEFAULT_CASE_STORM_WINDOW_SECS,
        }
    }
}

impl CaseStormBreakerConfig {
    /// Load case storm settings from env vars (`NANO_CASE_STORM_MAX_PER_RULE_15M`, default `20`).
    pub fn from_env() -> Self {
        Self::parse_env(
            std::env::var(ENV_CASE_STORM_MAX_PER_RULE_15M)
                .ok()
                .as_deref(),
            std::env::var(ENV_CASE_STORM_WINDOW_SECS).ok().as_deref(),
        )
    }

    pub(crate) fn parse_env(max_per_15m: Option<&str>, window_secs: Option<&str>) -> Self {
        let max_new_cases_per_window = max_per_15m
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_CASE_STORM_MAX_PER_RULE_15M);
        let window_secs = window_secs
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_CASE_STORM_WINDOW_SECS);
        Self {
            max_new_cases_per_window,
            window_secs,
        }
    }

    pub fn with_max_new_cases_per_window(mut self, max: usize) -> Self {
        self.max_new_cases_per_window = max;
        self
    }

    pub fn with_window_secs(mut self, secs: u64) -> Self {
        self.window_secs = secs.max(1);
        self
    }

    fn window_duration(self) -> Duration {
        Duration::seconds(i64::try_from(self.window_secs.max(1)).unwrap_or(i64::MAX))
    }
}

/// Partition key for [`CaseStormBreaker`]: per `(tenant_or_global, rule_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CaseStormKey {
    pub tenant_id: Option<String>,
    pub rule_id: Uuid,
}

impl CaseStormKey {
    pub fn new(tenant_id: Option<&str>, rule_id: Uuid) -> Self {
        let normalized = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Self {
            tenant_id: normalized,
            rule_id,
        }
    }

    pub fn tenant_label(&self) -> &str {
        self.tenant_id.as_deref().unwrap_or("global")
    }
}

/// Active roll-up episode tracked while a rule is at/above its rolling new-case cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveStormRollup {
    /// Deterministic `cases.grouping_key` for this `(tenant_or_global, rule_id, window)`.
    pub grouping_key: String,
    /// UTC timestamp when the storm roll-up episode started.
    pub window_started_at: DateTime<Utc>,
    /// Cached `cases.id` of the open storm roll-up case (if already created/located).
    pub rollup_case_id: Option<Uuid>,
    /// Cached `cases.case_number` of the open storm roll-up case.
    pub rollup_case_number: Option<i64>,
    /// Overflow alerts rolled up into this storm case during this episode.
    pub rolled_up_count: u64,
}

/// Decision returned by [`CaseStormBreaker::check_at`] before attempting case grouping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaseStormDecision {
    /// Under the rolling 15m cap: proceed with normal per-entity case creation/grouping.
    AllowNormal {
        /// `true` when this alert marks the automatic exit from a prior storm roll-up episode.
        recovered_from_storm: bool,
        /// Number of overflow alerts that were absorbed by the just-cleared storm episode.
        previous_rolled_up_count: u64,
    },
    /// At/above the rolling 15m cap: DO NOT create case #21..#500; attach to the single
    /// deterministic storm roll-up case instead.
    RollUp {
        grouping_key: String,
        rollup_case_id: Option<Uuid>,
        rollup_case_number: Option<i64>,
        rolled_up_count: u64,
        window_started_at: DateTime<Utc>,
        /// `true` on the first overflow alert of this storm episode (for one-shot warn/health publish).
        newly_activated: bool,
    },
}

/// Read-only snapshot row for [`CaseStormBreaker::snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseStormSnapshotEntry {
    pub tenant_id: Option<String>,
    pub rule_id: Uuid,
    pub recent_new_cases: usize,
    pub in_storm: bool,
    pub active_rollup: Option<ActiveStormRollup>,
    pub total_rolled_up_alerts: u64,
    pub total_storms_triggered: u64,
}

#[derive(Debug, Clone)]
struct CaseStormEntry {
    new_case_timestamps: VecDeque<DateTime<Utc>>,
    active_rollup: Option<ActiveStormRollup>,
    total_rolled_up_alerts: u64,
    total_storms_triggered: u64,
    last_activity_at: DateTime<Utc>,
}

/// Thread-safe, `Clone`-shared rolling-window case storm roll-up breaker.
#[derive(Debug, Clone)]
pub struct CaseStormBreaker {
    config: CaseStormBreakerConfig,
    entries: Arc<Mutex<HashMap<CaseStormKey, CaseStormEntry>>>,
}

impl Default for CaseStormBreaker {
    fn default() -> Self {
        Self::new(CaseStormBreakerConfig::default())
    }
}

impl CaseStormBreaker {
    pub fn new(config: CaseStormBreakerConfig) -> Self {
        Self {
            config: CaseStormBreakerConfig {
                max_new_cases_per_window: config.max_new_cases_per_window,
                window_secs: config.window_secs.max(1),
            },
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn from_env() -> Self {
        Self::new(CaseStormBreakerConfig::from_env())
    }

    pub fn config(&self) -> CaseStormBreakerConfig {
        self.config
    }

    /// Evaluate whether an alert for `(tenant_id, rule_id)` may create/group normally
    /// or must roll up into the storm case at `Utc::now()`.
    pub fn check(&self, tenant_id: Option<&str>, rule_id: Uuid) -> CaseStormDecision {
        self.check_at(tenant_id, rule_id, Utc::now())
    }

    /// Deterministic timestamp variant of [`Self::check`].
    pub fn check_at(
        &self,
        tenant_id: Option<&str>,
        rule_id: Uuid,
        now: DateTime<Utc>,
    ) -> CaseStormDecision {
        if self.config.max_new_cases_per_window == 0 {
            return CaseStormDecision::AllowNormal {
                recovered_from_storm: false,
                previous_rolled_up_count: 0,
            };
        }

        let key = CaseStormKey::new(tenant_id, rule_id);
        let cutoff = now - self.config.window_duration();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());

        let Some(entry) = map.get_mut(&key) else {
            return CaseStormDecision::AllowNormal {
                recovered_from_storm: false,
                previous_rolled_up_count: 0,
            };
        };

        while entry
            .new_case_timestamps
            .front()
            .is_some_and(|&ts| ts <= cutoff)
        {
            entry.new_case_timestamps.pop_front();
        }
        entry.last_activity_at = now;

        if entry.new_case_timestamps.len() >= self.config.max_new_cases_per_window {
            let newly_activated = entry.active_rollup.is_none();
            if newly_activated {
                let window_bucket = now
                    .timestamp()
                    .div_euclid(i64::try_from(self.config.window_secs.max(1)).unwrap_or(900));
                let grouping_key = storm_rollup_grouping_key(
                    key.tenant_id.as_deref(),
                    key.rule_id,
                    window_bucket,
                );
                entry.active_rollup = Some(ActiveStormRollup {
                    grouping_key,
                    window_started_at: now,
                    rollup_case_id: None,
                    rollup_case_number: None,
                    rolled_up_count: 0,
                });
                entry.total_storms_triggered = entry.total_storms_triggered.saturating_add(1);
            }
            let rollup = entry
                .active_rollup
                .as_mut()
                .expect("active_rollup initialized above");
            rollup.rolled_up_count = rollup.rolled_up_count.saturating_add(1);
            entry.total_rolled_up_alerts = entry.total_rolled_up_alerts.saturating_add(1);

            CaseStormDecision::RollUp {
                grouping_key: rollup.grouping_key.clone(),
                rollup_case_id: rollup.rollup_case_id,
                rollup_case_number: rollup.rollup_case_number,
                rolled_up_count: rollup.rolled_up_count,
                window_started_at: rollup.window_started_at,
                newly_activated,
            }
        } else {
            // Rolling window dropped below the cap: self-clear storm mode automatically!
            let previous = entry.active_rollup.take();
            let (recovered_from_storm, previous_rolled_up_count) = match previous {
                Some(r) => (true, r.rolled_up_count),
                None => (false, 0),
            };
            if entry.new_case_timestamps.is_empty() && entry.active_rollup.is_none() {
                map.remove(&key);
            }
            CaseStormDecision::AllowNormal {
                recovered_from_storm,
                previous_rolled_up_count,
            }
        }
    }

    /// Record that normal grouping created a brand-new case for `(tenant_id, rule_id)`.
    /// Call ONLY when `is_new_case == true` (attaching to an existing case does not consume budget).
    pub fn record_new_case(&self, tenant_id: Option<&str>, rule_id: Uuid) -> usize {
        self.record_new_case_at(tenant_id, rule_id, Utc::now())
    }

    /// Deterministic timestamp variant of [`Self::record_new_case`].
    pub fn record_new_case_at(
        &self,
        tenant_id: Option<&str>,
        rule_id: Uuid,
        now: DateTime<Utc>,
    ) -> usize {
        if self.config.max_new_cases_per_window == 0 {
            return 0;
        }
        let key = CaseStormKey::new(tenant_id, rule_id);
        let cutoff = now - self.config.window_duration();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        prune_case_storm_entries_if_oversized(&mut map, cutoff);

        let entry = map.entry(key).or_insert_with(|| CaseStormEntry {
            new_case_timestamps: VecDeque::new(),
            active_rollup: None,
            total_rolled_up_alerts: 0,
            total_storms_triggered: 0,
            last_activity_at: now,
        });
        while entry
            .new_case_timestamps
            .front()
            .is_some_and(|&ts| ts <= cutoff)
        {
            entry.new_case_timestamps.pop_front();
        }
        entry.new_case_timestamps.push_back(now);
        entry.last_activity_at = now;
        entry.new_case_timestamps.len()
    }

    /// Cache the persisted PostgreSQL roll-up case `(id, case_number)` on the active episode.
    pub fn set_rollup_case(
        &self,
        tenant_id: Option<&str>,
        rule_id: Uuid,
        case_id: Uuid,
        case_number: i64,
    ) {
        let key = CaseStormKey::new(tenant_id, rule_id);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&key) {
            if let Some(rollup) = entry.active_rollup.as_mut() {
                rollup.rollup_case_id = Some(case_id);
                rollup.rollup_case_number = Some(case_number);
            }
        }
    }

    /// Snapshot active/tracked case storm state at `Utc::now()`.
    pub fn snapshot(&self) -> Vec<CaseStormSnapshotEntry> {
        self.snapshot_at(Utc::now())
    }

    /// Deterministic timestamp variant of [`Self::snapshot`].
    pub fn snapshot_at(&self, now: DateTime<Utc>) -> Vec<CaseStormSnapshotEntry> {
        let cutoff = now - self.config.window_duration();
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut rows: Vec<CaseStormSnapshotEntry> = map
            .iter()
            .filter_map(|(key, entry)| {
                let recent_new_cases = entry
                    .new_case_timestamps
                    .iter()
                    .filter(|&&ts| ts > cutoff)
                    .count();
                let in_storm = self.config.max_new_cases_per_window > 0
                    && recent_new_cases >= self.config.max_new_cases_per_window;
                if recent_new_cases == 0 && entry.active_rollup.is_none() {
                    return None;
                }
                Some(CaseStormSnapshotEntry {
                    tenant_id: key.tenant_id.clone(),
                    rule_id: key.rule_id,
                    recent_new_cases,
                    in_storm,
                    active_rollup: if in_storm {
                        entry.active_rollup.clone()
                    } else {
                        None
                    },
                    total_rolled_up_alerts: entry.total_rolled_up_alerts,
                    total_storms_triggered: entry.total_storms_triggered,
                })
            })
            .collect();
        rows.sort_by(|a, b| (&a.tenant_id, a.rule_id).cmp(&(&b.tenant_id, b.rule_id)));
        rows
    }
}

fn prune_case_storm_entries_if_oversized(
    map: &mut HashMap<CaseStormKey, CaseStormEntry>,
    cutoff: DateTime<Utc>,
) {
    if map.len() < MAX_TRACKED_BREAKER_ENTRIES {
        return;
    }
    map.retain(|_, e| e.last_activity_at > cutoff || e.active_rollup.is_some());
    if map.len() < MAX_TRACKED_BREAKER_ENTRIES {
        return;
    }
    let mut keys_by_age: Vec<(DateTime<Utc>, CaseStormKey)> = map
        .iter()
        .map(|(k, v)| (v.last_activity_at, k.clone()))
        .collect();
    keys_by_age.sort_by_key(|(ts, _)| *ts);
    let drop_n = (map.len() / 10).max(1);
    for (_, k) in keys_by_age.into_iter().take(drop_n) {
        map.remove(&k);
    }
}

/// Deterministic `cases.grouping_key` for an auto-throttled storm roll-up case.
/// Prefixed with `storm_rollup:` so it can never collide with SHA-256 hex entity/rule keys.
pub fn storm_rollup_grouping_key(
    tenant_id: Option<&str>,
    rule_id: Uuid,
    window_bucket: i64,
) -> String {
    let tenant = tenant_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("global");
    format!("storm_rollup:{tenant}:{rule_id}:{window_bucket}")
}

/// Canonical single-line title for a storm roll-up case.
pub fn storm_rollup_case_title(rule_name: &str) -> String {
    let clean = single_line(rule_name);
    let name = if clean.is_empty() {
        "Detection Rule"
    } else {
        clean.as_str()
    };
    format!("[Alert Storm] {name} — auto-throttled")
}

/// Informative description persisted on the storm roll-up case, recording the rolled-up count.
pub fn storm_rollup_case_description(
    rule_name: &str,
    rule_id: Uuid,
    rolled_up_count: u64,
    window_started_at: DateTime<Utc>,
    max_new_cases_per_window: usize,
    window_secs: u64,
) -> String {
    let clean = single_line(rule_name);
    format!(
        "Auto-throttled alert storm roll-up for rule '{}' ({}). \
         Exceeded {} new cases within a rolling {}s window starting at {}. \
         Suppressed/rolled-up overflow alerts in this storm case: {}.",
        clean,
        rule_id,
        max_new_cases_per_window,
        window_secs,
        window_started_at.to_rfc3339(),
        rolled_up_count
    )
}

fn extract_event_tenant_id(event: &serde_json::Value) -> Option<&str> {
    event
        .get("tenant_id")
        .or_else(|| event.get("_tenant_id"))
        .or_else(|| event.get("tenant_uid"))
        .or_else(|| {
            event
                .get("metadata")
                .and_then(|m| m.get("tenant_id").or_else(|| m.get("tenant_uid")))
        })
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Extract a deterministic tenant partition key from an alert's `matched_events` payload.
///
/// Scans EVERY event in an array payload (not only the first element):
/// - `0` distinct tenants -> `None` (unscoped / single-tenant `"global"` partition).
/// - `1` distinct tenant -> `Some(tenant_id)`.
/// - `>= 2` distinct tenants (multi-tenant aggregate alert without an explicit
///   caller tenant) -> deterministic `"multi_tenant:<16-hex>"` hash over the
///   sorted tenant set so the alert neither leaks into a single tenant's roll-up
///   bucket nor silently collapses into `"global"`.
pub fn extract_alert_tenant_id(matched_events: &serde_json::Value) -> Option<String> {
    let mut tenants = BTreeSet::<&str>::new();
    match matched_events {
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(t) = extract_event_tenant_id(item) {
                    tenants.insert(t);
                }
            }
        }
        serde_json::Value::Object(_) => {
            if let Some(t) = extract_event_tenant_id(matched_events) {
                tenants.insert(t);
            }
        }
        _ => return None,
    }
    match tenants.len() {
        0 => None,
        1 => tenants.into_iter().next().map(str::to_string),
        _ => {
            let mut hasher = Sha256::new();
            for tenant in tenants {
                hasher.update(tenant.as_bytes());
                hasher.update(b"\0");
            }
            let digest = hex::encode(hasher.finalize());
            Some(format!("multi_tenant:{}", &digest[..16]))
        }
    }
}

/// Derive the authoritative tenant partition key for case-storm bucketing.
///
/// When an explicit tenant context is provided by the caller, rule, or hook, it is
/// used strictly so multi-tenant aggregate alerts (whose rows may omit or mix
/// `tenant_id` fields) never silently collapse into `"global"` and untrusted event
/// fields cannot spoof another tenant's storm bucket. Falls back to
/// [`extract_alert_tenant_id`] when no explicit tenant is provided.
pub fn resolve_alert_tenant_id(
    explicit_tenant_id: Option<&str>,
    matched_events: &serde_json::Value,
) -> Option<String> {
    if let Some(explicit) = explicit_tenant_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(explicit.to_string());
    }
    extract_alert_tenant_id(matched_events)
}

/// Collect all normalized (trimmed + lowercased) `source_type` values carried by
/// an alert, merging both `alert.source_types` and `distinct_source_types(&alert.matched_events)`.
pub fn collect_alert_source_types(alert: &Alert) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for st in &alert.source_types {
        let norm = st.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            out.insert(norm);
        }
    }
    for st in crate::db::repository::alerts::distinct_source_types(&alert.matched_events) {
        let norm = st.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            out.insert(norm);
        }
    }
    out
}

/// Visibility clamping verdict for a storm roll-up case creation or attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StormRollupVisibilityDecision {
    /// Visibility to assign if creating a brand-new storm roll-up case.
    pub visibility: Option<String>,
    /// Shared group IDs if creating a `"group"`-visibility roll-up case.
    pub group_ids: Option<Vec<Uuid>>,
    /// True when the alert contains `"audit"`, [`crate::auth::UNRESOLVED_SOURCE_SENTINEL`],
    /// a source present in the restricted-source registry, or registry lookup failed closed.
    pub has_restricted_source: bool,
    /// True when the firing rule explicitly configured `case_visibility = "private"`.
    pub rule_is_private: bool,
    /// True when the firing rule explicitly configured a non-public visibility (`"private"` or `"group"`).
    pub rule_is_non_public: bool,
}

impl StormRollupVisibilityDecision {
    /// Returns `true` when attaching this overflow alert to an existing roll-up case
    /// with `existing_visibility` requires clamping that case to `"private"` in Postgres
    /// so restricted-source or private-rule alerts can never leak into a broader case.
    pub fn should_clamp_existing_to_private(&self, existing_visibility: &str) -> bool {
        let existing = existing_visibility.trim().to_ascii_lowercase();
        if existing == "private" {
            return false;
        }
        if self.has_restricted_source || self.rule_is_private {
            return true;
        }
        existing == "public" && self.rule_is_non_public
    }
}

/// Pure, fail-closed visibility evaluation for storm roll-up cases.
///
/// - Any alert source matching `"audit"`, [`crate::auth::UNRESOLVED_SOURCE_SENTINEL`],
///   or an entry in `restricted_snapshot` forces `"private"` (and clears `group_ids`).
/// - If `restricted_snapshot` is `Err(())` and the alert carries any source types,
///   fails CLOSED to `"private"`.
/// - Rule-level `"private"` visibility is always preserved (never widened).
pub fn evaluate_storm_rollup_visibility(
    alert_sources: &BTreeSet<String>,
    case_permissions: Option<&AlertCasePermissions>,
    restricted_snapshot: Result<&BTreeSet<String>, ()>,
) -> StormRollupVisibilityDecision {
    let has_restricted_source = if alert_sources.is_empty() {
        false
    } else if alert_sources.contains("audit")
        || alert_sources.contains(crate::auth::UNRESOLVED_SOURCE_SENTINEL)
    {
        true
    } else {
        match restricted_snapshot {
            Ok(restricted) => alert_sources
                .iter()
                .any(|st| restricted.contains(st)),
            Err(()) => true,
        }
    };

    let rule_vis = case_permissions
        .map(|p| p.visibility.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty());
    let rule_is_private = rule_vis.as_deref() == Some("private");
    let rule_is_non_public = rule_vis.as_deref().is_some_and(|v| v != "public");

    let (visibility, group_ids) = if has_restricted_source || rule_is_private {
        (Some("private".to_string()), None)
    } else if let Some(perms) = case_permissions {
        (Some(perms.visibility.clone()), perms.group_ids.clone())
    } else {
        (None, None)
    };

    StormRollupVisibilityDecision {
        visibility,
        group_ids,
        has_restricted_source,
        rule_is_private,
        rule_is_non_public,
    }
}

// ============================================================================
// Universal StormBreakerCaseGroupingHook (NAN-6099)
// ============================================================================

/// Parameters passed to a [`StormRollupStore`] when an overflow alert routes to
/// the single deterministic storm roll-up case for `(tenant, rule_id, window)`.
#[derive(Debug, Clone)]
pub struct StormRollupContext<'a> {
    pub rule_id: Uuid,
    pub rule_name: &'a str,
    pub alert: &'a Alert,
    pub case_permissions: Option<AlertCasePermissions>,
    pub tenant_id: Option<&'a str>,
    pub grouping_key: &'a str,
    pub rolled_up_count: u64,
    pub window_started_at: DateTime<Utc>,
    pub max_new_cases_per_window: usize,
    pub window_secs: u64,
}

/// Persistence backend for attaching overflow alerts to a single storm roll-up case.
///
/// Enterprise builds use [`PgStormRollupStore`] backed by [`CaseRepository`] +
/// [`SourceScopeResolver`]; unit tests may inject an in-memory mock store.
#[async_trait]
pub trait StormRollupStore: Send + Sync {
    async fn attach_alert_to_rollup(
        &self,
        ctx: StormRollupContext<'_>,
    ) -> Result<Option<AlertGrouped>, ExtensionError>;
}

/// PostgreSQL-backed [`StormRollupStore`] for enterprise builds.
///
/// Enforces fail-closed visibility clamping BOTH when creating a brand-new storm
/// roll-up case AND when attaching a restricted-source / private-rule overflow
/// alert to an existing `"public"` (or `"group"`) roll-up case — clamping
/// `cases.visibility` to `"private"` in Postgres BEFORE linking the alert so
/// restricted evidence can never leak into a public roll-up case.
#[cfg(feature = "enterprise")]
#[derive(Clone)]
pub struct PgStormRollupStore {
    case_repo: CaseRepository,
    source_scopes: SourceScopeResolver,
}

#[cfg(feature = "enterprise")]
impl PgStormRollupStore {
    pub fn new(case_repo: CaseRepository, source_scopes: SourceScopeResolver) -> Self {
        Self {
            case_repo,
            source_scopes,
        }
    }

    pub fn from_pool(pg_pool: sqlx::PgPool) -> Self {
        Self {
            case_repo: CaseRepository::new(pg_pool.clone()),
            source_scopes: SourceScopeResolver::new(pg_pool),
        }
    }

    async fn resolve_visibility(
        &self,
        alert: &Alert,
        case_permissions: Option<&AlertCasePermissions>,
    ) -> StormRollupVisibilityDecision {
        let alert_sources = collect_alert_source_types(alert);
        let snapshot_result = if alert_sources.is_empty()
            || alert_sources.contains("audit")
            || alert_sources.contains(crate::auth::UNRESOLVED_SOURCE_SENTINEL)
        {
            Ok(BTreeSet::new())
        } else {
            self.source_scopes
                .restricted_snapshot()
                .await
                .map_err(|_| ())
        };
        evaluate_storm_rollup_visibility(
            &alert_sources,
            case_permissions,
            snapshot_result.as_ref().map_err(|_| ()),
        )
    }
}

#[cfg(feature = "enterprise")]
#[async_trait]
impl StormRollupStore for PgStormRollupStore {
    async fn attach_alert_to_rollup(
        &self,
        ctx: StormRollupContext<'_>,
    ) -> Result<Option<AlertGrouped>, ExtensionError> {
        let description = storm_rollup_case_description(
            ctx.rule_name,
            ctx.rule_id,
            ctx.rolled_up_count,
            ctx.window_started_at,
            ctx.max_new_cases_per_window,
            ctx.window_secs,
        );
        let severity_str = format!("{:?}", ctx.alert.severity).to_lowercase();
        let vis_decision = self
            .resolve_visibility(ctx.alert, ctx.case_permissions.as_ref())
            .await;

        // Fast path: reuse existing open storm roll-up case for this window.
        if let Some(existing) = self
            .case_repo
            .find_by_grouping_key(ctx.grouping_key)
            .await
            .map_err(|e| ExtensionError::Database(e.to_string()))?
        {
            // NAN-6099 SECURITY: clamp existing broader-visibility roll-up case to
            // 'private' BEFORE attaching a restricted-source or private-rule alert.
            if vis_decision.should_clamp_existing_to_private(&existing.visibility) {
                let clamped = self
                    .case_repo
                    .clamp_visibility_to_private(existing.id)
                    .await
                    .map_err(|e| ExtensionError::Database(e.to_string()))?;
                if clamped {
                    warn!(
                        alert_id = %ctx.alert.id,
                        case_id = %existing.id,
                        previous_visibility = %existing.visibility,
                        rule_id = %ctx.rule_id,
                        has_restricted_source = vis_decision.has_restricted_source,
                        "Clamped existing storm roll-up case visibility to 'private' before attaching restricted/private overflow alert"
                    );
                }
            }

            match self
                .case_repo
                .add_alert(
                    existing.id,
                    &AddAlertToCase {
                        alert_id: ctx.alert.id,
                        added_by: None,
                        is_primary: false,
                    },
                )
                .await
            {
                Ok(_) | Err(CaseRepositoryError::AlertAlreadyInCase) => {}
                Err(e) => return Err(ExtensionError::Database(e.to_string())),
            }
            let _ = self
                .case_repo
                .escalate_severity(existing.id, &severity_str)
                .await;
            let _ = self
                .case_repo
                .update(
                    existing.id,
                    &UpdateCase {
                        title: None,
                        description: Some(description),
                        severity: None,
                        priority: None,
                        ai_summary: None,
                        ai_recommendations: None,
                    },
                    None,
                )
                .await;
            let case_number = i64::from(existing.case_number);
            info!(
                alert_id = %ctx.alert.id,
                case_id = %existing.id,
                case_number,
                rule_id = %ctx.rule_id,
                rolled_up_count = ctx.rolled_up_count,
                storm_rollup = true,
                "Overflow alert attached to existing storm roll-up case"
            );
            return Ok(Some(AlertGrouped {
                case_id: existing.id,
                case_number,
                // Never trigger shadow investigation cascades during an alert storm.
                is_new_case: false,
                notebook_id: None,
            }));
        }

        let new_case = NewCase {
            title: storm_rollup_case_title(ctx.rule_name),
            description: Some(description.clone()),
            severity: ctx.alert.severity,
            priority: 0,
            assigned_to: None,
            assigned_group: ctx.case_permissions.and_then(|p| p.assigned_group),
            grouping_key: Some(ctx.grouping_key.to_string()),
            grouping_type: Some(GroupingType::Rule),
            created_by: None,
            visibility: vis_decision.visibility.clone(),
            group_ids: vis_decision.group_ids.clone(),
        };
        let reuse_policy = GroupingReusePolicy {
            active_since: ctx.window_started_at
                - Duration::seconds(i64::try_from(ctx.window_secs.max(1)).unwrap_or(900)),
            max_alerts: 1_000_000,
        };

        let (case, created_new) = self
            .case_repo
            .create_with_primary_alert(&new_case, ctx.alert.id, None, Some(reuse_policy))
            .await
            .map_err(|e| ExtensionError::Database(e.to_string()))?;

        if !created_new {
            if vis_decision.should_clamp_existing_to_private(&case.visibility) {
                let clamped = self
                    .case_repo
                    .clamp_visibility_to_private(case.id)
                    .await
                    .map_err(|e| ExtensionError::Database(e.to_string()))?;
                if clamped {
                    warn!(
                        alert_id = %ctx.alert.id,
                        case_id = %case.id,
                        previous_visibility = %case.visibility,
                        rule_id = %ctx.rule_id,
                        has_restricted_source = vis_decision.has_restricted_source,
                        "Clamped concurrently-created storm roll-up case visibility to 'private'"
                    );
                }
            }
            let _ = self
                .case_repo
                .escalate_severity(case.id, &severity_str)
                .await;
            let _ = self
                .case_repo
                .update(
                    case.id,
                    &UpdateCase {
                        title: None,
                        description: Some(description),
                        severity: None,
                        priority: None,
                        ai_summary: None,
                        ai_recommendations: None,
                    },
                    None,
                )
                .await;
        }

        let case_number = i64::from(case.case_number);
        info!(
            alert_id = %ctx.alert.id,
            case_id = %case.id,
            case_number,
            rule_id = %ctx.rule_id,
            rolled_up_count = ctx.rolled_up_count,
            created_rollup_case = created_new,
            storm_rollup = true,
            "Overflow alert routed to storm roll-up case"
        );
        Ok(Some(AlertGrouped {
            case_id: case.id,
            case_number,
            // Never trigger shadow investigation cascades during an alert storm.
            is_new_case: false,
            notebook_id: None,
        }))
    }
}

/// Universal [`CaseGroupingHook`] decorator enforcing [`CaseStormBreaker`]
/// uniformly across `DetectionService`, `SignalProcessor`, and `NanoSignalProcessor`.
///
/// Wraps any inner `Arc<dyn CaseGroupingHook>` (e.g., `PlaybookThreadingCaseGroupingHook`,
/// `LicensedCaseGroupingHook`, or `CaseService`). Under the rolling cap, alerts
/// delegate to `inner` and only genuinely brand-new cases (`is_new_case == true`)
/// consume storm budget. Once the cap is reached, overflow alerts bypass `inner`
/// and attach to a single deterministic storm roll-up case via [`StormRollupStore`]
/// (PostgreSQL `CaseRepository` in enterprise builds, clean no-op in open-core).
#[derive(Clone)]
pub struct StormBreakerCaseGroupingHook {
    inner: Arc<dyn CaseGroupingHook>,
    breaker: CaseStormBreaker,
    rollup_store: Option<Arc<dyn StormRollupStore>>,
    system_health: Option<crate::system_health::SystemHealthRepository>,
    default_tenant_id: Option<String>,
    source: &'static str,
}

impl StormBreakerCaseGroupingHook {
    /// Wrap `inner` with `breaker` (no roll-up store attached yet; chain
    /// [`Self::with_pg_pool`], [`Self::with_case_repository`], or
    /// [`Self::with_rollup_store`] to enable roll-up persistence).
    pub fn new(inner: Arc<dyn CaseGroupingHook>, breaker: CaseStormBreaker) -> Self {
        Self {
            inner,
            breaker,
            rollup_store: None,
            system_health: None,
            default_tenant_id: None,
            source: "case_grouping_hook",
        }
    }

    /// Convenience enterprise constructor wiring PostgreSQL roll-up persistence
    /// (`CaseRepository` + `SourceScopeResolver`) and `SystemHealthRepository`.
    #[cfg(feature = "enterprise")]
    pub fn with_pg_pool(
        inner: Arc<dyn CaseGroupingHook>,
        breaker: CaseStormBreaker,
        pg_pool: sqlx::PgPool,
    ) -> Self {
        Self {
            inner,
            breaker,
            rollup_store: Some(Arc::new(PgStormRollupStore::from_pool(pg_pool.clone()))),
            system_health: Some(crate::system_health::SystemHealthRepository::new(pg_pool)),
            default_tenant_id: None,
            source: "case_grouping_hook",
        }
    }

    /// Attach an explicit enterprise [`CaseRepository`] + [`SourceScopeResolver`]
    /// for roll-up case persistence and fail-closed visibility clamping.
    #[cfg(feature = "enterprise")]
    pub fn with_case_repository(
        mut self,
        case_repo: CaseRepository,
        source_scopes: SourceScopeResolver,
    ) -> Self {
        self.rollup_store = Some(Arc::new(PgStormRollupStore::new(case_repo, source_scopes)));
        self
    }

    /// Attach a custom [`StormRollupStore`] (useful for unit tests and alternate backends).
    pub fn with_rollup_store(mut self, store: Arc<dyn StormRollupStore>) -> Self {
        self.rollup_store = Some(store);
        self
    }

    /// Attach a [`crate::system_health::SystemHealthRepository`] for deduped storm notifications.
    pub fn with_system_health(
        mut self,
        repo: crate::system_health::SystemHealthRepository,
    ) -> Self {
        self.system_health = Some(repo);
        self
    }

    /// Detach `SystemHealthRepository` so storm notifications use tracing and metrics only.
    pub fn without_system_health(mut self) -> Self {
        self.system_health = None;
        self
    }

    /// Set an explicit default tenant context for alerts processed through this hook.
    pub fn with_tenant_id(mut self, tenant_id: impl Into<String>) -> Self {
        let trimmed = tenant_id.into().trim().to_string();
        self.default_tenant_id = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    /// Tag structured audit/tracing logs with the calling pipeline source name.
    pub fn with_source(mut self, source: &'static str) -> Self {
        self.source = source;
        self
    }

    /// Access the underlying shared [`CaseStormBreaker`].
    pub fn breaker(&self) -> &CaseStormBreaker {
        &self.breaker
    }

    /// Access the wrapped inner [`CaseGroupingHook`].
    pub fn inner(&self) -> &Arc<dyn CaseGroupingHook> {
        &self.inner
    }

    /// Tenant-aware grouping entry point using `Utc::now()`.
    pub async fn group_alert_for_tenant(
        &self,
        alert: &Alert,
        rule_name: Option<&str>,
        permissions: Option<AlertCasePermissions>,
        explicit_tenant_id: Option<&str>,
    ) -> Result<Option<AlertGrouped>, ExtensionError> {
        self.group_alert_at(alert, rule_name, permissions, explicit_tenant_id, Utc::now())
            .await
    }

    /// Deterministic-clock variant of [`Self::group_alert_for_tenant`].
    pub async fn group_alert_at(
        &self,
        alert: &Alert,
        rule_name: Option<&str>,
        permissions: Option<AlertCasePermissions>,
        explicit_tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<AlertGrouped>, ExtensionError> {
        let Some(rule_id) = alert.rule_id else {
            return self.inner.group_alert(alert, rule_name, permissions).await;
        };

        let effective_rule_name = rule_name
            .or(alert.rule_name.as_deref())
            .unwrap_or("Detection Rule");
        let tenant_id = resolve_alert_tenant_id(
            explicit_tenant_id.or(self.default_tenant_id.as_deref()),
            &alert.matched_events,
        );

        match self.breaker.check_at(tenant_id.as_deref(), rule_id, now) {
            CaseStormDecision::AllowNormal {
                recovered_from_storm,
                previous_rolled_up_count,
            } => {
                if recovered_from_storm {
                    metrics::counter!("nanosiem_case_storm_breaker_recoveries_total").increment(1);
                    info!(
                        audit_event = AUDIT_CASE_STORM_RECOVERED,
                        actor = "case_storm_breaker",
                        automatic = true,
                        rule_id = %rule_id,
                        rule_name = %effective_rule_name,
                        tenant_id = ?tenant_id,
                        previous_rolled_up_count,
                        source = self.source,
                        "Case storm roll-up window cleared; resuming normal per-entity case creation"
                    );
                    if let Some(ref health_repo) = self.system_health {
                        let dedup_key =
                            case_storm_health_dedup_key(tenant_id.as_deref(), rule_id);
                        if let Err(err) = health_repo.resolve_by_dedup_key(&dedup_key).await {
                            warn!(
                                rule_id = %rule_id,
                                dedup_key = %dedup_key,
                                error = %err,
                                "Failed to resolve SystemHealth event on case storm recovery"
                            );
                        }
                    }
                }

                let grouped = self.inner.group_alert(alert, rule_name, permissions).await?;
                if let Some(ref g) = grouped {
                    if g.is_new_case {
                        self.breaker
                            .record_new_case_at(tenant_id.as_deref(), rule_id, now);
                    }
                }
                Ok(grouped)
            }
            CaseStormDecision::RollUp {
                grouping_key,
                rolled_up_count,
                window_started_at,
                newly_activated,
                ..
            } => {
                let cfg = self.breaker.config();
                metrics::counter!("nanosiem_case_storm_breaker_rolled_up_alerts_total")
                    .increment(1);
                if newly_activated {
                    metrics::counter!("nanosiem_case_storm_breaker_trips_total").increment(1);
                    warn!(
                        audit_event = AUDIT_CASE_STORM_TRIPPED,
                        actor = "case_storm_breaker",
                        automatic = true,
                        rule_id = %rule_id,
                        rule_name = %effective_rule_name,
                        tenant_id = ?tenant_id,
                        grouping_key = %grouping_key,
                        max_new_cases_15m = cfg.max_new_cases_per_window,
                        window_secs = cfg.window_secs,
                        source = self.source,
                        "Case storm roll-up breaker activated; routing overflow alerts into single roll-up case"
                    );
                    if let Some(ref health_repo) = self.system_health {
                        let event = build_case_storm_health_event(
                            tenant_id.as_deref(),
                            rule_id,
                            effective_rule_name,
                            &grouping_key,
                            cfg.max_new_cases_per_window,
                            cfg.window_secs,
                        );
                        if let Err(err) = health_repo.publish(&event).await {
                            warn!(
                                rule_id = %rule_id,
                                error = %err,
                                "Failed to publish SystemHealth event for case storm breaker"
                            );
                        }
                    }
                }

                let Some(ref store) = self.rollup_store else {
                    debug!(
                        alert_id = %alert.id,
                        rule_id = %rule_id,
                        grouping_key = %grouping_key,
                        rolled_up_count,
                        "Case storm roll-up skipped (no storm roll-up store configured)"
                    );
                    return Ok(None);
                };

                let mut result = store
                    .attach_alert_to_rollup(StormRollupContext {
                        rule_id,
                        rule_name: effective_rule_name,
                        alert,
                        case_permissions: permissions,
                        tenant_id: tenant_id.as_deref(),
                        grouping_key: &grouping_key,
                        rolled_up_count,
                        window_started_at,
                        max_new_cases_per_window: cfg.max_new_cases_per_window,
                        window_secs: cfg.window_secs,
                    })
                    .await?;

                if let Some(ref mut grouped) = result {
                    // Enforce invariant: storm roll-ups NEVER trigger shadow investigation cascades.
                    grouped.is_new_case = false;
                    self.breaker.set_rollup_case(
                        tenant_id.as_deref(),
                        rule_id,
                        grouped.case_id,
                        grouped.case_number,
                    );
                }

                Ok(result)
            }
        }
    }
}

#[async_trait]
impl CaseGroupingHook for StormBreakerCaseGroupingHook {
    async fn group_alert(
        &self,
        alert: &Alert,
        rule_name: Option<&str>,
        permissions: Option<AlertCasePermissions>,
    ) -> Result<Option<AlertGrouped>, ExtensionError> {
        self.group_alert_for_tenant(
            alert,
            rule_name,
            permissions,
            self.default_tenant_id.as_deref(),
        )
        .await
    }

    fn enforces_case_storm_breaker(&self) -> bool {
        true
    }
}

/// Stable `SystemHealth` dedup key for a case storm condition.
pub fn case_storm_health_dedup_key(tenant_id: Option<&str>, rule_id: Uuid) -> String {
    let tenant = tenant_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("global");
    format!("detection_rule:{tenant}:{rule_id}:case_storm")
}

/// Build the deduped `SystemHealth` event emitted when a rule trips the case storm roll-up breaker.
pub fn build_case_storm_health_event(
    tenant_id: Option<&str>,
    rule_id: Uuid,
    rule_name: &str,
    grouping_key: &str,
    max_new_cases_per_window: usize,
    window_secs: u64,
) -> PublishHealthEvent {
    let clean_name = single_line(rule_name);
    let display_name = if clean_name.is_empty() {
        rule_id.to_string()
    } else {
        clean_name
    };
    let mut event = PublishHealthEvent::new(
        case_storm_health_dedup_key(tenant_id, rule_id),
        HealthCategory::Service,
        HealthSeverity::High,
        format!("Case storm throttled: {display_name}"),
        format!(
            "Rule '{}' exceeded {} brand-new cases within a rolling {}s window. Overflow alerts are being rolled up into '{}'. Normal per-entity case creation will resume automatically once the rolling window clears.",
            display_name,
            max_new_cases_per_window,
            window_secs,
            storm_rollup_case_title(&display_name)
        ),
        "detection_rule",
        "case_storm_breaker",
    );
    event.resource_id = Some(rule_id.to_string());
    event.resource_name = Some(display_name);
    event.diagnostic_context = serde_json::json!({
        "rule_id": rule_id,
        "tenant_id": tenant_id,
        "grouping_key": grouping_key,
        "max_new_cases_per_window": max_new_cases_per_window,
        "window_secs": window_secs,
        "automatic": true,
    });
    event.remediation = Some(
        "Inspect the storm roll-up case and tune the detection rule or case grouping criteria to reduce noisy alerts."
            .to_string(),
    );
    event
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_breaker_trips_on_consecutive_failures_isolates_siblings_and_auto_recovers() {
        let cfg = RuleCircuitBreakerConfig::default()
            .with_max_consecutive_failures(5)
            .with_max_consecutive_storms(3)
            .with_cooldown_secs(900);
        let breaker = RuleCircuitBreaker::new(cfg);

        let bad_rule = Uuid::new_v4();
        let good_rule = Uuid::new_v4();
        let t0 = DateTime::<Utc>::from_timestamp(1_760_400_000, 0).unwrap();

        // Failures 1..=4 keep the rule Closed.
        for i in 1..=4 {
            assert_eq!(breaker.check_admission_at(bad_rule, t0), BreakerAdmission::Admit);
            assert_eq!(
                breaker.record_failure_at(bad_rule, t0 + Duration::seconds(i)),
                BreakerTransition::Unchanged
            );
        }

        // Failure 5 trips into SoftPaused for 900s!
        let trip_at = t0 + Duration::seconds(5);
        let expected_until = trip_at + Duration::seconds(900);
        assert_eq!(
            breaker.record_failure_at(bad_rule, trip_at),
            BreakerTransition::Tripped {
                until: expected_until,
                reason: BreakerTripReason::ConsecutiveFailures,
                consecutive_failures: 5,
                consecutive_storms: 0,
                re_tripped: false,
            }
        );

        // While SoftPaused, bad_rule is skipped cleanly; sibling good_rule is 100% unaffected!
        assert_eq!(
            breaker.check_admission_at(bad_rule, trip_at + Duration::seconds(60)),
            BreakerAdmission::Skipped {
                until: expected_until,
                reason: BreakerTripReason::ConsecutiveFailures,
                consecutive_failures: 5,
                consecutive_storms: 0,
            }
        );
        assert_eq!(
            breaker.check_admission_at(good_rule, trip_at + Duration::seconds(60)),
            BreakerAdmission::Admit
        );

        // Snapshot exposes paused state and skipped_runs count for health/admin visibility.
        let snap = breaker.snapshot_at(trip_at + Duration::seconds(60));
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].rule_id, bad_rule);
        assert!(snap[0].is_soft_paused);
        assert_eq!(snap[0].skipped_runs, 1);
        assert_eq!(snap[0].total_trips, 1);
        assert_eq!(snap[0].reason, Some(BreakerTripReason::ConsecutiveFailures));

        // Once cooldown elapses, the first admission enters HalfOpenProbe.
        let probe_at = expected_until;
        assert_eq!(
            breaker.check_admission_at(bad_rule, probe_at),
            BreakerAdmission::HalfOpenProbe {
                previous_reason: BreakerTripReason::ConsecutiveFailures
            }
        );
        // Concurrent second caller during probe is skipped (single-flight probe).
        assert!(matches!(
            breaker.check_admission_at(bad_rule, probe_at + Duration::seconds(1)),
            BreakerAdmission::Skipped { .. }
        ));

        // A clean run clears the breaker and reports AutoRecovered!
        assert_eq!(
            breaker.record_success_at(bad_rule, probe_at + Duration::seconds(2)),
            BreakerTransition::AutoRecovered {
                previous_reason: BreakerTripReason::ConsecutiveFailures
            }
        );
        assert_eq!(breaker.tracked_len(), 0);
        assert_eq!(
            breaker.check_admission_at(bad_rule, probe_at + Duration::seconds(3)),
            BreakerAdmission::Admit
        );
    }

    #[test]
    fn rule_breaker_trips_on_consecutive_storms_retrips_on_failed_probe_and_supports_manual_resume()
    {
        let cfg = RuleCircuitBreakerConfig::default()
            .with_max_consecutive_failures(5)
            .with_max_consecutive_storms(3)
            .with_cooldown_secs(600);
        let breaker = RuleCircuitBreaker::new(cfg);

        let noisy_rule = Uuid::new_v4();
        let t0 = DateTime::<Utc>::from_timestamp(1_760_400_000, 0).unwrap();

        // 2 storms -> still Closed; a clean run resets streak!
        assert_eq!(breaker.record_storm_at(noisy_rule, t0), BreakerTransition::Unchanged);
        assert_eq!(
            breaker.record_storm_at(noisy_rule, t0 + Duration::seconds(60)),
            BreakerTransition::Unchanged
        );
        assert_eq!(
            breaker.record_success_at(noisy_rule, t0 + Duration::seconds(120)),
            BreakerTransition::Unchanged
        );
        assert_eq!(breaker.tracked_len(), 0);

        // 3 consecutive storms trip into SoftPaused!
        assert_eq!(
            breaker.record_storm_at(noisy_rule, t0 + Duration::seconds(180)),
            BreakerTransition::Unchanged
        );
        assert_eq!(
            breaker.record_storm_at(noisy_rule, t0 + Duration::seconds(240)),
            BreakerTransition::Unchanged
        );
        let trip_at = t0 + Duration::seconds(300);
        assert_eq!(
            breaker.record_storm_at(noisy_rule, trip_at),
            BreakerTransition::Tripped {
                until: trip_at + Duration::seconds(600),
                reason: BreakerTripReason::ConsecutiveStorms,
                consecutive_failures: 0,
                consecutive_storms: 3,
                re_tripped: false,
            }
        );

        // Cooldown passes -> half-open probe -> storms AGAIN -> immediately re-trips!
        let probe_at = trip_at + Duration::seconds(600);
        assert_eq!(
            breaker.check_admission_at(noisy_rule, probe_at),
            BreakerAdmission::HalfOpenProbe {
                previous_reason: BreakerTripReason::ConsecutiveStorms
            }
        );
        assert_eq!(
            breaker.record_storm_at(noisy_rule, probe_at + Duration::seconds(1)),
            BreakerTransition::Tripped {
                until: probe_at + Duration::seconds(601),
                reason: BreakerTripReason::ConsecutiveStorms,
                consecutive_failures: 0,
                consecutive_storms: 4,
                re_tripped: true,
            }
        );

        // Admin manual resume clears immediately even before cooldown expires!
        let prev = breaker.resume_rule(noisy_rule);
        assert!(matches!(prev, Some(RuleBreakerState::SoftPaused { .. })));
        assert_eq!(
            breaker.check_admission_at(noisy_rule, probe_at + Duration::seconds(5)),
            BreakerAdmission::Admit
        );
        assert!(breaker.snapshot().is_empty());
    }

    #[test]
    fn rule_breaker_env_parsing_uses_canonical_defaults_and_overrides() {
        let defaults = RuleCircuitBreakerConfig::parse_env(None, None, None);
        assert_eq!(defaults.max_consecutive_failures, 5);
        assert_eq!(defaults.max_consecutive_storms, 3);
        assert_eq!(defaults.cooldown_secs, 900);

        let custom = RuleCircuitBreakerConfig::parse_env(Some("7"), Some("2"), Some("120"));
        assert_eq!(custom.max_consecutive_failures, 7);
        assert_eq!(custom.max_consecutive_storms, 2);
        assert_eq!(custom.cooldown_secs, 120);

        // Zero / invalid values safely fall back to canonical defaults.
        let invalid = RuleCircuitBreakerConfig::parse_env(Some("0"), Some("abc"), Some("0"));
        assert_eq!(invalid, defaults);
    }

    #[test]
    fn case_storm_breaker_caps_new_cases_rolls_up_overflow_isolates_tenants_and_self_clears() {
        let cfg = CaseStormBreakerConfig::default()
            .with_max_new_cases_per_window(20)
            .with_window_secs(900);
        let breaker = CaseStormBreaker::new(cfg);

        let rule_a = Uuid::new_v4();
        let rule_b = Uuid::new_v4();
        let t0 = DateTime::<Utc>::from_timestamp(1_760_400_000, 0).unwrap();

        // Alerts 1..=20 for (tenant-a, rule_a) are allowed to create brand-new cases.
        for i in 0..20i64 {
            let now = t0 + Duration::seconds(i);
            assert_eq!(
                breaker.check_at(Some("tenant-a"), rule_a, now),
                CaseStormDecision::AllowNormal {
                    recovered_from_storm: false,
                    previous_rolled_up_count: 0,
                }
            );
            let count = breaker.record_new_case_at(Some("tenant-a"), rule_a, now);
            assert_eq!(count, (i + 1) as usize);
        }

        // Alert #21 triggers storm roll-up (newly_activated = true)!
        let d21 = breaker.check_at(Some("tenant-a"), rule_a, t0 + Duration::seconds(25));
        let rollup_key = match d21 {
            CaseStormDecision::RollUp {
                grouping_key,
                rollup_case_id,
                rolled_up_count,
                newly_activated,
                ..
            } => {
                assert!(rollup_case_id.is_none());
                assert_eq!(rolled_up_count, 1);
                assert!(newly_activated);
                assert!(grouping_key.starts_with("storm_rollup:tenant-a:"));
                grouping_key
            }
            other => panic!("expected RollUp on alert #21, got {other:?}"),
        };

        // Cache the single roll-up case ID, then push alerts #22..=#500 -> ALL reuse the SAME case!
        let rollup_case_id = Uuid::new_v4();
        breaker.set_rollup_case(Some("tenant-a"), rule_a, rollup_case_id, 4242);

        for k in 2..=480u64 {
            let d = breaker.check_at(
                Some("tenant-a"),
                rule_a,
                t0 + Duration::seconds(25 + (k as i64 % 300)),
            );
            match d {
                CaseStormDecision::RollUp {
                    grouping_key,
                    rollup_case_id: cached_id,
                    rollup_case_number,
                    rolled_up_count,
                    newly_activated,
                    ..
                } => {
                    assert_eq!(grouping_key, rollup_key);
                    assert_eq!(cached_id, Some(rollup_case_id));
                    assert_eq!(rollup_case_number, Some(4242));
                    assert_eq!(rolled_up_count, k);
                    assert!(!newly_activated);
                }
                other => panic!("expected RollUp for overflow #{k}, got {other:?}"),
            }
        }

        // Sibling rule_b (same tenant) AND sibling tenant-b (same rule_a) are completely unaffected!
        assert_eq!(
            breaker.check_at(Some("tenant-a"), rule_b, t0 + Duration::seconds(30)),
            CaseStormDecision::AllowNormal {
                recovered_from_storm: false,
                previous_rolled_up_count: 0,
            }
        );
        assert_eq!(
            breaker.check_at(Some("tenant-b"), rule_a, t0 + Duration::seconds(30)),
            CaseStormDecision::AllowNormal {
                recovered_from_storm: false,
                previous_rolled_up_count: 0,
            }
        );

        // Snapshot shows active storm with 480 rolled-up alerts.
        let snap = breaker.snapshot_at(t0 + Duration::seconds(60));
        assert_eq!(snap.len(), 1);
        assert!(snap[0].in_storm);
        assert_eq!(snap[0].recent_new_cases, 20);
        assert_eq!(snap[0].total_rolled_up_alerts, 480);
        assert_eq!(
            snap[0]
                .active_rollup
                .as_ref()
                .map(|r| r.rolled_up_count),
            Some(480)
        );

        // Self-clearing: once 15 minutes pass after the 20 cases, normal creation resumes!
        let after_window = t0 + Duration::seconds(920);
        assert_eq!(
            breaker.check_at(Some("tenant-a"), rule_a, after_window),
            CaseStormDecision::AllowNormal {
                recovered_from_storm: true,
                previous_rolled_up_count: 480,
            }
        );
        assert!(breaker.snapshot_at(after_window).is_empty());
    }

    #[test]
    fn storm_rollup_title_and_health_events_are_deterministic() {
        let rule_id = Uuid::new_v4();
        assert_eq!(
            storm_rollup_case_title("SSH Brute Force\r\nInjected"),
            "[Alert Storm] SSH Brute Force Injected — auto-throttled"
        );
        let until = DateTime::<Utc>::from_timestamp(1_760_400_900, 0).unwrap();
        let ev = build_rule_breaker_health_event(
            rule_id,
            "Noisy Rule",
            BreakerTripReason::ConsecutiveStorms,
            until,
            0,
            3,
            Some("PARTIAL overflow"),
        );
        assert_eq!(ev.dedup_key, format!("detection_rule:{rule_id}:circuit_breaker"));
        assert_eq!(ev.severity, HealthSeverity::High);
        assert_eq!(ev.category, HealthCategory::Service);
        assert!(ev.title.contains("Noisy Rule"));

        let cs_ev = build_case_storm_health_event(
            Some("acme"),
            rule_id,
            "Noisy Rule",
            "storm_rollup:acme:key",
            20,
            900,
        );
        assert_eq!(cs_ev.tenant_id, crate::system_health::DEFAULT_TENANT_ID);
        assert_eq!(cs_ev.dedup_key, format!("detection_rule:acme:{rule_id}:case_storm"));
        assert_eq!(cs_ev.diagnostic_context["tenant_id"], "acme");
    }

    #[test]
    fn rule_breaker_clones_share_state_and_stale_half_open_probe_recovers() {
        let cfg = RuleCircuitBreakerConfig::default()
            .with_max_consecutive_failures(2)
            .with_cooldown_secs(300);
        let b1 = RuleCircuitBreaker::new(cfg);
        let b2 = b1.clone();
        let rule_id = Uuid::new_v4();
        let t0 = DateTime::<Utc>::from_timestamp(1_760_400_000, 0).unwrap();

        assert_eq!(b1.record_failure_at(rule_id, t0), BreakerTransition::Unchanged);
        assert!(matches!(
            b2.record_failure_at(rule_id, t0 + Duration::seconds(1)),
            BreakerTransition::Tripped { .. }
        ));
        assert!(matches!(
            b1.check_admission_at(rule_id, t0 + Duration::seconds(10)),
            BreakerAdmission::Skipped { .. }
        ));

        // Cooldown elapses -> b1 enters HalfOpenProbe, then simulates a dropped/cancelled task.
        let probe1 = t0 + Duration::seconds(301);
        assert!(matches!(
            b1.check_admission_at(rule_id, probe1),
            BreakerAdmission::HalfOpenProbe { .. }
        ));
        // Before stale deadline, b2 is skipped.
        assert!(matches!(
            b2.check_admission_at(rule_id, probe1 + Duration::seconds(60)),
            BreakerAdmission::Skipped { .. }
        ));
        // After stale deadline (cooldown elapsed with no report), b2 is allowed a fresh probe.
        assert!(matches!(
            b2.check_admission_at(rule_id, probe1 + Duration::seconds(300)),
            BreakerAdmission::HalfOpenProbe { .. }
        ));
        assert_eq!(
            b2.record_success_at(rule_id, probe1 + Duration::seconds(301)),
            BreakerTransition::AutoRecovered {
                previous_reason: BreakerTripReason::ConsecutiveFailures,
            }
        );
    }

    #[test]
    fn case_storm_breaker_env_parsing_disable_and_sliding_window_self_clear() {
        let defaults = CaseStormBreakerConfig::parse_env(None, None);
        assert_eq!(defaults.max_new_cases_per_window, 20);
        assert_eq!(defaults.window_secs, 900);

        let custom = CaseStormBreakerConfig::parse_env(Some("12"), Some("600"));
        assert_eq!(custom.max_new_cases_per_window, 12);
        assert_eq!(custom.window_secs, 600);

        // `0` disables case storm throttling cleanly.
        let disabled = CaseStormBreaker::new(CaseStormBreakerConfig::parse_env(Some("0"), None));
        let rule_id = Uuid::new_v4();
        let t0 = DateTime::<Utc>::from_timestamp(1_760_400_000, 0).unwrap();
        for i in 0..50 {
            assert_eq!(
                disabled.check_at(None, rule_id, t0 + Duration::seconds(i)),
                CaseStormDecision::AllowNormal {
                    recovered_from_storm: false,
                    previous_rolled_up_count: 0,
                }
            );
            assert_eq!(disabled.record_new_case_at(None, rule_id, t0 + Duration::seconds(i)), 0);
        }

        // Sliding window test: 2 cases at t=0, 2 cases at t=500 -> cap=4 hit at t=510.
        // At t=901, the first 2 age out leaving 2 < 4 -> self-clears automatically!
        let sliding = CaseStormBreaker::new(
            CaseStormBreakerConfig::default()
                .with_max_new_cases_per_window(4)
                .with_window_secs(900),
        );
        sliding.record_new_case_at(None, rule_id, t0);
        sliding.record_new_case_at(None, rule_id, t0 + Duration::seconds(1));
        sliding.record_new_case_at(None, rule_id, t0 + Duration::seconds(500));
        sliding.record_new_case_at(None, rule_id, t0 + Duration::seconds(501));
        assert!(matches!(
            sliding.check_at(None, rule_id, t0 + Duration::seconds(510)),
            CaseStormDecision::RollUp {
                rolled_up_count: 1,
                newly_activated: true,
                ..
            }
        ));
        assert_eq!(
            sliding.check_at(None, rule_id, t0 + Duration::seconds(902)),
            CaseStormDecision::AllowNormal {
                recovered_from_storm: true,
                previous_rolled_up_count: 1,
            }
        );

        // Tenant extraction helper handles direct, underscore, nested metadata, and missing values.
        assert_eq!(
            extract_alert_tenant_id(&serde_json::json!([{"tenant_id": "acme"}])).as_deref(),
            Some("acme")
        );
        assert_eq!(
            extract_alert_tenant_id(&serde_json::json!([{"_tenant_id": "beta"}])).as_deref(),
            Some("beta")
        );
        assert_eq!(
            extract_alert_tenant_id(&serde_json::json!([{"metadata": {"tenant_id": "gamma"}}]))
                .as_deref(),
            Some("gamma")
        );
        assert_eq!(
            extract_alert_tenant_id(&serde_json::json!([{"src_ip": "10.0.0.1"}])),
            None
        );
    }

    fn make_test_alert(
        rule_id: Uuid,
        matched_events: serde_json::Value,
        source_types: Vec<&str>,
    ) -> Alert {
        Alert {
            id: Uuid::new_v4(),
            rule_id: Some(rule_id),
            rule_name: Some("Brute Force".to_string()),
            rule_query: None,
            severity: crate::models::Severity::High,
            status: crate::models::AlertStatus::New,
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
            source_id: Some(rule_id.to_string()),
            source_types: source_types.into_iter().map(str::to_string).collect(),
        }
    }

    struct RecordingCaseGroupingHook {
        next_case_number: std::sync::atomic::AtomicI64,
        calls: Mutex<Vec<Uuid>>,
        return_new_case: bool,
    }

    impl RecordingCaseGroupingHook {
        fn new(return_new_case: bool) -> Self {
            Self {
                next_case_number: std::sync::atomic::AtomicI64::new(100),
                calls: Mutex::new(Vec::new()),
                return_new_case,
            }
        }

        fn call_count(&self) -> usize {
            self.calls.lock().unwrap().len()
        }
    }

    #[async_trait]
    impl CaseGroupingHook for RecordingCaseGroupingHook {
        async fn group_alert(
            &self,
            alert: &Alert,
            _rule_name: Option<&str>,
            _permissions: Option<AlertCasePermissions>,
        ) -> Result<Option<AlertGrouped>, ExtensionError> {
            self.calls.lock().unwrap().push(alert.id);
            let num = self
                .next_case_number
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Some(AlertGrouped {
                case_id: Uuid::new_v4(),
                case_number: num,
                is_new_case: self.return_new_case,
                notebook_id: None,
            }))
        }
    }

    #[derive(Debug, Clone)]
    struct MockRollupCase {
        id: Uuid,
        case_number: i64,
        visibility: String,
        attached_alert_ids: Vec<Uuid>,
        clamped_before_attach_events: Vec<(Uuid, String)>,
    }

    struct InMemoryStormRollupStore {
        cases: Mutex<HashMap<String, MockRollupCase>>,
        restricted_sources: Mutex<Result<BTreeSet<String>, ()>>,
        next_case_number: std::sync::atomic::AtomicI64,
    }

    impl InMemoryStormRollupStore {
        fn with_restricted(sources: &[&str]) -> Self {
            Self {
                cases: Mutex::new(HashMap::new()),
                restricted_sources: Mutex::new(Ok(sources
                    .iter()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .collect())),
                next_case_number: std::sync::atomic::AtomicI64::new(5000),
            }
        }

        fn with_unavailable_registry() -> Self {
            Self {
                cases: Mutex::new(HashMap::new()),
                restricted_sources: Mutex::new(Err(())),
                next_case_number: std::sync::atomic::AtomicI64::new(5000),
            }
        }

        fn get_case(&self, grouping_key: &str) -> Option<MockRollupCase> {
            self.cases.lock().unwrap().get(grouping_key).cloned()
        }

        fn total_rollup_cases(&self) -> usize {
            self.cases.lock().unwrap().len()
        }
    }

    #[async_trait]
    impl StormRollupStore for InMemoryStormRollupStore {
        async fn attach_alert_to_rollup(
            &self,
            ctx: StormRollupContext<'_>,
        ) -> Result<Option<AlertGrouped>, ExtensionError> {
            let alert_sources = collect_alert_source_types(ctx.alert);
            let restricted_guard = self.restricted_sources.lock().unwrap();
            let vis_decision = evaluate_storm_rollup_visibility(
                &alert_sources,
                ctx.case_permissions.as_ref(),
                restricted_guard.as_ref().map_err(|_| ()),
            );
            drop(restricted_guard);

            let mut cases = self.cases.lock().unwrap();
            if let Some(existing) = cases.get_mut(ctx.grouping_key) {
                if vis_decision.should_clamp_existing_to_private(&existing.visibility) {
                    let prev = existing.visibility.clone();
                    existing.visibility = "private".to_string();
                    existing
                        .clamped_before_attach_events
                        .push((ctx.alert.id, prev));
                }
                existing.attached_alert_ids.push(ctx.alert.id);
                return Ok(Some(AlertGrouped {
                    case_id: existing.id,
                    case_number: existing.case_number,
                    // Intentionally return true from store to verify StormBreakerCaseGroupingHook
                    // forces `is_new_case = false` invariant on roll-up returns.
                    is_new_case: true,
                    notebook_id: None,
                }));
            }

            let id = Uuid::new_v4();
            let case_number = self
                .next_case_number
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let visibility = vis_decision
                .visibility
                .unwrap_or_else(|| "public".to_string());
            cases.insert(
                ctx.grouping_key.to_string(),
                MockRollupCase {
                    id,
                    case_number,
                    visibility,
                    attached_alert_ids: vec![ctx.alert.id],
                    clamped_before_attach_events: Vec::new(),
                },
            );
            Ok(Some(AlertGrouped {
                case_id: id,
                case_number,
                is_new_case: true,
                notebook_id: None,
            }))
        }
    }

    #[test]
    fn tenant_resolution_honors_explicit_context_and_isolates_multitenant_aggregates() {
        // Explicit tenant takes precedence over missing or mismatched event fields (aggregate alerts).
        let aggregate_without_tenant = serde_json::json!([{"src_ip": "10.0.0.1", "count": 42}]);
        assert_eq!(
            resolve_alert_tenant_id(Some("tenant-a"), &aggregate_without_tenant).as_deref(),
            Some("tenant-a")
        );

        // Explicit tenant cannot be spoofed by untrusted matched_events payload.
        let spoofed_event = serde_json::json!([{"tenant_id": "tenant-b"}]);
        assert_eq!(
            resolve_alert_tenant_id(Some("tenant-a"), &spoofed_event).as_deref(),
            Some("tenant-a")
        );

        // Scans past leading events that lack tenant_id.
        let mixed_missing = serde_json::json!([
            {"src_ip": "10.0.0.1"},
            {"metadata": {"tenant_uid": "tenant-c"}}
        ]);
        assert_eq!(
            extract_alert_tenant_id(&mixed_missing).as_deref(),
            Some("tenant-c")
        );

        // Multi-tenant aggregate alert with NO explicit tenant NEVER leaks into one tenant
        // and NEVER silently collapses to global (`None`), and is order-independent.
        let mt_ab = serde_json::json!([
            {"tenant_id": "tenant-a"},
            {"tenant_id": "tenant-b"}
        ]);
        let mt_ba = serde_json::json!([
            {"tenant_id": "tenant-b"},
            {"tenant_id": "tenant-a"}
        ]);
        let resolved_ab = extract_alert_tenant_id(&mt_ab).expect("multi-tenant partition");
        let resolved_ba = extract_alert_tenant_id(&mt_ba).expect("multi-tenant partition");
        assert_eq!(resolved_ab, resolved_ba);
        assert!(resolved_ab.starts_with("multi_tenant:"));
        assert_ne!(resolved_ab, "tenant-a");
        assert_ne!(resolved_ab, "tenant-b");
        assert_ne!(resolved_ab, "global");
    }

    #[test]
    fn evaluate_storm_rollup_visibility_clamps_restricted_and_private_cases() {
        let mut restricted = BTreeSet::new();
        restricted.insert("hr_payroll".to_string());

        // Unrestricted public alert stays public and never clamps.
        let pub_sources: BTreeSet<String> = ["syslog".to_string()].into_iter().collect();
        let d_pub = evaluate_storm_rollup_visibility(&pub_sources, None, Ok(&restricted));
        assert_eq!(d_pub.visibility, None);
        assert!(!d_pub.has_restricted_source);
        assert!(!d_pub.should_clamp_existing_to_private("public"));

        // "audit" source forces private and clamps existing public & group cases.
        let audit_sources: BTreeSet<String> = ["syslog".to_string(), "audit".to_string()]
            .into_iter()
            .collect();
        let d_audit = evaluate_storm_rollup_visibility(&audit_sources, None, Ok(&restricted));
        assert_eq!(d_audit.visibility.as_deref(), Some("private"));
        assert!(d_audit.has_restricted_source);
        assert!(d_audit.should_clamp_existing_to_private("public"));
        assert!(d_audit.should_clamp_existing_to_private("group"));
        assert!(!d_audit.should_clamp_existing_to_private("private"));

        // Registry-restricted source forces private and clamps existing public case.
        let hr_sources: BTreeSet<String> = ["hr_payroll".to_string()].into_iter().collect();
        let d_hr = evaluate_storm_rollup_visibility(&hr_sources, None, Ok(&restricted));
        assert_eq!(d_hr.visibility.as_deref(), Some("private"));
        assert!(d_hr.should_clamp_existing_to_private("public"));

        // Registry unavailable fails CLOSED to private when alert carries source types.
        let d_err = evaluate_storm_rollup_visibility(&pub_sources, None, Err(()));
        assert_eq!(d_err.visibility.as_deref(), Some("private"));
        assert!(d_err.has_restricted_source);
        assert!(d_err.should_clamp_existing_to_private("public"));

        // Private rule visibility clamps existing public/group case even for unrestricted sources.
        let priv_perms = AlertCasePermissions {
            visibility: "private".to_string(),
            ..Default::default()
        };
        let d_priv =
            evaluate_storm_rollup_visibility(&pub_sources, Some(&priv_perms), Ok(&restricted));
        assert_eq!(d_priv.visibility.as_deref(), Some("private"));
        assert!(d_priv.should_clamp_existing_to_private("public"));
        assert!(d_priv.should_clamp_existing_to_private("group"));

        // Group rule visibility clamps existing public case, but keeps existing group case intact.
        let group_perms = AlertCasePermissions {
            visibility: "group".to_string(),
            group_ids: Some(vec![Uuid::new_v4()]),
            ..Default::default()
        };
        let d_grp =
            evaluate_storm_rollup_visibility(&pub_sources, Some(&group_perms), Ok(&restricted));
        assert_eq!(d_grp.visibility.as_deref(), Some("group"));
        assert!(d_grp.should_clamp_existing_to_private("public"));
        assert!(!d_grp.should_clamp_existing_to_private("group"));
    }

    #[tokio::test]
    async fn storm_breaker_hook_enforces_20_case_cap_rolls_up_overflow_isolates_tenants_and_clamps_visibility()
    {
        let inner = Arc::new(RecordingCaseGroupingHook::new(true));
        let breaker = CaseStormBreaker::new(
            CaseStormBreakerConfig::default()
                .with_max_new_cases_per_window(20)
                .with_window_secs(900),
        );
        let store = Arc::new(InMemoryStormRollupStore::with_restricted(&["hr_secrets"]));
        let hook = StormBreakerCaseGroupingHook::new(inner.clone(), breaker.clone())
            .with_rollup_store(store.clone());

        assert!(hook.enforces_case_storm_breaker());

        let rule_id = Uuid::new_v4();
        let t0 = DateTime::<Utc>::from_timestamp(1_760_400_000, 0).unwrap();

        // Alerts 1..=20 for tenant-a create 20 individual cases via inner hook.
        for i in 0..20i64 {
            let alert = make_test_alert(
                rule_id,
                serde_json::json!([{"tenant_id": "tenant-a", "source_type": "syslog"}]),
                vec!["syslog"],
            );
            let res = hook
                .group_alert_at(&alert, Some("SSH Brute Force"), None, None, t0 + Duration::seconds(i))
                .await
                .unwrap()
                .expect("normal case created");
            assert!(res.is_new_case);
        }
        assert_eq!(inner.call_count(), 20);
        assert_eq!(store.total_rollup_cases(), 0);

        // Alert #21 (unrestricted syslog) overflows into ONE public roll-up case with is_new_case == false!
        let alert21 = make_test_alert(
            rule_id,
            serde_json::json!([{"tenant_id": "tenant-a", "source_type": "syslog"}]),
            vec!["syslog"],
        );
        let r21 = hook
            .group_alert_at(
                &alert21,
                Some("SSH Brute Force"),
                None,
                None,
                t0 + Duration::seconds(25),
            )
            .await
            .unwrap()
            .expect("roll-up case returned");
        assert!(!r21.is_new_case, "roll-up must never trigger shadow investigation");
        assert_eq!(inner.call_count(), 20, "inner hook must be bypassed during storm");
        assert_eq!(store.total_rollup_cases(), 1);

        let snap = breaker.snapshot_at(t0 + Duration::seconds(26));
        assert_eq!(snap.len(), 1);
        let grouping_key = snap[0]
            .active_rollup
            .as_ref()
            .unwrap()
            .grouping_key
            .clone();
        assert!(grouping_key.starts_with("storm_rollup:tenant-a:"));
        assert_eq!(store.get_case(&grouping_key).unwrap().visibility, "public");

        // Alert #22 arrives with restricted source "audit" -> attaches to SAME roll-up case AND
        // clamps existing roll-up case visibility from "public" to "private"!
        let alert22_audit = make_test_alert(
            rule_id,
            serde_json::json!([{"tenant_id": "tenant-a", "source_type": "audit"}]),
            vec!["audit"],
        );
        let r22 = hook
            .group_alert_at(
                &alert22_audit,
                Some("SSH Brute Force"),
                None,
                None,
                t0 + Duration::seconds(30),
            )
            .await
            .unwrap()
            .expect("roll-up case reused");
        assert_eq!(r22.case_id, r21.case_id);
        assert_eq!(r22.case_number, r21.case_number);
        assert!(!r22.is_new_case);

        let rollup_after_22 = store.get_case(&grouping_key).unwrap();
        assert_eq!(
            rollup_after_22.visibility, "private",
            "existing public roll-up case MUST clamp to private when audit overflow alert arrives"
        );
        assert_eq!(
            rollup_after_22.clamped_before_attach_events,
            vec![(alert22_audit.id, "public".to_string())]
        );

        // Alerts #23..=#40 all route to the SAME roll-up case (still 1 roll-up case total, stays private).
        for k in 23..=40i64 {
            let alert = make_test_alert(
                rule_id,
                serde_json::json!([{"tenant_id": "tenant-a", "source_type": "syslog"}]),
                vec!["syslog"],
            );
            let r = hook
                .group_alert_at(&alert, Some("SSH Brute Force"), None, None, t0 + Duration::seconds(k))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r.case_id, r21.case_id);
            assert!(!r.is_new_case);
        }
        assert_eq!(inner.call_count(), 20);
        assert_eq!(store.total_rollup_cases(), 1);
        assert_eq!(
            store.get_case(&grouping_key).unwrap().attached_alert_ids.len(),
            20
        );
        assert_eq!(store.get_case(&grouping_key).unwrap().visibility, "private");

        // Tenant B on the SAME rule is 100% isolated and still creates normal cases!
        let tenant_b_alert = make_test_alert(
            rule_id,
            serde_json::json!([{"count": 10}]), // aggregate row with no event tenant_id
            vec!["syslog"],
        );
        let rb = hook
            .group_alert_at(
                &tenant_b_alert,
                Some("SSH Brute Force"),
                None,
                Some("tenant-b"),
                t0 + Duration::seconds(45),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(rb.is_new_case);
        assert_eq!(inner.call_count(), 21);

        // After 15m window clears, tenant-a automatically recovers and resumes normal case creation.
        let recovered_alert = make_test_alert(
            rule_id,
            serde_json::json!([{"tenant_id": "tenant-a", "source_type": "syslog"}]),
            vec!["syslog"],
        );
        let r_rec = hook
            .group_alert_at(
                &recovered_alert,
                Some("SSH Brute Force"),
                None,
                None,
                t0 + Duration::seconds(921),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(r_rec.is_new_case);
        assert_eq!(inner.call_count(), 22);
    }

    #[tokio::test]
    async fn storm_breaker_hook_clamps_on_restricted_snapshot_private_rule_and_registry_failure() {
        let rule_id = Uuid::new_v4();
        let t0 = DateTime::<Utc>::from_timestamp(1_760_400_000, 0).unwrap();

        // Case 1: existing public roll-up case clamped by a restricted_snapshot source.
        {
            let inner = Arc::new(RecordingCaseGroupingHook::new(true));
            let breaker = CaseStormBreaker::new(
                CaseStormBreakerConfig::default()
                    .with_max_new_cases_per_window(1)
                    .with_window_secs(900),
            );
            let store = Arc::new(InMemoryStormRollupStore::with_restricted(&["insider_hr"]));
            let hook = StormBreakerCaseGroupingHook::new(inner, breaker.clone())
                .with_rollup_store(store.clone())
                .with_tenant_id("acme");

            let a1 = make_test_alert(rule_id, serde_json::json!([{"src_ip": "1.1.1.1"}]), vec!["syslog"]);
            let _ = hook.group_alert_at(&a1, Some("R1"), None, None, t0).await.unwrap();
            let a2 = make_test_alert(rule_id, serde_json::json!([{"src_ip": "1.1.1.2"}]), vec!["syslog"]);
            let _ = hook.group_alert_at(&a2, Some("R1"), None, None, t0 + Duration::seconds(1)).await.unwrap();
            let key = breaker.snapshot_at(t0 + Duration::seconds(2))[0]
                .active_rollup
                .as_ref()
                .unwrap()
                .grouping_key
                .clone();
            assert!(key.starts_with("storm_rollup:acme:"));
            assert_eq!(store.get_case(&key).unwrap().visibility, "public");

            let a3_restricted = make_test_alert(
                rule_id,
                serde_json::json!([{"source_type": "Insider_HR"}]),
                vec![],
            );
            let _ = hook
                .group_alert_at(&a3_restricted, Some("R1"), None, None, t0 + Duration::seconds(3))
                .await
                .unwrap();
            assert_eq!(store.get_case(&key).unwrap().visibility, "private");
        }

        // Case 2: existing public roll-up case clamped by private rule case_visibility.
        {
            let inner = Arc::new(RecordingCaseGroupingHook::new(true));
            let breaker = CaseStormBreaker::new(
                CaseStormBreakerConfig::default()
                    .with_max_new_cases_per_window(1)
                    .with_window_secs(900),
            );
            let store = Arc::new(InMemoryStormRollupStore::with_restricted(&[]));
            let hook = StormBreakerCaseGroupingHook::new(inner, breaker.clone())
                .with_rollup_store(store.clone());

            let a1 = make_test_alert(rule_id, serde_json::json!([{}]), vec!["syslog"]);
            let _ = hook.group_alert_at(&a1, Some("R2"), None, Some("t2"), t0).await.unwrap();
            let a2 = make_test_alert(rule_id, serde_json::json!([{}]), vec!["syslog"]);
            let _ = hook.group_alert_at(&a2, Some("R2"), None, Some("t2"), t0 + Duration::seconds(1)).await.unwrap();
            let key = breaker.snapshot_at(t0 + Duration::seconds(2))[0]
                .active_rollup
                .as_ref()
                .unwrap()
                .grouping_key
                .clone();
            assert_eq!(store.get_case(&key).unwrap().visibility, "public");

            let priv_perms = AlertCasePermissions {
                visibility: "private".to_string(),
                ..Default::default()
            };
            let a3_priv = make_test_alert(rule_id, serde_json::json!([{}]), vec!["syslog"]);
            let _ = hook
                .group_alert_at(&a3_priv, Some("R2"), Some(priv_perms), Some("t2"), t0 + Duration::seconds(3))
                .await
                .unwrap();
            assert_eq!(store.get_case(&key).unwrap().visibility, "private");
        }

        // Case 3: fail-closed when restricted registry is unavailable -> new roll-up is private.
        {
            let inner = Arc::new(RecordingCaseGroupingHook::new(true));
            let breaker = CaseStormBreaker::new(
                CaseStormBreakerConfig::default()
                    .with_max_new_cases_per_window(1)
                    .with_window_secs(900),
            );
            let store = Arc::new(InMemoryStormRollupStore::with_unavailable_registry());
            let hook = StormBreakerCaseGroupingHook::new(inner, breaker.clone())
                .with_rollup_store(store.clone());

            let a1 = make_test_alert(rule_id, serde_json::json!([{}]), vec!["syslog"]);
            let _ = hook.group_alert_at(&a1, Some("R3"), None, Some("t3"), t0).await.unwrap();
            let a2 = make_test_alert(rule_id, serde_json::json!([{}]), vec!["syslog"]);
            let _ = hook.group_alert_at(&a2, Some("R3"), None, Some("t3"), t0 + Duration::seconds(1)).await.unwrap();
            let key = breaker.snapshot_at(t0 + Duration::seconds(2))[0]
                .active_rollup
                .as_ref()
                .unwrap()
                .grouping_key
                .clone();
            assert_eq!(store.get_case(&key).unwrap().visibility, "private");
        }
    }
}
