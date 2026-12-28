// SPDX-License-Identifier: AGPL-3.0-or-later

//! Enrichment & external feed freshness monitoring and format-regression safety guards.
//!
//! Prevents silent multi-day staleness caused by upstream export format changes or
//! broken sync jobs:
//! - Tracks per-feed last successful refresh timestamp, last persisted row/entry
//!   count, and consecutive failure count.
//! - Provides a format-regression safety guard (`check_feed_format_regression`)
//!   that refuses to overwrite a previously populated (`> 0` rows) feed file with
//!   0 parsed rows or malformed schema output, preserving the last-known-good feed.
//! - Evaluates feed age against configurable per-kind SLA thresholds (defaults:
//!   24h for IOC / custom enrichment / repo feeds; 7d for GeoIP / MITRE).
//! - Emits bounded-cardinality Prometheus gauges (`nano_feed_staleness_seconds`,
//!   `nano_feed_consecutive_failures`) and deduplicated `PublishHealthEvent`s.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::{error, warn};

use super::types::{HealthCategory, HealthSeverity, PublishHealthEvent};

/// Default staleness SLA for IOC feeds (`ioc.json`, ThreatFox, Tor, IOC lists): 24 hours.
pub const DEFAULT_IOC_SLA_SECS: u64 = 24 * 3600;
/// Default staleness SLA for custom enrichment feeds: 24 hours.
pub const DEFAULT_CUSTOM_ENRICHMENT_SLA_SECS: u64 = 24 * 3600;
/// Default staleness SLA for GeoIP (`ipinfo.mmdb`): 7 days.
pub const DEFAULT_GEOIP_SLA_SECS: u64 = 7 * 24 * 3600;
/// Default staleness SLA for parser / rule repositories: 24 hours.
pub const DEFAULT_REPO_SLA_SECS: u64 = 24 * 3600;
/// Default staleness SLA for MITRE ATT&CK catalog syncs: 7 days.
pub const DEFAULT_MITRE_SLA_SECS: u64 = 7 * 24 * 3600;

/// Consecutive valid-schema empty (`records: []`) upstream syncs required
/// before a previously populated custom enrichment is allowed to withdraw its
/// stale indicators cleanly (prevents single-tick 0-row anomalies from wiping
/// feeds while still allowing intentionally emptied custom lists to clear).
pub const DEFAULT_EMPTY_WITHDRAWAL_THRESHOLD: u32 = 3;

/// Minimum allowed SLA threshold when overridden via environment variables (60 seconds).
const MIN_SLA_SECS: u64 = 60;

/// Upper bound on in-memory tracked feeds to prevent unbounded map growth under churn.
pub const MAX_TRACKED_FEEDS: usize = 1024;

/// Maximum characters retained in a sanitized Prometheus `feed` label.
const MAX_FEED_LABEL_LEN: usize = 64;

/// Maximum bytes retained in stored `last_error` / regression reason summaries.
const MAX_REASON_BYTES: usize = 512;

/// Category of enrichment or external catalog feed tracked for freshness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    /// IP geolocation / ASN database (`ipinfo.mmdb`).
    GeoIp,
    /// Merged or platform IOC threat-intelligence feed (`ioc.json`, `platform_ioc.json`, `ioc_lists.json`).
    Ioc,
    /// Scheduled custom enrichment feed (`custom_<id>.json` / ClickHouse enrichment).
    CustomEnrichment,
    /// External parser repository sync.
    ParserRepo,
    /// External detection rule repository sync.
    RuleRepo,
    /// MITRE ATT&CK catalog synchronization.
    MitreCatalog,
}

impl FeedKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GeoIp => "geoip",
            Self::Ioc => "ioc",
            Self::CustomEnrichment => "custom_enrichment",
            Self::ParserRepo => "parser_repo",
            Self::RuleRepo => "rule_repo",
            Self::MitreCatalog => "mitre_catalog",
        }
    }

    pub fn health_category(self) -> HealthCategory {
        match self {
            Self::ParserRepo => HealthCategory::Parser,
            _ => HealthCategory::Enrichment,
        }
    }
}

/// Configurable per-kind staleness SLA thresholds (seconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedSlaConfig {
    pub geoip_sla_secs: u64,
    pub ioc_sla_secs: u64,
    pub custom_enrichment_sla_secs: u64,
    pub repo_sla_secs: u64,
    pub mitre_sla_secs: u64,
}

impl Default for FeedSlaConfig {
    fn default() -> Self {
        Self {
            geoip_sla_secs: DEFAULT_GEOIP_SLA_SECS,
            ioc_sla_secs: DEFAULT_IOC_SLA_SECS,
            custom_enrichment_sla_secs: DEFAULT_CUSTOM_ENRICHMENT_SLA_SECS,
            repo_sla_secs: DEFAULT_REPO_SLA_SECS,
            mitre_sla_secs: DEFAULT_MITRE_SLA_SECS,
        }
    }
}

impl FeedSlaConfig {
    /// Load SLA overrides from environment variables, clamping to safe lower bounds.
    ///
    /// - `NANO_FEED_STALENESS_GEOIP_SECS` (default 604800 = 7d)
    /// - `NANO_FEED_STALENESS_IOC_SECS` (default 86400 = 24h)
    /// - `NANO_FEED_STALENESS_CUSTOM_SECS` (default 86400 = 24h)
    /// - `NANO_FEED_STALENESS_REPO_SECS` (default 86400 = 24h)
    /// - `NANO_FEED_STALENESS_MITRE_SECS` (default 604800 = 7d)
    pub fn from_env() -> Self {
        let parse = |name: &str, default: u64| -> u64 {
            std::env::var(name)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(|v| v.max(MIN_SLA_SECS))
                .unwrap_or(default)
        };
        Self {
            geoip_sla_secs: parse("NANO_FEED_STALENESS_GEOIP_SECS", DEFAULT_GEOIP_SLA_SECS),
            ioc_sla_secs: parse("NANO_FEED_STALENESS_IOC_SECS", DEFAULT_IOC_SLA_SECS),
            custom_enrichment_sla_secs: parse(
                "NANO_FEED_STALENESS_CUSTOM_SECS",
                DEFAULT_CUSTOM_ENRICHMENT_SLA_SECS,
            ),
            repo_sla_secs: parse("NANO_FEED_STALENESS_REPO_SECS", DEFAULT_REPO_SLA_SECS),
            mitre_sla_secs: parse("NANO_FEED_STALENESS_MITRE_SECS", DEFAULT_MITRE_SLA_SECS),
        }
    }

    pub fn sla_for(&self, kind: FeedKind) -> u64 {
        match kind {
            FeedKind::GeoIp => self.geoip_sla_secs,
            FeedKind::Ioc => self.ioc_sla_secs,
            FeedKind::CustomEnrichment => self.custom_enrichment_sla_secs,
            FeedKind::ParserRepo | FeedKind::RuleRepo => self.repo_sla_secs,
            FeedKind::MitreCatalog => self.mitre_sla_secs,
        }
    }
}

/// Recorded upstream schema/format regression where a previously populated feed
/// suddenly yielded zero valid entries or failed format parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatRegression {
    pub feed_id: String,
    pub detected_at: DateTime<Utc>,
    pub previous_row_count: u64,
    pub observed_raw_records: u64,
    pub observed_valid_rows: u64,
    pub reason: String,
}

/// Verdict returned by [`check_feed_format_regression`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatGuardVerdict {
    /// Safe to persist the new feed snapshot.
    Allow,
    /// Upstream produced 0 valid rows or a format regression against a previously
    /// populated feed (`previous_row_count > 0`). Callers MUST preserve the
    /// last-known-good feed file and alert operators loudly.
    PreserveLastGood(FormatRegression),
}

impl FormatGuardVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Input to the format-regression safety guard.
#[derive(Debug, Clone)]
pub struct FormatGuardInput<'a> {
    pub feed_id: &'a str,
    /// Row/entry count of the currently installed last-known-good feed (`0` if never populated).
    pub previous_good_rows: u64,
    /// Raw record count returned by the upstream fetch/script before key/schema extraction.
    pub observed_raw_records: u64,
    /// Valid parsed entries produced after schema/key extraction.
    pub observed_valid_rows: u64,
    /// Optional explicit schema parse error (e.g. missing `"records"` key or invalid JSON).
    pub schema_error: Option<&'a str>,
    /// True ONLY when an empty write is an intentional withdrawal (e.g. hard expiry or explicit delete).
    pub allow_empty_withdrawal: bool,
    pub now: DateTime<Utc>,
}

/// Evaluate whether replacing a feed file is safe or constitutes a silent format regression.
///
/// Safety rules:
/// 1. Any explicit `schema_error` ALWAYS blocks overwrite (`PreserveLastGood`).
/// 2. If `observed_raw_records > 0` yet `observed_valid_rows == 0`, every record
///    failed key/schema extraction (classic upstream column rename) -> `PreserveLastGood`.
/// 3. If `previous_good_rows > 0` and `observed_valid_rows == 0` and `!allow_empty_withdrawal`,
///    refuse to overwrite the last-known-good feed with an empty file -> `PreserveLastGood`.
pub fn check_feed_format_regression(input: FormatGuardInput<'_>) -> FormatGuardVerdict {
    if let Some(err) = input.schema_error.map(str::trim).filter(|s| !s.is_empty()) {
        return FormatGuardVerdict::PreserveLastGood(FormatRegression {
            feed_id: input.feed_id.to_string(),
            detected_at: input.now,
            previous_row_count: input.previous_good_rows,
            observed_raw_records: input.observed_raw_records,
            observed_valid_rows: input.observed_valid_rows,
            reason: truncate_utf8(
                &format!(
                    "upstream format/schema parsing failed ({err}); preserving last-known-good feed ({} rows)",
                    input.previous_good_rows
                ),
                MAX_REASON_BYTES,
            ),
        });
    }

    if input.observed_raw_records > 0 && input.observed_valid_rows == 0 {
        return FormatGuardVerdict::PreserveLastGood(FormatRegression {
            feed_id: input.feed_id.to_string(),
            detected_at: input.now,
            previous_row_count: input.previous_good_rows,
            observed_raw_records: input.observed_raw_records,
            observed_valid_rows: 0,
            reason: truncate_utf8(
                &format!(
                    "upstream returned {} raw record(s) but 0 parsed valid entries (possible schema/export format change); preserving last-known-good feed ({} rows)",
                    input.observed_raw_records, input.previous_good_rows
                ),
                MAX_REASON_BYTES,
            ),
        });
    }

    if !input.allow_empty_withdrawal && input.previous_good_rows > 0 && input.observed_valid_rows == 0
    {
        return FormatGuardVerdict::PreserveLastGood(FormatRegression {
            feed_id: input.feed_id.to_string(),
            detected_at: input.now,
            previous_row_count: input.previous_good_rows,
            observed_raw_records: input.observed_raw_records,
            observed_valid_rows: 0,
            reason: truncate_utf8(
                &format!(
                    "upstream sync suddenly returned 0 rows after previously producing {} rows (possible upstream format change or empty export); preserving last-known-good feed",
                    input.previous_good_rows
                ),
                MAX_REASON_BYTES,
            ),
        });
    }

    FormatGuardVerdict::Allow
}

/// Snapshot of a tracked feed's refresh state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedRecord {
    pub feed_id: String,
    pub display_name: String,
    pub kind: FeedKind,
    pub enabled: bool,
    /// Optional per-feed SLA override (e.g. `2 * sync_interval_hours` when longer than default).
    pub sla_override_secs: Option<u64>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub last_row_count: Option<u64>,
    pub previous_good_row_count: Option<u64>,
    pub consecutive_failures: u32,
    /// Consecutive valid-schema empty (`records: []`) observations since the
    /// last non-empty refresh.
    #[serde(default)]
    pub consecutive_valid_empty_runs: u32,
    pub format_regression: Option<FormatRegression>,
    pub last_error: Option<String>,
    /// True for pinned static catalogs (such as MITRE ATT&CK v19.1) whose stored
    /// release already matches the compiled-in target with zero failures.
    pub pinned_current: bool,
    /// First time this enabled feed was observed without a successful sync.
    pub first_observed_at: Option<DateTime<Utc>>,
}

impl FeedRecord {
    pub fn new(
        feed_id: impl Into<String>,
        display_name: impl Into<String>,
        kind: FeedKind,
    ) -> Self {
        Self {
            feed_id: feed_id.into(),
            display_name: display_name.into(),
            kind,
            enabled: true,
            sla_override_secs: None,
            last_success_at: None,
            last_attempt_at: None,
            last_row_count: None,
            previous_good_row_count: None,
            consecutive_failures: 0,
            consecutive_valid_empty_runs: 0,
            format_regression: None,
            last_error: None,
            pinned_current: false,
            first_observed_at: None,
        }
    }
}

/// Evaluated freshness status for one feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FeedFreshnessState {
    Disabled,
    Fresh,
    /// Feed is within SLA but recent refresh attempts are failing.
    Failing { consecutive_failures: u32 },
    /// Feed age has exceeded its configured SLA threshold.
    Stale { age_secs: u64, sla_secs: u64 },
    /// Upstream returned 0 rows / failed schema parsing; last-known-good feed preserved.
    FormatRegression {
        previous_rows: u64,
        observed_rows: u64,
    },
}

/// Full evaluation result for one feed at timestamp `now`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedEvaluation {
    pub feed_id: String,
    pub display_name: String,
    pub kind: FeedKind,
    pub state: FeedFreshnessState,
    pub age_secs: Option<u64>,
    pub sla_secs: u64,
    pub last_row_count: Option<u64>,
    pub consecutive_failures: u32,
    pub alert_severity: Option<HealthSeverity>,
    pub summary: String,
}

impl FeedEvaluation {
    /// Whether this evaluation requires an active deduplicated operator health alert.
    pub fn requires_alert(&self) -> bool {
        self.alert_severity.is_some()
    }

    /// Stable deduplication key for `SystemHealthRepository`.
    pub fn dedup_key(&self) -> String {
        let suffix = match self.state {
            FeedFreshnessState::FormatRegression { .. } => "format_regression",
            _ => "stale",
        };
        format!("enrichment:feed:{}:{suffix}", sanitize_metric_label(&self.feed_id))
    }

    /// Build a deduplicated `PublishHealthEvent` when this evaluation is unhealthy.
    pub fn to_health_event(&self, source: &str) -> Option<PublishHealthEvent> {
        let severity = self.alert_severity?;
        let title = match self.state {
            FeedFreshnessState::FormatRegression { .. } => {
                format!(
                    "Feed format regression detected (last-good preserved): {}",
                    self.display_name
                )
            }
            FeedFreshnessState::Stale { .. } => {
                format!("Enrichment feed is stale: {}", self.display_name)
            }
            FeedFreshnessState::Failing { .. } => {
                format!("Enrichment feed refresh failing: {}", self.display_name)
            }
            FeedFreshnessState::Disabled | FeedFreshnessState::Fresh => return None,
        };
        let remediation = match self.state {
            FeedFreshnessState::FormatRegression { .. } => {
                "Inspect the upstream export schema/format change and update the feed parser or script. The last-known-good feed has been preserved on disk so enrichment continues until fixed."
            }
            FeedFreshnessState::Stale { .. } | FeedFreshnessState::Failing { .. } => {
                "Check feed credentials, outbound connectivity, upstream endpoint availability, and recent sync errors in nano."
            }
            FeedFreshnessState::Disabled | FeedFreshnessState::Fresh => "",
        };

        let mut event = PublishHealthEvent::new(
            self.dedup_key(),
            self.kind.health_category(),
            severity,
            title,
            self.summary.clone(),
            "enrichment_feed",
            source,
        );
        event.resource_id = Some(self.feed_id.clone());
        event.resource_name = Some(self.display_name.clone());
        event.diagnostic_context = serde_json::json!({
            "feed_id": self.feed_id,
            "feed_kind": self.kind.as_str(),
            "age_secs": self.age_secs,
            "sla_secs": self.sla_secs,
            "last_row_count": self.last_row_count,
            "consecutive_failures": self.consecutive_failures,
            "state": self.state,
        });
        event.remediation = Some(remediation.to_string());
        Some(event)
    }
}

/// Evaluate a single [`FeedRecord`] against `sla_config` at `now` and emit
/// Prometheus gauges (`nano_feed_staleness_seconds`, `nano_feed_consecutive_failures`).
pub fn evaluate_feed(
    record: &FeedRecord,
    sla_config: &FeedSlaConfig,
    now: DateTime<Utc>,
) -> FeedEvaluation {
    let sla_secs = record
        .sla_override_secs
        .unwrap_or_else(|| sla_config.sla_for(record.kind))
        .max(MIN_SLA_SECS);
    let label = sanitize_metric_label(&record.feed_id);

    if !record.enabled {
        return FeedEvaluation {
            feed_id: record.feed_id.clone(),
            display_name: record.display_name.clone(),
            kind: record.kind,
            state: FeedFreshnessState::Disabled,
            age_secs: None,
            sla_secs,
            last_row_count: record.last_row_count,
            consecutive_failures: 0,
            alert_severity: None,
            summary: format!("Feed '{}' is disabled.", record.display_name),
        };
    }

    let age_secs = record
        .last_success_at
        .map(|ts| now.signed_duration_since(ts).num_seconds().max(0) as u64);

    // Always emit Prometheus gauges for enabled feeds.
    if let Some(age) = age_secs {
        metrics::gauge!("nano_feed_staleness_seconds", "feed" => label.clone()).set(age as f64);
    } else if let Some(first) = record.first_observed_at {
        let elapsed = now.signed_duration_since(first).num_seconds().max(0) as u64;
        metrics::gauge!("nano_feed_staleness_seconds", "feed" => label.clone())
            .set(elapsed as f64);
    }
    metrics::gauge!("nano_feed_consecutive_failures", "feed" => label.clone())
        .set(record.consecutive_failures as f64);
    if let Some(rows) = record.last_row_count {
        metrics::gauge!("nano_feed_last_row_count", "feed" => label).set(rows as f64);
    }

    // 1. Format regression takes highest precedence because the upstream schema broke.
    if let Some(ref reg) = record.format_regression {
        return FeedEvaluation {
            feed_id: record.feed_id.clone(),
            display_name: record.display_name.clone(),
            kind: record.kind,
            state: FeedFreshnessState::FormatRegression {
                previous_rows: reg.previous_row_count,
                observed_rows: reg.observed_valid_rows,
            },
            age_secs,
            sla_secs,
            last_row_count: record.last_row_count,
            consecutive_failures: record.consecutive_failures.max(1),
            alert_severity: Some(HealthSeverity::High),
            summary: format!(
                "Feed '{}' hit a format/schema regression: {} (consecutive failures: {}).",
                record.display_name,
                reg.reason,
                record.consecutive_failures.max(1)
            ),
        };
    }

    // 2. Pinned static catalogs (e.g. MITRE v19.1) that already match the target
    //    release with zero failures and populated rows stay fresh without false paging.
    if record.pinned_current
        && record.consecutive_failures == 0
        && record.last_row_count.unwrap_or(0) > 0
    {
        return FeedEvaluation {
            feed_id: record.feed_id.clone(),
            display_name: record.display_name.clone(),
            kind: record.kind,
            state: FeedFreshnessState::Fresh,
            age_secs,
            sla_secs,
            last_row_count: record.last_row_count,
            consecutive_failures: 0,
            alert_severity: None,
            summary: format!("Feed '{}' is current.", record.display_name),
        };
    }

    // 3. Age exceeds configured SLA threshold (either from last_success_at or
    //    never succeeded past SLA since first_observed_at).
    let effective_stale_age = age_secs.or_else(|| {
        record
            .first_observed_at
            .map(|first| now.signed_duration_since(first).num_seconds().max(0) as u64)
    });

    if let Some(age) = effective_stale_age {
        if age > sla_secs {
            let severity = if age >= sla_secs.saturating_mul(2) || record.consecutive_failures >= 3
            {
                HealthSeverity::Critical
            } else {
                HealthSeverity::High
            };
            let error_suffix = record
                .last_error
                .as_deref()
                .map(|e| format!(" Last error: {e}"))
                .unwrap_or_default();
            let detail = if record.last_success_at.is_some() {
                format!(
                    "Feed '{}' has not refreshed successfully for {} (SLA: {}; consecutive failures: {}).{error_suffix}",
                    record.display_name,
                    format_duration_human(age),
                    format_duration_human(sla_secs),
                    record.consecutive_failures,
                )
            } else {
                format!(
                    "Feed '{}' has never succeeded after {} (SLA: {}; consecutive failures: {}).{error_suffix}",
                    record.display_name,
                    format_duration_human(age),
                    format_duration_human(sla_secs),
                    record.consecutive_failures,
                )
            };
            return FeedEvaluation {
                feed_id: record.feed_id.clone(),
                display_name: record.display_name.clone(),
                kind: record.kind,
                state: FeedFreshnessState::Stale { age_secs: age, sla_secs },
                age_secs,
                sla_secs,
                last_row_count: record.last_row_count,
                consecutive_failures: record.consecutive_failures,
                alert_severity: Some(severity),
                summary: detail,
            };
        }
    }

    // 4. Within SLA age, but accumulating repeated consecutive failures (>= 3).
    if record.consecutive_failures >= 3 {
        let error_suffix = record
            .last_error
            .as_deref()
            .map(|e| format!(" Last error: {e}"))
            .unwrap_or_default();
        return FeedEvaluation {
            feed_id: record.feed_id.clone(),
            display_name: record.display_name.clone(),
            kind: record.kind,
            state: FeedFreshnessState::Failing {
                consecutive_failures: record.consecutive_failures,
            },
            age_secs,
            sla_secs,
            last_row_count: record.last_row_count,
            consecutive_failures: record.consecutive_failures,
            alert_severity: Some(HealthSeverity::Medium),
            summary: format!(
                "Feed '{}' has failed {} consecutive refresh attempt(s).{error_suffix}",
                record.display_name, record.consecutive_failures
            ),
        };
    }

    FeedEvaluation {
        feed_id: record.feed_id.clone(),
        display_name: record.display_name.clone(),
        kind: record.kind,
        state: FeedFreshnessState::Fresh,
        age_secs,
        sla_secs,
        last_row_count: record.last_row_count,
        consecutive_failures: record.consecutive_failures,
        alert_severity: None,
        summary: format!("Feed '{}' is fresh.", record.display_name),
    }
}

/// Bounded in-memory tracker for feed refresh outcomes and format regressions.
///
/// Shared across in-process feed writers (custom enrichments, platform feeds,
/// repo syncs, MITRE syncs) and periodically evaluated by the freshness monitor.
pub struct FeedFreshnessTracker {
    records: Mutex<BTreeMap<String, FeedRecord>>,
    max_entries: usize,
}

impl Default for FeedFreshnessTracker {
    fn default() -> Self {
        Self::new(MAX_TRACKED_FEEDS)
    }
}

impl FeedFreshnessTracker {
    pub fn new(max_entries: usize) -> Self {
        Self {
            records: Mutex::new(BTreeMap::new()),
            max_entries: max_entries.max(16),
        }
    }

    fn ensure_capacity(map: &mut BTreeMap<String, FeedRecord>, max_entries: usize, incoming: &str) {
        if map.contains_key(incoming) || map.len() < max_entries {
            return;
        }
        // Evict the oldest healthy (non-failing, non-regression) entry first, else oldest overall.
        let victim = map
            .iter()
            .filter(|(_, r)| r.format_regression.is_none() && r.consecutive_failures == 0)
            .min_by_key(|(_, r)| r.last_attempt_at.or(r.last_success_at))
            .map(|(k, _)| k.clone())
            .or_else(|| {
                map.iter()
                    .min_by_key(|(_, r)| r.last_attempt_at.or(r.last_success_at))
                    .map(|(k, _)| k.clone())
            });
        if let Some(key) = victim {
            map.remove(&key);
        }
    }

    /// Record a successful feed refresh and reset consecutive failures & format regressions.
    pub fn record_success(
        &self,
        feed_id: &str,
        display_name: &str,
        kind: FeedKind,
        row_count: u64,
        now: DateTime<Utc>,
    ) {
        let mut map = self
            .records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::ensure_capacity(&mut map, self.max_entries, feed_id);
        let entry = map
            .entry(feed_id.to_string())
            .or_insert_with(|| FeedRecord::new(feed_id, display_name, kind));
        entry.display_name = display_name.to_string();
        entry.kind = kind;
        entry.enabled = true;
        entry.last_attempt_at = Some(now);
        entry.last_success_at = Some(now);
        if row_count > 0 {
            entry.previous_good_row_count = Some(row_count);
        } else {
            // Explicit accepted empty withdrawal clears previous_good_row_count so
            // subsequent empty syncs remain cleanly withdrawn.
            entry.previous_good_row_count = Some(0);
        }
        entry.last_row_count = Some(row_count);
        entry.consecutive_failures = 0;
        entry.consecutive_valid_empty_runs = 0;
        entry.format_regression = None;
        entry.last_error = None;

        let label = sanitize_metric_label(feed_id);
        metrics::gauge!("nano_feed_staleness_seconds", "feed" => label.clone()).set(0.0);
        metrics::gauge!("nano_feed_consecutive_failures", "feed" => label.clone()).set(0.0);
        metrics::gauge!("nano_feed_last_row_count", "feed" => label).set(row_count as f64);
    }

    /// Record a failed feed refresh while preserving `last_success_at` and `previous_good_row_count`.
    pub fn record_failure(
        &self,
        feed_id: &str,
        display_name: &str,
        kind: FeedKind,
        error_summary: &str,
        now: DateTime<Utc>,
    ) -> u32 {
        let mut map = self
            .records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::ensure_capacity(&mut map, self.max_entries, feed_id);
        let entry = map
            .entry(feed_id.to_string())
            .or_insert_with(|| FeedRecord::new(feed_id, display_name, kind));
        entry.display_name = display_name.to_string();
        entry.kind = kind;
        entry.enabled = true;
        entry.last_attempt_at = Some(now);
        if entry.first_observed_at.is_none() {
            entry.first_observed_at = Some(now);
        }
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_error = Some(truncate_utf8(error_summary, MAX_REASON_BYTES));
        let count = entry.consecutive_failures;

        let label = sanitize_metric_label(feed_id);
        metrics::gauge!("nano_feed_consecutive_failures", "feed" => label).set(count as f64);
        warn!(
            feed = %feed_id,
            kind = kind.as_str(),
            consecutive_failures = count,
            error = %entry.last_error.as_deref().unwrap_or(""),
            "Enrichment/catalog feed refresh failed"
        );
        count
    }

    /// Record a format/schema regression where the last-known-good feed was preserved.
    pub fn record_format_regression(
        &self,
        display_name: &str,
        kind: FeedKind,
        regression: FormatRegression,
    ) -> u32 {
        let feed_id = regression.feed_id.clone();
        let mut map = self
            .records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::ensure_capacity(&mut map, self.max_entries, &feed_id);
        let entry = map
            .entry(feed_id.clone())
            .or_insert_with(|| FeedRecord::new(&feed_id, display_name, kind));
        entry.display_name = display_name.to_string();
        entry.kind = kind;
        entry.enabled = true;
        entry.last_attempt_at = Some(regression.detected_at);
        if entry.first_observed_at.is_none() {
            entry.first_observed_at = Some(regression.detected_at);
        }
        if regression.previous_row_count > 0 {
            entry.previous_good_row_count = Some(regression.previous_row_count);
            if entry.last_row_count.is_none() {
                entry.last_row_count = Some(regression.previous_row_count);
            }
        }
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_error = Some(regression.reason.clone());
        let count = entry.consecutive_failures;
        let prev = regression.previous_row_count;
        let obs_raw = regression.observed_raw_records;
        let obs_valid = regression.observed_valid_rows;
        if obs_raw > 0 {
            // Non-empty raw payload with 0 valid rows is a schema/column rename,
            // never an intentional empty withdrawal.
            entry.consecutive_valid_empty_runs = 0;
        }
        entry.format_regression = Some(regression);

        let label = sanitize_metric_label(&feed_id);
        metrics::gauge!("nano_feed_consecutive_failures", "feed" => label.clone())
            .set(count as f64);
        metrics::counter!("nano_feed_format_regressions_total", "feed" => label).increment(1);
        error!(
            feed = %feed_id,
            kind = kind.as_str(),
            previous_rows = prev,
            observed_raw_records = obs_raw,
            observed_valid_rows = obs_valid,
            consecutive_failures = count,
            "Feed format regression detected; preserved last-known-good feed without overwriting"
        );
        count
    }

    /// Record a valid-schema empty upstream collection (`records: []`) and return
    /// whether consecutive valid-empty runs have reached `threshold` (permitting
    /// genuine empty withdrawal of an intentionally emptied custom list).
    ///
    /// Never call this when `observed_raw_records > 0` or `schema_error.is_some()`
    /// — schema/column-rename regressions must stay blocked unconditionally.
    pub fn observe_valid_empty_run(
        &self,
        feed_id: &str,
        display_name: &str,
        kind: FeedKind,
        threshold: u32,
        now: DateTime<Utc>,
    ) -> (u32, bool) {
        let mut map = self
            .records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::ensure_capacity(&mut map, self.max_entries, feed_id);
        let entry = map
            .entry(feed_id.to_string())
            .or_insert_with(|| FeedRecord::new(feed_id, display_name, kind));
        entry.display_name = display_name.to_string();
        entry.kind = kind;
        entry.last_attempt_at = Some(now);
        entry.consecutive_valid_empty_runs = entry.consecutive_valid_empty_runs.saturating_add(1);
        let count = entry.consecutive_valid_empty_runs;
        (count, count >= threshold.max(1))
    }

    /// Return the last known good row count for `feed_id`, if recorded.
    pub fn previous_good_rows(&self, feed_id: &str) -> u64 {
        let map = self
            .records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(feed_id)
            .and_then(|r| r.previous_good_row_count)
            .unwrap_or(0)
    }

    /// Snapshot all currently tracked feed records.
    pub fn snapshot(&self) -> Vec<FeedRecord> {
        let map = self
            .records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.values().cloned().collect()
    }

    /// Evaluate all currently tracked feeds at `now`.
    pub fn evaluate_all(&self, sla: &FeedSlaConfig, now: DateTime<Utc>) -> Vec<FeedEvaluation> {
        self.snapshot()
            .iter()
            .map(|r| evaluate_feed(r, sla, now))
            .collect()
    }

    /// Prune tracked feeds matching `prefix` that are no longer in `live_ids`
    /// (for example, after an operator deletes or disables a custom enrichment
    /// or repository). Resets their failure gauges to `0.0` before removal so
    /// Prometheus and the freshness monitor do not alert forever on deleted
    /// resources.
    pub fn remove_stale_with_prefix(
        &self,
        prefix: &str,
        live_ids: &std::collections::BTreeSet<String>,
    ) -> usize {
        let mut map = self
            .records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let stale: Vec<String> = map
            .keys()
            .filter(|k| k.starts_with(prefix) && !live_ids.contains(*k))
            .cloned()
            .collect();
        for key in &stale {
            let label = sanitize_metric_label(key);
            metrics::gauge!("nano_feed_consecutive_failures", "feed" => label).set(0.0);
            map.remove(key);
        }
        stale.len()
    }
}

/// Process-wide shared [`FeedFreshnessTracker`].
pub fn global_feed_freshness_tracker() -> &'static FeedFreshnessTracker {
    static TRACKER: OnceLock<FeedFreshnessTracker> = OnceLock::new();
    TRACKER.get_or_init(FeedFreshnessTracker::default)
}

/// Stable `system_health_events.dedup_key` for a feed's format regression alert.
pub fn feed_format_regression_dedup_key(feed_id: &str) -> String {
    format!(
        "enrichment:feed:{}:format_regression",
        sanitize_metric_label(feed_id)
    )
}

/// Publish a deduplicated format-regression health event directly to PostgreSQL
/// so cross-process producers (`nanosiem-api` manual sync / platform-feed upload
/// and `nanosiem-jobs` schedulers) surface regressions immediately and durably.
pub async fn publish_format_regression_event(
    pool: &sqlx::PgPool,
    feed_id: &str,
    display_name: &str,
    kind: FeedKind,
    regression: &FormatRegression,
    source: &str,
) {
    let mut rec = FeedRecord::new(feed_id, display_name, kind);
    rec.format_regression = Some(regression.clone());
    rec.consecutive_failures = 1;
    rec.last_row_count = Some(regression.previous_row_count);
    let eval = evaluate_feed(&rec, &FeedSlaConfig::default(), regression.detected_at);
    let Some(event) = eval.to_health_event(source) else {
        return;
    };
    let repo = super::repository::SystemHealthRepository::new(pool.clone());
    if let Err(err) = repo.publish(&event).await {
        tracing::debug!(
            feed_id = %feed_id,
            error = %err,
            "Best-effort PG publish for feed format regression failed"
        );
    }
}

/// Resolve a feed's format-regression health event in PostgreSQL after a
/// subsequent successful refresh.
pub async fn resolve_format_regression_event(pool: &sqlx::PgPool, feed_id: &str) {
    let repo = super::repository::SystemHealthRepository::new(pool.clone());
    let key = feed_format_regression_dedup_key(feed_id);
    if let Err(err) = repo.resolve_by_dedup_key(&key).await {
        tracing::debug!(
            feed_id = %feed_id,
            error = %err,
            "Best-effort PG resolve for feed format regression failed"
        );
    }
}

/// Sanitize a feed/integration identifier for bounded-cardinality Prometheus labels
/// and stable dedup keys: lowercase ASCII `[a-z0-9_:-]`, truncated to 64 bytes.
pub fn sanitize_metric_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_FEED_LABEL_LEN));
    for ch in raw.trim().chars() {
        if out.len() >= MAX_FEED_LABEL_LEN {
            break;
        }
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.') {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn format_duration_human(secs: u64) -> String {
    if secs >= 86_400 {
        let days = secs / 86_400;
        let hours = (secs % 86_400) / 3600;
        if hours > 0 {
            format!("{days}d {hours}h")
        } else {
            format!("{days}d")
        }
    } else if secs >= 3600 {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        if mins > 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{hours}h")
        }
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn format_guard_allows_first_time_empty_or_populated_write() {
        let now = Utc::now();
        assert_eq!(
            check_feed_format_regression(FormatGuardInput {
                feed_id: "custom:1",
                previous_good_rows: 0,
                observed_raw_records: 0,
                observed_valid_rows: 0,
                schema_error: None,
                allow_empty_withdrawal: false,
                now,
            }),
            FormatGuardVerdict::Allow
        );
        assert_eq!(
            check_feed_format_regression(FormatGuardInput {
                feed_id: "custom:1",
                previous_good_rows: 500,
                observed_raw_records: 450,
                observed_valid_rows: 450,
                schema_error: None,
                allow_empty_withdrawal: false,
                now,
            }),
            FormatGuardVerdict::Allow
        );
    }

    #[test]
    fn format_guard_blocks_zero_rows_when_previous_feed_was_populated() {
        let now = Utc::now();
        let verdict = check_feed_format_regression(FormatGuardInput {
            feed_id: "custom:threat_feed",
            previous_good_rows: 12_500,
            observed_raw_records: 0,
            observed_valid_rows: 0,
            schema_error: None,
            allow_empty_withdrawal: false,
            now,
        });
        match verdict {
            FormatGuardVerdict::PreserveLastGood(reg) => {
                assert_eq!(reg.previous_row_count, 12_500);
                assert_eq!(reg.observed_valid_rows, 0);
                assert!(reg.reason.contains("preserving last-known-good feed"));
            }
            other => panic!("expected PreserveLastGood, got {other:?}"),
        }
    }

    #[test]
    fn format_guard_blocks_when_raw_records_fail_schema_extraction() {
        let now = Utc::now();
        let verdict = check_feed_format_regression(FormatGuardInput {
            feed_id: "custom:renamed_column",
            previous_good_rows: 0,
            observed_raw_records: 100,
            observed_valid_rows: 0,
            schema_error: None,
            allow_empty_withdrawal: false,
            now,
        });
        assert!(matches!(verdict, FormatGuardVerdict::PreserveLastGood(_)));
    }

    #[test]
    fn format_guard_allows_explicit_hard_expiry_withdrawal() {
        let now = Utc::now();
        assert_eq!(
            check_feed_format_regression(FormatGuardInput {
                feed_id: "platform:threatfox",
                previous_good_rows: 5000,
                observed_raw_records: 0,
                observed_valid_rows: 0,
                schema_error: None,
                allow_empty_withdrawal: true,
                now,
            }),
            FormatGuardVerdict::Allow
        );
    }

    #[test]
    fn evaluate_feed_alerts_when_ioc_or_geoip_exceeds_sla() {
        let now = Utc::now();
        let sla = FeedSlaConfig::default();

        // IOC feed at 23h is fresh.
        let mut ioc = FeedRecord::new("ioc.json", "IOC Feed", FeedKind::Ioc);
        ioc.last_success_at = Some(now - Duration::hours(23));
        ioc.last_row_count = Some(4200);
        let eval_fresh = evaluate_feed(&ioc, &sla, now);
        assert_eq!(eval_fresh.state, FeedFreshnessState::Fresh);
        assert!(!eval_fresh.requires_alert());

        // IOC feed at 25h breaches 24h SLA -> High alert.
        ioc.last_success_at = Some(now - Duration::hours(25));
        let eval_stale = evaluate_feed(&ioc, &sla, now);
        assert!(matches!(eval_stale.state, FeedFreshnessState::Stale { .. }));
        assert_eq!(eval_stale.alert_severity, Some(HealthSeverity::High));
        let health_event = eval_stale.to_health_event("freshness_monitor").unwrap();
        assert_eq!(health_event.category, HealthCategory::Enrichment);
        assert_eq!(health_event.dedup_key, "enrichment:feed:ioc.json:stale");

        // IOC feed at 9 days breaches 2x SLA -> Critical alert.
        ioc.last_success_at = Some(now - Duration::days(9));
        let eval_crit = evaluate_feed(&ioc, &sla, now);
        assert_eq!(eval_crit.alert_severity, Some(HealthSeverity::Critical));

        // GeoIP at 6d is fresh; at 8d breaches 7d SLA.
        let mut geo = FeedRecord::new("ipinfo.mmdb", "IPinfo Lite", FeedKind::GeoIp);
        geo.last_success_at = Some(now - Duration::days(6));
        assert_eq!(evaluate_feed(&geo, &sla, now).state, FeedFreshnessState::Fresh);
        geo.last_success_at = Some(now - Duration::days(8));
        assert!(matches!(
            evaluate_feed(&geo, &sla, now).state,
            FeedFreshnessState::Stale { .. }
        ));
    }

    #[test]
    fn evaluate_feed_handles_pinned_mitre_without_false_positive_and_alerts_on_failure() {
        let now = Utc::now();
        let sla = FeedSlaConfig::default();
        let mut mitre = FeedRecord::new("mitre_attack", "MITRE ATT&CK", FeedKind::MitreCatalog);
        mitre.last_success_at = Some(now - Duration::days(30));
        mitre.last_row_count = Some(650);
        mitre.pinned_current = true;
        assert_eq!(
            evaluate_feed(&mitre, &sla, now).state,
            FeedFreshnessState::Fresh
        );

        // If MITRE is not current and >7d old, it alerts loudly.
        mitre.pinned_current = false;
        mitre.consecutive_failures = 2;
        let eval = evaluate_feed(&mitre, &sla, now);
        assert!(matches!(eval.state, FeedFreshnessState::Stale { .. }));
        assert!(eval.requires_alert());
    }

    #[test]
    fn tracker_records_format_regression_and_clears_on_next_good_sync() {
        let tracker = FeedFreshnessTracker::new(32);
        let t0 = Utc::now();
        tracker.record_success("custom:webmap", "Web Map", FeedKind::CustomEnrichment, 9000, t0);
        assert_eq!(tracker.previous_good_rows("custom:webmap"), 9000);

        let verdict = check_feed_format_regression(FormatGuardInput {
            feed_id: "custom:webmap",
            previous_good_rows: tracker.previous_good_rows("custom:webmap"),
            observed_raw_records: 0,
            observed_valid_rows: 0,
            schema_error: None,
            allow_empty_withdrawal: false,
            now: t0 + Duration::hours(1),
        });
        let FormatGuardVerdict::PreserveLastGood(reg) = verdict else {
            panic!("expected regression");
        };
        let failures = tracker.record_format_regression("Web Map", FeedKind::CustomEnrichment, reg);
        assert_eq!(failures, 1);

        let evals = tracker.evaluate_all(&FeedSlaConfig::default(), t0 + Duration::hours(1));
        assert_eq!(evals.len(), 1);
        assert!(matches!(
            evals[0].state,
            FeedFreshnessState::FormatRegression {
                previous_rows: 9000,
                observed_rows: 0
            }
        ));
        let evt = evals[0].to_health_event("freshness_monitor").unwrap();
        assert_eq!(
            evt.dedup_key,
            "enrichment:feed:custom:webmap:format_regression"
        );

        // Subsequent good sync clears regression and resets consecutive failures.
        tracker.record_success(
            "custom:webmap",
            "Web Map",
            FeedKind::CustomEnrichment,
            9120,
            t0 + Duration::hours(2),
        );
        let evals_after = tracker.evaluate_all(&FeedSlaConfig::default(), t0 + Duration::hours(2));
        assert_eq!(evals_after[0].state, FeedFreshnessState::Fresh);
        assert_eq!(evals_after[0].consecutive_failures, 0);
    }

    #[test]
    fn tracker_enforces_bounded_capacity() {
        let tracker = FeedFreshnessTracker::new(16);
        let now = Utc::now();
        for i in 0..40 {
            tracker.record_success(
                &format!("feed-{i}"),
                &format!("Feed {i}"),
                FeedKind::CustomEnrichment,
                10,
                now + Duration::seconds(i),
            );
        }
        assert!(tracker.snapshot().len() <= 16);
    }

    #[test]
    fn remove_stale_with_prefix_evicts_deleted_feeds_only() {
        let tracker = FeedFreshnessTracker::new(32);
        let now = Utc::now();
        tracker.record_failure(
            "custom_enrichment:deleted-1",
            "Deleted",
            FeedKind::CustomEnrichment,
            "broken",
            now,
        );
        tracker.record_failure(
            "custom_enrichment:live-1",
            "Live",
            FeedKind::CustomEnrichment,
            "transient",
            now,
        );
        tracker.record_success("ioc.json", "IOC", FeedKind::Ioc, 100, now);

        let live: std::collections::BTreeSet<String> =
            ["custom_enrichment:live-1".to_string()].into_iter().collect();
        let removed = tracker.remove_stale_with_prefix("custom_enrichment:", &live);
        assert_eq!(removed, 1);
        let remaining: Vec<String> = tracker.snapshot().into_iter().map(|r| r.feed_id).collect();
        assert_eq!(
            remaining,
            vec![
                "custom_enrichment:live-1".to_string(),
                "ioc.json".to_string(),
            ]
        );
    }

    #[test]
    fn valid_empty_withdrawal_allows_clean_clear_after_threshold_while_blocking_schema_break() {
        let tracker = FeedFreshnessTracker::new(32);
        let t0 = Utc::now();
        tracker.record_success("custom:blocklist", "Blocklist", FeedKind::CustomEnrichment, 50, t0);

        // Runs 1 & 2 of valid empty `records: []`: guarded (allow == false).
        assert_eq!(
            tracker.observe_valid_empty_run(
                "custom:blocklist",
                "Blocklist",
                FeedKind::CustomEnrichment,
                DEFAULT_EMPTY_WITHDRAWAL_THRESHOLD,
                t0 + Duration::minutes(10),
            ),
            (1, false)
        );
        assert_eq!(
            tracker.observe_valid_empty_run(
                "custom:blocklist",
                "Blocklist",
                FeedKind::CustomEnrichment,
                DEFAULT_EMPTY_WITHDRAWAL_THRESHOLD,
                t0 + Duration::minutes(20),
            ),
            (2, false)
        );
        // Run 3: reaches threshold -> allow_empty_withdrawal = true.
        assert_eq!(
            tracker.observe_valid_empty_run(
                "custom:blocklist",
                "Blocklist",
                FeedKind::CustomEnrichment,
                DEFAULT_EMPTY_WITHDRAWAL_THRESHOLD,
                t0 + Duration::minutes(30),
            ),
            (3, true)
        );
        // Even with allow_empty_withdrawal = true, a schema/column rename (`raw > 0 && valid == 0`)
        // MUST STILL be refused unconditionally!
        let renamed_verdict = check_feed_format_regression(FormatGuardInput {
            feed_id: "custom:blocklist",
            previous_good_rows: 50,
            observed_raw_records: 50,
            observed_valid_rows: 0,
            schema_error: None,
            allow_empty_withdrawal: true,
            now: t0 + Duration::minutes(30),
        });
        assert!(matches!(renamed_verdict, FormatGuardVerdict::PreserveLastGood(_)));

        // Genuine empty withdrawal (`raw == 0 && valid == 0 && allow_empty_withdrawal == true`) succeeds!
        let genuine_empty = check_feed_format_regression(FormatGuardInput {
            feed_id: "custom:blocklist",
            previous_good_rows: 50,
            observed_raw_records: 0,
            observed_valid_rows: 0,
            schema_error: None,
            allow_empty_withdrawal: true,
            now: t0 + Duration::minutes(30),
        });
        assert_eq!(genuine_empty, FormatGuardVerdict::Allow);

        // Recording the accepted 0-row withdrawal clears `previous_good_rows` to 0.
        tracker.record_success(
            "custom:blocklist",
            "Blocklist",
            FeedKind::CustomEnrichment,
            0,
            t0 + Duration::minutes(30),
        );
        assert_eq!(tracker.previous_good_rows("custom:blocklist"), 0);
    }
}
