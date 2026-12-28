// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-source health alert rules ("Tell me when" on Source Detail, NAN-6187).
//!
//! Stores and evaluates three per-source health alert conditions:
//! 1. Silent for `silent_minutes` (`5..=10080`, default `30`).
//! 2. Volume leaves the 7-day learned normal range (2+ consecutive settled hours
//!    below or above band once >=3 days observed).
//! 3. Parse failure rate exceeds `parse_failure_pct` (`0.1..=100.0`, default `2.0`)
//!    for deployed sources with >= `MIN_PARSE_FAILURE_SAMPLE_EVENTS` recent events.
//!
//! All PostgreSQL reads fail open on SQLSTATE `42P01` (undefined_table) for
//! N-1 compatibility before migration `447_log_source_health_alerts.sql` applies.

use std::collections::HashSet;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

use super::health_series::{ParseRateSample, SmartSourceHealthState, SourceVolumeHealth};
use super::types::LogSource;
use crate::models::notification::NotificationType;

pub const DEFAULT_SILENT_MINUTES: i32 = 30;
pub const MIN_SILENT_MINUTES: i32 = 5;
pub const MAX_SILENT_MINUTES: i32 = 10_080;

pub const DEFAULT_PARSE_FAILURE_PCT: f64 = 2.0;
pub const MIN_PARSE_FAILURE_PCT: f64 = 0.1;
pub const MAX_PARSE_FAILURE_PCT: f64 = 100.0;

/// Minimum recent-window event volume required before firing a parse-failure alert
/// so a single bad event out of 1 never fires a 100% alert (NAN-6187 P2-7).
pub const MIN_PARSE_FAILURE_SAMPLE_EVENTS: u64 = 20;

/// Recent evaluation window (hours) for ClickHouse `parser_health_5m` parse-failure alerts
/// so fixing a parser clears the alert promptly instead of re-alerting for 24h (NAN-6187 P2-7).
pub const RECENT_PARSE_WINDOW_HOURS: i64 = 2;

/// Minimum minutes between consecutive dispatches of the same alert kind per source.
pub const DEFAULT_ALERT_COOLDOWN_MINUTES: i64 = 60;

/// Short retry backoff (minutes) when a webhook channel delivery fails transiently (NAN-6187 P1-1).
pub const FAILED_DELIVERY_RETRY_BACKOFF_MINUTES: i64 = 5;

/// Small jitter grace (seconds) so a 5-minute monitor tick does not slip a 60m cooldown
/// to 65m due to leader-fence latency (NAN-6187 P3).
pub const COOLDOWN_JITTER_GRACE_SECS: i64 = 30;

/// Tolerance (seconds) for modest Rust <-> PostgreSQL wall-clock skew when comparing
/// `last_*_delivered_at` against `health_issue_tracker.first_detected_at` (NAN-6187 P2-1).
pub const EPISODE_CLOCK_SKEW_GRACE_SECS: i64 = 30;

/// `health_issue_tracker.issue_type` shared by all per-source health alert episodes.
pub const HEALTH_ALERT_ISSUE_TYPE: &str = "log_source_health_alert";

/// Deterministic per-episode incident UUID derived from `(tracker_row_id, first_detected_at)`.
///
/// `health_issue_tracker` reuses a row's `id` when an issue resolves and later reopens
/// with a new `first_detected_at`. Hashing both produces one stable `health_event_id`
/// for the trigger + retries + resolution of the same outage episode while guaranteeing
/// a brand-new `health_event_id`, PagerDuty `dedup_key`, and `idempotency_key` if a
/// distinct outage occurs later.
pub fn episode_incident_id(tracker_row_id: Uuid, first_detected_at: DateTime<Utc>) -> Uuid {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"nano:log_source_health_alert:episode:v1:");
    hasher.update(tracker_row_id.as_bytes());
    hasher.update(first_detected_at.timestamp_micros().to_be_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version (5) and variant (10xx) bits for a valid deterministic UUID.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// Which of the three per-source health alert rules fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogSourceHealthAlertKind {
    Silent,
    VolumeAnomaly,
    ParseFailure,
}

impl LogSourceHealthAlertKind {
    pub const ALL: [Self; 3] = [Self::Silent, Self::VolumeAnomaly, Self::ParseFailure];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Silent => "silent",
            Self::VolumeAnomaly => "volume_anomaly",
            Self::ParseFailure => "parse_failure",
        }
    }

    /// Stable `health_issue_tracker.issue_key` for one `(source, alert_kind)` episode.
    pub fn issue_key(self, log_source_id: Uuid) -> String {
        format!("{log_source_id}:{}", self.as_str())
    }

    /// Parse a `health_issue_tracker.issue_key` produced by [`Self::issue_key`].
    pub fn parse_issue_key(issue_key: &str) -> Option<(Uuid, Self)> {
        let (id_str, kind_str) = issue_key.split_once(':')?;
        let id = Uuid::parse_str(id_str).ok()?;
        let kind = match kind_str {
            "silent" => Self::Silent,
            "volume_anomaly" => Self::VolumeAnomaly,
            "parse_failure" => Self::ParseFailure,
            _ => return None,
        };
        Some((id, kind))
    }

    pub fn notification_type(self) -> NotificationType {
        match self {
            Self::Silent => NotificationType::DataFeedStale,
            Self::VolumeAnomaly | Self::ParseFailure => NotificationType::System,
        }
    }

    pub fn resolved_title(self, source_name: &str) -> String {
        match self {
            Self::Silent => format!("Resolved: Log source receiving again: {source_name}"),
            Self::VolumeAnomaly => format!("Resolved: Volume back to normal: {source_name}"),
            Self::ParseFailure => format!("Resolved: Parse failures recovered: {source_name}"),
        }
    }

    pub fn resolved_message(self, source_name: &str) -> String {
        match self {
            Self::Silent => format!("Events are arriving again for '{source_name}'."),
            Self::VolumeAnomaly => {
                format!("Event volume for '{source_name}' has returned to its 7-day normal range.")
            }
            Self::ParseFailure => {
                format!("Parse failure rate for '{source_name}' is back within its threshold.")
            }
        }
    }
}

/// Persisted per-source health alert configuration (`GET` / `PUT /api/log-sources/{id}/health-alerts`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LogSourceHealthAlertConfig {
    #[serde(with = "crate::typeid::log_source")]
    #[schema(value_type = String)]
    pub log_source_id: Uuid,
    pub silent_enabled: bool,
    pub silent_minutes: i32,
    pub volume_anomaly_enabled: bool,
    pub parse_failure_enabled: bool,
    pub parse_failure_pct: f64,
    #[serde(default, with = "crate::typeid::webhook::opt")]
    #[schema(value_type = Option<String>)]
    pub notification_channel_id: Option<Uuid>,
    /// Display name of the selected notification channel (from `webhooks`), if configured.
    #[serde(default)]
    pub notification_channel_name: Option<String>,
    pub last_silent_alert_at: Option<DateTime<Utc>>,
    pub last_volume_alert_at: Option<DateTime<Utc>>,
    pub last_parse_alert_at: Option<DateTime<Utc>>,
    /// Timestamp of the last SUCCESSFUL notification channel delivery per kind (NAN-6187 P2-1).
    /// Distinct from `last_*_alert_at` (which throttles attempts/retry backoff) so failed
    /// deliveries keep retrying for the full outage and never trigger phantom `"resolved"` sends.
    #[serde(default)]
    pub last_silent_delivered_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_volume_delivered_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_parse_delivered_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

impl LogSourceHealthAlertConfig {
    /// Clean defaults returned when no row has been saved yet (or pre-migration 447).
    pub fn default_for(log_source_id: Uuid) -> Self {
        Self {
            log_source_id,
            silent_enabled: false,
            silent_minutes: DEFAULT_SILENT_MINUTES,
            volume_anomaly_enabled: false,
            parse_failure_enabled: false,
            parse_failure_pct: DEFAULT_PARSE_FAILURE_PCT,
            notification_channel_id: None,
            notification_channel_name: None,
            last_silent_alert_at: None,
            last_volume_alert_at: None,
            last_parse_alert_at: None,
            last_silent_delivered_at: None,
            last_volume_delivered_at: None,
            last_parse_delivered_at: None,
            updated_at: None,
        }
    }

    pub fn any_enabled(&self) -> bool {
        self.silent_enabled || self.volume_anomaly_enabled || self.parse_failure_enabled
    }

    pub fn is_kind_enabled(&self, kind: LogSourceHealthAlertKind) -> bool {
        match kind {
            LogSourceHealthAlertKind::Silent => self.silent_enabled,
            LogSourceHealthAlertKind::VolumeAnomaly => self.volume_anomaly_enabled,
            LogSourceHealthAlertKind::ParseFailure => self.parse_failure_enabled,
        }
    }

    pub fn last_alert_at(&self, kind: LogSourceHealthAlertKind) -> Option<DateTime<Utc>> {
        match kind {
            LogSourceHealthAlertKind::Silent => self.last_silent_alert_at,
            LogSourceHealthAlertKind::VolumeAnomaly => self.last_volume_alert_at,
            LogSourceHealthAlertKind::ParseFailure => self.last_parse_alert_at,
        }
    }

    pub fn last_delivered_at(&self, kind: LogSourceHealthAlertKind) -> Option<DateTime<Utc>> {
        match kind {
            LogSourceHealthAlertKind::Silent => self.last_silent_delivered_at,
            LogSourceHealthAlertKind::VolumeAnomaly => self.last_volume_delivered_at,
            LogSourceHealthAlertKind::ParseFailure => self.last_parse_delivered_at,
        }
    }
}

/// Request payload for `PUT /api/log-sources/{id}/health-alerts`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateLogSourceHealthAlertRequest {
    pub silent_enabled: bool,
    pub silent_minutes: i32,
    pub volume_anomaly_enabled: bool,
    pub parse_failure_enabled: bool,
    pub parse_failure_pct: f64,
    #[serde(default, with = "crate::typeid::webhook::opt")]
    #[schema(value_type = Option<String>)]
    pub notification_channel_id: Option<Uuid>,
}

impl UpdateLogSourceHealthAlertRequest {
    /// Validate alert threshold bounds strictly before persisting.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_SILENT_MINUTES..=MAX_SILENT_MINUTES).contains(&self.silent_minutes) {
            return Err(format!(
                "silent_minutes must be between {MIN_SILENT_MINUTES} and {MAX_SILENT_MINUTES}"
            ));
        }
        if !self.parse_failure_pct.is_finite()
            || !(MIN_PARSE_FAILURE_PCT..=MAX_PARSE_FAILURE_PCT).contains(&self.parse_failure_pct)
        {
            return Err(format!(
                "parse_failure_pct must be between {MIN_PARSE_FAILURE_PCT} and {MAX_PARSE_FAILURE_PCT}"
            ));
        }
        Ok(())
    }
}

/// Metadata returned when validating a selected notification channel (`webhooks`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationChannelInfo {
    pub name: String,
    pub enabled: bool,
    pub channel_type: String,
}

/// One alert condition currently firing for a source during background evaluation.
#[derive(Debug, Clone, PartialEq)]
pub struct TriggeredSourceHealthAlert {
    pub log_source_id: Uuid,
    pub log_source_name: String,
    pub kind: LogSourceHealthAlertKind,
    pub notification_type: NotificationType,
    pub severity: &'static str,
    pub title: String,
    pub message: String,
    pub matched_event_count: Option<i64>,
    pub notification_channel_id: Option<Uuid>,
    pub metadata: serde_json::Value,
}

/// Effective cooldown duration subtracting the tick-jitter grace window.
pub fn effective_cooldown_secs(cooldown_minutes: i64) -> i64 {
    (cooldown_minutes.max(1) * 60 - COOLDOWN_JITTER_GRACE_SECS).max(60)
}

/// Returns `true` if `last_fired_at` is absent or at least the jitter-adjusted
/// cooldown window before `now`.
pub fn cooldown_elapsed(
    last_fired_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    cooldown_minutes: i64,
) -> bool {
    let cooldown = Duration::seconds(effective_cooldown_secs(cooldown_minutes));
    match last_fired_at {
        None => true,
        Some(prev) => now.signed_duration_since(prev) >= cooldown,
    }
}

/// Compute the rewound attempt timestamp that makes the next retry eligible
/// `retry_backoff_minutes` after `now` under `cooldown_minutes` (NAN-6187 P1-1/P2-1).
pub fn compute_retry_backoff_timestamp(
    now: DateTime<Utc>,
    cooldown_minutes: i64,
    retry_backoff_minutes: i64,
) -> DateTime<Utc> {
    let rewind_secs =
        (effective_cooldown_secs(cooldown_minutes) - retry_backoff_minutes.max(1) * 60).max(0);
    now - Duration::seconds(rewind_secs)
}

/// Returns `true` iff a notification channel delivery actually succeeded for the
/// episode starting at `episode_started` (with 30s clock-skew grace; NAN-6187 P2-1).
/// Strictly reads `last_*_delivered_at`, never the attempt-throttle `last_*_alert_at`.
pub fn episode_was_delivered(
    last_delivered_at: Option<DateTime<Utc>>,
    episode_started: DateTime<Utc>,
) -> bool {
    last_delivered_at
        .is_some_and(|ts| ts >= episode_started - Duration::seconds(EPISODE_CLOCK_SKEW_GRACE_SECS))
}

/// Returns `true` when `recent_parse` carries enough recent events
/// (`>= MIN_PARSE_FAILURE_SAMPLE_EVENTS`) to judge parse health conclusively
/// (either triggering a new alert OR resolving an open episode; NAN-6187 P2-2).
pub fn parse_sample_is_conclusive(recent_parse: Option<ParseRateSample>) -> bool {
    recent_parse.is_some_and(|s| {
        s.attempts >= MIN_PARSE_FAILURE_SAMPLE_EVENTS && s.parsed_pct.is_finite()
    })
}

/// Whether an open `health_issue_tracker` episode whose condition is not actively
/// triggering on this tick should resolve or stay held due to insufficient evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpisodeResolutionDecision {
    Resolve,
    HoldInsufficientEvidence,
}

/// Decide whether an open episode for `kind` has conclusive evidence of recovery
/// (NAN-6187 P2-2: when traffic drops below 20 recent events or parse telemetry is
/// unavailable, hold an open `ParseFailure` episode instead of falsely resolving).
pub fn decide_episode_resolution(
    kind: LogSourceHealthAlertKind,
    parse_telemetry_ok: bool,
    recent_parse: Option<ParseRateSample>,
) -> EpisodeResolutionDecision {
    match kind {
        LogSourceHealthAlertKind::ParseFailure => {
            if parse_telemetry_ok && parse_sample_is_conclusive(recent_parse) {
                EpisodeResolutionDecision::Resolve
            } else {
                EpisodeResolutionDecision::HoldInsufficientEvidence
            }
        }
        LogSourceHealthAlertKind::Silent | LogSourceHealthAlertKind::VolumeAnomaly => {
            EpisodeResolutionDecision::Resolve
        }
    }
}

/// Evaluate which of a source's enabled health alert conditions are CURRENTLY
/// violated right now (pure, independent of cooldowns so callers can drive both
/// episode open/dedup AND episode recovery/auto-resolve cleanly; NAN-6187 P1-3).
pub fn evaluate_active_health_conditions(
    source: &LogSource,
    rule: &LogSourceHealthAlertConfig,
    volume: &SourceVolumeHealth,
    recent_parse: Option<ParseRateSample>,
    now: DateTime<Utc>,
) -> Vec<TriggeredSourceHealthAlert> {
    let mut out = Vec::new();
    if source.kind == "enrichment" {
        return out;
    }
    // Deliberately paused sources never fire alerts.
    if source.deployed && !source.enabled {
        return out;
    }
    // Undeployed drafts are still being set up; never page on silent/volume/parse.
    if !source.deployed {
        return out;
    }

    // 1. Silent alert (deployed + enabled sources only).
    if rule.silent_enabled {
        let threshold_mins = rule.silent_minutes.clamp(MIN_SILENT_MINUTES, MAX_SILENT_MINUTES) as i64;
        let (is_silent, detail) = match volume.last_event_at {
            Some(last) => {
                let elapsed = now.signed_duration_since(last).num_minutes().max(0);
                if elapsed >= threshold_mins {
                    let duration_text = if elapsed >= 48 * 60 {
                        format!("{} days", elapsed / (24 * 60))
                    } else if elapsed >= 120 {
                        format!("{} hours", elapsed / 60)
                    } else {
                        format!("{elapsed} minutes")
                    };
                    (
                        true,
                        format!(
                            "No events received for '{}' in {} (threshold: {} minutes).",
                            source.name, duration_text, threshold_mins
                        ),
                    )
                } else {
                    (false, String::new())
                }
            }
            None => {
                // Grace window: do not alert on a newly deployed source until
                // `silent_minutes` have elapsed since it FIRST went live
                // (`first_deployed_at`, never reset by redeploy/deploy-all; NAN-6187 P2-4).
                let live_since = source.first_live_at();
                let elapsed = now.signed_duration_since(live_since).num_minutes().max(0);
                if elapsed >= threshold_mins {
                    let msg = if volume.health_state == SmartSourceHealthState::NeverSent {
                        format!(
                            "No events have been received for '{}' since it went live (threshold: {} minutes).",
                            source.name, threshold_mins
                        )
                    } else {
                        format!(
                            "No events received for '{}' in the last 7 days (threshold: {} minutes).",
                            source.name, threshold_mins
                        )
                    };
                    (true, msg)
                } else {
                    (false, String::new())
                }
            }
        };

        if is_silent {
            out.push(TriggeredSourceHealthAlert {
                log_source_id: source.id,
                log_source_name: source.name.clone(),
                kind: LogSourceHealthAlertKind::Silent,
                notification_type: LogSourceHealthAlertKind::Silent.notification_type(),
                severity: "high",
                title: format!("Log source silent: {}", source.name),
                message: detail,
                matched_event_count: None,
                notification_channel_id: rule.notification_channel_id,
                metadata: serde_json::json!({
                    "log_source_id": crate::typeid::encode(crate::typeid::log_source::PREFIX, &source.id),
                    "log_source_name": source.name,
                    "alert_kind": LogSourceHealthAlertKind::Silent.as_str(),
                    "alert_state": "silent",
                    "silent_minutes": threshold_mins,
                    "last_event_at": volume.last_event_at,
                }),
            });
        }
    }

    // 2. Volume anomaly alert (deployed + enabled + learned 7-day baseline ready).
    if rule.volume_anomaly_enabled && volume.normal_range_ready && volume.volume_anomaly_active {
        let direction = volume.volume_anomaly_direction.unwrap_or("drop");
        let (title, message) = if direction == "spike" {
            let cur = volume
                .current_rate_per_min
                .map(|r| format!("{r:.1}/min"))
                .unwrap_or_else(|| "elevated".to_string());
            let norm = volume
                .normal_rate_per_min
                .map(|r| format!("{r:.1}/min"))
                .unwrap_or_else(|| "normal".to_string());
            (
                format!("Volume spike: {}", source.name),
                format!(
                    "Volume for '{}' surged above its 7-day normal range (current ~{}, normal ~{}).",
                    source.name, cur, norm
                ),
            )
        } else {
            // NAN-6187 P2-10/P3: strictly use volume_drop_reason, never volume.health_reason
            // (which can carry a parse-failure string when both happen concurrently).
            let msg = volume.volume_drop_reason.clone().unwrap_or_else(|| {
                format!(
                    "Volume for '{}' fell below its 7-day normal range.",
                    source.name
                )
            });
            (format!("Volume dropped: {}", source.name), msg)
        };
        out.push(TriggeredSourceHealthAlert {
            log_source_id: source.id,
            log_source_name: source.name.clone(),
            kind: LogSourceHealthAlertKind::VolumeAnomaly,
            notification_type: LogSourceHealthAlertKind::VolumeAnomaly.notification_type(),
            severity: "high",
            title,
            message,
            matched_event_count: None,
            notification_channel_id: rule.notification_channel_id,
            metadata: serde_json::json!({
                "log_source_id": crate::typeid::encode(crate::typeid::log_source::PREFIX, &source.id),
                "log_source_name": source.name,
                "alert_kind": LogSourceHealthAlertKind::VolumeAnomaly.as_str(),
                "direction": direction,
                "baseline_days_observed": volume.baseline_days_observed,
                "current_rate_per_min": volume.current_rate_per_min,
                "normal_rate_per_min": volume.normal_rate_per_min,
            }),
        });
    }

    // 3. Parse failure alert (NAN-6187 P2-7): deployed sources only, recent window,
    //    and minimum sample volume floor (>= 20 events) so 1/1 never pages and
    //    fixing a parser resolves the alert promptly.
    if rule.parse_failure_enabled {
        if let Some(sample) = recent_parse {
            if sample.attempts >= MIN_PARSE_FAILURE_SAMPLE_EVENTS && sample.parsed_pct.is_finite() {
                let fail_pct = (100.0 - sample.parsed_pct.clamp(0.0, 100.0)).max(0.0);
                if fail_pct > rule.parse_failure_pct {
                    let window_label = if sample.window_hours == 1 {
                        "last hour".to_string()
                    } else {
                        format!("last {} hours", sample.window_hours)
                    };
                    out.push(TriggeredSourceHealthAlert {
                        log_source_id: source.id,
                        log_source_name: source.name.clone(),
                        kind: LogSourceHealthAlertKind::ParseFailure,
                        notification_type: LogSourceHealthAlertKind::ParseFailure.notification_type(),
                        severity: "medium",
                        title: format!("Parse failures elevated: {}", source.name),
                        message: format!(
                            "{fail_pct:.1}% of events ({} of {}) for '{}' failed to parse in the {} (threshold: {:.1}%).",
                            sample.failed,
                            sample.attempts,
                            source.name,
                            window_label,
                            rule.parse_failure_pct
                        ),
                        matched_event_count: Some(sample.failed.min(i64::MAX as u64) as i64),
                        notification_channel_id: rule.notification_channel_id,
                        metadata: serde_json::json!({
                            "log_source_id": crate::typeid::encode(crate::typeid::log_source::PREFIX, &source.id),
                            "log_source_name": source.name,
                            "alert_kind": LogSourceHealthAlertKind::ParseFailure.as_str(),
                            "parsed_pct": sample.parsed_pct,
                            "parse_failure_pct": fail_pct,
                            "threshold_pct": rule.parse_failure_pct,
                            "sample_events": sample.attempts,
                            "failed_events": sample.failed,
                            "window_hours": sample.window_hours,
                        }),
                    });
                }
            }
        }
    }

    out
}

/// Cooldown-filtered view of [`evaluate_active_health_conditions`].
pub fn evaluate_health_alert_triggers(
    source: &LogSource,
    rule: &LogSourceHealthAlertConfig,
    volume: &SourceVolumeHealth,
    recent_parse: Option<ParseRateSample>,
    now: DateTime<Utc>,
    cooldown_minutes: i64,
) -> Vec<TriggeredSourceHealthAlert> {
    evaluate_active_health_conditions(source, rule, volume, recent_parse, now)
        .into_iter()
        .filter(|t| cooldown_elapsed(rule.last_alert_at(t.kind), now, cooldown_minutes))
        .collect()
}

#[derive(Debug, Error)]
pub enum HealthAlertRepoError {
    #[error("Health alert rules table is not yet migrated")]
    TableNotMigrated,
    #[error("Log source not found")]
    LogSourceNotFound,
    #[error("Selected notification channel does not exist")]
    ChannelNotFound,
    #[error("Database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Returns `true` when PostgreSQL reported SQLSTATE `42P01` (`undefined_table`),
/// enabling clean N-1 fail-open behavior before migration 447 applies.
pub fn is_undefined_table_error(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("42P01")
    )
}

fn map_upsert_error(err: sqlx::Error) -> HealthAlertRepoError {
    if is_undefined_table_error(&err) {
        return HealthAlertRepoError::TableNotMigrated;
    }
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23503") {
            let constraint = db_err.constraint().unwrap_or_default();
            if constraint.contains("notification_channel") || constraint.contains("webhook") {
                return HealthAlertRepoError::ChannelNotFound;
            }
            return HealthAlertRepoError::LogSourceNotFound;
        }
    }
    HealthAlertRepoError::Database(err)
}

#[derive(Clone)]
pub struct LogSourceHealthAlertRepository {
    pool: PgPool,
}

impl LogSourceHealthAlertRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    fn row_to_config(row: &sqlx::postgres::PgRow) -> LogSourceHealthAlertConfig {
        LogSourceHealthAlertConfig {
            log_source_id: row.get("log_source_id"),
            silent_enabled: row.get("silent_enabled"),
            silent_minutes: row.get("silent_minutes"),
            volume_anomaly_enabled: row.get("volume_anomaly_enabled"),
            parse_failure_enabled: row.get("parse_failure_enabled"),
            parse_failure_pct: row.get("parse_failure_pct"),
            notification_channel_id: row.get("notification_channel_id"),
            notification_channel_name: row.try_get("notification_channel_name").ok().flatten(),
            last_silent_alert_at: row.get("last_silent_alert_at"),
            last_volume_alert_at: row.get("last_volume_alert_at"),
            last_parse_alert_at: row.get("last_parse_alert_at"),
            last_silent_delivered_at: row.try_get("last_silent_delivered_at").ok().flatten(),
            last_volume_delivered_at: row.try_get("last_volume_delivered_at").ok().flatten(),
            last_parse_delivered_at: row.try_get("last_parse_delivered_at").ok().flatten(),
            updated_at: row.get("updated_at"),
        }
    }

    /// Fetch alert settings for one log source, returning defaults when no row
    /// exists yet OR when migration 447 has not been applied yet (`42P01`).
    pub async fn get(
        &self,
        log_source_id: Uuid,
    ) -> Result<LogSourceHealthAlertConfig, HealthAlertRepoError> {
        let result = sqlx::query(
            r#"
            SELECT a.log_source_id,
                   a.silent_enabled,
                   a.silent_minutes,
                   a.volume_anomaly_enabled,
                   a.parse_failure_enabled,
                   a.parse_failure_pct,
                   a.notification_channel_id,
                   w.name AS notification_channel_name,
                   a.last_silent_alert_at,
                   a.last_volume_alert_at,
                   a.last_parse_alert_at,
                   a.last_silent_delivered_at,
                   a.last_volume_delivered_at,
                   a.last_parse_delivered_at,
                   a.updated_at
            FROM log_source_health_alerts a
            LEFT JOIN webhooks w ON w.id = a.notification_channel_id
            WHERE a.log_source_id = $1
            "#,
        )
        .bind(log_source_id)
        .fetch_optional(&self.pool)
        .await;

        match result {
            Ok(Some(row)) => Ok(Self::row_to_config(&row)),
            Ok(None) => Ok(LogSourceHealthAlertConfig::default_for(log_source_id)),
            Err(err) if is_undefined_table_error(&err) => {
                tracing::debug!(
                    log_source_id = %log_source_id,
                    "log_source_health_alerts table absent (pre-447); returning defaults"
                );
                Ok(LogSourceHealthAlertConfig::default_for(log_source_id))
            }
            Err(err) => Err(HealthAlertRepoError::Database(err)),
        }
    }

    /// Look up a notification channel (`webhooks.id`) for binding validation
    /// (existence, enabled state, and delivery-capable `channel_type`; NAN-6187 P2-8).
    pub async fn find_channel_info(
        &self,
        channel_id: Uuid,
    ) -> Result<Option<NotificationChannelInfo>, HealthAlertRepoError> {
        let row = sqlx::query(
            "SELECT name, enabled, COALESCE(NULLIF(TRIM(channel_type), ''), 'generic') AS channel_type \
             FROM webhooks WHERE id = $1",
        )
        .bind(channel_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| NotificationChannelInfo {
            name: r.get("name"),
            enabled: r.get("enabled"),
            channel_type: r.get("channel_type"),
        }))
    }

    /// Upsert per-source health alert settings, preserving cooldown timestamps.
    pub async fn upsert(
        &self,
        log_source_id: Uuid,
        req: &UpdateLogSourceHealthAlertRequest,
    ) -> Result<LogSourceHealthAlertConfig, HealthAlertRepoError> {
        let result = sqlx::query(
            r#"
            WITH upserted AS (
                INSERT INTO log_source_health_alerts (
                    log_source_id,
                    silent_enabled,
                    silent_minutes,
                    volume_anomaly_enabled,
                    parse_failure_enabled,
                    parse_failure_pct,
                    notification_channel_id,
                    updated_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                ON CONFLICT (log_source_id) DO UPDATE SET
                    silent_enabled = EXCLUDED.silent_enabled,
                    silent_minutes = EXCLUDED.silent_minutes,
                    volume_anomaly_enabled = EXCLUDED.volume_anomaly_enabled,
                    parse_failure_enabled = EXCLUDED.parse_failure_enabled,
                    parse_failure_pct = EXCLUDED.parse_failure_pct,
                    notification_channel_id = EXCLUDED.notification_channel_id,
                    updated_at = NOW()
                RETURNING *
            )
            SELECT a.log_source_id,
                   a.silent_enabled,
                   a.silent_minutes,
                   a.volume_anomaly_enabled,
                   a.parse_failure_enabled,
                   a.parse_failure_pct,
                   a.notification_channel_id,
                   w.name AS notification_channel_name,
                   a.last_silent_alert_at,
                   a.last_volume_alert_at,
                   a.last_parse_alert_at,
                   a.last_silent_delivered_at,
                   a.last_volume_delivered_at,
                   a.last_parse_delivered_at,
                   a.updated_at
            FROM upserted a
            LEFT JOIN webhooks w ON w.id = a.notification_channel_id
            "#,
        )
        .bind(log_source_id)
        .bind(req.silent_enabled)
        .bind(req.silent_minutes)
        .bind(req.volume_anomaly_enabled)
        .bind(req.parse_failure_enabled)
        .bind(req.parse_failure_pct)
        .bind(req.notification_channel_id)
        .fetch_one(&self.pool)
        .await;

        match result {
            Ok(row) => Ok(Self::row_to_config(&row)),
            Err(err) => Err(map_upsert_error(err)),
        }
    }

    /// List all alert rules with at least one trigger enabled (used by the
    /// leader-only background evaluator). Fails open to empty on `42P01`.
    pub async fn list_enabled(
        &self,
    ) -> Result<Vec<LogSourceHealthAlertConfig>, HealthAlertRepoError> {
        let result = sqlx::query(
            r#"
            SELECT a.log_source_id,
                   a.silent_enabled,
                   a.silent_minutes,
                   a.volume_anomaly_enabled,
                   a.parse_failure_enabled,
                   a.parse_failure_pct,
                   a.notification_channel_id,
                   w.name AS notification_channel_name,
                   a.last_silent_alert_at,
                   a.last_volume_alert_at,
                   a.last_parse_alert_at,
                   a.last_silent_delivered_at,
                   a.last_volume_delivered_at,
                   a.last_parse_delivered_at,
                   a.updated_at
            FROM log_source_health_alerts a
            LEFT JOIN webhooks w ON w.id = a.notification_channel_id
            WHERE a.silent_enabled = true
               OR a.volume_anomaly_enabled = true
               OR a.parse_failure_enabled = true
            "#,
        )
        .fetch_all(&self.pool)
        .await;

        match result {
            Ok(rows) => Ok(rows.iter().map(Self::row_to_config).collect()),
            Err(err) if is_undefined_table_error(&err) => {
                tracing::debug!("log_source_health_alerts table absent (pre-447); skipping alert pass");
                Ok(Vec::new())
            }
            Err(err) => Err(HealthAlertRepoError::Database(err)),
        }
    }

    /// Best-effort set of `log_source_id`s with `silent_enabled = true` so the
    /// legacy `stale_alert_enabled` monitor skips them and never double-alerts
    /// (NAN-6187 P2-10). Fails open to an empty set pre-migration (`42P01`).
    pub async fn list_silent_enabled_source_ids(&self) -> HashSet<Uuid> {
        match sqlx::query_scalar::<_, Uuid>(
            "SELECT log_source_id FROM log_source_health_alerts WHERE silent_enabled = true",
        )
        .fetch_all(&self.pool)
        .await
        {
            Ok(ids) => ids.into_iter().collect(),
            Err(err) if is_undefined_table_error(&err) => HashSet::new(),
            Err(err) => {
                tracing::debug!(error = %err, "Could not query silent-enabled health alerts; continuing legacy check");
                HashSet::new()
            }
        }
    }

    /// Atomically claim the cooldown window for `(log_source_id, kind)` without
    /// mutating `updated_at` (which tracks operator edits; NAN-6187 P3).
    pub async fn claim_alert_cooldown(
        &self,
        log_source_id: Uuid,
        kind: LogSourceHealthAlertKind,
        now: DateTime<Utc>,
        cooldown_minutes: i64,
    ) -> Result<bool, HealthAlertRepoError> {
        let sql = match kind {
            LogSourceHealthAlertKind::Silent => {
                r#"
                UPDATE log_source_health_alerts
                SET last_silent_alert_at = $2
                WHERE log_source_id = $1
                  AND silent_enabled = true
                  AND (
                      last_silent_alert_at IS NULL
                      OR last_silent_alert_at <= $2 - ($3::bigint * INTERVAL '1 second')
                  )
                RETURNING log_source_id
                "#
            }
            LogSourceHealthAlertKind::VolumeAnomaly => {
                r#"
                UPDATE log_source_health_alerts
                SET last_volume_alert_at = $2
                WHERE log_source_id = $1
                  AND volume_anomaly_enabled = true
                  AND (
                      last_volume_alert_at IS NULL
                      OR last_volume_alert_at <= $2 - ($3::bigint * INTERVAL '1 second')
                  )
                RETURNING log_source_id
                "#
            }
            LogSourceHealthAlertKind::ParseFailure => {
                r#"
                UPDATE log_source_health_alerts
                SET last_parse_alert_at = $2
                WHERE log_source_id = $1
                  AND parse_failure_enabled = true
                  AND (
                      last_parse_alert_at IS NULL
                      OR last_parse_alert_at <= $2 - ($3::bigint * INTERVAL '1 second')
                  )
                RETURNING log_source_id
                "#
            }
        };

        let result = sqlx::query_scalar::<_, Uuid>(sql)
            .bind(log_source_id)
            .bind(now)
            .bind(effective_cooldown_secs(cooldown_minutes))
            .fetch_optional(&self.pool)
            .await;

        match result {
            Ok(claimed) => Ok(claimed.is_some()),
            Err(err) if is_undefined_table_error(&err) => Ok(false),
            Err(err) => Err(HealthAlertRepoError::Database(err)),
        }
    }

    /// Shorten a claimed cooldown to a brief retry backoff (`retry_backoff_minutes`)
    /// after a failed webhook channel delivery so transient outages retry promptly
    /// instead of silencing alerts for 60 minutes (NAN-6187 P1-1 / P2-1). Does not
    /// mutate `updated_at` or `last_*_delivered_at`.
    pub async fn backoff_alert_cooldown(
        &self,
        log_source_id: Uuid,
        kind: LogSourceHealthAlertKind,
        now: DateTime<Utc>,
        cooldown_minutes: i64,
        retry_backoff_minutes: i64,
    ) -> Result<(), HealthAlertRepoError> {
        let backoff_ts =
            compute_retry_backoff_timestamp(now, cooldown_minutes, retry_backoff_minutes);
        let sql = match kind {
            LogSourceHealthAlertKind::Silent => {
                "UPDATE log_source_health_alerts SET last_silent_alert_at = $2 WHERE log_source_id = $1"
            }
            LogSourceHealthAlertKind::VolumeAnomaly => {
                "UPDATE log_source_health_alerts SET last_volume_alert_at = $2 WHERE log_source_id = $1"
            }
            LogSourceHealthAlertKind::ParseFailure => {
                "UPDATE log_source_health_alerts SET last_parse_alert_at = $2 WHERE log_source_id = $1"
            }
        };
        let result = sqlx::query(sql)
            .bind(log_source_id)
            .bind(backoff_ts)
            .execute(&self.pool)
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(err) if is_undefined_table_error(&err) => Ok(()),
            Err(err) => Err(HealthAlertRepoError::Database(err)),
        }
    }

    /// Record that a trigger webhook delivery actually succeeded (`result.success == true`)
    /// for `(log_source_id, kind)` using PostgreSQL `NOW()` so `last_*_delivered_at` shares
    /// the exact clock as `health_issue_tracker.first_detected_at` (NAN-6187 P2-1).
    /// Does not mutate `updated_at`.
    pub async fn mark_alert_delivered(
        &self,
        log_source_id: Uuid,
        kind: LogSourceHealthAlertKind,
    ) -> Result<(), HealthAlertRepoError> {
        let sql = match kind {
            LogSourceHealthAlertKind::Silent => {
                "UPDATE log_source_health_alerts SET last_silent_delivered_at = NOW() WHERE log_source_id = $1"
            }
            LogSourceHealthAlertKind::VolumeAnomaly => {
                "UPDATE log_source_health_alerts SET last_volume_delivered_at = NOW() WHERE log_source_id = $1"
            }
            LogSourceHealthAlertKind::ParseFailure => {
                "UPDATE log_source_health_alerts SET last_parse_delivered_at = NOW() WHERE log_source_id = $1"
            }
        };
        let result = sqlx::query(sql)
            .bind(log_source_id)
            .execute(&self.pool)
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(err) if is_undefined_table_error(&err) => Ok(()),
            Err(err) => Err(HealthAlertRepoError::Database(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;
    use crate::log_sources::health_series::SmartSourceHealthState;

    fn sample_source(deployed: bool, enabled: bool, deployed_at: Option<DateTime<Utc>>) -> LogSource {
        let json = serde_json::json!({
            "id": Uuid::new_v4().to_string(),
            "name": "okta",
            "description": null,
            "source_type": "routed",
            "parser_vrl": ".",
            "output_fields": null,
            "category": null, "vendor": null, "product": null, "icon": null, "color": null,
            "match_field": null, "match_pattern": null,
            "match_values": ["okta"],
            "validated": true, "validation_error": null,
            "deployed": deployed, "deployed_at": deployed_at, "enabled": enabled,
            "lifecycle_status": if deployed { "active" } else { "draft" },
            "stale_alert_enabled": false, "stale_threshold_minutes": 60,
            "sampling_ratio": null, "sampling_exclude_condition": null,
            "source_parser_repository_id": null, "source_parser_path": null,
            "created_at": Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap(),
            "updated_at": Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap(),
        });
        serde_json::from_value(json).expect("source fixture")
    }

    fn base_volume(now: DateTime<Utc>) -> SourceVolumeHealth {
        SourceVolumeHealth {
            hourly_24h: Vec::new(),
            baseline_days_observed: 7,
            normal_range_ready: true,
            expected_events_per_hour: Some(240.0),
            current_rate_per_min: Some(4.0),
            normal_rate_per_min: Some(4.0),
            health_state: SmartSourceHealthState::Receiving,
            health_reason: None,
            volume_drop_reason: None,
            parsed_pct: Some(100.0),
            last_event_at: Some(now - Duration::minutes(2)),
            drop_duration_hours: None,
            volume_anomaly_active: false,
            volume_anomaly_direction: None,
        }
    }

    fn parse_sample(parsed_pct: f64, attempts: u64, failed: u64) -> ParseRateSample {
        ParseRateSample {
            parsed_pct,
            attempts,
            failed,
            window_hours: RECENT_PARSE_WINDOW_HOURS,
        }
    }

    #[test]
    fn validation_enforces_bounds_and_finite_floats() {
        let ok = UpdateLogSourceHealthAlertRequest {
            silent_enabled: true,
            silent_minutes: 30,
            volume_anomaly_enabled: true,
            parse_failure_enabled: true,
            parse_failure_pct: 2.0,
            notification_channel_id: None,
        };
        assert!(ok.validate().is_ok());
        assert!(UpdateLogSourceHealthAlertRequest { silent_minutes: 5, ..ok.clone() }.validate().is_ok());
        assert!(UpdateLogSourceHealthAlertRequest { silent_minutes: 10_080, ..ok.clone() }.validate().is_ok());
        assert!(UpdateLogSourceHealthAlertRequest { parse_failure_pct: 0.1, ..ok.clone() }.validate().is_ok());
        assert!(UpdateLogSourceHealthAlertRequest { parse_failure_pct: 100.0, ..ok.clone() }.validate().is_ok());

        for bad_min in [0, -1, 4, 10_081] {
            let r = UpdateLogSourceHealthAlertRequest { silent_minutes: bad_min, ..ok.clone() };
            assert!(r.validate().is_err(), "silent_minutes={bad_min} must fail");
        }
        for bad_pct in [0.0, -5.0, 0.05, 100.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let r = UpdateLogSourceHealthAlertRequest { parse_failure_pct: bad_pct, ..ok.clone() };
            assert!(r.validate().is_err(), "parse_failure_pct={bad_pct} must fail");
        }
    }

    #[test]
    fn silent_trigger_honors_threshold_cooldown_jitter_and_deploy_grace_window() {
        let now = Utc.with_ymd_and_hms(2026, 11, 10, 12, 0, 0).unwrap();
        let src = sample_source(true, true, Some(now - Duration::days(3)));
        let mut rule = LogSourceHealthAlertConfig::default_for(src.id);
        rule.silent_enabled = true;
        rule.silent_minutes = 30;
        let mut vol = base_volume(now);
        vol.last_event_at = Some(now - Duration::minutes(45));

        // Fires once past threshold with DataFeedStale type and no 24h count distortion.
        let fired = evaluate_health_alert_triggers(&src, &rule, &vol, None, now, 60);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].kind, LogSourceHealthAlertKind::Silent);
        assert_eq!(fired[0].notification_type, NotificationType::DataFeedStale);
        assert_eq!(fired[0].matched_event_count, None);
        assert_eq!(fired[0].metadata["alert_state"], "silent");
        assert!(fired[0].metadata.get("health_state").is_none());

        // Suppressed inside 60m cooldown.
        rule.last_silent_alert_at = Some(now - Duration::minutes(20));
        assert!(evaluate_health_alert_triggers(&src, &rule, &vol, None, now, 60).is_empty());

        // Jitter grace: 59m35s ago still qualifies for a 60m cooldown (no 65m slip).
        rule.last_silent_alert_at = Some(now - Duration::seconds(59 * 60 + 35));
        assert_eq!(evaluate_health_alert_triggers(&src, &rule, &vol, None, now, 60).len(), 1);

        // Never-sent newly deployed source inside grace window does not fire.
        let fresh_src = sample_source(true, true, Some(now - Duration::minutes(10)));
        rule.last_silent_alert_at = None;
        vol.last_event_at = None;
        assert!(evaluate_health_alert_triggers(&fresh_src, &rule, &vol, None, now, 60).is_empty());

        // Once grace window expires, never-sent source fires.
        let older_src = sample_source(true, true, Some(now - Duration::minutes(35)));
        assert_eq!(evaluate_health_alert_triggers(&older_src, &rule, &vol, None, now, 60).len(), 1);
    }

    #[test]
    fn volume_anomaly_and_parse_failure_enforce_floor_draft_skip_and_isolated_reasons() {
        let now = Utc.with_ymd_and_hms(2026, 11, 10, 12, 0, 0).unwrap();
        let src = sample_source(true, true, Some(now - Duration::days(7)));
        let mut rule = LogSourceHealthAlertConfig::default_for(src.id);
        rule.volume_anomaly_enabled = true;
        rule.parse_failure_enabled = true;
        rule.parse_failure_pct = 2.0;

        let mut vol = base_volume(now);
        vol.volume_anomaly_active = true;
        vol.volume_anomaly_direction = Some("drop");
        vol.health_reason = Some("Only 30% of events parsed in the last 24h".into());
        vol.volume_drop_reason =
            Some("Volume fell from ~4/min to almost none, 10 hours ago".into());

        // P2-7: 1 bad event out of 1 (< 20 volume floor) MUST NOT fire parse failure alert!
        let tiny_sample = Some(parse_sample(0.0, 1, 1));
        vol.normal_range_ready = false;
        assert!(
            evaluate_health_alert_triggers(&src, &rule, &vol, tiny_sample, now, 60).is_empty(),
            "tiny sample below 20-event floor must not page"
        );

        // Once recent sample >= 20 events and failure > 2.0%, parse failure fires with System type.
        let sample = Some(parse_sample(95.0, 100, 5));
        let learning_hits = evaluate_health_alert_triggers(&src, &rule, &vol, sample, now, 60);
        assert_eq!(learning_hits.len(), 1);
        assert_eq!(learning_hits[0].kind, LogSourceHealthAlertKind::ParseFailure);
        assert_eq!(learning_hits[0].notification_type, NotificationType::System);
        assert_eq!(learning_hits[0].matched_event_count, Some(5));

        // Once normal range is ready, both fire and Volume dropped NEVER carries parse-rate text!
        vol.normal_range_ready = true;
        let both = evaluate_health_alert_triggers(&src, &rule, &vol, sample, now, 60);
        assert_eq!(both.len(), 2);
        let vol_alert = both
            .iter()
            .find(|a| a.kind == LogSourceHealthAlertKind::VolumeAnomaly)
            .unwrap();
        assert_eq!(vol_alert.notification_type, NotificationType::System);
        assert!(vol_alert.message.contains("Volume fell from ~4/min"));
        assert!(!vol_alert.message.contains("parsed"));

        // Parse failure at exact threshold (98.0% parsed -> 2.0% failure) does NOT fire.
        vol.volume_anomaly_active = false;
        let exact = Some(parse_sample(98.0, 100, 2));
        assert!(evaluate_health_alert_triggers(&src, &rule, &vol, exact, now, 60).is_empty());

        // Undeployed draft source skips ALL alerts (even with 0% parsed and 500 events; P2-7).
        let draft = sample_source(false, false, None);
        vol.volume_anomaly_active = true;
        let draft_bad = Some(parse_sample(0.0, 500, 500));
        assert!(evaluate_health_alert_triggers(&draft, &rule, &vol, draft_bad, now, 60).is_empty());

        // Paused source suppresses everything.
        let paused = sample_source(true, false, Some(now - Duration::days(7)));
        assert!(evaluate_health_alert_triggers(&paused, &rule, &vol, draft_bad, now, 60).is_empty());
    }

    #[test]
    fn serde_round_trips_typeid_prefixes_and_accepts_raw_uuid() {
        let lsrc_id = Uuid::now_v7();
        let whook_id = Uuid::now_v7();
        let mut cfg = LogSourceHealthAlertConfig::default_for(lsrc_id);
        cfg.notification_channel_id = Some(whook_id);
        let json = serde_json::to_value(&cfg).unwrap();
        assert!(json["log_source_id"].as_str().unwrap().starts_with("lsrc_"));
        assert!(json["notification_channel_id"].as_str().unwrap().starts_with("whook_"));
        let decoded: LogSourceHealthAlertConfig = serde_json::from_value(json).unwrap();
        assert_eq!(decoded.log_source_id, lsrc_id);
        assert_eq!(decoded.notification_channel_id, Some(whook_id));

        // Raw UUID also accepted in PUT request.
        let req: UpdateLogSourceHealthAlertRequest = serde_json::from_value(serde_json::json!({
            "silent_enabled": true,
            "silent_minutes": 45,
            "volume_anomaly_enabled": false,
            "parse_failure_enabled": true,
            "parse_failure_pct": 5.0,
            "notification_channel_id": whook_id.to_string(),
        }))
        .unwrap();
        assert_eq!(req.notification_channel_id, Some(whook_id));
    }

    #[test]
    fn episode_incident_id_and_pagerduty_auto_resolve_payload() {
        use crate::webhooks::channels::{ChannelFormatter, FormatContext, PagerDutyFormatter};
        use crate::webhooks::WebhookPayload;

        let tracker_id = Uuid::now_v7();
        let ep1_started = Utc::now() - Duration::hours(2);
        let ep2_started = Utc::now();

        let id1 = episode_incident_id(tracker_id, ep1_started);
        assert_eq!(
            id1,
            episode_incident_id(tracker_id, ep1_started),
            "same episode must keep a stable health_event_id across trigger/retry/resolve"
        );
        let id2 = episode_incident_id(tracker_id, ep2_started);
        assert_ne!(
            id1, id2,
            "a reopened episode must produce a fresh health_event_id so idempotency caches do not drop it"
        );

        let ctx = FormatContext {
            routing_key: Some("rk_test"),
        };
        let active_payload = WebhookPayload {
            event_type: "log_source_health.silent".to_string(),
            kind: Some(crate::system_health::SYSTEM_HEALTH_EVENT_TYPE.to_string()),
            alert_id: None,
            rule_id: None,
            rule_name: Some("Log source silent: okta".to_string()),
            severity: Some("high".to_string()),
            entity: Some("okta".to_string()),
            link_url: Some("https://nano.example/ingestion/log-sources/lsrc_1".to_string()),
            matched_event_count: None,
            matched_events: None,
            created_at: ep1_started,
            health_event_id: Some(id1),
            health_status: Some("active".to_string()),
            health_category: Some("log_source".to_string()),
            health_resource_type: Some("log_source".to_string()),
            health_resource_id: Some("lsrc_1".to_string()),
            health_summary: Some("No events received".to_string()),
            health_diagnostic_context: None,
            health_remediation: None,
            idempotency_key: Some(format!("log_source_health:{id1}:active")),
            summary: Some("No events received".to_string()),
            details: None,
        };
        let mut resolved_payload = active_payload.clone();
        resolved_payload.event_type = "log_source_health.silent.resolved".to_string();
        resolved_payload.health_status = Some("resolved".to_string());
        resolved_payload.idempotency_key = Some(format!("log_source_health:{id1}:resolved"));

        let pd_trigger = PagerDutyFormatter.format(&active_payload, &ctx);
        let pd_resolve = PagerDutyFormatter.format(&resolved_payload, &ctx);
        assert_eq!(pd_trigger["event_action"], "trigger");
        assert_eq!(pd_resolve["event_action"], "resolve");
        assert_eq!(
            pd_trigger["dedup_key"],
            serde_json::json!(format!("nano-health-{id1}"))
        );
        assert_eq!(
            pd_trigger["dedup_key"], pd_resolve["dedup_key"],
            "trigger and resolve must share the exact PagerDuty dedup_key for auto-resolution"
        );
    }

    #[test]
    fn failed_delivery_retries_past_60m_and_never_sends_phantom_resolve() {
        let ep_started = Utc.with_ymd_and_hms(2026, 12, 26, 12, 0, 0).unwrap();
        let mut last_attempt_at: Option<DateTime<Utc>> = None;
        let mut last_delivered_at: Option<DateTime<Utc>> = None;

        // Simulate a 90-minute webhook receiver outage with ticks every 5 minutes.
        // Previously, once `last_attempt_at` (rewound by 55m) moved past `ep_started`
        // at ~55m, the episode was falsely treated as delivered and stopped retrying.
        let mut retry_count = 0usize;
        for step in 0..=18 {
            let tick = ep_started + Duration::minutes(step * 5);
            assert!(
                !episode_was_delivered(last_delivered_at, ep_started),
                "failed deliveries must never mark the episode as delivered (step {step})"
            );
            if cooldown_elapsed(last_attempt_at, tick, DEFAULT_ALERT_COOLDOWN_MINUTES) {
                retry_count += 1;
                // Delivery failed -> rewind attempt cooldown to 5m backoff; do NOT touch last_delivered_at.
                last_attempt_at = Some(compute_retry_backoff_timestamp(
                    tick,
                    DEFAULT_ALERT_COOLDOWN_MINUTES,
                    FAILED_DELIVERY_RETRY_BACKOFF_MINUTES,
                ));
            }
        }
        assert!(
            retry_count >= 18,
            "retries must continue past 60m for the entire outage (got {retry_count})"
        );
        // Recovery while trigger never succeeded must NOT send a phantom "resolved" webhook.
        assert!(!episode_was_delivered(last_delivered_at, ep_started));

        // Once delivery finally succeeds at minute 95, episode is marked delivered:
        // retries stop AND subsequent recovery emits the matching "resolved" event.
        let delivered_at = ep_started + Duration::minutes(95);
        last_delivered_at = Some(delivered_at);
        assert!(episode_was_delivered(last_delivered_at, ep_started));
    }

    #[test]
    fn parse_failure_episode_holds_when_recent_volume_drops_below_floor() {
        // 0 events / missing sample -> hold open (do not falsely resolve).
        assert_eq!(
            decide_episode_resolution(LogSourceHealthAlertKind::ParseFailure, true, None),
            EpisodeResolutionDecision::HoldInsufficientEvidence
        );
        // Below 20-event sample floor (even with 100% parsed) -> hold open.
        assert_eq!(
            decide_episode_resolution(
                LogSourceHealthAlertKind::ParseFailure,
                true,
                Some(parse_sample(100.0, 5, 0)),
            ),
            EpisodeResolutionDecision::HoldInsufficientEvidence
        );
        assert_eq!(
            decide_episode_resolution(
                LogSourceHealthAlertKind::ParseFailure,
                true,
                Some(parse_sample(100.0, 19, 0)),
            ),
            EpisodeResolutionDecision::HoldInsufficientEvidence
        );
        // Telemetry read failed even with >= 20 events -> hold open.
        assert_eq!(
            decide_episode_resolution(
                LogSourceHealthAlertKind::ParseFailure,
                false,
                Some(parse_sample(100.0, 100, 0)),
            ),
            EpisodeResolutionDecision::HoldInsufficientEvidence
        );
        // Conclusive healthy recovery (>= 20 events and failure below threshold) -> resolve!
        assert_eq!(
            decide_episode_resolution(
                LogSourceHealthAlertKind::ParseFailure,
                true,
                Some(parse_sample(99.5, 20, 0)),
            ),
            EpisodeResolutionDecision::Resolve
        );
        // Silent / VolumeAnomaly resolve immediately when their condition clears.
        assert_eq!(
            decide_episode_resolution(LogSourceHealthAlertKind::Silent, false, None),
            EpisodeResolutionDecision::Resolve
        );
        assert_eq!(
            decide_episode_resolution(LogSourceHealthAlertKind::VolumeAnomaly, false, None),
            EpisodeResolutionDecision::Resolve
        );
    }

    #[test]
    fn redeploy_preserves_first_deployed_at_for_silent_grace_window() {
        let now = Utc.with_ymd_and_hms(2026, 12, 26, 12, 0, 0).unwrap();
        // Source first went live 10 days ago, but was redeployed 2 minutes ago.
        let mut src = sample_source(true, true, Some(now - Duration::minutes(2)));
        src.first_deployed_at = Some(now - Duration::days(10));
        assert_eq!(src.first_live_at(), now - Duration::days(10));

        let mut rule = LogSourceHealthAlertConfig::default_for(src.id);
        rule.silent_enabled = true;
        rule.silent_minutes = 30;

        let mut vol = base_volume(now);
        vol.health_state = SmartSourceHealthState::QuietNormal;
        vol.last_event_at = None;
        let active = evaluate_active_health_conditions(&src, &rule, &vol, None, now);
        assert_eq!(
            active.len(),
            1,
            "a recent redeploy must not reset the silent grace window and close an active silent alert"
        );
        assert_eq!(active[0].kind, LogSourceHealthAlertKind::Silent);
        assert!(active[0].message.contains("last 7 days"));

        // Verify issue_key round-trips cleanly for orphan cleanup.
        let key = LogSourceHealthAlertKind::Silent.issue_key(src.id);
        assert_eq!(
            LogSourceHealthAlertKind::parse_issue_key(&key),
            Some((src.id, LogSourceHealthAlertKind::Silent))
        );
    }

    #[test]
    fn migration_447_is_additive_checked_and_n_minus_one_safe() {
        let sql = include_str!("../../../migrations/postgres/447_log_source_health_alerts.sql");
        assert!(sql.contains("CREATE TABLE IF NOT EXISTS log_source_health_alerts"));
        assert!(sql.contains("REFERENCES log_sources(id) ON DELETE CASCADE"));
        assert!(sql.contains("REFERENCES webhooks(id) ON DELETE SET NULL"));
        assert!(sql.contains("CHECK (silent_minutes BETWEEN 5 AND 10080)"));
        assert!(sql.contains("CHECK (parse_failure_pct >= 0.1 AND parse_failure_pct <= 100.0)"));
        assert!(sql.contains("last_silent_delivered_at TIMESTAMPTZ NULL"));
        assert!(sql.contains("last_volume_delivered_at TIMESTAMPTZ NULL"));
        assert!(sql.contains("last_parse_delivered_at TIMESTAMPTZ NULL"));
        assert!(!sql.contains("CREATE INDEX"), "avoid redundant index duplicating PK");
        assert!(!sql.to_uppercase().contains("DROP TABLE"));
        assert!(!sql.to_uppercase().contains("ALTER TABLE"));
    }
}
