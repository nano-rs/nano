// SPDX-License-Identifier: AGPL-3.0-or-later

//! Request/response types for detection endpoints

use crate::middleware::AuthContext;
use nanosiem_core::DetectionRule;
use nanosiem_core::Severity;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Query parameters for listing detection rules
#[derive(Debug, Deserialize, Default, IntoParams)]
pub struct ListDetectionsQuery {
    pub severity: Option<Severity>,
    /// Filter by rule mode (staging, live, alerting, paused)
    pub mode: Option<String>,
    /// Filter by detection mode (real-time, scheduled)
    pub detection_mode: Option<String>,
    /// Include archived (deleted) rules. Default false, same as hosted.
    #[serde(default)]
    pub include_archived: bool,
}

/// Query parameters for fetching one detection rule
#[derive(Debug, Deserialize, Default, IntoParams)]
pub struct GetDetectionQuery {
    /// Return the rule even when it is archived (deleted). Default false: a
    /// deleted rule is a 404, the same as on the list (NAN-5672).
    #[serde(default)]
    pub include_archived: bool,
}

/// Request for testing a detection rule
#[derive(Debug, Deserialize, ToSchema)]
pub struct TestRuleRequest {
    #[serde(default)]
    pub query: String,
    /// Number of days back from now (legacy fallback; ignored when
    /// `time_range` is provided).
    #[serde(default = "default_test_days")]
    pub days: i64,
    /// Explicit `[start, end]` window. Preferred over `days`. Must be at
    /// most 14 days wide; longer ranges return a 400 (NAN-741).
    pub time_range: Option<TimeRangeRequest>,
    /// Cron expression to step at when testing an ad-hoc query (no saved
    /// rule). Ignored by `/api/rules/{id}/test`, which always uses the saved
    /// rule's `schedule_cron`. Defaults to `*/5 * * * *` (every 5 minutes)
    /// when omitted.
    #[serde(default)]
    pub schedule_cron: Option<String>,
    /// Lookback window in minutes for ad-hoc query tests. Ignored by
    /// `/api/rules/{id}/test`. Defaults to 15 when omitted.
    #[serde(default)]
    pub lookback_minutes: Option<i64>,
    /// Dataset to test against: "logs" (default), "spans", or "metrics"
    /// (NAN-1561). Used by the ad-hoc `/api/rules/test` path so the rule
    /// editor can preview spans/metrics rules before save. Ignored by
    /// `/api/rules/{id}/test`, which uses the saved rule's dataset.
    #[serde(default)]
    pub dataset: Option<String>,
    /// Optional rule ID for ad-hoc `/api/rules/test` calls so the backend can
    /// also replay the saved rule's canary fixtures when `canary_events` is omitted (NAN-6444).
    #[serde(default, with = "nanosiem_core::typeid::rule::opt")]
    #[schema(value_type = Option<String>)]
    pub rule_id: Option<Uuid>,
    /// Optional candidate canary fixtures to replay alongside the historical
    /// rule test (NAN-6444). Overrides the saved rule's `canary_events` when provided.
    #[serde(default)]
    pub canary_events: Option<Vec<nanosiem_core::CanaryEventFixture>>,
}

/// Request body for `POST /api/rules/{id}/canaries/test` (NAN-6444).
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct TestCanariesRequest {
    /// Optional candidate nPL query to evaluate instead of the saved rule query.
    /// When omitted (`None`), replays against the saved rule's query. When provided
    /// (including an empty string), replays against the supplied query (fail-closed).
    #[serde(default)]
    pub query: Option<String>,
    /// Optional candidate canary fixtures to replay instead of the saved rule's
    /// stored `canary_events`.
    #[serde(default)]
    pub canary_events: Option<Vec<nanosiem_core::CanaryEventFixture>>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct TimeRangeRequest {
    pub start: chrono::DateTime<chrono::Utc>,
    pub end: chrono::DateTime<chrono::Utc>,
}

fn default_test_days() -> i64 {
    7
}

/// Request for importing detection rules: either `{"rules": [...]}` or the
/// web client's file upload `{"data": "<file contents>", "format": "json"|"yaml"}`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ImportRulesRequest {
    /// Structured rules to import.
    #[serde(default)]
    pub rules: Option<Vec<nanosiem_core::NewDetectionRule>>,
    /// Raw rule file contents (an export file, a `rules:` document, or one rule).
    #[serde(default)]
    pub data: Option<String>,
    /// Format of `data`; defaults to JSON.
    #[serde(default)]
    pub format: Option<RuleTransferFormat>,
}

/// Query for `GET /api/rules/export`.
#[derive(Debug, Deserialize, Default, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExportRulesQuery {
    /// `json` (default) or `yaml`.
    pub format: Option<RuleTransferFormat>,
}

pub use nanosiem_rules::detection::rule_transfer::RuleTransferFormat;

/// Response for import operation
#[derive(Debug, Serialize, ToSchema)]
pub struct ImportResponse {
    pub imported: usize,
    pub failed: usize,
    pub errors: Vec<String>,
}

/// Rule fields that count firings over every source.
const FIRING_FIELDS: [&str; 3] = ["match_count", "live_match_count", "last_match_at"];

/// A rule as one caller may see it. The firing counters have no source
/// dimension, so a caller denied a source gets the rule without them (NAN-6308).
#[derive(Debug)]
pub struct RuleForCaller {
    rule: DetectionRule,
    hide_firing: bool,
}

impl RuleForCaller {
    pub fn new(auth: &AuthContext, rule: DetectionRule) -> Self {
        Self { rule, hide_firing: auth.denied_sources.is_restricted() }
    }
}

impl Serialize for RuleForCaller {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.hide_firing {
            return self.rule.serialize(serializer);
        }
        let mut rule = serde_json::to_value(&self.rule).map_err(serde::ser::Error::custom)?;
        if let Some(fields) = rule.as_object_mut() {
            for field in FIRING_FIELDS {
                fields.remove(field);
            }
        }
        rule.serialize(serializer)
    }
}

/// Response for detection creation/update with optional warnings
#[derive(Debug, Serialize, ToSchema)]
pub struct DetectionResponse {
    #[serde(flatten)]
    #[schema(value_type = DetectionRule)]
    pub rule: RuleForCaller,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct StatsQuery {
    pub days: Option<i32>,
}

/// Query parameters for fetching detection matches
#[derive(Debug, Deserialize, IntoParams)]
pub struct DetectionMatchesQuery {
    /// Maximum number of matches to return
    #[serde(default = "default_matches_limit")]
    pub limit: i64,
    /// Offset for pagination
    #[serde(default)]
    pub offset: i64,
    /// Optional start time filter (ISO 8601)
    pub start_time: Option<chrono::DateTime<chrono::Utc>>,
    /// Optional end time filter (ISO 8601)
    pub end_time: Option<chrono::DateTime<chrono::Utc>>,
}

fn default_matches_limit() -> i64 {
    100
}

/// Response for detection matches
#[derive(Debug, Serialize, ToSchema)]
pub struct DetectionMatchesResponse {
    /// Total number of matches (alerts) for this detection
    pub total: i64,
    /// Matches (alerts with their matched events)
    pub matches: Vec<DetectionMatch>,
    /// Alerts this rule has raised that the caller may see (source-scoped),
    /// over the rule's whole history, not just this page. Absent when the
    /// caller lacks `alerts:view`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts_total: Option<i64>,
    /// Matches per UTC hour today, `[0..23]` (index = hour), source-scoped.
    /// Only on the first page of an unbounded request (`offset=0`, no
    /// `start_time` / `end_time`); absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hourly_today: Option<Vec<i64>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DetectionMatch {
    /// Alert ID
    #[serde(with = "nanosiem_core::typeid::rule")]
    #[schema(value_type = String)]
    pub id: Uuid,
    /// When the alert was created (detection timestamp)
    pub detected_at: chrono::DateTime<chrono::Utc>,
    /// Severity of the alert
    pub severity: String,
    /// Status of the alert
    pub status: String,
    /// Number of events that matched (the true count, also when `events`
    /// holds only part of them).
    pub event_count: i32,
    /// NAN-5736: `events` holds fewer events than matched, or some were cut
    /// down (marked `_nano_truncated`): the stored row is bounded. Absent
    /// when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub events_truncated: bool,
    /// The actual events that triggered this detection. Each event also
    /// carries a canonical envelope injected by the API (NAN-830):
    /// `_match_event_time` (RFC 3339 string, optional), `_match_event_label`
    /// (one-line summary, always present), and `_match_kind` (`"raw"`,
    /// `"aggregate"`, or `"sequence"`, always present). UI clients should prefer these
    /// fields over inferring from the user's free-form rule output.
    pub events: Vec<serde_json::Value>,
    /// Whether the match has been reviewed by an analyst (NAN-494).
    /// Null on legacy responses; absent in JSON when false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewed: Option<bool>,
    /// When the match was reviewed, if at all (NAN-494).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Analyst disposition (NAN-498): `unclassified`, `true_positive`,
    /// `false_positive` or `benign`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<String>,
    /// The alert this match raised (same rule + event hash), as an `alert_…`
    /// TypeID. Absent when no alert was raised, when the alert derives from
    /// a source the caller may not see, or when the caller lacks
    /// `alerts:view`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "nanosiem_core::typeid::alert::opt"
    )]
    #[schema(value_type = Option<String>)]
    pub alert_id: Option<Uuid>,
}

/// Request for formatting a query
#[derive(Debug, Deserialize, ToSchema)]
pub struct FormatQueryRequest {
    pub query: String,
}

/// Response for formatted query
#[derive(Debug, Serialize, ToSchema)]
pub struct FormatQueryResponse {
    pub formatted_query: String,
}

/// Request for validating a detection rule before creation
#[derive(Debug, Deserialize, ToSchema)]
pub struct ValidateDetectionRequest {
    /// The detection query to validate
    pub query: String,
    /// Desired detection mode (real-time or scheduled)
    pub detection_mode: Option<String>,
    /// Dataset the rule queries (`logs` default, `spans`, `metrics`, `risk`).
    /// Field names are validated against that dataset's schema (NAN-5275): a
    /// `risk` rule's `score_24h` is valid, a log field there is not.
    #[serde(default)]
    pub dataset: Option<String>,
    /// MITRE ATT&CK tactic IDs the rule will carry (e.g. `TA0002`). When
    /// either list is present, validation runs the same mapping checks a
    /// create/update runs (ID shape, catalog membership, tactic/technique
    /// pairing).
    #[serde(default)]
    pub mitre_tactics: Option<Vec<String>>,
    /// MITRE ATT&CK technique IDs the rule will carry (e.g. `T1059.001`).
    #[serde(default)]
    pub mitre_techniques: Option<Vec<String>>,
    /// The rule being edited, when this validates an update. A mapping equal
    /// to the rule's stored one is not re-checked, mirroring the write
    /// trigger's skip for an UPDATE that leaves the mapping unchanged.
    /// Accepts the TypeID (`rule_…`) the API returns, or a raw UUID.
    #[serde(default, with = "nanosiem_core::typeid::rule::opt")]
    #[schema(value_type = Option<String>)]
    pub rule_id: Option<uuid::Uuid>,
}

/// Response from detection validation
#[derive(Debug, Serialize, ToSchema)]
pub struct ValidateDetectionResponse {
    /// Whether the query is valid
    pub valid: bool,
    /// The effective detection mode that will be used
    pub effective_mode: String,
    /// Whether a materialized view will be created
    pub creates_materialized_view: bool,
    /// Human-readable explanation of mode selection
    pub mode_reason: String,
    /// NAN-1688: whether the query *shape* qualifies for real-time
    /// (materialized-view) mode, independent of the requested mode. Lets the
    /// editor nudge a scheduled rule that could run real-time. Dataset
    /// (logs-only) and risk-entity gating is applied by the UI, which knows the
    /// rule's dataset.
    pub realtime_eligible: bool,
    /// Human-readable reason for `realtime_eligible` — a positive explanation
    /// when eligible, or why the query is ineligible otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realtime_eligible_reason: Option<String>,
    /// NAN-1691: whether a `| prevalence` FILTER in the query will push into
    /// ClickHouse (memory-safe) vs fall back to an in-memory scan that returns
    /// approximate results and wastes memory on the search/jobs pods. `true`
    /// when there is no prevalence filter or it pushes down.
    pub prevalence_pushdown_safe: bool,
    /// Human-readable reason when `prevalence_pushdown_safe` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prevalence_pushdown_reason: Option<String>,
    /// Any warnings about the configuration
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    /// Validation errors if query is invalid
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    /// Fields referenced in the query (for debugging)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub referenced_fields: Vec<String>,
}

// =============================================================================
// Home page aggregates (NAN-370)
// =============================================================================

/// Detection engine health counts for the Home page "Detection health" pulse card.
#[derive(Debug, Serialize, ToSchema)]
pub struct DetectionHealthSummary {
    /// Unread tuning notifications across all users
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs_tuning: Option<i64>,
    /// Count of rules that produced > 500 matches in the last 7 days
    pub noisy_count: i64,
    /// Count of Live/Alerting rules with no matches in the last 7 days
    pub silent_count: i64,
    /// NAN-5424: rules whose executions are currently failing
    /// (`consecutive_failures > 0` or a pending size-class retry), or that
    /// recorded an execution / skipped-event error or a coverage gap in the
    /// last 24h.
    #[serde(default)]
    pub failing_count: i64,
}

/// Query parameters for GET /api/rules/noisy
#[derive(Debug, Deserialize, IntoParams)]
pub struct NoisyRulesQuery {
    /// Max number of rules to return (1..=20). Defaults to 5.
    pub limit: Option<i32>,
}

/// A single entry in the "noisiest rules" list.
#[derive(Debug, Serialize, ToSchema)]
pub struct NoisyRule {
    /// Detection rule ID (TypeID-encoded string)
    pub rule_id: String,
    /// Rule name
    pub rule_name: String,
    /// Total matches over the last 7 days
    pub match_count: i64,
    /// Total alerts over the last 7 days
    pub alert_count: i64,
    /// Event-to-alert ratio (alerts / matches). Placeholder for a future real FP metric
    /// based on analyst feedback. 0.0..=1.0.
    pub fp_rate: f64,
    /// Direction of the match count trend: "up" (+20% vs yesterday), "down" (-20%), "flat"
    pub trend: String,
}

/// Response for GET /api/rules/noisy
#[derive(Debug, Serialize, ToSchema)]
pub struct NoisyRulesResponse {
    pub rules: Vec<NoisyRule>,
}

/// Fleet health counts for the `/rules` overview strip "Fleet health" cell.
///
/// Computed over the **schedulable** detection fleet — rules in Live or
/// Alerting mode, scheduled (not real-time), with a non-null `schedule_cron`.
/// Rules in staging/paused or pure real-time materialized-view rules are
/// excluded because they do not flow through the scheduler claim/release loop.
///
/// `healthy + slow + errors` may be less than `total` when a rule is in the
/// fleet but has not yet had a first scheduled run (`last_run_at IS NULL`).
/// The frontend treats those as "pending" and displays them implicitly via
/// the `total - (healthy + slow + errors)` remainder.
#[derive(Debug, Serialize, ToSchema)]
pub struct FleetHealthSummary {
    /// Total schedulable rules in the fleet (Live/Alerting + scheduled + has cron)
    pub total: i64,
    /// Rules that ran on schedule (`next_run_at` not far overdue) and whose
    /// most-recent recorded execution time is under [`SLOW_DURATION_MS`].
    pub healthy: i64,
    /// Rules that ran on schedule but whose most-recent recorded execution
    /// time is at or above [`SLOW_DURATION_MS`].
    pub slow: i64,
    /// Rules whose `next_run_at` is more than [`STUCK_THRESHOLD_SECS`] past
    /// due (stuck claim, node crash), or whose executions are currently
    /// failing (`consecutive_failures > 0` or a pending size-class retry,
    /// NAN-5424).
    pub errors: i64,
}
