// SPDX-License-Identifier: AGPL-3.0-or-later

//! Detection rule model

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::detection::risk::RiskModifier;
use crate::typeid;

/// Maximum number of canary attack fixtures allowed on a single detection rule (NAN-6444).
pub const MAX_CANARY_EVENTS_PER_RULE: usize = 10;

/// Maximum serialized JSON byte size for a single canary attack fixture (32 KiB; NAN-6444).
pub const MAX_CANARY_EVENT_BYTES: usize = 32 * 1024;

/// Maximum total serialized JSON byte size across all canary fixtures on one rule (128 KiB; NAN-6444).
pub const MAX_CANARY_EVENTS_TOTAL_BYTES: usize = 128 * 1024;

/// Maximum character length of a canary fixture's short display name.
pub const MAX_CANARY_NAME_LEN: usize = 160;

/// Maximum character length of a canary fixture's optional description.
pub const MAX_CANARY_DESCRIPTION_LEN: usize = 1024;

/// Maximum character length of a canary fixture's optional stable ID.
pub const MAX_CANARY_ID_LEN: usize = 64;

/// Positive synthetic OCSF 1.10 attack event fixture attached to a detection rule (NAN-6444).
///
/// Replayed deterministically in-memory against rule edits and tuning proposals so any change
/// that stops catching a known attack fails closed before applying.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct CanaryEventFixture {
    /// Optional stable fixture identifier (preserved across edits and Git sync).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Short human-readable label (e.g., "Encoded PowerShell cradle").
    pub name: String,
    /// Optional explanation of the attack behavior exercised by this fixture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Synthetic OCSF 1.10 JSON event object (must be a non-empty JSON object).
    pub event: serde_json::Value,
}

/// Validate a bounded slice of [`CanaryEventFixture`] records against NAN-6444 limits:
/// - at most [`MAX_CANARY_EVENTS_PER_RULE`] (10) fixtures
/// - non-empty `name` (<= 160 chars, no control characters)
/// - optional unique `id` (<= 64 chars, no control characters)
/// - optional `description` (<= 1024 chars)
/// - `event` must be a non-empty JSON object; if `class_uid` is present it must be a positive integer
/// - each serialized fixture <= [`MAX_CANARY_EVENT_BYTES`] (32 KiB)
/// - serialized fixture array <= [`MAX_CANARY_EVENTS_TOTAL_BYTES`] (128 KiB)
pub fn validate_canary_events(fixtures: &[CanaryEventFixture]) -> Result<(), String> {
    if fixtures.len() > MAX_CANARY_EVENTS_PER_RULE {
        return Err(format!(
            "Too many canary fixtures ({}): maximum is {} per rule",
            fixtures.len(),
            MAX_CANARY_EVENTS_PER_RULE
        ));
    }

    let mut seen_ids = std::collections::HashSet::new();
    for (idx, fixture) in fixtures.iter().enumerate() {
        let label = format!("canary fixture #{}", idx + 1);
        let name = fixture.name.trim();
        if name.is_empty() {
            return Err(format!("{label}: name must not be empty"));
        }
        if name.chars().count() > MAX_CANARY_NAME_LEN {
            return Err(format!(
                "{label}: name exceeds maximum length of {MAX_CANARY_NAME_LEN} characters"
            ));
        }
        if name.chars().any(char::is_control) {
            return Err(format!("{label}: name must not contain control characters"));
        }

        if let Some(ref raw_id) = fixture.id {
            let trimmed_id = raw_id.trim();
            if trimmed_id.is_empty() {
                return Err(format!("{label}: id must not be blank when provided"));
            }
            if trimmed_id.chars().count() > MAX_CANARY_ID_LEN {
                return Err(format!(
                    "{label}: id exceeds maximum length of {MAX_CANARY_ID_LEN} characters"
                ));
            }
            if trimmed_id.chars().any(char::is_control) {
                return Err(format!("{label}: id must not contain control characters"));
            }
            if !seen_ids.insert(trimmed_id.to_ascii_lowercase()) {
                return Err(format!("{label}: duplicate canary id '{trimmed_id}'"));
            }
        }

        if let Some(ref desc) = fixture.description {
            if desc.chars().count() > MAX_CANARY_DESCRIPTION_LEN {
                return Err(format!(
                    "{label}: description exceeds maximum length of {MAX_CANARY_DESCRIPTION_LEN} characters"
                ));
            }
        }

        let Some(obj) = fixture.event.as_object() else {
            return Err(format!(
                "{label} ('{name}'): event must be a JSON object (OCSF 1.10 event)"
            ));
        };
        if obj.is_empty() {
            return Err(format!(
                "{label} ('{name}'): event JSON object must not be empty"
            ));
        }
        if let Some(class_uid) = obj.get("class_uid") {
            let valid_uid = class_uid
                .as_u64()
                .is_some_and(|uid| (1..=9_999_999).contains(&uid));
            if !valid_uid {
                return Err(format!(
                    "{label} ('{name}'): event.class_uid must be a positive OCSF class_uid integer (e.g., 1007 or 3002)"
                ));
            }
        }

        let fixture_bytes = serde_json::to_vec(fixture)
            .map_err(|e| format!("{label} ('{name}'): failed to serialize fixture: {e}"))?
            .len();
        if fixture_bytes > MAX_CANARY_EVENT_BYTES {
            return Err(format!(
                "{label} ('{name}'): serialized size ({fixture_bytes} bytes) exceeds maximum of {MAX_CANARY_EVENT_BYTES} bytes (32 KiB)"
            ));
        }
    }

    let total_bytes = serde_json::to_vec(fixtures)
        .map_err(|e| format!("Failed to serialize canary fixtures: {e}"))?
        .len();
    if total_bytes > MAX_CANARY_EVENTS_TOTAL_BYTES {
        return Err(format!(
            "Total canary fixtures size ({total_bytes} bytes) exceeds maximum of {MAX_CANARY_EVENTS_TOTAL_BYTES} bytes (128 KiB)"
        ));
    }

    Ok(())
}

/// Non-fatal OCSF 1.10 hygiene warnings for canary fixtures (e.g. missing `class_uid`).
pub fn canary_ocsf_warnings(fixtures: &[CanaryEventFixture]) -> Vec<String> {
    let missing: Vec<&str> = fixtures
        .iter()
        .filter(|f| f.event.as_object().is_some_and(|o| !o.contains_key("class_uid")))
        .map(|f| f.name.trim())
        .collect();
    if missing.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "Canary fixture(s) missing OCSF 1.10 `class_uid` (recommended for class-scoped rules): {}",
            missing.join(", ")
        )]
    }
}

/// AI triage hints for guiding automated alert analysis
///
/// These hints help the AI understand what's normal vs suspicious
/// for this specific detection rule, improving triage accuracy.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct AiTriageHints {
    /// Conditions that indicate this is likely benign/expected
    /// e.g., "Destination is a well-known legitimate website"
    #[serde(default)]
    pub ignore_when: Vec<String>,
    /// Conditions that indicate this is especially suspicious
    /// e.g., "Multiple destinations contacted in short time window"
    #[serde(default)]
    pub suspicious_when: Vec<String>,
    /// Additional context for the AI about this detection
    /// e.g., "This rule fires for low-prevalence domains. Common false positives include CDNs and news sites."
    #[serde(default)]
    pub context: Option<String>,
}

/// Severity levels for detection rules
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, utoipa::ToSchema,
)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

/// Rule mode - determines whether matches generate alerts or just logs
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, Default, utoipa::ToSchema,
)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum RuleMode {
    /// Staging mode - rule is being developed/edited, not executed at all
    /// Use this when creating or modifying rules before they're ready for testing
    #[default]
    Staging,
    /// Live mode - rule is in bake-in period, matches are logged but don't generate alerts
    /// Use this to test rules against live data and tune for false positives
    Live,
    /// Alerting mode - rule is production-ready, matches generate real alerts
    Alerting,
    /// Paused mode - a live or alerting rule is temporarily stopped
    /// Resume restores the exact mode captured when the rule was paused
    Paused,
}

/// Detection execution mode - determines how and when the rule is executed
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, Default, utoipa::ToSchema,
)]
#[sqlx(type_name = "text", rename_all = "kebab-case")]
#[serde(rename_all = "kebab-case")]
pub enum DetectionMode {
    /// Real-time detection via ClickHouse materialized views (10-30s latency)
    /// Best for: Simple IOC matching (IP/hash blacklists), atomic detections
    /// Limitations: No aggregations, no joins, must specify risk_entity_field
    RealTime,
    /// Scheduled detection via cron. A scheduled rule saved without a
    /// `schedule_cron` gets the default `*/5 * * * *` (every 5 minutes).
    /// Best for: All detection types - complex queries, aggregations, correlations
    /// The scheduler checks every 15 seconds and fires rules based on their cron schedule
    /// Use */1 * * * * for continuous (1-minute) detection
    #[default]
    Scheduled,
}

/// Alert mode - determines how matched events map to alerts
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, Default, utoipa::ToSchema,
)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum AlertMode {
    /// Grouped mode (default) - all matched events from one execution bundled into a single alert
    #[default]
    Grouped,
    /// Per-event mode - each matched event becomes its own alert (1:1 mapping)
    /// Ideal for vendor pass-through (e.g., CrowdStrike/SentinelOne detections)
    PerEvent,
}

impl std::fmt::Display for RuleMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleMode::Staging => write!(f, "staging"),
            RuleMode::Live => write!(f, "live"),
            RuleMode::Alerting => write!(f, "alerting"),
            RuleMode::Paused => write!(f, "paused"),
        }
    }
}

/// A detection rule for identifying threats
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct DetectionRule {
    #[serde(with = "typeid::rule")]
    #[schema(value_type = String)]
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub query: String,
    pub severity: Severity,
    pub mitre_tactics: Vec<String>,
    pub mitre_techniques: Vec<String>,
    pub schedule_cron: Option<String>,
    /// Rule mode: staging (dev), live (bake-in), alerting (production), or paused (temporarily stopped)
    #[sqlx(default)]
    pub mode: RuleMode,
    /// AI-generated narrative explaining what the rule detects and why it matters
    #[sqlx(default)]
    pub narrative: Option<String>,
    /// Reference URL for more information (e.g., blog post, CVE, threat intel)
    #[sqlx(default)]
    pub reference_url: Option<String>,
    /// Author of the rule
    #[sqlx(default)]
    pub author: Option<String>,
    /// Tags for categorization beyond MITRE (e.g., "ransomware", "apt", "insider-threat")
    #[sqlx(default)]
    pub tags: Vec<String>,
    /// Whether this rule was created using AI assistance (meloD)
    #[sqlx(default)]
    pub ai_generated: bool,
    /// Whether real-time detection is enabled for this rule
    #[sqlx(default)]
    pub realtime_enabled: bool,
    /// Detection execution mode (real-time or scheduled)
    #[sqlx(default)]
    pub detection_mode: DetectionMode,
    /// Materialized view name for real-time rules (auto-generated)
    #[sqlx(default)]
    pub materialized_view_name: Option<String>,
    /// Base risk score (0-100), defaults based on severity if not set
    #[sqlx(default)]
    pub risk_score: Option<i32>,
    /// UDM field to extract risk entity from (e.g., src_ip, user, hostname)
    #[sqlx(default)]
    pub risk_entity_field: Option<String>,
    /// Conditional score modifiers as JSON
    #[sqlx(default)]
    #[schema(value_type = Vec<RiskModifier>)]
    pub risk_modifiers: sqlx::types::Json<Vec<RiskModifier>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_run_at: Option<DateTime<Utc>>,
    /// Timestamp of when the rule last matched an event (regardless of mode)
    #[sqlx(default)]
    pub last_match_at: Option<DateTime<Utc>>,
    pub match_count: i64,
    /// Count of matches during live/bake-in mode (for tuning)
    #[sqlx(default)]
    pub live_match_count: i64,
    /// Whether the rule is archived (hidden by default, must be unarchived before activating)
    #[sqlx(default)]
    pub archived: bool,
    /// Folder for organizing rules (network, identity, endpoint, cloud, stash, or custom)
    #[sqlx(default)]
    pub folder: Option<String>,
    /// AI triage hints for guiding automated alert analysis
    #[sqlx(default)]
    #[schema(value_type = AiTriageHints)]
    pub ai_triage_hints: sqlx::types::Json<AiTriageHints>,
    /// Synthetic OCSF 1.10 attack event fixtures that MUST continue matching this rule (NAN-6444).
    #[sqlx(default)]
    #[serde(default)]
    #[schema(value_type = Vec<CanaryEventFixture>)]
    pub canary_events: sqlx::types::Json<Vec<CanaryEventFixture>>,
    /// Custom lookback period in minutes for scheduled execution
    /// If None, uses the default from scheduler config (typically 15 minutes)
    /// Useful for prevalence-based detections that need longer lookback windows
    #[sqlx(default)]
    pub lookback_minutes: Option<i32>,
    /// Dataset this rule queries: None/"logs" (default UDM/OCSF), "spans",
    /// "metrics", "risk", or "deviations" (`nano/spool`-only).
    #[sqlx(default)]
    pub dataset: Option<String>,
    /// Semantic version of the continuous baseline formulas/canonicalizers
    /// pinned by a `dataset="deviations"` behavioral rule (`NULL` for
    /// non-deviations rules; `2.7.3-rc.1`).
    #[sqlx(default)]
    #[serde(default)]
    pub baseline_version: Option<i32>,
    /// Whether auto-tuning is enabled for this rule
    #[sqlx(default)]
    pub auto_tuning_enabled: bool,
    /// Minimum confidence threshold for auto-tuning (0.0-1.0)
    #[sqlx(default)]
    pub auto_tuning_min_confidence: f64,
    /// Whether this rule is marked as critical (prevents auto-tuning)
    #[sqlx(default)]
    pub auto_tuning_critical: bool,
    /// Timestamp until which auto-tuning is disabled (e.g., 7 days after revert)
    #[sqlx(default)]
    pub auto_tuning_disabled_until: Option<DateTime<Utc>>,
    /// Visibility to apply to cases created by this rule ('public', 'group', 'private')
    #[sqlx(default)]
    pub case_visibility: String,
    /// Group to assign cases to (queue routing). Overrides system default.
    #[sqlx(default)]
    pub case_assigned_group: Option<Uuid>,
    /// Alert mode: grouped (all matches → 1 alert) or per_event (each match → 1 alert)
    #[sqlx(default)]
    pub alert_mode: AlertMode,
    /// Next scheduled execution time (persisted for distributed SKIP LOCKED scheduling)
    #[sqlx(default)]
    pub next_run_at: Option<DateTime<Utc>>,
    /// Node ID currently executing this rule (NULL = available for claiming)
    #[sqlx(default)]
    pub claimed_by: Option<String>,
    /// When the rule was claimed (for stale claim recovery)
    #[sqlx(default)]
    pub claimed_at: Option<DateTime<Utc>>,
    /// Playbook attachment mode for alerts produced by this rule: 'none', 'specific', or 'adaptive'
    #[sqlx(default)]
    pub playbook_selector_mode: String,
    /// Library playbook to attach when rule fires (only set when playbook_selector_mode = 'specific')
    #[sqlx(default)]
    #[serde(default, with = "typeid::playbook::opt")]
    #[schema(value_type = Option<String>)]
    pub playbook_id: Option<Uuid>,
    /// Path of this rule's file within its detection-as-code repo (NULL =
    /// nano-native, not git-managed). When set, AI tuning PRs (NAN-1745) target
    /// this exact file instead of a name-templated path — so an existing rule in
    /// the customer's repo is updated in place rather than duplicated (NAN-1764).
    #[sqlx(default)]
    #[serde(default)]
    pub source_path: Option<String>,
    /// Repo URL this rule was imported from (NULL = nano-native). Informational
    /// in v1 — the push target is tenant-wide (NAN-1764).
    #[sqlx(default)]
    #[serde(default)]
    pub source_repo_url: Option<String>,
    /// Rule kind discriminator (NAN-1791): `"standard"` (default nPL detection)
    /// or `"retro_hunt"` (auto retro-hunt of newly-landed threat-intel indicators
    /// against historical logs — see `retro_hunt_rule_config`). A retro-hunt rule
    /// ignores `query` at execution time and instead computes an indicator delta,
    /// runs the retro engine over it, and emits hits through the standard signal
    /// processor. Empty string from an old row is treated as `"standard"` by
    /// [`DetectionRule::is_retro_hunt`].
    #[sqlx(default)]
    #[serde(default = "default_rule_kind")]
    pub kind: String,
    /// Per-(rule, entity) alert cooldown in minutes (NAN-1805). None/0 = off.
    /// When set, an entity that alerted within the window is suppressed from
    /// re-alerting — TIME-based and anchored on the durable
    /// `detection_alert_entity_cooldowns` table, so it survives restart /
    /// leader failover and a value flapping across a threshold cannot storm.
    /// Enforced on the scheduled alert paths (grouped + per-event); the
    /// real-time MV path is not covered (its per-event `event_hash` dedup
    /// applies instead).
    #[sqlx(default)]
    #[serde(default)]
    pub alert_cooldown_minutes: Option<i32>,
    /// Consecutive failed executions since the rule last succeeded (NAN-5424).
    /// Non-zero = the rule is currently failing. Size-class catch-up failures
    /// are tracked separately by the scheduler (NAN-4910).
    #[sqlx(default)]
    #[serde(default)]
    pub consecutive_failures: i16,
    /// When the current failure streak began; `None` while healthy (NAN-5424).
    #[sqlx(default)]
    #[serde(default)]
    pub failing_since: Option<DateTime<Utc>>,
    /// Most recent execution or per-event persistence error (NAN-5424). Kept
    /// as history after the rule recovers; read with `last_error_at`.
    #[sqlx(default)]
    #[serde(default)]
    pub last_error: Option<String>,
    /// When `last_error` was recorded (NAN-5424).
    #[sqlx(default)]
    #[serde(default)]
    pub last_error_at: Option<DateTime<Utc>>,
}

/// Serde default for [`DetectionRule::kind`]: a rule with no explicit kind is a
/// standard nPL detection.
fn default_rule_kind() -> String {
    "standard".to_string()
}

impl DetectionRule {
    /// Whether this is an auto retro-hunt rule (NAN-1791). Execution and the
    /// scheduler branch on this to run the delta-hunt path instead of the nPL
    /// query path.
    pub fn is_retro_hunt(&self) -> bool {
        self.kind == "retro_hunt"
    }
}

/// Input for creating a new detection rule
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NewDetectionRule {
    pub name: String,
    pub description: Option<String>,
    pub query: String,
    pub severity: Severity,
    pub mitre_tactics: Option<Vec<String>>,
    pub mitre_techniques: Option<Vec<String>>,
    /// Cron schedule (5- or 6-field). A scheduled rule created without one
    /// (omitted or blank) gets the default `*/5 * * * *` (every 5 minutes).
    /// Ignored by real-time rules.
    pub schedule_cron: Option<String>,
    /// Rule mode - defaults to Staging for new rules being developed
    pub mode: Option<RuleMode>,
    /// AI-generated narrative explaining what the rule detects
    pub narrative: Option<String>,
    /// Reference URL for more information
    pub reference_url: Option<String>,
    /// Author of the rule
    pub author: Option<String>,
    /// Tags for categorization
    pub tags: Option<Vec<String>>,
    /// Whether this rule was created using AI assistance
    pub ai_generated: Option<bool>,
    /// Whether real-time detection is enabled for this rule
    pub realtime_enabled: Option<bool>,
    /// Detection execution mode (real-time or scheduled)
    pub detection_mode: Option<DetectionMode>,
    /// Base risk score (0-100), defaults based on severity if not set
    pub risk_score: Option<i32>,
    /// UDM field to extract risk entity from (e.g., src_ip, user, hostname)
    pub risk_entity_field: Option<String>,
    /// Conditional score modifiers
    pub risk_modifiers: Option<Vec<RiskModifier>>,
    /// Custom lookback period in minutes for scheduled execution
    pub lookback_minutes: Option<i32>,
    /// Dataset this rule queries: "logs" (default), "spans", "metrics", "risk",
    /// or "deviations" (`nano/spool`-only). Non-logs rules force scheduled mode.
    pub dataset: Option<String>,
    /// Semantic baseline version pinned for `dataset="deviations"` rules
    /// (defaults to `BEHAVIOR_BASELINE_VERSION` when omitted on deviations rules).
    #[serde(default)]
    pub baseline_version: Option<i32>,
    /// Whether auto-tuning is enabled for this rule
    pub auto_tuning_enabled: Option<bool>,
    /// Minimum confidence threshold for auto-tuning (0.0-1.0)
    pub auto_tuning_min_confidence: Option<f64>,
    /// Whether this rule is marked as critical (prevents auto-tuning)
    pub auto_tuning_critical: Option<bool>,
    /// AI triage hints for guiding automated alert analysis
    pub ai_triage_hints: Option<AiTriageHints>,
    /// Synthetic OCSF 1.10 attack event fixtures (max 10, 32 KiB each, 128 KiB total; NAN-6444).
    #[serde(default)]
    pub canary_events: Option<Vec<CanaryEventFixture>>,
    /// Folder for organizing rules (network, identity, endpoint, cloud, stash, or custom)
    pub folder: Option<String>,
    /// Visibility for cases created by this rule ('public', 'group', 'private')
    pub case_visibility: Option<String>,
    /// Group IDs for case permissions (when case_visibility = 'group')
    pub case_group_ids: Option<Vec<Uuid>>,
    /// Group to assign cases to (queue routing). Overrides system default.
    pub case_assigned_group: Option<Uuid>,
    /// Alert mode: grouped (default) or per_event (each match → its own alert)
    pub alert_mode: Option<AlertMode>,
    /// Playbook attachment mode for alerts: 'none' (default), 'specific', or 'adaptive'
    pub playbook_selector_mode: Option<String>,
    /// Library playbook to attach (required when playbook_selector_mode = 'specific')
    #[serde(default, with = "typeid::playbook::opt")]
    #[schema(value_type = Option<String>)]
    pub playbook_id: Option<Uuid>,
    /// Detection-as-Code provenance: path of this rule's file within its DaC repo.
    /// Set by the DaC pipeline on import so tuning PRs target the real file (NAN-1764).
    #[serde(default)]
    pub source_path: Option<String>,
    /// Detection-as-Code provenance: repo URL this rule was imported from (NAN-1764).
    #[serde(default)]
    pub source_repo_url: Option<String>,
    /// Per-(rule, entity) alert cooldown in minutes (NAN-1805). None/0 = off.
    /// Time-based re-fire throttle anchored on a durable table (see
    /// [`DetectionRule::alert_cooldown_minutes`]). 0-10080 (7 days).
    #[serde(default)]
    pub alert_cooldown_minutes: Option<i32>,
}

/// Input for updating a detection rule
#[derive(Debug, Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
pub struct UpdateDetectionRule {
    pub name: Option<String>,
    pub description: Option<String>,
    pub query: Option<String>,
    pub severity: Option<Severity>,
    pub mitre_tactics: Option<Vec<String>>,
    pub mitre_techniques: Option<Vec<String>>,
    /// Cron schedule (5- or 6-field). Omitted or blank keeps the stored
    /// schedule. A scheduled rule that has none gets the default
    /// `*/5 * * * *`; on a Live or Alerting rule that starts it running, so
    /// it needs `detections:promote` like any schedule change.
    pub schedule_cron: Option<String>,
    /// Rule mode - set to Alerting when bake-in is complete
    pub mode: Option<RuleMode>,
    /// AI-generated narrative
    pub narrative: Option<String>,
    /// Reference URL
    pub reference_url: Option<String>,
    /// Author
    pub author: Option<String>,
    /// Tags
    pub tags: Option<Vec<String>>,
    /// Whether this rule was created using AI assistance
    pub ai_generated: Option<bool>,
    /// Whether real-time detection is enabled for this rule
    pub realtime_enabled: Option<bool>,
    /// Detection execution mode (real-time or scheduled)
    pub detection_mode: Option<DetectionMode>,
    /// Materialized view name for real-time rules. Server-managed: always
    /// derived from the rule id. Ignored when sent by a client (security review
    /// 2026-11-08, NAN-5018); only server code sets it.
    #[serde(skip_deserializing)]
    #[schema(read_only)]
    pub materialized_view_name: Option<Option<String>>,
    /// Base risk score (0-100), defaults based on severity if not set
    pub risk_score: Option<i32>,
    /// UDM field to extract risk entity from (e.g., src_ip, user, hostname)
    pub risk_entity_field: Option<String>,
    /// Conditional score modifiers
    pub risk_modifiers: Option<Vec<RiskModifier>>,
    /// Whether the rule is archived (hidden by default, must be unarchived before activating)
    pub archived: Option<bool>,
    /// Custom lookback period in minutes for scheduled execution
    pub lookback_minutes: Option<i32>,
    /// Dataset this rule queries: "logs" (default), "spans", "metrics", "risk",
    /// or "deviations".
    pub dataset: Option<String>,
    /// Semantic baseline version pinned for `dataset="deviations"` rules.
    #[serde(default)]
    pub baseline_version: Option<i32>,
    /// Whether auto-tuning is enabled for this rule
    pub auto_tuning_enabled: Option<bool>,
    /// Minimum confidence threshold for auto-tuning (0.0-1.0)
    pub auto_tuning_min_confidence: Option<f64>,
    /// Whether this rule is marked as critical (prevents auto-tuning)
    pub auto_tuning_critical: Option<bool>,
    /// AI triage hints for guiding automated alert analysis
    pub ai_triage_hints: Option<AiTriageHints>,
    /// Synthetic OCSF 1.10 attack event fixtures (max 10, 32 KiB each, 128 KiB total; NAN-6444).
    /// `None` preserves existing fixtures; `Some(vec![])` clears them.
    #[serde(default)]
    pub canary_events: Option<Vec<CanaryEventFixture>>,
    /// Folder for organizing rules (network, identity, endpoint, cloud, stash, or custom)
    pub folder: Option<String>,
    /// Visibility for cases created by this rule ('public', 'group', 'private')
    pub case_visibility: Option<String>,
    /// Group IDs for case permissions (when case_visibility = 'group')
    pub case_group_ids: Option<Vec<Uuid>>,
    /// Group to assign cases to (queue routing). Overrides system default.
    pub case_assigned_group: Option<Uuid>,
    /// Alert mode: grouped or per_event (each match → its own alert)
    pub alert_mode: Option<AlertMode>,
    /// Playbook attachment mode for alerts: 'none', 'specific', or 'adaptive'
    pub playbook_selector_mode: Option<String>,
    /// Library playbook to attach (set only when playbook_selector_mode = 'specific';
    /// server clears automatically when mode becomes 'none' or 'adaptive')
    #[serde(default, with = "typeid::playbook::opt")]
    #[schema(value_type = Option<String>)]
    pub playbook_id: Option<Uuid>,
    /// Detection-as-Code provenance: path of this rule's file within its DaC repo.
    /// Preserved across normal edits (COALESCE); only a re-import updates it (NAN-1764).
    #[serde(default)]
    pub source_path: Option<String>,
    /// Detection-as-Code provenance: repo URL this rule was imported from (NAN-1764).
    #[serde(default)]
    pub source_repo_url: Option<String>,
    /// Per-(rule, entity) alert cooldown in minutes (NAN-1805). Set 0 to
    /// disable (COALESCE update semantics — None leaves the stored value).
    /// 0-10080 (7 days).
    #[serde(default)]
    pub alert_cooldown_minutes: Option<i32>,
}

/// Validation error for detection rule risk fields
#[derive(Debug, Clone, PartialEq)]
pub enum RiskValidationError {
    /// Risk score is outside the valid range (0-100)
    ScoreOutOfBounds(i32),
    /// Risk modifier score is outside the valid range (0-100)
    ModifierScoreOutOfBounds(i32),
    /// Risk modifier condition is invalid
    InvalidModifierCondition(String),
}

/// Validation error for detection rule auto-tuning fields
#[derive(Debug, Clone, PartialEq)]
pub enum AutoTuningValidationError {
    /// Auto-tuning confidence threshold is outside the valid range (0.0-1.0)
    ConfidenceOutOfBounds(f64),
}

/// Validation error for detection rule fields
#[derive(Debug, Clone, PartialEq)]
pub enum FieldValidationError {
    /// case_visibility has an invalid value (must be "public", "group", or "private")
    InvalidCaseVisibility(String),
    /// case_visibility is "group" but no group_ids provided
    GroupVisibilityWithoutGroups,
    /// case_visibility "group" / case_group_ids sent to the open edition,
    /// which has no case groups (cases are enterprise-only)
    CaseGroupsRequireEnterprise,
    /// lookback_minutes is out of valid range (must be 1-10080, i.e., 1 minute to 7 days)
    LookbackMinutesOutOfBounds(i32),
    /// folder has an invalid value
    InvalidFolder(String),
    /// playbook_selector_mode has an invalid value
    InvalidPlaybookSelectorMode(String),
    /// playbook_selector_mode is 'specific' but no playbook_id provided
    SpecificPlaybookWithoutId,
    /// playbook_id provided but playbook_selector_mode is not 'specific'
    PlaybookIdWithoutSpecificMode,
    /// dataset has an invalid value (must be 'logs', 'spans', 'metrics', or 'risk')
    InvalidDataset(String),
    /// alert_cooldown_minutes is out of valid range (0 = off, max 10080 = 7 days)
    AlertCooldownOutOfBounds(i32),
    /// canary_events failed bounds or schema validation (NAN-6444)
    InvalidCanaryEvents(String),
}

impl std::fmt::Display for RiskValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RiskValidationError::ScoreOutOfBounds(score) => {
                write!(f, "Risk score {} is out of bounds (must be 0-100)", score)
            }
            RiskValidationError::ModifierScoreOutOfBounds(score) => {
                write!(
                    f,
                    "Risk modifier score {} is out of bounds (must be 0-100)",
                    score
                )
            }
            RiskValidationError::InvalidModifierCondition(msg) => {
                write!(f, "Invalid risk modifier condition: {}", msg)
            }
        }
    }
}

impl std::error::Error for RiskValidationError {}

impl std::fmt::Display for AutoTuningValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AutoTuningValidationError::ConfidenceOutOfBounds(confidence) => {
                write!(
                    f,
                    "Auto-tuning confidence threshold {} is out of bounds (must be 0.0-1.0)",
                    confidence
                )
            }
        }
    }
}

impl std::error::Error for AutoTuningValidationError {}

impl std::fmt::Display for FieldValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FieldValidationError::InvalidCaseVisibility(value) => {
                write!(
                    f,
                    "Invalid case_visibility '{}' (must be 'public', 'group', or 'private')",
                    value
                )
            }
            FieldValidationError::GroupVisibilityWithoutGroups => {
                write!(
                    f,
                    "case_visibility is 'group' but no case_group_ids provided"
                )
            }
            FieldValidationError::CaseGroupsRequireEnterprise => {
                write!(
                    f,
                    "case_visibility 'group' and case_group_ids require the enterprise edition"
                )
            }
            FieldValidationError::LookbackMinutesOutOfBounds(minutes) => {
                write!(
                    f,
                    "lookback_minutes {} is out of bounds (must be 1-10080)",
                    minutes
                )
            }
            FieldValidationError::InvalidFolder(value) => {
                write!(f, "Invalid folder '{}' (must be 'network', 'identity', 'endpoint', 'cloud', 'stash', or custom alphanumeric)", value)
            }
            FieldValidationError::InvalidPlaybookSelectorMode(value) => {
                write!(f, "Invalid playbook_selector_mode '{}' (must be 'none', 'specific', or 'adaptive')", value)
            }
            FieldValidationError::SpecificPlaybookWithoutId => {
                write!(f, "playbook_selector_mode is 'specific' but no playbook_id provided")
            }
            FieldValidationError::PlaybookIdWithoutSpecificMode => {
                write!(f, "playbook_id provided but playbook_selector_mode is not 'specific'")
            }
            FieldValidationError::InvalidDataset(value) => {
                write!(
                    f,
                    "Invalid dataset '{}' (must be 'logs', 'spans', 'metrics', 'risk', or 'deviations')",
                    value
                )
            }
            FieldValidationError::AlertCooldownOutOfBounds(minutes) => {
                write!(
                    f,
                    "alert_cooldown_minutes {} is out of bounds (must be 0-{}; 0 disables the cooldown)",
                    minutes, MAX_ALERT_COOLDOWN_MINUTES
                )
            }
            FieldValidationError::InvalidCanaryEvents(reason) => {
                write!(f, "Invalid canary_events: {}", reason)
            }
        }
    }
}

impl std::error::Error for FieldValidationError {}

/// Valid case visibility values
pub const VALID_CASE_VISIBILITIES: &[&str] = &["public", "group", "private"];

/// Valid folder values (built-in, custom folders are allowed if alphanumeric)
pub const BUILTIN_FOLDERS: &[&str] = &["network", "identity", "endpoint", "cloud", "stash"];

/// Maximum lookback period in minutes (7 days)
pub const MAX_LOOKBACK_MINUTES: i32 = 10080;

/// Valid playbook selector modes (rule → playbook assignment at firing time)
pub const VALID_PLAYBOOK_SELECTOR_MODES: &[&str] = &["none", "specific", "adaptive"];

/// Valid dataset values for a detection rule (NAN-1561, NAN-1805, 2.7.3).
/// NULL/"logs" = default UDM/OCSF logs; "spans"/"metrics" = OTLP datasets;
/// "risk" = derived accumulated-entity-risk grain; "deviations" = continuous
/// baseline behavioral deviations (`nano/spool` only). Non-logs datasets are
/// scheduled-only.
pub const VALID_DATASETS: &[&str] = &["logs", "spans", "metrics", "risk", "deviations"];

/// Maximum per-(rule, entity) alert cooldown: 7 days (NAN-1805) — matches
/// [`MAX_LOOKBACK_MINUTES`] and stays well inside the 30-day opportunistic
/// prune of the durable anchor table.
pub const MAX_ALERT_COOLDOWN_MINUTES: i32 = 10080;

impl NewDetectionRule {
    /// Validate risk-related fields
    ///
    /// Returns Ok(()) if all risk fields are valid, or an error describing the validation failure.
    pub fn validate_risk_fields(&self) -> Result<(), RiskValidationError> {
        // Validate risk_score bounds (0-100)
        if let Some(score) = self.risk_score {
            if score < 0 || score > 100 {
                return Err(RiskValidationError::ScoreOutOfBounds(score));
            }
        }

        // Validate risk_modifiers
        if let Some(ref modifiers) = self.risk_modifiers {
            for modifier in modifiers {
                // Validate modifier score bounds
                if modifier.score < 0 || modifier.score > 100 {
                    return Err(RiskValidationError::ModifierScoreOutOfBounds(
                        modifier.score,
                    ));
                }
                // Validate modifier condition
                if let Err(e) = RiskModifier::validate_condition(&modifier.condition) {
                    return Err(RiskValidationError::InvalidModifierCondition(e.to_string()));
                }
            }
        }

        Ok(())
    }

    /// Validate auto-tuning related fields
    ///
    /// Returns Ok(()) if all auto-tuning fields are valid, or an error describing the validation failure.
    pub fn validate_auto_tuning_fields(&self) -> Result<(), AutoTuningValidationError> {
        // Validate auto_tuning_min_confidence bounds (0.0-1.0); the negated
        // contains() also rejects NaN, which would otherwise pass both
        // comparisons and trip the database check constraint
        if let Some(confidence) = self.auto_tuning_min_confidence {
            if !(0.0..=1.0).contains(&confidence) {
                return Err(AutoTuningValidationError::ConfidenceOutOfBounds(confidence));
            }
        }

        Ok(())
    }

    /// Validate field constraints (case_visibility, lookback_minutes, folder)
    ///
    /// Returns Ok(()) if all fields are valid, or an error describing the validation failure.
    pub fn validate_fields(&self) -> Result<(), FieldValidationError> {
        // The open edition has no case groups: refuse rather than silently
        // dropping the group associations (NAN-5056).
        #[cfg(not(feature = "enterprise"))]
        if self.case_visibility.as_deref() == Some("group")
            || self.case_group_ids.as_ref().is_some_and(|ids| !ids.is_empty())
        {
            return Err(FieldValidationError::CaseGroupsRequireEnterprise);
        }

        // Validate case_visibility enum
        if let Some(ref visibility) = self.case_visibility {
            if !VALID_CASE_VISIBILITIES.contains(&visibility.as_str()) {
                return Err(FieldValidationError::InvalidCaseVisibility(
                    visibility.clone(),
                ));
            }
            // If visibility is "group", ensure group_ids are provided
            if visibility == "group" {
                match &self.case_group_ids {
                    None => return Err(FieldValidationError::GroupVisibilityWithoutGroups),
                    Some(ids) if ids.is_empty() => {
                        return Err(FieldValidationError::GroupVisibilityWithoutGroups)
                    }
                    _ => {}
                }
            }
        }

        // Validate lookback_minutes bounds (1 minute to 7 days)
        if let Some(minutes) = self.lookback_minutes {
            if minutes < 1 || minutes > MAX_LOOKBACK_MINUTES {
                return Err(FieldValidationError::LookbackMinutesOutOfBounds(minutes));
            }
        }

        // Validate folder - must be builtin or alphanumeric custom
        if let Some(ref folder) = self.folder {
            let is_valid = BUILTIN_FOLDERS.contains(&folder.as_str())
                || (folder.len() <= 50
                    && folder
                        .chars()
                        .all(|c| c.is_alphanumeric() || c == '_' || c == '-'));
            if !is_valid {
                return Err(FieldValidationError::InvalidFolder(folder.clone()));
            }
        }

        // Validate playbook selector mode + playbook_id coupling
        let mode = self.playbook_selector_mode.as_deref().unwrap_or("none");
        if !VALID_PLAYBOOK_SELECTOR_MODES.contains(&mode) {
            return Err(FieldValidationError::InvalidPlaybookSelectorMode(
                mode.to_string(),
            ));
        }
        match (mode, self.playbook_id) {
            ("specific", None) => return Err(FieldValidationError::SpecificPlaybookWithoutId),
            ("none" | "adaptive", Some(_)) => {
                return Err(FieldValidationError::PlaybookIdWithoutSpecificMode)
            }
            _ => {}
        }

        // Validate dataset (NAN-1561). An unknown value would otherwise silently
        // degrade to a logs scan via Dataset::from_selector, so reject it here.
        if let Some(ref ds) = self.dataset {
            if !VALID_DATASETS.contains(&ds.as_str()) {
                return Err(FieldValidationError::InvalidDataset(ds.clone()));
            }
        }

        // Validate alert_cooldown_minutes bounds (NAN-1805): 0 = off, max 7 days.
        if let Some(minutes) = self.alert_cooldown_minutes {
            if !(0..=MAX_ALERT_COOLDOWN_MINUTES).contains(&minutes) {
                return Err(FieldValidationError::AlertCooldownOutOfBounds(minutes));
            }
        }

        // Validate canary_events bounds and shape (NAN-6444).
        if let Some(ref fixtures) = self.canary_events {
            validate_canary_events(fixtures).map_err(FieldValidationError::InvalidCanaryEvents)?;
        }

        Ok(())
    }
}

impl UpdateDetectionRule {
    /// Validate risk-related fields
    ///
    /// Returns Ok(()) if all risk fields are valid, or an error describing the validation failure.
    pub fn validate_risk_fields(&self) -> Result<(), RiskValidationError> {
        // Validate risk_score bounds (0-100)
        if let Some(score) = self.risk_score {
            if score < 0 || score > 100 {
                return Err(RiskValidationError::ScoreOutOfBounds(score));
            }
        }

        // Validate risk_modifiers
        if let Some(ref modifiers) = self.risk_modifiers {
            for modifier in modifiers {
                // Validate modifier score bounds
                if modifier.score < 0 || modifier.score > 100 {
                    return Err(RiskValidationError::ModifierScoreOutOfBounds(
                        modifier.score,
                    ));
                }
                // Validate modifier condition
                if let Err(e) = RiskModifier::validate_condition(&modifier.condition) {
                    return Err(RiskValidationError::InvalidModifierCondition(e.to_string()));
                }
            }
        }

        Ok(())
    }

    /// Validate auto-tuning related fields
    ///
    /// Returns Ok(()) if all auto-tuning fields are valid, or an error describing the validation failure.
    pub fn validate_auto_tuning_fields(&self) -> Result<(), AutoTuningValidationError> {
        // Validate auto_tuning_min_confidence bounds (0.0-1.0); the negated
        // contains() also rejects NaN, which would otherwise pass both
        // comparisons and trip the database check constraint
        if let Some(confidence) = self.auto_tuning_min_confidence {
            if !(0.0..=1.0).contains(&confidence) {
                return Err(AutoTuningValidationError::ConfidenceOutOfBounds(confidence));
            }
        }

        Ok(())
    }

    /// Validate field constraints (case_visibility, lookback_minutes, folder)
    ///
    /// Returns Ok(()) if all fields are valid, or an error describing the validation failure.
    pub fn validate_fields(&self) -> Result<(), FieldValidationError> {
        // The open edition has no case groups: refuse rather than silently
        // dropping the group associations (NAN-5056).
        #[cfg(not(feature = "enterprise"))]
        if self.case_visibility.as_deref() == Some("group")
            || self.case_group_ids.as_ref().is_some_and(|ids| !ids.is_empty())
        {
            return Err(FieldValidationError::CaseGroupsRequireEnterprise);
        }

        // Validate case_visibility enum
        if let Some(ref visibility) = self.case_visibility {
            if !VALID_CASE_VISIBILITIES.contains(&visibility.as_str()) {
                return Err(FieldValidationError::InvalidCaseVisibility(
                    visibility.clone(),
                ));
            }
            // If visibility is "group", ensure group_ids are provided
            if visibility == "group" {
                match &self.case_group_ids {
                    None => return Err(FieldValidationError::GroupVisibilityWithoutGroups),
                    Some(ids) if ids.is_empty() => {
                        return Err(FieldValidationError::GroupVisibilityWithoutGroups)
                    }
                    _ => {}
                }
            }
        }

        // Validate lookback_minutes bounds (1 minute to 7 days)
        if let Some(minutes) = self.lookback_minutes {
            if minutes < 1 || minutes > MAX_LOOKBACK_MINUTES {
                return Err(FieldValidationError::LookbackMinutesOutOfBounds(minutes));
            }
        }

        // Validate folder - must be builtin or alphanumeric custom
        if let Some(ref folder) = self.folder {
            let is_valid = BUILTIN_FOLDERS.contains(&folder.as_str())
                || (folder.len() <= 50
                    && folder
                        .chars()
                        .all(|c| c.is_alphanumeric() || c == '_' || c == '-'));
            if !is_valid {
                return Err(FieldValidationError::InvalidFolder(folder.clone()));
            }
        }

        // Validate playbook selector mode + playbook_id coupling.
        // In Update semantics: only check if mode is explicitly being set.
        // If the caller is setting mode='specific' without a playbook_id in the
        // same patch, reject — they must update both together. Conversely,
        // if the caller supplies a playbook_id with mode!='specific', reject.
        if let Some(ref mode) = self.playbook_selector_mode {
            if !VALID_PLAYBOOK_SELECTOR_MODES.contains(&mode.as_str()) {
                return Err(FieldValidationError::InvalidPlaybookSelectorMode(
                    mode.clone(),
                ));
            }
            match (mode.as_str(), self.playbook_id) {
                ("specific", None) => return Err(FieldValidationError::SpecificPlaybookWithoutId),
                ("none" | "adaptive", Some(_)) => {
                    return Err(FieldValidationError::PlaybookIdWithoutSpecificMode)
                }
                _ => {}
            }
        }

        // Validate dataset (NAN-1561) if it is being set in this patch.
        if let Some(ref ds) = self.dataset {
            if !VALID_DATASETS.contains(&ds.as_str()) {
                return Err(FieldValidationError::InvalidDataset(ds.clone()));
            }
        }

        // Validate alert_cooldown_minutes bounds (NAN-1805) if set in this patch.
        if let Some(minutes) = self.alert_cooldown_minutes {
            if !(0..=MAX_ALERT_COOLDOWN_MINUTES).contains(&minutes) {
                return Err(FieldValidationError::AlertCooldownOutOfBounds(minutes));
            }
        }

        // Validate canary_events bounds and shape (NAN-6444) if set in this patch.
        if let Some(ref fixtures) = self.canary_events {
            validate_canary_events(fixtures).map_err(FieldValidationError::InvalidCanaryEvents)?;
        }

        Ok(())
    }
}

// =============================================================================
// Case Permission Types for Detection Rules
// =============================================================================

use crate::models::SharedGroup;

/// Detection rule with case permission groups included
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DetectionRuleWithCaseGroups {
    #[serde(flatten)]
    pub rule: DetectionRule,
    /// Groups that cases from this rule will be shared with
    pub case_groups: Vec<SharedGroup>,
}

/// Request to update case permissions for a detection rule
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdateRuleCasePermissionsRequest {
    /// Visibility for cases created by this rule ('public', 'group', 'private')
    pub case_visibility: String,
    /// Group IDs for case permissions (required when case_visibility = 'group')
    pub case_group_ids: Option<Vec<Uuid>>,
    /// Group to assign cases to (queue routing). Overrides system default.
    pub case_assigned_group: Option<Uuid>,
}

#[cfg(all(test, not(feature = "enterprise")))]
#[path = "detection_rule_open_edition_tests.rs"]
mod open_edition_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn new_rule_with_confidence(confidence: Option<f64>) -> NewDetectionRule {
        NewDetectionRule {
            name: "Test Rule".to_string(),
            description: None,
            query: "error".to_string(),
            severity: Severity::Medium,
            mitre_tactics: None,
            mitre_techniques: None,
            schedule_cron: None,
            mode: None,
            narrative: None,
            reference_url: None,
            author: None,
            tags: None,
            ai_generated: None,
            realtime_enabled: None,
            detection_mode: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: None,
            lookback_minutes: None,
            dataset: None,
            auto_tuning_enabled: None,
            auto_tuning_min_confidence: confidence,
            auto_tuning_critical: None,
            ai_triage_hints: None,
            canary_events: None,
            folder: None,
            case_visibility: None,
            case_group_ids: None,
            case_assigned_group: None,
            alert_mode: None,
            playbook_selector_mode: None,
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            alert_cooldown_minutes: None,
            baseline_version: None,
        }
    }

    #[test]
    fn new_rule_confidence_out_of_bounds_rejected() {
        for confidence in [-1.0, -0.001, 1.001, 1.5, f64::NAN, f64::INFINITY] {
            let rule = new_rule_with_confidence(Some(confidence));
            assert!(
                matches!(
                    rule.validate_auto_tuning_fields(),
                    Err(AutoTuningValidationError::ConfidenceOutOfBounds(_))
                ),
                "confidence {} should be rejected",
                confidence
            );
        }
    }

    #[test]
    fn new_rule_confidence_in_bounds_accepted() {
        for confidence in [0.0, 0.5, 1.0] {
            let rule = new_rule_with_confidence(Some(confidence));
            assert!(
                rule.validate_auto_tuning_fields().is_ok(),
                "confidence {} should be accepted",
                confidence
            );
        }
        assert!(new_rule_with_confidence(None)
            .validate_auto_tuning_fields()
            .is_ok());
    }

    #[test]
    fn new_rule_critical_with_auto_tuning_enabled_accepted() {
        // The rule editor's auto-tune popover allows marking a rule critical
        // while auto-tuning stays enabled (critical = reviewer sign-off
        // required); validation must not reject that combination
        let mut rule = new_rule_with_confidence(Some(0.8));
        rule.auto_tuning_enabled = Some(true);
        rule.auto_tuning_critical = Some(true);
        assert!(rule.validate_auto_tuning_fields().is_ok());
    }

    #[test]
    fn update_rule_confidence_out_of_bounds_rejected() {
        for confidence in [-1.0, 1.5, f64::NAN] {
            let update = UpdateDetectionRule {
                auto_tuning_min_confidence: Some(confidence),
                ..Default::default()
            };
            assert!(
                matches!(
                    update.validate_auto_tuning_fields(),
                    Err(AutoTuningValidationError::ConfidenceOutOfBounds(_))
                ),
                "confidence {} should be rejected",
                confidence
            );
        }
    }

    #[test]
    fn update_rule_confidence_in_bounds_accepted() {
        for confidence in [Some(0.0), Some(0.5), Some(1.0), None] {
            let update = UpdateDetectionRule {
                auto_tuning_min_confidence: confidence,
                ..Default::default()
            };
            assert!(
                update.validate_auto_tuning_fields().is_ok(),
                "confidence {:?} should be accepted",
                confidence
            );
        }
    }

    #[test]
    fn update_rule_critical_only_partial_update_accepted() {
        // A partial update flipping only auto_tuning_critical must not be
        // rejected regardless of the rule's stored auto_tuning_enabled state
        let update = UpdateDetectionRule {
            auto_tuning_critical: Some(true),
            ..Default::default()
        };
        assert!(update.validate_auto_tuning_fields().is_ok());
    }

    #[test]
    fn risk_dataset_accepted_by_field_validation() {
        // NAN-1805: 'risk' joined the valid dataset set (migration 249).
        let mut rule = new_rule_with_confidence(None);
        rule.dataset = Some("risk".to_string());
        assert!(rule.validate_fields().is_ok());

        let update = UpdateDetectionRule {
            dataset: Some("risk".to_string()),
            ..Default::default()
        };
        assert!(update.validate_fields().is_ok());

        // Unknown values still rejected.
        rule.dataset = Some("riskier".to_string());
        assert!(matches!(
            rule.validate_fields(),
            Err(FieldValidationError::InvalidDataset(_))
        ));
    }

    #[test]
    fn alert_cooldown_bounds_enforced() {
        // NAN-1805: 0 (off) through 10080 (7 days) accepted; out of range rejected.
        for minutes in [0, 1, 240, MAX_ALERT_COOLDOWN_MINUTES] {
            let mut rule = new_rule_with_confidence(None);
            rule.alert_cooldown_minutes = Some(minutes);
            assert!(rule.validate_fields().is_ok(), "cooldown {minutes} accepted");
        }
        for minutes in [-1, MAX_ALERT_COOLDOWN_MINUTES + 1] {
            let mut rule = new_rule_with_confidence(None);
            rule.alert_cooldown_minutes = Some(minutes);
            assert!(
                matches!(
                    rule.validate_fields(),
                    Err(FieldValidationError::AlertCooldownOutOfBounds(_))
                ),
                "cooldown {minutes} rejected"
            );
            let update = UpdateDetectionRule {
                alert_cooldown_minutes: Some(minutes),
                baseline_version: None,
                ..Default::default()
            };
            assert!(matches!(
                update.validate_fields(),
                Err(FieldValidationError::AlertCooldownOutOfBounds(_))
            ));
        }
    }

    #[test]
    fn canary_events_strict_bounds_and_validation_enforced() {
        let valid_fixture = |idx: usize| CanaryEventFixture {
            id: Some(format!("c-{idx}")),
            name: format!("Encoded PowerShell cradle {idx}"),
            description: Some("Synthetic OCSF 1.10 process event".to_string()),
            event: serde_json::json!({
                "class_uid": 1007,
                "activity_id": 1,
                "process": { "name": "powershell.exe", "cmd_line": "powershell -enc SQBFAFgA" },
                "actor": { "user": { "name": "jdoe" } },
            }),
        };

        // 10 fixtures accepted; 11 rejected.
        let ten: Vec<_> = (0..MAX_CANARY_EVENTS_PER_RULE).map(valid_fixture).collect();
        assert!(validate_canary_events(&ten).is_ok());

        let eleven: Vec<_> = (0..=MAX_CANARY_EVENTS_PER_RULE).map(valid_fixture).collect();
        assert!(validate_canary_events(&eleven).is_err());

        // Single fixture > 32 KiB rejected.
        let mut oversized = valid_fixture(1);
        oversized.event["process"]["cmd_line"] =
            serde_json::Value::String("A".repeat(MAX_CANARY_EVENT_BYTES));
        assert!(validate_canary_events(&[oversized]).is_err());

        // Total > 128 KiB across <= 10 fixtures rejected even when each fixture is < 32 KiB.
        let chunky: Vec<_> = (0..6)
            .map(|i| CanaryEventFixture {
                id: Some(format!("big-{i}")),
                name: format!("Chunky canary {i}"),
                description: None,
                event: serde_json::json!({
                    "class_uid": 1007,
                    "process": { "cmd_line": "B".repeat(24 * 1024) },
                }),
            })
            .collect();
        assert!(validate_canary_events(&chunky).is_err());

        // Non-object event rejected; empty object rejected; invalid class_uid rejected.
        let non_object = CanaryEventFixture {
            id: None,
            name: "Bad payload".to_string(),
            description: None,
            event: serde_json::json!(["not", "an", "object"]),
        };
        assert!(validate_canary_events(&[non_object]).is_err());

        let empty_obj = CanaryEventFixture {
            id: None,
            name: "Empty payload".to_string(),
            description: None,
            event: serde_json::json!({}),
        };
        assert!(validate_canary_events(&[empty_obj]).is_err());

        let bad_class_uid = CanaryEventFixture {
            id: None,
            name: "Bad class_uid".to_string(),
            description: None,
            event: serde_json::json!({ "class_uid": "1007" }),
        };
        assert!(validate_canary_events(&[bad_class_uid]).is_err());

        // Duplicate fixture ids rejected.
        let dup_a = valid_fixture(1);
        let dup_b = valid_fixture(1);
        assert!(validate_canary_events(&[dup_a, dup_b]).is_err());

        // Missing class_uid is accepted with a hygiene warning.
        let no_class_uid = CanaryEventFixture {
            id: None,
            name: "Minimal process event".to_string(),
            description: None,
            event: serde_json::json!({ "process": { "name": "powershell.exe" } }),
        };
        assert!(validate_canary_events(&[no_class_uid.clone()]).is_ok());
        assert_eq!(canary_ocsf_warnings(&[no_class_uid]).len(), 1);

        // Wired through NewDetectionRule & UpdateDetectionRule validate_fields().
        let mut rule = new_rule_with_confidence(None);
        rule.canary_events = Some(eleven.clone());
        assert!(matches!(
            rule.validate_fields(),
            Err(FieldValidationError::InvalidCanaryEvents(_))
        ));
        let update = UpdateDetectionRule {
            canary_events: Some(eleven),
            ..Default::default()
        };
        assert!(matches!(
            update.validate_fields(),
            Err(FieldValidationError::InvalidCanaryEvents(_))
        ));
    }
}
