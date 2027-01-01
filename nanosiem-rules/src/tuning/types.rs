// SPDX-License-Identifier: AGPL-3.0-or-later

//! AI Detection Auto-Tuning Types
//!
//! Core types for the auto-tuning system including metrics, baselines,
//! threshold breaches, tuning proposals, test results, and audit logs.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

use nanosiem_core::models::AiTriageHints;

/// Fail-closed caller tenant-scope authority verified under the `FOR UPDATE`
/// lock on `detection_rules` during proposal applications and exception-lease mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleScopeGuard {
    pub caller_tenant: Option<String>,
    pub is_unscoped_system_admin: bool,
}

/// Status of a baseline: provisional (early data) vs established (full confidence)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BaselineStatus {
    /// Provisional baseline (< 7 days or < 168 data points). Uses wider thresholds (mean + 3σ).
    #[default]
    Provisional,
    /// Established baseline (7+ days and 168+ data points). Uses standard thresholds (mean + 2σ).
    Established,
}

/// Canonical rationale prefix identifying deterministic OCSF FP-graduation proposals
/// (`NAN-6443`) without requiring a schema migration. Enforced at BOTH the orchestrator
/// and `TuningRepository::ensure_autonomous_policy` DB boundary so FP-graduation proposals
/// NEVER auto-apply and always require explicit human review.
pub const FP_GRADUATION_RATIONALE_PREFIX: &str = "OCSF FP graduation:";

/// Type of tuning proposal
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProposalType {
    /// Query tuning - modifies the detection rule query
    #[default]
    QueryTuning,
    /// Hint update - updates AI triage hints for the rule
    HintUpdate,
    /// Silent-rule diagnostic — rule hasn't fired in N days. The proposal
    /// surfaces structured signals (source volume, missing fields, etc.) and
    /// recommends an action (disable, rewrite query, lower threshold).
    /// Approving a silent-rule proposal records the analyst decision without
    /// modifying the rule itself; phase-3 wiring will route specific signal
    /// recommendations through the existing apply paths.
    SilentRule,
}

impl std::fmt::Display for ProposalType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProposalType::QueryTuning => write!(f, "query_tuning"),
            ProposalType::HintUpdate => write!(f, "hint_update"),
            ProposalType::SilentRule => write!(f, "silent_rule"),
        }
    }
}

impl std::str::FromStr for ProposalType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "query_tuning" => Ok(ProposalType::QueryTuning),
            "hint_update" => Ok(ProposalType::HintUpdate),
            "silent_rule" => Ok(ProposalType::SilentRule),
            _ => Err(format!("Unknown proposal type: {}", s)),
        }
    }
}

/// Diff between current and proposed AI triage hints
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct HintsDiff {
    /// Conditions added to ignore_when
    pub added_ignore: Vec<String>,
    /// Conditions removed from ignore_when
    pub removed_ignore: Vec<String>,
    /// Conditions added to suspicious_when
    pub added_suspicious: Vec<String>,
    /// Conditions removed from suspicious_when
    pub removed_suspicious: Vec<String>,
    /// Whether the context field changed
    pub context_changed: bool,
    /// Previous context value (if changed)
    pub old_context: Option<String>,
    /// New context value (if changed)
    pub new_context: Option<String>,
}

impl HintsDiff {
    /// Calculate the diff between two AiTriageHints
    pub fn calculate(current: &AiTriageHints, proposed: &AiTriageHints) -> Self {
        let added_ignore: Vec<String> = proposed
            .ignore_when
            .iter()
            .filter(|h| !current.ignore_when.contains(h))
            .cloned()
            .collect();

        let removed_ignore: Vec<String> = current
            .ignore_when
            .iter()
            .filter(|h| !proposed.ignore_when.contains(h))
            .cloned()
            .collect();

        let added_suspicious: Vec<String> = proposed
            .suspicious_when
            .iter()
            .filter(|h| !current.suspicious_when.contains(h))
            .cloned()
            .collect();

        let removed_suspicious: Vec<String> = current
            .suspicious_when
            .iter()
            .filter(|h| !proposed.suspicious_when.contains(h))
            .cloned()
            .collect();

        let context_changed = current.context != proposed.context;

        Self {
            added_ignore,
            removed_ignore,
            added_suspicious,
            removed_suspicious,
            context_changed,
            old_context: if context_changed {
                current.context.clone()
            } else {
                None
            },
            new_context: if context_changed {
                proposed.context.clone()
            } else {
                None
            },
        }
    }

    /// Check if there are any changes
    pub fn has_changes(&self) -> bool {
        !self.added_ignore.is_empty()
            || !self.removed_ignore.is_empty()
            || !self.added_suspicious.is_empty()
            || !self.removed_suspicious.is_empty()
            || self.context_changed
    }

    /// Get a summary of changes
    pub fn summary(&self) -> Vec<String> {
        let mut changes = Vec::new();

        if !self.added_ignore.is_empty() {
            changes.push(format!(
                "Added {} benign condition(s)",
                self.added_ignore.len()
            ));
        }
        if !self.removed_ignore.is_empty() {
            changes.push(format!(
                "Removed {} benign condition(s)",
                self.removed_ignore.len()
            ));
        }
        if !self.added_suspicious.is_empty() {
            changes.push(format!(
                "Added {} suspicious condition(s)",
                self.added_suspicious.len()
            ));
        }
        if !self.removed_suspicious.is_empty() {
            changes.push(format!(
                "Removed {} suspicious condition(s)",
                self.removed_suspicious.len()
            ));
        }
        if self.context_changed {
            changes.push("Updated context".to_string());
        }

        changes
    }
}

/// Metrics collected for a detection rule
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct RuleMetrics {
    /// Rule ID
    pub rule_id: Uuid,
    /// Timestamp when metrics were collected
    pub timestamp: DateTime<Utc>,
    /// Alert count in the last 1 hour
    pub alert_count_1h: i64,
    /// Alert count in the last 24 hours
    pub alert_count_24h: i64,
    /// Alert count in the last 7 days
    pub alert_count_7d: i64,
    /// Number of unique users in alerts
    pub unique_users: i64,
    /// Number of unique hosts in alerts
    pub unique_hosts: i64,
    /// Number of unique IP addresses in alerts
    pub unique_ips: i64,
    /// Average severity of alerts
    pub avg_severity: f64,
    /// Query execution time in milliseconds
    pub execution_time_ms: i64,
}

/// Pattern identified in alerts
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AlertPattern {
    /// Field name (e.g., "process.name")
    pub field_name: String,
    /// Field value (e.g., "chrome.exe")
    pub field_value: String,
    /// Number of times this pattern occurred
    pub occurrence_count: i64,
    /// Percentage of total alerts with this pattern
    pub percentage: f64,
}

/// Statistical baseline for a detection rule
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct Baseline {
    /// Rule ID
    pub rule_id: Uuid,
    /// When the baseline was first established
    pub established_at: DateTime<Utc>,
    /// Last time the baseline was updated
    pub last_updated: DateTime<Utc>,
    /// Mean alerts per hour
    pub mean_alerts_per_hour: f64,
    /// Standard deviation of alerts per hour
    pub std_dev_alerts_per_hour: f64,
    /// 95th percentile of alerts per hour
    pub percentile_95: f64,
    /// 99th percentile of alerts per hour
    pub percentile_99: f64,
    /// Threshold for breach detection (mean + 2*std_dev)
    pub threshold_breach_level: f64,
    /// Number of data points used to calculate baseline
    pub data_points: i32,
    /// Whether the baseline is provisional or established (computed, not stored)
    #[sqlx(skip)]
    #[serde(default)]
    pub status: BaselineStatus,
}

impl Baseline {
    /// Compute the baseline status based on age and data points.
    /// Established requires 7+ days of data AND 168+ data points.
    pub fn compute_status(&mut self) {
        let age = Utc::now().signed_duration_since(self.established_at);
        if age >= chrono::Duration::days(7) && self.data_points >= 168 {
            self.status = BaselineStatus::Established;
        } else {
            self.status = BaselineStatus::Provisional;
        }
    }
}

/// Threshold breach detected for a rule
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct ThresholdBreach {
    /// Rule ID
    pub rule_id: Uuid,
    /// When the breach was detected
    pub detected_at: DateTime<Utc>,
    /// Current alert volume
    pub current_value: f64,
    /// Baseline mean value
    pub baseline_mean: f64,
    /// Baseline threshold (mean + 2*std_dev)
    pub baseline_threshold: f64,
    /// Magnitude of deviation in standard deviations
    pub deviation_magnitude: f64,
    /// Number of consecutive periods in breach
    pub consecutive_periods: i32,
    /// Whether this breach should trigger auto-tuning
    #[sqlx(rename = "tuning_triggered")]
    pub should_trigger_tuning: bool,
}

/// Safety validation result for a tuning proposal
///
/// NAN-2160: every field defaults, because `tuning_proposals.safety_validation`
/// is `NOT NULL DEFAULT '{}'` — the schema permits a value strict
/// deserialization rejected, and 21 live rows held `{}` or `{"is_safe": true}`.
/// A single such row anywhere in a page turned the whole proposal list into a
/// tenant-wide 500, and its detail read with it.
///
/// The defaults are the CONSERVATIVE reading, not merely the zero values: an
/// absent `is_safe` means "not known to be safe", and an absent
/// `critical_indicators_preserved` means "not known to preserve them". Absent
/// checks and warnings are empty because a validation that never ran produced
/// no findings — not because it found nothing wrong. Explicitly present fields
/// are always honoured, so `{"is_safe": true}` still reads as safe.
///
/// This keeps the read path resilient on mixed-version data during rollout. It
/// is deliberately NOT the whole fix: the auto-apply gate in
/// `tuning::repository::application` reads `is_safe` off the raw JSON with the
/// same fail-closed default, so a legacy row cannot auto-apply through either
/// path.
///
/// The `#[schema(required)]` attributes are load-bearing. `serde(default)`
/// governs how a stored ROW is read; the API RESPONSE is unaffected, because
/// nothing here is `skip_serializing_if` — every response still carries all
/// four fields. Without these, utoipa infers optionality from the serde
/// attribute and drops the whole `required` list, telling clients a field may
/// be absent when it never is.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SafetyValidation {
    /// Whether the proposal is safe to apply. Absent ⇒ `false` (fail closed).
    #[serde(default)]
    #[schema(required)]
    pub is_safe: bool,
    /// Whether critical security indicators are preserved. Absent ⇒ `false`.
    #[serde(default)]
    #[schema(required)]
    pub critical_indicators_preserved: bool,
    /// List of validation checks performed
    #[serde(default)]
    #[schema(required)]
    pub validation_checks: Vec<SafetyCheck>,
    /// Warnings about the proposal
    #[serde(default)]
    #[schema(required)]
    pub warnings: Vec<String>,
}

/// Individual safety check result
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SafetyCheck {
    /// Name of the check
    pub check_name: String,
    /// Whether the check passed
    pub passed: bool,
    /// Details about the check result
    pub details: String,
}

/// AI-generated tuning proposal for a detection rule
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct TuningProposal {
    /// Unique proposal ID
    pub id: Uuid,
    /// Rule ID being tuned
    pub rule_id: Uuid,
    /// Human-readable name of the rule this proposal targets. NAN-963:
    /// populated server-side by joining `rules` on `rule_id` so the
    /// queue UI doesn't fall back to a truncated UUID when the rules
    /// index hasn't loaded yet (or when a rule is archived but its
    /// proposal still in scope).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    /// When the proposal was created
    pub created_at: DateTime<Utc>,
    /// Type of proposal (query tuning or hint update)
    #[serde(default)]
    pub proposal_type: ProposalType,
    /// Original query before tuning (for query_tuning proposals)
    pub original_query: String,
    /// Proposed modified query (for query_tuning proposals)
    pub proposed_query: String,
    /// AI-generated rationale for the changes
    pub rationale: String,
    /// Confidence score (0.0 - 1.0)
    pub confidence_score: f64,
    /// Summary of changes made
    pub changes_summary: Vec<String>,
    /// Alert patterns that triggered this proposal
    pub affected_patterns: Vec<AlertPattern>,
    /// NAN-2085 / NAN-2088: DISTINCT normalized `source_type` manifest of the
    /// telemetry this proposal was derived from. Producers populate it via
    /// [`crate::tuning::scope::normalize_source_manifest`]; readers gate on it
    /// with [`crate::tuning::scope::TuningScope`].
    #[serde(default)]
    pub source_types: Vec<String>,
    /// NAN-2085 / NAN-2088: whether `source_types` is a COMPLETE account of the
    /// proposal's origin. `false` — the default, and what every pre-feature row
    /// carries — denies EVERY source-restricted reader, because the proposal's
    /// free-form text may contain values from any source.
    #[serde(default)]
    pub source_types_complete: bool,
    /// Safety validation results
    pub safety_validation: SafetyValidation,
    /// Current status of the proposal
    #[serde(default = "default_tuning_status")]
    pub status: TuningStatus,
    /// Current hints snapshot (for hint_update proposals)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_hints: Option<AiTriageHints>,
    /// Proposed new hints (for hint_update proposals)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_hints: Option<AiTriageHints>,
    /// Diff showing what changed in hints (for hint_update proposals)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hints_diff: Option<HintsDiff>,
    /// URL of the GitHub PR opened for this proposal when a detection-as-code
    /// push target is configured (NAN-1745). Set when `status` is `pr_opened`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    /// GitHub PR number for this proposal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<i32>,
    /// Last-known PR state (open/merged/closed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_state: Option<String>,
}

fn default_tuning_status() -> TuningStatus {
    TuningStatus::Proposed
}

/// Comparison metrics between original and tuned rule
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ComparisonMetrics {
    /// Number of alerts removed by tuning
    pub alerts_removed: i64,
    /// Number of alerts preserved
    pub alerts_preserved: i64,
    /// Number of unique entities removed
    pub unique_entities_removed: i64,
    /// Change in severity distribution
    pub severity_distribution_change: HashMap<String, i64>,
    /// Pattern changes
    pub pattern_changes: Vec<PatternChange>,
}

/// Change in alert pattern
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PatternChange {
    /// Field name
    pub field_name: String,
    /// Field value
    pub field_value: String,
    /// Count before tuning
    pub before_count: i64,
    /// Count after tuning
    pub after_count: i64,
}

/// One exact production schedule/lookback window used by a tuning proof.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct TuningValidationWindow {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

/// Durable evidence binding an autonomous apply decision to the exact queries,
/// source corpus, dataset, and production execution windows that were tested.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct TuningValidationProof {
    pub proof_version: u32,
    pub original_query_sha256: String,
    pub proposed_query_sha256: String,
    pub dataset: String,
    pub schedule_cron: String,
    pub lookback_minutes: i64,
    pub evaluation_start: DateTime<Utc>,
    pub evaluation_end: DateTime<Utc>,
    pub windows: Vec<TuningValidationWindow>,
    pub windows_sha256: String,
    pub corpus_count: u64,
    pub corpus_sha256: String,
    #[serde(default)]
    pub corpus_revision: i64,
    pub corpus_unique_source_count: u64,
    pub corpus_source_ids_sha256: String,
    pub corpus_truncated: bool,
    pub corpus_identity_complete: bool,
    pub original_match_count: u64,
    pub proposed_match_count: u64,
    pub original_source_ids_sha256: String,
    pub proposed_source_ids_sha256: String,
    pub original_failed_windows: u32,
    pub proposed_failed_windows: u32,
    pub original_truncated_windows: u32,
    pub proposed_truncated_windows: u32,
    pub original_identity_errors: u64,
    pub proposed_identity_errors: u64,
    pub original_rows_examined: u64,
    pub proposed_rows_examined: u64,
    pub original_bytes_examined: u64,
    pub proposed_bytes_examined: u64,
    pub original_budget_exceeded: bool,
    pub proposed_budget_exceeded: bool,
    pub counts_exact: bool,
    pub true_positives_preserved: bool,
    pub identity_mode: String,
    /// Number of rule canary attack fixtures replayed during validation (NAN-6444).
    #[serde(default)]
    pub canary_count: u64,
    /// Whether all attached canary attack fixtures continued firing (defaults true for legacy
    /// pre-NAN-6444 proofs with `canary_count == 0`).
    #[serde(default = "default_canaries_preserved")]
    pub canaries_preserved: bool,
    /// Canonical SHA-256 digest of the replayed canary fixtures when `canary_count > 0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_events_sha256: Option<String>,
}

fn default_canaries_preserved() -> bool {
    true
}

/// Test results for a tuning proposal
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct TestResults {
    /// Proposal ID being tested
    pub proposal_id: Uuid,
    /// When the test was performed
    pub tested_at: DateTime<Utc>,
    /// Number of alerts from original rule
    pub original_alert_count: i64,
    /// Number of alerts from tuned rule
    pub tuned_alert_count: i64,
    /// Percentage reduction in alerts
    pub reduction_percentage: f64,
    /// Whether known true positives still trigger
    pub true_positives_preserved: bool,
    /// Whether validation passed (30-80% reduction)
    pub validation_passed: bool,
    /// Detailed comparison metrics
    pub comparison_metrics: ComparisonMetrics,
    /// Exact durable proof required for autonomous application.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_proof: Option<TuningValidationProof>,
    /// Deterministic in-memory canary attack fixture replay results (NAN-6444).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_results: Option<nanosiem_core::CanaryReplaySummary>,
}

/// Detection rule version
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RuleVersion {
    /// Version ID
    pub id: i32,
    /// Rule ID
    pub rule_id: Uuid,
    /// Version number (incremental)
    pub version_number: i32,
    /// Query for this version
    pub query: String,
    /// Rule name
    pub name: String,
    /// Rule description
    pub description: Option<String>,
    /// Severity level
    pub severity: String,
    /// Whether this version is enabled
    pub enabled: bool,
    /// Whether this is the active version
    pub is_active: bool,
    /// When this version was created
    pub created_at: DateTime<Utc>,
    /// User who created this version
    pub created_by: Option<Uuid>,
    /// Reason for creating this version
    pub change_reason: String,
    /// Associated tuning proposal (if auto-tuned)
    pub tuning_proposal_id: Option<Uuid>,
    /// Version this was reverted from (if revert)
    pub reverted_from_version: Option<i32>,
    /// JSONB snapshot of YAML frontmatter settings and AI triage hints at version time
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_snapshot: Option<serde_json::Value>,
}

/// Format lookback minutes into the YAML frontmatter duration shorthand
/// matching frontend `formatMinutesToDuration` (`1440 -> "1d"`, `60 -> "1h"`, `15 -> "15m"`).
pub fn format_lookback_minutes(minutes: i32) -> String {
    if minutes >= 1440 && minutes % 1440 == 0 {
        format!("{}d", minutes / 1440)
    } else if minutes >= 60 && minutes % 60 == 0 {
        format!("{}h", minutes / 60)
    } else {
        format!("{minutes}m")
    }
}

/// Encode `(playbook_selector_mode, playbook_id)` into the YAML frontmatter
/// `playbook:` shorthand (`"adaptive"`, `"pb_<typeid>"`, or `None`).
pub fn encode_playbook_snapshot(
    selector_mode: &str,
    playbook_id: Option<Uuid>,
) -> Option<String> {
    match selector_mode {
        "adaptive" => Some("adaptive".to_string()),
        "specific" => playbook_id.map(|id| {
            nanosiem_core::typeid::encode(nanosiem_core::typeid::playbook::PREFIX, &id)
        }),
        _ => None,
    }
}

/// Normalize `detection_mode` database/enum text into YAML frontmatter spelling
/// (`"realtime"` | `"scheduled"`).
pub fn normalize_detection_mode_snapshot(raw: &str) -> &'static str {
    match raw {
        "real-time" | "realtime" => "realtime",
        _ => "scheduled",
    }
}

/// Inputs for building a version `metadata_snapshot` JSONB payload.
pub struct RuleMetadataSnapshotInput<'a> {
    pub author: Option<&'a str>,
    pub mode: &'a str,
    pub detection_mode: &'a str,
    pub dataset: Option<&'a str>,
    pub baseline_version: Option<i32>,
    pub folder: Option<&'a str>,
    pub alert_mode: &'a str,
    pub mitre_tactics: &'a [String],
    pub mitre_techniques: &'a [String],
    pub tags: &'a [String],
    pub playbook_selector_mode: &'a str,
    pub playbook_id: Option<Uuid>,
    pub schedule_cron: Option<&'a str>,
    pub lookback_minutes: Option<i32>,
    pub reference_url: Option<&'a str>,
    pub ai_triage_hints: serde_json::Value,
}

/// Build the canonical `metadata_snapshot` JSON object stored on
/// `detection_rule_versions`.
pub fn build_rule_metadata_snapshot(input: RuleMetadataSnapshotInput<'_>) -> serde_json::Value {
    let clean_opt = |s: Option<&str>| -> Option<String> {
        s.map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned)
    };
    let dataset = input
        .dataset
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("logs");
    let lookback = input
        .lookback_minutes
        .filter(|&m| m > 0)
        .map(format_lookback_minutes);
    let playbook = encode_playbook_snapshot(input.playbook_selector_mode, input.playbook_id);

    let mut obj = serde_json::Map::new();
    if let Some(author) = clean_opt(input.author) {
        obj.insert("author".to_string(), serde_json::Value::String(author));
    }
    obj.insert(
        "mode".to_string(),
        serde_json::Value::String(input.mode.to_string()),
    );
    obj.insert(
        "detection_mode".to_string(),
        serde_json::Value::String(normalize_detection_mode_snapshot(input.detection_mode).to_string()),
    );
    obj.insert(
        "dataset".to_string(),
        serde_json::Value::String(dataset.to_string()),
    );
    if let Some(bv) = input.baseline_version {
        obj.insert("baseline_version".to_string(), serde_json::json!(bv));
    }
    if let Some(folder) = clean_opt(input.folder) {
        obj.insert("folder".to_string(), serde_json::Value::String(folder));
    }
    obj.insert(
        "alert_mode".to_string(),
        serde_json::Value::String(
            if input.alert_mode.is_empty() {
                "grouped"
            } else {
                input.alert_mode
            }
            .to_string(),
        ),
    );
    obj.insert(
        "mitre_tactics".to_string(),
        serde_json::json!(input.mitre_tactics),
    );
    obj.insert(
        "mitre_techniques".to_string(),
        serde_json::json!(input.mitre_techniques),
    );
    obj.insert("tags".to_string(), serde_json::json!(input.tags));
    if let Some(pb) = playbook {
        obj.insert("playbook".to_string(), serde_json::Value::String(pb));
    }
    if let Some(schedule) = clean_opt(input.schedule_cron) {
        obj.insert("schedule".to_string(), serde_json::Value::String(schedule));
    }
    if let Some(lb) = lookback {
        obj.insert("lookback".to_string(), serde_json::Value::String(lb));
    }
    if let Some(ref_url) = clean_opt(input.reference_url) {
        obj.insert("reference_url".to_string(), serde_json::Value::String(ref_url));
    }
    obj.insert("ai_triage_hints".to_string(), input.ai_triage_hints);
    serde_json::Value::Object(obj)
}

/// Build a canonical `metadata_snapshot` JSON object from a [`DetectionRule`].
pub fn metadata_snapshot_from_rule(rule: &nanosiem_core::models::DetectionRule) -> serde_json::Value {
    use nanosiem_core::models::detection_rule::{AlertMode, DetectionMode};

    let mode_str = rule.mode.to_string();
    let detection_mode_str = match rule.detection_mode {
        DetectionMode::RealTime => "realtime",
        DetectionMode::Scheduled => "scheduled",
    };
    let alert_mode_str = match rule.alert_mode {
        AlertMode::Grouped => "grouped",
        AlertMode::PerEvent => "per_event",
    };
    let hints_json = serde_json::to_value(&rule.ai_triage_hints.0)
        .unwrap_or_else(|_| serde_json::json!({ "ignore_when": [], "suspicious_when": [], "context": null }));

    build_rule_metadata_snapshot(RuleMetadataSnapshotInput {
        author: rule.author.as_deref(),
        mode: &mode_str,
        detection_mode: detection_mode_str,
        dataset: rule.dataset.as_deref(),
        baseline_version: rule.baseline_version,
        folder: rule.folder.as_deref(),
        alert_mode: alert_mode_str,
        mitre_tactics: &rule.mitre_tactics,
        mitre_techniques: &rule.mitre_techniques,
        tags: &rule.tags,
        playbook_selector_mode: &rule.playbook_selector_mode,
        playbook_id: rule.playbook_id,
        schedule_cron: rule.schedule_cron.as_deref(),
        lookback_minutes: rule.lookback_minutes,
        reference_url: rule.reference_url.as_deref(),
        ai_triage_hints: hints_json,
    })
}

impl RuleVersion {
    /// Build a version snapshot from a [`DetectionRule`], leaving database-assigned
    /// fields (`id`, `version_number`) at placeholder `0`.
    pub fn from_rule(
        rule: &nanosiem_core::models::DetectionRule,
        created_by: Option<Uuid>,
        change_reason: impl Into<String>,
        is_active: bool,
        tuning_proposal_id: Option<Uuid>,
    ) -> Self {
        use nanosiem_core::models::detection_rule::{RuleMode, Severity};

        let severity_str = match rule.severity {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Informational => "informational",
        };

        Self {
            id: 0,
            rule_id: rule.id,
            version_number: 0,
            query: rule.query.clone(),
            name: rule.name.clone(),
            description: rule.description.clone(),
            severity: severity_str.to_string(),
            enabled: rule.mode != RuleMode::Paused && rule.mode != RuleMode::Staging,
            is_active,
            created_at: Utc::now(),
            created_by,
            change_reason: change_reason.into(),
            tuning_proposal_id,
            reverted_from_version: None,
            metadata_snapshot: Some(metadata_snapshot_from_rule(rule)),
        }
    }

    /// Build an inactive `initial_creation` baseline snapshot from a pre-mutation
    /// [`DetectionRule`], preserving `rule.created_at` so a backfilled `v1` keeps
    /// its true creation timestamp rather than inheriting the first edit's time.
    pub fn baseline_from_rule(rule: &nanosiem_core::models::DetectionRule) -> Self {
        let mut version = Self::from_rule(
            rule,
            None,
            VersionChangeReason::InitialCreation.to_string(),
            false,
            None,
        );
        version.created_at = rule.created_at;
        version
    }
}

/// Reason for creating a new rule version
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VersionChangeReason {
    /// Manual edit by user
    ManualEdit,
    /// Automatic tuning applied
    AutoTuning,
    /// Reverted to previous version
    Revert,
    /// Initial rule creation
    InitialCreation,
}

impl std::fmt::Display for VersionChangeReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VersionChangeReason::ManualEdit => write!(f, "manual_edit"),
            VersionChangeReason::AutoTuning => write!(f, "auto_tuning"),
            VersionChangeReason::Revert => write!(f, "revert"),
            VersionChangeReason::InitialCreation => write!(f, "initial_creation"),
        }
    }
}

/// Status of a tuning operation
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TuningStatus {
    /// Proposal has been created
    Proposed,
    /// Testing in progress
    Testing,
    /// Test passed validation
    TestPassed,
    /// Test failed validation
    TestFailed,
    /// Deployed to staging
    Staging,
    /// Promoted to production
    Promoted,
    /// Reverted to previous version
    Reverted,
    /// Manually approved by user
    ManuallyApproved,
    /// Rejected by user or system
    Rejected,
    /// A durable Detection-as-Code PR operation is claimed and in progress.
    PrPending,
    /// A Pull Request was opened in the detection-as-code push target; the
    /// change applies when the customer merges it and their DaC pipeline
    /// redeploys the rule to nano (NAN-1745).
    PrOpened,
}

impl std::fmt::Display for TuningStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TuningStatus::Proposed => write!(f, "proposed"),
            TuningStatus::Testing => write!(f, "testing"),
            TuningStatus::TestPassed => write!(f, "test_passed"),
            TuningStatus::TestFailed => write!(f, "test_failed"),
            TuningStatus::Staging => write!(f, "staging"),
            TuningStatus::Promoted => write!(f, "promoted"),
            TuningStatus::Reverted => write!(f, "reverted"),
            TuningStatus::ManuallyApproved => write!(f, "manually_approved"),
            TuningStatus::Rejected => write!(f, "rejected"),
            TuningStatus::PrPending => write!(f, "pr_pending"),
            TuningStatus::PrOpened => write!(f, "pr_opened"),
        }
    }
}

/// Staging deployment information
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct StagingDeployment {
    /// Deployment ID
    pub id: Uuid,
    /// Proposal ID
    pub proposal_id: Uuid,
    /// Rule ID
    pub rule_id: Uuid,
    /// Version ID deployed to staging
    pub version_id: i32,
    /// When staging deployment started
    pub deployed_at: DateTime<Utc>,
    /// When staging period ends
    pub staging_ends_at: DateTime<Utc>,
    /// Whether staging validation passed
    pub validation_passed: Option<bool>,
    /// When promoted to production (if applicable)
    pub promoted_at: Option<DateTime<Utc>>,
}

/// Tuning log entry for audit trail
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct TuningLogEntry {
    /// Log entry ID
    pub id: Uuid,
    /// Rule ID
    pub rule_id: Uuid,
    /// Rule name at time of tuning
    pub rule_name: String,
    /// When tuning was triggered
    pub triggered_at: DateTime<Utc>,
    /// Reason for triggering tuning
    pub trigger_reason: String,
    /// The tuning proposal
    pub proposal: TuningProposal,
    /// Test results (if tested)
    pub test_results: Option<TestResults>,
    /// Staging deployment info (if deployed)
    pub staging_deployment: Option<StagingDeployment>,
    /// Current status
    pub status: TuningStatus,
    /// When reverted (if applicable)
    pub reverted_at: Option<DateTime<Utc>>,
    /// User who reverted (if applicable)
    pub reverted_by: Option<Uuid>,
    /// Reason for revert (if applicable)
    pub revert_reason: Option<String>,
}

/// Type of notification
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NotificationType {
    /// Tuning was triggered
    TuningTriggered,
    /// Validation completed
    ValidationComplete,
    /// Deployed to staging
    StagingDeployed,
    /// Promoted to production
    Promoted,
    /// Reverted to previous version
    Reverted,
}

impl std::fmt::Display for NotificationType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotificationType::TuningTriggered => write!(f, "tuning_triggered"),
            NotificationType::ValidationComplete => write!(f, "tuning_validation_complete"),
            NotificationType::StagingDeployed => write!(f, "tuning_staging_deployed"),
            NotificationType::Promoted => write!(f, "tuning_promoted"),
            NotificationType::Reverted => write!(f, "tuning_reverted"),
        }
    }
}

/// Notification for tuning events
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
// Schema renamed for the spec only (NAN-2270): models::notification is the user-facing one, and the
// OpenAPI component registry is flat. The Rust name stays.
#[schema(as = TuningNotification)]
pub struct Notification {
    /// Notification ID
    pub id: Uuid,
    /// User ID to notify
    pub user_id: Uuid,
    /// Type of notification
    pub notification_type: NotificationType,
    /// Notification title
    pub title: String,
    /// Notification message
    pub message: String,
    /// Link to relevant page
    pub link: String,
    /// When notification was created
    pub created_at: DateTime<Utc>,
    /// When notification was read (if applicable)
    pub read_at: Option<DateTime<Utc>>,
}

#[cfg(test)]
#[path = "safety_validation_compat_tests.rs"]
mod safety_validation_compat_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_change_reason_display() {
        assert_eq!(VersionChangeReason::ManualEdit.to_string(), "manual_edit");
        assert_eq!(VersionChangeReason::AutoTuning.to_string(), "auto_tuning");
        assert_eq!(VersionChangeReason::Revert.to_string(), "revert");
        assert_eq!(
            VersionChangeReason::InitialCreation.to_string(),
            "initial_creation"
        );
    }

    #[test]
    fn test_tuning_status_display() {
        assert_eq!(TuningStatus::Proposed.to_string(), "proposed");
        assert_eq!(TuningStatus::Testing.to_string(), "testing");
        assert_eq!(TuningStatus::TestPassed.to_string(), "test_passed");
        assert_eq!(TuningStatus::TestFailed.to_string(), "test_failed");
        assert_eq!(TuningStatus::Staging.to_string(), "staging");
        assert_eq!(TuningStatus::Promoted.to_string(), "promoted");
        assert_eq!(TuningStatus::Reverted.to_string(), "reverted");
        assert_eq!(
            TuningStatus::ManuallyApproved.to_string(),
            "manually_approved"
        );
        assert_eq!(TuningStatus::Rejected.to_string(), "rejected");
        assert_eq!(TuningStatus::PrPending.to_string(), "pr_pending");
        assert_eq!(TuningStatus::PrOpened.to_string(), "pr_opened");
    }

    #[test]
    fn test_notification_type_display() {
        assert_eq!(
            NotificationType::TuningTriggered.to_string(),
            "tuning_triggered"
        );
        assert_eq!(
            NotificationType::ValidationComplete.to_string(),
            "tuning_validation_complete"
        );
        assert_eq!(
            NotificationType::StagingDeployed.to_string(),
            "tuning_staging_deployed"
        );
        assert_eq!(NotificationType::Promoted.to_string(), "tuning_promoted");
        assert_eq!(NotificationType::Reverted.to_string(), "tuning_reverted");
    }

    #[test]
    fn test_proposal_type_display() {
        assert_eq!(ProposalType::QueryTuning.to_string(), "query_tuning");
        assert_eq!(ProposalType::HintUpdate.to_string(), "hint_update");
        assert_eq!(ProposalType::SilentRule.to_string(), "silent_rule");
    }

    #[test]
    fn test_proposal_type_from_str() {
        assert_eq!(
            "query_tuning".parse::<ProposalType>().unwrap(),
            ProposalType::QueryTuning
        );
        assert_eq!(
            "hint_update".parse::<ProposalType>().unwrap(),
            ProposalType::HintUpdate
        );
        assert_eq!(
            "silent_rule".parse::<ProposalType>().unwrap(),
            ProposalType::SilentRule
        );
        assert!("invalid".parse::<ProposalType>().is_err());
    }

    #[test]
    fn test_hints_diff_calculate() {
        let current = AiTriageHints {
            ignore_when: vec!["condition1".to_string(), "condition2".to_string()],
            suspicious_when: vec!["suspicious1".to_string()],
            context: Some("old context".to_string()),
        };

        let proposed = AiTriageHints {
            ignore_when: vec!["condition1".to_string(), "condition3".to_string()],
            suspicious_when: vec!["suspicious1".to_string(), "suspicious2".to_string()],
            context: Some("new context".to_string()),
        };

        let diff = HintsDiff::calculate(&current, &proposed);

        assert_eq!(diff.added_ignore, vec!["condition3".to_string()]);
        assert_eq!(diff.removed_ignore, vec!["condition2".to_string()]);
        assert_eq!(diff.added_suspicious, vec!["suspicious2".to_string()]);
        assert!(diff.removed_suspicious.is_empty());
        assert!(diff.context_changed);
        assert_eq!(diff.old_context, Some("old context".to_string()));
        assert_eq!(diff.new_context, Some("new context".to_string()));
    }

    #[test]
    fn test_hints_diff_has_changes() {
        let empty_diff = HintsDiff::default();
        assert!(!empty_diff.has_changes());

        let diff_with_changes = HintsDiff {
            added_ignore: vec!["new condition".to_string()],
            ..Default::default()
        };
        assert!(diff_with_changes.has_changes());
    }

    #[test]
    fn test_hints_diff_summary() {
        let diff = HintsDiff {
            added_ignore: vec!["a".to_string(), "b".to_string()],
            removed_ignore: vec!["c".to_string()],
            added_suspicious: vec!["d".to_string()],
            removed_suspicious: vec![],
            context_changed: true,
            old_context: None,
            new_context: Some("context".to_string()),
        };

        let summary = diff.summary();
        assert_eq!(summary.len(), 4);
        assert!(summary.contains(&"Added 2 benign condition(s)".to_string()));
        assert!(summary.contains(&"Removed 1 benign condition(s)".to_string()));
        assert!(summary.contains(&"Added 1 suspicious condition(s)".to_string()));
        assert!(summary.contains(&"Updated context".to_string()));
    }

    #[test]
    fn test_rule_version_from_rule_and_baseline_from_rule() {
        use nanosiem_core::models::detection_rule::{AlertMode, DetectionMode, DetectionRule, RuleMode, Severity};
        use chrono::TimeZone;

        let created_at = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
        let make_rule = |severity: Severity, mode: RuleMode| DetectionRule {
            id: Uuid::now_v7(),
            name: "suspicious_login".into(),
            description: Some("Detects suspicious login".into()),
            query: r#"class_uid=3002 status_id=2"#.into(),
            severity,
            mitre_tactics: vec![],
            mitre_techniques: vec![],
            schedule_cron: Some("*/5 * * * *".into()),
            mode,
            narrative: None,
            reference_url: None,
            author: None,
            tags: vec![],
            ai_generated: false,
            realtime_enabled: false,
            detection_mode: DetectionMode::Scheduled,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: sqlx::types::Json(vec![]),
            created_at,
            updated_at: Utc::now(),
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: Some(15),
            dataset: None,
            auto_tuning_enabled: true,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".into(),
            case_assigned_group: None,
            alert_mode: AlertMode::Grouped,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".into(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".into(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        let actor = Uuid::now_v7();
        let proposal = Uuid::now_v7();

        for (severity, expected_sev) in [
            (Severity::Critical, "critical"),
            (Severity::High, "high"),
            (Severity::Medium, "medium"),
            (Severity::Low, "low"),
            (Severity::Informational, "informational"),
        ] {
            let rule = make_rule(severity, RuleMode::Alerting);
            let v = RuleVersion::from_rule(&rule, Some(actor), "manual_edit", true, Some(proposal));
            assert_eq!(v.rule_id, rule.id);
            assert_eq!(v.severity, expected_sev);
            assert_eq!(v.query, rule.query);
            assert_eq!(v.name, rule.name);
            assert_eq!(v.description, rule.description);
            assert!(v.enabled);
            assert!(v.is_active);
            assert_eq!(v.created_by, Some(actor));
            assert_eq!(v.change_reason, "manual_edit");
            assert_eq!(v.tuning_proposal_id, Some(proposal));
            assert_eq!(v.reverted_from_version, None);
        }

        for (mode, expected_enabled) in [
            (RuleMode::Alerting, true),
            (RuleMode::Live, true),
            (RuleMode::Staging, false),
            (RuleMode::Paused, false),
        ] {
            let rule = make_rule(Severity::High, mode);
            let v = RuleVersion::from_rule(&rule, None, "manual_edit", true, None);
            assert_eq!(v.enabled, expected_enabled, "mode={mode:?}");
        }

        let rule = make_rule(Severity::Medium, RuleMode::Live);
        let baseline = RuleVersion::baseline_from_rule(&rule);
        assert!(!baseline.is_active);
        assert_eq!(baseline.change_reason, "initial_creation");
        assert_eq!(baseline.created_by, None);
        assert_eq!(baseline.tuning_proposal_id, None);
        assert_eq!(baseline.created_at, created_at);

        let snap = baseline
            .metadata_snapshot
            .as_ref()
            .expect("metadata_snapshot populated on from_rule/baseline_from_rule");
        assert_eq!(snap["mode"], "live");
        assert_eq!(snap["detection_mode"], "scheduled");
        assert_eq!(snap["dataset"], "logs");
        assert_eq!(snap["alert_mode"], "grouped");
        assert_eq!(snap["lookback"], "15m");
        assert!(snap["ai_triage_hints"].is_object());
    }

    #[test]
    fn metadata_snapshot_captures_frontmatter_and_triage_hints() {
        use nanosiem_core::models::detection_rule::{AlertMode, DetectionMode, DetectionRule, RuleMode, Severity};

        let pb_id = Uuid::now_v7();
        let mut rule = DetectionRule {
            id: Uuid::now_v7(),
            name: "nano_threatfox_ioc_hit".into(),
            description: Some("Real-time ThreatFox IOC hit".into()),
            query: r#"enrichments.provider="threatfox""#.into(),
            severity: Severity::High,
            mitre_tactics: vec!["TA0001".into(), "TA0011".into()],
            mitre_techniques: vec!["T1071.001".into(), "T1190".into()],
            schedule_cron: Some("*/5 * * * *".into()),
            mode: RuleMode::Alerting,
            narrative: None,
            reference_url: Some("https://example.test/advisory".into()),
            author: Some("nano.rs".into()),
            tags: vec!["threatfox".into(), "tier0".into()],
            ai_generated: false,
            realtime_enabled: true,
            detection_mode: DetectionMode::RealTime,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: sqlx::types::Json(vec![]),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: Some("nano-threat-intel".into()),
            ai_triage_hints: sqlx::types::Json(AiTriageHints {
                ignore_when: vec!["Known scanner IPs with no 2xx response".into()],
                suspicious_when: vec!["Outbound C2 callback from app host".into()],
                context: Some("Check Cloudflare edge logs".into()),
            }),
            lookback_minutes: Some(60),
            dataset: Some("logs".into()),
            baseline_version: None,
            auto_tuning_enabled: true,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".into(),
            case_assigned_group: None,
            alert_mode: AlertMode::PerEvent,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "specific".into(),
            playbook_id: Some(pb_id),
            source_path: None,
            source_repo_url: None,
            kind: "standard".into(),
            alert_cooldown_minutes: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        let snap = metadata_snapshot_from_rule(&rule);
        assert_eq!(snap["author"], "nano.rs");
        assert_eq!(snap["mode"], "alerting");
        assert_eq!(snap["detection_mode"], "realtime");
        assert_eq!(snap["dataset"], "logs");
        assert_eq!(snap["folder"], "nano-threat-intel");
        assert_eq!(snap["alert_mode"], "per_event");
        assert_eq!(snap["mitre_tactics"], serde_json::json!(["TA0001", "TA0011"]));
        assert_eq!(snap["mitre_techniques"], serde_json::json!(["T1071.001", "T1190"]));
        assert_eq!(snap["tags"], serde_json::json!(["threatfox", "tier0"]));
        assert_eq!(snap["schedule"], "*/5 * * * *");
        assert_eq!(snap["lookback"], "1h");
        assert_eq!(snap["reference_url"], "https://example.test/advisory");
        assert_eq!(
            snap["playbook"],
            nanosiem_core::typeid::encode(nanosiem_core::typeid::playbook::PREFIX, &pb_id)
        );
        assert_eq!(
            snap["ai_triage_hints"]["ignore_when"],
            serde_json::json!(["Known scanner IPs with no 2xx response"])
        );
        assert_eq!(
            snap["ai_triage_hints"]["suspicious_when"],
            serde_json::json!(["Outbound C2 callback from app host"])
        );
        assert_eq!(snap["ai_triage_hints"]["context"], "Check Cloudflare edge logs");

        rule.playbook_selector_mode = "adaptive".into();
        rule.playbook_id = None;
        rule.lookback_minutes = Some(1440);
        let snap_adaptive = metadata_snapshot_from_rule(&rule);
        assert_eq!(snap_adaptive["playbook"], "adaptive");
        assert_eq!(snap_adaptive["lookback"], "1d");
    }
}
