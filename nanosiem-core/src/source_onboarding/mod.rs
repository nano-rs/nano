// SPDX-License-Identifier: AGPL-3.0-or-later

//! Source Onboarding Tracker (`nano/spool` + OCSF 1.10).
//!
//! Resurrected and modernized from `NAN-3684` (`49f8f08021`):
//! - Users own planning fields (`owner`, `target_date`, `priority`, `wave`,
//!   `notes`, `status`, `required_ocsf_classes`, `linked_log_source_id`).
//! - Live telemetry from `nano/spool` (or ClickHouse) owns real-time delivery
//!   and OCSF parsing readiness (`flowing`, `receiving_unparsed`, `stale`,
//!   `missing`), never persisted stale in PostgreSQL.
//! - SIEM Migration Hub imports automatically register required log sources and
//!   OCSF classes here so analysts can immediately track telemetry coverage for
//!   migrated detections.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::log_sources::{HealthStatus, LogSourceHealth};

pub mod csv;
pub mod repository;

#[cfg(test)]
mod tests;

/// Maximum allowed length for a normalized `source_key`.
pub const MAX_SOURCE_KEY_LEN: usize = 100;

/// Maximum allowed notes length.
pub const MAX_NOTES_LEN: usize = 10_000;

/// Minutes without events before a flowing source is considered quiet/stale.
pub const FLOWING_FRESHNESS_MINUTES: i64 = 15;

/// Minimum 24h OCSF parse success rate (%) to classify live traffic as cleanly
/// `flowing` instead of `receiving_unparsed`.
pub const CLEAN_PARSE_SUCCESS_THRESHOLD_PCT: f64 = 95.0;

/// Strict C3 gate threshold (%) required for `ready` / C5 completion readiness.
pub const GATE_C3_PARSE_SUCCESS_PCT: f64 = 99.0;

/// User-owned onboarding lifecycle state stored in PostgreSQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[schema(as = SourceOnboardingStatus)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingStatus {
    Planned,
    InProgress,
    Connected,
    Verified,
    Blocked,
    Completed,
}

impl OnboardingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::InProgress => "in_progress",
            Self::Connected => "connected",
            Self::Verified => "verified",
            Self::Blocked => "blocked",
            Self::Completed => "completed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "planned" => Some(Self::Planned),
            "in_progress" => Some(Self::InProgress),
            "connected" => Some(Self::Connected),
            "verified" => Some(Self::Verified),
            "blocked" => Some(Self::Blocked),
            "completed" => Some(Self::Completed),
            _ => None,
        }
    }
}

/// Live telemetry readiness computed dynamically from `nano/spool` or ClickHouse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryFlowState {
    /// Receiving events within the freshness window and cleanly parsed to OCSF 1.10.
    Flowing,
    /// Events are arriving, but OCSF parse errors or fallback rates exceed threshold.
    ReceivingUnparsed,
    /// Log source is configured/linked but quiet beyond the freshness window, disabled, or errored.
    Stale,
    /// No live log source connected or zero telemetry observed.
    Missing,
}

impl TelemetryFlowState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Flowing => "flowing",
            Self::ReceivingUnparsed => "receiving_unparsed",
            Self::Stale => "stale",
            Self::Missing => "missing",
        }
    }
}

/// Dynamic live telemetry snapshot for a single source.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SourceLiveTelemetry {
    pub state: TelemetryFlowState,
    pub eps: Option<f64>,
    pub events_last_24h: Option<i64>,
    pub last_event_at: Option<DateTime<Utc>>,
    pub parse_success_pct: Option<f64>,
    pub parse_fallbacks_24h: Option<i64>,
    pub parse_errors_24h: Option<i64>,
    /// Telemetry storage backend that answered (`"nano_spool"` or `"clickhouse"`).
    pub backend: String,
}

impl SourceLiveTelemetry {
    pub fn missing(backend: impl Into<String>) -> Self {
        Self {
            state: TelemetryFlowState::Missing,
            eps: None,
            events_last_24h: None,
            last_event_at: None,
            parse_success_pct: None,
            parse_fallbacks_24h: None,
            parse_errors_24h: None,
            backend: backend.into(),
        }
    }
}

/// Resurrected C1-C5 telemetry-driven readiness gates (`NAN-3684`).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[schema(as = SourceOnboardingProgress)]
#[serde(rename_all = "camelCase")]
pub struct OnboardingProgress {
    /// C1: A live log source is configured/linked.
    pub c1: bool,
    /// C2: Live events arrived within the last 15 minutes.
    pub c2: bool,
    /// C3: Parse telemetry is known and >= 99.0% cleanly parsed to OCSF 1.10.
    pub c3: bool,
    /// C4: At least one live or migrated detection rule references this source.
    pub c4: bool,
    /// C5: All gates C1-C4 satisfied and telemetry state is `flowing`.
    pub c5: bool,
    /// True when the linked live source is quiet, unparsed, disabled, or errored.
    pub issue: bool,
    /// True when C5 is satisfied and status is not yet `completed`.
    pub ready: bool,
    /// Human-readable operational stage label.
    pub stage: String,
    /// True when `target_date` has passed and the source is neither `ready` nor `completed`.
    pub late: bool,
    /// Whether live parse telemetry was reported (unknown parsing never satisfies C3).
    pub parsing_known: bool,
}

/// Stored PostgreSQL planning row (`source_onboarding_items`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredOnboardingItem {
    pub tenant_id: String,
    pub source_key: String,
    pub display_name: String,
    pub vendor: String,
    pub category: String,
    pub status: OnboardingStatus,
    pub owner: String,
    pub target_date: Option<NaiveDate>,
    pub priority: i16,
    pub wave: String,
    pub notes: String,
    pub required_ocsf_classes: Vec<u32>,
    pub linked_log_source_id: Option<Uuid>,
    pub migrated_rule_ids: Vec<Uuid>,
    pub completed_at: Option<DateTime<Utc>>,
    pub completed_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Enriched per-source onboarding record returned by `GET /api/source-onboarding`
/// and `PATCH /api/source-onboarding/{source_key}`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SourceOnboardingItem {
    pub source_key: String,
    pub display_name: String,
    pub vendor: String,
    pub category: String,
    pub status: OnboardingStatus,
    pub owner: String,
    pub target_date: Option<NaiveDate>,
    pub priority: i16,
    pub wave: String,
    pub notes: String,
    pub required_ocsf_classes: Vec<u32>,
    pub linked_log_source_id: Option<Uuid>,
    pub linked_log_source_name: Option<String>,
    pub telemetry: SourceLiveTelemetry,
    pub live_rule_count: usize,
    pub migrated_rule_count: usize,
    pub progress: OnboardingProgress,
    pub updated_at: DateTime<Utc>,
}

/// Rollup summary counters for `GET /api/source-onboarding`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SourceOnboardingSummary {
    pub total: usize,
    pub flowing: usize,
    pub receiving_unparsed: usize,
    pub stale: usize,
    pub missing: usize,
    pub completed: usize,
    pub ready: usize,
    pub with_detections: usize,
    pub total_migrated_rules: usize,
}

/// Top-level payload for `GET /api/source-onboarding`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SourceOnboardingOverview {
    pub backend: String,
    pub generated_at: DateTime<Utc>,
    pub summary: SourceOnboardingSummary,
    pub items: Vec<SourceOnboardingItem>,
}

/// Patch payload for `PATCH /api/source-onboarding/{source_key}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSourceOnboardingInput {
    pub display_name: Option<String>,
    pub vendor: Option<String>,
    pub category: Option<String>,
    pub status: Option<OnboardingStatus>,
    pub owner: Option<String>,
    /// Set `Some(Some(date))` to assign, `Some(None)` to clear, `None` to leave unchanged.
    #[serde(default)]
    pub target_date: Option<Option<NaiveDate>>,
    pub priority: Option<i16>,
    pub wave: Option<String>,
    pub notes: Option<String>,
    pub required_ocsf_classes: Option<Vec<u32>>,
    #[serde(default)]
    pub linked_log_source_id: Option<Option<Uuid>>,
}

/// Live log source telemetry input fed into [`join_overview`].
#[derive(Debug, Clone)]
pub struct LiveSourceSnapshot {
    pub id: Uuid,
    pub name: String,
    pub vendor: String,
    pub category: String,
    pub enabled: bool,
    pub has_validation_error: bool,
    /// Lowercased route keys (`pipe_route_keys`) claimed by this log source.
    pub route_keys: Vec<String>,
    pub telemetry: SourceLiveTelemetry,
    pub inferred_ocsf_classes: Vec<u32>,
}

/// Active detection rule reference used to compute `live_rule_count`.
#[derive(Debug, Clone)]
pub struct ActiveRuleUsage {
    pub rule_id: Uuid,
    pub source_types: BTreeSet<String>,
    pub class_uids: BTreeSet<u32>,
}

/// Validate and normalize a `source_key` path parameter or catalog key.
///
/// Allowed characters: lowercase ASCII letters, digits, `_`, `-`, `.` (must
/// begin with ASCII alphanumeric; no `..` traversal; 1..=100 chars).
pub fn normalize_and_validate_source_key(raw: &str) -> Result<String, String> {
    let key = raw.trim().to_ascii_lowercase();
    if key.is_empty() || key.len() > MAX_SOURCE_KEY_LEN {
        return Err(format!(
            "source_key must be between 1 and {MAX_SOURCE_KEY_LEN} characters"
        ));
    }
    let first = key.as_bytes()[0];
    if !first.is_ascii_alphanumeric() {
        return Err("source_key must start with an ASCII letter or digit".into());
    }
    if key.contains("..") {
        return Err("source_key must not contain '..'".into());
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(
            "source_key may only contain lowercase letters, digits, '_', '-', and '.'".into(),
        );
    }
    Ok(key)
}

/// Convert an arbitrary display name or route key into a canonical `source_key`.
pub fn slugify_source_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SOURCE_KEY_LEN));
    let mut last_sep = true;
    for ch in raw.trim().chars() {
        if out.len() >= MAX_SOURCE_KEY_LEN {
            break;
        }
        let lc = ch.to_ascii_lowercase();
        if lc.is_ascii_alphanumeric() {
            out.push(lc);
            last_sep = false;
        } else if !last_sep {
            out.push('_');
            last_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "custom_source".to_string()
    } else {
        out
    }
}

/// Classify a `LogSourceHealth` report from `nano/spool` or ClickHouse into a
/// [`SourceLiveTelemetry`] snapshot.
pub fn classify_health(
    health: &LogSourceHealth,
    enabled: bool,
    has_validation_error: bool,
    backend: &str,
    now: DateTime<Utc>,
) -> SourceLiveTelemetry {
    let eps = if health.events_last_hour > 0 {
        Some((health.events_last_hour as f64 / 3600.0 * 100.0).round() / 100.0)
    } else if health.last_event_at.is_some() {
        Some(0.0)
    } else {
        None
    };

    // Convert 0.0..=1.0 ratio or 0.0..=100.0 percentage cleanly:
    // `LogSourceHealth::parse_success_rate_24h` is emitted in 0.0..=1.0 ratio
    // by nano_ocsf/ClickHouse (`(attempts - errors - fallbacks) / attempts`),
    // or occasionally 0..=100. Normalize safely into 0.0..=100.0%.
    let parse_success_pct = health.parse_success_rate_24h.and_then(|r| {
        if !r.is_finite() || r < 0.0 {
            return None;
        }
        let pct = if r <= 1.0 { r * 100.0 } else { r };
        Some(pct.clamp(0.0, 100.0))
    });

    let fresh = health
        .last_event_at
        .is_some_and(|ts| ts > now - chrono::Duration::minutes(FLOWING_FRESHNESS_MINUTES));

    let has_parse_problem = parse_success_pct
        .is_some_and(|pct| pct < CLEAN_PARSE_SUCCESS_THRESHOLD_PCT)
        || (health.parse_attempts_24h > 0
            && (health.parse_errors_24h + health.parse_fallbacks_24h) > 0
            && parse_success_pct.is_none_or(|pct| pct < GATE_C3_PARSE_SUCCESS_PCT));

    let state = if !enabled || has_validation_error || matches!(health.health_status, HealthStatus::Disabled | HealthStatus::Error) {
        if health.events_last_24h > 0 && has_parse_problem {
            TelemetryFlowState::ReceivingUnparsed
        } else {
            TelemetryFlowState::Stale
        }
    } else if matches!(health.health_status, HealthStatus::NoData)
        && health.last_event_at.is_none()
        && health.events_last_24h == 0
    {
        TelemetryFlowState::Missing
    } else if fresh || health.events_last_hour > 0 {
        if has_parse_problem {
            TelemetryFlowState::ReceivingUnparsed
        } else {
            TelemetryFlowState::Flowing
        }
    } else if health.events_last_24h > 0 && has_parse_problem {
        TelemetryFlowState::ReceivingUnparsed
    } else if health.last_event_at.is_some() {
        TelemetryFlowState::Stale
    } else {
        TelemetryFlowState::Missing
    };

    SourceLiveTelemetry {
        state,
        eps,
        events_last_24h: Some(health.events_last_24h),
        last_event_at: health.last_event_at,
        parse_success_pct,
        parse_fallbacks_24h: Some(health.parse_fallbacks_24h),
        parse_errors_24h: Some(health.parse_errors_24h),
        backend: backend.to_string(),
    }
}

/// Evaluate the C1–C5 readiness gates for an onboarding item.
///
/// Unknown parse telemetry (`parse_success_pct == None`) NEVER satisfies C3:
/// admitted-only counts cannot prove clean OCSF 1.10 parsing.
pub fn compute_progress(
    status: OnboardingStatus,
    target_date: Option<NaiveDate>,
    has_live_source: bool,
    telemetry: &SourceLiveTelemetry,
    total_rules: usize,
    now: DateTime<Utc>,
) -> OnboardingProgress {
    let completed = status == OnboardingStatus::Completed;
    let c1 = has_live_source;
    let c2 = telemetry
        .last_event_at
        .is_some_and(|t| t > now - chrono::Duration::minutes(FLOWING_FRESHNESS_MINUTES));
    let parsing_known = telemetry.parse_success_pct.is_some();
    let c3 = telemetry
        .parse_success_pct
        .is_some_and(|pct| pct.is_finite() && pct >= GATE_C3_PARSE_SUCCESS_PCT);
    let c4 = total_rules > 0;
    let c5 = c1 && c2 && c3 && c4 && telemetry.state == TelemetryFlowState::Flowing;

    let issue = has_live_source
        && (!c2
            || (parsing_known && !c3)
            || matches!(
                telemetry.state,
                TelemetryFlowState::ReceivingUnparsed | TelemetryFlowState::Stale
            ));
    let ready = c5 && !completed;

    let stage = if completed && issue {
        "Regressed since complete".to_string()
    } else if completed {
        "Complete".to_string()
    } else if status == OnboardingStatus::Blocked {
        "Blocked".to_string()
    } else if !c1 {
        "Not connected".to_string()
    } else if telemetry.state == TelemetryFlowState::ReceivingUnparsed {
        "Receiving unparsed".to_string()
    } else if issue && !c2 {
        let minutes = telemetry
            .last_event_at
            .map(|t| (now - t).num_minutes().max(0));
        format!(
            "Quiet for {}",
            minutes
                .map(|m| if m >= 1440 {
                    format!("{}d", m / 1440)
                } else if m >= 60 {
                    format!("{}h", m / 60)
                } else {
                    format!("{m}m")
                })
                .unwrap_or_else(|| "unknown duration".to_string())
        )
    } else if c5 {
        "Ready to complete".to_string()
    } else if !parsing_known {
        "Parsing unknown".to_string()
    } else if !c4 {
        "No detections use it".to_string()
    } else {
        "In progress".to_string()
    };

    let late = target_date.is_some_and(|d| d < now.date_naive()) && !ready && !completed;

    OnboardingProgress {
        c1,
        c2,
        c3,
        c4,
        c5,
        issue,
        ready,
        stage,
        late,
        parsing_known,
    }
}

fn match_tokens(text: &str) -> BTreeSet<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() > 2 && !["log", "logs", "app", "the", "and", "event", "events"].contains(t))
        .map(String::from)
        .collect()
}

/// Find the best matching live log source for a planned onboarding item by
/// explicit link, exact `source_key`/route_key match, or token overlap.
pub fn match_live_source<'a>(
    item: &StoredOnboardingItem,
    live_sources: &'a [LiveSourceSnapshot],
) -> Option<&'a LiveSourceSnapshot> {
    if let Some(id) = item.linked_log_source_id {
        if let Some(found) = live_sources.iter().find(|s| s.id == id) {
            return Some(found);
        }
    }
    let key_lower = item.source_key.to_ascii_lowercase();
    if let Some(exact) = live_sources
        .iter()
        .find(|s| s.route_keys.iter().any(|rk| rk == &key_lower) || slugify_source_key(&s.name) == key_lower)
    {
        return Some(exact);
    }

    let wanted = match_tokens(&format!("{} {} {}", item.source_key, item.display_name, item.vendor));
    if wanted.is_empty() {
        return None;
    }
    let mut best: Option<(usize, &'a LiveSourceSnapshot)> = None;
    for live in live_sources {
        let mut hay = format!("{} {} {}", live.name, live.vendor, live.route_keys.join(" "));
        hay.push(' ');
        hay.push_str(&live.category);
        let found = match_tokens(&hay);
        let overlap = wanted.intersection(&found).count();
        if overlap == 0 {
            continue;
        }
        if best.is_none_or(|(score, _)| overlap > score) {
            best = Some((overlap, live));
        }
    }
    best.map(|(_, s)| s)
}

/// Join stored onboarding items, live `nano/spool` sources, and active detection
/// rule usage into the full [`SourceOnboardingOverview`].
pub fn join_overview(
    stored: &[StoredOnboardingItem],
    live_sources: &[LiveSourceSnapshot],
    active_rules: &[ActiveRuleUsage],
    backend: &str,
    now: DateTime<Utc>,
) -> SourceOnboardingOverview {
    let mut by_key: BTreeMap<String, SourceOnboardingItem> = BTreeMap::new();
    let mut claimed_live_ids: BTreeSet<Uuid> = BTreeSet::new();

    for plan in stored {
        let matched = match_live_source(plan, live_sources);
        if let Some(m) = matched {
            claimed_live_ids.insert(m.id);
        }

        let mut required_classes: BTreeSet<u32> = plan.required_ocsf_classes.iter().copied().collect();
        if let Some(m) = matched {
            required_classes.extend(m.inferred_ocsf_classes.iter().copied());
        }
        let route_keys: BTreeSet<String> = matched
            .map(|m| m.route_keys.iter().cloned().collect())
            .unwrap_or_else(|| {
                let mut set = BTreeSet::new();
                set.insert(plan.source_key.clone());
                set
            });

        let live_rule_count = count_matching_rules(active_rules, &route_keys, &required_classes);
        let migrated_rule_count = plan.migrated_rule_ids.len();
        let telemetry = matched
            .map(|m| m.telemetry.clone())
            .unwrap_or_else(|| SourceLiveTelemetry::missing(backend));
        let progress = compute_progress(
            plan.status,
            plan.target_date,
            matched.is_some(),
            &telemetry,
            live_rule_count.max(migrated_rule_count),
            now,
        );

        by_key.insert(
            plan.source_key.clone(),
            SourceOnboardingItem {
                source_key: plan.source_key.clone(),
                display_name: plan.display_name.clone(),
                vendor: plan.vendor.clone(),
                category: plan.category.clone(),
                status: plan.status,
                owner: plan.owner.clone(),
                target_date: plan.target_date,
                priority: plan.priority,
                wave: plan.wave.clone(),
                notes: plan.notes.clone(),
                required_ocsf_classes: required_classes.into_iter().collect(),
                linked_log_source_id: matched.map(|m| m.id).or(plan.linked_log_source_id),
                linked_log_source_name: matched.map(|m| m.name.clone()),
                telemetry,
                live_rule_count,
                migrated_rule_count,
                progress,
                updated_at: plan.updated_at,
            },
        );
    }

    // Surface unmapped live log sources so operators see active telemetry even
    // before creating an explicit onboarding plan row for it.
    for live in live_sources {
        if claimed_live_ids.contains(&live.id) {
            continue;
        }
        let source_key = live
            .route_keys
            .first()
            .cloned()
            .unwrap_or_else(|| slugify_source_key(&live.name));
        if by_key.contains_key(&source_key) {
            continue;
        }
        let route_keys: BTreeSet<String> = live.route_keys.iter().cloned().collect();
        let required_classes: BTreeSet<u32> = live.inferred_ocsf_classes.iter().copied().collect();
        let live_rule_count = count_matching_rules(active_rules, &route_keys, &required_classes);
        let status = match live.telemetry.state {
            TelemetryFlowState::Flowing => OnboardingStatus::Connected,
            TelemetryFlowState::ReceivingUnparsed | TelemetryFlowState::Stale => {
                OnboardingStatus::InProgress
            }
            TelemetryFlowState::Missing => OnboardingStatus::Planned,
        };
        let progress = compute_progress(status, None, true, &live.telemetry, live_rule_count, now);
        by_key.insert(
            source_key.clone(),
            SourceOnboardingItem {
                source_key,
                display_name: live.name.clone(),
                vendor: live.vendor.clone(),
                category: live.category.clone(),
                status,
                owner: String::new(),
                target_date: None,
                priority: 2,
                wave: String::new(),
                notes: String::new(),
                required_ocsf_classes: required_classes.into_iter().collect(),
                linked_log_source_id: Some(live.id),
                linked_log_source_name: Some(live.name.clone()),
                telemetry: live.telemetry.clone(),
                live_rule_count,
                migrated_rule_count: 0,
                progress,
                updated_at: now,
            },
        );
    }

    let mut items: Vec<SourceOnboardingItem> = by_key.into_values().collect();
    items.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| b.migrated_rule_count.cmp(&a.migrated_rule_count))
            .then_with(|| a.source_key.cmp(&b.source_key))
    });

    let mut summary = SourceOnboardingSummary {
        total: items.len(),
        ..Default::default()
    };
    for item in &items {
        match item.telemetry.state {
            TelemetryFlowState::Flowing => summary.flowing += 1,
            TelemetryFlowState::ReceivingUnparsed => summary.receiving_unparsed += 1,
            TelemetryFlowState::Stale => summary.stale += 1,
            TelemetryFlowState::Missing => summary.missing += 1,
        }
        if item.status == OnboardingStatus::Completed {
            summary.completed += 1;
        }
        if item.progress.ready {
            summary.ready += 1;
        }
        if item.live_rule_count > 0 || item.migrated_rule_count > 0 {
            summary.with_detections += 1;
        }
        summary.total_migrated_rules += item.migrated_rule_count;
    }

    SourceOnboardingOverview {
        backend: backend.to_string(),
        generated_at: now,
        summary,
        items,
    }
}

fn count_matching_rules(
    rules: &[ActiveRuleUsage],
    route_keys: &BTreeSet<String>,
    required_classes: &BTreeSet<u32>,
) -> usize {
    rules
        .iter()
        .filter(|rule| {
            let source_hit = !rule.source_types.is_empty()
                && rule
                    .source_types
                    .iter()
                    .any(|st| route_keys.contains(st));
            let class_hit = rule.source_types.is_empty()
                && !rule.class_uids.is_empty()
                && rule
                    .class_uids
                    .iter()
                    .any(|c| required_classes.contains(c));
            source_hit || class_hit
        })
        .count()
}
