// SPDX-License-Identifier: AGPL-3.0-or-later

//! Detection Rules Git Adapter (Pull + Push PR for Rule Tuner & Hunt Graduation, NAN-6442).
//!
//! Pull invariants:
//! - Parses nPL frontmatter + query via `nanosiem_core::npl_parser::parse_npl`.
//! - Validates nPL query syntax (`nanosiem_core::parse_query`) and OCSF schema hygiene.
//! - New rules land in `RuleMode::Staging` unless `auto_activate_new_rules == true`
//!   (in which case they land in `RuleMode::Live`, never skipping bake-in directly to Alerting).
//! - Updates to existing rules preserve DB `mode`, `paused_from_mode`, `auto_tuning_*`,
//!   and runtime telemetry/match state.

use nanosiem_core::db::repository::DetectionRuleRepository;
use nanosiem_core::git_integration::{
    ChangeEligibility, GitArtifactDomain, GitFileChange, GitIntegration, GitPrPushRequest,
    GitSyncTrigger, SafetyBoundaryKind,
};
use nanosiem_core::models::detection_rule::{
    AiTriageHints, DetectionMode, DetectionRule, NewDetectionRule, RuleMode, Severity,
    UpdateDetectionRule,
};
use nanosiem_core::npl_parser::parse_npl;
use nanosiem_core::parse_query;
use nanosiem_rules::detection_code_target::{serialize_rule_to_npl, splice_query};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RulesSyncStats {
    pub created: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub rejected: usize,
    pub errors: Vec<String>,
}

/// Validated rule payload ready for DB upsert.
#[derive(Debug, Clone)]
pub struct ValidatedGitRule {
    pub explicit_id: Option<Uuid>,
    pub title: String,
    pub description: Option<String>,
    pub author: Option<String>,
    pub severity: Severity,
    pub detection_mode: DetectionMode,
    pub schedule_cron: Option<String>,
    pub lookback_minutes: Option<i32>,
    pub mitre_tactics: Vec<String>,
    pub mitre_techniques: Vec<String>,
    pub tags: Vec<String>,
    pub ai_triage_hints: AiTriageHints,
    pub folder: Option<String>,
    pub query: String,
}

/// Parse and validate an nPL rule file pulled from a customer Git repository.
pub fn validate_git_rule_file(path: &str, content: &str) -> Result<ValidatedGitRule, String> {
    let parsed = parse_npl(content).map_err(|e| format!("{path}: invalid nPL rule: {e}"))?;
    let query = parsed.query.trim();
    if query.is_empty() {
        return Err(format!("{path}: rule query body is empty"));
    }

    // Validate nPL query syntax against the real query parser.
    parse_query(query).map_err(|e| format!("{path}: invalid nPL query syntax: {e}"))?;

    // Extract optional explicit UUID `id:` from raw frontmatter if present.
    let explicit_id = extract_frontmatter_uuid(content);

    let severity = parse_severity(parsed.severity.as_deref());
    let detection_mode = match parsed
        .detection_mode
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("real-time" | "realtime" | "real_time") => {
            return Err(format!(
                "{path}: detection_mode=real-time is forbidden from unattended Git pull; use scheduled mode or configure real-time rules interactively"
            ));
        }
        _ => DetectionMode::Scheduled,
    };

    let lookback_minutes = parsed.lookback.as_deref().and_then(parse_lookback_minutes);
    let ai_triage_hints = parsed
        .ai_triage_hints
        .map(|h| AiTriageHints {
            ignore_when: h.ignore_when,
            suspicious_when: h.suspicious_when,
            context: h.context,
        })
        .unwrap_or_default();

    Ok(ValidatedGitRule {
        explicit_id,
        title: parsed.title,
        description: parsed.description,
        author: parsed.author,
        severity,
        detection_mode,
        schedule_cron: parsed.schedule,
        lookback_minutes,
        mitre_tactics: parsed.mitre_tactics,
        mitre_techniques: parsed.mitre_techniques,
        tags: parsed.tags,
        ai_triage_hints,
        folder: parsed.folder,
        query: query.to_string(),
    })
}

/// Apply validated customer-Git rule files into `detection_rules`.
///
/// Preserves DB telemetry, `mode`, `paused_from_mode`, and `auto_tuning_*` on
/// updates; new rules land in `Staging` unless `auto_activate_new_rules == true`.
pub async fn apply_git_rules(
    pool: &PgPool,
    integration: &GitIntegration,
    files: &[(String, String)],
) -> RulesSyncStats {
    let mut stats = RulesSyncStats::default();
    let repo = DetectionRuleRepository::new(pool.clone());
    let repo_url = integration.repo_html_url();

    for (path, content) in files {
        let validated = match validate_git_rule_file(path, content) {
            Ok(v) => v,
            Err(err) => {
                stats.rejected += 1;
                stats.errors.push(err);
                continue;
            }
        };

        // Locate existing rule strictly owned by THIS integration (never hijacking
        // rules with a different/NULL source_repo_url or first-party `rule_imports`).
        let existing_lookup =
            find_existing_rule_id(pool, &repo_url, path, validated.explicit_id).await;
        match existing_lookup {
            Ok(ExistingRuleLookup::Owned(rule_id)) => {
                let existing = match repo.find_by_id(rule_id).await {
                    Ok(r) => r,
                    Err(e) => {
                        stats.rejected += 1;
                        stats.errors.push(format!("{path}: failed to load existing rule: {e}"));
                        continue;
                    }
                };
                if rule_matches_validated(&existing, &validated, &repo_url, path) {
                    stats.unchanged += 1;
                    continue;
                }
                // Deliberately omit `mode`, `auto_tuning_*`, and pause fields so
                // Git updates preserve DB runtime telemetry & operator pause state!
                // Explicitly preserve `case_assigned_group` because `DetectionRuleRepository::update`
                // writes `case_assigned_group = $30` without COALESCE.
                let update = UpdateDetectionRule {
                    name: Some(validated.title),
                    description: validated.description,
                    query: Some(validated.query),
                    severity: Some(validated.severity),
                    mitre_tactics: Some(validated.mitre_tactics),
                    mitre_techniques: Some(validated.mitre_techniques),
                    schedule_cron: validated.schedule_cron,
                    mode: None,
                    narrative: None,
                    reference_url: None,
                    author: validated.author,
                    tags: Some(validated.tags),
                    ai_generated: None,
                    realtime_enabled: Some(false),
                    materialized_view_name: None,
                    risk_score: None,
                    risk_entity_field: None,
                    risk_modifiers: None,
                    archived: None,
                    detection_mode: Some(validated.detection_mode),
                    lookback_minutes: validated.lookback_minutes,
                    auto_tuning_enabled: None,
                    auto_tuning_min_confidence: None,
                    auto_tuning_critical: None,
                    ai_triage_hints: Some(validated.ai_triage_hints),
                    canary_events: None,
                    folder: validated.folder,
                    case_visibility: None,
                    case_group_ids: None,
                    alert_mode: None,
                    case_assigned_group: existing.case_assigned_group,
                    playbook_selector_mode: None,
                    playbook_id: None,
                    dataset: None,
                    baseline_version: None,
                    source_path: Some(path.clone()),
                    source_repo_url: Some(repo_url.clone()),
                    alert_cooldown_minutes: None,
                };
                match repo.update(rule_id, &update).await {
                    Ok(_) => stats.updated += 1,
                    Err(e) => {
                        stats.rejected += 1;
                        stats.errors.push(format!("{path}: rule update failed: {e}"));
                    }
                }
            }
            Ok(ExistingRuleLookup::RejectedOwnershipConflict(reason)) => {
                stats.rejected += 1;
                stats.errors.push(format!("{path}: {reason}"));
            }
            Ok(ExistingRuleLookup::NotFound) => {
                // New rules land in `Staging` unless `auto_activate_new_rules` is opted in.
                let initial_mode = if integration.auto_activate_new_rules {
                    RuleMode::Live
                } else {
                    RuleMode::Staging
                };
                let new_rule = NewDetectionRule {
                    name: validated.title,
                    description: validated.description,
                    query: validated.query,
                    severity: validated.severity,
                    mitre_tactics: Some(validated.mitre_tactics),
                    mitre_techniques: Some(validated.mitre_techniques),
                    schedule_cron: validated.schedule_cron,
                    mode: Some(initial_mode),
                    narrative: None,
                    reference_url: None,
                    author: validated.author,
                    tags: Some(validated.tags),
                    ai_generated: Some(false),
                    realtime_enabled: Some(false),
                    risk_score: None,
                    risk_entity_field: None,
                    risk_modifiers: None,
                    detection_mode: Some(validated.detection_mode),
                    lookback_minutes: validated.lookback_minutes,
                    auto_tuning_enabled: Some(true),
                    auto_tuning_min_confidence: Some(0.8),
                    auto_tuning_critical: Some(false),
                    ai_triage_hints: Some(validated.ai_triage_hints),
                    canary_events: None,
                    folder: validated.folder,
                    case_visibility: None,
                    case_group_ids: None,
                    alert_mode: None,
                    case_assigned_group: None,
                    playbook_selector_mode: None,
                    playbook_id: None,
                    dataset: None,
                    source_path: Some(path.clone()),
                    source_repo_url: Some(repo_url.clone()),
                    alert_cooldown_minutes: None,
                    baseline_version: None,
                };
                match repo.create(&new_rule).await {
                    Ok(_) => stats.created += 1,
                    Err(e) => {
                        stats.rejected += 1;
                        stats.errors.push(format!("{path}: rule create failed: {e}"));
                    }
                }
            }
            Err(e) => {
                stats.rejected += 1;
                stats.errors.push(format!("{path}: rule lookup failed: {e}"));
            }
        }
    }

    stats
}

/// Ownership lookup verdict preventing untrusted `id:` frontmatter from hijacking
/// UI-authored, first-party (`rule_imports`), or other-repo detection rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExistingRuleLookup {
    Owned(Uuid),
    NotFound,
    RejectedOwnershipConflict(String),
}

/// Pure ownership evaluation for an explicit `id:` match in `detection_rules`.
pub fn evaluate_explicit_id_ownership(
    explicit_id: Uuid,
    expected_repo_url: &str,
    row_source_repo_url: Option<&str>,
    is_first_party_import: bool,
) -> ExistingRuleLookup {
    if is_first_party_import {
        return ExistingRuleLookup::RejectedOwnershipConflict(format!(
            "explicit id '{explicit_id}' belongs to a first-party imported rule and cannot be modified by customer Git sync"
        ));
    }
    match row_source_repo_url {
        Some(owner_url) if owner_url == expected_repo_url => ExistingRuleLookup::Owned(explicit_id),
        _ => ExistingRuleLookup::RejectedOwnershipConflict(format!(
            "explicit id '{explicit_id}' is not owned by repository '{expected_repo_url}' (refusing to overwrite or duplicate)"
        )),
    }
}

/// True iff every Git-synced field on `existing` already matches `validated`.
pub fn rule_matches_validated(
    existing: &DetectionRule,
    validated: &ValidatedGitRule,
    repo_url: &str,
    path: &str,
) -> bool {
    existing.query.trim() == validated.query.trim()
        && existing.name == validated.title
        && existing.description == validated.description
        && existing.severity == validated.severity
        && existing.mitre_tactics == validated.mitre_tactics
        && existing.mitre_techniques == validated.mitre_techniques
        && existing.schedule_cron == validated.schedule_cron
        && existing.author == validated.author
        && existing.tags == validated.tags
        && existing.detection_mode == validated.detection_mode
        && existing.lookback_minutes == validated.lookback_minutes
        && serde_json::to_value(&existing.ai_triage_hints.0).ok()
            == serde_json::to_value(&validated.ai_triage_hints).ok()
        && existing.folder == validated.folder
        && existing.source_path.as_deref() == Some(path)
        && existing.source_repo_url.as_deref() == Some(repo_url)
}

async fn find_existing_rule_id(
    pool: &PgPool,
    repo_url: &str,
    source_path: &str,
    explicit_id: Option<Uuid>,
) -> Result<ExistingRuleLookup, sqlx::Error> {
    // Always validate explicit frontmatter `id:` FIRST so a conflicting/unowned
    // or first-party rule ID is strictly rejected (never overwritten and never
    // duplicated into a shadow row).
    if let Some(id) = explicit_id {
        let existing_by_id: Option<(Option<String>, bool)> = sqlx::query_as(
            "SELECT dr.source_repo_url, \
                    EXISTS (SELECT 1 FROM rule_imports ri WHERE ri.detection_rule_id = dr.id) AS is_first_party \
             FROM detection_rules dr \
             WHERE dr.id = $1 \
             LIMIT 1",
        )
        .bind(id)
        .fetch_optional(pool)
        .await?;
        if let Some((row_repo_url, is_first_party)) = existing_by_id {
            return Ok(evaluate_explicit_id_ownership(
                id,
                repo_url,
                row_repo_url.as_deref(),
                is_first_party,
            ));
        }
    }

    let by_path: Option<Uuid> = sqlx::query_scalar(
        "SELECT dr.id FROM detection_rules dr \
         WHERE dr.source_repo_url = $1 \
           AND dr.source_path = $2 \
           AND NOT EXISTS (SELECT 1 FROM rule_imports ri WHERE ri.detection_rule_id = dr.id) \
         LIMIT 1",
    )
    .bind(repo_url)
    .bind(source_path)
    .fetch_optional(pool)
    .await?;
    Ok(match by_path {
        Some(id) => ExistingRuleLookup::Owned(id),
        None => ExistingRuleLookup::NotFound,
    })
}

/// Build a `GitPrPushRequest` for an approved Rule Tuner change (`NAN-6443` seam).
///
/// Uses frontmatter-preserving `splice_query` if `existing_file_content` is
/// present, and attaches `SafetyBoundaryKind::AutoTuningCriticalRule` whenever
/// the rule is marked `auto_tuning_critical` (forcing PR review even in `auto` mode!).
pub fn build_tuner_pr_request(
    integration: &GitIntegration,
    rule: &DetectionRule,
    proposed_query: &str,
    existing_file_content: Option<&str>,
    rationale: &str,
) -> Result<GitPrPushRequest, String> {
    let rules_dir = integration.manifest_path_overrides.rules_dir();
    let target_path = rule
        .source_path
        .clone()
        .filter(|p| !p.trim().is_empty())
        .unwrap_or_else(|| format!("{rules_dir}/{}.yaml", slugify(&rule.name)));

    let content = match existing_file_content.and_then(|ex| splice_query(ex, proposed_query)) {
        Some(spliced) => spliced,
        None => serialize_rule_to_npl(rule, proposed_query)
            .map_err(|e| format!("failed to serialize tuned rule: {e}"))?,
    };

    let mut safety_boundaries = Vec::new();
    if rule.auto_tuning_critical {
        safety_boundaries.push(SafetyBoundaryKind::AutoTuningCriticalRule);
    }

    Ok(GitPrPushRequest {
        domain: GitArtifactDomain::Rules,
        trigger: GitSyncTrigger::Tuner,
        eligibility: ChangeEligibility::Eligible { safety_boundaries },
        files: vec![GitFileChange {
            path: target_path.clone(),
            content,
        }],
        commit_message: format!("tune(rules): update '{}' ({})", rule.name, rule.id),
        change_summary_line: format!(
            "Tuned rule `{}` (`{target_path}`): {}",
            rule.name,
            rationale.trim()
        ),
        pr_title_override: None,
    })
}

/// Build a `GitPrPushRequest` for graduating an Active Hunter `propose_detection`
/// rule into `rules/agent-graduated/<slug>.yaml`.
pub fn build_hunt_graduation_pr_request(
    integration: &GitIntegration,
    rule: &DetectionRule,
    hunt_name: &str,
) -> Result<GitPrPushRequest, String> {
    let rules_dir = integration.manifest_path_overrides.rules_dir();
    let target_path = format!("{rules_dir}/agent-graduated/{}.yaml", slugify(&rule.name));
    let content = serialize_rule_to_npl(rule, &rule.query)
        .map_err(|e| format!("failed to serialize graduated hunt rule: {e}"))?;

    Ok(GitPrPushRequest {
        domain: GitArtifactDomain::Rules,
        trigger: GitSyncTrigger::HuntGraduate,
        eligibility: ChangeEligibility::Eligible {
            safety_boundaries: vec![],
        },
        files: vec![GitFileChange {
            path: target_path.clone(),
            content,
        }],
        commit_message: format!("feat(rules): graduate hunt detection '{}'", rule.name),
        change_summary_line: format!(
            "Graduated hunt detection `{}` from hunt `{hunt_name}` (`{target_path}`)",
            rule.name
        ),
        pr_title_override: None,
    })
}

pub fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dash = false;
    for c in input.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "rule".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn parse_severity(raw: Option<&str>) -> Severity {
    match raw
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("critical") => Severity::Critical,
        Some("high") => Severity::High,
        Some("medium") => Severity::Medium,
        Some("low") => Severity::Low,
        Some("informational" | "info") => Severity::Informational,
        _ => Severity::Medium,
    }
}

fn parse_lookback_minutes(raw: &str) -> Option<i32> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(m) = s.strip_suffix('m') {
        return m.parse::<i32>().ok().filter(|&v| v > 0);
    }
    if let Some(h) = s.strip_suffix('h') {
        return h.parse::<i32>().ok().filter(|&v| v > 0).map(|v| v * 60);
    }
    if let Some(d) = s.strip_suffix('d') {
        return d
            .parse::<i32>()
            .ok()
            .filter(|&v| v > 0)
            .map(|v| v * 24 * 60);
    }
    s.parse::<i32>().ok().filter(|&v| v > 0)
}

fn extract_frontmatter_uuid(content: &str) -> Option<Uuid> {
    let trimmed = content.trim_start();
    let after = trimmed.strip_prefix("---")?;
    let end = after.find("\n---")?;
    let fm_str = &after[..end];
    let val: serde_yaml::Value = nanosiem_core::yaml_budget::from_str(fm_str).ok()?;
    let id_str = val.get("id")?.as_str()?;
    Uuid::parse_str(id_str.trim()).ok()
}
