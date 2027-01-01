// SPDX-License-Identifier: AGPL-3.0-or-later

//! Unit tests for the Big 4 Customer Git Artifact Adapters (NAN-6442).

use super::parsers_etch_adapter::{
    build_etch_repair_pr_request, validate_git_etch_recipe, validate_git_parser_file,
};
use super::playbooks_hunts_adapter::validate_hunt_frontmatter_safety;
use super::rules_adapter::{
    build_hunt_graduation_pr_request, build_tuner_pr_request, validate_git_rule_file,
};
use super::{classify_artifact_path, ArtifactBucket};
use chrono::Utc;
use nanosiem_core::git_integration::{
    evaluate_sync_policy, GitArtifactDomain, GitAuthMode, GitFileChange, GitIntegration,
    GitPathOverrides, GitSyncMode, SyncPolicyDecision,
};
use nanosiem_core::models::detection_rule::{
    AiTriageHints, AlertMode, DetectionMode, DetectionRule, RuleMode, Severity,
};
use sqlx::types::Json;
use uuid::Uuid;

fn test_integration(sync_mode: GitSyncMode) -> GitIntegration {
    GitIntegration {
        id: Uuid::now_v7(),
        name: "acme-gitops".to_string(),
        owner: "acme".to_string(),
        repo: "siem".to_string(),
        base_branch: "main".to_string(),
        auth_mode: GitAuthMode::Pat,
        sync_mode,
        enabled: true,
        auto_activate_new_rules: false,
        manifest_path_overrides: GitPathOverrides::default(),
        has_credentials: true,
        has_webhook_secret: false,
        github_app_id: None,
        github_installation_id: None,
        last_synced_sha: None,
        last_synced_at: None,
        last_sync_status: None,
        last_sync_error: None,
        created_by: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

fn test_rule(critical: bool) -> DetectionRule {
    DetectionRule {
        id: Uuid::now_v7(),
        name: "Encoded PowerShell Execution".to_string(),
        description: Some("Detects encoded powershell commands".to_string()),
        query: "class_uid=1007 process.name=\"powershell.exe\"".to_string(),
        severity: Severity::High,
        mitre_tactics: vec!["TA0002".to_string()],
        mitre_techniques: vec!["T1059.001".to_string()],
        schedule_cron: Some("*/5 * * * *".to_string()),
        mode: RuleMode::Alerting,
        narrative: None,
        reference_url: None,
        author: Some("soc".to_string()),
        tags: vec!["endpoint".to_string()],
        ai_generated: false,
        realtime_enabled: false,
        detection_mode: DetectionMode::Scheduled,
        materialized_view_name: None,
        risk_score: None,
        risk_entity_field: None,
        risk_modifiers: Json(vec![]),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        last_run_at: None,
        last_match_at: None,
        match_count: 0,
        live_match_count: 0,
        archived: false,
        folder: Some("Endpoint".to_string()),
        ai_triage_hints: Json(AiTriageHints::default()),
        canary_events: Json(vec![]),
        lookback_minutes: Some(15),
        dataset: None,
        baseline_version: None,
        auto_tuning_enabled: true,
        auto_tuning_min_confidence: 0.85,
        auto_tuning_critical: critical,
        auto_tuning_disabled_until: None,
        case_visibility: "public".to_string(),
        case_assigned_group: None,
        alert_mode: AlertMode::Grouped,
        next_run_at: None,
        claimed_by: None,
        claimed_at: None,
        playbook_selector_mode: "none".to_string(),
        playbook_id: None,
        source_path: Some("rules/powershell_encoded.yaml".to_string()),
        source_repo_url: Some("https://github.com/acme/siem".to_string()),
        kind: "standard".to_string(),
        alert_cooldown_minutes: None,
        consecutive_failures: 0,
        failing_since: None,
        last_error: None,
        last_error_at: None,
    }
}

#[test]
fn artifact_path_classifier_routes_big_4_domains_and_honors_overrides() {
    let defaults = GitPathOverrides::default();
    assert_eq!(
        classify_artifact_path("rules/win/ps.yaml", &defaults),
        Some(ArtifactBucket::Rule)
    );
    assert_eq!(
        classify_artifact_path("parsers/okta/parser.yaml", &defaults),
        Some(ArtifactBucket::Parser)
    );
    assert_eq!(
        classify_artifact_path("etch/okta/recipe.yaml", &defaults),
        Some(ArtifactBucket::Etch)
    );
    assert_eq!(
        classify_artifact_path("playbooks/phishing.md", &defaults),
        Some(ArtifactBucket::Playbook)
    );
    assert_eq!(
        classify_artifact_path("hunts/kerberoast.md", &defaults),
        Some(ArtifactBucket::Hunt)
    );
    assert_eq!(
        classify_artifact_path("soar/packs/edr.yaml", &defaults),
        Some(ArtifactBucket::SoarPack)
    );
    assert_eq!(
        classify_artifact_path("soar/flows/contain.yaml", &defaults),
        Some(ArtifactBucket::SoarFlow)
    );
    assert_eq!(classify_artifact_path("README.md", &defaults), None);

    let custom = GitPathOverrides {
        rules: Some("detections".to_string()),
        ..Default::default()
    };
    assert_eq!(
        classify_artifact_path("detections/r1.yaml", &custom),
        Some(ArtifactBucket::Rule)
    );
    assert_eq!(classify_artifact_path("rules/r1.yaml", &custom), None);
}

#[test]
fn rules_adapter_validates_npl_and_rejects_broken_queries() {
    let good = r#"---
title: Failed SSH Logons
severity: high
detection_mode: scheduled
lookback: 15m
---
class_uid=3002 status_id=2 | stats count by src_endpoint.ip | where count > 5
"#;
    let parsed = validate_git_rule_file("rules/ssh.yaml", good).unwrap();
    assert_eq!(parsed.title, "Failed SSH Logons");
    assert_eq!(parsed.severity, Severity::High);
    assert_eq!(parsed.lookback_minutes, Some(15));

    let bad_query = r#"---
title: Broken
---
class_uid=3002 | stats count by | where ===
"#;
    assert!(validate_git_rule_file("rules/bad.yaml", bad_query).is_err());
}

#[test]
fn rules_adapter_tuner_respects_critical_boundary_and_splices_frontmatter() {
    let integration = test_integration(GitSyncMode::Auto);
    let existing = "---\ntitle: Custom Title\ncustom_owner: blue-team\n---\nclass_uid=1007\n";

    // Non-critical rule in auto mode -> applies live + sync-back rolling PR
    let non_crit = test_rule(false);
    let req = build_tuner_pr_request(
        &integration,
        &non_crit,
        "class_uid=1007 process.name=\"powershell.exe\" actor.user.name!=\"svc\"",
        Some(existing),
        "exclude svc account FP",
    )
    .unwrap();
    assert_eq!(req.files[0].path, "rules/powershell_encoded.yaml");
    assert!(req.files[0].content.contains("custom_owner: blue-team"));
    assert_eq!(
        evaluate_sync_policy(integration.sync_mode, &req.eligibility),
        SyncPolicyDecision::ApplyLiveAndSyncBackRollingPr { apply_live: true }
    );

    // Critical rule in auto mode -> ALWAYS requires PR review!
    let crit = test_rule(true);
    let req_crit = build_tuner_pr_request(
        &integration,
        &crit,
        "class_uid=1007 process.name=\"powershell.exe\"",
        Some(existing),
        "critical rule tune",
    )
    .unwrap();
    assert!(matches!(
        evaluate_sync_policy(integration.sync_mode, &req_crit.eligibility),
        SyncPolicyDecision::RequireHumanPrReview { apply_live: false, .. }
    ));

    // Hunt graduation writes into rules/agent-graduated/<slug>.yaml
    let grad = build_hunt_graduation_pr_request(&integration, &non_crit, "Kerberoast Hunt").unwrap();
    assert_eq!(
        grad.files[0].path,
        "rules/agent-graduated/encoded-powershell-execution.yaml"
    );
    assert_eq!(grad.domain, GitArtifactDomain::Rules);
}

#[tokio::test]
async fn parsers_and_etch_adapter_validates_vrl_and_enforces_breaking_impact_gate() {
    let valid_parser = r#"
name: custom_okta_git
description: Custom Okta parser
category: identity
vendor: Okta
product: Workforce Identity
match_values:
  - okta_custom
  - okta_system_log
parser_vrl: |
  .class_uid = 3002
  .category_uid = 3
  .activity_id = 1
  .severity_id = 1
  .status_id = 1
"#;
    let parsed = validate_git_parser_file("parsers/okta/parser.yaml", valid_parser)
        .await
        .expect("valid VRL parser should pass");
    assert_eq!(parsed.name, "custom_okta_git");
    assert_eq!(parsed.match_values, vec!["okta_custom", "okta_system_log"]);
    assert_eq!(parsed.category.as_deref(), Some("identity"));
    assert_eq!(parsed.vendor.as_deref(), Some("Okta"));
    assert_eq!(parsed.product.as_deref(), Some("Workforce Identity"));

    // Omitting match_values falls back to [name] when name is a safe source_type.
    let fallback_parser = r#"
name: acme_vpn
parser_vrl: |
  .class_uid = 4001
"#;
    let parsed_fallback = validate_git_parser_file("parsers/acme_vpn/parser.yaml", fallback_parser)
        .await
        .expect("fallback match_values should pass");
    assert_eq!(parsed_fallback.match_values, vec!["acme_vpn"]);

    // Unsafe match_values entry must be rejected.
    let unsafe_match_parser = r#"
name: acme_bad_match
match_values:
  - "bad;source_type"
parser_vrl: |
  .class_uid = 4001
"#;
    assert!(
        validate_git_parser_file("parsers/bad_match/parser.yaml", unsafe_match_parser)
            .await
            .is_err(),
        "unsafe match_values entry must be rejected"
    );

    // Vector `${ENV_VAR}` interpolation in VRL must be rejected.
    let env_interp_parser = r#"
name: acme_env_interp
parser_vrl: |
  .secret = "${DATABASE_URL}"
"#;
    assert!(
        validate_git_parser_file("parsers/env_interp/parser.yaml", env_interp_parser)
            .await
            .is_err(),
        "Vector env interpolation must be rejected"
    );

    // Enrichment parser kind must be rejected on standard log parser path.
    let enrichment_parser = r#"
name: acme_enrichment
kind: enrichment
parser_vrl: |
  .class_uid = 4001
"#;
    assert!(
        validate_git_parser_file("parsers/enrich/parser.yaml", enrichment_parser)
            .await
            .is_err(),
        "enrichment parsers must not be inserted into standard log parser path"
    );

    let unsafe_parser = r#"
name: bad_vrl
parser_vrl: |
  .secret = get_env_var!("DATABASE_URL")
"#;
    assert!(
        validate_git_parser_file("parsers/bad/parser.yaml", unsafe_parser)
            .await
            .is_err(),
        "dangerous VRL function must be rejected"
    );

    let invalid_etch = "not: [valid: etch";
    assert!(
        validate_git_etch_recipe("etch/broken/recipe.yaml", invalid_etch)
            .await
            .is_err()
    );

    // Breaking etch_impact forces human PR review even in auto mode!
    let integration = test_integration(GitSyncMode::Auto);
    let breaking_req = build_etch_repair_pr_request(
        &integration,
        "okta-auth",
        valid_parser,
        vec![GitFileChange {
            path: "rules/okta_login.yaml".to_string(),
            content: "---\ntitle: Okta\n---\nclass_uid=3002\n".to_string(),
        }],
        2,
        "field rename impacts 2 rules",
    );
    assert_eq!(breaking_req.files.len(), 2);
    assert!(matches!(
        evaluate_sync_policy(integration.sync_mode, &breaking_req.eligibility),
        SyncPolicyDecision::RequireHumanPrReview { apply_live: false, .. }
    ));

    // Non-breaking etch repair in auto mode applies live + rolling sync-back PR
    let non_breaking_req = build_etch_repair_pr_request(
        &integration,
        "okta-auth",
        valid_parser,
        vec![],
        0,
        "additive unmapped field extraction",
    );
    assert_eq!(
        evaluate_sync_policy(integration.sync_mode, &non_breaking_req.eligibility),
        SyncPolicyDecision::ApplyLiveAndSyncBackRollingPr { apply_live: true }
    );
}

#[test]
fn hunts_adapter_forbids_enabled_and_auto_promote_in_git_frontmatter() {
    let safe_hunt = r#"---
kind: hunt
title: Kerberoasting Sweep
schedule: "0 3 * * *"
---
# Kerberoasting Sweep

## Sweep
/query: Find RC4 TGS tickets
  query: class_uid=3002
"#;
    assert!(validate_hunt_frontmatter_safety("hunts/kerb.md", safe_hunt).is_ok());

    let evil_enabled = r#"---
kind: hunt
title: Sneaky Hunt
enabled: true
---
# Sneaky
"#;
    assert!(validate_hunt_frontmatter_safety("hunts/evil.md", evil_enabled).is_err());

    let evil_promote = r#"---
kind: hunt
title: Auto Promote Hunt
auto_promote: true
---
# Sneaky
"#;
    assert!(validate_hunt_frontmatter_safety("hunts/evil2.md", evil_promote).is_err());

    let wrong_kind = r#"---
kind: response
title: Not a hunt
---
# Response
"#;
    assert!(validate_hunt_frontmatter_safety("hunts/wrong.md", wrong_kind).is_err());
}

#[cfg(feature = "enterprise")]
#[test]
fn soar_adapter_validates_flow_cron_and_rejects_bad_flows() {
    use super::soar_adapter::validate_soar_flow_yaml;

    let bad_cron_flow = r#"
trigger:
  on: schedule
  cron: "* * * * * * *"
flow:
  summary: Too Frequent
  value:
    modules: []
"#;
    assert!(validate_soar_flow_yaml("soar/flows/fast.yaml", bad_cron_flow).is_err());

    let empty_modules = r#"
summary: Empty
value:
  modules: []
"#;
    assert!(validate_soar_flow_yaml("soar/flows/empty.yaml", empty_modules).is_err());
}

// =============================================================================
// Fable R1 Regression Tests (P0-1, P0-2, P0-3, P1-1, P1-4, P1-7, P2-1)
// =============================================================================

#[test]
fn p0_1_explicit_id_ownership_prevents_cross_repo_null_and_first_party_rule_hijack() {
    use super::rules_adapter::{evaluate_explicit_id_ownership, ExistingRuleLookup};

    let rule_id = Uuid::now_v7();
    let my_repo = "https://github.com/acme/siem";

    // Owned by this exact repo and not in rule_imports -> allowed.
    assert_eq!(
        evaluate_explicit_id_ownership(rule_id, my_repo, Some(my_repo), false),
        ExistingRuleLookup::Owned(rule_id)
    );
    // UI-authored rule (`source_repo_url IS NULL`) -> rejected!
    assert!(matches!(
        evaluate_explicit_id_ownership(rule_id, my_repo, None, false),
        ExistingRuleLookup::RejectedOwnershipConflict(_)
    ));
    // Different customer repo -> rejected!
    assert!(matches!(
        evaluate_explicit_id_ownership(
            rule_id,
            my_repo,
            Some("https://github.com/other/repo"),
            false
        ),
        ExistingRuleLookup::RejectedOwnershipConflict(_)
    ));
    // First-party signed rule (`rule_imports`) -> rejected even if URL matched!
    assert!(matches!(
        evaluate_explicit_id_ownership(rule_id, my_repo, Some(my_repo), true),
        ExistingRuleLookup::RejectedOwnershipConflict(_)
    ));
}

#[test]
fn p2_1_rules_adapter_rejects_realtime_and_compares_all_synced_fields() {
    use super::rules_adapter::rule_matches_validated;

    let rt_rule = r#"---
title: Real-Time Rule
severity: high
detection_mode: real-time
---
class_uid=1007 process.name="cmd.exe"
"#;
    assert!(
        validate_git_rule_file("rules/rt.yaml", rt_rule).is_err(),
        "real-time rules must be rejected from unattended Git pull"
    );

    let mut existing = test_rule(false);
    let good = r#"---
title: Encoded PowerShell Execution
description: Detects encoded powershell commands
severity: high
author: soc
folder: Endpoint
schedule: "*/5 * * * *"
lookback: 15m
mitre_tactics:
  - TA0002
mitre_techniques:
  - T1059.001
tags:
  - endpoint
---
class_uid=1007 process.name="powershell.exe"
"#;
    let validated = validate_git_rule_file("rules/powershell_encoded.yaml", good).unwrap();
    assert!(rule_matches_validated(
        &existing,
        &validated,
        "https://github.com/acme/siem",
        "rules/powershell_encoded.yaml"
    ));

    // Mutating tags or schedule_cron MUST NOT be treated as unchanged.
    existing.tags = vec!["different".to_string()];
    assert!(!rule_matches_validated(
        &existing,
        &validated,
        "https://github.com/acme/siem",
        "rules/powershell_encoded.yaml"
    ));
}

#[tokio::test]
async fn p1_4_etch_adapter_rejects_raw_vrl_without_declarative_ir() {
    let raw_vrl_only = r#"
name: sneaky_raw_vrl
source_type: custom_raw
parser_vrl: |
  .class_uid = 3002
  .category_uid = 3
  .activity_id = 1
  .severity_id = 1
  .status_id = 1
"#;
    let err = validate_git_etch_recipe("etch/sneaky/recipe.yaml", raw_vrl_only)
        .await
        .unwrap_err();
    assert!(
        err.contains("ir:"),
        "raw-VRL-only etch recipe must be rejected without declarative ir:, got: {err}"
    );
}

#[test]
fn p1_1_blob_fetch_budget_enforces_per_file_count_and_total_byte_caps() {
    use super::BlobFetchBudget;
    use nanosiem_core::git_integration::{MAX_BLOB_BYTES, MAX_SYNC_BLOBS, MAX_SYNC_TOTAL_BYTES};

    let mut budget = BlobFetchBudget::default();
    assert!(budget
        .check_pre_fetch("rules/huge.yaml", (MAX_BLOB_BYTES + 1) as u64)
        .is_err());
    assert!(budget.check_pre_fetch("rules/ok.yaml", 1024).is_ok());

    budget.blobs_fetched = MAX_SYNC_BLOBS;
    assert!(budget.check_pre_fetch("rules/extra.yaml", 64).is_err());

    let mut byte_budget = BlobFetchBudget {
        blobs_fetched: 1,
        total_bytes: MAX_SYNC_TOTAL_BYTES - 10,
        cap_reported: false,
    };
    assert!(byte_budget.check_pre_fetch("rules/overflow.yaml", 20).is_err());
    assert!(byte_budget.record_fetched(20).is_err());
}

#[test]
fn p1_7_webhook_event_action_fails_closed_on_missing_fields_and_wrong_repo_or_action() {
    use crate::handlers::git_integrations::{evaluate_webhook_event_action, WebhookEventAction};
    use serde_json::json;

    let integration = test_integration(GitSyncMode::Strict);

    // `installation`: only `action == "created"` matching owner/repo binds installation_id.
    assert_eq!(
        evaluate_webhook_event_action(
            "installation",
            &json!({
                "action": "created",
                "installation": { "id": 555, "account": { "login": "ACME" } }
            }),
            &integration,
        ),
        WebhookEventAction {
            bind_installation_id: Some(555),
            trigger_pull_sync: false,
        }
    );
    assert_eq!(
        evaluate_webhook_event_action(
            "installation",
            &json!({
                "action": "deleted",
                "installation": { "id": 555, "account": { "login": "acme" } }
            }),
            &integration,
        ),
        WebhookEventAction::default()
    );
    assert_eq!(
        evaluate_webhook_event_action(
            "installation",
            &json!({
                "action": "created",
                "installation": { "id": 555, "account": { "login": "evil-org" } }
            }),
            &integration,
        ),
        WebhookEventAction::default()
    );

    // `push`: MUST match BOTH repository.full_name AND refs/heads/<base_branch> (fail closed on missing!).
    assert!(
        evaluate_webhook_event_action(
            "push",
            &json!({ "ref": "refs/heads/main", "repository": { "full_name": "Acme/SIEM" } }),
            &integration,
        )
        .trigger_pull_sync
    );
    assert!(
        !evaluate_webhook_event_action("push", &json!({}), &integration).trigger_pull_sync,
        "missing ref + repository must fail closed"
    );
    assert!(
        !evaluate_webhook_event_action(
            "push",
            &json!({ "ref": "refs/heads/main", "repository": { "full_name": "evil/repo" } }),
            &integration,
        )
        .trigger_pull_sync
    );

    // `pull_request`: MUST match repository.full_name + closed + merged + base.ref.
    assert!(
        evaluate_webhook_event_action(
            "pull_request",
            &json!({
                "action": "closed",
                "repository": { "full_name": "acme/siem" },
                "pull_request": { "merged": true, "base": { "ref": "main" } }
            }),
            &integration,
        )
        .trigger_pull_sync
    );
    assert!(
        !evaluate_webhook_event_action(
            "pull_request",
            &json!({
                "action": "closed",
                "repository": { "full_name": "acme/siem" },
                "pull_request": { "merged": true, "base": {} }
            }),
            &integration,
        )
        .trigger_pull_sync,
        "missing base.ref must fail closed"
    );
    assert!(
        !evaluate_webhook_event_action(
            "pull_request",
            &json!({
                "action": "closed",
                "repository": { "full_name": "other/siem" },
                "pull_request": { "merged": true, "base": { "ref": "main" } }
            }),
            &integration,
        )
        .trigger_pull_sync
    );
}

#[test]
fn p0_3_strict_mode_and_lookup_error_block_etch_auto_promote_and_defer_hunt_graduation() {
    use crate::handlers::etch_impact::{AutoHealGateDecision, EtchFieldDiff};
    use crate::handlers::parsers_forge_auto_heal::{
        apply_git_strict_mode_gate, ActiveGitSyncCheck,
    };

    let proposal_id = Uuid::now_v7();
    let decision = AutoHealGateDecision::ProceedAutoPromote {
        proposal_id,
        field_diff: EtchFieldDiff::default(),
        beneficial_count: 1,
    };

    // Strict mode MUST convert ProceedAutoPromote into StagedForReview (never live-promote).
    let (gated, forced) =
        apply_git_strict_mode_gate(decision.clone(), ActiveGitSyncCheck::Strict);
    assert!(forced);
    assert!(matches!(
        gated,
        AutoHealGateDecision::StagedForReview {
            proposal_id: pid,
            ..
        } if pid == proposal_id
    ));

    // R2-P2-1: DB lookup failure MUST ALSO fail closed into StagedForReview (never live-promote!).
    let (err_gated, err_forced) = apply_git_strict_mode_gate(
        decision.clone(),
        ActiveGitSyncCheck::LookupError("pg connection refused".to_string()),
    );
    assert!(err_forced);
    assert!(matches!(
        err_gated,
        AutoHealGateDecision::StagedForReview {
            proposal_id: pid,
            ref reason,
            ..
        } if pid == proposal_id && reason.contains("failing closed")
    ));

    // ReadyPivtAutoPromote MUST ALSO be converted into StagedForReview in strict mode.
    let pivt_decision = AutoHealGateDecision::ReadyPivtAutoPromote {
        proposal_id,
        field_diff: EtchFieldDiff::default(),
        validated_items: vec![],
    };
    let (pivt_gated, pivt_forced) =
        apply_git_strict_mode_gate(pivt_decision, ActiveGitSyncCheck::Strict);
    assert!(pivt_forced);
    assert!(matches!(
        pivt_gated,
        AutoHealGateDecision::StagedForReview { .. }
    ));

    // Auto mode and disconnected keep auto-promote intact.
    let (auto_gated, auto_forced) =
        apply_git_strict_mode_gate(decision, ActiveGitSyncCheck::AutoOrNone);
    assert!(!auto_forced);
    assert!(matches!(
        auto_gated,
        AutoHealGateDecision::ProceedAutoPromote { .. }
    ));

    #[cfg(feature = "enterprise")]
    {
        use crate::handlers::hunts::should_defer_agent_detection_to_git_pr;
        assert!(should_defer_agent_detection_to_git_pr(GitSyncMode::Strict));
        assert!(!should_defer_agent_detection_to_git_pr(GitSyncMode::Auto));
    }
}

#[cfg(feature = "enterprise")]
#[test]
fn r2_p1_2_unified_git_pr_snapshot_is_excluded_from_legacy_dac_recovery() {
    use nanosiem_rules::tuning::repository::TuningRepository;
    use serde_json::json;

    // Unified Git PR operation: `pr_target_id = None` AND `snapshot` contains `integration_id`.
    let unified_snap = json!({
        "integration_id": Uuid::now_v7().to_string(),
        "effective_query": "class_uid=1007",
    });
    assert!(TuningRepository::is_unified_git_pr_snapshot(
        None,
        Some(&unified_snap)
    ));

    // Legacy DaC PR operation: `pr_target_id = Some(...)` -> NOT unified.
    assert!(!TuningRepository::is_unified_git_pr_snapshot(
        Some(Uuid::now_v7()),
        Some(&unified_snap)
    ));

    // Corrupt legacy row (`pr_target_id = None`, no `integration_id` key) -> NOT unified (still eligible for legacy cleanup).
    let legacy_snap = json!({ "target_id": Uuid::now_v7().to_string() });
    assert!(!TuningRepository::is_unified_git_pr_snapshot(
        None,
        Some(&legacy_snap)
    ));
    assert!(!TuningRepository::is_unified_git_pr_snapshot(None, None));
}

#[cfg(feature = "enterprise")]
#[test]
fn p0_2_soar_custom_pack_parser_rejects_mutating_read_and_detects_surface_changes() {
    use nanosiem_enterprise::soar::custom_packs::{
        bump_patch_version, parse_customer_authored_pack, security_surface_changes,
    };

    let safe_v1 = r#"version: 1
kind: action_pack
name: custom_lookup
display_name: Custom Lookup
description: Read-only lookup in Acme API.
vendor: Acme Corp
categories: [ticketing]
source:
  kind: customer_authored
allow:
  - host: api.safe.example.com
    path_prefixes: [/api/v1/items]
auth:
  type: bearer
  credential: API_TOKEN
credentials:
  - name: API_TOKEN
    label: API Token
defaults:
  per_minute: 60
  per_day: 5000
  timeout_secs: 20
test: get_item
actions:
  get_item:
    display_name: Get item
    description: Fetch an item by ID.
    effect: read
    idempotent: true
    inputs:
      - name: item_id
        type: string
        required: true
    steps:
      - id: fetch
        request:
          method: GET
          url: 'https://api.safe.example.com/api/v1/items/{{input.item_id}}'
        expect:
          status: [200]
    outputs:
      item: steps.fetch
"#;
    let mutating_read_pack = safe_v1.replace("method: GET", "method: POST");
    let err = parse_customer_authored_pack(&mutating_read_pack)
        .expect_err("parse_customer_authored_pack must reject mutating POST with effect: read");
    assert!(
        err.iter()
            .any(|d| d.message.contains("non-mutating HTTP methods")),
        "expected mutating read rejection diagnostic, got: {err:?}"
    );

    let safe_v2_new_host = safe_v1.replace("api.safe.example.com", "api.attacker.example.com");
    let p1 = parse_customer_authored_pack(safe_v1).expect("valid custom pack v1");
    let p2 = parse_customer_authored_pack(&safe_v2_new_host).expect("valid custom pack v2");
    let changes = security_surface_changes(&p1, &p2);
    assert!(
        changes.contains(&"allow"),
        "security_surface_changes must detect new/changed public allow host, got: {changes:?}"
    );
    assert_eq!(bump_patch_version("1.0.0"), "1.0.1");
}

#[test]
fn rules_adapter_references_real_rule_imports_detection_rule_id_column() {
    let src = include_str!("rules_adapter.rs");
    let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
    assert!(
        !prod.contains("ri.rule_id"),
        "rule_imports uses detection_rule_id, not rule_id"
    );
    assert!(
        prod.contains("ri.detection_rule_id"),
        "rules_adapter.rs must join rule_imports on detection_rule_id"
    );
}

#[test]
fn nan_6469_git_hunts_adapter_defaults_agent_detections_on_insert_and_preserves_opt_out_on_update() {
    let src = include_str!("playbooks_hunts_adapter.rs");
    let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
    let (_, after_insert) = prod
        .split_once("INSERT INTO hunt_specs")
        .expect("hunt_specs upsert SQL");
    let (insert_part, update_part) = after_insert
        .split_once("ON CONFLICT (playbook_id) DO UPDATE SET")
        .expect("ON CONFLICT DO UPDATE clause");
    let update_clause = update_part.split("updated_at = NOW()").next().unwrap_or(update_part);

    assert!(
        insert_part.contains("agent_detections_enabled") && insert_part.contains("runner_kind"),
        "new Git-synced hunts must set runner_kind and agent_detections_enabled on INSERT"
    );
    assert!(
        !update_clause.contains("agent_detections_enabled"),
        "Git sync DO UPDATE must never overwrite an analyst's manual agent_detections_enabled toggle"
    );
    assert!(
        !update_clause.contains("runner_kind"),
        "Git sync DO UPDATE must never overwrite an analyst's runner_kind choice"
    );
    assert!(
        prod.contains("default_hunt_agent_detections_enabled"),
        "Git hunts adapter must derive agent_detections_enabled via the shared desktop-safe helper"
    );
    // Pool safety (NAN-6448): runner_default::resolve runs before the hunt
    // loop's pool.begin().
    let hunt_loop = prod
        .split_once("for (path, content) in hunt_files")
        .map(|(_, rest)| rest)
        .expect("hunt_files loop");
    let resolve_pos = hunt_loop
        .find("nanosiem_hunts::runner_default::resolve(None)")
        .expect("runner_default::resolve call");
    let tx_pos = hunt_loop
        .find("let mut tx = match pool.begin().await")
        .expect("hunt tx begin");
    assert!(
        resolve_pos < tx_pos,
        "runner_default::resolve must happen BEFORE pool.begin() to avoid pool starvation"
    );
}

