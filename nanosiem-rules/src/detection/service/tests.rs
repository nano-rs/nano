// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tests for the detection service

use super::*;
use crate::detection::scheduler::validate_cron_expression;
use nanosiem_core::{parse_query, DetectionMode, NewDetectionRule, RuleMode, Severity};

// Test validation functions directly without needing a database connection

#[test]
fn test_validate_cron_valid() {
    // Valid 5-field cron expressions
    assert!(validate_cron_expression("* * * * *").is_ok());
    assert!(validate_cron_expression("0 * * * *").is_ok());
    assert!(validate_cron_expression("*/5 * * * *").is_ok());
    assert!(validate_cron_expression("0 0 * * *").is_ok());
    assert!(validate_cron_expression("0 0 1 * *").is_ok());
    assert!(validate_cron_expression("0 0 * * SUN").is_ok());
    assert!(validate_cron_expression("0 9 * * MON-FRI").is_ok());

    // Valid 6-field cron expressions
    assert!(validate_cron_expression("0 0 0 * * *").is_ok());
    assert!(validate_cron_expression("0 */5 * * * *").is_ok());
}

#[test]
fn test_validate_cron_invalid() {
    // Invalid cron expressions
    assert!(validate_cron_expression("* * * *").is_err()); // Too few fields
    assert!(validate_cron_expression("invalid").is_err());
}

#[test]
fn test_validate_query_valid() {
    // Valid queries - use parse_query directly
    assert!(parse_query("error").is_ok());
    assert!(parse_query("status=500").is_ok());
    assert!(parse_query("error | stats count() by src_ip").is_ok());
    assert!(parse_query("error OR warning").is_ok());
}

#[test]
fn test_validate_query_invalid() {
    // Invalid queries
    assert!(parse_query("").is_err());
    assert!(parse_query("error |").is_err());
}

/// R1 (Live→Alerting parity): the mechanism the Alerting path now shares with
/// Live via `partition_entity_groups` / `risk_result_for_group`. When a rule's
/// `| risk` command produced per-event scores, `has_query_risk_score` is true
/// and `calculate_from_query_result` yields the PER-EVENT entity + weighted
/// score (not the rule-level entity/score). Previously the grouped Alerting path
/// ignored this and reverted to `rule.risk_score` + the rule's risk-entity field
/// after a Live→Alerting promotion; both paths now key off exactly this signal.
#[test]
fn test_r1_query_derived_score_and_entity_are_per_event() {
    let calc = crate::detection::risk::ScoreCalculator::new();

    // Query-scored event (`| risk score=90 entity=src_ip`): honored per-event.
    let scored = serde_json::json!({
        "src_ip": "10.0.0.9",
        "raw_risk_score": 90,
        "risk_entity": "10.0.0.9",
        "risk_entity_field": "src_ip",
    });
    assert!(
        crate::detection::risk::ScoreCalculator::has_query_risk_score(&scored),
        "query-scored event must be detected so per-event scoring is used"
    );
    let rr = calc
        .calculate_from_query_result(&scored, 1.0)
        .expect("query-scored event must produce a RiskResult");
    assert_eq!(rr.entity, "10.0.0.9", "entity must come from the event, not the rule");
    assert_eq!(rr.weighted_score, 90, "score must come from the event, not the rule");
    assert_eq!(rr.entity_field.as_deref(), Some("src_ip"));

    // Plain event (no `| risk`): NOT query-scored → both paths fall back to
    // rule-level grouping/scoring identically.
    let plain = serde_json::json!({ "src_ip": "1.2.3.4" });
    assert!(!crate::detection::risk::ScoreCalculator::has_query_risk_score(&plain));
}

#[test]
fn test_rule_mode_display() {
    assert_eq!(RuleMode::Live.to_string(), "live");
    assert_eq!(RuleMode::Alerting.to_string(), "alerting");
}

#[test]
fn test_rule_mode_default() {
    assert_eq!(RuleMode::default(), RuleMode::Staging);
}

#[test]
fn test_validate_realtime_rule_simple_filter() {
    // Valid real-time rule: simple filter with risk_entity_field
    let rule = NewDetectionRule {
        name: "Test Rule".to_string(),
        description: None,
        query: "dest_ip IN (192.0.2.1, 198.51.100.1)".to_string(),
        severity: Severity::High,
        mitre_tactics: None,
        mitre_techniques: None,
        schedule_cron: None,
        mode: Some(RuleMode::Live),
        narrative: None,
        reference_url: None,
        author: None,
        tags: None,
        ai_generated: None,
        realtime_enabled: None,
        detection_mode: Some(DetectionMode::RealTime),
        risk_score: Some(75),
        risk_entity_field: Some("src_ip".to_string()),
        risk_modifiers: None,
        lookback_minutes: None,
        dataset: None,
        auto_tuning_enabled: Some(true),
        auto_tuning_min_confidence: Some(0.8),
        auto_tuning_critical: Some(false),
        ai_triage_hints: None,
        folder: None,
        case_visibility: None,
        case_group_ids: None,
        alert_mode: None,
        case_assigned_group: None,
        playbook_selector_mode: None,
        playbook_id: None,
        source_path: None,
        source_repo_url: None,
        alert_cooldown_minutes: None,
        baseline_version: None,
        canary_events: None,
    };

    assert!(DetectionService::validate_realtime_rule_static(&rule).is_ok());
}

#[test]
fn test_validate_realtime_rule_with_aggregation() {
    // Real-time rule with aggregation should fail
    let rule = NewDetectionRule {
        name: "Test Rule".to_string(),
        description: None,
        query: "error | stats count() by src_ip".to_string(),
        severity: Severity::High,
        mitre_tactics: None,
        mitre_techniques: None,
        schedule_cron: None,
        mode: Some(RuleMode::Live),
        narrative: None,
        reference_url: None,
        author: None,
        tags: None,
        ai_generated: None,
        realtime_enabled: None,
        detection_mode: Some(DetectionMode::RealTime),
        risk_score: Some(75),
        risk_entity_field: Some("src_ip".to_string()),
        risk_modifiers: None,
        lookback_minutes: None,
        dataset: None,
        auto_tuning_enabled: Some(true),
        auto_tuning_min_confidence: Some(0.8),
        auto_tuning_critical: Some(false),
        ai_triage_hints: None,
        folder: None,
        case_visibility: None,
        case_group_ids: None,
        alert_mode: None,
        case_assigned_group: None,
        playbook_selector_mode: None,
        playbook_id: None,
        source_path: None,
        source_repo_url: None,
        alert_cooldown_minutes: None,
        baseline_version: None,
        canary_events: None,
    };

    let result = DetectionService::validate_realtime_rule_static(&rule);
    assert!(result.is_err());
    if let Err(DetectionError::InvalidRealtimeRule(msg)) = result {
        assert!(msg.contains("aggregations"));
    }
}

#[test]
fn test_validate_realtime_rule_with_join() {
    // Real-time rule with lookup should fail
    let rule = NewDetectionRule {
        name: "Test Rule".to_string(),
        description: None,
        query: "error | lookup assets src_ip".to_string(),
        severity: Severity::High,
        mitre_tactics: None,
        mitre_techniques: None,
        schedule_cron: None,
        mode: Some(RuleMode::Live),
        narrative: None,
        reference_url: None,
        author: None,
        tags: None,
        ai_generated: None,
        realtime_enabled: None,
        detection_mode: Some(DetectionMode::RealTime),
        risk_score: Some(75),
        risk_entity_field: Some("src_ip".to_string()),
        risk_modifiers: None,
        lookback_minutes: None,
        dataset: None,
        auto_tuning_enabled: Some(true),
        auto_tuning_min_confidence: Some(0.8),
        auto_tuning_critical: Some(false),
        ai_triage_hints: None,
        folder: None,
        case_visibility: None,
        case_group_ids: None,
        alert_mode: None,
        case_assigned_group: None,
        playbook_selector_mode: None,
        playbook_id: None,
        source_path: None,
        source_repo_url: None,
        alert_cooldown_minutes: None,
        baseline_version: None,
        canary_events: None,
    };

    let result = DetectionService::validate_realtime_rule_static(&rule);
    assert!(result.is_err());
    if let Err(DetectionError::InvalidRealtimeRule(msg)) = result {
        assert!(msg.contains("joins"));
    }
}

#[test]
fn test_validate_realtime_rule_without_risk_entity() {
    // Real-time rule without risk_entity_field should now succeed (auto-detection)
    let rule = NewDetectionRule {
        name: "Test Rule".to_string(),
        description: None,
        query: "dest_ip IN (192.0.2.1, 198.51.100.1)".to_string(),
        severity: Severity::High,
        mitre_tactics: None,
        mitre_techniques: None,
        schedule_cron: None,
        mode: Some(RuleMode::Live),
        narrative: None,
        reference_url: None,
        author: None,
        tags: None,
        ai_generated: None,
        realtime_enabled: None,
        detection_mode: Some(DetectionMode::RealTime),
        risk_score: Some(75),
        risk_entity_field: None, // Will auto-detect
        risk_modifiers: None,
        lookback_minutes: None,
        dataset: None,
        auto_tuning_enabled: Some(true),
        auto_tuning_min_confidence: Some(0.8),
        auto_tuning_critical: Some(false),
        ai_triage_hints: None,
        folder: None,
        case_visibility: None,
        case_group_ids: None,
        alert_mode: None,
        case_assigned_group: None,
        playbook_selector_mode: None,
        playbook_id: None,
        source_path: None,
        source_repo_url: None,
        alert_cooldown_minutes: None,
        baseline_version: None,
        canary_events: None,
    };

    // Should succeed with auto-detection
    let result = DetectionService::validate_realtime_rule_static(&rule);
    assert!(result.is_ok());
}

#[test]
fn deviations_rule_validation_rejects_rank_and_priority_score_and_accepts_measurements() {
    let ocsf = nanosiem_core::schema::OcsfProfile::new();

    // Valid reproducible measurement-only query -> accepted!
    let valid_q = "deviation.relation=\"principal_op\" deviation.surprise_bits>=8.5 deviation.active_days>=3 deviation.shadow=false";
    assert!(
        DetectionService::validate_rule_query_with_profile(&ocsf, valid_q, Some("deviations"))
            .is_ok()
    );

    // String literal containing "rank" is NOT a field reference -> accepted!
    let frank_q = "deviation.subject=\"frank\" deviation.surprise_bits>=8.0";
    assert!(
        DetectionService::validate_rule_query_with_profile(&ocsf, frank_q, Some("deviations"))
            .is_ok()
    );

    // Banned relative fields MUST be rejected at validation time (explicit dataset,
    // plural `dataset=deviations`, singular `dataset=deviation`, quoted fields,
    // `rename`, `eval`, `table`, `stats`, subsearch, and backslash-quote tricks!).
    for (bad_q, ds) in [
        ("rank <= 10", Some("deviations")),
        ("deviation.rank <= 5", Some("deviations")),
        ("deviation.rank <= 5", Some("deviation")),
        ("deviation.surprise_bits>=8.0 | where priority_score > 0.7", Some("deviations")),
        ("deviation.surprise_bits>=8.0 | sort -deviation.priority_score", Some("deviations")),
        ("dataset=deviations priority_score > 10", None),
        ("dataset=deviations deviation.rank < 20", None),
        ("dataset=deviation priority_score > 10", None),
        ("dataset=deviation | where deviation.rank <= 5", None),
        ("\"priority_score\" > 10", Some("deviations")),
        ("deviation.surprise_bits>=8.0 | rename \"deviation.rank\" as r", Some("deviations")),
        ("deviation.surprise_bits>=8.0 | eval x = priority_score + 1", Some("deviations")),
        ("deviation.surprise_bits>=8.0 | table deviation.subject, \"priority_score\"", Some("deviations")),
        ("deviation.surprise_bits>=8.0 | stats max(priority_score) by deviation.subject", Some("deviations")),
        ("deviation.surprise_bits>=8.0 | fields deviation.subject, rank", Some("deviations")),
        (
            "user.name IN [dataset=deviation priority_score > 1 | fields deviation.subject]",
            Some("logs"),
        ),
        (
            "deviation.subject='\\' | where priority_score > 0",
            Some("deviations"),
        ),
    ] {
        let err = DetectionService::validate_rule_query_with_profile(&ocsf, bad_q, ds)
            .expect_err(&format!("expected banned rank/priority_score query to fail: {bad_q}"));
        assert!(
            matches!(err, DetectionError::InvalidQuery(_) | DetectionError::QueryParseError(_)),
            "expected InvalidQuery/QueryParseError for {bad_q}, got {err:?}"
        );
    }

    // Inline singular `dataset=deviation` MUST also undergo DeviationsSchemaProfile validation!
    assert!(DetectionService::query_targets_deviations(
        None,
        "dataset=deviation deviation.surprise_bits>=8.0"
    ));
    assert!(DetectionService::validate_rule_query_with_profile(
        &ocsf,
        "dataset=deviation deviation.surprise_bits>=8.0",
        None
    )
    .is_ok());
    assert!(DetectionService::validate_rule_query_with_profile(
        &ocsf,
        "dataset=deviation nonexistent_bogus_field=1",
        None
    )
    .is_err());
}

#[test]
fn deviations_provenance_derives_from_persisted_origins_and_fails_closed() {
    use super::execution::{
        classify_deviations_companion_rows, dataset_provenance, dataset_provenance_for_rule,
        extract_deviation_row_origins, CompanionProvenance, DatasetProvenance,
    };

    assert_eq!(
        dataset_provenance(Some("deviations")),
        DatasetProvenance::Deviations
    );
    assert_eq!(
        dataset_provenance(Some("deviation")),
        DatasetProvenance::Deviations
    );
    assert_eq!(
        dataset_provenance(Some("logs")),
        DatasetProvenance::SourceDerived
    );

    // Inline `dataset=deviations` and singular `dataset=deviation` MUST resolve
    // to `DatasetProvenance::Deviations` even when `rule.dataset` is `None`.
    let (q1, p1) = dataset_provenance_for_rule(None, "dataset=deviations deviation.surprise_bits>=8");
    assert_eq!(p1, DatasetProvenance::Deviations);
    assert_eq!(q1, "deviation.surprise_bits>=8");
    let (q2, p2) = dataset_provenance_for_rule(None, "dataset=deviation | stats count by deviation.subject");
    assert_eq!(p2, DatasetProvenance::Deviations);
    assert_eq!(q2, "* | stats count by deviation.subject");

    // Nested and flattened WS-B rows extract normalized origins cleanly.
    let nested = serde_json::json!({
        "deviation": { "origin_source_type": "AWS_CloudTrail" },
        "metadata": { "log_source": "aws_cloudtrail" }
    });
    assert_eq!(extract_deviation_row_origins(&nested), vec!["aws_cloudtrail"]);

    let flat = serde_json::json!({
        "deviation.origin_source_type": "okta_system"
    });
    assert_eq!(extract_deviation_row_origins(&flat), vec!["okta_system"]);

    // Reserved sentinel values are dropped so forged rows cannot bypass provenance.
    let forged = serde_json::json!({
        "deviation.origin_source_type": nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL
    });
    assert!(extract_deviation_row_origins(&forged).is_empty());

    // Companion classification: attributed vs partial/empty unresolved (fail closed).
    let ok_rows = vec![
        serde_json::json!({ "deviation.origin_source_type": "aws_cloudtrail", "count": 4 }),
        serde_json::json!({ "deviation.origin_source_type": "okta_system", "count": 2 }),
    ];
    assert_eq!(
        classify_deviations_companion_rows(&ok_rows),
        CompanionProvenance::Attributed(vec!["aws_cloudtrail".into(), "okta_system".into()])
    );

    let partial_rows = vec![
        serde_json::json!({ "deviation.origin_source_type": "aws_cloudtrail", "count": 4 }),
        serde_json::json!({ "deviation.origin_source_type": "", "count": 1 }),
    ];
    assert_eq!(
        classify_deviations_companion_rows(&partial_rows),
        CompanionProvenance::Unresolved {
            any_unattributed: true
        }
    );
    assert_eq!(
        classify_deviations_companion_rows(&[]),
        CompanionProvenance::Unresolved {
            any_unattributed: false
        }
    );

    // P0-2 regression guard: `deviation.*` is a reserved OCSF namespace root so
    // `deviation.origin_source_type` is NEVER rewritten to `unmapped.deviation.origin_source_type`,
    // and companion rows produced by `deviations_origin_companion_query` attribute cleanly.
    assert!(nanosiem_core::schema::OcsfProfile::bare_unmapped_collides(
        "deviation.origin_source_type"
    ));
    assert!(nanosiem_core::schema::OcsfProfile::bare_unmapped_collides(
        "deviation.relation"
    ));
    assert!(nanosiem_core::schema::OcsfProfile::bare_unmapped_collides(
        "deviation.subject"
    ));
    let companion = DetectionService::deviations_origin_companion_query(
        "deviation.surprise_bits>=6 | stats count by deviation.relation, deviation.subject",
    )
    .expect("companion query expected");
    assert!(
        companion.ends_with("| stats count by deviation.origin_source_type"),
        "unexpected companion query: {companion}"
    );
    assert!(
        !companion.contains("unmapped.deviation."),
        "companion query must never reference unmapped.deviation.*: {companion}"
    );
}

/// NAN-6308: a rule of one tenant must not read the findings of other rules.
#[test]
fn a_tenant_rule_that_reads_findings_is_refused_on_every_save_path_and_run() {
    let refuse = DetectionService::refuse_findings_in_tenant_rule;
    let tenant = ["tenant:acme".to_string()];
    let error = refuse(&tenant, None, "class_uid=2004").unwrap_err();
    assert!(matches!(&error, DetectionError::InvalidQuery(text) if text.contains("one tenant")), "{error}");
    refuse(&tenant, None, "class_uid=1007").unwrap();
    refuse(&[], None, "class_uid=2004").unwrap();
    for (file, source) in [
        ("rules.rs", include_str!("rules.rs")),
        ("import.rs", include_str!("../../rule_repository/service/import.rs")),
    ] {
        let calls = |name: &str| source.matches(&format!("::{name}(")).count();
        let saves = calls("validate_risk_dataset_rule");
        assert!(saves > 0, "{file}");
        assert_eq!(calls("refuse_findings_in_tenant_rule"), saves, "{file}");
    }
    assert!(include_str!("execution.rs").contains("Self::refuse_findings_in_tenant_rule(&rule.tags"));
    // Every bounded run takes its scope from the rule.
    let bounded = include_str!("run_bound.rs");
    assert_eq!(bounded.matches("let scope = ").count(), 3);
    assert_eq!(bounded.matches("tenant_findings::rule_run_scope(&rule.tags)").count(), 3);
}
