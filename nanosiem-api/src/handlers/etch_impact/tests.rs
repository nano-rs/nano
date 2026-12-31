// SPDX-License-Identifier: AGPL-3.0-or-later

//! Unit tests for `nano/etch` field diffing, downstream impact classification,
//! 4-gate static validation, and JSON wire-contract serialization.

use chrono::Utc;
use serde_json::Value;
use uuid::Uuid;

use super::diff::compute_parser_field_diff_sync;
use super::migrator::validate_rewritten_query_static;
use super::scanner::{
    classify_query_impact, classify_required_fields_impact, DiffClassificationSets,
};
use super::types::{
    ApproveProposalResponse, EtchChangeProposal, EtchClassChange, EtchFieldDiff, EtchImpactItem,
    EtchMovedField, EtchTypeChange, EtchValidationReport, RollbackProposalResponse,
};

fn build_parser_yaml(name: &str, source_type: &str, vrl: &str, samples: &[&str]) -> String {
    let mut yaml = format!("name: {name}\nsource_type: {source_type}\nparser_vrl: |\n");
    for line in vrl.lines() {
        yaml.push_str("  ");
        yaml.push_str(line);
        yaml.push('\n');
    }
    yaml.push_str("samples:\n");
    for sample in samples {
        let escaped = serde_json::to_string(sample).unwrap();
        yaml.push_str(&format!("  - raw: {escaped}\n"));
    }
    yaml
}

#[test]
fn diff_detects_added_removed_moved_type_change_and_class_transitions() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let samples = [
        r#"{"src":"10.0.0.1","email":"alice@corp.io","status":"200","extra":"keep"}"#,
        r#"{"src":"10.0.0.2","email":"bob@corp.io","status":"404","extra":"keep2"}"#,
        r#"{"src":"10.0.0.3","email":"carol@corp.io","status":"500","extra":"keep3"}"#,
    ];

    let prior_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 0,
  "time": 1700000000,
  "metadata": {
    "log_source": "okta_system",
    "uid": "volatile-1"
  },
  "unmapped": {
    "src": parsed.src,
    "actor_email": parsed.email,
    "dropped_only": parsed.extra
  },
  "http_response": {
    "code": to_string!(parsed.status)
  }
}
"#;

    let candidate_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 3002,
  "time": 1700000001,
  "metadata": {
    "log_source": "okta_system",
    "uid": "volatile-2",
    "product": {
      "name": "Okta"
    }
  },
  "src_endpoint": {
    "ip": parsed.src
  },
  "actor": {
    "user": {
      "email_addr": parsed.email
    }
  },
  "http_response": {
    "code": to_int!(parsed.status)
  }
}
"#;

    let prior_yaml = build_parser_yaml("okta_system_ocsf", "okta_system", prior_vrl, &samples);
    let cand_yaml = build_parser_yaml("okta_system_ocsf", "okta_system", candidate_vrl, &samples);

    let (diff, cand_outputs) =
        compute_parser_field_diff_sync(Some(&prior_yaml), &cand_yaml, &[]).expect("compute diff");

    assert_eq!(diff.samples_compared, 3);
    assert_eq!(cand_outputs.len(), 3);

    // Volatile meta fields must be excluded.
    assert!(!diff.added_fields.iter().any(|f| f == "time" || f == "metadata.uid"));
    assert!(!diff.removed_fields.iter().any(|f| f == "time" || f == "metadata.uid"));

    // Added & removed fields.
    assert!(diff.added_fields.contains(&"src_endpoint.ip".to_string()));
    assert!(diff.added_fields.contains(&"actor.user.email_addr".to_string()));
    assert!(diff.added_fields.contains(&"metadata.product.name".to_string()));
    assert!(diff.removed_fields.contains(&"unmapped.src".to_string()));
    assert!(diff.removed_fields.contains(&"unmapped.actor_email".to_string()));
    assert!(diff.removed_fields.contains(&"unmapped.dropped_only".to_string()));

    // Moved field 1:1 detection prioritizing unmapped.* -> canonical OCSF.
    assert!(diff.moved_fields.iter().any(|m| {
        m.old_path == "unmapped.src"
            && m.new_path == "src_endpoint.ip"
            && m.confidence >= 0.99
            && m.sample_matches == 3
    }));
    assert!(diff.moved_fields.iter().any(|m| {
        m.old_path == "unmapped.actor_email"
            && m.new_path == "actor.user.email_addr"
            && m.confidence >= 0.99
            && m.sample_matches == 3
    }));

    // Type change detection: string -> number.
    assert_eq!(
        diff.type_changes,
        vec![EtchTypeChange {
            path: "http_response.code".to_string(),
            old_type: "string".to_string(),
            new_type: "number".to_string(),
        }]
    );

    // Base Event recovery (0 -> 3002).
    assert_eq!(
        diff.class_uid_changes,
        vec![EtchClassChange {
            old_class_uid: 0,
            new_class_uid: 3002,
            is_base_event_recovery: true,
        }]
    );
}

#[test]
fn diff_marks_non_base_event_class_flip_as_breaking_not_recovery() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let samples = [r#"{"host":"fw01","ip":"1.2.3.4"}"#];
    let prior_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 4001,
  "src_endpoint": { "ip": parsed.ip }
}
"#;
    let cand_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 4002,
  "src_endpoint": { "ip": parsed.ip }
}
"#;
    let prior_yaml = build_parser_yaml("fw_ocsf", "fw", prior_vrl, &samples);
    let cand_yaml = build_parser_yaml("fw_ocsf", "fw", cand_vrl, &samples);

    let (diff, _) =
        compute_parser_field_diff_sync(Some(&prior_yaml), &cand_yaml, &[]).expect("compute diff");

    assert_eq!(
        diff.class_uid_changes,
        vec![EtchClassChange {
            old_class_uid: 4001,
            new_class_uid: 4002,
            is_base_event_recovery: false,
        }]
    );
}

#[test]
fn scanner_classifies_breaking_beneficial_and_unaffected_across_all_surfaces() {
    let diff = EtchFieldDiff {
        added_fields: vec![
            "src_endpoint.ip".to_string(),
            "actor.user.email_addr".to_string(),
        ],
        removed_fields: vec![
            "unmapped.src".to_string(),
            "unmapped.actor_email".to_string(),
        ],
        moved_fields: vec![EtchMovedField {
            old_path: "unmapped.src".to_string(),
            new_path: "src_endpoint.ip".to_string(),
            confidence: 1.0,
            sample_matches: 10,
        }],
        type_changes: vec![EtchTypeChange {
            path: "http_response.code".to_string(),
            old_type: "string".to_string(),
            new_type: "number".to_string(),
        }],
        class_uid_changes: vec![
            EtchClassChange {
                old_class_uid: 0,
                new_class_uid: 3002,
                is_base_event_recovery: true,
            },
            EtchClassChange {
                old_class_uid: 4001,
                new_class_uid: 4002,
                is_base_event_recovery: false,
            },
        ],
        samples_compared: 10,
        ..Default::default()
    };
    let sets = DiffClassificationSets::from_diff(&diff);

    // 1. Detection rule referencing moved/removed field -> breaking.
    let rule_hit = classify_query_impact(
        r#"metadata.log_source="okta_system" unmapped.src="10.0.0.1""#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .expect("breaking detection rule");
    assert_eq!(rule_hit.severity, "breaking");
    assert_eq!(rule_hit.affected_fields, vec!["unmapped.src"]);

    // 2. Dashboard panel referencing type-changed field -> breaking.
    let dash_hit = classify_query_impact(
        r#"metadata.log_source="okta_system" | stats count() by http_response.code"#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .expect("breaking dashboard panel");
    assert_eq!(dash_hit.severity, "breaking");
    assert_eq!(dash_hit.affected_fields, vec!["http_response.code"]);

    // 3. Saved search filtering on breaking non-base old class_uid -> breaking.
    let saved_hit = classify_query_impact(
        r#"class_uid=4001 | head 10"#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .expect("breaking class flip");
    assert_eq!(saved_hit.severity, "breaking");
    assert_eq!(saved_hit.affected_fields, vec!["class_uid"]);

    // 4. Report filtering on Base Event recovery new class_uid (0 -> 3002) -> beneficial.
    let report_hit = classify_query_impact(
        r#"metadata.log_source="okta_system" class_uid=3002 | stats count() by device.hostname"#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .expect("beneficial recovery report");
    assert_eq!(report_hit.severity, "beneficial");
    assert_eq!(report_hit.affected_fields, vec!["class_uid"]);

    // 5. Hunt pivot whose scorer.field references removed field -> breaking.
    let hunt_pivot_hit = classify_query_impact(
        r#"metadata.log_source="okta_system" | stats count() by device.hostname"#,
        &["unmapped.actor_email".to_string()],
        &["okta_system".to_string()],
        "okta_system",
        &sets,
    )
    .expect("breaking hunt pivot");
    assert_eq!(hunt_pivot_hit.severity, "breaking");
    assert_eq!(hunt_pivot_hit.affected_fields, vec!["unmapped.actor_email"]);

    // 6. Hunt-level required_fields referencing newly populated field -> beneficial.
    let hunt_req_hit = classify_required_fields_impact(
        &["actor.user.email_addr".to_string()],
        &["okta_*".to_string()],
        "okta_system",
        &sets,
    )
    .expect("beneficial hunt required_fields");
    assert_eq!(hunt_req_hit.severity, "beneficial");
    assert_eq!(hunt_req_hit.affected_fields, vec!["actor.user.email_addr"]);

    // 7. Query scoped to a different source_type -> unaffected.
    assert!(classify_query_impact(
        r#"metadata.log_source="aws_cloudtrail" unmapped.src="10.0.0.1""#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .is_none());

    // 8. Query excluding this parser's source_type -> unaffected.
    assert!(classify_query_impact(
        r#"metadata.log_source!="okta_system" unmapped.src="10.0.0.1""#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .is_none());

    // 9. Non-logs dataset query -> unaffected.
    assert!(classify_query_impact(
        r#"dataset=spans unmapped.src="10.0.0.1""#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .is_none());
}

#[test]
fn validation_gates_reject_broken_syntax_stale_removed_fields_and_non_realtime_rewrites() {
    let diff = EtchFieldDiff {
        added_fields: vec!["src_endpoint.ip".to_string()],
        removed_fields: vec!["unmapped.src".to_string()],
        moved_fields: vec![EtchMovedField {
            old_path: "unmapped.src".to_string(),
            new_path: "src_endpoint.ip".to_string(),
            confidence: 1.0,
            sample_matches: 8,
        }],
        type_changes: vec![],
        class_uid_changes: vec![EtchClassChange {
            old_class_uid: 4001,
            new_class_uid: 4002,
            is_base_event_recovery: false,
        }],
        samples_compared: 8,
        ..Default::default()
    };

    // 1. Invalid nPL syntax -> parse_ok = false.
    let bad_syntax = validate_rewritten_query_static(
        "detection_rule",
        r#"unmapped.src="10.0.0.1""#,
        r#"src_endpoint.ip="10.0.0.1" | stats (("#,
        None,
        &diff,
        false,
        false,
    );
    assert!(!bad_syntax.parse_ok);
    assert!(!bad_syntax.is_passed());
    assert!(!bad_syntax.errors.is_empty());

    // 2. Removed field still present -> removed_fields_cleared = false.
    let stale_field = validate_rewritten_query_static(
        "detection_rule",
        r#"unmapped.src="10.0.0.1""#,
        r#"unmapped.src="10.0.0.1" OR src_endpoint.ip="10.0.0.1""#,
        None,
        &diff,
        false,
        false,
    );
    assert!(stale_field.parse_ok);
    assert!(!stale_field.removed_fields_cleared);
    assert!(!stale_field.is_passed());

    // 3. Stale replaced non-base class_uid -> removed_fields_cleared = false.
    let stale_class = validate_rewritten_query_static(
        "detection_rule",
        r#"class_uid=4001 unmapped.src="10.0.0.1""#,
        r#"class_uid=4001 src_endpoint.ip="10.0.0.1""#,
        None,
        &diff,
        false,
        false,
    );
    assert!(!stale_class.removed_fields_cleared);
    assert!(!stale_class.is_passed());

    // 4. Real-time rule rewritten with piped aggregation -> realtime_compat_ok = false.
    let bad_rt = validate_rewritten_query_static(
        "detection_rule",
        r#"unmapped.src="10.0.0.1""#,
        r#"src_endpoint.ip="10.0.0.1" | stats count() by src_endpoint.ip"#,
        None,
        &diff,
        true,
        false,
    );
    assert!(bad_rt.parse_ok);
    assert!(bad_rt.removed_fields_cleared);
    assert!(!bad_rt.realtime_compat_ok);
    assert!(!bad_rt.is_passed());

    // 5. Clean rewrite passes all static gates (only awaiting live V3 exec).
    let good_static = validate_rewritten_query_static(
        "detection_rule",
        r#"class_uid=4001 unmapped.src="10.0.0.1""#,
        r#"class_uid=4002 src_endpoint.ip="10.0.0.1""#,
        None,
        &diff,
        true,
        false,
    );
    assert!(good_static.parse_ok);
    assert!(good_static.removed_fields_cleared);
    assert!(good_static.realtime_compat_ok);
    assert!(good_static.projection_ok);
    assert!(good_static.sample_check_ok);
    assert!(good_static.errors.is_empty());

    // 6. Hunt required_fields-only validation passes when cleared and fails when stale.
    let hunt_fail = validate_rewritten_query_static(
        "hunt",
        "unmapped.src, device.hostname",
        "unmapped.src, device.hostname",
        Some(&["unmapped.src".to_string(), "device.hostname".to_string()]),
        &diff,
        false,
        true,
    );
    assert!(!hunt_fail.removed_fields_cleared);
    assert!(!hunt_fail.is_passed());

    let hunt_pass = validate_rewritten_query_static(
        "hunt",
        "unmapped.src, device.hostname",
        "src_endpoint.ip, device.hostname",
        Some(&["src_endpoint.ip".to_string(), "device.hostname".to_string()]),
        &diff,
        false,
        true,
    );
    assert!(hunt_pass.is_passed());
}

#[test]
fn wire_dtos_match_frontend_json_contract_and_hide_internal_fields() {
    let now = Utc::now();
    let proposal = EtchChangeProposal {
        id: Uuid::nil(),
        tenant_id: "default".to_string(),
        parser_name: "okta_system_ocsf".to_string(),
        source_type: "okta_system".to_string(),
        trigger_kind: "auto_heal_drift".to_string(),
        status: "pending_review".to_string(),
        prior_revision: Some(2),
        promoted_revision: None,
        change_reason: "Drift repair".to_string(),
        field_diff: EtchFieldDiff::default(),
        breaking_count: 1,
        beneficial_count: 0,
        pivt_summary: Some("1 breaking item".to_string()),
        reviewed_by: None,
        reviewed_at: None,
        promoted_at: None,
        rolled_back_at: None,
        created_at: now,
        updated_at: now,
        prior_yaml: Some("secret prior yaml".to_string()),
        candidate_yaml: "secret candidate yaml".to_string(),
        candidate_fingerprints: vec!["fp1".to_string()],
        source_hint: Some("okta".to_string()),
        is_builtin_override: false,
        created_by: None,
    };

    let item = EtchImpactItem {
        id: Uuid::nil(),
        proposal_id: Uuid::nil(),
        object_type: "detection_rule".to_string(),
        object_id: Uuid::nil(),
        sub_object_id: String::new(),
        object_name: "Okta MFA Bypass".to_string(),
        owner_id: None,
        impact_severity: "breaking".to_string(),
        affected_fields: vec!["unmapped.actor_email".to_string()],
        original_query: "unmapped.actor_email=\"a@b.io\"".to_string(),
        proposed_query: Some("actor.user.email_addr=\"a@b.io\"".to_string()),
        rewrite_source: Some("deterministic_ast".to_string()),
        rewrite_rationale: Some("Renamed moved field".to_string()),
        validation_status: "passed".to_string(),
        validation_report: Some(EtchValidationReport {
            parse_ok: true,
            removed_fields_cleared: true,
            live_exec_ok: true,
            live_exec_ms: 12,
            live_row_count: Some(0),
            sample_check_ok: true,
            realtime_compat_ok: true,
            projection_ok: true,
            errors: vec![],
            warnings: vec![],
        }),
        apply_status: "pending".to_string(),
        applied_at: None,
        apply_error: None,
        tenant_id: "default".to_string(),
        original_meta_json: Some(serde_json::json!({"detection_mode": "real-time"})),
        proposed_meta_json: None,
    };

    let prop_val: Value = serde_json::to_value(&proposal).unwrap();
    let prop_obj = prop_val.as_object().unwrap();
    assert!(prop_obj.contains_key("field_diff"));
    assert!(prop_obj.contains_key("breaking_count"));
    assert!(prop_obj.contains_key("beneficial_count"));
    assert!(prop_obj.contains_key("pivt_summary"));
    assert!(!prop_obj.contains_key("prior_yaml"));
    assert!(!prop_obj.contains_key("candidate_yaml"));
    assert!(!prop_obj.contains_key("candidate_fingerprints"));

    let item_val: Value = serde_json::to_value(&item).unwrap();
    let item_obj = item_val.as_object().unwrap();
    assert!(item_obj.contains_key("validation_report"));
    assert!(item_obj.contains_key("apply_status"));
    assert!(!item_obj.contains_key("original_meta_json"));
    assert!(!item_obj.contains_key("proposed_meta_json"));
    assert!(!item_obj.contains_key("tenant_id"));

    let approve_val: Value = serde_json::to_value(ApproveProposalResponse {
        proposal: proposal.clone(),
        items: vec![item.clone()],
        promoted: true,
        promoted_revision: Some(3),
        hunts_left_unchanged: vec![],
    })
    .unwrap();
    assert_eq!(approve_val["promoted"], Value::Bool(true));
    assert_eq!(approve_val["promoted_revision"], Value::from(3));

    let rollback_val: Value = serde_json::to_value(RollbackProposalResponse {
        proposal,
        items: vec![item],
        rolled_back_items: 1,
        parser_rolled_back: true,
        hunts_left_unchanged: vec![],
    })
    .unwrap();
    assert_eq!(rollback_val["rolled_back_items"], Value::from(1));
    assert_eq!(rollback_val["parser_rolled_back"], Value::Bool(true));
}

fn make_auth_with_perms(user_id: Uuid, perms: &[&str]) -> crate::middleware::AuthContext {
    crate::middleware::AuthContext::from_jwt(nanosiem_core::auth::TokenClaims {
        sid: None,
        iss: "test".to_string(),
        aud: "nanosiem".to_string(),
        sub: user_id,
        roles: vec!["analyst".to_string()],
        permissions: perms.iter().map(|s| (*s).to_string()).collect(),
        exp: i64::MAX,
        iat: 0,
        jti: Uuid::now_v7(),
        purpose: "access".to_string(),
    })
}

#[test]
fn p0_1_class_scoped_query_without_source_filter_is_flagged_breaking_and_staged() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    // Full end-to-end diff -> classification -> policy gate when class_uid stays 3002 (no class flip!)
    // and `unmapped.auth_method` is removed.
    let samples = [r#"{"auth":"mfa","status":2}"#];
    let prior_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 3002,
  "status_id": parsed.status,
  "metadata": { "log_source": "okta_system" },
  "unmapped": { "auth_method": parsed.auth }
}
"#;
    let cand_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 3002,
  "status_id": parsed.status,
  "metadata": { "log_source": "okta_system" },
  "auth_protocol": parsed.auth
}
"#;
    let prior_yaml = build_parser_yaml("okta_system_ocsf", "okta_system", prior_vrl, &samples);
    let cand_yaml = build_parser_yaml("okta_system_ocsf", "okta_system", cand_vrl, &samples);

    let (diff, _) =
        compute_parser_field_diff_sync(Some(&prior_yaml), &cand_yaml, &[]).expect("compute diff");
    assert!(diff.class_uid_changes.is_empty(), "must have NO class flip");
    assert!(
        diff.emitted_class_uids.contains(&3002),
        "emitted_class_uids must capture 3002: {:?}",
        diff.emitted_class_uids
    );
    assert!(diff.removed_fields.contains(&"unmapped.auth_method".to_string()));
    assert!(diff.diff_incomplete_reason.is_none());

    let sets = DiffClassificationSets::from_diff(&diff);
    let hit = classify_query_impact(
        r#"class_uid=3002 status_id=2 unmapped.auth_method="x""#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .expect("P0-1: class-scoped query without source filter MUST be flagged breaking");
    assert_eq!(hit.severity, "breaking");
    assert!(hit.affected_fields.contains(&"unmapped.auth_method".to_string()));

    // Policy gate must stage for review under `review_required`.
    let route = super::decide_auto_heal_policy_route_guarded(
        "review_required",
        false,
        &[],
        &["detection_rule"],
        diff.diff_incomplete_reason.as_deref(),
        0,
        true,
    );
    assert!(matches!(route, super::GuardedAutoHealRoute::StageForReview { .. }));

    // Even when `emitted_class_uids` is empty/unknown, scanner MUST fall through to
    // tracked-field intersection instead of returning None!
    let empty_classes_diff = EtchFieldDiff {
        removed_fields: vec!["unmapped.auth_method".to_string()],
        samples_compared: 1,
        ..Default::default()
    };
    let sets_empty = DiffClassificationSets::from_diff(&empty_classes_diff);
    let hit_empty = classify_query_impact(
        r#"class_uid=3002 status_id=2 unmapped.auth_method="x""#,
        &[],
        &[],
        "okta_system",
        &sets_empty,
    )
    .expect("P0-1: empty emitted_class_uids must fall through to field intersection");
    assert_eq!(hit_empty.severity, "breaking");
}

#[test]
fn p1_1_parsers_edit_alone_cannot_mutate_other_surfaces() {
    use nanosiem_core::auth::permissions;
    use super::handlers::check_surface_mutation_permission;

    let alice = Uuid::new_v4();
    let bob = Uuid::new_v4();

    // Caller with ONLY `parsers:edit` must be forbidden on ALL 5 downstream surfaces.
    let parser_only = make_auth_with_perms(alice, &[permissions::PARSERS_EDIT]);
    for surface in [
        "detection_rule",
        "hunt",
        "dashboard",
        "dashboard_panel",
        "saved_search",
        "report",
    ] {
        let err = check_surface_mutation_permission(&parser_only, surface, Some(alice))
            .expect_err(&format!("parsers:edit alone must be denied on {surface}"));
        assert!(
            matches!(err, crate::error::ApiError::Forbidden(_)),
            "expected Forbidden on {surface}, got {err:?}"
        );
    }

    // Specific surface permissions + ownership succeed, while non-owners fail on owner-scoped surfaces.
    let det_editor = make_auth_with_perms(alice, &[permissions::PARSERS_EDIT, permissions::DETECTIONS_EDIT]);
    assert!(check_surface_mutation_permission(&det_editor, "detection_rule", Some(bob)).is_ok());
    assert!(check_surface_mutation_permission(&det_editor, "hunt", Some(alice)).is_err());

    let hunt_mgr = make_auth_with_perms(alice, &[permissions::PARSERS_EDIT, permissions::HUNTS_MANAGE]);
    assert!(check_surface_mutation_permission(&hunt_mgr, "hunt", Some(bob)).is_ok());

    let dash_editor = make_auth_with_perms(alice, &[permissions::PARSERS_EDIT, permissions::DASHBOARDS_EDIT]);
    assert!(check_surface_mutation_permission(&dash_editor, "dashboard", Some(alice)).is_ok());
    assert!(check_surface_mutation_permission(&dash_editor, "dashboard", Some(bob)).is_err());

    let saved_editor = make_auth_with_perms(alice, &[permissions::PARSERS_EDIT, permissions::SEARCH_SAVE]);
    assert!(check_surface_mutation_permission(&saved_editor, "saved_search", Some(alice)).is_ok());
    assert!(check_surface_mutation_permission(&saved_editor, "saved_search", Some(bob)).is_err());

    let report_editor = make_auth_with_perms(alice, &[permissions::PARSERS_EDIT, permissions::SEARCH_EXECUTE]);
    assert!(check_surface_mutation_permission(&report_editor, "report", Some(alice)).is_ok());
    assert!(check_surface_mutation_permission(&report_editor, "report", Some(bob)).is_err());

    // System admin (`settings:system`) is allowed on all 5 surfaces.
    let admin = make_auth_with_perms(alice, &[permissions::SETTINGS_SYSTEM]);
    for surface in [
        "detection_rule",
        "hunt",
        "dashboard",
        "saved_search",
        "report",
    ] {
        assert!(check_surface_mutation_permission(&admin, surface, Some(bob)).is_ok());
    }
}

#[test]
fn p1_2_surface_view_permission_and_redaction_protect_private_queries() {
    use nanosiem_core::auth::permissions;
    use super::handlers::{caller_has_surface_view_permission, redact_impact_item};

    let alice = Uuid::new_v4();
    let parser_viewer = make_auth_with_perms(alice, &[permissions::PARSERS_VIEW]);
    assert!(!caller_has_surface_view_permission(&parser_viewer, "detection_rule"));
    assert!(!caller_has_surface_view_permission(&parser_viewer, "hunt"));
    assert!(!caller_has_surface_view_permission(&parser_viewer, "dashboard"));
    assert!(!caller_has_surface_view_permission(&parser_viewer, "saved_search"));
    assert!(!caller_has_surface_view_permission(&parser_viewer, "report"));

    let mut item = EtchImpactItem {
        id: Uuid::new_v4(),
        proposal_id: Uuid::new_v4(),
        object_type: "saved_search".to_string(),
        object_id: Uuid::new_v4(),
        sub_object_id: String::new(),
        object_name: "Secret Executive Threat Hunt".to_string(),
        owner_id: Some(Uuid::new_v4()),
        impact_severity: "breaking".to_string(),
        affected_fields: vec!["unmapped.secret_token".to_string()],
        original_query: r#"unmapped.secret_token="top-secret""#.to_string(),
        proposed_query: Some(r#"auth.token="top-secret""#.to_string()),
        rewrite_source: Some("deterministic_ast".to_string()),
        rewrite_rationale: Some("Private rationale".to_string()),
        validation_status: "passed".to_string(),
        validation_report: Some(EtchValidationReport::default()),
        apply_status: "pending".to_string(),
        applied_at: None,
        apply_error: Some("internal detail".to_string()),
        tenant_id: "default".to_string(),
        original_meta_json: None,
        proposed_meta_json: None,
    };

    redact_impact_item(&mut item);
    assert_eq!(item.object_name, "[redacted]");
    assert_eq!(item.original_query, "[redacted]");
    assert!(item.proposed_query.is_none());
    assert!(item.rewrite_rationale.is_none());
    assert!(item.validation_report.is_none());
    assert!(item.apply_error.is_none());
    assert!(item.owner_id.is_none());
    // Severity, object_type, and validation/apply status remain visible so operators know breaking impact exists.
    assert_eq!(item.impact_severity, "breaking");
    assert_eq!(item.object_type, "saved_search");
}

#[test]
fn p1_7_p1_8_p1_10_guarded_route_forces_stage_for_review_on_cap_budget_unparseable_and_incomplete_diff() {
    let all_surfaces: Vec<String> = vec!["detection_rule".to_string()];

    // P1-10: Incomplete diff forces StageForReview even under auto_promote_notify with 0 breaking items.
    let r = super::decide_auto_heal_policy_route_guarded(
        "auto_promote_notify",
        false,
        &all_surfaces,
        &[],
        Some("prior_yaml was missing or empty"),
        0,
        true,
    );
    assert!(matches!(
        r,
        super::GuardedAutoHealRoute::StageForReview {
            forced_reason: Some(_),
            ..
        }
    ));

    // P1-8: Unparseable/SQL query (`needs_review_count > 0`) forces StageForReview even under auto_promote_notify.
    let r = super::decide_auto_heal_policy_route_guarded(
        "auto_promote_notify",
        false,
        &all_surfaces,
        &[],
        None,
        1,
        true,
    );
    assert!(matches!(
        r,
        super::GuardedAutoHealRoute::StageForReview {
            forced_reason: Some(_),
            ..
        }
    ));

    // P1-7: Exceeding MAX_AUTO_MIGRATE_ITEMS forces StageForReview.
    let too_many: Vec<&str> = vec!["detection_rule"; super::MAX_AUTO_MIGRATE_ITEMS + 1];
    let r = super::decide_auto_heal_policy_route_guarded(
        "pivt_auto_migrate",
        true,
        &all_surfaces,
        &too_many,
        None,
        0,
        true,
    );
    assert!(matches!(
        r,
        super::GuardedAutoHealRoute::StageForReview {
            forced_reason: Some(_),
            ..
        }
    ));

    // P1-7: Insufficient promote+apply time budget forces StageForReview.
    let r = super::decide_auto_heal_policy_route_guarded(
        "pivt_auto_migrate",
        true,
        &all_surfaces,
        &["detection_rule"],
        None,
        0,
        false,
    );
    assert!(matches!(
        r,
        super::GuardedAutoHealRoute::StageForReview {
            forced_reason: Some(_),
            ..
        }
    ));
}

#[test]
fn p1_8_unparseable_and_sql_queries_emit_needs_review_instead_of_dropping() {
    use super::scanner::classify_sql_query_impact;

    let diff = EtchFieldDiff {
        removed_fields: vec!["unmapped.auth_method".to_string()],
        emitted_class_uids: vec![3002],
        samples_compared: 3,
        ..Default::default()
    };
    let sets = DiffClassificationSets::from_diff(&diff);

    // Unparseable query mentioning removed field -> breaking + needs_review.
    let broken_syntax = classify_query_impact(
        r#"metadata.log_source="okta_system" unmapped.auth_method="x" | stats (((" broken"#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .expect("P1-8: unparseable query must NOT be dropped");
    assert_eq!(broken_syntax.severity, "breaking");
    assert!(broken_syntax.needs_review);
    assert!(broken_syntax
        .affected_fields
        .contains(&"unmapped.auth_method".to_string()));

    // Unparseable query NOT mentioning removed field/slug -> informational with needs_review=false
    // so an unrelated broken query never blocks every parser auto-heal (R2-P2).
    let other_broken = classify_query_impact(
        r#"| stats (((" totally_unrelated"#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .expect("P1-8: unparseable query must still emit informational item");
    assert_eq!(other_broken.severity, "informational");
    assert!(
        !other_broken.needs_review,
        "R2-P2: unrelated unparseable query must NOT force StageForReview"
    );

    // SQL-mode panel/pivot referencing removed field -> breaking + needs_review.
    let sql_hit = classify_sql_query_impact(
        "SELECT count() FROM logs WHERE unmapped.auth_method = 'mfa'",
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .expect("P1-8/P2: SQL query referencing removed field must be flagged");
    assert_eq!(sql_hit.severity, "breaking");
    assert!(sql_hit.needs_review);
}

#[test]
fn p1_9_or_branch_unscoping_subsearch_isolation_and_multi_slug_matching() {
    let diff = EtchFieldDiff {
        removed_fields: vec!["unmapped.src".to_string()],
        emitted_class_uids: vec![3002],
        emitted_source_types: vec!["okta_audit_v2".to_string()],
        samples_compared: 3,
        ..Default::default()
    };
    let sets = DiffClassificationSets::from_diff(&diff);

    // 1. Source predicate under OR branch does NOT exclude this parser.
    let or_hit = classify_query_impact(
        r#"metadata.log_source="aws_cloudtrail" OR unmapped.src="10.0.0.1""#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .expect("P1-9: OR-scoped query must not be excluded by other source branch");
    assert_eq!(or_hit.severity, "breaking");

    // 2. Subsearch source_type matches without leaking into outer scope.
    let sub_hit = classify_query_impact(
        r#"metadata.log_source="aws_cloudtrail" | append [search metadata.log_source="okta_system" unmapped.src="10.0.0.1"]"#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .expect("P1-9: subsearch matching parser + removed field must be caught");
    assert_eq!(sub_hit.severity, "breaking");

    // 3. Emitted source slug (`okta_audit_v2`) different from `source_type` (`okta_system`) still matches!
    let slug_hit = classify_query_impact(
        r#"metadata.log_source="okta_audit_v2" unmapped.src="10.0.0.1""#,
        &[],
        &[],
        "okta_system",
        &sets,
    )
    .expect("P1-9: parser's emitted metadata.log_source slug must match");
    assert_eq!(slug_hit.severity, "breaking");
}

#[test]
fn p1_10_incomplete_diff_flags_missing_prior_uncompilable_prior_and_zero_samples() {
    let sample = r#"{"a":"1"}"#;
    let valid_vrl = r#"
parsed = parse_json!(.message)
. = { "class_uid": 3002, "unmapped": { "a": parsed.a } }
"#;
    let cand_yaml = build_parser_yaml("test_ocsf", "test", valid_vrl, &[sample]);

    // 1. Missing prior_yaml -> diff_incomplete_reason is Some.
    let (diff_missing, _) =
        compute_parser_field_diff_sync(None, &cand_yaml, &[]).expect("compute diff");
    assert!(
        diff_missing.diff_incomplete_reason.is_some(),
        "missing prior_yaml must set diff_incomplete_reason"
    );

    // 2. Uncompilable prior_yaml -> diff_incomplete_reason is Some.
    let bad_prior = build_parser_yaml("test_ocsf", "test", "invalid vrl {{{{", &[sample]);
    let (diff_bad_prior, _) =
        compute_parser_field_diff_sync(Some(&bad_prior), &cand_yaml, &[]).expect("compute diff");
    assert!(
        diff_bad_prior.diff_incomplete_reason.is_some(),
        "uncompilable prior_yaml must set diff_incomplete_reason"
    );

    // 3. Zero samples -> diff_incomplete_reason is Some.
    let cand_no_samples = build_parser_yaml("test_ocsf", "test", valid_vrl, &[]);
    let (diff_no_samples, _) =
        compute_parser_field_diff_sync(Some(&cand_no_samples), &cand_no_samples, &[])
            .expect("compute diff");
    assert!(
        diff_no_samples.diff_incomplete_reason.is_some(),
        "0 samples must set diff_incomplete_reason"
    );
}

#[test]
fn p1_11_alias_wildcard_prefix_and_unmapped_case_preservation() {
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    // 1. Diff preserves original case under `unmapped.*` (`unmapped.SrcZone`).
    let samples = [r#"{"zone":"dmz","ip":"10.1.2.3"}"#];
    let prior_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 4001,
  "src_endpoint": { "ip": parsed.ip },
  "unmapped": { "SrcZone": parsed.zone, "vendor": { "sub_field": "v1" } }
}
"#;
    let cand_vrl = r#"
parsed = parse_json!(.message)
. = {
  "class_uid": 4001,
  "unmapped": { "src_zone": parsed.zone }
}
"#;
    let prior_yaml = build_parser_yaml("fw_ocsf", "fw", prior_vrl, &samples);
    let cand_yaml = build_parser_yaml("fw_ocsf", "fw", cand_vrl, &samples);
    let (diff, _) =
        compute_parser_field_diff_sync(Some(&prior_yaml), &cand_yaml, &[]).expect("diff");
    assert!(
        diff.removed_fields.contains(&"unmapped.SrcZone".to_string()),
        "unmapped.SrcZone case must be preserved in diff.removed_fields: {:?}",
        diff.removed_fields
    );
    assert!(
        diff.removed_fields.contains(&"src_endpoint.ip".to_string()),
        "src_endpoint.ip should be removed: {:?}",
        diff.removed_fields
    );

    let sets = DiffClassificationSets::from_diff(&diff);

    // 2. Alias `src_ip` matches removed `src_endpoint.ip`!
    let alias_hit = classify_query_impact(
        r#"metadata.log_source="fw" src_ip="10.1.2.3""#,
        &[],
        &[],
        "fw",
        &sets,
    )
    .expect("P1-11: src_ip alias must match removed src_endpoint.ip");
    assert_eq!(alias_hit.severity, "breaking");

    // 3. Prefix/wildcard `table unmapped.vendor.*` matches removed `unmapped.vendor.sub_field`!
    let wildcard_hit = classify_query_impact(
        r#"metadata.log_source="fw" | table unmapped.vendor.*"#,
        &[],
        &[],
        "fw",
        &sets,
    )
    .expect("P1-11: wildcard projection must match removed nested field");
    assert_eq!(wildcard_hit.severity, "breaking");

    // 4. Gate V2 distinguishes `unmapped.SrcZone` (removed) from `unmapped.src_zone` (added)!
    let good_case_fix = validate_rewritten_query_static(
        "detection_rule",
        r#"unmapped.SrcZone="dmz""#,
        r#"unmapped.src_zone="dmz""#,
        None,
        &diff,
        false,
        false,
    );
    assert!(
        good_case_fix.removed_fields_cleared,
        "P1-11: rewriting unmapped.SrcZone -> unmapped.src_zone must pass Gate V2: {:?}",
        good_case_fix.errors
    );
    let still_stale = validate_rewritten_query_static(
        "detection_rule",
        r#"unmapped.SrcZone="dmz""#,
        r#"unmapped.SrcZone="dmz""#,
        None,
        &diff,
        false,
        false,
    );
    assert!(
        !still_stale.removed_fields_cleared,
        "P1-11: leaving unmapped.SrcZone must fail Gate V2"
    );
}

#[test]
fn p3_input_bounds_reject_oversized_proposed_query_and_reason() {
    use super::handlers::{
        validate_proposed_query_bounds, validate_reason_length, MAX_PROPOSED_QUERY_BYTES,
        MAX_REASON_BYTES,
    };

    assert!(validate_proposed_query_bounds("class_uid=3002", None).is_ok());
    assert!(validate_proposed_query_bounds("   ", None).is_err());
    let huge_query = "a".repeat(MAX_PROPOSED_QUERY_BYTES + 1);
    assert!(validate_proposed_query_bounds(&huge_query, None).is_err());

    assert!(validate_reason_length(Some("Looks good")).is_ok());
    let huge_reason = "r".repeat(MAX_REASON_BYTES + 1);
    assert!(validate_reason_length(Some(&huge_reason)).is_err());
}

#[test]
fn r2_p1_1_unicode_fields_and_raw_text_scan_never_panic() {
    use super::scanner::raw_text_contains_token;

    let diff = EtchFieldDiff {
        removed_fields: vec!["unmapped.RuleName".to_string(), "unmàpped.x".to_string()],
        emitted_class_uids: vec![1007],
        samples_compared: 2,
        ..Default::default()
    };
    let sets = DiffClassificationSets::from_diff(&diff);

    // Must never panic on Unicode fields (`abcé=1` has `é` at bytes 3..5; `unmàpped.x=1` has `à` inside 9 bytes).
    let _ = classify_query_impact("abcé=1", &[], &[], "sysmon", &sets);
    let _ = classify_query_impact("unmàpped.x=1", &[], &[], "sysmon", &sets);
    let _ = classify_query_impact("abcé=1 unmàpped.x=1 | stats (((", &[], &[], "sysmon", &sets);

    // Multi-byte UTF-8 needle stepping in `raw_text_contains_token` must advance by `ch.len_utf8()`, never `+ 1`.
    assert!(raw_text_contains_token("fooébar é", "é", true));
    assert!(!raw_text_contains_token("fooébar", "é", true));
    assert!(raw_text_contains_token("xunmàpped.x unmàpped.x=1", "unmàpped.x", true));
}

#[test]
fn r2_p1_2_multi_class_parser_flags_breaking_field_across_unsampled_class_and_extracts_vrl_classes() {
    use super::diff::extract_vrl_class_uids;

    // 1. Even if `emitted_class_uids` only captured `[1007]` from bounded samples,
    //    dropping `unmapped.RuleName` MUST flag `class_uid=4003 unmapped.RuleName="x"` as breaking!
    let sampled_only_diff = EtchFieldDiff {
        removed_fields: vec!["unmapped.RuleName".to_string()],
        emitted_class_uids: vec![1007],
        samples_compared: 32,
        ..Default::default()
    };
    let sets = DiffClassificationSets::from_diff(&sampled_only_diff);
    let hit = classify_query_impact(
        r#"class_uid=4003 unmapped.RuleName="x""#,
        &[],
        &[],
        "sysmon",
        &sets,
    )
    .expect("R2-P1-2: breaking field query on unsampled class MUST be flagged breaking");
    assert_eq!(hit.severity, "breaking");
    assert_eq!(hit.affected_fields, vec!["unmapped.RuleName"]);

    // Contradicting source filter MUST still exclude.
    assert!(classify_query_impact(
        r#"metadata.log_source="aws_cloudtrail" class_uid=4003 unmapped.RuleName="x""#,
        &[],
        &[],
        "sysmon",
        &sets,
    )
    .is_none());

    // 2. VRL literal `class_uid` extraction unions ALL literal assignments from prior & candidate VRL
    //    even when samples only exercise one branch!
    let samples = [r#"{"kind":"proc","rule":"r1"}"#];
    let prior_vrl = r#"
parsed = parse_json!(.message)
if parsed.kind == "dns" {
  .class_uid = 4003
} else {
  .class_uid = 1007
}
.unmapped = { "RuleName": parsed.rule }
"#;
    let cand_vrl = r#"
parsed = parse_json!(.message)
if parsed.kind == "dns" {
  .class_uid = 4003
} else {
  .class_uid = 1007
}
.rule = { "name": parsed.rule }
"#;
    let prior_yaml = build_parser_yaml("sysmon_ocsf", "sysmon", prior_vrl, &samples);
    let cand_yaml = build_parser_yaml("sysmon_ocsf", "sysmon", cand_vrl, &samples);
    let (diff, _) =
        compute_parser_field_diff_sync(Some(&prior_yaml), &cand_yaml, &[]).expect("compute diff");
    assert!(diff.emitted_class_uids.contains(&1007));
    assert!(
        diff.emitted_class_uids.contains(&4003),
        "VRL literal scan must include unsampled class_uid=4003: {:?}",
        diff.emitted_class_uids
    );
    assert!(!diff.has_dynamic_class_uid);

    // 3. Dynamic assignment sets `has_dynamic_class_uid = true` while comparisons (`==`) do not.
    let (uids_cmp, dyn_cmp) = extract_vrl_class_uids("if .class_uid == 4003 { .class_uid = 1007 }");
    assert!(uids_cmp.contains(&1007));
    assert!(!dyn_cmp);

    let (uids_dyn, dyn_flag) = extract_vrl_class_uids(r#". = { "class_uid": parsed.cid }"#);
    assert!(uids_dyn.is_empty());
    assert!(dyn_flag);
}

#[test]
fn r2_p1_3_applying_status_is_in_rollback_set_and_migration_429() {
    use super::migrator::item_needs_rollback;

    assert!(item_needs_rollback("applied"));
    assert!(item_needs_rollback("applying"));
    assert!(item_needs_rollback("rollback_failed"));
    assert!(!item_needs_rollback("pending"));
    assert!(!item_needs_rollback("failed"));
    assert!(!item_needs_rollback("skipped"));
    assert!(!item_needs_rollback("rolled_back"));
    assert!(!item_needs_rollback("modified_since"));

    let sql = include_str!("../../../../migrations/postgres/429_etch_parser_change_proposals.sql");
    assert!(
        sql.contains("'applying'"),
        "migration 429 must include 'applying' in apply_status CHECK constraint"
    );
}

#[test]
fn r2_p1_4_and_r2_p2_rollback_stale_guards_protect_active_approve_and_unstick_stale_rolling_back() {
    use chrono::Duration;
    use super::handlers::is_proposal_rollbackable_at;
    use super::repo::STALE_IN_FLIGHT_PROPOSAL_SECS;

    let now = Utc::now();
    let make_prop = |status: &str, promoted_rev: Option<i32>, age_secs: i64| EtchChangeProposal {
        id: Uuid::new_v4(),
        tenant_id: "default".to_string(),
        parser_name: "sysmon_ocsf".to_string(),
        source_type: "sysmon".to_string(),
        trigger_kind: "auto_heal_drift".to_string(),
        status: status.to_string(),
        prior_revision: Some(1),
        promoted_revision: promoted_rev,
        change_reason: "test".to_string(),
        field_diff: EtchFieldDiff::default(),
        breaking_count: 1,
        beneficial_count: 0,
        pivt_summary: None,
        reviewed_by: None,
        reviewed_at: None,
        promoted_at: None,
        rolled_back_at: None,
        created_at: now - Duration::seconds(age_secs),
        updated_at: now - Duration::seconds(age_secs),
        prior_yaml: None,
        candidate_yaml: String::new(),
        candidate_fingerprints: Vec::new(),
        source_hint: None,
        is_builtin_override: false,
        created_by: None,
    };

    // Active promoting / auto_migrating MUST NOT be hijacked by rollback.
    assert!(!is_proposal_rollbackable_at(
        &make_prop("promoting", Some(2), 30),
        now,
        STALE_IN_FLIGHT_PROPOSAL_SECS
    ));
    assert!(!is_proposal_rollbackable_at(
        &make_prop("auto_migrating", Some(2), 30),
        now,
        STALE_IN_FLIGHT_PROPOSAL_SECS
    ));
    // Stale promoting / auto_migrating WITH promoted_revision IS rollbackable; without promoted_revision is NOT.
    assert!(is_proposal_rollbackable_at(
        &make_prop("promoting", Some(2), STALE_IN_FLIGHT_PROPOSAL_SECS + 5),
        now,
        STALE_IN_FLIGHT_PROPOSAL_SECS
    ));
    assert!(!is_proposal_rollbackable_at(
        &make_prop("promoting", None, STALE_IN_FLIGHT_PROPOSAL_SECS + 5),
        now,
        STALE_IN_FLIGHT_PROPOSAL_SECS
    ));
    assert!(is_proposal_rollbackable_at(
        &make_prop("auto_migrating", Some(2), STALE_IN_FLIGHT_PROPOSAL_SECS + 5),
        now,
        STALE_IN_FLIGHT_PROPOSAL_SECS
    ));
    // Active rolling_back is NOT double-claimed, but stale rolling_back (> 600s) HAS an exit!
    assert!(!is_proposal_rollbackable_at(
        &make_prop("rolling_back", Some(2), 30),
        now,
        STALE_IN_FLIGHT_PROPOSAL_SECS
    ));
    assert!(is_proposal_rollbackable_at(
        &make_prop("rolling_back", Some(2), STALE_IN_FLIGHT_PROPOSAL_SECS + 5),
        now,
        STALE_IN_FLIGHT_PROPOSAL_SECS
    ));
    // Promoted and rollback_failed are always rollbackable immediately.
    for st in [
        "promoted_after_review",
        "promoted_pivt_auto",
        "promoted_auto",
        "rollback_failed",
    ] {
        assert!(is_proposal_rollbackable_at(
            &make_prop(st, Some(2), 1),
            now,
            STALE_IN_FLIGHT_PROPOSAL_SECS
        ));
    }
}

#[test]
fn r2_p2_dashboard_template_vars_source_hint_bound_slugs_and_malformed_hunt_pivots() {
    use super::scanner::{
        build_malformed_hunt_pivots_draft, build_parser_source_slugs,
        classify_dashboard_query_impact, substitute_dashboard_template_vars,
    };

    let diff = EtchFieldDiff {
        removed_fields: vec!["unmapped.RuleName".to_string()],
        emitted_class_uids: vec![1007],
        samples_compared: 3,
        ..Default::default()
    };
    let sets = DiffClassificationSets::from_diff(&diff);

    // 1. Dashboard `$var` / `${var}` substitution preserves quotes/regexes and substitutes bare vars.
    let sub = substitute_dashboard_template_vars(
        r#"device.hostname=$env user.name=${target_user} msg="$keep" path=/foo$/"#,
    );
    assert_eq!(
        sub,
        r#"device.hostname="__var__" user.name="__var__" msg="$keep" path=/foo$/"#
    );

    // Unrelated dashboard panel with `$env` parses cleanly -> returns None (NEVER blocks auto-heal!).
    assert!(classify_dashboard_query_impact(
        r#"device.hostname=$env | stats count() by device.hostname"#,
        &[],
        &[],
        "sysmon",
        &sets,
    )
    .is_none());

    // Impacted dashboard panel with `${host}` and breaking field -> cleanly flagged breaking (needs_review=false).
    let dash_hit = classify_dashboard_query_impact(
        r#"device.hostname=${host} unmapped.RuleName="x" | stats count()"#,
        &[],
        &[],
        "sysmon",
        &sets,
    )
    .expect("dashboard panel with template var + breaking field must be flagged breaking");
    assert_eq!(dash_hit.severity, "breaking");
    assert!(!dash_hit.needs_review);

    // Dynamic `metadata.log_source=$env` AND quoted `metadata.log_source="$source"`
    // must NOT be treated as literal source slugs that exclude breaking fields.
    let dyn_src_hit = classify_dashboard_query_impact(
        r#"metadata.log_source=$env unmapped.RuleName="x""#,
        &[],
        &[],
        "sysmon",
        &sets,
    )
    .expect("dynamic source_type=$env must still match breaking field");
    assert_eq!(dyn_src_hit.severity, "breaking");

    let quoted_dyn_src_hit = classify_dashboard_query_impact(
        r#"metadata.log_source="$source" | stats count by unmapped.RuleName"#,
        &[],
        &[],
        "sysmon",
        &sets,
    )
    .expect("quoted dashboard metadata.log_source=\"$source\" must still match breaking field");
    assert_eq!(quoted_dyn_src_hit.severity, "breaking");

    // 2. `source_hint` and bound `log_sources` slugs flow into `build_parser_source_slugs` and classification.
    let slugs = build_parser_source_slugs(
        "fortinet_ocsf",
        &sets,
        Some("fgt_edge_ocsf"),
        &["fgt_custom_feed".to_string()],
    );
    assert!(slugs.contains(&"fortinet".to_string()));
    assert!(slugs.contains(&"fgt_edge".to_string()));
    assert!(slugs.contains(&"fgt_edge_ocsf".to_string()));
    assert!(slugs.contains(&"fgt_custom_feed".to_string()));

    let ctx_sets = sets
        .clone()
        .with_source_context(Some("fgt_edge".to_string()), vec!["fgt_custom_feed".to_string()]);
    let hint_hit = classify_query_impact(
        r#"metadata.log_source="fgt_edge" unmapped.RuleName="x""#,
        &[],
        &[],
        "fortinet_ocsf",
        &ctx_sets,
    )
    .expect("source_hint slug must match");
    assert_eq!(hint_hit.severity, "breaking");
    let bound_hit = classify_query_impact(
        r#"metadata.log_source="fgt_custom_feed" unmapped.RuleName="x""#,
        &[],
        &[],
        "fortinet_ocsf",
        &ctx_sets,
    )
    .expect("bound log_source slug must match");
    assert_eq!(bound_hit.severity, "breaking");

    // 3. Malformed hunt pivots JSON emits a `needs_review` item instead of silently returning empty!
    let hunt_id = Uuid::new_v4();
    let malformed_payload = serde_json::json!({"not": "a_pivot_array", "field": "unmapped.RuleName"});
    let malformed_item = build_malformed_hunt_pivots_draft(
        hunt_id,
        "Corrupt Hunt",
        None,
        &[],
        &malformed_payload,
        "invalid type: map, expected a sequence",
        None,
        "sysmon",
        &sets,
    )
    .expect("matching/unscoped hunt with malformed pivots must emit needs_review DraftImpactItem");
    assert!(malformed_item.needs_review);
    assert_eq!(malformed_item.impact_severity, "breaking");
    assert_eq!(malformed_item.sub_object_id, "pivots");
    assert!(malformed_item
        .affected_fields
        .contains(&"unmapped.RuleName".to_string()));

    // Hunt explicitly scoped to another vendor does not falsely flag on malformed pivots.
    let unrelated = build_malformed_hunt_pivots_draft(
        hunt_id,
        "Other Vendor Hunt",
        None,
        &["aws_cloudtrail".to_string()],
        &malformed_payload,
        "invalid type: map, expected a sequence",
        None,
        "sysmon",
        &sets,
    );
    assert!(unrelated.is_none());

    #[cfg(feature = "enterprise")]
    {
        use super::scanner::parse_hunt_pivots_or_flag_malformed;

        assert!(parse_hunt_pivots_or_flag_malformed(
            hunt_id,
            "Empty Hunt",
            None,
            &[],
            serde_json::json!([]),
            None,
            "sysmon",
            &sets,
        )
        .unwrap()
        .is_empty());

        let ent_malformed = parse_hunt_pivots_or_flag_malformed(
            hunt_id,
            "Corrupt Hunt",
            None,
            &[],
            malformed_payload,
            None,
            "sysmon",
            &sets,
        )
        .expect_err("malformed pivots must NOT return empty Ok")
        .expect("malformed pivots must emit needs_review item");
        assert!(ent_malformed.needs_review);
        assert_eq!(ent_malformed.impact_severity, "breaking");
    }
}

#[test]
fn nan_6185_proposal_notification_links_route_clean_promotions_to_forge_revisions_and_others_to_proposal_drawer() {
    use super::repo::proposal_notification_link;

    let prop_id = Uuid::now_v7();
    let base = EtchChangeProposal {
        id: prop_id,
        tenant_id: "default".to_string(),
        parser_name: "github webhook/v1".to_string(),
        source_type: "github_webhook".to_string(),
        trigger_kind: "auto_heal_drift".to_string(),
        status: "promoted_auto".to_string(),
        prior_revision: Some(1),
        promoted_revision: Some(2),
        prior_yaml: None,
        candidate_yaml: "name: github_webhook".to_string(),
        candidate_fingerprints: Vec::new(),
        source_hint: Some("github_webhook".to_string()),
        is_builtin_override: false,
        created_by: None,
        change_reason: "Drift repair".to_string(),
        field_diff: EtchFieldDiff::default(),
        breaking_count: 0,
        beneficial_count: 1,
        pivt_summary: None,
        reviewed_by: None,
        reviewed_at: None,
        promoted_at: None,
        rolled_back_at: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };

    assert_eq!(
        proposal_notification_link(&base, "proposal_auto_promoted_clean"),
        "/ingestion/log-sources?etch_parser=github%20webhook%2Fv1&revision=2"
    );
    assert_eq!(
        proposal_notification_link(&base, "proposal_auto_promoted_beneficial"),
        "/ingestion/log-sources?etch_parser=github%20webhook%2Fv1&revision=2"
    );

    let without_rev = EtchChangeProposal {
        promoted_revision: None,
        ..base.clone()
    };
    assert_eq!(
        proposal_notification_link(&without_rev, "proposal_auto_promoted_clean"),
        "/ingestion/log-sources?etch_parser=github%20webhook%2Fv1"
    );

    for kind in [
        "proposal_pending_review",
        "proposal_auto_promoted_with_impact",
        "proposal_pivt_auto_migrated",
        "proposal_promoted_after_review",
        "proposal_rejected",
        "proposal_rolled_back",
        "proposal_rollback_incomplete",
    ] {
        assert_eq!(
            proposal_notification_link(&base, kind),
            format!("/settings/etch?proposal={prop_id}"),
            "kind `{kind}` must deep-link to the Etch proposal drawer"
        );
    }
}

/// NAN-6318: hiding a log source from a parser editor stops them changing
/// hunts, not parsers. The hunts are skipped and named; everything else is
/// checked as before.
#[test]
fn a_source_restricted_parser_editor_skips_hunts_and_is_told_which() {
    use super::handlers::{hunts_left_unchanged, leaves_hunt_unchanged, unvalidated_breaking_items};
    use nanosiem_core::auth::{permissions, ScopeSet};

    let item = |object_type: &str, severity: &str, name: &str| {
        let mut item = super::types::DraftImpactItem {
            object_type: object_type.into(),
            object_id: Uuid::new_v4(),
            sub_object_id: String::new(),
            object_name: name.into(),
            owner_id: None,
            impact_severity: severity.into(),
            affected_fields: vec!["unmapped.x".into()],
            original_query: "unmapped.x=1".into(),
            original_meta_json: None,
            needs_review: false,
        }
        .into_preview_item(Uuid::new_v4(), "t");
        item.validation_status = "unvalidated".into();
        item
    };
    let hunt = item("hunt", "breaking", "DNS tunneling");
    let rule = item("detection_rule", "breaking", "Okta MFA");
    let mut second_part = hunt.clone();
    second_part.id = Uuid::new_v4();
    second_part.sub_object_id = "pivot:0".into();
    let items = vec![hunt.clone(), second_part, rule.clone(), item("hunt", "beneficial", "Other")];

    let perms = [permissions::PARSERS_EDIT, permissions::HUNTS_MANAGE, permissions::DETECTIONS_EDIT];
    let full = make_auth_with_perms(Uuid::new_v4(), &perms);
    let mut restricted = full.clone();
    restricted.denied_sources = ScopeSet::from_denied(["hr_payroll".to_string()].into());

    // Restricted: the hunt neither blocks the parser nor is touched; the rule still counts.
    assert_eq!(unvalidated_breaking_items(&restricted, &items), vec![rule.id]);
    let left = hunts_left_unchanged(&restricted, &items);
    assert_eq!(left.len(), 1, "one entry per hunt: {left:?}");
    assert_eq!((left[0].hunt_id, left[0].name.as_str()), (hunt.object_id, "DNS tunneling"));
    assert!(left[0].reason.contains("access to every log source"));
    assert!(!leaves_hunt_unchanged(&restricted, &rule));

    // Full access: the hunt is validated and rewritten like any other item.
    assert_eq!(unvalidated_breaking_items(&full, &items).len(), 3);
    assert!(hunts_left_unchanged(&full, &items).is_empty());
    // After a rollback the hunt is still on the new fields.
    assert!(left[0].reason.contains("still uses the old fields"), "{}", left[0].reason);
    let mut rolled = items.clone();
    rolled.iter_mut().for_each(|i| i.apply_status = "rollback_failed".into());
    let left = hunts_left_unchanged(&restricted, &rolled);
    assert!(left[0].reason.contains("still uses the new fields"), "{}", left[0].reason);

    // Lacking hunts:manage is still refused, not skipped.
    let mut no_hunts = make_auth_with_perms(Uuid::new_v4(), &[permissions::PARSERS_EDIT]);
    no_hunts.denied_sources = restricted.denied_sources.clone();
    assert!(!leaves_hunt_unchanged(&no_hunts, &hunt));
}

/// The background repair has no user: it applies and rolls back hunts as before.
#[test]
fn automatic_parser_repair_passes_no_caller() {
    let src = include_str!("../parsers_forge_auto_heal.rs");
    let apply = src.split_once("migrator::apply_validated_migrations(").unwrap().1;
    let args: String = apply.split_once(')').unwrap().0.split_whitespace().collect();
    assert!(args.ends_with("None,None,"), "{args}");
    let mut rollbacks = 0;
    for call in src.split("rollback_claimed_proposal_and_items(").skip(1) {
        let args: Vec<&str> = call.split(',').map(str::trim).collect();
        assert_eq!(args[2], "None", "{:?}", &args[..4]);
        rollbacks += 1;
    }
    assert!(rollbacks >= 2, "{rollbacks}");
}

/// NAN-6425 / NAN-2145: API keys holding `search:save` (without `settings:system`)
/// may mutate ONLY saved searches created by that same API key via Etch impact proposals,
/// never their human owner's UI searches or sibling API keys' searches.
#[test]
fn nan_6425_etch_saved_search_mutation_enforces_api_key_isolation() {
    use super::handlers::check_saved_search_mutation_permission;
    use nanosiem_core::auth::permissions;

    let owner = Uuid::new_v4();
    let key_a = Uuid::new_v4();
    let key_b = Uuid::new_v4();

    let mut api_key_a = make_auth_with_perms(owner, &[permissions::PARSERS_EDIT, permissions::SEARCH_SAVE]);
    api_key_a.is_api_key = true;
    api_key_a.api_key_id = Some(key_a);

    // Key A CAN mutate a saved search stamped with key_a
    assert!(check_saved_search_mutation_permission(&api_key_a, Some(owner), Some(key_a)).is_ok());
    // Key A CANNOT mutate its human owner's UI search (created_by_api_key_id = None)
    assert!(check_saved_search_mutation_permission(&api_key_a, Some(owner), None).is_err());
    // Key A CANNOT mutate sibling key B's saved search
    assert!(check_saved_search_mutation_permission(&api_key_a, Some(owner), Some(key_b)).is_err());

    // Fail-closed: is_api_key=true without api_key_id cannot impersonate human owner
    let mut degraded_key = api_key_a.clone();
    degraded_key.api_key_id = None;
    assert!(check_saved_search_mutation_permission(&degraded_key, Some(owner), None).is_err());

    // Human owner session CAN mutate both UI searches and searches created by their API keys
    let human = make_auth_with_perms(owner, &[permissions::PARSERS_EDIT, permissions::SEARCH_SAVE]);
    assert!(check_saved_search_mutation_permission(&human, Some(owner), None).is_ok());
    assert!(check_saved_search_mutation_permission(&human, Some(owner), Some(key_a)).is_ok());

    // Admin API key with settings:system retains system-wide mutation override
    let mut admin_key = api_key_a.clone();
    admin_key.claims.permissions.push(permissions::SETTINGS_SYSTEM.to_string());
    assert!(check_saved_search_mutation_permission(&admin_key, Some(owner), None).is_ok());
}
