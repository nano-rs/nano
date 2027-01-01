// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{
    serialize_rule_to_npl, serialize_rule_to_npl_with_exception_expires, splice_query,
    splice_query_with_exception_expires,
};
use nanosiem_core::models::detection_rule::{
    AlertMode, CanaryEventFixture, DetectionMode, DetectionRule, RuleMode, Severity,
};
use nanosiem_core::npl_parser::parse_npl;
use chrono::Utc;
use uuid::Uuid;

fn sample_rule() -> DetectionRule {
    DetectionRule {
        id: Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
        name: "Failed Logins".to_string(),
        description: None,
        query: "source_type=windows | stats count by user".to_string(),
        severity: Severity::High,
        mitre_tactics: vec!["TA0006".to_string()],
        mitre_techniques: vec![],
        schedule_cron: None,
        mode: RuleMode::Alerting,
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
        created_at: Utc::now(),
        updated_at: Utc::now(),
        last_run_at: None,
        last_match_at: None,
        match_count: 0,
        live_match_count: 0,
        archived: false,
        folder: None,
        ai_triage_hints: sqlx::types::Json(Default::default()),
        canary_events: sqlx::types::Json(vec![]),
        lookback_minutes: None,
        dataset: None,
        auto_tuning_enabled: true,
        auto_tuning_min_confidence: 0.8,
        auto_tuning_critical: false,
        auto_tuning_disabled_until: None,
        case_visibility: "private".to_string(),
        case_assigned_group: None,
        alert_mode: AlertMode::Grouped,
        next_run_at: None,
        claimed_by: None,
        claimed_at: None,
        playbook_selector_mode: "none".to_string(),
        playbook_id: None,
        source_path: None,
        source_repo_url: None,
        kind: "standard".to_string(),
        alert_cooldown_minutes: None,
        baseline_version: None,
        consecutive_failures: 0,
        failing_since: None,
        last_error: None,
        last_error_at: None,
    }
}

#[test]
fn serialize_emits_stable_id_and_reparses() {
    let rule = sample_rule();
    let out = serialize_rule_to_npl(&rule, "source_type=windows | where count > 9").unwrap();

    // The raw UUID is emitted so a later push can find this file by id, and a
    // merge webhook can match the PR back to the rule (NAN-1764).
    assert!(
        out.contains("id: 550e8400-e29b-41d4-a716-446655440000"),
        "frontmatter must carry the rule id: {out}"
    );
    // The file still parses as nPL (RawNplFrontmatter ignores the unknown `id`).
    let parsed = parse_npl(&out).expect("serialized output must re-parse as nPL");
    assert_eq!(parsed.title, "Failed Logins");
    assert_eq!(parsed.query, "source_type=windows | where count > 9");
}

#[test]
fn serialize_multiline_agent_description_emits_block_scalar_and_roundtrips() {
    let mut rule = sample_rule();
    let description = "A single source IP making six or more requests to the platform authentication surface (/api/auth/get-session, /api/auth/sign-in/social) with successful responses.\n\n\
                       Agent detection written by hunt Nano Edge WAF Bypass & Exploit Follow-Through Hunt (pb_7t97mc206a82va58wb28gakxb8) from finding lead_1phw2bhz349pk95pchc6w0j0dq on 2026-12-27. Live only: it never alerts.";
    rule.name = "agent_nano_edge_waf_bypass_exp_auth_surface_burst_social_signin".to_string();
    rule.description = Some(description.to_string());
    rule.author = Some("hunt:nano_edge_waf_bypass_exp".to_string());
    rule.mode = RuleMode::Live;
    rule.tags = vec![
        "agent-authored".to_string(),
        "hunt:nano_edge_waf_bypass_exp".to_string(),
    ];

    let query = "class_uid=4002 http_response.code=200 | stats count by src_endpoint.ip | where count >= 6";
    let out = serialize_rule_to_npl(&rule, query).expect("serialize should succeed");

    assert!(
        out.contains("description: |-\n  A single source IP"),
        "multi-line agent description should emit a literal block scalar without quotes:\n{out}"
    );
    assert!(
        !out.contains("\\\""),
        "serialized frontmatter must not contain escaped quotes:\n{out}"
    );

    let parsed = parse_npl(&out).expect("serialized agent rule must re-parse cleanly");
    assert_eq!(parsed.title, rule.name);
    assert_eq!(parsed.description.as_deref(), Some(description));
    assert_eq!(parsed.author.as_deref(), Some("hunt:nano_edge_waf_bypass_exp"));
    assert_eq!(parsed.query, query);
}

#[test]
fn splice_preserves_existing_id() {
    let existing = "---\nid: 550e8400-e29b-41d4-a716-446655440000\ntitle: Failed Logins\nseverity: high\n---\nfoo | where count > 5\n";
    let out = splice_query(existing, "foo | where count > 50").unwrap();
    assert!(out.contains("id: 550e8400-e29b-41d4-a716-446655440000"));
    assert!(out.contains("where count > 50"));
    assert!(!out.contains("where count > 5\n"));
}

const EXISTING: &str = "---\ntitle: Failed Logins\nseverity: high\ncustom_field: keepme\nmitre_tactics:\n  - TA0006\n---\nsource_type=windows | stats count by user | where count > 5\n";

#[test]
fn splice_preserves_frontmatter_and_swaps_query() {
    let new_query = "source_type=windows | stats count by user | where count > 20";
    let out = splice_query(EXISTING, new_query).expect("valid frontmatter should splice");

    // Frontmatter is kept verbatim — including a field nano doesn't model.
    assert!(out.contains("title: Failed Logins"));
    assert!(out.contains("severity: high"));
    assert!(out.contains("custom_field: keepme"));
    assert!(out.contains("mitre_tactics:"));

    // Only the query body changed.
    assert!(out.contains("where count > 20"));
    assert!(!out.contains("where count > 5"));
}

#[test]
fn spliced_file_reparses_cleanly() {
    let new_query = "source_type=windows | stats count by user | where count > 20";
    let out = splice_query(EXISTING, new_query).unwrap();

    let parsed = parse_npl(&out).expect("spliced output must re-parse as nPL");
    assert_eq!(parsed.title, "Failed Logins");
    assert_eq!(parsed.severity.as_deref(), Some("high"));
    assert_eq!(parsed.query, new_query);
}

#[test]
fn splice_rejects_non_frontmatter_input() {
    assert!(splice_query("just a query, no frontmatter", "q").is_none());
    // Opening delimiter but no closing one.
    assert!(splice_query("---\ntitle: x\nno closing delimiter", "q").is_none());
}

#[test]
fn serialize_and_splice_preserve_exception_expires_at_frontmatter_roundtrip() {
    use chrono::TimeZone;

    let rule = sample_rule();
    let exp = Utc.with_ymd_and_hms(2027, 2, 15, 18, 30, 0).unwrap();

    // 1. Fresh serialization emits `exception_expires_at` and round-trips via `parse_npl`.
    let out = serialize_rule_to_npl_with_exception_expires(
        &rule,
        "class_uid=3002 user.name!=\"svc-health\"",
        Some(exp),
    )
    .expect("serialize with expiry should succeed");
    assert!(
        out.contains("exception_expires_at:"),
        "missing exception_expires_at in serialized YAML:\n{out}"
    );
    let parsed = parse_npl(&out).expect("serialized rule with expiry must re-parse");
    assert_eq!(
        parsed.exception_expires_at.as_deref(),
        Some("2027-02-15T18:30:00+00:00")
    );

    // 2. Splicing onto an existing customer file inserts `exception_expires_at` while keeping custom fields.
    let spliced = splice_query_with_exception_expires(
        EXISTING,
        "class_uid=3002 user.name!=\"svc-health\"",
        Some(exp),
    )
    .expect("splice with expiry should succeed");
    assert!(spliced.contains("custom_field: keepme"));
    let parsed_spliced = parse_npl(&spliced).expect("spliced rule with expiry must re-parse");
    assert_eq!(
        parsed_spliced.exception_expires_at.as_deref(),
        Some("2027-02-15T18:30:00+00:00")
    );

    // 3. Re-splicing updates existing `exception_expires_at` in place without duplicating keys.
    let renewed = Utc.with_ymd_and_hms(2027, 5, 15, 18, 30, 0).unwrap();
    let respliced = splice_query_with_exception_expires(
        &spliced,
        "class_uid=3002 user.name!=\"svc-health\"",
        Some(renewed),
    )
    .expect("resplice with renewed expiry should succeed");
    assert_eq!(respliced.matches("exception_expires_at:").count(), 1);
    let parsed_renewed = parse_npl(&respliced).expect("re-spliced rule must re-parse");
    assert_eq!(
        parsed_renewed.exception_expires_at.as_deref(),
        Some("2027-05-15T18:30:00+00:00")
    );
}

#[test]
fn serialize_and_splice_roundtrip_canary_events_in_frontmatter() {
    let mut rule = sample_rule();
    rule.query = r#"class_uid=1007 AND process.name="powershell.exe""#.to_string();
    rule.canary_events = sqlx::types::Json(vec![CanaryEventFixture {
        id: Some("canary-ps-1".to_string()),
        name: "Encoded PowerShell cradle".to_string(),
        description: Some("Positive OCSF 1.10 attack fixture".to_string()),
        event: serde_json::json!({
            "class_uid": 1007,
            "activity_id": 1,
            "process": {
                "name": "powershell.exe",
                "cmd_line": "powershell.exe -enc SQBFAFgA"
            },
            "actor": { "user": { "name": "jdoe" } }
        }),
    }]);

    let serialized = serialize_rule_to_npl(&rule, &rule.query).expect("serialize with canaries");
    assert!(
        serialized.contains("canary_events:"),
        "frontmatter should emit canary_events:\n{serialized}"
    );
    let parsed = parse_npl(&serialized).expect("reparse serialized rule with canaries");
    assert_eq!(
        parsed.canary_events.as_deref(),
        Some(rule.canary_events.0.as_slice())
    );

    // Splicing a tuned query keeps canary_events intact byte-for-byte.
    let tuned = r#"(class_uid=1007 AND process.name="powershell.exe") AND NOT (actor.user.name="svc-health")"#;
    let spliced = splice_query(&serialized, tuned).expect("splice query");
    let reparsed = parse_npl(&spliced).expect("reparse spliced rule");
    assert_eq!(
        reparsed.canary_events.as_deref(),
        Some(rule.canary_events.0.as_slice())
    );
    assert_eq!(reparsed.query, tuned);
}
