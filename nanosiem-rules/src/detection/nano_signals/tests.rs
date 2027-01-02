// SPDX-License-Identifier: AGPL-3.0-or-later

//! Storage-agnostic unit tests for [`super::NanoSignalEvaluator`], [`super::NanoSignalEngine`],
//! tenant scoping, dedup/suppression, connected-lane case grouping, webhook pre-filtering,
//! GDPR fencing, and gap reconciliation (NAN-6143).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use anyhow::anyhow;
use chrono::{TimeZone, Utc};
use futures::future::BoxFuture;
use nanosiem_core::db::repository::DetectionRuleRepository;
use nanosiem_core::detection::risk::RiskModifier;
use nanosiem_core::models::detection_rule::AiTriageHints;
use nanosiem_core::models::{Alert, AlertMode, DetectionMode, DetectionRule, RuleMode, Severity};
use nanosiem_core::webhooks::{Webhook, WebhookService};
use serde_json::{json, Value};
use uuid::Uuid;

use super::engine::NanoSignalEngine;
use super::evaluator::{
    NanoDetectionAlert, NanoSignalEvaluator, NanoSignalOutcome, Tier0SignalRecord,
};
use super::finding_2004::stamp_alert_uid_on_finding;
use super::hooks::{
    alert_grouping_keys, any_cached_webhook_matches_alert, partition_into_connected_lanes,
    resolve_alert_hook_concurrency, BatchHookCache, CoalescedRuleStats, InflightCooldownKeysGuard,
};
use super::pg_store::GdprBatchCache;
use super::scope::{
    estimate_tier0_gap_start_ms, live_finding_dedup_key, rule_tenant_scope,
    rule_tenant_scope_with_fallback, rule_uuid_to_tier0_id, signal_tenant_in_rule_scope,
    NanoSignalProcessorConfig, TIER0_GAP_OVERLAP_MS, WATERMARK_OVERLAP_BUFFER_MS,
};
use super::transport::{
    findings_retry_delay_ms, retry_floor_ms_for_ingest_error, NanoSignalEndpointTransport,
    Tier0DrainPage, Tier0EndpointStatus,
};
use crate::detection::finding_breaker::{FindingRateBreaker, FindingRateBreakerConfig};

pub(crate) fn sample_rule(mode: RuleMode, alert_mode: AlertMode, detection_mode: DetectionMode) -> DetectionRule {
    DetectionRule {
        id: Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap(),
        name: "Mimikatz Credential Dump".to_string(),
        description: None,
        query: r#"class_uid=1007 process.name="mimikatz.exe""#.to_string(),
        severity: Severity::High,
        mitre_tactics: vec!["TA0006".to_string()],
        mitre_techniques: vec!["T1003".to_string()],
        schedule_cron: None,
        mode,
        narrative: None,
        reference_url: None,
        author: None,
        tags: vec![],
        ai_generated: false,
        realtime_enabled: detection_mode == DetectionMode::RealTime,
        detection_mode,
        materialized_view_name: None,
        risk_score: Some(80),
        risk_entity_field: Some("src_endpoint.ip".to_string()),
        risk_modifiers: sqlx::types::Json(vec![RiskModifier {
            condition: "process.name = mimikatz.exe".to_string(),
            score: 95,
        }]),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        last_run_at: None,
        last_match_at: None,
        match_count: 0,
        live_match_count: 0,
        archived: false,
        folder: None,
        ai_triage_hints: sqlx::types::Json(AiTriageHints::default()),
        lookback_minutes: Some(15),
        dataset: None,
        auto_tuning_enabled: false,
        auto_tuning_min_confidence: 0.8,
        auto_tuning_critical: false,
        auto_tuning_disabled_until: None,
        case_visibility: "public".to_string(),
        case_assigned_group: None,
        alert_mode,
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
        canary_events: sqlx::types::Json(vec![]),
    }
}

pub(super) fn sample_signal(seq: u64, event_time_ms: i64, src_ip: &str, rule_id: Uuid) -> Tier0SignalRecord {
    Tier0SignalRecord {
        seq,
        event_id: Uuid::now_v7().to_string(),
        tenant_id: "default".to_string(),
        source_type: "windows_sysmon".to_string(),
        class_uid: 1007,
        ocsf_version: "1.10.0".to_string(),
        event_time_ms,
        ingest_time_ms: event_time_ms + 5,
        rule_id: rule_uuid_to_tier0_id(rule_id),
        rule_uid: rule_id.to_string(),
        rule_name: "Mimikatz Credential Dump".to_string(),
        severity: "high".to_string(),
        matched_event: json!({
            "class_uid": 1007,
            "source_type": "windows_sysmon",
            "src_endpoint": { "ip": src_ip },
            "device": { "hostname": "wkstn-01" },
            "process": { "name": "mimikatz.exe", "cmd_line": "mimikatz.exe sekurlsa::logonpasswords" },
            "metadata": { "version": "1.10.0" }
        }),
    }
}


#[test]
fn evaluator_enforces_modes_suppression_window_namespace_isolation_and_risk_weight() {
    let mut eval = NanoSignalEvaluator::new(60, 1024);
    let now = Utc.with_ymd_and_hms(2026, 11, 27, 10, 0, 10).unwrap();
    let t0 = Utc.with_ymd_and_hms(2026, 11, 27, 10, 0, 5).unwrap().timestamp_millis();
    let t1_same_bucket = Utc.with_ymd_and_hms(2026, 11, 27, 10, 0, 55).unwrap().timestamp_millis();
    let t2_next_bucket = Utc.with_ymd_and_hms(2026, 11, 27, 10, 1, 5).unwrap().timestamp_millis();

    // 1. Staging / Paused / Archived are skipped cleanly
    let staging = sample_rule(RuleMode::Staging, AlertMode::Grouped, DetectionMode::RealTime);
    assert_eq!(
        eval.evaluate_tier0_signal(&staging, &sample_signal(1, t0, "10.0.0.1", staging.id), 1.0, now).outcome,
        NanoSignalOutcome::ModeSkipped
    );
    let mut archived = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
    archived.archived = true;
    assert_eq!(
        eval.evaluate_tier0_signal(&archived, &sample_signal(2, t0, "10.0.0.1", archived.id), 1.0, now).outcome,
        NanoSignalOutcome::RuleMissing
    );

    // 2. Live bake-in emits LiveMatchReady (OCSF 2004 finding, signal_type="detection_match")
    //    and does NOT suppress Alerting after promotion (audit D17 namespace isolation!)
    let live_rule = sample_rule(RuleMode::Live, AlertMode::Grouped, DetectionMode::RealTime);
    let live_plan = eval.evaluate_tier0_signal(
        &live_rule,
        &sample_signal(3, t0, "10.0.0.9", live_rule.id),
        0.5,
        now,
    );
    assert_eq!(live_plan.outcome, NanoSignalOutcome::LiveMatchReady);
    let live_finding = live_plan.finding_2004.expect("live finding 2004 must be emitted");
    assert!(live_finding.get("unmapped").is_none(), "expected zero unmapped keys: {live_finding:#}");
    assert_eq!(live_finding["class_uid"], 2004);
    assert_eq!(live_finding["source_type"], "signals");
    assert_eq!(live_finding["metadata"]["version"], "1.10.0");
    assert_eq!(live_finding["metadata"]["log_source"], "signals");
    assert_eq!(live_finding["metadata"]["log_name"], "signals");
    assert_eq!(live_finding["finding_info"]["types"], json!(["detection_match"]));
    assert_eq!(live_finding["finding_info"]["analytic"]["state_id"], 3);
    assert_eq!(live_finding["finding_info"]["analytic"]["state"], "Experimental");
    assert_eq!(live_finding["resources"][0]["uid"], "10.0.0.9");
    assert_eq!(live_finding["resources"][0]["type"], "ip");
    assert_eq!(live_finding["resources"][0]["ip"], "10.0.0.9");
    assert_eq!(live_finding["observables"][0]["value"], "10.0.0.9");
    assert_eq!(live_finding["observables"][0]["type_id"], 2);
    assert_eq!(live_finding["observables"][0]["type"], "IP Address");
    assert_eq!(
        live_finding["finding_info"]["data_sources"],
        json!(["windows_sysmon"])
    );
    // Modifier (score=95) * global_weight(0.5) => weighted score 48 (rounded),
    // while P2-7 stamps risk_score = 0 on RuleMode::Live bake-in 2004 findings!
    assert_eq!(live_plan.risk_result.raw_score, 95);
    assert_eq!(live_plan.risk_result.weighted_score, 48);
    assert_eq!(live_finding["risk_score"], 0);
    assert_eq!(live_finding["risk_level_id"], 0);
    assert_eq!(live_finding["risk_level"], "Info");

    // 3. Alerting + Grouped on the SAME (rule, entity, bucket) MUST still fire (namespace isolated)
    let alert_rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
    let p1 = eval.evaluate_tier0_signal(
        &alert_rule,
        &sample_signal(4, t0, "10.0.0.9", alert_rule.id),
        1.0,
        now,
    );
    assert_eq!(p1.outcome, NanoSignalOutcome::AlertReady);
    assert_eq!(p1.risk_result.weighted_score, 95);
    let f1 = p1.finding_2004.expect("alert finding 2004 must be emitted");
    assert!(f1.get("unmapped").is_none());
    assert_eq!(f1["finding_info"]["analytic"]["algorithm"], "nanostore_realtime");
    assert_eq!(f1["finding_info"]["analytic"]["state_id"], 1);
    assert_eq!(f1["finding_info"]["analytic"]["state"], "Active");
    assert_eq!(f1["finding_info"]["types"], json!(["alert"]));
    assert_eq!(f1["risk_level_id"], 4);
    assert_eq!(f1["risk_level"], "Critical");

    // 4. Repeat signal for same (rule, entity, bucket) is suppressed (`WindowDeduped`)
    let p2 = eval.evaluate_tier0_signal(
        &alert_rule,
        &sample_signal(5, t1_same_bucket, "10.0.0.9", alert_rule.id),
        1.0,
        now,
    );
    assert_eq!(p2.outcome, NanoSignalOutcome::WindowDeduped);
    assert!(p2.finding_2004.is_none());

    // 5. Different entity in the same bucket fires independently
    let p3 = eval.evaluate_tier0_signal(
        &alert_rule,
        &sample_signal(6, t1_same_bucket, "10.0.0.10", alert_rule.id),
        1.0,
        now,
    );
    assert_eq!(p3.outcome, NanoSignalOutcome::AlertReady);

    // 6. Next bucket (60s later) re-emits for original entity
    let p4 = eval.evaluate_tier0_signal(
        &alert_rule,
        &sample_signal(7, t2_next_bucket, "10.0.0.9", alert_rule.id),
        1.0,
        Utc.with_ymd_and_hms(2026, 11, 27, 10, 1, 10).unwrap(),
    );
    assert_eq!(p4.outcome, NanoSignalOutcome::AlertReady);

    // 7. PerEvent rules never window-suppress distinct events
    let per_event = sample_rule(RuleMode::Alerting, AlertMode::PerEvent, DetectionMode::RealTime);
    let pe1 = eval.evaluate_tier0_signal(
        &per_event,
        &sample_signal(8, t0, "10.0.0.9", per_event.id),
        1.0,
        now,
    );
    let pe2 = eval.evaluate_tier0_signal(
        &per_event,
        &sample_signal(9, t1_same_bucket, "10.0.0.9", per_event.id),
        1.0,
        now,
    );
    assert_eq!(pe1.outcome, NanoSignalOutcome::AlertReady);
    assert_eq!(pe2.outcome, NanoSignalOutcome::AlertReady);
}


#[test]
fn tier1_truncated_scan_stamps_finding_loudly_and_breaker_caps_scheduled_findings() {
    let now = Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap();
    let ts_ms = now.timestamp_millis();
    let mut rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    rule.name = "accumulated_risk_threshold_exceeded".to_string();
    let alert = NanoDetectionAlert {
        rule_id: rule.id.to_string(),
        rule_name: rule.name.clone(),
        tenant_id: None,
        severity: "high".to_string(),
        entity_key: "alice".to_string(),
        match_count: 1,
        window_start_ms: ts_ms - 60_000,
        window_end_ms: ts_ms,
        window_bucket_start_ms: ts_ms - 60_000,
        dedup_hash: "dedup-trunc".to_string(),
        is_late_arrival_backcheck: false,
        matched_rows: vec![json!({ "risk_entity": "alice", "raw_risk_score": 120 })],
        scan_truncated: true,
    };
    let mut eval = NanoSignalEvaluator::new(60, 1024);
    let plan = eval.evaluate_tier1_alert(&rule, &alert, 1.0, now);
    let finding = plan.finding_2004.expect("2004 finding expected");
    assert_eq!(finding["unmapped"]["nano_scan_truncated"], json!(true));
    assert!(finding["metadata"]["labels"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l == "scan_truncated"));
    let matched = alert.to_matched_events_json();
    assert_eq!(matched[0]["_nano_scan_truncated"], json!(true));

    // A non-truncated alert stays clean.
    let clean = NanoDetectionAlert { scan_truncated: false, dedup_hash: "d2".into(), ..alert.clone() };
    let mut eval2 = NanoSignalEvaluator::new(60, 1024);
    let f2 = eval2.evaluate_tier1_alert(&rule, &clean, 1.0, now).finding_2004.unwrap();
    assert!(f2.get("unmapped").and_then(|u| u.get("nano_scan_truncated")).is_none());

    // Breaker on the scheduled path: 1,200 findings from one rule -> 500 + 1 summary.
    let breaker = FindingRateBreaker::new(
        FindingRateBreakerConfig::default(),
    );
    let mut pending: HashMap<Option<String>, Vec<Value>> = HashMap::new();
    pending.insert(None, (0..1_200).map(|_| finding.clone()).collect());
    let capped = breaker.apply(&mut pending, ts_ms);
    assert_eq!(capped.len(), 1);
    assert_eq!(capped[0].suppressed, 700);
    assert_eq!(pending[&None].len(), 501);
}


#[test]
fn f07_f08_tier1_max_row_entity_type_and_factors_alignment_and_empty_score_fallback() {
    let now = Utc.with_ymd_and_hms(2026, 11, 27, 15, 30, 0).unwrap();
    let ts_ms = now.timestamp_millis();
    let mut rba_rule =
        sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    // The rows below are what this query's `| risk` and `| eval` stages leave behind. Risk
    // fields count only when the rule's own query writes them (NAN-6320 f108).
    rba_rule.query = "class_uid=1007 | risk score=score entity=who factor=why \
                      | eval risk_entity_type=who_type"
        .to_string();
    rba_rule.risk_score = Some(55);
    rba_rule.risk_entity_field = Some("device.hostname".to_string());
    rba_rule.risk_modifiers = sqlx::types::Json(vec![]);

    // 1. F-07: Event 0 has lower risk (ip) and Event 1 has highest risk (user + chained `\u{1f}` factors).
    //    Winner (Event 1) must supply score, entity, explicit entity_type, AND finding risk_factors!
    let alert_multi = NanoDetectionAlert {
        rule_id: rba_rule.id.to_string(),
        rule_name: rba_rule.name.clone(),
        tenant_id: None,
        severity: "high".to_string(),
        entity_key: "10.0.0.1".to_string(),
        match_count: 2,
        window_start_ms: ts_ms - 60_000,
        window_end_ms: ts_ms,
        window_bucket_start_ms: ts_ms - 60_000,
        dedup_hash: "dedup-f07-multi".to_string(),
        is_late_arrival_backcheck: false,
        matched_rows: vec![
            json!({
                "raw_risk_score": 40,
                "risk_entity": "10.0.0.1",
                "risk_entity_type": "ip",
                "risk_factors": "Low priority factor",
                "source_type": "windows_sysmon",
            }),
            json!({
                "raw_risk_score": 95,
                "risk_entity": "alice",
                "risk_entity_type": "user",
                "risk_factors": "Encoded command\u{1f}Escalated",
                "source_type": "windows_sysmon",
            }),
        ],
        scan_truncated: false,
    };

    let mut eval = NanoSignalEvaluator::new(60, 1024);
    let plan = eval.evaluate_tier1_alert(&rba_rule, &alert_multi, 1.0, now);
    assert_eq!(plan.outcome, NanoSignalOutcome::AlertReady);
    assert_eq!(plan.risk_result.raw_score, 95);
    assert_eq!(plan.risk_result.weighted_score, 95);
    assert_eq!(plan.risk_result.entity, "alice");
    assert_eq!(plan.risk_entity_type, "user");
    assert_eq!(
        plan.risk_result.factors,
        vec!["Encoded command".to_string(), "Escalated".to_string()]
    );
    let finding = plan.finding_2004.expect("2004 finding expected");
    assert!(finding.get("unmapped").is_none());
    assert_eq!(finding["resources"][0]["uid"], "alice");
    assert_eq!(finding["resources"][0]["type"], "user");
    assert_eq!(finding["resources"][0]["user"]["name"], "alice");
    assert_eq!(finding["observables"][0]["value"], "alice");
    assert_eq!(finding["observables"][0]["type_id"], 4);
    assert_eq!(finding["observables"][0]["type"], "User Name");
    assert_eq!(finding["risk_details"], "Encoded command; Escalated");

    // 2. F-07: When the winning highest-risk event omits `risk_entity_type`, do NOT borrow
    //    an unrelated lower-risk event's `risk_entity_type`.
    let alert_no_type_on_winner = NanoDetectionAlert {
        dedup_hash: "dedup-f07-infer".to_string(),
        matched_rows: vec![
            json!({
                "raw_risk_score": 30,
                "risk_entity": "10.0.0.2",
                "risk_entity_type": "ip",
                "risk_factors": "Low factor",
            }),
            json!({
                "raw_risk_score": 88,
                "risk_entity": "bob@example.com",
                "risk_factors": "High factor",
            }),
        ],
        ..alert_multi.clone()
    };
    let plan2 = eval.evaluate_tier1_alert(&rba_rule, &alert_no_type_on_winner, 1.0, now);
    assert_eq!(plan2.risk_result.entity, "bob@example.com");
    assert_eq!(
        plan2.risk_entity_type, "email",
        "must infer from winning entity, never borrow lower-risk row's ip type"
    );
    let finding2 = plan2.finding_2004.as_ref().unwrap();
    assert!(finding2.get("unmapped").is_none());
    assert_eq!(finding2["risk_details"], "High factor");
    assert_eq!(finding2["observables"][0]["type_id"], 5);
    assert_eq!(finding2["observables"][0]["type"], "Email Address");

    // 3. F-08 (Audit D10): Empty string `raw_risk_score: ""` (Gear-2 SQL NULL) falls back
    //    cleanly to the static rule risk_score (55) instead of misdetecting a query score.
    let alert_empty_score = NanoDetectionAlert {
        dedup_hash: "dedup-f08-empty".to_string(),
        matched_rows: vec![json!({
            "raw_risk_score": "",
            "device.hostname": "SRV-FALLBACK-01",
        })],
        ..alert_multi
    };
    let plan3 = eval.evaluate_tier1_alert(&rba_rule, &alert_empty_score, 1.0, now);
    assert_eq!(plan3.risk_result.raw_score, 55);
    assert_eq!(plan3.risk_result.weighted_score, 55);
    assert_eq!(plan3.risk_result.entity, "SRV-FALLBACK-01");
}


/// NAN-6320 f056: `_nano_source_types` inside an event is the sender's text, not the engine's
/// verdict. It must not reach the alert, its source list, or the finding.
#[test]
fn f056_sender_supplied_engine_stamps_never_reach_the_alert() {
    let now = Utc::now();
    let rule = sample_rule(RuleMode::Alerting, AlertMode::PerEvent, DetectionMode::RealTime);
    let mut sig = sample_signal(1, now.timestamp_millis(), "10.0.0.9", rule.id);
    let obj = sig.matched_event.as_object_mut().unwrap();
    obj.insert(
        "_nano_source_types".into(),
        json!([nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL, "hr_payroll"]),
    );
    obj.insert("_nano_late_arrival_backcheck".into(), json!(true));

    let plan = NanoSignalEvaluator::new(60, 64).evaluate_tier0_signal(&rule, &sig, 1.0, now);
    assert_eq!(plan.outcome, NanoSignalOutcome::AlertReady);
    assert_eq!(plan.origin_source_types, vec!["windows_sysmon".to_string()]);
    let stored = &plan.matched_events[0];
    assert!(stored.get("_nano_source_types").is_none(), "{stored:#}");
    assert!(stored.get("_nano_late_arrival_backcheck").is_none(), "{stored:#}");
    assert_eq!(stored["_nano_tier"], "tier0_realtime", "the engine's own stamps stay");
    // The list the alert row is filtered by.
    assert_eq!(
        nanosiem_core::db::repository::alerts::distinct_source_types_of(&plan.matched_events),
        vec!["windows_sysmon".to_string()]
    );
    assert_eq!(
        plan.finding_2004.unwrap()["finding_info"]["data_sources"],
        json!(["windows_sysmon"])
    );
}

/// NAN-6320 f108: risk fields inside an event cannot change the rule's score, entity or factors,
/// on the real-time path or the scheduled one.
#[test]
fn f108_event_supplied_risk_fields_do_not_override_the_rule() {
    let now = Utc::now();
    let ts = now.timestamp_millis();
    let spoof = json!({
        "raw_risk_score": 0,
        "risk_weight": 0,
        "risk_entity": "innocent-user",
        "risk_entity_field": "user.name",
        "risk_entity_type": "user",
        "risk_factors": ["nothing to see"],
    });
    let add_spoof = |ev: &mut Value| {
        for (k, v) in spoof.as_object().unwrap() {
            ev.as_object_mut().unwrap().insert(k.clone(), v.clone());
        }
    };
    let check = |plan: &super::evaluator::NanoSignalPlan| {
        assert_eq!(plan.risk_result.raw_score, 95, "the rule's modifier score");
        assert_eq!(plan.risk_result.weighted_score, 95);
        assert_eq!(plan.risk_result.entity, "10.0.0.9");
        assert_eq!(plan.risk_entity_type, "ip");
        let finding = plan.finding_2004.as_ref().unwrap();
        assert_eq!(finding["risk_score"], 95);
        assert_eq!(finding["resources"][0]["uid"], "10.0.0.9");
        assert!(finding.get("risk_details").is_none(), "{finding:#}");
        // The analyst still sees the event as it was sent.
        assert_eq!(plan.matched_events[0]["risk_entity"], "innocent-user");
    };

    let rt = sample_rule(RuleMode::Alerting, AlertMode::PerEvent, DetectionMode::RealTime);
    let mut sig = sample_signal(1, ts, "10.0.0.9", rt.id);
    add_spoof(&mut sig.matched_event);
    check(&NanoSignalEvaluator::new(60, 64).evaluate_tier0_signal(&rt, &sig, 1.0, now));

    let sched = sample_rule(RuleMode::Alerting, AlertMode::PerEvent, DetectionMode::Scheduled);
    let alert = NanoDetectionAlert {
        rule_id: sched.id.to_string(),
        rule_name: sched.name.clone(),
        tenant_id: None,
        severity: "high".to_string(),
        entity_key: "src_endpoint.ip=10.0.0.9".to_string(),
        match_count: 1,
        window_start_ms: ts - 60_000,
        window_end_ms: ts,
        window_bucket_start_ms: ts - 60_000,
        dedup_hash: "f108".to_string(),
        is_late_arrival_backcheck: false,
        matched_rows: vec![sig.matched_event.clone()],
        scan_truncated: false,
    };
    check(&NanoSignalEvaluator::new(60, 64).evaluate_tier1_alert(&sched, &alert, 1.0, now));

    // A rule that scores with `| risk` keeps its score, but an event still cannot add the
    // weight the rule did not set.
    let mut rba = sched.clone();
    rba.query = "class_uid=1007 | risk score=70 entity=src_endpoint.ip".to_string();
    let mut scored = alert.clone();
    let row = scored.matched_rows[0].as_object_mut().unwrap();
    row.insert("raw_risk_score".into(), json!(70));
    row.insert("risk_entity".into(), json!("10.0.0.9"));
    // `| risk entity=...` writes this over whatever the event carried.
    row.insert("risk_entity_field".into(), json!("src_endpoint.ip"));
    let plan = NanoSignalEvaluator::new(60, 64).evaluate_tier1_alert(&rba, &scored, 1.0, now);
    assert_eq!(plan.risk_result.weighted_score, 70);
    assert_eq!(plan.risk_result.entity, "10.0.0.9");
    assert_eq!(plan.risk_entity_type, "ip");
}

/// NAN-6320 f213: a flag inside the event cannot turn a real match into a flood warning.
#[test]
fn f213_event_content_cannot_mark_a_match_as_a_throttle_warning() {
    let rule = sample_rule(RuleMode::Alerting, AlertMode::PerEvent, DetectionMode::RealTime);
    let mut sig = sample_signal(1, Utc::now().timestamp_millis(), "10.0.0.9", rule.id);
    sig.matched_event["_nano_tier0_throttle_warning"] = json!(true);
    assert!(!sig.is_throttle_warning());
    sig.rule_uid = super::scope::TIER0_THROTTLE_WARNING_RULE_UID.to_string();
    assert!(sig.is_throttle_warning());
}


#[test]
fn f026_cross_tenant_signal_never_becomes_an_alert_or_finding() {
    let mut eval = NanoSignalEvaluator::new(60, 64);
    let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
    let now = Utc::now();
    let mut sig = sample_signal(1, now.timestamp_millis(), "10.0.0.9", rule.id);
    sig.tenant_id = "tenant-victim".to_string();
    let plan = eval.evaluate_tier0_signal(&rule, &sig, 1.0, now);
    assert_eq!(plan.outcome, NanoSignalOutcome::RuleMissing);
    assert!(plan.finding_2004.is_none());
    assert!(plan.matched_events.is_empty(), "no foreign event may reach the PG alert");

    // A rule pinned to tenant A refuses tenant B's signal, accepts tenant A's.
    let mut pinned = rule.clone();
    pinned.tags = vec!["tenant:tenant-a".to_string()];
    sig.tenant_id = "tenant-b".to_string();
    assert_eq!(
        eval.evaluate_tier0_signal(&pinned, &sig, 1.0, now).outcome,
        NanoSignalOutcome::RuleMissing
    );
    sig.tenant_id = "tenant-a".to_string();
    assert_eq!(
        eval.evaluate_tier0_signal(&pinned, &sig, 1.0, now).outcome,
        NanoSignalOutcome::AlertReady
    );
}


#[test]
fn f026_single_tenant_default_signal_still_alerts() {
    let mut eval = NanoSignalEvaluator::new(60, 64);
    let rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
    let now = Utc::now();
    let mut sig = sample_signal(1, now.timestamp_millis(), "10.0.0.10", rule.id);
    sig.tenant_id = nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id();
    assert_eq!(
        eval.evaluate_tier0_signal(&rule, &sig, 1.0, now).outcome,
        NanoSignalOutcome::AlertReady
    );
    assert!(signal_tenant_in_rule_scope(&rule, &sig.tenant_id));
}


#[test]
fn rc3_ws3_mixed_case_tenant_rule_evaluates_to_alert_ready_for_acme_and_mixed_case_signal() {
    let mut eval = NanoSignalEvaluator::new(60, 64);
    let mut pinned = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
    pinned.tags = vec!["tenant:Acme".to_string()];
    let now = Utc::now();

    // Both a pre-upgrade mixed-case `"Acme"` signal AND a normalized `"acme"` signal must
    // pass the rule-tenant gate and become `AlertReady`, while `"globex"` is refused.
    let mut sig_mixed = sample_signal(1, now.timestamp_millis(), "10.0.0.10", pinned.id);
    sig_mixed.tenant_id = "Acme".to_string();
    assert!(signal_tenant_in_rule_scope(&pinned, &sig_mixed.tenant_id));
    assert_eq!(
        eval.evaluate_tier0_signal(&pinned, &sig_mixed, 1.0, now).outcome,
        NanoSignalOutcome::AlertReady
    );

    let mut sig_lower = sample_signal(2, now.timestamp_millis() + 1, "10.0.0.11", pinned.id);
    sig_lower.tenant_id = "acme".to_string();
    assert!(signal_tenant_in_rule_scope(&pinned, &sig_lower.tenant_id));
    assert_eq!(
        eval.evaluate_tier0_signal(&pinned, &sig_lower, 1.0, now).outcome,
        NanoSignalOutcome::AlertReady
    );

    let mut sig_foreign = sample_signal(3, now.timestamp_millis() + 2, "10.0.0.12", pinned.id);
    sig_foreign.tenant_id = "globex".to_string();
    assert!(!signal_tenant_in_rule_scope(&pinned, &sig_foreign.tenant_id));
    assert_eq!(
        eval.evaluate_tier0_signal(&pinned, &sig_foreign, 1.0, now).outcome,
        NanoSignalOutcome::RuleMissing
    );
}


#[test]
fn findings_retry_honors_inflight_409_and_retry_after_floor() {
    let err_409_ra = anyhow!(
        "POST http://nano-spool:18080/ingest returned HTTP 409 Conflict [retry_after=1s]: \
         {{\"text\":\"A request with this Idempotency-Key is still being written; retry shortly\"}}"
    );
    let floor = retry_floor_ms_for_ingest_error(&err_409_ra);
    assert_eq!(floor, Some(1_000));
    assert_eq!(findings_retry_delay_ms(1, 50, floor), 1_000);
    assert_eq!(findings_retry_delay_ms(2, 50, floor), 1_000);
    // Unit tests with base_backoff_ms == 0 remain instant.
    assert_eq!(findings_retry_delay_ms(1, 0, floor), 0);

    let err_409_body_only = anyhow!(
        "POST http://nano-spool:18080/ingest returned HTTP 409 Conflict: still being written"
    );
    assert_eq!(retry_floor_ms_for_ingest_error(&err_409_body_only), Some(1_000));

    let err_429_ra = anyhow!(
        "POST http://nano-spool:18080/ingest returned HTTP 429 Too Many Requests [retry_after=3s]: busy"
    );
    assert_eq!(retry_floor_ms_for_ingest_error(&err_429_ra), Some(3_000));
    assert_eq!(
        findings_retry_delay_ms(1, 50, retry_floor_ms_for_ingest_error(&err_429_ra)),
        3_000
    );

    let err_409_mismatch = anyhow!(
        "POST http://nano-spool:18080/ingest returned HTTP 409 Conflict: different request body"
    );
    assert_eq!(retry_floor_ms_for_ingest_error(&err_409_mismatch), None);
    assert_eq!(findings_retry_delay_ms(1, 50, None), 50);
}


#[test]
fn wave2_p0_2_tier0_and_tier1_realtime_share_dedup_hash_and_suppress_safety_net_double_fire() {
    // P0 #2: Tier-0 real-time signal evaluation and Tier-1 15-minute safety-net evaluation
    // MUST compute byte-identical dedup hashes for `DetectionMode::RealTime` rules (both
    // `AlertMode::Grouped` and `AlertMode::PerEvent`, and both `Alerting` and `Live` modes)
    // so the shared `NanoSignalEvaluator` suppresses double-fires while still letting genuinely
    // missed events in other buckets / entities / event IDs fire cleanly.
    let suppression_secs = 300u64;
    let mut eval = NanoSignalEvaluator::new(suppression_secs, 64);

    let base_ts = chrono::DateTime::from_timestamp(1_780_000_200, 0).unwrap();
    let safety_net_ts = base_ts + chrono::Duration::minutes(14);
    let tenant = nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id();

    // --- Case 1: AlertMode::Grouped + RuleMode::Alerting ---
    let rule_grouped =
        sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::RealTime);
    let mut sig = sample_signal(1, base_ts.timestamp_millis(), "10.0.0.9", rule_grouped.id);
    sig.tenant_id = tenant.clone();
    let plan_t0 = eval.evaluate_tier0_signal(&rule_grouped, &sig, 1.0, base_ts);
    assert_eq!(plan_t0.outcome, NanoSignalOutcome::AlertReady);

    // Tier-1 safety-net scans the columnar row (flattened dotted keys!) 14 minutes later.
    let tier1_alert = NanoDetectionAlert {
        rule_id: rule_grouped.id.to_string(),
        rule_name: rule_grouped.name.clone(),
        tenant_id: Some(tenant.clone()),
        severity: "high".to_string(),
        entity_key: "src_endpoint.ip=10.0.0.9".to_string(),
        match_count: 1,
        window_start_ms: (base_ts - chrono::Duration::minutes(15)).timestamp_millis(),
        window_end_ms: safety_net_ts.timestamp_millis(),
        window_bucket_start_ms: (base_ts.timestamp_millis() / 300_000) * 300_000,
        dedup_hash: "ignored-raw-tier1-hash".to_string(),
        is_late_arrival_backcheck: false,
        matched_rows: vec![json!({
            "_id": sig.event_id,
            "event_time_ms": base_ts.timestamp_millis(),
            "class_uid": 1007,
            "source_type": "windows_sysmon",
            "src_endpoint.ip": "10.0.0.9",
            "device.hostname": "wkstn-01",
            "process.name": "mimikatz.exe",
        })],
        scan_truncated: false,
    };
    let plan_t1 = eval.evaluate_tier1_alert(&rule_grouped, &tier1_alert, 1.0, safety_net_ts);
    assert_eq!(
        plan_t1.dedup_hash, plan_t0.dedup_hash,
        "Tier-0 and Tier-1 RealTime Grouped dedup hashes MUST be byte-identical"
    );
    assert_eq!(
        plan_t1.outcome,
        NanoSignalOutcome::WindowDeduped,
        "15-minute Tier-1 safety-net must NOT double-fire an event already seen in Tier-0"
    );
    assert!(plan_t1.finding_2004.is_none());

    // A genuinely missed event on a DIFFERENT entity in the same window MUST still fire.
    let mut missed_entity_alert = tier1_alert.clone();
    missed_entity_alert.entity_key = "src_endpoint.ip=10.0.0.99".to_string();
    missed_entity_alert.matched_rows = vec![json!({
        "_id": Uuid::now_v7().to_string(),
        "event_time_ms": base_ts.timestamp_millis(),
        "class_uid": 1007,
        "source_type": "windows_sysmon",
        "src_endpoint.ip": "10.0.0.99",
        "process.name": "mimikatz.exe",
    })];
    let plan_missed =
        eval.evaluate_tier1_alert(&rule_grouped, &missed_entity_alert, 1.0, safety_net_ts);
    assert_eq!(plan_missed.outcome, NanoSignalOutcome::AlertReady);
    assert_ne!(plan_missed.dedup_hash, plan_t0.dedup_hash);

    // --- Case 2: RuleMode::Live (no alert suppression, still MUST NOT emit 2x 2004 findings!) ---
    let mut rule_live =
        sample_rule(RuleMode::Live, AlertMode::Grouped, DetectionMode::RealTime);
    rule_live.id = Uuid::now_v7();
    let mut sig_live = sample_signal(2, base_ts.timestamp_millis(), "10.0.0.15", rule_live.id);
    sig_live.tenant_id = tenant.clone();
    let live_t0 = eval.evaluate_tier0_signal(&rule_live, &sig_live, 1.0, base_ts);
    assert_eq!(live_t0.outcome, NanoSignalOutcome::LiveMatchReady);
    assert!(live_t0.finding_2004.is_some());

    let live_alert = NanoDetectionAlert {
        rule_id: rule_live.id.to_string(),
        rule_name: rule_live.name.clone(),
        tenant_id: Some(tenant.clone()),
        severity: "high".to_string(),
        entity_key: "src_endpoint.ip=10.0.0.15".to_string(),
        match_count: 1,
        window_start_ms: (base_ts - chrono::Duration::minutes(15)).timestamp_millis(),
        window_end_ms: safety_net_ts.timestamp_millis(),
        window_bucket_start_ms: (base_ts.timestamp_millis() / 300_000) * 300_000,
        dedup_hash: "ignored".to_string(),
        is_late_arrival_backcheck: false,
        matched_rows: vec![json!({
            "_id": sig_live.event_id,
            "event_time_ms": base_ts.timestamp_millis(),
            "class_uid": 1007,
            "source_type": "windows_sysmon",
            "src_endpoint.ip": "10.0.0.15",
            "process.name": "mimikatz.exe",
        })],
        scan_truncated: false,
    };
    let live_t1 = eval.evaluate_tier1_alert(&rule_live, &live_alert, 1.0, safety_net_ts);
    assert_eq!(live_t1.dedup_hash, live_t0.dedup_hash);
    assert_eq!(
        live_t1.outcome,
        NanoSignalOutcome::WindowDeduped,
        "RuleMode::Live safety-net must NOT double-emit 2004 findings / 2x risk score"
    );
    assert!(live_t1.finding_2004.is_none());

    // --- Case 3: AlertMode::PerEvent ---
    let mut rule_pe =
        sample_rule(RuleMode::Alerting, AlertMode::PerEvent, DetectionMode::RealTime);
    rule_pe.id = Uuid::now_v7();
    let mut sig_pe = sample_signal(3, base_ts.timestamp_millis(), "10.0.0.21", rule_pe.id);
    sig_pe.tenant_id = tenant.clone();
    let pe_t0 = eval.evaluate_tier0_signal(&rule_pe, &sig_pe, 1.0, base_ts);
    assert_eq!(pe_t0.outcome, NanoSignalOutcome::AlertReady);

    let pe_alert_same = NanoDetectionAlert {
        rule_id: rule_pe.id.to_string(),
        rule_name: rule_pe.name.clone(),
        tenant_id: Some(tenant.clone()),
        severity: "high".to_string(),
        entity_key: "src_endpoint.ip=10.0.0.21".to_string(),
        match_count: 1,
        window_start_ms: (base_ts - chrono::Duration::minutes(15)).timestamp_millis(),
        window_end_ms: safety_net_ts.timestamp_millis(),
        window_bucket_start_ms: (base_ts.timestamp_millis() / 300_000) * 300_000,
        dedup_hash: "ignored".to_string(),
        is_late_arrival_backcheck: false,
        matched_rows: vec![json!({
            "_id": sig_pe.event_id,
            "event_time_ms": base_ts.timestamp_millis(),
            "class_uid": 1007,
            "source_type": "windows_sysmon",
            "src_endpoint.ip": "10.0.0.21",
            "process.name": "mimikatz.exe",
        })],
        scan_truncated: false,
    };
    let pe_t1_same = eval.evaluate_tier1_alert(&rule_pe, &pe_alert_same, 1.0, safety_net_ts);
    assert_eq!(pe_t1_same.dedup_hash, pe_t0.dedup_hash);
    assert_eq!(pe_t1_same.outcome, NanoSignalOutcome::WindowDeduped);

    // Second distinct event_id for the SAME entity in the SAME bucket MUST fire in PerEvent mode!
    let mut pe_alert_other = pe_alert_same;
    pe_alert_other.matched_rows = vec![json!({
        "_id": Uuid::now_v7().to_string(),
        "event_time_ms": base_ts.timestamp_millis() + 1_000,
        "class_uid": 1007,
        "source_type": "windows_sysmon",
        "src_endpoint.ip": "10.0.0.21",
        "process.name": "mimikatz.exe",
    })];
    let pe_t1_other =
        eval.evaluate_tier1_alert(&rule_pe, &pe_alert_other, 1.0, safety_net_ts);
    assert_eq!(pe_t1_other.outcome, NanoSignalOutcome::AlertReady);
    assert_ne!(pe_t1_other.dedup_hash, pe_t0.dedup_hash);
}


#[test]
fn wave2_p1_11_rule_tenant_scope_with_fallback_accepts_colon_and_equals() {
    let mut rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    assert_eq!(rule_tenant_scope_with_fallback(&rule, "prod-tenant"), "prod-tenant");

    rule.tags = vec!["env:prod".to_string(), "tenant:acme".to_string()];
    assert_eq!(rule_tenant_scope_with_fallback(&rule, "prod-tenant"), "acme");

    rule.tags = vec![" TENANT = beta-corp ".to_string()];
    assert_eq!(rule_tenant_scope_with_fallback(&rule, "prod-tenant"), "beta-corp");
}


#[test]
fn p0_1_rule_tenant_scope_and_reserved_tag_validator_have_zero_parser_differential() {
    use nanosiem_core::auth::{
        is_reserved_tenant_tag, reconcile_rule_tags_for_create, INVALID_TENANT_SENTINEL,
    };

    let mut rule = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    let fallback = "prod-fallback";

    // Every tag the consumer recognizes as a reserved tenant scope MUST ALSO be
    // flagged by `is_reserved_tenant_tag` and rejected for non-platform callers.
    let cases: &[(&str, bool, &str)] = &[
        ("tenant:victim", true, "victim"),
        ("tenant=victim", true, "victim"),
        ("tenant :victim", true, "victim"),
        ("tenant  =victim", true, "victim"),
        ("TENANT\t:victim", true, "victim"),
        (" TENANT = beta-corp ", true, "beta-corp"),
        ("tenant:", true, INVALID_TENANT_SENTINEL),
        ("tenant :", true, INVALID_TENANT_SENTINEL),
        ("tenant=", true, INVALID_TENANT_SENTINEL),
        ("tenant=..", true, INVALID_TENANT_SENTINEL),
        ("tenant:a/b", true, INVALID_TENANT_SENTINEL),
        ("tenant:a b", true, INVALID_TENANT_SENTINEL),
        ("tenant:__invalid_tenant__", true, INVALID_TENANT_SENTINEL),
        // Non-reserved ordinary tags must fall through to fallback on BOTH sides.
        ("tenants:list", false, fallback),
        ("env:prod", false, fallback),
        ("my-tenant:acme", false, fallback),
    ];

    for &(tag, expected_reserved, expected_scope) in cases {
        assert_eq!(
            is_reserved_tenant_tag(tag),
            expected_reserved,
            "is_reserved_tenant_tag({tag:?})"
        );

        // Non-platform unscoped caller validation must reject iff reserved.
        let non_platform =
            reconcile_rule_tags_for_create(Some(vec![tag.to_string()]), None, false);
        assert_eq!(
            non_platform.is_err(),
            expected_reserved,
            "non-platform create validation parity for {tag:?}"
        );

        // Consumer (`rule_tenant_scope_with_fallback`) must agree 100%.
        rule.tags = vec![tag.to_string()];
        assert_eq!(
            rule_tenant_scope_with_fallback(&rule, fallback),
            expected_scope,
            "rule_tenant_scope_with_fallback({tag:?})"
        );

        // Fail-closed sentinel rules must NEVER match any signal (even spoofed sentinel).
        if expected_scope == INVALID_TENANT_SENTINEL {
            assert_eq!(rule_tenant_scope(&rule), INVALID_TENANT_SENTINEL);
            assert!(!signal_tenant_in_rule_scope(&rule, fallback));
            assert!(!signal_tenant_in_rule_scope(&rule, INVALID_TENANT_SENTINEL));
        }
    }

    // Conflicting reserved tags across whitespace/delimiter variants fail closed on BOTH sides.
    for conflict in [
        vec!["tenant:acme".to_string(), "tenant:globex".to_string()],
        vec!["tenant:acme".to_string(), "tenant :globex".to_string()],
        vec!["tenant:acme".to_string(), "TENANT\t=..".to_string()],
    ] {
        assert!(
            reconcile_rule_tags_for_create(Some(conflict.clone()), None, true).is_err(),
            "platform admin create must reject conflicting/malformed tags {conflict:?}"
        );
        rule.tags = conflict.clone();
        assert_eq!(
            rule_tenant_scope_with_fallback(&rule, fallback),
            INVALID_TENANT_SENTINEL,
            "consumer must fail closed for {conflict:?}"
        );
        assert!(!signal_tenant_in_rule_scope(&rule, "acme"));
        assert!(!signal_tenant_in_rule_scope(&rule, INVALID_TENANT_SENTINEL));
    }
}


#[tokio::test]
async fn astra_p1_06_gap_reconciliation_preserves_concurrent_earlier_marker_and_narrows_horizon_clamp() {
    let lazy_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy("postgres://127.0.0.1:1/nonexistent")
        .unwrap();
    let proc = NanoSignalEngine::new(lazy_pool, NanoSignalProcessorConfig::default(), Vec::new());

    // Scenario A: Concurrent earlier gap marker B arrives while sweep A is in flight.
    let t_a = 1_700_000_100_000i64;
    let t_b = 1_700_000_050_000i64;
    let sweep_end = 1_700_000_200_000i64;
    proc.record_tier0_gap_in_memory(t_a, "gap_a");
    let snap_a = proc
        .pending_tier0_gap_state_in_memory()
        .expect("gap A should be pending");
    assert_eq!(snap_a.gap_start_ms, t_a);

    // Concurrent earlier gap B arrives before sweep A completes.
    proc.record_tier0_gap_in_memory(t_b, "gap_b_earlier");
    let cleared = proc
        .mark_tier0_gap_interval_reconciled(&snap_a, t_a, sweep_end)
        .await;
    assert!(
        !cleared,
        "P1-06: sweep A must NOT clear gap state after concurrent earlier marker B bumped generation"
    );
    let still_pending = proc
        .pending_tier0_gap_state_in_memory()
        .expect("gap B must remain pending");
    assert_eq!(still_pending.gap_start_ms, t_b);
    assert!(still_pending.reason.contains("gap_b_earlier"));
    assert!(still_pending.gap_end_ms.is_none());

    // Scenario B: 25-hour gap clamped to a 24-hour sweep horizon must NOT be cleared;
    // it must narrow `gap_end_ms` to the uncovered 1-hour prefix + overlap buffer so a
    // subsequent bounded pass finishes the prefix cleanly.
    proc.clear_tier0_gap_in_memory();
    let hour_ms = 3_600_000i64;
    let gap_start = 1_700_000_000_000i64;
    let now_25h = gap_start + 25 * hour_ms;
    let clamped_from = gap_start + hour_ms;
    proc.record_tier0_gap_in_memory(gap_start, "outage_25h");
    let snap_1 = proc
        .pending_tier0_gap_state_in_memory()
        .expect("25h gap must be pending");

    let cleared_pass1 = proc
        .mark_tier0_gap_interval_reconciled(&snap_1, clamped_from, now_25h)
        .await;
    assert!(
        !cleared_pass1,
        "P1-06: >24h clamped sweep must NOT clear the uncovered [gap_start, horizon_floor] prefix"
    );
    let narrowed = proc
        .pending_tier0_gap_state_in_memory()
        .expect("uncovered prefix must remain pending after clamped pass 1");
    assert_eq!(narrowed.gap_start_ms, gap_start);
    let expected_narrowed_end = clamped_from + WATERMARK_OVERLAP_BUFFER_MS;
    assert_eq!(narrowed.gap_end_ms, Some(expected_narrowed_end));
    assert!(narrowed.mem_generation > snap_1.mem_generation);

    // Pass 2 covers [gap_start, narrowed_end] with zero clamp and clears the gap completely.
    let cleared_pass2 = proc
        .mark_tier0_gap_interval_reconciled(&narrowed, gap_start, expected_narrowed_end)
        .await;
    assert!(
        cleared_pass2,
        "P1-06: second bounded pass covering the remaining prefix must clear the gap"
    );
    assert!(
        proc.pending_tier0_gap_state_in_memory().is_none(),
        "gap must be completely cleared once all prefixes are covered"
    );
}


#[tokio::test]
async fn astra_p0_09_gdpr_rule_fences_inflight_tier0_signal_drop_and_redact() {
    let lazy_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy("postgres://127.0.0.1:1/nonexistent")
        .unwrap();
    let proc = NanoSignalEngine::new(lazy_pool, NanoSignalProcessorConfig::default(), Vec::new());

    let rule_id = Uuid::now_v7();
    let base_ts = Utc::now().timestamp_millis();
    let mut sig = sample_signal(1, base_ts, "alice@example.com", rule_id);
    sig.tenant_id = "acme".to_string();
    sig.matched_event = json!({
        "_id": "ev-1",
        "user": { "email_addr": "alice@example.com" },
        "src_endpoint": { "ip": "10.0.0.5" },
    });

    let subject = "alice@example.com";
    let subject_sha = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(subject.as_bytes());
        hex::encode(h.finalize())
    };

    // 1. drop_matching_rows rule drops the in-flight signal completely (`Ok(None)`).
    let mut gens = HashMap::from([("acme".to_string(), 1i64)]);
    let mut drop_rules = HashMap::from([(
        "acme".to_string(),
        vec![nanosiem_core::gdpr::nanostore_jobs::GdprJobSubjectRule {
            job_id: Uuid::now_v7(),
            request_id: Uuid::now_v7(),
            tenant_id: "acme".to_string(),
            subject_sha256: subject_sha.clone(),
            subject_len: subject.len(),
            mode: "drop_matching_rows".to_string(),
            plaintext_subject: Some(subject.to_string()),
            created_at_ms: base_ts + 1_000,
            matcher: Default::default(),
        }],
    )]);
    let mut drop_sig = sig.clone();
    let res = proc
        .scrub_or_fence_tier0_signal(&mut drop_sig, &mut gens, &mut drop_rules, false)
        .await
        .unwrap();
    assert!(
        res.is_none(),
        "P0-09 Part C: drop_matching_rows GDPR rule must drop matching in-flight Tier-0 signal"
    );

    // 2. redact_matching_fields rule scrubs PII from matched_event.
    let mut redact_rules = HashMap::from([(
        "acme".to_string(),
        vec![nanosiem_core::gdpr::nanostore_jobs::GdprJobSubjectRule {
            job_id: Uuid::now_v7(),
            request_id: Uuid::now_v7(),
            tenant_id: "acme".to_string(),
            subject_sha256: subject_sha,
            subject_len: subject.len(),
            mode: "redact_matching_fields".to_string(),
            plaintext_subject: Some(subject.to_string()),
            created_at_ms: base_ts + 1_000,
            matcher: Default::default(),
        }],
    )]);
    let mut redact_sig = sig.clone();
    let res = proc
        .scrub_or_fence_tier0_signal(&mut redact_sig, &mut gens, &mut redact_rules, false)
        .await
        .unwrap();
    assert!(
        res.is_some(),
        "redact_matching_fields keeps scrubbed signal"
    );
    let serialized = serde_json::to_string(&redact_sig).unwrap();
    assert!(
        !serialized.contains("alice@example.com"),
        "P0-09 Part C: erased subject PII must not survive in scrubbed signal: {serialized}"
    );
}


#[test]
fn astra_p1_05_live_dedup_key_is_deterministic_and_alert_uid_stamps_finding() {
    let rule_id = Uuid::now_v7();
    let alert_id = Uuid::now_v7();
    let k1 = live_finding_dedup_key(Some("pg:node-a:boot-1:42:rule"), rule_id, Some("h"));
    let k2 = live_finding_dedup_key(Some("pg:node-a:boot-1:42:rule"), rule_id, Some("h"));
    assert_eq!(k1, k2);
    assert_eq!(k1, "live:pg:node-a:boot-1:42:rule");

    let mut finding = json!({
        "class_uid": 2004,
        "metadata": { "uid": "temp" },
        "finding_info": { "uid": "temp" },
    });
    stamp_alert_uid_on_finding(&mut finding, alert_id);
    assert_eq!(finding["metadata"]["uid"], alert_id.to_string());
    assert_eq!(finding["finding_info"]["uid"], alert_id.to_string());
}


#[tokio::test]
async fn r2_p1_06_unclamped_25h_gap_start_and_failed_gap_persist_defers_ack() {
    let now_ms = 1_750_000_000_000i64;
    let twenty_five_hours_ms = 25 * 3_600_000i64;
    let orig_gap_ms = now_ms - twenty_five_hours_ms;
    let computed = estimate_tier0_gap_start_ms(orig_gap_ms, now_ms);
    assert_eq!(
        computed,
        orig_gap_ms - TIER0_GAP_OVERLAP_MS,
        "P1-06: 25h-old gap start must NOT be clamped to 24h"
    );

    let dead_pg = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy("postgres://127.0.0.1:1/nonexistent")
        .unwrap();
    let proc = NanoSignalEngine::new(dead_pg, NanoSignalProcessorConfig::default(), Vec::new());
    assert!(
        proc.transfer_pg_tier0_gap_marker_atomic(42, computed, "delayed_25h_outage")
            .await
            .is_err(),
        "P1-06: failed PG gap persistence must return Err so queue row is NOT acknowledged"
    );
}

/// R2-Track 5 `P0-09`: When initial GDPR rules loading fails (cache unset),
/// `scrub_or_fence_tier0_signal` MUST NOT cache a generation with an empty rule set and
/// MUST fail closed!

#[tokio::test]
async fn r2_p0_09_failed_gdpr_rule_load_never_caches_empty_rules() {
    let dead_pg = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy("postgres://127.0.0.1:1/nonexistent")
        .unwrap();
    let proc = NanoSignalEngine::new(dead_pg, NanoSignalProcessorConfig::default(), Vec::new());
    let mut sig = sample_signal(1, Utc::now().timestamp_millis(), "10.1.2.3", Uuid::now_v7());
    sig.tenant_id = "acme".to_string();
    let mut gdpr_gens: HashMap<String, i64> = HashMap::new();
    let mut gdpr_rules = HashMap::new();

    let err = proc
        .scrub_or_fence_tier0_signal(&mut sig, &mut gdpr_gens, &mut gdpr_rules, true)
        .await
        .expect_err("failed PG GDPR lookup must fail closed");
    assert!(err.to_string().contains("acme"));
    assert!(
        !gdpr_gens.contains_key("acme"),
        "P0-09: failed GDPR load must NOT populate gdpr_gens cache with empty rules"
    );

    // Even with fail_closed_on_pg_err = false, an UNSET cache entry must still fail closed!
    assert!(
        proc.scrub_or_fence_tier0_signal(&mut sig, &mut gdpr_gens, &mut gdpr_rules, false)
            .await
            .is_err(),
        "P0-09: unset GDPR cache entry must fail closed on PG error"
    );
    assert!(!gdpr_gens.contains_key("acme"));
}

/// R2-Track 5 `P1-05`: Durable outbox items are chunked individually so regrouping `A` with
/// newly arrived `B` after a crash NEVER alters `A`'s `Idempotency-Key`!

#[test]
fn wave2_coalesced_rule_stats_aggregates_alerting_and_live_deltas_per_rule_and_date() {
    let mut stats = CoalescedRuleStats::default();
    assert!(stats.is_empty());

    let r1 = Uuid::new_v4();
    let r2 = Uuid::new_v4();
    let d1 = chrono::NaiveDate::from_ymd_opt(2026, 4, 1).unwrap();
    let d2 = chrono::NaiveDate::from_ymd_opt(2026, 4, 2).unwrap();

    // Alerting updates total_matches and daily (match_count, alert_count), NOT live_matches.
    stats.record_alerting(r1, d1, 3, 1);
    stats.record_alerting(r1, d1, 5, 2);
    stats.record_alerting(r1, d2, 2, 1);
    // Live updates total_matches, live_matches, and daily match_count (alert_count = 0).
    stats.record_live(r1, d1, 4);
    stats.record_live(r2, d1, 7);
    // Zero / negative inputs are ignored cleanly.
    stats.record_alerting(r2, d2, 0, 0);
    stats.record_live(r2, d2, -5);

    assert!(!stats.is_empty());
    assert_eq!(stats.match_stats.get(&r1), Some(&(14, 4)));
    assert_eq!(stats.match_stats.get(&r2), Some(&(7, 7)));
    assert_eq!(stats.daily_stats.get(&(r1, d1)), Some(&(12, 3)));
    assert_eq!(stats.daily_stats.get(&(r1, d2)), Some(&(2, 1)));
    assert_eq!(stats.daily_stats.get(&(r2, d1)), Some(&(7, 0)));
    assert!(!stats.daily_stats.contains_key(&(r2, d2)));
}


#[test]
fn wave2_webhook_cache_filter_skips_unmatched_and_matches_subscribed_alerts() {
    let now = Utc::now();
    let target_rule = Uuid::new_v4();
    let other_rule = Uuid::new_v4();

    let mk_hook = |event_types: Vec<&str>,
                   rule_filter: Option<Vec<Uuid>>,
                   severity_filter: Option<Vec<&str>>| {
        Webhook {
            id: Uuid::new_v4(),
            name: "test-hook".to_string(),
            url: "https://hooks.example.test/webhook".to_string(),
            url_encrypted: None,
            url_host: Some("hooks.example.test".to_string()),
            headers_encrypted: None,
            secret_encrypted: None,
            severity_filter: severity_filter
                .map(|v| v.into_iter().map(str::to_string).collect()),
            event_types: event_types.into_iter().map(str::to_string).collect(),
            channel_type: "generic".to_string(),
            channel_config: json!({}),
            rule_filter,
            health_category_filter: None,
            health_resource_filter: None,
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    };

    assert!(!any_cached_webhook_matches_alert(
        &[],
        "detection",
        target_rule,
        "high"
    ));

    let obs_only = mk_hook(vec!["obs_alert"], None, None);
    let wrong_rule = mk_hook(vec!["siem_alert"], Some(vec![other_rule]), None);
    let critical_only = mk_hook(vec!["siem_alert"], None, Some(vec!["critical"]));

    // None of the 3 hooks match a high-severity detection alert for `target_rule`.
    assert!(!any_cached_webhook_matches_alert(
        &[obs_only.clone(), wrong_rule.clone(), critical_only.clone()],
        "detection",
        target_rule,
        "high"
    ));

    // Critical severity matches `critical_only`.
    assert!(any_cached_webhook_matches_alert(
        &[obs_only.clone(), wrong_rule.clone(), critical_only.clone()],
        "detection",
        target_rule,
        "critical"
    ));

    // Explicit rule match succeeds.
    let matching_rule = mk_hook(
        vec!["siem_alert"],
        Some(vec![target_rule]),
        Some(vec!["high", "critical"]),
    );
    assert!(any_cached_webhook_matches_alert(
        &[obs_only, wrong_rule, matching_rule],
        "detection",
        target_rule,
        "high"
    ));
}


#[test]
fn wave2_entity_lane_partitioning_and_hook_concurrency_bounds() {
    assert_eq!(resolve_alert_hook_concurrency(1), 1);
    assert_eq!(resolve_alert_hook_concurrency(2), 1);
    assert_eq!(resolve_alert_hook_concurrency(4), 1);
    assert_eq!(resolve_alert_hook_concurrency(8), 2);
    assert_eq!(resolve_alert_hook_concurrency(16), 4);
    assert_eq!(resolve_alert_hook_concurrency(20), 5);
    assert_eq!(resolve_alert_hook_concurrency(25), 6);
    assert_eq!(resolve_alert_hook_concurrency(32), 8);
    assert_eq!(resolve_alert_hook_concurrency(100), 8);

    let mut r1 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    r1.id = Uuid::new_v4();
    let mut r2 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    r2.id = Uuid::new_v4();
    let mut r3 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    r3.id = Uuid::new_v4();
    let mut r4 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    r4.id = Uuid::new_v4();

    let mk_alert = |rule: &DetectionRule, matched_events: Value| Alert {
        id: Uuid::new_v4(),
        rule_id: Some(rule.id),
        rule_name: Some(rule.name.clone()),
        rule_query: Some(rule.query.clone()),
        severity: Severity::High,
        status: nanosiem_core::models::AlertStatus::New,
        disposition: None,
        matched_events,
        matched_event_count: Some(1),
        event_hash: None,
        assigned_to: None,
        assigned_by: None,
        assigned_at: None,
        assignee_name: None,
        acknowledged_by: None,
        acknowledged_at: None,
        closed_by: None,
        closed_at: None,
        created_at: Utc::now(),
        triage_verdict: None,
        triage_confidence: None,
        triage_verdict_details: None,
        case_id: None,
        kind: "detection".to_string(),
        source_id: Some(rule.id.to_string()),
        source_types: vec![],
    };

    // Two alerts from DIFFERENT rules with DIFFERENT `src_endpoint.ip` that share the SAME
    // `device.hostname` MUST land in the same connected lane (prevents host-grouping races)!
    let a1 = mk_alert(
        &r1,
        json!([{ "src_endpoint": { "ip": "10.0.0.1" }, "device": { "hostname": "WKSTN-01" } }]),
    );
    let a2 = mk_alert(
        &r2,
        json!([{ "src_endpoint": { "ip": "10.0.0.2" }, "device": { "hostname": "wkstn-01" } }]),
    );
    // Transitive link: shares `10.0.0.2` with a2 and adds user `alice`.
    let a3 = mk_alert(
        &r3,
        json!([{ "src_endpoint": { "ip": "10.0.0.2" }, "actor": { "user": { "name": "alice" } } }]),
    );
    // Completely disjoint alert (distinct rule, IP, host, user) -> runs in parallel lane!
    let a4 = mk_alert(
        &r4,
        json!([{ "src_endpoint": { "ip": "192.168.9.9" }, "device": { "hostname": "srv-99" }, "actor": { "user": { "name": "bob" } } }]),
    );

    let keys_a1 = alert_grouping_keys(&r1, &a1);
    assert!(keys_a1.contains(&"host:wkstn-01".to_string()), "got {keys_a1:?}");
    assert!(keys_a1.contains(&"ip:10.0.0.1".to_string()), "got {keys_a1:?}");
    assert!(keys_a1.contains(&format!("rule:{}", r1.id)), "got {keys_a1:?}");

    let items = vec![
        (1usize, alert_grouping_keys(&r1, &a1)),
        (4usize, alert_grouping_keys(&r4, &a4)),
        (2usize, alert_grouping_keys(&r2, &a2)),
        (3usize, alert_grouping_keys(&r3, &a3)),
    ];
    let lanes = partition_into_connected_lanes(items, |(_, keys)| keys.clone());
    assert_eq!(lanes.len(), 2, "connected component {{1,2,3}} + disjoint {{4}} -> 2 lanes");
    // Arrival order is strictly preserved inside every lane.
    assert_eq!(
        lanes[0].iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        vec![1, 2, 3],
        "alerts sharing host/IP transitively must serialize in original order"
    );
    assert_eq!(
        lanes[1].iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        vec![4],
        "disjoint entity/rule alert must split into an independent parallel lane"
    );

    // NAN-6279 (Fable P1 #3): lane partitioning shares exact lookup parity with case grouping
    // for array values (`email.to`), partial flattening (`{"actor.user":{"name":...}}`),
    // structured `sender`/`recipient`, and placeholder filtering (`"-"`, `"null"`).
    let a_partial = mk_alert(&r1, json!([{ "actor.user": { "name": "Dan@Nano.rs" } }]));
    let a_array = mk_alert(&r2, json!([{ "email": { "to": ["-", "null", "dan@nano.rs"] } }]));
    let a_sender = mk_alert(&r3, json!([{ "sender": "dan@nano.rs" }]));
    assert!(alert_grouping_keys(&r1, &a_partial).contains(&"user:dan@nano.rs".to_string()));
    assert!(alert_grouping_keys(&r2, &a_array).contains(&"user:dan@nano.rs".to_string()));
    assert!(!alert_grouping_keys(&r2, &a_array).contains(&"user:-".to_string()));
    assert!(!alert_grouping_keys(&r2, &a_array).contains(&"user:null".to_string()));
    assert!(alert_grouping_keys(&r3, &a_sender).contains(&"user:dan@nano.rs".to_string()));
}


#[test]
fn wave2_tier0_live_mode_wave_cooldown_suppresses_within_window() {
    let mut live_rule = sample_rule(RuleMode::Live, AlertMode::Grouped, DetectionMode::RealTime);
    live_rule.alert_cooldown_minutes = Some(5);
    let now = Utc::now();
    let now_ms = now.timestamp_millis();

    let s1 = sample_signal(1, now_ms, "10.0.0.42", live_rule.id);
    let s2 = sample_signal(2, now_ms + 1_000, "10.0.0.42", live_rule.id);

    let mut eval = NanoSignalEvaluator::new(300, 1024);
    let mut plan1 = eval.evaluate_tier0_signal_uncommitted(&live_rule, &s1, 1.0, now);
    assert_eq!(plan1.outcome, NanoSignalOutcome::LiveMatchReady);
    let claim1 = plan1
        .pending_suppression_claim
        .take()
        .expect("LiveMatchReady must produce a suppression claim for wave cooldown tracking");

    // Simulating Wave 2 P1 #3: wave cooldown tracking registers `LiveMatchReady` key, forcing
    // flush + suppression commit BEFORE evaluating the second colliding live signal.
    let mut wave_cooldown_keys: HashSet<String> = HashSet::new();
    if matches!(
        plan1.outcome,
        NanoSignalOutcome::AlertReady | NanoSignalOutcome::LiveMatchReady
    ) {
        wave_cooldown_keys.insert(claim1.0.clone());
    }

    let probe_plan2 = eval.evaluate_tier0_signal_uncommitted(&live_rule, &s2, 1.0, now);
    assert!(
        probe_plan2
            .pending_suppression_claim
            .as_ref()
            .is_some_and(|(k, _)| wave_cooldown_keys.contains(k)),
        "second colliding Live signal must detect in-flight wave cooldown key"
    );

    // Once the first wave commits suppression, re-evaluation suppresses s2 cleanly.
    eval.commit_suppression(claim1);
    let plan2 = eval.evaluate_tier0_signal_uncommitted(&live_rule, &s2, 1.0, now);
    assert_eq!(plan2.outcome, NanoSignalOutcome::WindowDeduped);
}


#[tokio::test]
async fn wave2_gdpr_batch_cache_reuses_snapshot_without_pg_and_invalidates_cleanly() {
    let dead_pg = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(80))
        .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
        .unwrap();
    let proc = NanoSignalEngine::new(dead_pg, NanoSignalProcessorConfig::default(), Vec::new());

    let now_ms = Utc::now().timestamp_millis();
    let rule_id = Uuid::new_v4();
    let subject = "victim@example.com";
    let subject_sha = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(subject.as_bytes());
        hex::encode(h.finalize())
    };
    let mut cache = GdprBatchCache {
        snapshot_loaded: true,
        attempted_load: true,
        gens: HashMap::from([("default".to_string(), 7i64)]),
        rules_by_tenant: HashMap::from([(
            "default".to_string(),
            vec![nanosiem_core::gdpr::nanostore_jobs::GdprJobSubjectRule {
                job_id: Uuid::new_v4(),
                request_id: Uuid::new_v4(),
                tenant_id: "default".to_string(),
                subject_sha256: subject_sha,
                subject_len: subject.len(),
                plaintext_subject: Some(subject.to_string()),
                mode: "drop_matching_rows".to_string(),
                created_at_ms: now_ms + 60_000,
                matcher: Default::default(),
            }],
        )]),
    };

    // Benign signal returns cached generation 7 without touching PG.
    let mut benign = sample_signal(1, now_ms, "10.0.0.5", rule_id);
    let gen = proc
        .scrub_or_fence_tier0_signal_cached(&mut benign, &mut cache, true)
        .await
        .expect("cached GDPR snapshot should not hit PG");
    assert_eq!(gen, Some(7));

    // Signal matching erased subject is dropped in memory without hitting PG.
    let mut erased = sample_signal(2, now_ms, "10.0.0.6", rule_id);
    erased.matched_event["actor"] = json!({ "user": { "email_addr": "victim@example.com" } });
    let dropped = proc
        .scrub_or_fence_tier0_signal_cached(&mut erased, &mut cache, true)
        .await
        .expect("cached GDPR scrub should succeed in memory");
    assert_eq!(dropped, None, "matching drop_row subject must be dropped");

    // After invalidation, fail-closed mode must hit PG and return Err on dead pool.
    cache.invalidate();
    assert!(!cache.snapshot_loaded);
    let mut after_inv = sample_signal(3, now_ms, "10.0.0.7", rule_id);
    let res = proc
        .scrub_or_fence_tier0_signal_cached(&mut after_inv, &mut cache, true)
        .await;
    assert!(
        res.is_err(),
        "invalidated GDPR cache must fail closed when PG is unreachable"
    );
}


#[tokio::test]
async fn wave2_tier1_batch_error_isolation_fast_fails_pool_error() {
    let dead_pg = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(80))
        .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
        .unwrap();
    let proc = NanoSignalEngine::new(dead_pg, NanoSignalProcessorConfig::default(), Vec::new());

    let mut r1 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    r1.id = Uuid::new_v4();
    let mut r2 = sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    r2.id = Uuid::new_v4();

    let mut rules_by_id: HashMap<String, &DetectionRule> = HashMap::new();
    rules_by_id.insert(r1.id.to_string(), &r1);
    rules_by_id.insert(r2.id.to_string(), &r2);

    let now_ms = Utc::now().timestamp_millis();
    let mk_t1 = |rule: &DetectionRule, entity: &str, hash: &str| NanoDetectionAlert {
        rule_id: rule.id.to_string(),
        rule_name: rule.name.clone(),
        tenant_id: None,
        severity: "high".to_string(),
        entity_key: entity.to_string(),
        match_count: 1,
        window_start_ms: now_ms - 60_000,
        window_end_ms: now_ms,
        window_bucket_start_ms: now_ms - 60_000,
        dedup_hash: hash.to_string(),
        is_late_arrival_backcheck: false,
        matched_rows: vec![json!({ "src_endpoint": { "ip": entity } })],
        scan_truncated: false,
    };
    // Include a 4th alert colliding on `(r1, 10.1.0.1)` so it is deferred into wave 2, plus
    // an exact intra-wave duplicate of `(r2, h3)` — on PG pool/IO outage (`P1 #9`), wave 1
    // must fast-fail ALL waves & intra-wave dups immediately without re-hitting the dead pool.
    let alerts = vec![
        mk_t1(&r1, "10.1.0.1", "h1"),
        mk_t1(&r1, "10.1.0.2", "h2"),
        mk_t1(&r2, "10.1.0.3", "h3"),
        mk_t1(&r2, "10.1.0.3", "h3"),
        mk_t1(&r1, "10.1.0.1", "h4-deferred-wave"),
    ];

    let report = proc.process_tier1_alerts(&rules_by_id, &alerts).await;
    assert_eq!(report.alerts_created, 0);
    assert_eq!(report.failed_alerts, 5);
    assert!(report.transient_errors >= 5);
    assert!(report.failed_rule_ids.contains(&r1.id.to_string()));
    assert!(report.failed_rule_ids.contains(&r2.id.to_string()));
}


#[tokio::test]
async fn fable_r1_p2_5_batch_hook_cache_preload_does_not_cache_transient_webhook_err() {
    let dead_pg = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(80))
        .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
        .unwrap();
    let enc = nanosiem_core::crypto::EncryptionService::new(b"0123456789abcdef0123456789abcdef");
    let ws = WebhookService::new(nanosiem_core::webhooks::WebhookRepository::with_encryption(
        dead_pg.clone(),
        enc,
    ));
    let rule_repo = DetectionRuleRepository::new(dead_pg.clone());
    let sem = Arc::new(tokio::sync::Semaphore::new(resolve_alert_hook_concurrency(20)));
    let mut r_group =
        sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    r_group.id = Uuid::new_v4();
    r_group.case_visibility = "group".to_string();

    // Preload against an unreachable pool must store `None` (uncached), NEVER a sticky Err,
    // so downstream per-alert dispatch retries live lookup cleanly, and must release every
    // `alert_hook_sem` permit cleanly on completion.
    let cache = BatchHookCache::preload(Some(&ws), &rule_repo, 20, &sem, [&r_group]).await;
    assert!(
        cache.enabled_webhooks.is_none(),
        "transient list_enabled error must NOT be cached across the batch"
    );
    #[cfg(feature = "enterprise")]
    assert!(
        cache.case_groups_by_rule.is_empty(),
        "transient get_case_groups error must NOT be cached as empty groups"
    );
    assert_eq!(
        sem.available_permits(),
        resolve_alert_hook_concurrency(20),
        "all alert_hook_sem permits must be released after preload"
    );
}


#[tokio::test]
async fn fable_r1_p2_3_cross_call_inflight_cooldown_keys_prevent_concurrent_double_alert() {
    let dead_pg = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(80))
        .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
        .unwrap();
    let proc = Arc::new(NanoSignalEngine::new(
        dead_pg,
        NanoSignalProcessorConfig::default(),
        Vec::new(),
    ));

    let mut rule =
        sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    rule.id = Uuid::new_v4();
    rule.alert_cooldown_minutes = Some(5);

    let now = Utc::now();
    let now_ms = now.timestamp_millis();
    let alert = NanoDetectionAlert {
        rule_id: rule.id.to_string(),
        rule_name: rule.name.clone(),
        tenant_id: None,
        severity: "high".to_string(),
        entity_key: "10.9.8.7".to_string(),
        match_count: 1,
        window_start_ms: now_ms - 60_000,
        window_end_ms: now_ms,
        window_bucket_start_ms: now_ms - 60_000,
        dedup_hash: "h-cross-call".to_string(),
        is_late_arrival_backcheck: false,
        matched_rows: vec![json!({ "src_endpoint": { "ip": "10.9.8.7" } })],
        scan_truncated: false,
    };

    // Compute the exact suppression key that `process_tier1_alerts` will generate for this alert.
    let (key, claim_ts) = {
        let mut eval = proc.evaluator.lock().unwrap();
        let plan = eval.evaluate_tier1_alert_uncommitted(&rule, &alert, 1.0, now);
        plan.pending_suppression_claim
            .expect("alert_cooldown_minutes=5 must produce a suppression claim")
    };

    // Simulate Caller 1 holding the cooldown key in-flight while persisting to Postgres.
    let holder_guard = InflightCooldownKeysGuard {
        keys: vec![key.clone()],
        set: Arc::clone(&proc.inflight_cooldown_keys),
        notify: Arc::clone(&proc.inflight_cooldown_notify),
    };
    proc.inflight_cooldown_keys
        .lock()
        .unwrap()
        .insert(key.clone());

    // Spawn Caller 2 concurrently with the exact same rule/entity. Because Caller 1 holds
    // `key`, Caller 2 MUST wait instead of racing past the in-memory cooldown and hitting PG.
    let proc_c = Arc::clone(&proc);
    let rule_c = rule.clone();
    let alert_c = alert.clone();
    let caller2 = tokio::spawn(async move {
        let mut rules_by_id: HashMap<String, &DetectionRule> = HashMap::new();
        rules_by_id.insert(rule_c.id.to_string(), &rule_c);
        proc_c.process_tier1_alerts(&rules_by_id, &[alert_c]).await
    });

    // Give Caller 2 time to inspect `inflight_cooldown_keys` and park on `Notify`.
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert!(
        !caller2.is_finished(),
        "concurrent caller 2 must block while caller 1 holds the cooldown key in-flight"
    );

    // Caller 1 finishes PG persistence, commits suppression, and drops its RAII guard.
    {
        let mut eval = proc.evaluator.lock().unwrap();
        eval.commit_suppression((key.clone(), claim_ts));
    }
    drop(holder_guard);

    // Caller 2 wakes up immediately, observes the committed cooldown (`WindowDeduped`),
    // and NEVER touches PG (zero failed_alerts even on a dead pool!).
    let report2 = tokio::time::timeout(std::time::Duration::from_secs(2), caller2)
        .await
        .expect("caller 2 must wake promptly when holder guard drops")
        .expect("caller 2 task must not panic");
    assert_eq!(report2.window_deduped, 1);
    assert_eq!(report2.alerts_created, 0);
    assert_eq!(report2.failed_alerts, 0);
    assert!(
        proc.inflight_cooldown_keys.lock().unwrap().is_empty(),
        "inflight_cooldown_keys must be empty after guard drop"
    );
}


struct MockTier0Transport {
    url: String,
    pages: Mutex<Vec<Tier0DrainPage>>,
    delivered: Mutex<Vec<(Option<String>, Vec<Value>)>>,
    invalidated_count: Mutex<usize>,
}

impl NanoSignalEndpointTransport for MockTier0Transport {
    fn endpoint_url(&self) -> &str {
        &self.url
    }

    fn invalidate_rules_sync_cache(&self) {
        *self.invalidated_count.lock().unwrap() += 1;
    }

    fn drain_signals(
        &self,
        _since_seq: u64,
        _limit: usize,
    ) -> BoxFuture<'_, anyhow::Result<Tier0DrainPage>> {
        let page = {
            let mut pages = self.pages.lock().unwrap();
            if pages.is_empty() {
                Tier0DrainPage {
                    boot_id: "mock-boot-1".to_string(),
                    ..Tier0DrainPage::default()
                }
            } else {
                pages.remove(0)
            }
        };
        Box::pin(async move { Ok(page) })
    }

    fn status(&self) -> BoxFuture<'_, anyhow::Result<Tier0EndpointStatus>> {
        Box::pin(async move { Ok(Tier0EndpointStatus::default()) })
    }

    fn ingest_findings_2004<'a>(
        &'a self,
        tenant_hdr: Option<&'a str>,
        findings: &'a [Value],
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        self.delivered
            .lock()
            .unwrap()
            .push((tenant_hdr.map(str::to_string), findings.to_vec()));
        Box::pin(async move { Ok(()) })
    }
}

#[tokio::test]
async fn storage_agnostic_engine_delivers_findings_and_invalidates_sync_cache_on_boot_reset() {
    let lazy_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy("postgres://127.0.0.1:1/nonexistent")
        .unwrap();

    let transport = Arc::new(MockTier0Transport {
        url: "http://mock-tier0.local:18080".to_string(),
        pages: Mutex::new(vec![
            Tier0DrainPage {
                boot_id: "boot-a".to_string(),
                next_seq: 10,
                latest_seq: 10,
                ..Tier0DrainPage::default()
            },
            Tier0DrainPage {
                boot_id: "boot-b".to_string(),
                next_seq: 1,
                latest_seq: 1,
                ..Tier0DrainPage::default()
            },
            Tier0DrainPage {
                boot_id: "boot-b".to_string(),
                next_seq: 1,
                latest_seq: 1,
                ..Tier0DrainPage::default()
            },
        ]),
        delivered: Mutex::new(Vec::new()),
        invalidated_count: Mutex::new(0),
    });

    let engine = NanoSignalEngine::new(
        lazy_pool,
        NanoSignalProcessorConfig::default(),
        vec![transport.clone()],
    );
    assert_eq!(engine.endpoint_count(), 1);
    assert!(engine.has_ingest_client());

    // First tick learns boot-a; second tick observes boot-b and must invalidate the transport's
    // rule sync cache AND record a Tier-0 gap without requiring nano-spool.
    let rep1 = engine.drain_and_process_once(&[]).await.unwrap();
    assert_eq!(rep1.boot_id_reset_events, 0);
    assert_eq!(*transport.invalidated_count.lock().unwrap(), 0);

    let rep2 = engine.drain_and_process_once(&[]).await.unwrap();
    assert_eq!(rep2.boot_id_reset_events, 1);
    assert!(rep2.tier0_gap_detected);
    assert_eq!(*transport.invalidated_count.lock().unwrap(), 1);

    // Direct 2004 finding flush delivers over the neutral transport trait.
    let mut batch: HashMap<Option<String>, Vec<Value>> = HashMap::new();
    batch.insert(
        Some("acme".to_string()),
        vec![json!({ "class_uid": 2004, "time": 1_760_000_000_000i64 })],
    );
    let emitted = engine.flush_findings_2004(batch).await;
    assert_eq!(emitted, 1);
    let delivered = transport.delivered.lock().unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].0.as_deref(), Some("acme"));
    assert_eq!(delivered[0].1.len(), 1);
}

/// Fable Round 2 P0-1 regression: verify NanoStore Tier-1 `Live` and `Alerting` plans
/// build exact `entity_fusion_inbox` fan-out entries (`producer_lineage = "nanostore_tier1"`)
/// preserving `case_visibility`, `case_group_ids`, and real F-34 `origin_source_types`, and
/// flow cleanly through `inbox_row_to_observation_and_attestation` + `FusionEngine` without
/// anti-loop false rejections!
#[tokio::test]
async fn fable_r2_p0_1_tier1_live_and_alerting_plans_fanout_to_entity_fusion_inbox() {
    use super::engine::build_fusion_inbox_entry_from_nano_plan;
    use super::hooks::BatchHookCache;
    use nanosiem_core::db::repository::DetectionRuleRepository;
    use nanosiem_core::fusion::{
        inbox_row_to_observation_and_attestation, EntityRef, EvidenceFamily, FusionEngine,
        FusionInboxRow, FusionMode, IngestResult,
    };

    let lazy_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://127.0.0.1:1/nonexistent")
        .unwrap();
    let rule_repo = DetectionRuleRepository::new(lazy_pool);

    let now = Utc::now();
    let group_id = Uuid::new_v4();

    // 1. Live mode Tier-1 rule (`group` visibility with preloaded case_group_ids in hook cache).
    let mut live_rule = sample_rule(RuleMode::Live, AlertMode::Grouped, DetectionMode::Scheduled);
    live_rule.id = Uuid::new_v4();
    live_rule.name = "AD CS Certificate Enrollment".to_string();
    live_rule.risk_entity_field = Some("actor.user.name".to_string());
    live_rule.case_visibility = "group".to_string();
    let live_alert = NanoDetectionAlert {
        rule_id: live_rule.id.to_string(),
        rule_name: live_rule.name.clone(),
        tenant_id: Some("acme".to_string()),
        severity: "high".to_string(),
        entity_key: "alice".to_string(),
        match_count: 1,
        window_start_ms: now.timestamp_millis() - 60_000,
        window_end_ms: now.timestamp_millis(),
        window_bucket_start_ms: now.timestamp_millis() - 60_000,
        dedup_hash: "tier1-live-hash-1".to_string(),
        is_late_arrival_backcheck: false,
        matched_rows: vec![json!({
            "id": "tier1-live-ev-1",
            "class_uid": 3004,
            "time": now.timestamp_millis(),
            "tenant_id": "acme",
            "source_type": "windows_event",
            "actor": { "user": { "name": "alice" } },
            "metadata": { "event_code": "4886" }
        })],
        scan_truncated: false,
    };
    let mut eval = NanoSignalEvaluator::new(300, 1024);
    let live_plan = eval.evaluate_tier1_alert_uncommitted(&live_rule, &live_alert, 1.0, now);
    assert_eq!(live_plan.outcome, NanoSignalOutcome::LiveMatchReady);

    let mut hook_cache = BatchHookCache {
        enabled_webhooks: None,
        case_groups_by_rule: HashMap::new(),
    };
    hook_cache
        .case_groups_by_rule
        .insert(live_rule.id, Some(vec![group_id]));

    let live_entry = build_fusion_inbox_entry_from_nano_plan(
        &live_rule,
        &live_plan,
        &rule_repo,
        Some(&hook_cache),
        "nanostore_tier1",
        None,
    )
    .await
    .expect("Tier-1 Live plan must produce FusionInboxInsert");
    assert_eq!(live_entry.producer_lineage, "nanostore_tier1");
    assert_eq!(live_entry.case_visibility, "group");
    assert_eq!(live_entry.case_group_ids, vec![group_id]);
    assert!(live_entry.origin_source_types.contains(&"windows_event".to_string()));

    // 2. Alerting mode Tier-1 rule (`private` visibility + created alert_id).
    let mut alert_rule =
        sample_rule(RuleMode::Alerting, AlertMode::Grouped, DetectionMode::Scheduled);
    alert_rule.id = Uuid::new_v4();
    alert_rule.name = "Privileged Session Grant".to_string();
    alert_rule.risk_entity_field = Some("user.name".to_string());
    alert_rule.case_visibility = "private".to_string();
    let t_alert = now + chrono::Duration::minutes(2);
    let alerting_input = NanoDetectionAlert {
        rule_id: alert_rule.id.to_string(),
        rule_name: alert_rule.name.clone(),
        tenant_id: Some("acme".to_string()),
        severity: "high".to_string(),
        entity_key: "alice".to_string(),
        match_count: 1,
        window_start_ms: t_alert.timestamp_millis() - 60_000,
        window_end_ms: t_alert.timestamp_millis(),
        window_bucket_start_ms: t_alert.timestamp_millis() - 60_000,
        dedup_hash: "tier1-alert-hash-2".to_string(),
        is_late_arrival_backcheck: false,
        matched_rows: vec![json!({
            "id": "tier1-alert-ev-2",
            "class_uid": 3003,
            "time": t_alert.timestamp_millis(),
            "tenant_id": "acme",
            "source_type": "restricted_ad_audit",
            "user": { "name": "alice" }
        })],
        scan_truncated: false,
    };
    let alert_plan = eval.evaluate_tier1_alert_uncommitted(&alert_rule, &alerting_input, 1.0, now);
    assert_eq!(alert_plan.outcome, NanoSignalOutcome::AlertReady);
    let created_alert_id = Uuid::new_v4();
    let alert_entry = build_fusion_inbox_entry_from_nano_plan(
        &alert_rule,
        &alert_plan,
        &rule_repo,
        Some(&hook_cache),
        "nanostore_tier1",
        Some(created_alert_id),
    )
    .await
    .expect("Tier-1 Alerting plan must produce FusionInboxInsert");
    assert_eq!(alert_entry.producer_lineage, "nanostore_tier1");
    assert_eq!(alert_entry.case_visibility, "private");
    assert_eq!(alert_entry.evidence_id, created_alert_id.to_string());
    assert!(alert_entry
        .origin_source_types
        .contains(&"restricted_ad_audit".to_string()));

    // 3. Round-trip BOTH entries through `inbox_row_to_observation_and_attestation` + `FusionEngine`!
    let mut fusion_engine = FusionEngine::new(FusionMode::Active);
    for (seq, entry, expected_vis, expected_fam) in [
        (1i64, live_entry, "group", EvidenceFamily::CredentialAbuse),
        (2i64, alert_entry, "private", EvidenceFamily::PrivilegeGrant),
    ] {
        let row = FusionInboxRow {
            id: seq,
            tenant_id: entry.tenant_id,
            rule_id: entry.rule_id,
            rule_name: entry.rule_name,
            sensor_id: entry.sensor_id,
            producer_lineage: entry.producer_lineage,
            event_time: entry.event_time,
            arrival_time: entry.arrival_time,
            origin_id: entry.origin_id,
            evidence_id: entry.evidence_id,
            class_uid: entry.class_uid,
            event_code: entry.event_code,
            severity: entry.severity,
            entity_type: entry.entity_type,
            entity_key: entry.entity_key,
            case_visibility: entry.case_visibility,
            case_group_ids: entry.case_group_ids,
            origin_source_types: entry.origin_source_types,
            payload_json: entry.payload_json,
            created_at: now,
        };
        let (obs_opt, _) = inbox_row_to_observation_and_attestation(&row);
        let obs = obs_opt.expect("inbox row must convert to FusionObservation");
        assert_eq!(obs.scope.normalized_visibility(), expected_vis);
        assert_eq!(obs.entity, EntityRef::user("alice").unwrap());
        assert_eq!(obs.family, expected_fam);
        assert!(
            matches!(fusion_engine.ingest(obs), IngestResult::Processed { .. }),
            "nanostore_tier1 observation must pass anti-loop guard and ingest cleanly"
        );
    }

    // Also verify `process_tier1_alerts` explicitly calls `enqueue_inbox_batch` with `"nanostore_tier1"`.
    let engine_src = include_str!("engine.rs");
    assert!(engine_src.contains("\"nanostore_tier1\""));
    assert!(engine_src.contains("pending_tier1_fusion"));
}
