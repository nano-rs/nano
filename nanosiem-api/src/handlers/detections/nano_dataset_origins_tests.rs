// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6320 f057, f058, f059: which log sources a dataset rule's alerts are stamped with.

use chrono::{DateTime, Duration, Utc};
use nano_spool::storage::{BehaviorRelation, DeviationRecord};
use nano_spool::types::OcsfRecord;
use nanosiem_core::auth::{ScopeSet, UNRESOLVED_SOURCE_SENTINEL};
use nanosiem_core::models::DetectionRule;
use nanosiem_search::nano_ocsf::risk_audit::{
    build_ocsf_detection_finding_2004, DetectionFinding2004Input,
};
use nanosiem_search::nano_ocsf::NanoDetectionAlert;
use serde_json::{json, Value};

use super::*;
use crate::state::nano_test_store::NanoTestStore;

const TENANT: &str = "default";

fn rule(dataset: &str, query: &str) -> DetectionRule {
    let mut rule = crate::state::schedulers::tests::test_detection_rule(
        uuid::Uuid::now_v7(),
        "Dataset rule",
        Utc::now(),
    );
    rule.dataset = Some(dataset.to_string());
    rule.query = query.to_string();
    rule.risk_entity_field = None;
    rule
}

async fn run(store: &NanoTestStore, dataset: &str, query: &str) -> Vec<NanoDetectionAlert> {
    let now = Utc::now();
    crate::handlers::evaluate_nano_dataset_rule(
        &store.open(),
        &rule(dataset, query),
        query,
        Some(dataset),
        now - Duration::minutes(15),
        now,
        &ScopeSet::unrestricted(),
        TENANT,
    )
    .await
    .unwrap()
}

/// Every distinct stamp on the rows of `alerts`.
fn stamps(alerts: &[NanoDetectionAlert]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for row in alerts.iter().flat_map(|a| &a.matched_rows) {
        let stamp = row.get(STAMP).cloned().unwrap_or(Value::Null);
        if !out.contains(&stamp) {
            out.push(stamp);
        }
    }
    out
}

fn finding(
    store: &mut NanoTestStore,
    n: usize,
    entity: &str,
    sources: &[&str],
    at: DateTime<Utc>,
) -> OcsfRecord {
    let at = at.timestamp_millis();
    let sources: Vec<String> = sources.iter().map(|s| s.to_string()).collect();
    let uid = format!("finding-{n}");
    let payload = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
        finding_uid: &uid,
        rule_id: "rule-src",
        rule_name: "Source rule",
        severity: "high",
        risk_score: 85,
        risk_entity: entity,
        risk_entity_type: "user",
        risk_entity_field: Some("actor.user.name"),
        detection_path: "nanostore_scheduled",
        signal_type: "alert",
        rule_mode: "alerting",
        is_late_arrival_backcheck: false,
        dedup_hash: &uid,
        match_count: 1,
        event_time_ms: at,
        matched_rows: &[],
        origin_source_types: &sources,
        mitre_tactics: &[],
        mitre_techniques: &[],
        tenant_id: Some(TENANT),
    });
    store.record(2004, "signals", at, at + 5, payload)
}

fn deviation(seq: u64, subject: &str, source: &str, at: DateTime<Utc>) -> OcsfRecord {
    DeviationRecord {
        tenant_id: TENANT.to_string(),
        event_time_ms: at.timestamp_millis(),
        ingest_time_ms: at.timestamp_millis() + 500,
        relation: BehaviorRelation::CloudPrivilegedOp,
        subject: subject.to_string(),
        object: "iam:putrolepolicy".to_string(),
        observed: 3.0,
        expected: 0.05,
        peer_expected: 0.04,
        surprise_bits: 6.5,
        active_days: 10,
        coverage: "established".to_string(),
        baseline_version: 1,
        shadow: false,
        origin_source_type: source.to_string(),
        parser_quarantined: false,
        fast_lane_ewma: 0.2,
        lexical_perplexity_bits: 1.5,
        privileged_budget_30d: 1,
        exemplar_event_uids: vec![format!("uid-{seq}")],
        src_ip: None,
        device_hostname: None,
        source_segment_id: None,
        custom_relation_name: None,
        custom_family: None,
        custom_privileged: None,
        definition_id: None,
        definition_version: None,
        subject_display: None,
    }
    .to_ocsf_record(1, seq)
}

#[tokio::test(flavor = "multi_thread")]
async fn f058_a_dataset_rule_that_reads_logs_through_a_view_is_hidden() {
    let mut store = NanoTestStore::new(TENANT);
    let at = Utc::now().timestamp_millis() - 60_000;
    let rows = ["ws-01", "ws-02", "ws-03"]
        .iter()
        .enumerate()
        .map(|(i, host)| {
            let payload = json!({
                "class_uid": 1007, "activity_id": 1, "time": at,
                "device": { "hostname": host, "ip": format!("10.0.0.{i}") },
                "actor": { "user": { "name": "alice" } },
                "user": { "name": "alice" },
                "src_endpoint": { "ip": "10.0.0.9", "hostname": "ws-00" },
                "dst_endpoint": { "ip": format!("10.0.0.{i}"), "hostname": host },
                "process": {
                    "name": "cmd.exe", "pid": 100 + i, "cmd_line": "cmd /c whoami",
                    "parent_process": { "name": "explorer.exe", "pid": 50 },
                },
            });
            store.record(1007, "hr_payroll", at + i as i64, at + 5, payload)
        })
        .collect();
    store.put("logs", "l0", rows);
    let mut fired = Vec::new();
    for view in ["lateral", "tree", "asset"] {
        for dataset in ["spans", "metrics", "deviations"] {
            let alerts = run(&store, dataset, &format!("* | {view}")).await;
            if !alerts.is_empty() {
                fired.push(format!("{dataset} {view}"));
                assert_eq!(stamps(&alerts), [sentinel()], "{dataset} {view}");
            }
        }
    }
    println!("views that returned log rows: {fired:?}");
    assert!(!fired.is_empty(), "no view returned log rows, so nothing was tested");
}

#[tokio::test(flavor = "multi_thread")]
async fn f059_deviation_sources_come_from_the_time_range_the_rule_reads() {
    let now = Utc::now();
    let store = NanoTestStore::new(TENANT);
    let rows = vec![
        deviation(1, "alice", "hr_payroll", now - Duration::days(10)),
        deviation(2, "alice", "public_feed", now - Duration::minutes(2)),
    ];
    store.put("deviations", "l0", rows);
    let query = "earliest=-30d | stats count by deviation.subject";
    let alerts = run(&store, "deviations", query).await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].match_count, 2, "the rule keeps its own time range");
    assert_eq!(stamps(&alerts), [json!(["hr_payroll", "public_feed"])]);
    // Without its own range, the rule reads only its schedule window.
    let alerts = run(&store, "deviations", "* | stats count by deviation.subject").await;
    assert_eq!(stamps(&alerts), [json!(["public_feed"])]);
}

#[tokio::test(flavor = "multi_thread")]
async fn f059_risk_sources_come_from_the_time_range_the_rule_reads() {
    let now = Utc::now();
    let mut store = NanoTestStore::new(TENANT);
    let rows = vec![
        finding(&mut store, 1, "alice", &["hr_payroll"], now - Duration::hours(10 * 24 + 6)),
        finding(&mut store, 2, "alice", &["public_feed"], now - Duration::minutes(5)),
    ];
    store.put("findings", "l0", rows);
    let alerts = run(&store, "risk", "earliest=-11d latest=-10d score_24h >= 1").await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(stamps(&alerts), [json!(["hr_payroll"])]);
    let alerts = run(&store, "risk", "score_24h >= 1").await;
    assert_eq!(stamps(&alerts), [json!(["public_feed"])]);
}

#[tokio::test(flavor = "multi_thread")]
async fn f057_risk_sources_are_read_per_entity_for_any_name_and_any_number() {
    let at = Utc::now() - Duration::minutes(5);
    let mut store = NanoTestStore::new(TENANT);
    let mut n = 0;
    let mut rows = Vec::new();
    let mut add = |store: &mut NanoTestStore, entity: &str, sources: &[&str]| {
        n += 1;
        rows.push(finding(store, n, entity, sources, at));
    };
    add(&mut store, r"CORP\alice", &["windows_security"]);
    add(&mut store, r"corp\ALICE", &["okta"]);
    add(&mut store, r#"we"ird*?"#, &["okta"]);
    add(&mut store, "bob", &["okta"]);
    add(&mut store, "bob", &[]);
    for i in 0..120 {
        add(&mut store, &format!("user-{i}"), &["okta"]);
    }
    // More findings than one origin read could return as rows.
    for _ in 0..10_500 {
        add(&mut store, "noisy", &["okta"]);
    }
    store.put("findings", "l0", rows);
    let alerts = run(&store, "risk", "score_24h >= 1").await;
    let stamp_of = |entity: &str| {
        let row = alerts
            .iter()
            .flat_map(|a| &a.matched_rows)
            .find(|r| r["entity"].as_str().is_some_and(|e| e.eq_ignore_ascii_case(entity)))
            .unwrap_or_else(|| panic!("no alert for {entity}"));
        row[STAMP].clone()
    };
    assert_eq!(stamp_of(r"CORP\alice"), json!(["okta", "windows_security"]));
    assert_eq!(stamp_of(r#"we"ird*?"#), json!(["okta"]));
    assert_eq!(stamp_of("noisy"), json!(["okta"]));
    assert_eq!(stamp_of("user-119"), json!(["okta"]));
    // One of the two findings has no known source.
    assert_eq!(stamp_of("bob"), json!([UNRESOLVED_SOURCE_SENTINEL, "okta"]));
    assert_eq!(alerts_with_unknown_source(&alerts), 1);
}

/// `NANOSIEM_TEST_DATABASE_URL=postgres://… cargo test -p nanosiem-api --lib -- f057_the_owner --ignored`
#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn f057_the_owner_sees_that_alerts_are_hidden() {
    let schema = nanosiem_test_db::PgSchema::create("nan6320_hidden", 2).await.unwrap();
    schema
        .clone_public_tables(&["system_health_events", "system_health_outbox", "webhooks"])
        .await;
    let repo = SystemHealthRepository::new(schema.pool.clone());
    let mut store = NanoTestStore::new(TENANT);
    let row = finding(&mut store, 1, "alice", &["hr_payroll"], Utc::now() - Duration::minutes(5));
    store.put("findings", "l0", vec![row]);
    let hidden = run(&store, "risk", "score_24h >= 1 | append [ search class_uid=1007 ]").await;
    let rule = rule("risk", "score_24h >= 1");
    let read = || async {
        sqlx::query_as::<_, (String, String, String)>(
            "SELECT status, title, summary FROM system_health_events WHERE dedup_key = $1 \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(format!("{HEALTH_ORIGIN_UNKNOWN}{}", rule.id))
        .fetch_one(&schema.pool)
        .await
        .unwrap()
    };
    report_unknown_alert_sources(&repo, &rule, &hidden).await;
    let (status, title, summary) = read().await;
    assert_eq!(status, "active");
    assert!(summary.contains("Dataset rule"));
    assert!(!format!("{title} {summary}").contains("hr_payroll"), "no source names");
    let known = run(&store, "risk", "score_24h >= 1").await;
    // Runs with and without hidden alerts take turns: one notice, not a new one each time.
    for alerts in [&known, &hidden, &known, &hidden] {
        report_unknown_alert_sources(&repo, &rule, alerts).await;
        assert_eq!(read().await.0, "active");
    }
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM system_health_events")
        .fetch_one(&schema.pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
    let age = |days: i32| {
        sqlx::query("UPDATE system_health_events SET last_seen_at = NOW() - make_interval(days => $1)")
            .bind(days)
            .execute(&schema.pool)
    };
    age(6).await.unwrap();
    resolve_quiet_hidden_alert_notices(&repo).await;
    assert_eq!(read().await.0, "active");
    age(8).await.unwrap();
    // A run without alerts touches no row.
    report_unknown_alert_sources(&repo, &rule, &[]).await;
    assert_eq!(read().await.0, "active");
    resolve_quiet_hidden_alert_notices(&repo).await;
    assert_eq!(read().await.0, "resolved");
}
