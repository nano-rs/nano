// SPDX-License-Identifier: AGPL-3.0-or-later

//! Alerts OCSF audit: matched-event normalization on read, the severity
//! counts, the list query parameters, bulk assign and the assignee picker.

use super::*;
use nanosiem_core::detection::event_envelope::{MATCH_EVENT_TIME, MATCH_KIND};
use serde_json::json;

fn alert_with(events: serde_json::Value, rule_query: Option<&str>) -> Alert {
    serde_json::from_value(json!({
        "id": nanosiem_core::typeid::encode(nanosiem_core::typeid::alert::PREFIX, &Uuid::now_v7()),
        "severity": "high",
        "status": "new",
        "matched_events": events,
        "created_at": "2026-12-01T00:00:00Z",
        "case_id": null,
        "kind": "detection",
        "source_types": [],
    }))
    .map(|mut a: Alert| {
        a.rule_query = rule_query.map(str::to_string);
        a
    })
    .expect("alert fixture")
}

#[test]
fn normalize_alert_events_adds_envelope_without_rule_query() {
    let mut alert = alert_with(
        json!([{"class_uid": 3002, "time": "2026-12-01T10:00:00Z", "user": {"name": "jdoe"}}]),
        None,
    );
    normalize_alert_events(&mut alert);
    let ev = &alert.matched_events[0];
    assert_eq!(ev[MATCH_KIND], json!("raw"));
    assert!(ev.get(MATCH_EVENT_TIME).is_some(), "event time envelope missing: {ev}");
    // The original fields are untouched.
    assert_eq!(ev["user"]["name"], json!("jdoe"));
}

#[test]
fn normalize_alert_events_marks_aggregate_rows() {
    let mut alert = alert_with(
        json!([{
            "src_endpoint.ip": "10.1.6.176",
            "count": 12,
            "_first_seen": "2026-12-01T10:00:00.000Z",
            "_last_seen": "2026-12-01T10:30:00.000Z"
        }]),
        Some("class_uid=3002 status_id=2 | stats count by src_endpoint.ip"),
    );
    normalize_alert_events(&mut alert);
    assert_eq!(alert.matched_events[0][MATCH_KIND], json!("aggregate"));
}

#[test]
fn normalize_alert_events_ignores_non_array_payloads() {
    let mut alert = alert_with(json!({"value": 1.0}), None);
    normalize_alert_events(&mut alert);
    assert_eq!(alert.matched_events, json!({"value": 1.0}));
}

#[test]
fn alert_counts_report_every_severity() {
    let counts = build_alert_counts(
        vec![(AlertStatus::New, 3), (AlertStatus::Closed, 2)],
        vec![("critical".into(), 1), ("medium".into(), 3), ("Informational".into(), 1)],
    );
    assert_eq!(counts.total, 5);
    assert_eq!(counts.new, 3);
    assert_eq!(counts.acknowledged, 0);
    assert_eq!(counts.closed, 2);
    assert_eq!(counts.by_severity["critical"], 1);
    assert_eq!(counts.by_severity["high"], 0);
    assert_eq!(counts.by_severity["medium"], 3);
    assert_eq!(counts.by_severity["low"], 0);
    assert_eq!(counts.by_severity["informational"], 1);
    assert_eq!(counts.by_severity.len(), 5);
}

fn parse_list_query(qs: &str) -> ListAlertsQuery {
    let uri: axum::http::Uri = format!("/api/alerts?{qs}").parse().expect("uri");
    axum::extract::Query::<ListAlertsQuery>::try_from_uri(&uri)
        .expect("list query")
        .0
}

#[test]
fn list_query_parses_time_range_search_and_sort() {
    let q = parse_list_query(
        "status=new&created_after=2026-12-01T00:00:00Z&q=brute&sort=severity&offset=100",
    );
    assert_eq!(q.status, Some(AlertStatus::New));
    assert_eq!(q.created_after.map(|t| t.to_rfc3339()).as_deref(), Some("2026-12-01T00:00:00+00:00"));
    assert_eq!(q.q.as_deref(), Some("brute"));
    assert!(matches!(q.sort, Some(AlertListSort::Severity)));
    assert_eq!(q.offset, 100);
    assert_eq!(q.limit, 100);

    // Omitted sort = newest first, so a fresh medium alert is never buried
    // behind a page of older criticals.
    let q = parse_list_query("");
    assert!(matches!(
        nanosiem_core::db::repository::AlertSort::from(q.sort.unwrap_or_default()),
        nanosiem_core::db::repository::AlertSort::Newest
    ));
}

#[test]
fn bulk_request_accepts_assign_with_assignee() {
    let req: BulkRequest = serde_json::from_value(json!({
        "ids": [nanosiem_core::typeid::encode(nanosiem_core::typeid::alert::PREFIX, &Uuid::now_v7())],
        "action": "assign",
        "assigned_to": "user_01h455vb4pex5vsknk084sn02q",
    }))
    .expect("bulk assign request");
    assert_eq!(req.action, BulkAction::Assign);
    assert_eq!(req.assigned_to.as_deref(), Some("user_01h455vb4pex5vsknk084sn02q"));
    assert!(req.disposition.is_none());
}

#[test]
fn bulk_actions_need_their_single_alert_permission() {
    assert_eq!(BulkAction::Acknowledge.permission(), permissions::ALERTS_ACKNOWLEDGE);
    assert_eq!(BulkAction::Close.permission(), permissions::ALERTS_CLOSE);
    assert_eq!(BulkAction::Assign.permission(), permissions::ALERTS_ASSIGN);
}

fn user(name: &str, email: &str, status: &str) -> nanosiem_core::auth::User {
    serde_json::from_value(json!({
        "id": nanosiem_core::typeid::encode(nanosiem_core::typeid::user::PREFIX, &Uuid::now_v7()),
        "email": email,
        "name": name,
        "status": status,
        "failed_login_attempts": 0,
        "mfa_enabled": false,
        "mfa_setup_pending": false,
        "created_at": "2026-12-01T00:00:00Z",
        "updated_at": "2026-12-01T00:00:00Z",
    }))
    .expect("user fixture")
}

#[test]
fn assignees_are_active_users_sorted_with_typeids() {
    let out = to_assignees(vec![
        user("zoe", "zoe@example.com", "active"),
        user("", "amy@example.com", "active"),
        user("Gone", "gone@example.com", "disabled"),
    ]);
    let names: Vec<&str> = out.iter().map(|a| a.display_name.as_str()).collect();
    assert_eq!(names, vec!["amy@example.com", "zoe"]);
    assert!(out.iter().all(|a| a.id.starts_with("user_")));
    assert_eq!(out[1].username, "zoe@example.com");
}

// ---- Fable rc15 P2-5: rule_query is detection logic, gated by detections:view ----

fn api_key_auth(perms: &[&str]) -> AuthContext {
    AuthContext::from_api_key(&nanosiem_core::auth::api_key::ApiKeyInfo {
        id: Uuid::now_v7(),
        user_id: Some(Uuid::now_v7()),
        name: "rc15-p2-5".into(),
        permissions: perms.iter().map(ToString::to_string).collect(),
        agent_lane: false,
    })
}

#[test]
fn rule_query_is_withheld_without_detections_view_after_normalization() {
    let query = "class_uid=3002 | risk score=40 entity=user.name";
    let mut alerts = vec![alert_with(json!([{"user": {"name": "jdoe"}}]), Some(query))];
    normalize_alert_page(&mut alerts);
    // Normalization still used the query (the declared `| risk` subject).
    assert_eq!(
        alerts[0].matched_events[0][nanosiem_core::detection::event_envelope::MATCH_ENTITY],
        json!("jdoe")
    );
    let alerts_only = api_key_auth(&[permissions::ALERTS_VIEW]);
    withhold_rule_query_without_detections_view(&alerts_only, &mut alerts);
    assert_eq!(alerts[0].rule_query, None, "alerts:view alone must not read rule logic");
    let body = serde_json::to_value(&alerts[0]).unwrap();
    assert!(body.get("rule_query").is_none_or(|v| v.is_null()), "{body}");
}

#[test]
fn rule_query_is_kept_with_detections_view() {
    let query = "class_uid=3002 | risk score=40 entity=user.name";
    let mut alerts = vec![alert_with(json!([]), Some(query))];
    let both = api_key_auth(&[permissions::ALERTS_VIEW, permissions::DETECTIONS_VIEW]);
    withhold_rule_query_without_detections_view(&both, &mut alerts);
    assert_eq!(alerts[0].rule_query.as_deref(), Some(query));
}

// ---- Fable rc15 P2-7: one parse per distinct rule query per page ----

#[test]
fn normalize_alert_page_parses_each_distinct_rule_query_once() {
    let queries = [
        "class_uid=3002 | risk score=40 entity=user.name",
        "class_uid=1007 | risk score=20 entity=device.hostname",
        "class_uid=4001 | stats count by src_endpoint.ip",
    ];
    let mut alerts: Vec<Alert> = (0..1000)
        .map(|i| {
            alert_with(
                json!([{"user": {"name": format!("u{i}")}, "device": {"hostname": format!("h{i}")}}]),
                Some(queries[i % 3]),
            )
        })
        .collect();
    alerts.push(alert_with(json!([{"user": {"name": "orphan"}}]), None));
    assert_eq!(normalize_alert_page(&mut alerts), 3, "3 rules -> 3 parses, not 1000");

    // Same result as the per-alert path.
    use nanosiem_core::detection::event_envelope::MATCH_ENTITY;
    assert_eq!(alerts[0].matched_events[0][MATCH_ENTITY], json!("u0"));
    assert_eq!(alerts[1].matched_events[0][MATCH_ENTITY], json!("h1"));
    let mut single = alert_with(
        json!([{"user": {"name": "u0"}, "device": {"hostname": "h0"}}]),
        Some(queries[0]),
    );
    normalize_alert_events(&mut single);
    assert_eq!(single.matched_events, alerts[0].matched_events);
}
