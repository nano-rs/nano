// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5079: the Detection Finding (2004) events nano writes pass the same
//! validator the Log Sources parser test enforces. The audit emitter and the
//! checked-in fixtures are covered in `nanosiem-core`,
//! `parsers/ocsf_conformance_tests.rs`.

use chrono::{DateTime, Utc};
use serde_json::json;
use uuid::Uuid;

use super::findings::FindingLogger;
use nanosiem_core::schema::ocsf_validation::{ocsf_validation_version, validate_ocsf_event};

fn assert_valid(label: &str, event: &serde_json::Value) {
    let result = validate_ocsf_event(event);
    assert!(result.valid, "{label}: {:#?}\n{event:#}", result.errors);
    assert_eq!(
        event["metadata"]["version"],
        ocsf_validation_version(),
        "{label} must declare the OCSF version it was written for"
    );
}

fn at() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-06-06T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn finding_metadata() -> serde_json::Value {
    json!({
        "signal_type": "detection_match",
        "rule_id": "rule-abc-123",
        "rule_name": "Suspicious Login",
        "rule_query": "user=admin failed",
        "severity": "high",
        "rule_mode": "live",
        "mitre_tactics": ["TA0001"],
        "mitre_techniques": ["T1078"],
        "alert_id": null,
        "matched_event_count": 3,
        "matched_events_sample": [],
        "realtime": false,
        "raw_risk_score": 50,
        "risk_score": 75,
        "risk_entity": "10.0.0.5",
        "risk_entity_field": "src_ip",
        "risk_entity_type": "ip",
        "risk_factors": ["off-hours"]
    })
}

#[test]
fn detection_findings_validate() {
    let mut cases = vec![("base", finding_metadata())];
    let mut alert = finding_metadata();
    alert["alert_id"] = json!(Uuid::now_v7().to_string());
    cases.push(("with alert", alert));
    for (entity, kind) in [
        ("alice", "user"),
        ("ws-01", "host"),
        ("d41d8cd98f00b204e9800998ecf8427e", "hash"),
        ("evil.example", "domain"),
        ("thing", "other"),
    ] {
        let mut metadata = finding_metadata();
        metadata["risk_entity"] = json!(entity);
        metadata["risk_entity_type"] = json!(kind);
        cases.push(("entity", metadata));
    }
    for severity in ["critical", "medium", "low", "info", "unknown"] {
        let mut metadata = finding_metadata();
        metadata["severity"] = json!(severity);
        cases.push(("severity", metadata));
    }
    for (label, metadata) in cases {
        let event = FindingLogger::build_ocsf_finding_event(&metadata, "Suspicious Login", at());
        assert_valid(label, &event);
    }
}
