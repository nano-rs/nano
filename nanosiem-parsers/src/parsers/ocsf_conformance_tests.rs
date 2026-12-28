// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5079: everything nano itself writes as OCSF passes the same validator
//! the Log Sources parser test enforces — the audit (API Activity 6003)
//! emitter and the checked-in OCSF fixtures. The Detection Finding (2004)
//! emitter is checked in `nanosiem-rules`, `detection/ocsf_conformance_tests.rs`.

use chrono::{DateTime, Utc};
use serde_json::json;
use uuid::Uuid;

use nanosiem_core::audit::{AuditEvent, AuditSource};
use crate::parsers::{ocsf_validation_version, validate_ocsf_event};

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

#[test]
fn audit_api_activity_events_validate() {
    let cases = [
        (
            "full",
            AuditEvent::builder(AuditSource::Auth, "login")
                .actor(Some(Uuid::now_v7()), Some("alice".into()))
                .api_key(Some(Uuid::now_v7()), Some("ci-bot".into()))
                .resource("session", Some(Uuid::now_v7()), Some("web".into()))
                .client(Some("198.51.100.7".into()), Some("curl/8".into()))
                .details(json!({"reason": "ok"}))
                .build(),
        ),
        (
            "failure, no client",
            AuditEvent::builder(AuditSource::Auth, "login")
                .actor(None, Some("bob".into()))
                .success(false)
                .build(),
        ),
        (
            "type-only resource",
            AuditEvent::builder(AuditSource::Mitre, "mitre_catalog_synced")
                .resource("mitre_catalog", None, None)
                .build(),
        ),
        (
            "system actor",
            AuditEvent::builder(AuditSource::Auth, "system_initialized").build(),
        ),
    ];
    for (label, event) in cases {
        assert_valid(label, &event.to_ocsf_event(at()));
    }
}

#[test]
fn checked_in_ocsf_fixtures_validate() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../clickhouse/ocsf/fixtures");
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let event: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_valid(&path.display().to_string(), &event);
        seen += 1;
    }
    assert!(seen >= 6, "fixtures found: {seen}");
}
