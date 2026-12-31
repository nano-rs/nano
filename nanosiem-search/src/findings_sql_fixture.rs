// SPDX-License-Identifier: AGPL-3.0-or-later

//! Test fixture (NAN-6308), also used by nanosiem-api: a store with one finding
//! per tenant, and the callers whose SQL may or may not read it.

use nano_spool::ingest::deterministic_source_type_id;
use nano_spool::storage::{
    write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::path::PathBuf;

pub const ENCLAVE: &str = "01945000-0000-7000-8000-0000000063a8";
pub const TENANT_REFUSAL: &str = "not available to users of one tenant";

pub const NAMED: &str = "SELECT COUNT(*) AS cnt FROM ocsf_detection_finding";
/// The same findings without their view name.
pub const UNNAMED: [&str; 2] = [
    "SELECT COUNT(*) AS cnt FROM ocsf_events WHERE class_uid = 2004",
    "WITH f AS (SELECT class_uid AS c FROM ocsf_events) SELECT COUNT(*) AS cnt FROM f WHERE c = 2004",
];
pub const LOGS: &str = "SELECT COUNT(*) AS cnt FROM ocsf_events WHERE class_uid = 1007";

/// `(who, tenant, may read findings in SQL)`; all of them hold `detections:view`.
pub const CALLERS: [(&str, Option<&str>, bool); 3] = [
    ("tenant user", Some("acme"), false),
    ("enclave operator", Some(ENCLAVE), true),
    ("analyst", None, true),
];

pub fn roles(tenant: Option<&str>) -> Vec<String> {
    let mut roles = vec!["analyst".to_string()];
    roles.extend(tenant.map(|t| format!("tenant:{t}")));
    roles
}

/// The enclave id is process-wide, so `test` (its full path) runs again in a
/// process of its own. True inside that process: run the test body there.
pub fn in_enclave_process(test: &str) -> bool {
    if std::env::var("NANO_ENCLAVE_ID").as_deref() == Ok(ENCLAVE) {
        return true;
    }
    let name = test.split_once("::").unwrap().1;
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env("NANO_ENCLAVE_ID", ENCLAVE)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && text.contains("1 passed"), "{text}\n{errors}");
    false
}

/// A store with one finding and one process event for each tenant.
pub fn store() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nano_findings_sql_{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let coord = ManifestCoordinator::open(&dir).unwrap();
    let at = chrono::Utc::now().timestamp_millis() - 60_000;
    let mut n = 0;
    for tenant in ["acme", ENCLAVE, "default"] {
        for (class_uid, source) in [(2004, "detection_finding"), (1007, "windows_sysmon")] {
            n += 1;
            // Without its origin, a finding is hidden from callers without `audit:view`.
            let payload = json!({
                "class_uid": class_uid,
                "finding_info": { "title": "Shared DCSync" },
                "unmapped": { "origin_source_types": ["windows_sysmon"] },
            });
            let record = OcsfRecord {
                id: mint_uuidv8(at, class_uid, 1, n),
                event_time_ms: at,
                ingest_time_ms: at,
                class_uid,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: deterministic_source_type_id(source),
                source_type: source.to_string(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            };
            let file = format!("seg_{n}.seg");
            let config = WriterConfig {
                segment_id: format!("seg_{n}"),
                tenant_id: tenant.to_string(),
                ..Default::default()
            };
            let (meta, _) =
                write_segment_atomic_with_sidecar(&dir.join(&file), vec![record], config).unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, file, "l0"), None)
                .unwrap();
        }
    }
    dir
}
