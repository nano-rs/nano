// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-4912 (codex P1-1): the unassigned inventory is live source inventory.

use nanosiem_core::auth::api_key::ApiKeyInfo;
use nanosiem_core::auth::permissions;
use uuid::Uuid;

use super::ensure_unassigned_access;
use crate::error::ApiError;
use crate::middleware::AuthContext;

fn api_key(perms: &[&str]) -> AuthContext {
    AuthContext::from_api_key(&ApiKeyInfo {
        id: Uuid::now_v7(),
        user_id: Some(Uuid::now_v7()),
        name: "test".into(),
        permissions: perms.iter().map(ToString::to_string).collect(),
        agent_lane: false,
    })
}

#[test]
fn log_sources_view_alone_is_refused_unassigned_inventory() {
    let err = ensure_unassigned_access(&api_key(&[permissions::LOG_SOURCES_VIEW])).unwrap_err();
    assert!(matches!(err, ApiError::Forbidden(_)), "{err:?}");
}

#[test]
fn inventory_capability_alone_is_refused_without_log_sources_view() {
    let err = ensure_unassigned_access(&api_key(&[permissions::SEARCH_EXECUTE])).unwrap_err();
    assert!(matches!(err, ApiError::Forbidden(_)), "{err:?}");
}

#[test]
fn view_plus_any_inventory_capability_is_admitted() {
    for cap in nanosiem_api_lib::SOURCE_INVENTORY_CAPS {
        assert!(
            ensure_unassigned_access(&api_key(&[permissions::LOG_SOURCES_VIEW, cap])).is_ok(),
            "{cap}"
        );
    }
}

#[test]
fn nano_ocsf_connect_status_and_unassigned_enforce_rbac() {
    use chrono::{Duration, Utc};
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::auth::ScopeSet;
    use nanosiem_parsers::log_sources::connect::{
        connect_statuses, unassigned_sources, ConnectState, ACTIVITY_WINDOW_HOURS,
    };
    use nanosiem_parsers::log_sources::LogSource;
    use serde_json::json;

    let dir = std::env::temp_dir().join(format!("nano_ls_connect_{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let now = Utc::now();
    let ts = (now - Duration::minutes(5)).timestamp_millis();

    let mk = |st: &str, rand: u64| {
        let payload = json!({ "class_uid": 1007, "process": { "name": "sshd" } });
        OcsfRecord {
            id: mint_uuidv8(ts, 1007, 1, rand),
            event_time_ms: ts,
            ingest_time_ms: ts + 3,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: deterministic_source_type_id(st),
            source_type: st.to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        }
    };

    let coord = ManifestCoordinator::open(&dir).unwrap();
    let (meta, _) = write_segment_atomic_with_sidecar(
        &dir.join("c.seg"),
        vec![
            mk("linux_syslog", 1),
            mk("linux_syslog", 2),
            mk("unregistered_app", 3),
            mk("secret_src", 4),
        ],
        WriterConfig {
            segment_id: "c".to_string(),
            ..Default::default()
        },
    )
    .unwrap();
    coord
        .commit_segment(ManifestSegmentEntry::from_meta(&meta, "c.seg".into(), "l0"), None)
        .unwrap();

    let nano = nanosiem_search::NanoOcsfBackend::open(&dir).unwrap();
    let restricted = ScopeSet::from_denied(["secret_src".to_string()].into_iter().collect());

    let activity = nano.source_activity(None, ACTIVITY_WINDOW_HOURS, &restricted, now);
    assert!(activity.iter().any(|a| a.route_key == "linux_syslog" && a.events_24h == 2));
    assert!(activity.iter().any(|a| a.route_key == "unregistered_app" && a.events_24h == 1));
    assert!(activity.iter().all(|a| a.route_key != "secret_src"));

    let known_source = LogSource {
        id: Uuid::now_v7(),
        name: "linux_syslog".to_string(),
        description: None,
        namespace: "default".to_string(),
        timezone: "UTC".to_string(),
        source_type: "routed".to_string(),
        dispatch_source_config_id: None,
        dispatch_source_config_type: None,
        parser_vrl: ".".to_string(),
        output_fields: None,
        extension_vrl: None,
        extension_enabled: false,
        category: None,
        vendor: None,
        product: None,
        icon: None,
        color: None,
        match_field: None,
        match_pattern: None,
        match_values: Some(vec!["linux_syslog".to_string()]),
        validated: true,
        validation_error: None,
        deployed: true,
        deployed_at: Some(now),
        first_deployed_at: Some(now),
        enabled: true,
        auto_heal_enabled: true,
        lifecycle_status: "active".to_string(),
        stale_alert_enabled: false,
        stale_threshold_minutes: 60,
        sampling_ratio: None,
        sampling_exclude_condition: None,
        kind: "log".to_string(),
        enrich_kind: None,
        enrich_source: None,
        target_table: None,
        normalize_vrl: None,
        source_parser_repository_id: None,
        source_parser_path: None,
        source_parser_linked: false,
        created_at: now,
        updated_at: now,
        pipeline_updated_at: None,
    };

    let statuses = connect_statuses(std::slice::from_ref(&known_source), &activity, &[]);
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].state, ConnectState::Receiving);
    assert_eq!(statuses[0].events_24h, 2);
    assert!(statuses[0].last_seen.is_some());

    let unassigned = unassigned_sources(std::slice::from_ref(&known_source), &activity);
    assert_eq!(unassigned.len(), 1);
    assert_eq!(unassigned[0].route_key, "unregistered_app");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn nano_ingestion_history_one_hour_uses_exact_rolling_60m_window() {
    use chrono::{Duration, TimeZone, Utc};
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::auth::ScopeSet;
    use serde_json::json;
    use std::sync::Arc;

    // 18:30 UTC: an event at 17:10 UTC is inside `hour_floor(now) - 1h` (17:00)
    // but OUTSIDE the rolling last 60 minutes `[17:30, 18:30]`.
    // Previously `hourly_source_counts(hours=1)` counted BOTH 17:10 and 18:10,
    // causing `StatusBar` (`sum / 60`) to over-report events/min by up to 2x.
    let now = Utc.with_ymd_and_hms(2026, 11, 10, 18, 30, 0).unwrap();
    let old_in_prev_hour_ms = (now - Duration::minutes(80)).timestamp_millis(); // 17:10
    let recent_in_window_ms = (now - Duration::minutes(20)).timestamp_millis(); // 18:10

    let dir = std::env::temp_dir().join(format!("nano_ing_hist_1h_{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();

    let mk = |ts_ms: i64, rand: u64| {
        let payload = json!({ "class_uid": 1007, "process": { "name": "sshd" } });
        OcsfRecord {
            id: mint_uuidv8(ts_ms, 1007, 1, rand),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 3,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: deterministic_source_type_id("gcp_audit"),
            source_type: "gcp_audit".to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        }
    };

    let coord = ManifestCoordinator::open(&dir).unwrap();
    let (meta1, _) = write_segment_atomic_with_sidecar(
        &dir.join("old.seg"),
        vec![mk(old_in_prev_hour_ms, 1), mk(old_in_prev_hour_ms + 1_000, 2)],
        WriterConfig {
            segment_id: "old".to_string(),
            ..Default::default()
        },
    )
    .unwrap();
    coord
        .commit_segment(ManifestSegmentEntry::from_meta(&meta1, "old.seg".into(), "l0"), None)
        .unwrap();

    let (meta2, _) = write_segment_atomic_with_sidecar(
        &dir.join("new.seg"),
        vec![mk(recent_in_window_ms, 3)],
        WriterConfig {
            segment_id: "new".to_string(),
            ..Default::default()
        },
    )
    .unwrap();
    coord
        .commit_segment(ManifestSegmentEntry::from_meta(&meta2, "new.seg".into(), "l0"), None)
        .unwrap();

    let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
    let pts = crate::handlers::log_sources::nano_ingestion_history(
        &nano,
        1,
        now,
        &ScopeSet::unrestricted(),
    )
    .await
    .unwrap();

    let total: i64 = pts.iter().map(|p| p.count).sum();
    assert_eq!(
        total, 1,
        "hours=1 must count only the 1 event within rolling [now-60m, now], not the 2 events at 17:10: {pts:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
