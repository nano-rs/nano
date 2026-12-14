// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure tests for `GET /api/log-sources/ingest-endpoint` derivation (NAN-4922).

use super::*;

fn req<'a>(host: Option<&'a str>) -> RequestOrigin<'a> {
    RequestOrigin { host, ..Default::default() }
}

#[test]
fn edge_urls_follow_the_browser_origin_and_keep_its_port() {
    let e = derive_ingest_endpoint(&IngestEndpointConfig::default(), &req(Some("siem.example.com:5173")), TokenDelivery::SharedVolume);
    assert!(!e.configured);
    assert_eq!(e.base_url, "http://siem.example.com:5173");
    assert_eq!(e.hostname, "siem.example.com");
    assert_eq!(e.nano_https_url, "http://siem.example.com:5173/ingest");
    assert_eq!(e.direct_ocsf_url, "http://siem.example.com:5173/v1/direct-ocsf");
    assert_eq!(e.otlp_logs_url, "http://siem.example.com:5173/otlp/v1/logs");
    assert_eq!(e.otlp_traces_url, "http://siem.example.com:5173/otlp/v1/traces");
    assert_eq!(e.otlp_metrics_url, "http://siem.example.com:5173/otlp/v1/metrics");
    // HEC has no edge path: Vector's listener, which authenticates the token itself.
    assert_eq!(e.hec_url, "http://siem.example.com:8088");
    assert_eq!(e.hec_event_url, "http://siem.example.com:8088/services/collector/event");
    assert_eq!(e.hec_health_url, "http://siem.example.com:8088/services/collector/health");
    assert_eq!(e.token_delivery, TokenDelivery::SharedVolume);
}

#[test]
fn never_returns_raw_vector_http_or_otlp_ports() {
    for host in ["siem.example", "siem.example:443", "10.0.0.5:8443"] {
        let e = derive_ingest_endpoint(&IngestEndpointConfig::default(), &req(Some(host)), TokenDelivery::None);
        for url in [&e.nano_https_url, &e.otlp_logs_url, &e.otlp_traces_url, &e.otlp_metrics_url] {
            assert!(!url.contains(":8080") && !url.contains(":4318"), "{url}");
        }
    }
}

#[test]
fn tls_edge_from_forwarded_proto_drops_the_default_port() {
    let r = RequestOrigin { host: Some("siem.example:443"), forwarded_proto: Some("https"), ..Default::default() };
    let e = derive_ingest_endpoint(&IngestEndpointConfig::default(), &r, TokenDelivery::None);
    assert_eq!(e.base_url, "https://siem.example");
    assert_eq!(e.scheme, "https");
    assert_eq!(e.nano_https_url, "https://siem.example/ingest");
    assert_eq!(e.otlp_logs_url, "https://siem.example/otlp/v1/logs");
}

#[test]
fn forwarded_host_wins_over_host() {
    let r = RequestOrigin { host: Some("nano-api:3000"), forwarded_host: Some("siem.example:8443"), forwarded_proto: Some("https") };
    let e = derive_ingest_endpoint(&IngestEndpointConfig::default(), &r, TokenDelivery::None);
    assert_eq!(e.base_url, "https://siem.example:8443");
}

#[test]
fn configured_origin_wins_nano_variable_first() {
    let config = IngestEndpointConfig {
        public_base_url: Some("HTTPS://Ingest.Example.com/".into()),
        base_url: Some("http://other.example".into()),
        hec_port: Some("18088".into()),
        hec_scheme: Some("https".into()),
        ..Default::default()
    };
    let e = derive_ingest_endpoint(&config, &req(Some("req.host:5173")), TokenDelivery::None);
    assert!(e.configured);
    assert_eq!(e.base_url, "https://ingest.example.com");
    assert_eq!(e.nano_https_url, "https://ingest.example.com/ingest");
    assert_eq!(e.hec_url, "https://ingest.example.com:18088");
    let only_base = IngestEndpointConfig { base_url: Some("https://siem.example:8443".into()), ..Default::default() };
    let e = derive_ingest_endpoint(&only_base, &req(Some("x")), TokenDelivery::None);
    assert_eq!(e.otlp_logs_url, "https://siem.example:8443/otlp/v1/logs");
}

#[test]
fn invalid_configured_origin_falls_back_to_the_request() {
    for bad in ["siem.example", "ftp://x.com", "https://x.com/path", "https://user@x.com", "https://x.com:99999", "https://a b", ""] {
        let config = IngestEndpointConfig { public_base_url: Some(bad.into()), ..Default::default() };
        let e = derive_ingest_endpoint(&config, &req(Some("req.host")), TokenDelivery::None);
        assert!(!e.configured, "{bad}");
        assert_eq!(e.base_url, "http://req.host", "{bad}");
    }
}

#[test]
fn hostile_or_missing_request_host_falls_back_to_localhost() {
    for bad in [None, Some("evil.com/\"><script>"), Some(""), Some("a b:80"), Some("h:notaport")] {
        let e = derive_ingest_endpoint(&IngestEndpointConfig::default(), &req(bad), TokenDelivery::None);
        assert_eq!(e.base_url, "http://localhost", "{bad:?}");
    }
}

#[test]
fn ipv6_and_ipv4_hosts() {
    assert_eq!(host_from_header("[::1]:3000").as_deref(), Some("[::1]"));
    assert_eq!(parse_authority("[::1]:3000"), Some(("[::1]".into(), Some(3000))));
    assert_eq!(host_from_header("10.0.0.5:3000").as_deref(), Some("10.0.0.5"));
    assert_eq!(host_from_header("[not-v6]:1"), None);
}

#[test]
fn bad_hec_port_and_scheme_use_defaults() {
    let config = IngestEndpointConfig { hec_port: Some("0".into()), hec_scheme: Some("ftp".into()), ..Default::default() };
    let e = derive_ingest_endpoint(&config, &req(Some("h")), TokenDelivery::None);
    assert_eq!(e.hec_url, "http://h:8088");
}

#[test]
fn nano_spool_defaults_hec_port_to_18080_and_honors_explicit_override() {
    let spool_default = IngestEndpointConfig { nano_ocsf_mode: true, ..Default::default() };
    let e = derive_ingest_endpoint(&spool_default, &req(Some("siem.example.com:8080")), TokenDelivery::Http);
    assert_eq!(e.hec_url, "http://siem.example.com:18080");
    assert_eq!(e.hec_event_url, "http://siem.example.com:18080/services/collector/event");
    assert_eq!(e.hec_health_url, "http://siem.example.com:18080/services/collector/health");

    // Invalid hec_port falls back to 18080 on nano/spool (never 8088).
    let spool_bad_port = IngestEndpointConfig {
        hec_port: Some("0".into()),
        nano_ocsf_mode: true,
        ..Default::default()
    };
    let e_bad = derive_ingest_endpoint(&spool_bad_port, &req(Some("h")), TokenDelivery::Http);
    assert_eq!(e_bad.hec_url, "http://h:18080");

    // Explicit NANO_INGEST_HEC_PORT / NANO_INGEST_PUBLIC_BASE_URL still override cleanly.
    let spool_override = IngestEndpointConfig {
        public_base_url: Some("https://ingest.example.com:18443".into()),
        hec_port: Some("18443".into()),
        hec_scheme: Some("https".into()),
        nano_ocsf_mode: true,
        ..Default::default()
    };
    let e_ov = derive_ingest_endpoint(&spool_override, &req(Some("localhost:8080")), TokenDelivery::Http);
    assert!(e_ov.configured);
    assert_eq!(e_ov.base_url, "https://ingest.example.com:18443");
    assert_eq!(e_ov.nano_https_url, "https://ingest.example.com:18443/ingest");
    assert_eq!(e_ov.direct_ocsf_url, "https://ingest.example.com:18443/v1/direct-ocsf");
    assert_eq!(e_ov.hec_url, "https://ingest.example.com:18443");
}

#[test]
fn json_field_names() {
    let v = serde_json::to_value(derive_ingest_endpoint(&IngestEndpointConfig::default(), &req(Some("h")), TokenDelivery::SharedVolume)).unwrap();
    for k in ["base_url", "hostname", "scheme", "hec_url", "hec_event_url", "hec_health_url", "nano_https_url",
        "direct_ocsf_url", "otlp_logs_url", "otlp_traces_url", "otlp_metrics_url", "configured", "token_delivery"] {
        assert!(v.get(k).is_some(), "missing {k}");
    }
    assert_eq!(v["token_delivery"], "shared_volume");
}

#[tokio::test]
async fn health_series_nano_ocsf_reads_segment_headers_and_enforces_rbac() {
    use chrono::{Duration, Utc};
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::auth::ScopeSet;
    use nanosiem_core::log_sources::LogSource;
    use serde_json::json;
    use std::sync::Arc;
    use uuid::Uuid;

    let dir = std::env::temp_dir().join(format!(
        "nano_ocsf_health_series_{}",
        Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let now = Utc::now();
    let base_ms = (now - Duration::minutes(10)).timestamp_millis();
    let sysmon_stid = deterministic_source_type_id("windows_sysmon");
    let secret_stid = deterministic_source_type_id("hr_payroll");

    let make_rec = |offset_ms: i64, st: &str, stid: u16, rand: u64| {
        let payload = json!({ "class_uid": 1007, "process": { "name": "cmd.exe" } });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        OcsfRecord {
            id: mint_uuidv8(base_ms + offset_ms, 1007, 1, rand),
            event_time_ms: base_ms + offset_ms,
            ingest_time_ms: base_ms + offset_ms + 5,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: stid,
            source_type: st.to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    };

    let coord = ManifestCoordinator::open(&dir).unwrap();
    let (meta, _) = write_segment_atomic_with_sidecar(
        &dir.join("hs_seg.seg"),
        vec![
            make_rec(1_000, "windows_sysmon", sysmon_stid, 1),
            make_rec(2_000, "windows_sysmon", sysmon_stid, 2),
            make_rec(3_000, "hr_payroll", secret_stid, 3),
        ],
        WriterConfig {
            segment_id: "hs_seg".to_string(),
            ..Default::default()
        },
    )
    .unwrap();
    coord
        .commit_segment(
            ManifestSegmentEntry::from_meta(&meta, "hs_seg.seg".to_string(), "l0"),
            None,
        )
        .unwrap();

    let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
    let restricted = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());

    let sysmon_id = Uuid::now_v7();
    let secret_id = Uuid::now_v7();
    let make_typed = |id: Uuid, name: &str| -> LogSource {
        LogSource {
            id,
            name: name.to_string(),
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
            match_values: Some(vec![name.to_string()]),
            validated: true,
            validation_error: None,
            deployed: true,
            deployed_at: Some(now),
            enabled: true,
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
        }
    };
    let sources = vec![
        make_typed(sysmon_id, "windows_sysmon"),
        make_typed(secret_id, "hr_payroll"),
    ];

    // Also verify header-only O(segments) LogSourceHealth respects ScopeSet RBAC!
    let sysmon_health = nano.log_source_health(&sources[0], &restricted, now);
    assert_eq!(sysmon_health.total_events, 2);
    assert_eq!(sysmon_health.events_last_24h, 2);
    assert_eq!(
        sysmon_health.health_status,
        nanosiem_core::log_sources::HealthStatus::Healthy
    );
    let secret_health = nano.log_source_health(&sources[1], &restricted, now);
    assert_eq!(secret_health.total_events, 0);
    assert_eq!(
        secret_health.health_status,
        nanosiem_core::log_sources::HealthStatus::NoData
    );

    let series = health_series_nano_ocsf(&nano, &sources, 24, &restricted, now)
        .await
        .unwrap();
    assert_eq!(series.len(), 2);

    let sysmon_s = series.iter().find(|s| s.log_source_id == sysmon_id).unwrap();
    let sysmon_sum: i64 = sysmon_s.points.iter().map(|p| p.events).sum();
    assert_eq!(sysmon_sum, 2);
    assert!(sysmon_s.last_event_at.is_some());

    let secret_s = series.iter().find(|s| s.log_source_id == secret_id).unwrap();
    let secret_sum: i64 = secret_s.points.iter().map(|p| p.events).sum();
    assert_eq!(secret_sum, 0, "denied hr_payroll must read 0 events in health series");
    assert!(secret_s.last_event_at.is_none());

    let _ = std::fs::remove_dir_all(&dir);
}
