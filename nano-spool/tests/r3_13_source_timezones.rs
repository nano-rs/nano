// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 #13 (R2 D10): `log_sources.timezone`, pushed by the API to
//! `PUT /internal/sources/timezones`, takes effect in nanostore parsing: a zone-less device
//! timestamp is stored in true UTC, including when the parser's VRL parses it itself.

use chrono::DateTime;
use nano_spool::ingest::{serve_with_config, IngestServerConfig, ParserRegistry};
use serde_json::{json, Value};
use std::sync::Arc;

const INTERNAL: &str = "r3-13-internal";

fn ms(rfc3339: &str) -> i64 {
    DateTime::parse_from_rfc3339(rfc3339).unwrap().timestamp_millis()
}

/// A parser with NO `default_timezone`, whose VRL parses the zone-less time itself.
fn registry() -> Arc<ParserRegistry> {
    let tmp = tempfile::tempdir().unwrap();
    let pdir = tmp.path().join("acme_fw");
    std::fs::create_dir_all(&pdir).unwrap();
    std::fs::write(
        pdir.join("parser.yaml"),
        r#"
name: acme_fw
ocsf_version: "1.10.0"
match_values:
  - acme_fw
parser_vrl: |
  parsed = parse_json!(.message)
  .class_uid = 6002
  .category_uid = 6
  .activity_id = 99
  .type_uid = 600299
  .time = to_unix_timestamp(parse_timestamp!(parsed.ts, "%Y-%m-%d %H:%M:%S"), unit: "milliseconds")
  .message = parsed.msg
"#,
    )
    .unwrap();
    let (reg, rep) = ParserRegistry::load_from_dir(tmp.path()).unwrap();
    assert_eq!(rep.compiled_ok, 1, "{rep:?}");
    Arc::new(reg)
}

const RAW: &str = r#"{"ts":"2026-07-15 12:00:00","msg":"local noon"}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_13_pushed_source_timezone_applies_and_bad_zones_change_nothing() {
    let reg = registry();
    let ingest = ms("2026-07-15T18:00:00Z");
    // No zone configured: the device's local noon is read as UTC noon (the bug D10 describes
    // for sources whose devices log local time).
    assert_eq!(reg.parse_raw(Some("acme_fw"), RAW, ingest, 0).event_time_ms, ms("2026-07-15T12:00:00Z"));

    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&reg),
        None,
        IngestServerConfig {
            internal_control_token: Some(INTERNAL.to_string()),
            allow_unauthenticated_internal: false,
            ..IngestServerConfig::for_unauthenticated_tests()
        },
    )
    .await
    .unwrap();
    let url = format!("{}/internal/sources/timezones", server.base_url());
    let client = reqwest::Client::new();
    let put = |body: Value, token: Option<&'static str>| {
        let mut req = client.put(&url).json(&body);
        if let Some(t) = token {
            req = req.header("X-Nano-Internal-Token", t);
        }
        req.send()
    };

    // Without the internal token: refused.
    let r = put(json!({ "timezones": { "acme_fw": "America/New_York" } }), None).await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
    assert!(reg.source_timezone("acme_fw").is_none());

    // The API's push (source types are case-insensitive).
    let r = put(json!({ "timezones": { "ACME_FW": "America/New_York" } }), Some(INTERNAL)).await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["applied"], json!(1));
    // Noon EDT (-04:00, daylight saving) is 16:00Z.
    assert_eq!(reg.parse_raw(Some("acme_fw"), RAW, ingest, 0).event_time_ms, ms("2026-07-15T16:00:00Z"));
    // January: noon EST (-05:00) is 17:00Z.
    let jan = r#"{"ts":"2026-01-15 12:00:00","msg":"winter"}"#;
    assert_eq!(
        reg.parse_raw(Some("acme_fw"), jan, ms("2026-01-15T18:00:00Z"), 0).event_time_ms,
        ms("2026-01-15T17:00:00Z")
    );

    // One unknown zone: 422 naming it, and the previous map stays in force.
    let r = put(
        json!({ "timezones": { "acme_fw": "Asia/Tokyo", "other": "Mars/Olympus_Mons" } }),
        Some(INTERNAL),
    )
    .await
    .unwrap();
    assert_eq!(r.status().as_u16(), 422);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["rejected"][0]["timezone"], json!("Mars/Olympus_Mons"), "{body}");
    assert_eq!(reg.parse_raw(Some("acme_fw"), RAW, ingest, 0).event_time_ms, ms("2026-07-15T16:00:00Z"));

    // A fixed offset works too, and an empty map clears the override.
    let r = put(json!({ "timezones": { "acme_fw": "+09:00" } }), Some(INTERNAL)).await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(reg.parse_raw(Some("acme_fw"), RAW, ingest, 0).event_time_ms, ms("2026-07-15T03:00:00Z"));
    let r = put(json!({ "timezones": {} }), Some(INTERNAL)).await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(reg.parse_raw(Some("acme_fw"), RAW, ingest, 0).event_time_ms, ms("2026-07-15T12:00:00Z"));

    server.shutdown().await;
}

/// Wave 6B (a6-16): a PUT is persisted under the control-state dir, and a restarted node
/// (fresh registry, same dir) applies the zone before the API pushes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w6b_pushed_zones_survive_a_restart() {
    let state = tempfile::tempdir().unwrap();
    let cfg = || IngestServerConfig {
        internal_control_token: Some(INTERNAL.to_string()),
        allow_unauthenticated_internal: false,
        control_state_dir: Some(state.path().to_path_buf()),
        ..IngestServerConfig::for_unauthenticated_tests()
    };
    let reg = registry();
    let server = serve_with_config("127.0.0.1:0".parse().unwrap(), Arc::clone(&reg), None, cfg())
        .await
        .unwrap();
    let r = reqwest::Client::new()
        .put(format!("{}/internal/sources/timezones", server.base_url()))
        .header("X-Nano-Internal-Token", INTERNAL)
        .json(&json!({ "timezones": { "acme_fw": "America/New_York" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["persisted"], json!(true));
    server.shutdown().await;

    // "Restart": a new registry with no zones, the same control-state dir.
    let reg2 = registry();
    assert!(reg2.source_timezone("acme_fw").is_none());
    let server2 = serve_with_config("127.0.0.1:0".parse().unwrap(), Arc::clone(&reg2), None, cfg())
        .await
        .unwrap();
    let ingest = ms("2026-07-15T18:00:00Z");
    assert_eq!(reg2.parse_raw(Some("acme_fw"), RAW, ingest, 0).event_time_ms, ms("2026-07-15T16:00:00Z"));
    server2.shutdown().await;
}
