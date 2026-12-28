// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6178: what `/ingest` makes of the awkward line shapes. A line is parsed as JSON at most once
//! before the parsers run; these results were recorded while it was still parsed up to four times.

use nano_spool::ingest::server::{serve_with_config, IngestServerConfig};
use nano_spool::ingest::ParserRegistry;
use std::sync::{Arc, Mutex};

const MAX_EVENT_BYTES: usize = 2_000;

fn lines() -> Vec<(&'static str, String)> {
    let long = "y".repeat(MAX_EVENT_BYTES + 1);
    vec![
        ("plain text", "Dec 25 10:00:00 host sshd[1]: Failed password for root".into()),
        ("JSON", r#"{"a":1,"b":"two"}"#.into()),
        ("JSON array", r#"[1,2,3]"#.into()),
        ("broken JSON", r#"{"a":1,"b":"#.into()),
        ("broken JSON array", r#"[1,2"#.into()),
        ("trailing text", r#"{"message":"m"} tail"#.into()),
        ("NUL byte", "abc\0def".into()),
        ("lone surrogate", r#"{"message":"\ud800","k":1}"#.into()),
        ("single message", r#"{"message":"inner text"}"#.into()),
        ("transport envelope", r#"{"message":"inner","timestamp":"2026-12-24T10:00:00Z","source_type":"custom_app"}"#.into()),
        ("envelope around JSON", r#"{"message":"{\"x\":1,\"y\":2}","source_type":"custom_app","timestamp":1766570400}"#.into()),
        ("event with a message field", r#"{"message":"m","level":"warn","code":7,"nested":{"k":"v"}}"#.into()),
        ("idempotency key", r#"{"idempotency_key":"key-1","k":"v"}"#.into()),
        ("message and key", r#"{"idempotency_key":"key-2","message":"m","k":"v"}"#.into()),
        ("records batch", r#"{"records":[{"a":1},"text",{"message":"in batch"}]}"#.into()),
        ("Records batch", r#"{"Records":[{"a":1},{"a":2}]}"#.into()),
        ("nested batch", r#"{"records":[{"records":[{"a":1},{"a":2}]}]}"#.into()),
        ("empty batch", r#"{"records":[],"k":1}"#.into()),
        ("records that is no list", r#"{"records":5,"message":"m","k":1}"#.into()),
        ("docker", r#"{"log":"from docker\n","stream":"stdout","time":"2026-12-24T10:00:00Z"}"#.into()),
        ("docker in docker", r#"{"log":"{\"log\":\"deep\",\"stream\":\"stderr\",\"time\":\"2026-12-24T09:00:00Z\"}","stream":"stdout","time":"2026-12-24T10:00:00Z"}"#.into()),
        ("message in docker", r#"{"log":"{\"message\":\"deep\"}","stream":"stdout","time":"2026-12-24T10:00:00Z"}"#.into()),
        ("filebeat", r#"{"@timestamp":"2026-12-24T10:00:00Z","host":"h1","message":"from beat"}"#.into()),
        ("cribl", r#"{"_raw":"from cribl","_time":1766570400,"host":"h1"}"#.into()),
        ("CRI", "2026-12-24T10:00:00Z stdout F from cri".into()),
        ("cloudtrail", r#"{"eventVersion":"1.08","eventSource":"s3.amazonaws.com","eventName":"GetObject","awsRegion":"us-east-1"}"#.into()),
        ("oversize text", long.clone()),
        ("oversize message", format!(r#"{{"message":"{long}"}}"#)),
        ("oversize batch of small events", format!(r#"{{"records":[{}]}}"#, vec![r#"{"a":"0123456789"}"#; 120].join(","))),
        ("duplicate keys", r#"{"message":"one","message":"two","k":1}"#.into()),
        ("huge number", r#"{"message":"m","n":1e999}"#.into()),
    ]
}

/// Response, stored event count and a digest of the stored events for each line, sent alone and as
/// the second line of a batch (two code paths). Ids and receive times are left out.
#[tokio::test(flavor = "multi_thread")]
async fn awkward_lines_keep_their_meaning() {
    let stored: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = Arc::clone(&stored);
    let cfg = IngestServerConfig {
        ingest_tokens: vec!["ext".into()],
        allow_unauthenticated_ingest: false,
        fallible_sink: Some(Arc::new(move |batch| {
            for mut r in batch {
                let time = if (r.event_time_ms - r.ingest_time_ms).abs() < 60_000 { 0 } else { r.event_time_ms };
                let obj = r.payload.as_object_mut().unwrap();
                for k in ["time", "metadata", "ingest_time"] {
                    obj.remove(k);
                }
                sink.lock().unwrap().push(format!("{}|{}|{time}|{}|{}", r.source_type, r.class_uid, r.wire_bytes, r.payload));
            }
            Ok(())
        })),
        ..IngestServerConfig::default()
    };
    let registry = ParserRegistry::new();
    let mut policy = registry.dirty_data_policy();
    policy.max_event_bytes = MAX_EVENT_BYTES;
    let registry = Arc::new(registry.with_dirty_data_policy(policy));
    let server = serve_with_config("127.0.0.1:0".parse().unwrap(), registry, None, cfg)
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let mut seen = String::new();
    let bodies = lines().into_iter().flat_map(|(name, line)| {
        [(name.to_string(), line.clone()), (format!("{name}, second line"), format!("first line\n{line}"))]
    });
    for (name, body) in bodies {
        let resp = client
            .post(format!("{}/ingest", server.base_url()))
            .header("authorization", "Bearer ext")
            .body(body)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let mut body: serde_json::Value = resp.json().await.unwrap();
        body.as_object_mut().unwrap().retain(|_, v| v.is_number());
        let events = std::mem::take(&mut *stored.lock().unwrap());
        let digest = xxhash_rust::xxh3::xxh3_64(events.join("\n").as_bytes());
        seen += &format!("{name}: {status} {body} {} events {digest:016x}\n", events.len());
    }
    server.shutdown().await;
    let pinned = include_str!("fixtures/ingest_line_shapes.txt");
    assert_eq!(seen, pinned, "\n--- got ---\n{seen}");
}
