// SPDX-License-Identifier: AGPL-3.0-or-later

//! Wave 4B P1: the pre-parse quota estimate on `/ingest`.
//! - A pretty-printed single JSON object is one event, not one per line.
//! - Requests refused before storing anything (backpressure, bucket fan-out cap) refund their
//!   byte charge, so they never leave byte debt that refuses the next valid request.

use nano_spool::ingest::{
    serve_with_config, FallibleIngestSink, IngestServerConfig, ParserRegistry,
};
use nano_spool::types::OcsfRecord;
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const TOKEN: &str = "w4b-token";

fn cfg() -> IngestServerConfig {
    IngestServerConfig {
        ingest_tokens: vec![TOKEN.to_string()],
        allow_unauthenticated_ingest: false,
        allow_static_key_tenant_header: true,
        ..IngestServerConfig::for_unauthenticated_tests()
    }
}

fn ok_sink() -> FallibleIngestSink {
    Arc::new(|_batch: Vec<OcsfRecord>| -> anyhow::Result<()> { Ok(()) })
}

async fn post(client: &reqwest::Client, base: &str, body: String) -> u16 {
    client
        .post(format!("{base}/ingest"))
        .header("X-Nano-Ingest-Token", TOKEN)
        .header("X-Tenant-Id", "tenant-q")
        .body(body)
        .send()
        .await
        .map(|r| r.status().as_u16())
        .unwrap_or(0)
}

fn event(i: usize, time_ms: i64, pad: usize) -> serde_json::Value {
    json!({
        "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": time_ms,
        "device": { "hostname": format!("h{}", i % 7) },
        "process": { "name": "w4b", "cmd_line": format!("w4b-{i} {}", "x".repeat(pad)) },
        "metadata": { "version": "1.10.0", "log_source": "w4b" }
    })
}

fn ndjson(n: usize, time_ms: impl Fn(usize) -> i64, pad: usize) -> String {
    let mut s = String::new();
    for i in 0..n {
        s.push_str(&serde_json::to_string(&event(i, time_ms(i), pad)).unwrap());
        s.push('\n');
    }
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w4b_pretty_printed_single_object_is_not_counted_per_line() {
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            fallible_sink: Some(ok_sink()),
            tenant_max_eps: 2,
            tenant_burst_secs: 1,
            ..cfg()
        },
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp_millis();
    // Use one of the two tokens so the bucket is no longer full.
    assert_eq!(post(&client, &base, ndjson(1, |_| now, 4)).await, 200);
    let pretty = serde_json::to_string_pretty(&event(1, now, 4)).unwrap();
    assert!(pretty.lines().count() > 10, "the payload really is multi-line");
    let code = post(&client, &base, pretty).await;
    server.shutdown().await;
    assert_eq!(code, 200, "a 1-event pretty-printed object was refused by the per-line estimate");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w4b_bucket_cap_rejection_refunds_its_bytes() {
    // 10 KB/s x 60 s burst = 600 KB of byte tokens; refill is negligible during the test.
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            fallible_sink: Some(ok_sink()),
            tenant_max_bytes_per_sec: 10_000,
            tenant_burst_secs: 60,
            ..cfg()
        },
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp_millis();
    // ~400 KB spread over 300 UTC days: refused by the (class, day) fan-out cap.
    let spray = ndjson(1_200, |i| now - (i as i64 % 300) * 86_400_000 - 60_000, 200);
    assert!(spray.len() > 350_000 && spray.len() < 600_000, "{}", spray.len());
    assert_eq!(post(&client, &base, spray).await, 422);
    // ~350 KB of current events: fits only if the 422 left no byte debt.
    let follow = ndjson(1_000, |_| now, 200);
    assert!(follow.len() > 250_000);
    let code = post(&client, &base, follow).await;
    server.shutdown().await;
    assert_eq!(code, 200, "the 422 request's bytes were still charged");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w4b_backpressure_rejection_refunds_its_bytes() {
    let hold = Arc::new(AtomicBool::new(true));
    let hold_c = Arc::clone(&hold);
    let sink: FallibleIngestSink = Arc::new(move |_batch: Vec<OcsfRecord>| -> anyhow::Result<()> {
        while hold_c.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    });
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            fallible_sink: Some(sink),
            max_inflight_batches: 1,
            tenant_max_bytes_per_sec: 10_000,
            tenant_burst_secs: 60,
            ..cfg()
        },
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp_millis();
    // Request 1 holds the only permit in the sink.
    let (c1, b1) = (client.clone(), base.clone());
    let first = tokio::spawn(async move { post(&c1, &b1, ndjson(1, |_| now, 4)).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Request 2 (~350 KB) is refused for backpressure.
    let big = ndjson(1_000, |_| now, 200);
    assert_eq!(post(&client, &base, big.clone()).await, 429);
    hold.store(false, Ordering::Release);
    assert_eq!(first.await.unwrap(), 200);
    // Request 3 (~350 KB) fits only if request 2 left no byte debt.
    let code = post(&client, &base, big).await;
    server.shutdown().await;
    assert_eq!(code, 200, "the backpressure-refused request's bytes were still charged");
}
