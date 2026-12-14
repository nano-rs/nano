// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2, lane D: noisy neighbor / multi-tenant blast radius (end-to-end attacks).
//!
//! Tenant A attacks a shared resource; each `r2_bug_*` test asserts tenant B's service level and
//! so fails today where B is starved. Every test prints the measured values first.
//! Run with `--test-threads=1` (the tests measure latency and share process-global gates).

use nano_spool::ingest::{
    serve_with_config, EnrichmentGrant, FallibleIngestSink, ForgeAutoSynthesizer,
    IngestServerConfig, ParserRegistry,
};
use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::{
    reparse_segments_coordinated, write_segment_atomic_with_sidecar, LiveIngestConfig,
    LiveIngestPipeline, LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry, ReparseOptions,
    TIER_L0,
};
use nano_spool::storage::WriterConfig;
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use ocsf_forge::backend::OpenAiCompatBackend;
use ocsf_forge::ForgeConfig;
use serde_json::{json, Value};
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MS_PER_DAY: i64 = 86_400_000;
const TOKEN: &str = "r2d-token";

/// Abort the whole process if a test runs away (COMMON.md rule).
fn watchdog(name: &'static str, secs: u64) -> Arc<AtomicBool> {
    let done = Arc::new(AtomicBool::new(false));
    let d = Arc::clone(&done);
    std::thread::spawn(move || {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(secs) {
            if d.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        println!("[watchdog] {name} exceeded {secs}s; aborting");
        let _ = std::io::stdout().flush();
        std::process::abort();
    });
    done
}

fn say(s: String) {
    println!("{s}");
    let _ = std::io::stdout().flush();
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() - 1) as f64 * p).round() as usize]
}

fn ndjson(prefix: &str, count: usize, base_ts: i64, class_uid: u32) -> String {
    let mut out = String::with_capacity(count * 220);
    for i in 0..count {
        let ev = json!({
            "class_uid": class_uid, "category_uid": class_uid / 1000, "activity_id": 1,
            "time": base_ts + (i as i64 % 1000),
            "device": { "hostname": format!("{prefix}-h{}", i % 50) },
            "process": { "name": "r2d", "cmd_line": format!("{prefix}-{i}") },
            "metadata": { "version": "1.10.0", "log_source": "r2d" }
        });
        out.push_str(&serde_json::to_string(&ev).unwrap());
        out.push('\n');
    }
    out
}

fn base_server_cfg() -> IngestServerConfig {
    IngestServerConfig {
        ingest_tokens: vec![TOKEN.to_string()],
        allow_unauthenticated_ingest: false,
        allow_static_key_tenant_header: true,
        ..IngestServerConfig::for_unauthenticated_tests()
    }
}

async fn post_ingest(
    client: &reqwest::Client,
    base: &str,
    tenant: &str,
    idem: Option<&str>,
    body: String,
) -> (u16, Value, Duration) {
    let t = Instant::now();
    let mut req = client
        .post(format!("{base}/ingest"))
        .header("X-Nano-Ingest-Token", TOKEN)
        .header("X-Tenant-Id", tenant);
    if let Some(k) = idem {
        req = req.header("Idempotency-Key", k);
    }
    match req.body(body).send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let v: Value = resp.json().await.unwrap_or(Value::Null);
            (code, v, t.elapsed())
        }
        Err(_) => (0, Value::Null, t.elapsed()),
    }
}

/// D6 / inflight limiter: the batch-permit pool and the 256 MiB inflight-byte budget are global.
/// The per-tenant EPS quota is enabled here, yet it only checks "at least 1 token" before the
/// request takes a global permit and is fully parsed. Tenant A's oversized batches (most of which
/// its own quota rejects AFTER parsing) hold every permit, and tenant B's 5-event batches get 429.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_bug_ingest_global_inflight_permits_let_tenant_a_429_tenant_b() {
    let wd = watchdog("inflight", 120);
    let stored = Arc::new(AtomicUsize::new(0));
    let stored_c = Arc::clone(&stored);
    let sink: FallibleIngestSink = Arc::new(move |batch: Vec<OcsfRecord>| -> anyhow::Result<()> {
        stored_c.fetch_add(batch.len(), Ordering::Relaxed);
        Ok(())
    });
    let cfg = IngestServerConfig {
        max_inflight_batches: 4,
        fallible_sink: Some(sink),
        tenant_max_eps: 2_000,
        tenant_burst_secs: 5,
        ..base_server_cfg()
    };
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        cfg,
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp_millis();

    // Baseline: B alone, 40 small batches.
    let mut base_lat = Vec::new();
    let mut base_429 = 0;
    for i in 0..40 {
        let (code, _, d) =
            post_ingest(&client, &base, "tenant-b", None, ndjson(&format!("b0-{i}"), 5, now, 1007)).await;
        if code == 429 {
            base_429 += 1;
        }
        base_lat.push(d.as_secs_f64() * 1000.0);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Attack: 12 A workers, each looping a 20,000-event batch (A's quota bucket is 10,000).
    let a_body = Arc::new(ndjson("a", 20_000, now, 1007));
    say(format!("[inflight] A body bytes={}", a_body.len()));
    let stop = Arc::new(AtomicBool::new(false));
    let a_ok = Arc::new(AtomicU64::new(0));
    let a_429 = Arc::new(AtomicU64::new(0));
    let mut workers = Vec::new();
    for _ in 0..12 {
        let (client, base, body, stop, a_ok, a_429) = (
            client.clone(),
            base.clone(),
            Arc::clone(&a_body),
            Arc::clone(&stop),
            Arc::clone(&a_ok),
            Arc::clone(&a_429),
        );
        workers.push(tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let (code, _, _) =
                    post_ingest(&client, &base, "tenant-a", None, (*body).clone()).await;
                if code == 200 {
                    a_ok.fetch_add(1, Ordering::Relaxed);
                } else {
                    a_429.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (mut b_ok, mut b_429, mut b_other) = (0u32, 0u32, 0u32);
    let mut b_lat = Vec::new();
    let t = Instant::now();
    let mut i = 0;
    while t.elapsed() < Duration::from_secs(8) {
        let (code, _, d) =
            post_ingest(&client, &base, "tenant-b", None, ndjson(&format!("b1-{i}"), 5, now, 1007)).await;
        match code {
            200 => {
                b_ok += 1;
                b_lat.push(d.as_secs_f64() * 1000.0);
            }
            429 => b_429 += 1,
            _ => b_other += 1,
        }
        i += 1;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        let _ = w.await;
    }
    say(format!(
        "[inflight] permits=4 tenant_quota=2000eps x5s | B baseline: n=40 429s={base_429} p50={:.1}ms p99={:.1}ms | B under A: ok={b_ok} 429={b_429} other={b_other} ok_p50={:.1}ms ok_p99={:.1}ms | A: http200={} rejected={} stored_events_total={}",
        pct(&mut base_lat.clone(), 0.5),
        pct(&mut base_lat, 0.99),
        pct(&mut b_lat.clone(), 0.5),
        pct(&mut b_lat, 0.99),
        a_ok.load(Ordering::Relaxed),
        a_429.load(Ordering::Relaxed),
        stored.load(Ordering::Relaxed),
    ));
    server.shutdown().await;
    wd.store(true, Ordering::Relaxed);
    assert_eq!(base_429, 0);
    assert_eq!(
        b_429, 0,
        "tenant B (5-event batches, far under its own quota) got {b_429} HTTP 429s of {} requests because tenant A held the global inflight permits",
        b_ok + b_429 + b_other
    );
}

/// Idempotency cache is one global LRU. Tenant A's keys evict tenant B's committed key, so B's
/// retry of the same batch (same Idempotency-Key, inside the TTL) is stored a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_bug_idempotency_http_tenant_a_evicts_tenant_b_key_and_b_retry_duplicates() {
    let wd = watchdog("idem", 90);
    let stored_b = Arc::new(AtomicUsize::new(0));
    let stored_c = Arc::clone(&stored_b);
    let sink: FallibleIngestSink = Arc::new(move |batch: Vec<OcsfRecord>| -> anyhow::Result<()> {
        let n = batch
            .iter()
            .filter(|r| {
                r.payload["process"]["cmd_line"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("b-batch"))
            })
            .count();
        stored_c.fetch_add(n, Ordering::Relaxed);
        Ok(())
    });
    let max_keys = 256usize; // product default is 65,536; scaled down for the shared CT
    let cfg = IngestServerConfig {
        fallible_sink: Some(sink),
        idempotency_ttl: Duration::from_secs(900),
        idempotency_max_keys: max_keys,
        ..base_server_cfg()
    };
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        cfg,
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp_millis();
    let b_body = ndjson("b-batch", 50, now, 1007);

    let (c1, v1, _) = post_ingest(&client, &base, "tenant-b", Some("b-key-1"), b_body.clone()).await;
    let (c2, v2, _) = post_ingest(&client, &base, "tenant-b", Some("b-key-1"), b_body.clone()).await;
    assert_eq!((c1, c2), (200, 200));
    assert_eq!(v1["accepted"], 50);
    assert_eq!(v2["deduplicated"], true, "sanity: immediate retry is deduplicated");

    let t = Instant::now();
    for i in 0..max_keys {
        let (c, _, _) = post_ingest(
            &client,
            &base,
            "tenant-a",
            Some(&format!("a-key-{i}")),
            ndjson("a", 1, now, 1007),
        )
        .await;
        assert_eq!(c, 200);
    }
    let a_ms = t.elapsed().as_millis();
    let (c3, v3, _) = post_ingest(&client, &base, "tenant-b", Some("b-key-1"), b_body).await;
    let b_rows = stored_b.load(Ordering::Relaxed);
    say(format!(
        "[idem-http] max_keys={max_keys} A sent {max_keys} one-event requests in {a_ms}ms | B retry: http={c3} deduplicated={} accepted={} | tenant B rows handed to storage={b_rows} (expected 50)",
        v3["deduplicated"], v3["accepted"]
    ));
    server.shutdown().await;
    wd.store(true, Ordering::Relaxed);
    assert_eq!(
        b_rows, 50,
        "tenant B's retry inside the 900s TTL was ingested again ({b_rows} rows stored for a 50-event batch): tenant A's {max_keys} keys evicted B's key from the global LRU"
    );
}

fn tenant_stats(dir: &Path, tenant: &str) -> (usize, u64) {
    match LiveOcsfStore::open(dir) {
        Ok(store) => {
            let segs = store.manifest_segments();
            let mine: Vec<_> = segs.iter().filter(|s| s.tenant_id == tenant).collect();
            (mine.len(), mine.iter().map(|s| s.row_count).sum())
        }
        Err(_) => (0, 0),
    }
}

async fn wait_rows(dir: &Path, tenant: &str, want: u64, max: Duration) -> Option<Duration> {
    let t = Instant::now();
    while t.elapsed() < max {
        let d = dir.to_path_buf();
        let tn = tenant.to_string();
        let (_, rows) = tokio::task::spawn_blocking(move || tenant_stats(&d, &tn))
            .await
            .unwrap();
        if rows >= want {
            return Some(t.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

/// R1 A1.8: the flusher buckets by (tenant, class, version, UTC day) with no fan-out cap, and
/// there is one flusher for all tenants. One 6,000-event request from tenant A with timestamps
/// sprayed over the allowed 365-day window and 6 classes becomes thousands of tiny segments.
/// Asserts (1) a sane per-request fan-out and (2) tenant B's next batch becomes queryable about
/// as fast as before the attack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_bug_timestamp_spray_fanout_and_tenant_b_flush_delay() {
    let wd = watchdog("fanout", 400);
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("store");
    std::fs::create_dir_all(&data_dir).unwrap();
    let mut pipe_cfg = LiveIngestConfig::new(&data_dir);
    pipe_cfg.flush_rows = 50_000;
    pipe_cfg.flush_secs = 1;
    pipe_cfg.wal_enabled = true;
    pipe_cfg.compact_threshold = 0;
    pipe_cfg.l2_compact_threshold = 0;
    pipe_cfg.disk_pressure.high_water_pct = 0;
    pipe_cfg.disk_pressure.emergency_pause_pct = 0;
    let (pipe_sink, pipe_handle) =
        LiveIngestPipeline::start_fallible(pipe_cfg, None, EnrichmentGrant::disabled()).unwrap();
    let sink: FallibleIngestSink = Arc::new(move |batch| pipe_sink(batch).map_err(anyhow::Error::msg));
    let cfg = IngestServerConfig {
        fallible_sink: Some(sink),
        ..base_server_cfg()
    };
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        cfg,
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp_millis();

    // Baseline: B's batch -> time until its rows are in a committed segment.
    let (c, _, _) = post_ingest(&client, &base, "tenant-b", None, ndjson("b0", 20, now, 1007)).await;
    assert_eq!(c, 200);
    let base_vis = wait_rows(&data_dir, "tenant-b", 20, Duration::from_secs(30))
        .await
        .expect("baseline B rows visible");
    let d = data_dir.clone();
    let t = Instant::now();
    let _ = tokio::task::spawn_blocking(move || LiveOcsfStore::open(&d).map(|s| s.manifest_segments().len()))
        .await
        .unwrap();
    let open_before = t.elapsed();

    // Attack: ONE request, 6,000 events, time = now - (0..364 days), 6 real class_uids.
    let classes = [1007u32, 3002, 4001, 4002, 4003, 6003];
    let n_a = 6_000usize;
    let mut body = String::with_capacity(n_a * 220);
    let mut seed = 0x9e3779b97f4a7c15u64;
    for i in 0..n_a {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let day = (seed % 364) as i64;
        let class_uid = classes[(seed >> 20) as usize % classes.len()];
        let ev = json!({
            "class_uid": class_uid, "category_uid": class_uid / 1000, "activity_id": 1,
            "time": now - day * MS_PER_DAY - 60_000,
            "device": { "hostname": "a-host" },
            "process": { "name": "spray", "cmd_line": format!("a-{i}") },
            "metadata": { "version": "1.10.0", "log_source": "r2d" }
        });
        body.push_str(&serde_json::to_string(&ev).unwrap());
        body.push('\n');
    }
    let body_bytes = body.len();
    say(format!("[fanout] sending ONE tenant-a request: events={n_a} bytes={body_bytes} seed=0x9e3779b97f4a7c15"));
    let (ca, va, da) = post_ingest(&client, &base, "tenant-a", None, body).await;
    say(format!("[fanout] A response http={ca} accepted={} in {:?}", va["accepted"], da));
    // B sends its normal batch right behind A.
    let (cb, _, _) = post_ingest(&client, &base, "tenant-b", None, ndjson("b1", 20, now, 1007)).await;
    let atk_vis = wait_rows(&data_dir, "tenant-b", 40, Duration::from_secs(240)).await;
    let a_done = wait_rows(&data_dir, "tenant-a", n_a as u64, Duration::from_secs(60)).await;
    let d = data_dir.clone();
    let (a_segs, a_rows) = tokio::task::spawn_blocking(move || tenant_stats(&d, "tenant-a"))
        .await
        .unwrap();
    let d = data_dir.clone();
    let t = Instant::now();
    let total_segs = tokio::task::spawn_blocking(move || LiveOcsfStore::open(&d).map(|s| s.manifest_segments().len()))
        .await
        .unwrap()
        .unwrap_or(0);
    let open_after = t.elapsed();
    let disk: u64 = std::fs::read_dir(&data_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "seg"))
        .map(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
        .sum();
    let manifest_bytes = std::fs::metadata(data_dir.join("manifest.json")).map(|m| m.len()).unwrap_or(0)
        + std::fs::metadata(data_dir.join("manifest.deltas.jsonl")).map(|m| m.len()).unwrap_or(0);
    say(format!(
        "[fanout] A: 1 request, {n_a} events, {body_bytes} wire bytes -> segments={a_segs} rows={a_rows} (all A rows committed after {:?}) | all .seg bytes on disk={disk} | manifest+deltas bytes={manifest_bytes} total_segments={total_segs} | LiveOcsfStore::open before={:?} after={:?} | B (http={cb}) time-to-queryable: baseline={:?} behind A's request={:?}",
        a_done, open_before, open_after, base_vis, atk_vis
    ));
    server.shutdown().await;
    let _ = pipe_handle.shutdown();
    wd.store(true, Ordering::Relaxed);
    let mut failures = Vec::new();
    if a_segs > 512 {
        failures.push(format!(
            "one {n_a}-event request from tenant A created {a_segs} segments (no bucket fan-out cap)"
        ));
    }
    match atk_vis {
        None => failures.push("tenant B's batch was not queryable 240s after A's request".to_string()),
        Some(v) if v > base_vis * 3 + Duration::from_secs(2) => failures.push(format!(
            "tenant B's batch took {v:?} to become queryable behind A's request (baseline {base_vis:?})"
        )),
        _ => {}
    }
    assert!(failures.is_empty(), "{}", failures.join("; "));
}

/// Forge: the ingest node has ONE global pool of forge permits (default 2) shared by synth,
/// repair and promote for all tenants, acquired with try_acquire (429, no queue) and held for the
/// whole LLM round trip. Tenant A keeps both permits busy against a slow LLM (local stub that
/// never answers); tenant B's synth is refused for the whole window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_bug_forge_permits_global_tenant_a_locks_out_tenant_b_synth() {
    let wd = watchdog("forge", 120);
    // Local stub "LLM": accepts, reads, never answers (holds the socket for 60 s).
    let stub = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stub_addr = stub.local_addr().unwrap();
    let stub_hits = Arc::new(AtomicU64::new(0));
    let hits = Arc::clone(&stub_hits);
    let stub_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = stub.accept().await else { break };
            hits.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut buf = vec![0u8; 65536];
                let _ = tokio::time::timeout(Duration::from_secs(60), async {
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                })
                .await;
            });
        }
    });
    let llm_timeout_secs = 5u64; // product default is 120 s per call, up to 4 CEGIS rounds
    let backend = Arc::new(OpenAiCompatBackend::new(
        format!("http://{stub_addr}/v1"),
        None,
        "stub-model",
        llm_timeout_secs,
    ));
    let forge_cfg = ForgeConfig {
        max_rounds: 1,
        seed_with_offline: false,
        ..ForgeConfig::default()
    };
    let cfg = IngestServerConfig {
        forge: Some(Arc::new(ForgeAutoSynthesizer::with_backend(forge_cfg, backend))),
        ..base_server_cfg()
    };
    let permits = cfg.max_concurrent_forge_jobs;
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        cfg,
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let synth_body = |tenant: &str, n: usize| {
        json!({
            "tenant_id": tenant,
            "samples": (0..5).map(|i| format!("2026-11-29T10:00:0{i}Z fw{n} action=allow src=10.0.0.{i} dst=10.1.0.{i} dpt=443 user=u{i}")).collect::<Vec<_>>(),
            "source_hint": format!("acme_fw_{tenant}"),
            "promote": false
        })
    };

    // Tenant A: 6 workers re-submitting as fast as the node lets them.
    let stop = Arc::new(AtomicBool::new(false));
    let a_admitted = Arc::new(AtomicU64::new(0));
    let a_429 = Arc::new(AtomicU64::new(0));
    let mut workers = Vec::new();
    for w in 0..6usize {
        let (client, base, stop, a_admitted, a_429) = (
            client.clone(),
            base.clone(),
            Arc::clone(&stop),
            Arc::clone(&a_admitted),
            Arc::clone(&a_429),
        );
        let body = synth_body("tenant-a", w);
        workers.push(tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let r = client
                    .post(format!("{base}/internal/parsers/forge/synth"))
                    .json(&body)
                    .timeout(Duration::from_secs(30))
                    .send()
                    .await;
                match r.map(|r| r.status().as_u16()) {
                    Ok(429) => {
                        a_429.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    _ => {
                        a_admitted.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Tenant B: one synth attempt every 250 ms for 4 LLM-timeout windows.
    let window = Duration::from_secs(llm_timeout_secs * 4);
    let t = Instant::now();
    let (mut b_429, mut b_admitted) = (0u32, 0u32);
    let mut first_admit: Option<Duration> = None;
    let mut b_msg = String::new();
    while t.elapsed() < window {
        let r = client
            .post(format!("{base}/internal/parsers/forge/synth"))
            .json(&synth_body("tenant-b", 99))
            .timeout(Duration::from_millis(1500))
            .send()
            .await;
        match r {
            Ok(resp) if resp.status().as_u16() == 429 => {
                b_429 += 1;
                if b_msg.is_empty() {
                    b_msg = resp.text().await.unwrap_or_default();
                }
            }
            // Any other status, or our 1.5 s client timeout, means B got a permit.
            _ => {
                b_admitted += 1;
                first_admit.get_or_insert(t.elapsed());
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        let _ = w.await;
    }
    say(format!(
        "[forge] node forge permits={permits} llm_timeout={llm_timeout_secs}s window={window:?} | A: admitted={} refused_429={} | B: attempts={} admitted={b_admitted} refused_429={b_429} first_admit={first_admit:?} | stub LLM connections={} | B's 429 body: {b_msg}",
        a_admitted.load(Ordering::Relaxed),
        a_429.load(Ordering::Relaxed),
        b_429 + b_admitted,
        stub_hits.load(Ordering::Relaxed),
    ));
    server.shutdown().await;
    stub_task.abort();
    wd.store(true, Ordering::Relaxed);
    assert!(
        b_admitted > 0,
        "tenant B's synth was refused (429) on all {b_429} attempts over {window:?} while tenant A held both global forge permits against a slow LLM"
    );
}

fn rec(tenant_tag: &str, event_time_ms: i64, seed: u64, pad: usize) -> OcsfRecord {
    let payload = json!({
        "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": event_time_ms,
        "device": { "hostname": format!("{tenant_tag}-h{}", seed % 40) },
        "process": { "name": "p", "cmd_line": format!("{tenant_tag} --seed={seed} {}", "x".repeat(pad)) },
        "metadata": { "version": "1.10.0", "log_source": "r2d" }
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(event_time_ms, 1007, 1, seed),
        event_time_ms,
        ingest_time_ms: event_time_ms + 5,
        class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "r2d".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

fn write_seg(dir: &Path, coord: &ManifestCoordinator, tenant: &str, seg_id: &str, recs: Vec<OcsfRecord>) {
    let file_name = format!("{seg_id}.seg");
    let (meta, _) = write_segment_atomic_with_sidecar(
        dir.join(&file_name),
        recs,
        WriterConfig {
            segment_id: seg_id.to_string(),
            tenant_id: tenant.to_string(),
            ..WriterConfig::default()
        },
    )
    .unwrap();
    coord
        .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, TIER_L0), None)
        .unwrap();
}

/// Gear-2: one process-wide DuckDB concurrency gate (default 6 slots, condvar, no per-tenant
/// share, no FIFO). Tenant A keeps 2x the slots busy with slow group-by/sort queries; tenant B's
/// tiny aggregate waits behind them or times out waiting for a slot.
#[test]
fn r2_bug_duckdb_gate_global_tenant_a_slow_queries_starve_tenant_b() {
    let wd = watchdog("duckgate", 420);
    // Scale down for the shared CT: 2 slots, 4 s slot wait (product: 6 slots, 30 s).
    std::env::set_var("NANO_OCSF_MAX_CONCURRENT_DUCKDB", "2");
    std::env::set_var("NANO_OCSF_DUCKDB_ACQUIRE_TIMEOUT_MS", "4000");
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let coord = ManifestCoordinator::open(dir).unwrap();
    let now = 1_795_950_000_000i64;
    for s in 0..4u64 {
        let recs = (0..25_000u64)
            .map(|r| rec("a", now - (s as i64) * 1000 + r as i64 % 500, s * 1_000_000 + r, 48))
            .collect();
        write_seg(dir, &coord, "tenant-a", &format!("a_{s}"), recs);
    }
    write_seg(dir, &coord, "tenant-b", "b_0", (0..2_000u64).map(|r| rec("b", now + r as i64 % 500, r, 16)).collect());
    let _ = coord.checkpoint();
    drop(coord);
    let store = LiveOcsfStore::open(dir).unwrap();
    let mut a_readers = Vec::new();
    let mut b_readers = Vec::new();
    for e in store.manifest_segments().iter() {
        let r = store.get_or_open_reader(&e.file_name).unwrap();
        if e.tenant_id == "tenant-a" {
            a_readers.push(r);
        } else {
            b_readers.push(r);
        }
    }
    let scope = |t: &str| RbacScope { tenant_id: Some(t.to_string()), ..RbacScope::default() };
    let a_q = "class_uid=1007 | stats count by process.cmd_line | sort -count | head 5";
    let b_q = "class_uid=1007 | stats count by device.hostname | sort -count | head 5";
    let engine_b = QueryEngine::new(DuckDbConfig::default());
    let slots = engine_b.duckdb_gate().max_concurrent();

    // Baseline: each query alone.
    let t = Instant::now();
    let (ra, _) = QueryEngine::new(DuckDbConfig::default())
        .execute_npl_forced_gear2(a_q, &a_readers, &scope("tenant-a"))
        .expect("A query runs alone");
    let a_alone = t.elapsed();
    let mut b_base = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let (rb, _) = engine_b
            .execute_npl_forced_gear2(b_q, &b_readers, &scope("tenant-b"))
            .expect("B query runs alone");
        assert!(!rb.rows.is_empty());
        b_base.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    say(format!(
        "[duckgate] slots={slots} A alone: {:?} rows_scanned={} gear={} | B alone p50={:.0}ms",
        a_alone, ra.rows_scanned, ra.executed_gear, pct(&mut b_base.clone(), 0.5)
    ));

    let stop = Arc::new(AtomicBool::new(false));
    let a_done = Arc::new(AtomicU64::new(0));
    let a_err = Arc::new(AtomicU64::new(0));
    let a_readers = Arc::new(a_readers);
    let mut threads = Vec::new();
    for _ in 0..(slots * 3) {
        let (stop, a_done, a_err, readers) =
            (Arc::clone(&stop), Arc::clone(&a_done), Arc::clone(&a_err), Arc::clone(&a_readers));
        threads.push(std::thread::spawn(move || {
            let eng = QueryEngine::new(DuckDbConfig::default());
            let sc = RbacScope { tenant_id: Some("tenant-a".into()), ..RbacScope::default() };
            while !stop.load(Ordering::Relaxed) {
                match eng.execute_npl_forced_gear2(a_q, &readers, &sc) {
                    Ok(_) => a_done.fetch_add(1, Ordering::Relaxed),
                    Err(_) => a_err.fetch_add(1, Ordering::Relaxed),
                };
            }
        }));
    }
    std::thread::sleep(Duration::from_millis(500));
    let window = Duration::from_secs_f64((a_alone.as_secs_f64() * 8.0).clamp(20.0, 90.0));
    let t0 = Instant::now();
    let mut b_ok = Vec::new();
    let mut b_errs = Vec::new();
    while t0.elapsed() < window {
        let t = Instant::now();
        match engine_b.execute_npl_forced_gear2(b_q, &b_readers, &scope("tenant-b")) {
            Ok(_) => b_ok.push(t.elapsed().as_secs_f64() * 1000.0),
            Err(e) => b_errs.push(format!("{:.0}ms: {e}", t.elapsed().as_secs_f64() * 1000.0)),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    stop.store(true, Ordering::Relaxed);
    for th in threads {
        let _ = th.join();
    }
    let base_p50 = pct(&mut b_base, 0.5);
    let (ok_p50, ok_max) = (pct(&mut b_ok.clone(), 0.5), pct(&mut b_ok.clone(), 1.0));
    say(format!(
        "[duckgate] window={window:?} A threads={} completed={} errors={} | B under A: ok={} errors={} ok_p50={ok_p50:.0}ms ok_max={ok_max:.0}ms baseline_p50={base_p50:.0}ms slowdown_p50={:.0}x | first B error: {:?} | gate total_waits={} peak_active={}",
        slots * 3,
        a_done.load(Ordering::Relaxed),
        a_err.load(Ordering::Relaxed),
        b_ok.len(),
        b_errs.len(),
        ok_p50 / base_p50.max(0.001),
        b_errs.first(),
        engine_b.duckdb_gate().total_waits(),
        engine_b.duckdb_gate().peak_active(),
    ));
    wd.store(true, Ordering::Relaxed);
    assert!(
        b_errs.is_empty() && !b_ok.is_empty() && ok_p50 <= base_p50 * 10.0 + 250.0,
        "tenant B's small query: {} failed waiting for a DuckDB slot, ok p50 {ok_p50:.0}ms vs {base_p50:.0}ms alone, while tenant A saturated the global gate",
        b_errs.len()
    );
}

/// Slow-lane back-parse tick (`max_segments=2`, newest first, no cursor): when the two newest
/// matching segments are already at a fixpoint, every tick re-reads the same two, reports zero
/// progress, and the API worker (backparse_jobs.rs:1065) then marks the job "completed" although
/// older segments that WOULD change were never visited. This models the tick loop on the engine.
#[test]
fn r2_bug_slow_lane_tick_never_reaches_older_segments_behind_two_unchanged_ones() {
    let wd = watchdog("reparse", 180);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let coord = ManifestCoordinator::open(dir).unwrap();
    let registry = ParserRegistry::new();
    let now = chrono::Utc::now().timestamp_millis();

    // Two NEWEST segments: records produced by the registry itself (reparse is a no-op for them).
    for s in 0..2i64 {
        let recs: Vec<OcsfRecord> = (0..50)
            .map(|i| {
                registry.parse_raw_for_tenant(
                    "tenant-a",
                    None,
                    &format!("zz-unparseable-{s}-{i} ??? ###"),
                    now - s * 1000,
                    0,
                )
            })
            .collect();
        say(format!("[reparse] newest seg {s}: class_uid={} source_type={}", recs[0].class_uid, recs[0].source_type));
        write_seg(dir, &coord, "tenant-a", &format!("new_{s}"), recs);
    }
    // Four OLDER class-0 segments written before the parser existed (payload differs from what
    // the registry emits today, so a reparse rewrites them).
    for s in 0..4i64 {
        let ts = now - (s + 2) * MS_PER_DAY;
        let recs: Vec<OcsfRecord> = (0..50u64)
            .map(|i| {
                let payload = json!({ "class_uid": 0, "time": ts, "raw_data": format!("old-line-{s}-{i} user=bob action=login") });
                OcsfRecord {
                    id: mint_uuidv8(ts, 0, 1, i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts,
                    class_uid: 0,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 0,
                    source_type: "unknown".to_string(),
                    wire_bytes: 64,
                    payload,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        write_seg(dir, &coord, "tenant-a", &format!("old_{s}"), recs);
    }
    let class0 = coord.snapshot().segments.iter().filter(|s| s.class_uid == 0).count();
    let opts = |dry_run: bool, max_segments: Option<usize>| ReparseOptions {
        tenant_id: Some("tenant-a".to_string()),
        class_uid: Some(0),
        max_rows: if max_segments.is_some() { Some(25_000) } else { None },
        max_segments,
        newest_first: true,
        dry_run,
        gc_grace_secs: 0,
        ..ReparseOptions::default()
    };
    let would_change_before = reparse_segments_coordinated(&coord, &registry, &opts(true, None))
        .unwrap()
        .segments_replaced;
    say(format!("[reparse] class-0 segments={class0} full dry-run: segments that would change={would_change_before}"));

    // The slow-lane loop: tick until remaining == 0 or a tick makes zero progress.
    let mut ticks = 0;
    let mut end = "tick budget";
    while ticks < 12 {
        ticks += 1;
        let rep = reparse_segments_coordinated(&coord, &registry, &opts(false, Some(2))).unwrap();
        say(format!(
            "[reparse] tick {ticks}: matched={} replaced={} rows_reparsed={} rows_unchanged={} remaining_segments={}",
            rep.segments_matched, rep.segments_replaced, rep.rows_reparsed, rep.rows_unchanged, rep.remaining_matching_segments
        ));
        if rep.remaining_matching_segments == 0 {
            end = "remaining == 0";
            break;
        }
        if rep.segments_replaced == 0 && rep.rows_reparsed == 0 {
            end = "zero-progress tick (worker marks job completed)";
            break;
        }
    }
    let would_change_after = reparse_segments_coordinated(&coord, &registry, &opts(true, None))
        .unwrap()
        .segments_replaced;
    say(format!(
        "[reparse] loop ended after {ticks} ticks by: {end} | segments that would still change: before={would_change_before} after={would_change_after}"
    ));
    wd.store(true, Ordering::Relaxed);
    assert_eq!(
        would_change_after, 0,
        "the slow-lane loop stopped ({end}) with {would_change_after} of {would_change_before} re-parseable segments never visited"
    );
}

/// OTel WAL: one `otel.wal` file and one mutex held across `sync_data()` for all tenants, one
/// shared span buffer, and the flush of that buffer runs inline in whichever caller crosses the
/// threshold. Tenant A streams large span batches; tenant B's 10-span batches are measured.
#[test]
fn r2_bug_otel_wal_single_mutex_tenant_a_span_flood_delays_tenant_b() {
    use nano_spool::storage::otel_store::{OtelSpanRecord, OtelStore, OtelStoreConfig};
    let wd = watchdog("otelwal", 180);
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(OtelStore::open_with_config(tmp.path().join("otel"), OtelStoreConfig::default()).unwrap());
    let now = chrono::Utc::now().timestamp_millis();
    let mk = |tenant: &str, i: u64, pad: usize| -> OtelSpanRecord {
        serde_json::from_value(json!({
            "trace_id": format!("{:032x}", ((i as u128) << 8) | if tenant == "tenant-a" { 0xa } else { 0xb }),
            "span_id": format!("{:016x}", i + 1),
            "service_name": format!("svc-{tenant}"),
            "span_name": "GET /x",
            "start_time_ns": now * 1_000_000,
            "end_time_ns": now * 1_000_000 + 5_000_000,
            "duration_ns": 5_000_000u64,
            "attributes": { "pad": "y".repeat(pad) },
            "tenant_id": tenant,
        }))
        .unwrap()
    };
    let b_once = |n: u64| -> f64 {
        let batch: Vec<OtelSpanRecord> = (0..10).map(|i| mk("tenant-b", n * 10 + i, 32)).collect();
        let t = Instant::now();
        store.ingest_spans(batch).unwrap();
        t.elapsed().as_secs_f64() * 1000.0
    };
    let mut base: Vec<f64> = (0..60).map(|n| { std::thread::sleep(Duration::from_millis(10)); b_once(n) }).collect();

    let stop = Arc::new(AtomicBool::new(false));
    let a_spans = Arc::new(AtomicU64::new(0));
    let mut threads = Vec::new();
    for th in 0..4u64 {
        let (store, stop, a_spans) = (Arc::clone(&store), Arc::clone(&stop), Arc::clone(&a_spans));
        // Pre-build one 4,096-span batch (about 2 MB of JSON in the WAL frame) and resend clones.
        let batch: Vec<OtelSpanRecord> = (0..4096u64).map(|i| mk("tenant-a", th * 1_000_000 + i, 256)).collect();
        threads.push(std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if store.ingest_spans(batch.clone()).is_ok() {
                    a_spans.fetch_add(4096, Ordering::Relaxed);
                }
            }
        }));
    }
    std::thread::sleep(Duration::from_millis(300));
    let t0 = Instant::now();
    let mut under = Vec::new();
    let mut n = 1000;
    while t0.elapsed() < Duration::from_secs(10) {
        under.push(b_once(n));
        n += 1;
        std::thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, Ordering::Relaxed);
    for th in threads {
        let _ = th.join();
    }
    let wal_bytes = std::fs::metadata(tmp.path().join("otel/otel_wal/otel.wal")).map(|m| m.len()).unwrap_or(0);
    let (b50, b99) = (pct(&mut base.clone(), 0.5), pct(&mut base, 0.99));
    let (u50, u99, umax) = (pct(&mut under.clone(), 0.5), pct(&mut under.clone(), 0.99), pct(&mut under.clone(), 1.0));
    say(format!(
        "[otelwal] B 10-span ingest alone: p50={b50:.2}ms p99={b99:.2}ms | under A (4 threads x 4,096-span batches, {} spans accepted in 10s): n={} p50={u50:.2}ms p99={u99:.2}ms max={umax:.2}ms slowdown_p50={:.0}x | otel.wal bytes at end={wal_bytes}",
        a_spans.load(Ordering::Relaxed), under.len(), u50 / b50.max(0.001)
    ));
    wd.store(true, Ordering::Relaxed);
    assert!(
        u50 <= b50 * 10.0 + 50.0,
        "tenant B's 10-span OTLP ingest p50 went from {b50:.2}ms to {u50:.2}ms (p99 {u99:.2}ms, max {umax:.2}ms) behind tenant A's span flood on the single OTel WAL mutex"
    );
}

/// Component-level attacks (moved from the predecessor file `r2_d_noisy_units.rs` so the lane
/// needs one test binary on the shared CT).
mod units {
    // Round 2, lane D: noisy neighbor / multi-tenant blast radius (component-level attacks).
    //
    // Each `r2_bug_*` test asserts the CORRECT isolation behavior, so it fails today where tenant A
    // can damage tenant B. Each prints the observed values.

    use nano_spool::detection::{Tier0Match, Tier0RuleFloodBreaker, Tier0SignalRingBuffer};
    use nano_spool::ingest::server::{IdempotencyCache, TenantQuotaLimiter};
    use nano_spool::storage::live_store::{
        evict_fifo_for_disk_pressure_with_fs_stats, write_segment_atomic_with_sidecar,
        DiskPressureConfig, DiskPressureStatus, FsDiskStats, LiveOcsfStore, ManifestCoordinator,
        ManifestSegmentEntry, TIER_L0,
    };
    use nano_spool::storage::otel_store::{OtelSpanRecord, OtelStore, OtelStoreConfig};
    use nano_spool::storage::{ColdTierConfig, WriterConfig};
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
    use serde_json::json;
    use std::path::Path;
    use std::time::{Duration, Instant};

    const MS_PER_DAY: i64 = 86_400_000;

    fn rec(event_time_ms: i64, seed: u64, pad: usize) -> OcsfRecord {
        let payload = json!({
            "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": event_time_ms,
            "device": { "hostname": format!("h{seed}") },
            "process": { "name": "p", "cmd_line": format!("cmd --seed={seed} {}", "x".repeat(pad)) },
            "metadata": { "version": "1.10.0", "log_source": "r2d" }
        });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        OcsfRecord {
            id: mint_uuidv8(event_time_ms, 1007, 1, seed),
            event_time_ms,
            ingest_time_ms: event_time_ms + 5,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "r2d".to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    fn write_seg(
        dir: &Path,
        coord: &ManifestCoordinator,
        tenant: &str,
        seg_id: &str,
        base_ts: i64,
        rows: u64,
        pad: usize,
    ) {
        let file_name = format!("{seg_id}.seg");
        let recs: Vec<OcsfRecord> = (0..rows)
            .map(|r| rec(base_ts + r as i64, r + 1, pad))
            .collect();
        let (meta, _) = write_segment_atomic_with_sidecar(
            dir.join(&file_name),
            recs,
            WriterConfig {
                segment_id: seg_id.to_string(),
                tenant_id: tenant.to_string(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, TIER_L0), None)
            .unwrap();
    }

    /// R1 A1.3 follow-up: with an explicit `max_data_bytes` cap (or the untiered opt-in), FIFO
    /// eviction is global oldest-first. Tenant A's fresh volume deletes tenant B's older history.
    #[test]
    fn r2_bug_fifo_eviction_with_data_cap_is_not_per_tenant() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let coord = ManifestCoordinator::open(dir).unwrap();
        let now = 1_795_950_000_000i64;

        // Tenant B: 4 small, older segments (30..27 days old). Untiered.
        for i in 0..4i64 {
            write_seg(dir, &coord, "tenant-b", &format!("b_{i}"), now - (30 - i) * MS_PER_DAY, 50, 64);
        }
        let b_bytes: u64 = coord
            .snapshot()
            .segments
            .iter()
            .filter(|s| s.tenant_id == "tenant-b")
            .map(|s| s.segment_file_bytes)
            .sum();
        // Tenant A: 40 fresh, fat segments (today).
        for i in 0..40i64 {
            write_seg(dir, &coord, "tenant-a", &format!("a_{i}"), now - i * 1000, 400, 512);
        }
        let total = coord.snapshot().total_data_bytes();
        let a_bytes = total - b_bytes;
        // Cap = 70% of what is on disk. Only A grew; B is ~1% of the store.
        let cfg = DiskPressureConfig {
            max_data_bytes: total * 70 / 100,
            ..DiskPressureConfig::default()
        };
        let status = DiskPressureStatus::new();
        let rep = evict_fifo_for_disk_pressure_with_fs_stats(
            &coord,
            &cfg,
            Some(&status),
            Some(FsDiskStats { total_bytes: total * 1000, available_bytes: total * 900 }),
            0,
            now,
        )
        .unwrap();
        let snap = coord.snapshot();
        let b_left = snap.segments.iter().filter(|s| s.tenant_id == "tenant-b").count();
        let a_left = snap.segments.iter().filter(|s| s.tenant_id == "tenant-a").count();
        println!(
            "[fifo-cap] total={total} a_bytes={a_bytes} b_bytes={b_bytes} cap={} evicted={} ids={:?} b_left={b_left}/4 a_left={a_left}/40",
            cfg.max_data_bytes, rep.segments_evicted, &rep.evicted_segment_ids[..rep.evicted_segment_ids.len().min(6)]
        );
        assert_eq!(
            b_left, 4,
            "tenant B (1% of bytes, did not grow) lost {} of 4 untiered segments because tenant A exceeded the global max_data_bytes cap",
            4 - b_left
        );
    }

    fn span(tenant: &str, i: u64, start_ms: i64) -> OtelSpanRecord {
        serde_json::from_value(json!({
            "trace_id": format!("{:032x}", (i as u128) << 8 | if tenant == "tenant-a" { 0xa } else { 0xb }),
            "span_id": format!("{:016x}", i + 1),
            "service_name": format!("svc-{tenant}"),
            "span_name": "GET /x",
            "start_time_ns": start_ms * 1_000_000,
            "end_time_ns": start_ms * 1_000_000 + 5_000_000,
            "duration_ns": 5_000_000u64,
            "attributes": { "pad": "y".repeat(256) },
            "tenant_id": tenant,
        }))
        .unwrap()
    }

    /// OTel store: one global `max_otel_bytes` FIFO cap. Tenant A's span flood evicts tenant B's
    /// (older) traces. There is no per-tenant accounting.
    #[test]
    fn r2_bug_otel_fifo_cap_evicts_other_tenants_traces() {
        let tmp = tempfile::tempdir().unwrap();
        let now = chrono::Utc::now().timestamp_millis();
        let mut cfg = OtelStoreConfig::default();
        cfg.flush_interval_secs = 0;
        cfg.compact_threshold = 0;
        let probe = OtelStore::open_with_config(tmp.path().join("probe"), cfg.clone()).unwrap();
        // Size one A segment to derive a cap.
        probe
            .ingest_spans((0..4096).map(|i| span("tenant-a", i, now)).collect())
            .unwrap();
        probe.flush().unwrap();
        let seg_bytes = dir_bytes(&tmp.path().join("probe"));
        drop(probe);

        cfg.max_otel_bytes = seg_bytes * 3; // room for ~3 segments
        let store = OtelStore::open_with_config(tmp.path().join("otel"), cfg).unwrap();
        // B: 200 spans one hour ago (its whole trace history).
        store
            .ingest_spans((0..200).map(|i| span("tenant-b", i, now - 3_600_000)).collect())
            .unwrap();
        store.flush().unwrap();
        let b_trace = format!("{:032x}", (7u128) << 8 | 0xb);
        let (b_before, _) = store.get_trace_for_tenant(Some("tenant-b"), &b_trace, 10).unwrap();
        // A: 6 segments of current spans.
        for batch in 0..6u64 {
            store
                .ingest_spans(
                    (0..4096).map(|i| span("tenant-a", batch * 4096 + i, now)).collect(),
                )
                .unwrap();
            store.flush().unwrap();
        }
        let rep = store.flush_and_maintain().unwrap();
        let (b_after, _) = store.get_trace_for_tenant(Some("tenant-b"), &b_trace, 10).unwrap();
        println!(
            "[otel-fifo] seg_bytes={seg_bytes} cap={} b_spans_before={} b_spans_after={} maintenance={:?}",
            seg_bytes * 3,
            b_before.len(),
            b_after.len(),
            rep.fifo_eviction
        );
        assert_eq!(b_before.len(), 1);
        assert_eq!(
            b_after.len(),
            1,
            "tenant B's trace was deleted by the global OTel FIFO cap after tenant A's span flood"
        );
    }

    fn dir_bytes(p: &Path) -> u64 {
        let mut total = 0;
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                let md = e.metadata().unwrap();
                if md.is_dir() {
                    total += dir_bytes(&e.path());
                } else if e.path().extension().is_some_and(|x| x == "ospan") {
                    total += md.len();
                }
            }
        }
        total
    }

    /// Tier-0 signal ring: one global 16,384-slot drop-oldest ring shared by all tenants. A's rules
    /// stay UNDER the per-(tenant, rule) flood breaker (600/min) yet 28 rules x 600 events overflow
    /// the ring and push tenant B's undrained signal out.
    #[test]
    fn r2_bug_tier0_ring_is_global_so_tenant_a_evicts_tenant_b_signals() {
        let ring = Tier0SignalRingBuffer::default();
        let breaker = Tier0RuleFloodBreaker::default();
        let now = chrono::Utc::now().timestamp_millis();
        let b_rec = vec![rec(now, 1, 8)];
        let mk = |idx: usize, rule: u32| Tier0Match {
            record_index: idx,
            event_id: [0u8; 16],
            event_time_ms: now,
            ingest_time_ms: now,
            class_uid: 1007,
            rule_id: rule,
            rule_uid: format!("rule-{rule}"),
            rule_name: format!("rule {rule}"),
            severity: "high".into(),
            computed_fields: None,
        };
        assert!(breaker.allow_signal("tenant-b", "rule-9000", "b rule"));
        ring.push_matches("tenant-b", &b_rec, &[mk(0, 9000)]);

        // Tenant A: one 600-event batch, each event matches 28 of A's rules.
        let a_recs: Vec<OcsfRecord> = (0..600).map(|i| rec(now, i, 8)).collect();
        let mut allowed = Vec::new();
        for rule in 0..28u32 {
            for idx in 0..600usize {
                if breaker.allow_signal("tenant-a", &format!("rule-{rule}"), "a rule") {
                    allowed.push(mk(idx, rule));
                }
            }
        }
        let a_allowed = allowed.len();
        let t = Instant::now();
        ring.push_matches("tenant-a", &a_recs, &allowed);
        let page = ring.drain_since(0, 2000);
        let b_present = page.signals.iter().any(|s| s.tenant_id == "tenant-b");
        println!(
            "[tier0-ring] capacity={} a_signals_allowed_by_breaker={a_allowed} breaker_suppressed={} ring_dropped_total={} oldest_seq={:?} b_signal_present={b_present} push_ms={}",
            ring.capacity(),
            breaker.signals_suppressed_total(),
            page.dropped_total,
            page.oldest_seq,
            t.elapsed().as_millis()
        );
        assert!(
            b_present,
            "tenant B's Tier-0 signal was evicted from the shared ring by tenant A's {a_allowed} signals (none were throttled by the breaker)"
        );
    }

    /// Tier-0 flood breaker: when all 4,096 tracked (tenant, rule) slots are throttled, every other
    /// tenant shares ONE overflow bucket. A fills the table and the overflow; B's first-ever signal
    /// for an untracked rule is then suppressed.
    #[test]
    fn r2_bug_tier0_breaker_overflow_bucket_is_shared_across_tenants() {
        let breaker = Tier0RuleFloodBreaker::default();
        let cap = breaker.max_tracked_rules();
        let per_min = breaker.max_signals_per_rule_per_min();
        let t = Instant::now();
        // A (or A spoofing tenant ids with a static key + X-Tenant-Id): cap + 1 keys, each flooded.
        for k in 0..=(cap as u32) {
            let rule = format!("a-rule-{k}");
            for _ in 0..=per_min {
                breaker.allow_signal("tenant-a", &rule, "a");
            }
        }
        let fill_ms = t.elapsed().as_millis();
        let b_allowed = breaker.allow_signal("tenant-b", "b-critical-rule", "b critical");
        println!(
            "[tier0-breaker] cap={cap} per_min={per_min} tracked={} fill_ms={fill_ms} a_calls={} b_first_signal_allowed={b_allowed} suppressed_total={}",
            breaker.tracked_rule_count(),
            (cap as u64 + 1) * (per_min + 1),
            breaker.signals_suppressed_total()
        );
        assert!(
            b_allowed,
            "tenant B's first signal on a quiet rule was suppressed: it landed in the shared overflow bucket that tenant A exhausted"
        );
    }

    /// Idempotency cache: one global LRU (default 65,536 keys) keyed by (tenant, key). A commits
    /// 65,536 keys and B's committed key is gone, so B's retry is ingested a second time.
    #[test]
    fn r2_bug_idempotency_lru_is_global_so_tenant_a_flushes_tenant_b_keys() {
        let cache = IdempotencyCache::new(65_536, Duration::from_secs(900));
        cache.commit("tenant-b", "b-batch-0001", 500);
        assert_eq!(cache.lookup("tenant-b", "b-batch-0001"), Some(500));
        let t = Instant::now();
        for i in 0..65_536u32 {
            cache.commit("tenant-a", &format!("a-{i}"), 1);
        }
        let got = cache.lookup("tenant-b", "b-batch-0001");
        println!(
            "[idem-lru] max_keys=65536 a_commits=65536 in {}ms cache_len={} b_lookup_after={got:?}",
            t.elapsed().as_millis(),
            cache.len()
        );
        assert_eq!(
            got,
            Some(500),
            "tenant B's dedup entry was evicted by tenant A's keys within the 900s TTL; B's retry will duplicate 500 events"
        );
    }

    /// Tenant quota: bucket table is capped at 4,096 tenants with evict-oldest. Touching 4,096 other
    /// tenant ids evicts A's EMPTY bucket, and A gets a fresh full burst (quota evasion).
    #[test]
    fn r2_bug_tenant_quota_bucket_eviction_resets_exhausted_tenant() {
        let q = TenantQuotaLimiter::new(100, 0, 5); // 500-event burst
        assert!(q.try_consume_events("tenant-a", 500));
        assert!(!q.try_consume_events("tenant-a", 400), "A is exhausted");
        for i in 0..4096 {
            q.has_event_headroom(&format!("spray-{i}"));
        }
        let again = q.try_consume_events("tenant-a", 400);
        println!("[quota-reset] a_allowed_400_right_after_exhaustion_and_4096_tenant_spray={again}");
        assert!(
            !again,
            "tenant A's exhausted bucket was evicted by 4,096 other tenant ids and came back full"
        );
    }

    /// Tenant quota: a batch larger than `eps * burst_secs` can never be admitted, no matter how long
    /// the tenant waits. A well-behaved tenant B sending one normal 10k-event batch at a 1,000 EPS /
    /// 5 s quota is rejected forever (429 + Retry-After: 1), which loops pull sources.
    #[test]
    fn r2_bug_tenant_quota_rejects_oversized_batch_forever() {
        let q = TenantQuotaLimiter::new(1000, 0, 5); // capacity 5,000 events
        let first = q.try_consume_events("tenant-b", 10_000);
        std::thread::sleep(Duration::from_millis(1200)); // honor Retry-After: 1
        let second = q.try_consume_events("tenant-b", 10_000);
        println!("[quota-oversize] capacity=5000 batch=10000 first={first} after_retry_after={second}");
        assert!(
            first || second,
            "an idle tenant can never ingest a 10,000-event batch at 1,000 EPS x 5 s burst; it should be admitted (debt) or split, not 429 forever"
        );
    }

    /// `BoundedSegmentReaderCache`: one global LRU. A's wide scan (more segments than the cache
    /// holds) evicts every hot reader of tenant B. Scaled 32:1 from the default cap of 2,048.
    #[test]
    fn r2_bug_reader_cache_thrash_evicts_other_tenants_hot_readers() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let coord = ManifestCoordinator::open(dir).unwrap();
        let now = 1_795_950_000_000i64;
        let (b_segs, a_segs, cap) = (24usize, 200usize, 64usize);
        for i in 0..b_segs {
            write_seg(dir, &coord, "tenant-b", &format!("b_{i:04}"), now - i as i64 * MS_PER_DAY, 2000, 64);
        }
        for i in 0..a_segs {
            write_seg(dir, &coord, "tenant-a", &format!("a_{i:04}"), now - i as i64 * MS_PER_DAY, 20, 16);
        }
        let _ = coord.checkpoint();
        drop(coord);
        let store =
            LiveOcsfStore::open_with_cache_caps(dir, ColdTierConfig::disabled(), 64, cap).unwrap();
        let scope_b = RbacScope { tenant_id: Some("tenant-b".into()), ..RbacScope::default() };
        let scope_a = RbacScope { tenant_id: Some("tenant-a".into()), ..RbacScope::default() };
        let sweep = |scope: &RbacScope| -> (usize, Duration, u64) {
            let m0 = store.cached_segment_reader_misses();
            let t = Instant::now();
            let n = store
                .for_each_matching_reader((None, None), None, scope, |_e, _r| Ok(()))
                .unwrap();
            (n, t.elapsed(), store.cached_segment_reader_misses() - m0)
        };
        let (n_b, cold, cold_miss) = sweep(&scope_b);
        assert_eq!(n_b, b_segs);
        let mut warm = Duration::MAX;
        let mut warm_miss = 0;
        for _ in 0..5 {
            let (_, d, m) = sweep(&scope_b);
            warm = warm.min(d);
            warm_miss += m;
        }
        let (n_a, a_dur, a_miss) = sweep(&scope_a);
        assert_eq!(n_a, a_segs);
        let (_, after, after_miss) = sweep(&scope_b);
        println!(
            "[reader-cache] cap={cap} b_segs={b_segs} a_segs={a_segs} | B cold={:?} misses={cold_miss} | B warm(best of 5)={:?} misses={warm_miss} | A sweep={:?} misses={a_miss} | B after A={:?} misses={after_miss} slowdown_vs_warm={:.0}x evictions_total={}",
            cold, warm, a_dur, after,
            after.as_secs_f64() / warm.as_secs_f64().max(1e-9),
            store.cached_segment_reader_evictions()
        );
        assert_eq!(warm_miss, 0);
        assert_eq!(
            after_miss, 0,
            "all {after_miss} of tenant B's hot segment readers were evicted by tenant A's wide scan and had to be re-opened"
        );
    }

}
