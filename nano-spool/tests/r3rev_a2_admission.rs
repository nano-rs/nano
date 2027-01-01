// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 adversarial review, lane a2: shared idempotency, tenant quota and the ingest
//! admission path. `r3_bug_*` tests fail by design (they assert the correct behavior and show
//! the bug); `r3_ok_*` tests are attacks the code withstood.
//!
//! Postgres tests need `NANOSIEM_TEST_DATABASE_URL`; the pause tests need `R3A2_PG_TEST_URL` and
//! `R3A2_PG_CONTAINER` (the docker container name it may `docker pause`).

use nano_spool::ingest::shared_state::{
    IdemClaim, InMemorySharedIngestState, PgSharedIngestState, QuotaCharge, QuotaLimits,
    SharedIngestState,
};
use nano_spool::ingest::{
    serve_with_config, FallibleIngestSink, IngestServerConfig, ParserRegistry,
};
use nano_spool::ingest::server::TenantQuotaLimiter;
use nano_spool::types::OcsfRecord;
use serde_json::json;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TOKEN: &str = "r3a2-token";

fn cfg() -> IngestServerConfig {
    IngestServerConfig {
        ingest_tokens: vec![TOKEN.to_string()],
        allow_unauthenticated_ingest: false,
        allow_static_key_tenant_header: true,
        idempotency_ttl: Duration::from_secs(900),
        idempotency_max_keys: 1024,
        ..IngestServerConfig::for_unauthenticated_tests()
    }
}

/// A sink that sleeps `delay` and counts rows (and their distinct (class, day) buckets).
fn slow_counting_sink(
    delay: Duration,
    rows: Arc<AtomicUsize>,
    buckets: Arc<Mutex<HashSet<(u32, i64)>>>,
) -> FallibleIngestSink {
    Arc::new(move |batch: Vec<OcsfRecord>| -> anyhow::Result<()> {
        std::thread::sleep(delay);
        let mut b = buckets.lock().unwrap();
        for r in &batch {
            b.insert((r.class_uid, r.event_time_ms.div_euclid(86_400_000)));
        }
        rows.fetch_add(batch.len(), Ordering::SeqCst);
        Ok(())
    })
}

fn ndjson(tag: &str, n: usize, ts: i64) -> String {
    let mut s = String::new();
    for i in 0..n {
        s.push_str(
            &json!({
                "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": ts,
                "device": { "hostname": "h1" },
                "process": { "name": "r3a2", "cmd_line": format!("{tag}-{i}") },
                "metadata": { "version": "1.10.0", "log_source": "r3a2" }
            })
            .to_string(),
        );
        s.push('\n');
    }
    s
}

async fn post_key(
    client: &reqwest::Client,
    base: &str,
    tenant: &str,
    key: Option<&str>,
    body: String,
) -> u16 {
    let mut rb = client
        .post(format!("{base}/ingest"))
        .header("X-Nano-Ingest-Token", TOKEN)
        .header("X-Tenant-Id", tenant);
    if let Some(k) = key {
        rb = rb.header("Idempotency-Key", k);
    }
    rb.body(body).send().await.map(|r| r.status().as_u16()).unwrap_or(0)
}

fn throwaway_pg() -> Option<nanosiem_test_db::PgDatabase> {
    nanosiem_test_db::PgDatabase::create_blocking("admission").ok()
}

/// The server these tests may `docker pause`, so it is never the shared one.
fn pausable_pg_url() -> Result<String, nanosiem_test_db::Unset> {
    nanosiem_test_db::dedicated_url(nanosiem_test_db::Db::Postgres, "R3A2_PG_TEST_URL")
}

fn uniq(tag: &str) -> String {
    format!("{tag}-{}", chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0))
}

// ---------------------------------------------------------------------------------------------
// 1. The request timeout drops the handler future (and its IdemTicket) while the blocking
//    write keeps going. The claim is released, the write still lands, and the client's retry
//    with the same Idempotency-Key is stored a second time.
// ---------------------------------------------------------------------------------------------

async fn timeout_then_retry(shared: Option<Arc<dyn SharedIngestState>>) -> (Vec<u16>, usize) {
    let rows = Arc::new(AtomicUsize::new(0));
    let buckets = Arc::new(Mutex::new(HashSet::new()));
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            fallible_sink: Some(slow_counting_sink(Duration::from_millis(2_500), rows.clone(), buckets)),
            request_timeout: Duration::from_secs(1),
            shared_state: shared,
            ..cfg()
        },
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let tenant = uniq("t-timeout");
    let body = ndjson("to", 5, chrono::Utc::now().timestamp_millis());
    let mut codes = Vec::new();
    codes.push(post_key(&client, &base, &tenant, Some("k-timeout"), body.clone()).await);
    // Let the abandoned write finish, then retry exactly as a shipper would after a 408.
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    codes.push(post_key(&client, &base, &tenant, Some("k-timeout"), body.clone()).await);
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    server.shutdown().await;
    (codes, rows.load(Ordering::SeqCst))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_bug_request_timeout_releases_key_while_write_lands_single_node() {
    let (codes, rows) = timeout_then_retry(None).await;
    println!("R3A2 timeout single-node: statuses={codes:?} rows_stored={rows}");
    assert_eq!(rows, 5, "a 408 then a same-key retry stored the batch {} times", rows / 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_bug_request_timeout_releases_key_while_write_lands_shared_memory() {
    let (codes, rows) = timeout_then_retry(Some(Arc::new(InMemorySharedIngestState::new()))).await;
    println!("R3A2 timeout shared-memory: statuses={codes:?} rows_stored={rows}");
    assert_eq!(rows, 5, "a 408 then a same-key retry stored the batch {} times", rows / 5);
}

// ---------------------------------------------------------------------------------------------
// 2. Without shared state (the default single-node mode, and every replica's fallback during a
//    Postgres outage) the per-replica cache has no in-flight state: two concurrent requests
//    with the same key and body are both written.
// ---------------------------------------------------------------------------------------------

async fn concurrent_same_key(shared: Option<Arc<dyn SharedIngestState>>) -> (Vec<u16>, usize) {
    let rows = Arc::new(AtomicUsize::new(0));
    let buckets = Arc::new(Mutex::new(HashSet::new()));
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            fallible_sink: Some(slow_counting_sink(Duration::from_millis(600), rows.clone(), buckets)),
            shared_state: shared,
            ..cfg()
        },
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let tenant = uniq("t-conc");
    let body = ndjson("cc", 5, chrono::Utc::now().timestamp_millis());
    let a = post_key(&client, &base, &tenant, Some("k-conc"), body.clone());
    let b = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        post_key(&client, &base, &tenant, Some("k-conc"), body.clone()).await
    };
    let (ca, cb) = tokio::join!(a, b);
    server.shutdown().await;
    (vec![ca, cb], rows.load(Ordering::SeqCst))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_bug_local_cache_concurrent_same_key_is_stored_twice() {
    let (codes, rows) = concurrent_same_key(None).await;
    println!("R3A2 concurrent single-node: statuses={codes:?} rows_stored={rows}");
    assert_eq!(rows, 5, "two concurrent same-key requests stored the batch {} times", rows / 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_ok_shared_memory_concurrent_same_key_is_409_in_flight() {
    let (codes, rows) = concurrent_same_key(Some(Arc::new(InMemorySharedIngestState::new()))).await;
    println!("R3A2 concurrent shared-memory: statuses={codes:?} rows_stored={rows}");
    assert_eq!(rows, 5);
    assert!(codes.contains(&409) && codes.contains(&200), "{codes:?}");
}

// ---------------------------------------------------------------------------------------------
// 3. Shared sliding-window quota: an oversized batch (more events than the whole window) is
//    admitted whenever the window plus the weighted previous window is empty. Unlike the local
//    token bucket it leaves no debt, so it is admitted again two windows later: the sustained
//    rate is batch_size / (2 x burst_secs), with no bound from max_eps.
// ---------------------------------------------------------------------------------------------

fn oversized_loop(q: &TenantQuotaLimiter, tenant: &str, batch: usize, run: Duration) -> usize {
    let start = Instant::now();
    let mut admitted = 0usize;
    while start.elapsed() < run {
        if q.try_consume_events(tenant, batch) {
            admitted += batch;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    admitted
}

fn shared_quota_bypass(shared: Arc<dyn SharedIngestState>) {
    let run = Duration::from_millis(6_500);
    let tenant = uniq("t-oversize");
    let local = TenantQuotaLimiter::new(20, 0, 1);
    let shared_q = TenantQuotaLimiter::with_shared(20, 0, 1, Some(Arc::clone(&shared)));
    let (l, s) = std::thread::scope(|sc| {
        let a = sc.spawn(|| oversized_loop(&local, &tenant, 5_000, run));
        let b = sc.spawn(|| oversized_loop(&shared_q, &tenant, 5_000, run));
        (a.join().unwrap(), b.join().unwrap())
    });
    let allowed = 20.0 * run.as_secs_f64();
    println!(
        "R3A2 oversized batches backend={} quota=20 eps over {:.1}s (~{allowed:.0} events): local bucket admitted {l}, shared window admitted {s} (errors={})",
        shared.backend(),
        run.as_secs_f64(),
        shared_q.shared_errors_total()
    );
    assert!(
        s <= l,
        "shared quota admitted {s} events vs {l} for the local bucket under a 20 eps quota"
    );
}

#[test]
fn r3_bug_shared_quota_oversized_batch_no_debt_memory() {
    shared_quota_bypass(Arc::new(InMemorySharedIngestState::new()));
}

#[test]
fn r3_bug_shared_quota_oversized_batch_no_debt_postgres() {
    let Some(test_db) = throwaway_pg() else {
        eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
        return;
    };
    let url = test_db.url.clone();
    shared_quota_bypass(Arc::new(PgSharedIngestState::connect(&url).unwrap()));
}

// The same for bytes: one body bigger than max_bytes_per_sec x burst_secs every two windows.
#[test]
fn r3_bug_shared_quota_oversized_body_no_debt_memory() {
    let shared: Arc<dyn SharedIngestState> = Arc::new(InMemorySharedIngestState::new());
    let tenant = uniq("t-bytes");
    let local = TenantQuotaLimiter::new(0, 100_000, 1);
    let shared_q = TenantQuotaLimiter::with_shared(0, 100_000, 1, Some(shared));
    let run = Duration::from_millis(6_500);
    let body = 2_000_000usize;
    let go = |q: &TenantQuotaLimiter| {
        let start = Instant::now();
        let mut n = 0usize;
        while start.elapsed() < run {
            if q.try_admit_bytes(&tenant, body) {
                n += body;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        n
    };
    let (l, s) = std::thread::scope(|sc| {
        let a = sc.spawn(|| go(&local));
        let b = sc.spawn(|| go(&shared_q));
        (a.join().unwrap(), b.join().unwrap())
    });
    println!("R3A2 oversized bodies quota=100 KB/s over 6.5s: local admitted {l} bytes, shared admitted {s} bytes");
    assert!(s <= l, "shared byte quota admitted {s} bytes vs {l} locally");
}

// ---------------------------------------------------------------------------------------------
// 4. Stale-pending takeover: replica A's claim goes stale (slow, not dead), B takes it over,
//    then A's request fails and drops its ticket. A's release deletes B's live claim (release
//    does not check who owns the row), so C gets Fresh while B is still writing.
// ---------------------------------------------------------------------------------------------

fn pg_exec(url: &str, sql: String) {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let pool = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(url).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&pool).await.unwrap();
        pool.close().await;
    });
}

fn pg_row(url: &str, tenant: &str, key: &str) -> Option<(String, i64)> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let pool = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(url).await.unwrap();
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT state, claimed_at_ms FROM nanostore_ingest_idempotency WHERE tenant_id = $1 AND idem_key = $2",
        )
        .bind(tenant)
        .bind(key)
        .fetch_optional(&pool)
        .await
        .unwrap();
        pool.close().await;
        row
    })
}

#[test]
fn r3_bug_stale_takeover_loser_release_frees_winner_claim_postgres() {
    let Some(test_db) = throwaway_pg() else {
        eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
        return;
    };
    let url = test_db.url.clone();
    let a = PgSharedIngestState::connect(&url).unwrap();
    let b = PgSharedIngestState::connect(&url).unwrap();
    let c = PgSharedIngestState::connect(&url).unwrap();
    let ttl = Duration::from_secs(900);
    let tenant = uniq("t-stale");
    assert_eq!(a.idem_claim(&tenant, "k", "h", ttl).unwrap(), IdemClaim::Fresh);
    // A has been stuck for 121 s without a heartbeat (paused, partitioned): backdate its claim
    // and its last heartbeat instead of waiting. (Since R3-a2-5 a live writer heartbeats every
    // 20 s and is never taken over; only a silent one is.)
    pg_exec(
        &url,
        format!(
            "UPDATE nanostore_ingest_idempotency SET claimed_at_ms = claimed_at_ms - 121000, \
             heartbeat_at_ms = heartbeat_at_ms - 121000 \
             WHERE tenant_id = '{tenant}' AND idem_key = 'k'"
        ),
    );
    assert_eq!(b.idem_claim(&tenant, "k", "h", ttl).unwrap(), IdemClaim::Fresh, "B takes over");
    // A finally fails (sink error, timeout): its ticket drop releases "its" claim.
    a.idem_release(&tenant, "k").unwrap();
    let after = pg_row(&url, &tenant, "k");
    let c_claim = c.idem_claim(&tenant, "k", "h", ttl).unwrap();
    println!("R3A2 stale takeover: row after A's release = {after:?}; C's claim while B writes = {c_claim:?}");
    assert_eq!(c_claim, IdemClaim::InFlight, "B's live claim was deleted by A's release");
}

/// The takeover itself: A is slow, not dead; B's same-body retry after 120 s is written too.
#[test]
fn r3_bug_stale_takeover_of_slow_writer_double_stores_postgres() {
    let Some(test_db) = throwaway_pg() else {
        eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
        return;
    };
    let url = test_db.url.clone();
    let a = PgSharedIngestState::connect(&url).unwrap();
    let b = PgSharedIngestState::connect(&url).unwrap();
    let ttl = Duration::from_secs(900);
    let tenant = uniq("t-slow");
    assert_eq!(a.idem_claim(&tenant, "k", "h", ttl).unwrap(), IdemClaim::Fresh);
    pg_exec(
        &url,
        format!(
            "UPDATE nanostore_ingest_idempotency SET claimed_at_ms = claimed_at_ms - 121000 \
             WHERE tenant_id = '{tenant}' AND idem_key = 'k'"
        ),
    );
    let b_claim = b.idem_claim(&tenant, "k", "h", ttl).unwrap();
    // Both now complete: two writes for one key.
    a.idem_complete(&tenant, "k", 5, ttl).unwrap();
    b.idem_complete(&tenant, "k", 5, ttl).unwrap();
    println!("R3A2 slow writer takeover: B's claim = {b_claim:?} (A still owns a live write)");
    assert_ne!(b_claim, IdemClaim::Fresh, "B was allowed to write a key A is still writing");
}

// ---------------------------------------------------------------------------------------------
// 5. Postgres blackhole (docker pause): each shared call blocks ~5 s, then falls back. The
//    claim that timed out is applied when Postgres comes back, leaving an orphan `pending`
//    row: the replica already wrote the batch through its local fallback, other replicas
//    answer 409 for 120 s and then take it over and write it again.
// ---------------------------------------------------------------------------------------------

fn docker(args: &[&str]) {
    let st = std::process::Command::new("docker").args(args).status().unwrap();
    assert!(st.success(), "docker {args:?}");
}

#[test]
fn r3_bug_pg_blackhole_late_claim_orphans_pending_row() {
    let (Ok(url), Ok(ctr)) = (pausable_pg_url(), std::env::var("R3A2_PG_CONTAINER")) else {
        eprintln!("skipped: set R3A2_PG_TEST_URL and R3A2_PG_CONTAINER");
        return;
    };
    let a = PgSharedIngestState::connect(&url).unwrap();
    let ttl = Duration::from_secs(900);
    let tenant = uniq("t-blackhole");
    // Warm the pool.
    assert_eq!(a.idem_claim(&tenant, "warm", "h", ttl).unwrap(), IdemClaim::Fresh);
    docker(&["pause", &ctr]);
    let unpause_ctr = ctr.clone();
    let unpauser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(8));
        docker(&["unpause", &unpause_ctr]);
    });
    let t0 = Instant::now();
    let claim = a.idem_claim(&tenant, "k", "h", ttl);
    let claim_ms = t0.elapsed().as_millis();
    let t1 = Instant::now();
    let quota = a.quota_charge(
        &tenant,
        QuotaLimits { max_eps: 20, max_bytes_per_sec: 0, burst_secs: 1 },
        QuotaCharge { events: 5, bytes: 0, need_event_headroom: false },
    );
    let quota_ms = t1.elapsed().as_millis();
    unpauser.join().unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let row = pg_row(&url, &tenant, "k");
    let b = PgSharedIngestState::connect(&url).unwrap();
    let b_claim = b.idem_claim(&tenant, "k", "h", ttl).unwrap();
    println!(
        "R3A2 pg blackhole: claim -> {:?} after {claim_ms} ms; quota_charge -> {:?} after {quota_ms} ms; \
         row after unpause = {row:?}; replica B claim of the same key = {b_claim:?}",
        claim.as_ref().map_err(|e| e.to_string()),
        quota.as_ref().map_err(|e| e.to_string()),
    );
    assert!(claim.is_err(), "expected the claim to time out while Postgres is paused");
    assert_eq!(
        b_claim,
        IdemClaim::Fresh,
        "an errored (fallen-back) claim left a pending row behind: other replicas say InFlight, then take it over"
    );
}

/// HTTP latency of one request while Postgres is blackholed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_measure_pg_blackhole_request_latency() {
    let (Ok(url), Ok(ctr)) = (pausable_pg_url(), std::env::var("R3A2_PG_CONTAINER")) else {
        eprintln!("skipped: set R3A2_PG_TEST_URL and R3A2_PG_CONTAINER");
        return;
    };
    let shared: Arc<dyn SharedIngestState> = Arc::new(PgSharedIngestState::connect(&url).unwrap());
    let rows = Arc::new(AtomicUsize::new(0));
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            fallible_sink: Some(slow_counting_sink(Duration::ZERO, rows.clone(), Arc::new(Mutex::new(HashSet::new())))),
            shared_state: Some(shared),
            tenant_max_eps: 1_000,
            tenant_max_bytes_per_sec: 10_000_000,
            tenant_burst_secs: 1,
            ..cfg()
        },
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let tenant = uniq("t-lat");
    let ts = chrono::Utc::now().timestamp_millis();
    let t = Instant::now();
    let warm = post_key(&client, &base, &tenant, Some("warm"), ndjson("w", 5, ts)).await;
    let warm_ms = t.elapsed().as_millis();
    docker(&["pause", &ctr]);
    let t = Instant::now();
    let with_key = post_key(&client, &base, &tenant, Some("k1"), ndjson("a", 5, ts)).await;
    let with_key_ms = t.elapsed().as_millis();
    let t = Instant::now();
    let no_key = post_key(&client, &base, &tenant, None, ndjson("b", 5, ts)).await;
    let no_key_ms = t.elapsed().as_millis();
    docker(&["unpause", &ctr]);
    server.shutdown().await;
    println!(
        "R3A2 pg blackhole latency: healthy {warm} in {warm_ms} ms; paused with key {with_key} in {with_key_ms} ms; \
         paused no key {no_key} in {no_key_ms} ms; rows stored {}",
        rows.load(Ordering::SeqCst)
    );
}

// ---------------------------------------------------------------------------------------------
// 6. Bucket fan-out cap: /ingest refuses > 256 (class, day) buckets, OTLP logs does not.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_bug_otlp_logs_bypasses_bucket_fanout_cap() {
    let rows = Arc::new(AtomicUsize::new(0));
    let buckets = Arc::new(Mutex::new(HashSet::new()));
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            fallible_sink: Some(slow_counting_sink(Duration::ZERO, rows.clone(), buckets.clone())),
            ..cfg()
        },
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp_millis();
    let recs: Vec<_> = (0..360i64)
        .map(|d| {
            json!({
                "timeUnixNano": ((now - d * 86_400_000 - 60_000) as i128 * 1_000_000).to_string(),
                "body": { "stringValue": format!("spray day {d}") }
            })
        })
        .collect();
    let otlp = json!({ "resourceLogs": [ { "resource": { "attributes": [] },
        "scopeLogs": [ { "logRecords": recs } ] } ] });
    let otlp_status = client
        .post(format!("{base}/v1/logs"))
        .header("X-Nano-Ingest-Token", TOKEN)
        .header("Content-Type", "application/json")
        .body(otlp.to_string())
        .send()
        .await
        .map(|r| r.status().as_u16())
        .unwrap_or(0);
    let otlp_buckets = buckets.lock().unwrap().len();
    // The same spray on /ingest for comparison.
    let mut nd = String::new();
    for d in 0..360i64 {
        nd.push_str(&ndjson(&format!("d{d}"), 1, now - d * 86_400_000 - 60_000));
    }
    let ingest_status = post_key(&client, &base, "tenant-spray", None, nd).await;
    server.shutdown().await;
    println!(
        "R3A2 fan-out: OTLP logs status {otlp_status}, {otlp_buckets} (class, day) buckets stored; /ingest status {ingest_status}"
    );
    assert_eq!(ingest_status, 422, "/ingest cap");
    assert!(
        otlp_status != 200 || otlp_buckets <= 256,
        "OTLP logs stored {otlp_buckets} (class, day) buckets in one request (cap 256 on /ingest)"
    );
}

// ---------------------------------------------------------------------------------------------
// 7. Attacks that held.
// ---------------------------------------------------------------------------------------------

/// Header variants: case, surrounding whitespace, the alternate header, and a second
/// Idempotency-Key header all map to the same key; a different tenant with the same key is
/// independent; a whitespace-only key is treated as no key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_ok_idempotency_header_variants() {
    let rows = Arc::new(AtomicUsize::new(0));
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            fallible_sink: Some(slow_counting_sink(Duration::ZERO, rows.clone(), Arc::new(Mutex::new(HashSet::new())))),
            shared_state: Some(Arc::new(InMemorySharedIngestState::new())),
            ..cfg()
        },
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let ts = chrono::Utc::now().timestamp_millis();
    let body = ndjson("hv", 3, ts);
    let send = |hdrs: Vec<(&'static str, &'static str)>, tenant: &'static str, body: String| {
        let client = client.clone();
        let base = base.clone();
        async move {
            let mut rb = client
                .post(format!("{base}/ingest"))
                .header("X-Nano-Ingest-Token", TOKEN)
                .header("X-Tenant-Id", tenant);
            for (k, v) in hdrs {
                rb = rb.header(k, v);
            }
            let r = rb.body(body).send().await.unwrap();
            let st = r.status().as_u16();
            let j: serde_json::Value = r.json().await.unwrap_or_default();
            (st, j["deduplicated"].as_bool().unwrap_or(false))
        }
    };
    let first = send(vec![("Idempotency-Key", "hk-1")], "t-hv", body.clone()).await;
    let lower = send(vec![("idempotency-key", "  hk-1  ")], "t-hv", body.clone()).await;
    let alt = send(vec![("X-Nano-Idempotency-Key", "hk-1")], "t-hv", body.clone()).await;
    let dup_hdr = send(vec![("Idempotency-Key", "hk-1"), ("Idempotency-Key", "hk-2")], "t-hv", body.clone()).await;
    let other_tenant = send(vec![("Idempotency-Key", "hk-1")], "t-hv-2", body.clone()).await;
    let diff_body = send(vec![("Idempotency-Key", "hk-1")], "t-hv", ndjson("other", 3, ts)).await;
    let blank = send(vec![("Idempotency-Key", "   ")], "t-hv", body.clone()).await;
    let long = send(vec![("Idempotency-Key", Box::leak("x".repeat(257).into_boxed_str()))], "t-hv", body.clone()).await;
    server.shutdown().await;
    println!(
        "R3A2 headers: first={first:?} lower+ws={lower:?} alt={alt:?} dup_hdr={dup_hdr:?} other_tenant={other_tenant:?} \
         diff_body={diff_body:?} blank={blank:?} long={long:?} rows={}",
        rows.load(Ordering::SeqCst)
    );
    assert_eq!(first, (200, false));
    assert_eq!(lower, (200, true));
    assert_eq!(alt, (200, true));
    assert_eq!(dup_hdr, (200, true));
    assert_eq!(other_tenant, (200, false));
    assert_eq!(diff_body.0, 409);
    assert_eq!(blank, (200, false), "blank key = no key");
    assert_eq!(long.0, 400);
}

/// The same events gzip-encoded under the same key: hashed as sent, so a 409, not a dedup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_ok_gzip_and_identity_same_key_is_conflict_not_double_store() {
    use std::io::Write;
    let rows = Arc::new(AtomicUsize::new(0));
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            fallible_sink: Some(slow_counting_sink(Duration::ZERO, rows.clone(), Arc::new(Mutex::new(HashSet::new())))),
            shared_state: Some(Arc::new(InMemorySharedIngestState::new())),
            ..cfg()
        },
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let body = ndjson("gz", 4, chrono::Utc::now().timestamp_millis());
    let id = post_key(&client, &base, "t-gz", Some("gz-1"), body.clone()).await;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(body.as_bytes()).unwrap();
    let gz = enc.finish().unwrap();
    let gz_status = client
        .post(format!("{base}/ingest"))
        .header("X-Nano-Ingest-Token", TOKEN)
        .header("X-Tenant-Id", "t-gz")
        .header("Idempotency-Key", "gz-1")
        .header("Content-Encoding", "gzip")
        .body(gz)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    server.shutdown().await;
    println!("R3A2 gzip vs identity same key: identity {id}, gzip {gz_status}, rows {}", rows.load(Ordering::SeqCst));
    assert_eq!(rows.load(Ordering::SeqCst), 4, "stored once");
    assert_eq!(gz_status, 409);
}

/// Many concurrent racers for one key across two "replicas" on Postgres: exactly one Fresh.
#[test]
fn r3_ok_pg_concurrent_claim_single_winner() {
    let Some(test_db) = throwaway_pg() else {
        eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
        return;
    };
    let url = test_db.url.clone();
    let reps: Vec<Arc<PgSharedIngestState>> =
        (0..2).map(|_| Arc::new(PgSharedIngestState::connect(&url).unwrap())).collect();
    let ttl = Duration::from_secs(900);
    for round in 0..20 {
        let tenant = uniq(&format!("t-race{round}"));
        let fresh: usize = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..16)
                .map(|i| {
                    let r = Arc::clone(&reps[i % 2]);
                    let tenant = tenant.clone();
                    sc.spawn(move || (r.idem_claim(&tenant, "k", "h", ttl).unwrap() == IdemClaim::Fresh) as usize)
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(fresh, 1, "round {round}: {fresh} racers got Fresh");
    }
    println!("R3A2 pg race: 20 rounds x 16 racers, exactly one Fresh each");
}

/// Postgres quota race across two replicas at the window edge: never more than the window cap
/// (plus the weighted previous window) for single-event charges.
#[test]
fn r3_ok_pg_quota_race_two_replicas() {
    let Some(test_db) = throwaway_pg() else {
        eprintln!("skipped: set NANOSIEM_TEST_DATABASE_URL");
        return;
    };
    let url = test_db.url.clone();
    let reps: Vec<Arc<PgSharedIngestState>> =
        (0..2).map(|_| Arc::new(PgSharedIngestState::connect(&url).unwrap())).collect();
    let l = QuotaLimits { max_eps: 50, max_bytes_per_sec: 0, burst_secs: 1 };
    let tenant = uniq("t-qrace");
    let start = Instant::now();
    let ok: usize = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..8)
            .map(|i| {
                let r = Arc::clone(&reps[i % 2]);
                let tenant = tenant.clone();
                sc.spawn(move || {
                    let mut n = 0;
                    while start.elapsed() < Duration::from_secs(4) {
                        if r.quota_charge(&tenant, l, QuotaCharge { events: 1, bytes: 0, need_event_headroom: false }).unwrap() {
                            n += 1;
                        }
                    }
                    n
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).sum()
    });
    let secs = start.elapsed().as_secs_f64();
    println!("R3A2 pg quota race: 8 threads / 2 replicas, 50 eps, {secs:.1}s -> {ok} admitted ({:.1} eps)", ok as f64 / secs);
    // Sliding-window estimate: at most ~cap per window plus one window of burst.
    assert!((ok as f64) <= 50.0 * (secs + 1.0) + 1.0, "{ok}");
}

/// Refund accounting: refund is clamped at zero and never exceeds what was charged in the
/// current window, and a refund to another tenant changes nothing for this one.
#[test]
fn r3_ok_refund_cannot_mint_tokens_shared_memory() {
    let shared: Arc<dyn SharedIngestState> = Arc::new(InMemorySharedIngestState::new());
    let q = TenantQuotaLimiter::with_shared(0, 1_000, 1, Some(shared));
    let t = uniq("t-refund");
    assert!(q.try_admit_bytes(&t, 1_000));
    q.refund_bytes(&t, 1_000_000);
    q.refund_bytes(&t, 1_000_000);
    q.refund_bytes("someone-else", 1_000_000);
    assert!(q.try_admit_bytes(&t, 1_000), "refunded back to empty");
    assert!(!q.try_admit_bytes(&t, 1), "refund did not create negative usage");
    let local = TenantQuotaLimiter::new(0, 1_000, 1);
    assert!(local.try_admit_bytes(&t, 1_000));
    local.refund_bytes(&t, 1_000_000);
    assert!(local.try_admit_bytes(&t, 1_000));
    assert!(!local.try_admit_bytes(&t, 1_000), "local refund capped at bucket capacity");
}
