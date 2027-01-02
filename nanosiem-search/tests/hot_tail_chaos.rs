// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6224: Automated Offline Chaos Test Suite for NanoStore Multi-VM & Single-VM
//! Mirrored In-Memory Hot Tail (Phase 2 — Sub-Second Freshness across ALL Providers & Topologies).
//!
//! Zero cloud credentials, zero external Postgres, zero ClickHouse — boots real:
//! - `MultiVmIngestFlusher` + crash-safe WAL + bounded `HotTailRing`
//! - Real HTTP `IngestServer` (`GET /internal/hot-tail/chunks` behind `NANO_INTERNAL_CONTROL_TOKEN`)
//! - `InMemorySegmentCatalog` (`nanostore_committed_flushes` + `nanostore_ingest_nodes`)
//! - `InMemoryObjectStore` (plus fault-injecting `FailFirstPutObjectStore`)
//! - `DistributedCompactorGc` (rapid L1 -> L2 compaction + tombstone GC)
//! - `HotTailMirror` (dynamic node discovery, real HTTP long-polling, `NHT1` binary frames,
//!   in-process zero-hop fast path, GDPR propagation, degraded-node detection)
//! - `NanoOcsfBackend` (`* | stats count`, `ScopeSet`, multi-tenant RBAC, `PARTIAL_RESULTS_DEGRADED`)
//! - `LiveIngestPipeline` (Single-VM / Cloudflare Containers zero-hop fast path)
//!
//! Scenarios covered:
//!   1. `chaos_1_concurrent_flush_exact_once_and_subsecond_freshness`
//!   2. `chaos_2_upload_retry_with_reminted_segment_id_exact_once`
//!   3. `chaos_3_rapid_l1_to_l2_compaction_during_grace_window_exact_once`
//!   4. `chaos_4_ingest_crash_wal_replay_and_epoch_reset_no_double_count_no_stuck_watermark`
//!   5. `chaos_5_multitenant_scopeset_isolation_auth_and_gdpr_erasure`
//!   6. `chaos_6_unreachable_ingest_node_returns_partial_results_warning`
//!   7. `chaos_7_feature_flag_off_zero_overhead_and_single_vm_zero_hop`

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{TimeZone, Utc};
use nano_spool::ingest::{
    deterministic_source_type_id, serve_with_config, EnrichmentGrant, IngestServerConfig,
    IngestServerHandle, ParserRegistry,
};
use nano_spool::storage::catalog::{
    ActiveIngestNode, CatalogFilter, CompactorGcConfig, DistributedCompactorGc,
    InMemorySegmentCatalog, SegmentCatalog,
};
use nano_spool::storage::hot_tail::{
    decode_hot_tail_poll_frame, ActiveNodesFetcher, HotTailConfig, HotTailMirror, HotTailRing,
    HOT_TAIL_WIRE_CONTENT_TYPE,
};
use nano_spool::storage::live_store::{
    gdpr_subject_hash, GdprErasureMode, GdprErasureRule, LiveIngestConfig, LiveIngestPipeline,
};
use nano_spool::storage::multivm::{
    MultiVmFlusherConfig, MultiVmIngestFlusher, NANO_INTERNAL_TOKEN_HEADER,
};
use nano_spool::storage::object_store::{
    ColdTierConfig, InMemoryObjectStore, ObjectMeta, ObjectStore,
};
use nano_spool::storage::{Result as StorageResult, StorageError};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::search::{SearchRequest, SearchResponse, TimeRangeInput};
use nanosiem_search::NanoOcsfBackend;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

const TEST_INTERNAL_TOKEN: &str = "nan-6224-chaos-internal-control-token";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hot_tail_enabled_cfg(chunk_ms: u64, grace_secs: u64) -> HotTailConfig {
    HotTailConfig {
        enabled: true,
        chunk_interval_ms: chunk_ms,
        chunk_max_rows: 8_192,
        max_ring_bytes: 32 * 1024 * 1024,
        search_max_bytes: 64 * 1024 * 1024,
        grace_secs,
        max_chunks: 1_024,
        node_heartbeat_ttl_secs: 35,
    }
}

fn make_auth_records(
    tenant_id: &str,
    source_type: &str,
    user_email: &str,
    host: &str,
    base_ms: i64,
    start_seq: u32,
    count: usize,
) -> Vec<OcsfRecord> {
    let class_uid = 3002u32;
    let st_id = deterministic_source_type_id(source_type);
    (0..count)
        .map(|i| {
            let seq = start_seq + i as u32;
            let ts_ms = base_ms + (i as i64);
            let payload = json!({
                "class_uid": class_uid,
                "category_uid": 3,
                "activity_id": 1,
                "severity_id": 1,
                "time": ts_ms,
                "message": format!("login user={user_email} host={host} seq={seq}"),
                "metadata": {
                    "version": "1.1.0",
                    "log_source": source_type,
                    "_nano_tenant_id": tenant_id,
                },
                "device": { "hostname": host },
                "actor": {
                    "user": {
                        "name": user_email,
                        "email_addr": user_email,
                    }
                }
            });
            let wire_bytes = serde_json::to_vec(&payload).map(|v| v.len()).unwrap_or(128);
            OcsfRecord {
                id: mint_uuidv8(ts_ms, class_uid, st_id, seq as u64),
                class_uid,
                ocsf_version: OcsfVersion::V1_10,
                event_time_ms: ts_ms,
                ingest_time_ms: ts_ms,
                source_type: source_type.to_string(),
                source_type_id: st_id,
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        })
        .collect()
}

fn stats_count_request(query: &str, start_ms: i64, end_ms: i64) -> SearchRequest {
    SearchRequest {
        query: query.to_string(),
        time_range: TimeRangeInput::new(
            Utc.timestamp_millis_opt(start_ms).unwrap(),
            Utc.timestamp_millis_opt(end_ms).unwrap(),
        ),
        limit: Some(100),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: None,
        dataset: None,
        deep_scan: None,
    }
}

fn extract_stats_count(resp: &SearchResponse) -> u64 {
    resp.results
        .first()
        .and_then(|row| row.get("count"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
}

async fn run_stats_count(
    backend: &Arc<NanoOcsfBackend>,
    query: &str,
    start_ms: i64,
    end_ms: i64,
    scope: &ScopeSet,
    tenant_id: Option<&str>,
) -> SearchResponse {
    let req = stats_count_request(query, start_ms, end_ms);
    let scoped_backend = match tenant_id {
        Some(tid) => backend.for_tenant(Some(tid.to_string())),
        None => Arc::clone(backend),
    };
    scoped_backend
        .execute_search_for_tenant(&req, scope, tenant_id)
        .await
        .expect("execute_search_for_tenant")
}

async fn spawn_hot_tail_ingest_server(
    ring: Option<Arc<HotTailRing>>,
    internal_token: &str,
) -> IngestServerHandle {
    let registry = Arc::new(ParserRegistry::new());
    serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        registry,
        None,
        IngestServerConfig {
            shard_id: 0,
            allow_unauthenticated_ingest: true,
            internal_control_token: Some(internal_token.to_string()),
            allow_unauthenticated_internal: false,
            hot_tail_ring: ring,
            ..IngestServerConfig::default()
        },
    )
    .await
    .expect("bind hot-tail ingest HTTP server")
}

fn catalog_nodes_fetcher(catalog: Arc<InMemorySegmentCatalog>) -> ActiveNodesFetcher {
    Arc::new(move || {
        let cat = Arc::clone(&catalog);
        Box::pin(async move { cat.list_active_ingest_nodes(35).await })
    })
}

fn start_http_mirror_for_catalog(
    cfg: HotTailConfig,
    catalog: Arc<InMemorySegmentCatalog>,
    internal_token: &str,
) -> Arc<HotTailMirror> {
    let mirror = Arc::new(HotTailMirror::new(cfg));
    mirror.start_background_polling(
        Some(catalog_nodes_fetcher(catalog)),
        Vec::new(),
        Some(internal_token.to_string()),
        None,
        Some(Duration::from_millis(50)),
    );
    mirror
}

/// Minimal raw HTTP/1.1 client over `tokio::net::TcpStream` (no extra crate deps).
async fn tcp_http_get(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to local HTTP server");
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAccept-Encoding: identity\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");
    stream.flush().await.expect("flush req");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header delimiter");
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let body_raw = &raw[header_end + 4..];
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .expect("HTTP status code");
    let is_chunked = head.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let body = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    (status, head, body)
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&input[..crlf])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let len = usize::from_str_radix(size_line, 16).unwrap_or(0);
        input = &input[crlf + 2..];
        if len == 0 {
            break;
        }
        let take = len.min(input.len());
        out.extend_from_slice(&input[..take]);
        input = &input[take..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    out
}

/// Fault-injecting `ObjectStore` wrapper that fails the first `fail_count` `put()` calls
/// while recording every attempted object key to verify `segment_id` reminting on retry.
struct FailFirstPutObjectStore {
    inner: Arc<InMemoryObjectStore>,
    failures_remaining: AtomicUsize,
    put_attempts: AtomicUsize,
    attempted_keys: Mutex<Vec<String>>,
}

impl FailFirstPutObjectStore {
    fn new(inner: Arc<InMemoryObjectStore>, fail_first_n: usize) -> Self {
        Self {
            inner,
            failures_remaining: AtomicUsize::new(fail_first_n),
            put_attempts: AtomicUsize::new(0),
            attempted_keys: Mutex::new(Vec::new()),
        }
    }

    fn put_attempts(&self) -> usize {
        self.put_attempts.load(Ordering::Acquire)
    }

    fn attempted_keys(&self) -> Vec<String> {
        self.attempted_keys.lock().unwrap().clone()
    }
}

impl ObjectStore for FailFirstPutObjectStore {
    fn head(&self, key: &str) -> StorageResult<ObjectMeta> {
        self.inner.head(key)
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> StorageResult<Vec<u8>> {
        self.inner.get_range(key, offset, len)
    }

    fn get_all(&self, key: &str) -> StorageResult<Vec<u8>> {
        self.inner.get_all(key)
    }

    fn put(&self, key: &str, data: &[u8]) -> StorageResult<ObjectMeta> {
        self.put_attempts.fetch_add(1, Ordering::AcqRel);
        self.attempted_keys.lock().unwrap().push(key.to_string());
        let prev = self
            .failures_remaining
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_sub(1)
            });
        if prev.is_ok() {
            return Err(StorageError::Io(std::io::Error::other(format!(
                "injected transient object-store PUT failure on key={key}"
            ))));
        }
        self.inner.put(key, data)
    }

    fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        expected_etag: Option<&str>,
    ) -> StorageResult<ObjectMeta> {
        self.inner.put_if_match(key, data, expected_etag)
    }

    fn delete(&self, key: &str) -> StorageResult<()> {
        self.inner.delete(key)
    }

    fn list_prefix(&self, prefix: &str) -> StorageResult<Vec<ObjectMeta>> {
        self.inner.list_prefix(prefix)
    }
}

async fn wait_until_stats_count(
    backend: &Arc<NanoOcsfBackend>,
    query: &str,
    start_ms: i64,
    end_ms: i64,
    scope: &ScopeSet,
    tenant_id: Option<&str>,
    expected: u64,
    timeout: Duration,
) -> (Duration, SearchResponse) {
    let started = Instant::now();
    loop {
        let resp = run_stats_count(backend, query, start_ms, end_ms, scope, tenant_id).await;
        let got = extract_stats_count(&resp);
        if got == expected {
            return (started.elapsed(), resp);
        }
        if started.elapsed() >= timeout {
            panic!(
                "timed out after {:?} waiting for `{query}` count == {expected} (last got {got}, truncated={}, warnings={:?})",
                timeout, resp.truncated, resp.warnings
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// =============================================================================
// Chaos 1: Sub-Second Freshness + 100 Concurrent `stats count` Queries Racing
//          Rapid Flushes (Exact-Once Invariant — ZERO Duplicates, ZERO Drops!)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_1_concurrent_flush_exact_once_and_subsecond_freshness() {
    let ingest_dir = TempDirGuard::new("nan6224_c1_ingest");
    let search_dir = TempDirGuard::new("nan6224_c1_search");

    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let store = Arc::new(InMemoryObjectStore::new());
    let ht_cfg = hot_tail_enabled_cfg(250, 60);

    let mut flusher_cfg = MultiVmFlusherConfig::new("ingest-c1", ingest_dir.path())
        .with_hot_tail(ht_cfg.clone());
    flusher_cfg.flush_secs = 3_600;
    flusher_cfg.flush_rows = 100_000;

    let flusher = Arc::new(
        MultiVmIngestFlusher::open(
            flusher_cfg,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        )
        .expect("open MultiVmIngestFlusher"),
    );
    let ring = flusher.hot_tail_ring().expect("hot_tail_ring enabled");
    let server = spawn_hot_tail_ingest_server(Some(Arc::clone(&ring)), TEST_INTERNAL_TOKEN).await;
    catalog.upsert_ingest_node(ActiveIngestNode {
        node_id: "ingest-c1".to_string(),
        base_url: server.base_url(),
        boot_id: ring.epoch_id().to_string(),
        state: "ready".to_string(),
    });

    let backend = Arc::new(
        NanoOcsfBackend::open_with_multi_vm(
            search_dir.path(),
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            ColdTierConfig::default(),
        )
        .expect("open NanoOcsfBackend"),
    );
    let mirror = start_http_mirror_for_catalog(ht_cfg, Arc::clone(&catalog), TEST_INTERNAL_TOKEN);
    backend.set_hot_tail_mirror(Some(Arc::clone(&mirror)));

    let now_ms = Utc::now().timestamp_millis();
    let start_ms = now_ms - 60_000;
    let end_ms = now_ms + 300_000;
    let scope = ScopeSet::unrestricted();

    // Wait briefly for mirror discovery to register the node.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Phase A: Measure end-to-end sub-second freshness latency over REAL HTTP long-poll with 0 flushed segments!
    let t_ingest = Instant::now();
    flusher
        .ingest_batch(make_auth_records(
            "default",
            "okta_auth",
            "alice@acme.test",
            "edge-01",
            now_ms,
            1,
            25,
        ))
        .expect("ingest batch");
    assert_eq!(flusher.emit_hot_tail_chunks(), 1);
    assert!(
        catalog.list_active_segments(&CatalogFilter::default()).await.unwrap().is_empty(),
        "catalog must still have 0 flushed segments when testing hot-tail freshness"
    );

    let (_wait_dur, resp) = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        None,
        25,
        Duration::from_secs(3),
    )
    .await;
    let freshness_ms = t_ingest.elapsed().as_millis();
    println!("[NAN-6224] Measured end-to-end HTTP hot-tail freshness latency: {freshness_ms}ms");
    assert!(
        freshness_ms < 1_500,
        "sub-second hot-tail freshness exceeded 1500ms budget: {freshness_ms}ms"
    );
    assert!(!resp.truncated, "healthy mirror must not mark truncated");

    // Phase B1: Stage 5 more batches (175 rows => exact 200 total) into hot-tail, then race
    // rapid flushes to ObjectStore+Catalog against 100 CONCURRENT `stats count` queries!
    for wave in 0..5u32 {
        let recs = make_auth_records(
            "default",
            "okta_auth",
            "race@acme.test",
            &format!("host-{wave}"),
            now_ms + 1_000 + (wave as i64) * 100,
            100 + wave * 40,
            35,
        );
        flusher.ingest_batch(recs).expect("ingest wave");
        flusher.emit_hot_tail_chunks();
    }
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        None,
        200,
        Duration::from_secs(3),
    )
    .await;

    // Launch flush task CONCURRENTLY with 100 `stats count` queries!
    let flusher_for_flush = Arc::clone(&flusher);
    let flush_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let r1 = flusher_for_flush
            .flush_ready(true)
            .await
            .expect("concurrent flush_ready");
        assert!(r1.segments_flushed >= 1);
    });

    let mut query_handles = Vec::with_capacity(100);
    for q_idx in 0..100usize {
        let b = Arc::clone(&backend);
        let sc = scope.clone();
        query_handles.push(tokio::spawn(async move {
            // Stagger slightly across the flush boundary (0..60ms) so queries hit before,
            // DURING, and immediately after catalog registration + ring commit!
            tokio::time::sleep(Duration::from_millis((q_idx as u64) % 40)).await;
            let resp = run_stats_count(&b, "* | stats count", start_ms, end_ms, &sc, None).await;
            extract_stats_count(&resp)
        }));
    }

    flush_task.await.expect("flush task join");
    for (idx, h) in query_handles.into_iter().enumerate() {
        let count = h.await.expect("query join");
        assert_eq!(
            count, 200,
            "query #{idx} observed non-exact-once count {count} != 200 during concurrent flush race!"
        );
    }

    // Phase B2: Stream 4 more waves while flushing rapidly between waves, verifying exact 300!
    for wave in 0..4u32 {
        flusher
            .ingest_batch(make_auth_records(
                "default",
                "okta_auth",
                "stream@acme.test",
                "stream-01",
                now_ms + 5_000 + (wave as i64) * 100,
                1_000 + wave * 30,
                25,
            ))
            .expect("ingest stream wave");
        flusher.emit_hot_tail_chunks();
        if wave % 2 == 0 {
            flusher.flush_ready(true).await.expect("flush wave");
        }
    }
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        None,
        300,
        Duration::from_secs(3),
    )
    .await;
    flusher.flush_ready(true).await.expect("final flush");
    let final_resp = run_stats_count(&backend, "* | stats count", start_ms, end_ms, &scope, None).await;
    assert_eq!(extract_stats_count(&final_resp), 300);

    backend.stop_multi_vm_background_tasks();
    server.shutdown().await;
}

// =============================================================================
// Chaos 2: Upload Retry with Reminted `segment_id` Keeps Stable `flush_id`
//          (Exact-Once During Grace Window AND After Grace Expiry!)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_2_upload_retry_with_reminted_segment_id_exact_once() {
    let ingest_dir = TempDirGuard::new("nan6224_c2_ingest");
    let search_dir = TempDirGuard::new("nan6224_c2_search");

    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let base_store = Arc::new(InMemoryObjectStore::new());
    let flaky_store = Arc::new(FailFirstPutObjectStore::new(Arc::clone(&base_store), 1));
    let ht_cfg = hot_tail_enabled_cfg(250, 1); // 1s grace so we test BOTH during & after grace!

    let mut flusher_cfg = MultiVmFlusherConfig::new("ingest-c2", ingest_dir.path())
        .with_hot_tail(ht_cfg.clone());
    flusher_cfg.flush_secs = 3_600;
    flusher_cfg.flush_rows = 100_000;
    flusher_cfg.max_upload_retries = 3;
    flusher_cfg.retry_backoff_ms = 5;

    let flusher = Arc::new(
        MultiVmIngestFlusher::open(
            flusher_cfg,
            Arc::clone(&flaky_store) as Arc<dyn ObjectStore>,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        )
        .expect("open flusher"),
    );
    let ring = flusher.hot_tail_ring().expect("hot_tail_ring");
    let server = spawn_hot_tail_ingest_server(Some(Arc::clone(&ring)), TEST_INTERNAL_TOKEN).await;
    catalog.upsert_ingest_node(ActiveIngestNode {
        node_id: "ingest-c2".to_string(),
        base_url: server.base_url(),
        boot_id: ring.epoch_id().to_string(),
        state: "ready".to_string(),
    });

    let backend = Arc::new(
        NanoOcsfBackend::open_with_multi_vm(
            search_dir.path(),
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&base_store) as Arc<dyn ObjectStore>,
            ColdTierConfig::default(),
        )
        .expect("open backend"),
    );
    let mirror = start_http_mirror_for_catalog(ht_cfg, Arc::clone(&catalog), TEST_INTERNAL_TOKEN);
    backend.set_hot_tail_mirror(Some(Arc::clone(&mirror)));

    let now_ms = Utc::now().timestamp_millis();
    let start_ms = now_ms - 60_000;
    let end_ms = now_ms + 300_000;
    let scope = ScopeSet::unrestricted();

    flusher
        .ingest_batch(make_auth_records(
            "default",
            "okta_auth",
            "retry@acme.test",
            "retry-01",
            now_ms,
            1,
            40,
        ))
        .expect("ingest");
    flusher.emit_hot_tail_chunks();

    // Capture the original flush_id from the hot-tail ring BEFORE flush.
    let pre_batch = ring.poll_since(0, 1024 * 1024, 64);
    assert_eq!(pre_batch.chunks.len(), 1);
    let original_flush_id = pre_batch.chunks[0].meta.flush_id.clone();

    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        None,
        40,
        Duration::from_secs(3),
    )
    .await;

    // Trigger flush: 1st PUT fails, 2nd PUT remints segment_id & object_key while preserving flush_id!
    let report = flusher.flush_ready(true).await.expect("flush with retry");
    assert_eq!(report.segments_flushed, 1);
    assert!(
        flaky_store.put_attempts() >= 2,
        "expected >= 2 PUT attempts after injected failure, got {}",
        flaky_store.put_attempts()
    );
    let keys = flaky_store.attempted_keys();
    assert!(
        keys.len() >= 2 && keys[0] != keys[1],
        "expected reminted object_key on retry, got {keys:?}"
    );

    let active = catalog.list_active_segments(&CatalogFilter::default()).await.unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(
        active[0].flush_id.as_deref(),
        Some(original_flush_id.as_str()),
        "reminted retry segment MUST keep original flush_id for exact-once dedup!"
    );

    // Exact-once DURING grace window (chunk still in hot-tail ring AND mirror).
    let during_resp =
        run_stats_count(&backend, "* | stats count", start_ms, end_ms, &scope, None).await;
    assert_eq!(
        extract_stats_count(&during_resp),
        40,
        "must be exact 40 during grace window (zero double-count on reminted segment_id!)"
    );

    // Wait past 1s grace window so ingest evicts committed chunk, and re-verify exact 40!
    tokio::time::sleep(Duration::from_millis(1_250)).await;
    let _ = ring.poll_since(0, 1024 * 1024, 64);
    let after_resp =
        run_stats_count(&backend, "* | stats count", start_ms, end_ms, &scope, None).await;
    assert_eq!(extract_stats_count(&after_resp), 40);
    assert!(!after_resp.truncated);

    backend.stop_multi_vm_background_tasks();
    server.shutdown().await;
}

// =============================================================================
// Chaos 3: Rapid L1 -> L2 Compaction + Tombstone Deletion During Grace Window
//          (ZERO Double-Counting on Both Warm AND Cold-Boot Search Backends!)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_3_rapid_l1_to_l2_compaction_during_grace_window_exact_once() {
    let ingest_dir = TempDirGuard::new("nan6224_c3_ingest");
    let compact_dir = TempDirGuard::new("nan6224_c3_compact");
    let search_warm_dir = TempDirGuard::new("nan6224_c3_search_warm");
    let search_cold_dir = TempDirGuard::new("nan6224_c3_search_cold");

    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let store = Arc::new(InMemoryObjectStore::new());
    let ht_cfg = hot_tail_enabled_cfg(250, 60); // Long 60s grace window!

    let mut flusher_cfg = MultiVmFlusherConfig::new("ingest-c3", ingest_dir.path())
        .with_hot_tail(ht_cfg.clone());
    flusher_cfg.flush_secs = 3_600;
    flusher_cfg.flush_rows = 100_000;

    let flusher = Arc::new(
        MultiVmIngestFlusher::open(
            flusher_cfg,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        )
        .expect("open flusher"),
    );
    let ring = flusher.hot_tail_ring().expect("hot_tail_ring");
    let server = spawn_hot_tail_ingest_server(Some(Arc::clone(&ring)), TEST_INTERNAL_TOKEN).await;
    catalog.upsert_ingest_node(ActiveIngestNode {
        node_id: "ingest-c3".to_string(),
        base_url: server.base_url(),
        boot_id: ring.epoch_id().to_string(),
        state: "ready".to_string(),
    });

    let warm_backend = Arc::new(
        NanoOcsfBackend::open_with_multi_vm(
            search_warm_dir.path(),
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            ColdTierConfig::default(),
        )
        .expect("open warm backend"),
    );
    let mirror = start_http_mirror_for_catalog(ht_cfg.clone(), Arc::clone(&catalog), TEST_INTERNAL_TOKEN);
    warm_backend.set_hot_tail_mirror(Some(Arc::clone(&mirror)));

    let now_ms = Utc::now().timestamp_millis();
    let start_ms = now_ms - 60_000;
    let end_ms = now_ms + 300_000;
    let scope = ScopeSet::unrestricted();

    // Flush 3 separate L1 segments (30 rows each = 90 total) while chunks stay in hot-tail grace!
    for wave in 0..3u32 {
        flusher
            .ingest_batch(make_auth_records(
                "default",
                "okta_auth",
                "compact@acme.test",
                "c3-host",
                now_ms + (wave as i64) * 500,
                1 + wave * 100,
                30,
            ))
            .expect("ingest L1 batch");
        flusher.emit_hot_tail_chunks();
        flusher.flush_ready(true).await.expect("flush L1");
    }

    // Verify all 3 chunks are mirrored in HotTailMirror AND warm backend sees exact 90!
    let _ = wait_until_stats_count(
        &warm_backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        None,
        90,
        Duration::from_secs(3),
    )
    .await;
    // Wait until HotTailMirror has actually received all 3 HTTP hot-tail chunks so compaction
    // genuinely races against live mirrored chunks in RAM!
    let mirror_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < mirror_deadline {
        if mirror
            .render_prometheus_metrics()
            .contains("nanostore_hot_tail_mirror_chunks 3")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        mirror
            .render_prometheus_metrics()
            .contains("nanostore_hot_tail_mirror_chunks 3"),
        "expected HotTailMirror to hold all 3 committed chunks in RAM, metrics:\n{}",
        mirror.render_prometheus_metrics()
    );
    assert_eq!(catalog.list_active_segments(&CatalogFilter::default()).await.unwrap().len(), 3);

    // Immediately compact all 3 L1 segments into 1 L2 segment (`flush_id = None`) while the chunks
    // are STILL in the hot-tail ring AND mirrored in HotTailMirror! Use `gc_grace_secs = 1` so
    // Cycle 1 tombstones the 3 L1s (observed by warm_backend), and Cycle 2 at +10s physically
    // deletes all 3 L1 tombstones while hot-tail chunks remain inside the 60s grace window.
    let mut compactor_cfg = CompactorGcConfig::new("compactor-c3", compact_dir.path());
    compactor_cfg.min_segments_to_compact = 2;
    compactor_cfg.gc_grace_secs = 1;
    compactor_cfg.orphan_sweep_interval_secs = 86_400;
    compactor_cfg.prevalence_enabled = false;
    compactor_cfg.behavior_ledger_enabled = false;
    let compactor = DistributedCompactorGc::new(
        compactor_cfg,
        Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        Arc::clone(&store) as Arc<dyn ObjectStore>,
    );
    let cycle1 = compactor
        .run_cycle(now_ms + 5_000)
        .await
        .expect("compaction cycle 1");
    assert!(
        cycle1.l2_segments_written >= 1,
        "expected L1->L2 compaction, got {cycle1:?}"
    );
    // Warm backend observes the L1 tombstones + L2 replacement BEFORE GC physically unlinks the
    // tombstones (matching production where gc_grace_secs = 600s >> 2s catalog poll).
    let warm_mid_resp =
        run_stats_count(&warm_backend, "* | stats count", start_ms, end_ms, &scope, None).await;
    assert_eq!(
        extract_stats_count(&warm_mid_resp),
        90,
        "warm backend double-counted immediately after L1->L2 compaction!"
    );

    // Run a 2nd cycle to physically delete the 0s-grace L1 tombstones from the catalog!
    let _cycle2 = compactor
        .run_cycle(now_ms + 10_000)
        .await
        .expect("compaction cycle 2 (GC)");

    let post_compact_active = catalog.list_active_segments(&CatalogFilter::default()).await.unwrap();
    assert_eq!(
        post_compact_active.len(),
        1,
        "expected exactly 1 L2 segment after compaction, got {}",
        post_compact_active.len()
    );
    assert_eq!(post_compact_active[0].compaction_level, 2);
    assert_eq!(
        post_compact_active[0].flush_id, None,
        "compacted L2 segment intentionally has flush_id=None"
    );
    assert!(
        !ring.poll_since(0, 1024 * 1024, 64).chunks.is_empty(),
        "hot-tail ring must STILL hold the 3 committed chunks in its 60s grace window!"
    );

    // 1. Warm backend MUST STILL report exact 90 (ZERO double-counting!).
    let warm_resp =
        run_stats_count(&warm_backend, "* | stats count", start_ms, end_ms, &scope, None).await;
    assert_eq!(
        extract_stats_count(&warm_resp),
        90,
        "warm backend double-counted compacted L1 chunks!"
    );

    // 2. Fresh COLD-BOOT search backend opened AFTER L1 tombstones were physically deleted
    //    must STILL load committed_flush_ids from `nanostore_committed_flushes` and report exact 90!
    let cold_backend = Arc::new(
        NanoOcsfBackend::open_with_multi_vm(
            search_cold_dir.path(),
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            ColdTierConfig::default(),
        )
        .expect("open cold-boot backend"),
    );
    cold_backend.set_hot_tail_mirror(Some(Arc::clone(&mirror)));
    let cold_resp =
        run_stats_count(&cold_backend, "* | stats count", start_ms, end_ms, &scope, None).await;
    assert_eq!(
        extract_stats_count(&cold_resp),
        90,
        "cold-boot backend double-counted after L1->L2 compaction & tombstone deletion!"
    );

    warm_backend.stop_multi_vm_background_tasks();
    cold_backend.stop_multi_vm_background_tasks();
    server.shutdown().await;
}

// =============================================================================
// Chaos 4: Ingest Crash + WAL Replay + New `epoch_id` Reset
//          (ZERO Double-Counting AND ZERO Stuck Mirror Watermark!)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_4_ingest_crash_wal_replay_and_epoch_reset_no_double_count_no_stuck_watermark() {
    let wal_dir = TempDirGuard::new("nan6224_c4_wal");
    let search_dir = TempDirGuard::new("nan6224_c4_search");

    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let store = Arc::new(InMemoryObjectStore::new());
    let ht_cfg = hot_tail_enabled_cfg(250, 60);

    let now_ms = Utc::now().timestamp_millis();
    let start_ms = now_ms - 60_000;
    let end_ms = now_ms + 300_000;
    let scope = ScopeSet::unrestricted();

    // Boot Node 1 (Epoch E1) with WAL enabled.
    let mut cfg1 = MultiVmFlusherConfig::new("ingest-crash", wal_dir.path())
        .with_hot_tail(ht_cfg.clone());
    cfg1.wal_enabled = true;
    cfg1.flush_secs = 3_600;
    cfg1.flush_rows = 100_000;

    let node1 = Arc::new(
        MultiVmIngestFlusher::open(
            cfg1,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        )
        .expect("open node1"),
    );
    let ring1 = node1.hot_tail_ring().expect("ring1");
    let epoch1 = ring1.epoch_id().to_string();
    let server1 = spawn_hot_tail_ingest_server(Some(Arc::clone(&ring1)), TEST_INTERNAL_TOKEN).await;
    catalog.upsert_ingest_node(ActiveIngestNode {
        node_id: "ingest-crash".to_string(),
        base_url: server1.base_url(),
        boot_id: epoch1.clone(),
        state: "ready".to_string(),
    });

    let backend = Arc::new(
        NanoOcsfBackend::open_with_multi_vm(
            search_dir.path(),
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            ColdTierConfig::default(),
        )
        .expect("open backend"),
    );
    let mirror = start_http_mirror_for_catalog(ht_cfg.clone(), Arc::clone(&catalog), TEST_INTERNAL_TOKEN);
    backend.set_hot_tail_mirror(Some(Arc::clone(&mirror)));

    // Ingest 30 events in 3 batches -> hot-tail seq = 1, 2, 3 (WAL fsynced, 0 flushed to catalog!).
    for chunk_idx in 0..3u32 {
        node1
            .ingest_batch(make_auth_records(
                "default",
                "okta_auth",
                "precrash@acme.test",
                "crash-01",
                now_ms + (chunk_idx as i64) * 50,
                1 + chunk_idx * 10,
                10,
            ))
            .expect("ingest pre-crash batch");
        assert_eq!(node1.emit_hot_tail_chunks(), 1);
    }

    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        None,
        30,
        Duration::from_secs(3),
    )
    .await;
    assert!(catalog.list_active_segments(&CatalogFilter::default()).await.unwrap().is_empty());

    // Simulate hard crash (drop node1 + stop HTTP server WITHOUT flushing memtable!).
    server1.shutdown().await;
    drop(ring1);
    drop(node1);

    // Boot Node 2 (same node_id, SAME wal_dir, brand-new epoch_id E2!).
    let mut cfg2 = MultiVmFlusherConfig::new("ingest-crash", wal_dir.path())
        .with_hot_tail(ht_cfg);
    cfg2.wal_enabled = true;
    cfg2.flush_secs = 3_600;
    cfg2.flush_rows = 100_000;

    let node2 = Arc::new(
        MultiVmIngestFlusher::open(
            cfg2,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        )
        .expect("open node2"),
    );
    let ring2 = node2.hot_tail_ring().expect("ring2");
    let epoch2 = ring2.epoch_id().to_string();
    assert_ne!(epoch1, epoch2, "restarted ingest MUST mint a fresh epoch_id");

    // WAL replay flushes the 30 pre-crash records durably to ObjectStore + Catalog.
    let wal_report = node2.recover_from_wal().await.expect("recover_from_wal");
    assert_eq!(wal_report.rows_flushed, 30);

    let server2 = spawn_hot_tail_ingest_server(Some(Arc::clone(&ring2)), TEST_INTERNAL_TOKEN).await;
    catalog.upsert_ingest_node(ActiveIngestNode {
        node_id: "ingest-crash".to_string(),
        base_url: server2.base_url(),
        boot_id: epoch2.clone(),
        state: "ready".to_string(),
    });

    // Ingest 15 new post-crash events -> ring2 seq = 1 (STRICTLY LOWER than mirror's old watermark 3!).
    node2
        .ingest_batch(make_auth_records(
            "default",
            "okta_auth",
            "postcrash@acme.test",
            "crash-01",
            now_ms + 2_000,
            500,
            15,
        ))
        .expect("ingest post-crash batch");
    assert_eq!(node2.emit_hot_tail_chunks(), 1);

    // Mirror detects epoch change E1 -> E2, purges stale E1 chunks, resets since_seq=0, ingests
    // seq=1 (15 rows), and triggers catalog refresh picking up the 30 WAL-replayed rows => exact 45!
    let (_dur, resp) = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        None,
        45,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(extract_stats_count(&resp), 45);
    assert!(
        !resp.truncated,
        "after epoch reset & catalog sync, query must not remain degraded: {:?}",
        resp.warnings
    );

    backend.stop_multi_vm_background_tasks();
    server2.shutdown().await;
}

// =============================================================================
// Chaos 5: Internal Endpoint Fail-Closed Auth + Multi-Tenant / `ScopeSet`
//          Isolation + Immediate GDPR Erasure Propagation!
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_5_multitenant_scopeset_isolation_auth_and_gdpr_erasure() {
    let ingest_dir = TempDirGuard::new("nan6224_c5_ingest");
    let search_dir = TempDirGuard::new("nan6224_c5_search");

    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let store = Arc::new(InMemoryObjectStore::new());
    let ht_cfg = hot_tail_enabled_cfg(250, 60);

    let mut flusher_cfg = MultiVmFlusherConfig::new("ingest-c5", ingest_dir.path())
        .with_hot_tail(ht_cfg.clone());
    flusher_cfg.flush_secs = 3_600;
    flusher_cfg.flush_rows = 100_000;

    let flusher = Arc::new(
        MultiVmIngestFlusher::open(
            flusher_cfg,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        )
        .expect("open flusher"),
    );
    let ring = flusher.hot_tail_ring().expect("ring");
    let server = spawn_hot_tail_ingest_server(Some(Arc::clone(&ring)), TEST_INTERNAL_TOKEN).await;

    // 1. Verify REAL HTTP `/internal/hot-tail/chunks` fails closed (401) without/with wrong token,
    //    and returns valid binary `NHT1` frame with the right `X-Nano-Internal-Token`!
    let (st_no_tok, _, _) =
        tcp_http_get(server.addr, "/internal/hot-tail/chunks?since_seq=0&wait_ms=0", &[]).await;
    assert_eq!(st_no_tok, 401, "missing token MUST fail closed with 401");

    let (st_bad_tok, _, _) = tcp_http_get(
        server.addr,
        "/internal/hot-tail/chunks?since_seq=0&wait_ms=0",
        &[(NANO_INTERNAL_TOKEN_HEADER, "wrong-token")],
    )
    .await;
    assert_eq!(st_bad_tok, 401, "wrong token MUST fail closed with 401");

    let (st_ok, head_ok, body_ok) = tcp_http_get(
        server.addr,
        "/internal/hot-tail/chunks?since_seq=0&wait_ms=0",
        &[(NANO_INTERNAL_TOKEN_HEADER, TEST_INTERNAL_TOKEN)],
    )
    .await;
    assert_eq!(st_ok, 200);
    assert!(
        head_ok
            .to_ascii_lowercase()
            .contains(&HOT_TAIL_WIRE_CONTENT_TYPE.to_ascii_lowercase()),
        "expected {HOT_TAIL_WIRE_CONTENT_TYPE} header, got:\n{head_ok}"
    );
    let decoded = decode_hot_tail_poll_frame(&body_ok).expect("valid NHT1 frame");
    assert_eq!(decoded.header.node_id, "ingest-c5");

    // Register node & boot search mirror.
    catalog.upsert_ingest_node(ActiveIngestNode {
        node_id: "ingest-c5".to_string(),
        base_url: server.base_url(),
        boot_id: ring.epoch_id().to_string(),
        state: "ready".to_string(),
    });
    let backend = Arc::new(
        NanoOcsfBackend::open_with_multi_vm(
            search_dir.path(),
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            ColdTierConfig::default(),
        )
        .expect("open backend"),
    );
    let mirror = start_http_mirror_for_catalog(ht_cfg, Arc::clone(&catalog), TEST_INTERNAL_TOKEN);
    backend.set_hot_tail_mirror(Some(Arc::clone(&mirror)));

    let now_ms = Utc::now().timestamp_millis();
    let start_ms = now_ms - 60_000;
    let end_ms = now_ms + 300_000;

    // 2. Multi-tenant + source-type hot-tail isolation (0 flushed to catalog!).
    flusher
        .ingest_batch(make_auth_records(
            "tenant-alpha",
            "okta_auth",
            "victim@alpha.test",
            "alpha-01",
            now_ms,
            1,
            20,
        ))
        .expect("ingest alpha okta");
    flusher
        .ingest_batch(make_auth_records(
            "tenant-alpha",
            "secret_hr",
            "hr@alpha.test",
            "alpha-hr",
            now_ms + 100,
            100,
            15,
        ))
        .expect("ingest alpha secret_hr");
    flusher
        .ingest_batch(make_auth_records(
            "tenant-beta",
            "okta_auth",
            "bob@beta.test",
            "beta-01",
            now_ms + 200,
            200,
            25,
        ))
        .expect("ingest beta okta");
    assert!(flusher.emit_hot_tail_chunks() >= 2);
    assert!(catalog.list_active_segments(&CatalogFilter::default()).await.unwrap().is_empty());

    let unrestricted = ScopeSet::unrestricted();
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &unrestricted,
        Some("tenant-alpha"),
        35,
        Duration::from_secs(3),
    )
    .await;
    let beta_resp = run_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &unrestricted,
        Some("tenant-beta"),
    )
    .await;
    assert_eq!(
        extract_stats_count(&beta_resp),
        25,
        "tenant-beta must see ONLY its own 25 hot-tail rows (ZERO tenant-alpha leakage!)"
    );

    // ScopeSet deny-list on `secret_hr`: tenant-alpha must see ONLY 20 `okta_auth` rows!
    let mut denied = BTreeSet::new();
    denied.insert("secret_hr".to_string());
    let deny_hr = ScopeSet::from_denied(denied);
    let scoped_resp = run_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &deny_hr,
        Some("tenant-alpha"),
    )
    .await;
    assert_eq!(
        extract_stats_count(&scoped_resp),
        20,
        "ScopeSet deny-list MUST block denied source_type hot-tail rows fail-closed!"
    );

    // 3a. Verify live HTTP `gdpr_epoch` wakeup purges ONLY `tenant-alpha` mirrored hot-tail chunks
    //     in-memory (even before any flush!) while keeping `tenant-beta`'s 25 hot-tail rows intact!
    assert!(ring.purge_tenant_for_gdpr("tenant-alpha") >= 1);
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &unrestricted,
        Some("tenant-alpha"),
        0,
        Duration::from_secs(3),
    )
    .await;
    let beta_still_intact = run_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &unrestricted,
        Some("tenant-beta"),
    )
    .await;
    assert_eq!(
        extract_stats_count(&beta_still_intact),
        25,
        "tenant-scoped hot-tail GDPR purge MUST preserve tenant-beta mirrored rows!"
    );

    // 3b. Full `flusher.gdpr_erase` on `tenant-alpha` victim subject -> purges hot-tail ring,
    //     scrubs memtable & WAL, flushes only non-victim rows (`15`), and keeps `tenant-beta` (`25`)!
    let victim_email = "victim@alpha.test";
    let gdpr_rule = GdprErasureRule {
        rule_id: "gdpr-chaos-5".to_string(),
        tenant_id: "tenant-alpha".to_string(),
        subject_values: vec![victim_email.to_string()],
        subject_hashes: vec![gdpr_subject_hash(victim_email)],
        subject_lengths: vec![victim_email.len()],
        created_at_ms: now_ms + 10_000,
        mode: GdprErasureMode::DropMatchingRows,
        subject_hash_alg: None,
    };
    let _ = flusher
        .gdpr_erase(gdpr_rule)
        .await
        .expect("gdpr_erase on tenant-alpha");

    // Victim rows MUST vanish immediately from tenant-alpha search while tenant-beta keeps all 25!
    let _ = wait_until_stats_count(
        &backend,
        "actor.user.email_addr=\"victim@alpha.test\" | stats count",
        start_ms,
        end_ms,
        &unrestricted,
        Some("tenant-alpha"),
        0,
        Duration::from_secs(3),
    )
    .await;
    let alpha_remaining = run_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &unrestricted,
        Some("tenant-alpha"),
    )
    .await;
    assert_eq!(
        extract_stats_count(&alpha_remaining),
        15,
        "non-victim tenant-alpha rows remain intact while victim rows are erased"
    );
    let beta_after_gdpr = run_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &unrestricted,
        Some("tenant-beta"),
    )
    .await;
    assert_eq!(
        extract_stats_count(&beta_after_gdpr),
        25,
        "GDPR erasure on tenant-alpha MUST NEVER disturb tenant-beta hot-tail rows!"
    );

    // Also verify PG `LISTEN/NOTIFY :gdpr` handler (`purge_all_for_gdpr`) clears unflushed mirrored
    // chunks immediately: ingest 10 new unflushed rows for tenant-beta (`25` flushed + `10` hot-tail
    // = `35`), then purge the mirror and verify count drops straight back to the `25` flushed rows!
    flusher
        .ingest_batch(make_auth_records(
            "tenant-beta",
            "okta_auth",
            "ephemeral@beta.test",
            "beta-02",
            now_ms + 500,
            600,
            10,
        ))
        .expect("ingest extra unflushed beta batch");
    assert_eq!(flusher.emit_hot_tail_chunks(), 1);
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &unrestricted,
        Some("tenant-beta"),
        35,
        Duration::from_secs(3),
    )
    .await;
    let purged = mirror.purge_all_for_gdpr();
    assert!(
        purged >= 1,
        "expected mirror.purge_all_for_gdpr() to drop mirrored chunks"
    );
    let beta_after_global_purge = run_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &unrestricted,
        Some("tenant-beta"),
    )
    .await;
    assert_eq!(extract_stats_count(&beta_after_global_purge), 25);

    backend.stop_multi_vm_background_tasks();
    server.shutdown().await;
}

// =============================================================================
// Chaos 6: Unreachable Active Ingest Peer Surfaces Visible Partial-Results
//          Warning (`PARTIAL_RESULTS_DEGRADED` + `truncated = true`, ZERO 500s!)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_6_unreachable_ingest_node_returns_partial_results_warning() {
    let ingest_dir = TempDirGuard::new("nan6224_c6_ingest");
    let search_dir = TempDirGuard::new("nan6224_c6_search");

    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let store = Arc::new(InMemoryObjectStore::new());
    let ht_cfg = hot_tail_enabled_cfg(250, 60);

    let mut flusher_cfg = MultiVmFlusherConfig::new("node-healthy", ingest_dir.path())
        .with_hot_tail(ht_cfg.clone());
    flusher_cfg.flush_secs = 3_600;
    flusher_cfg.flush_rows = 100_000;

    let flusher = Arc::new(
        MultiVmIngestFlusher::open(
            flusher_cfg,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        )
        .expect("open healthy flusher"),
    );
    let ring = flusher.hot_tail_ring().expect("ring");
    let healthy_server =
        spawn_hot_tail_ingest_server(Some(Arc::clone(&ring)), TEST_INTERNAL_TOKEN).await;

    // Bind & immediately drop a local listener to obtain a guaranteed closed TCP port.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind dead port");
    let dead_addr = dead_listener.local_addr().expect("dead addr");
    drop(dead_listener);

    catalog.upsert_ingest_node(ActiveIngestNode {
        node_id: "node-healthy".to_string(),
        base_url: healthy_server.base_url(),
        boot_id: ring.epoch_id().to_string(),
        state: "ready".to_string(),
    });
    catalog.upsert_ingest_node(ActiveIngestNode {
        node_id: "node-dead".to_string(),
        base_url: format!("http://{dead_addr}"),
        boot_id: "dead-epoch".to_string(),
        state: "ready".to_string(),
    });

    let backend = Arc::new(
        NanoOcsfBackend::open_with_multi_vm(
            search_dir.path(),
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            ColdTierConfig::default(),
        )
        .expect("open backend"),
    );
    let mirror = start_http_mirror_for_catalog(ht_cfg, Arc::clone(&catalog), TEST_INTERNAL_TOKEN);
    backend.set_hot_tail_mirror(Some(Arc::clone(&mirror)));

    let now_ms = Utc::now().timestamp_millis();
    let start_ms = now_ms - 60_000;
    let end_ms = now_ms + 300_000;
    let scope = ScopeSet::unrestricted();

    flusher
        .ingest_batch(make_auth_records(
            "default",
            "okta_auth",
            "healthy@acme.test",
            "healthy-01",
            now_ms,
            1,
            30,
        ))
        .expect("ingest healthy batch");
    flusher.emit_hot_tail_chunks();

    // Poll until mirror has BOTH `node-healthy`'s 30 rows AND recorded the connection failure on `node-dead`.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut final_resp = None;
    while Instant::now() < deadline {
        let resp = run_stats_count(&backend, "* | stats count", start_ms, end_ms, &scope, None).await;
        let has_dead_warn = resp.warnings.as_ref().is_some_and(|ws| {
            ws.iter()
                .any(|w| w.code == "PARTIAL_RESULTS_DEGRADED" && w.message.contains("node-dead"))
        });
        if extract_stats_count(&resp) == 30 && resp.truncated && has_dead_warn {
            final_resp = Some(resp);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let resp = final_resp.expect(
        "expected Ok response with count=30, truncated=true, and PARTIAL_RESULTS_DEGRADED warning naming node-dead",
    );
    assert_eq!(extract_stats_count(&resp), 30);
    assert!(resp.truncated);
    let warn_codes: Vec<&str> = resp
        .warnings
        .as_ref()
        .unwrap()
        .iter()
        .map(|w| w.code.as_str())
        .collect();
    assert!(warn_codes.contains(&"PARTIAL_RESULTS_DEGRADED"));

    backend.stop_multi_vm_background_tasks();
    healthy_server.shutdown().await;
}

// =============================================================================
// Chaos 7: Feature Flag OFF Zero-Overhead Verification + Single-VM / Cloudflare
//          Containers Zero-Hop In-Process `Arc<HotTailRing>` Fast Path!
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_7_feature_flag_off_zero_overhead_and_single_vm_zero_hop() {
    // Part A: Fail-closed default (`NANO_HOT_TAIL_ENABLED=false`) = ZERO ring, ZERO chunks, 404!
    let default_cfg = HotTailConfig::from_lookup(|_| None);
    assert!(
        !default_cfg.enabled,
        "NANO_HOT_TAIL_ENABLED must default fail-closed to false"
    );

    let off_ingest_dir = TempDirGuard::new("nan6224_c7_off_ingest");
    let off_search_dir = TempDirGuard::new("nan6224_c7_off_search");
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let store = Arc::new(InMemoryObjectStore::new());

    let off_cfg = MultiVmFlusherConfig::new("ingest-off", off_ingest_dir.path())
        .with_hot_tail(default_cfg.clone());
    let off_flusher = MultiVmIngestFlusher::open(
        off_cfg,
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
    )
    .expect("open off flusher");
    assert!(
        off_flusher.hot_tail_ring().is_none(),
        "disabled hot tail MUST NOT allocate HotTailRing"
    );
    let now_ms = Utc::now().timestamp_millis();
    off_flusher
        .ingest_batch(make_auth_records(
            "default",
            "okta_auth",
            "off@acme.test",
            "off-01",
            now_ms,
            1,
            10,
        ))
        .expect("ingest when off");
    assert_eq!(
        off_flusher.emit_hot_tail_chunks(),
        0,
        "emit_hot_tail_chunks MUST be a zero-work no-op when disabled"
    );

    let off_server = spawn_hot_tail_ingest_server(None, TEST_INTERNAL_TOKEN).await;
    let (st_unauth, _, _) =
        tcp_http_get(off_server.addr, "/internal/hot-tail/chunks", &[]).await;
    assert_eq!(st_unauth, 401, "disabled endpoint MUST still fail-closed 401 without token");
    let (st_auth_off, _, _) = tcp_http_get(
        off_server.addr,
        "/internal/hot-tail/chunks",
        &[(NANO_INTERNAL_TOKEN_HEADER, TEST_INTERNAL_TOKEN)],
    )
    .await;
    assert_eq!(st_auth_off, 404, "disabled hot tail MUST return 404 with valid token");
    off_server.shutdown().await;

    let off_backend = NanoOcsfBackend::open_with_multi_vm(
        off_search_dir.path(),
        Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        ColdTierConfig::default(),
    )
    .expect("open off backend");
    assert!(
        off_backend.hot_tail_mirror().is_none(),
        "disabled hot tail MUST NOT attach HotTailMirror"
    );

    // Part B: Single-VM / Cloudflare Containers zero-hop in-process `Arc<HotTailRing>` fast path!
    let svm_dir = TempDirGuard::new("nan6224_c7_single_vm");
    let mut live_cfg = LiveIngestConfig::new(svm_dir.path())
        .with_hot_tail(hot_tail_enabled_cfg(250, 60));
    live_cfg.flush_secs = 3_600; // Prevent timer L0 flush so ONLY hot tail serves initially!
    live_cfg.flush_rows = 100_000;
    live_cfg.wal_enabled = true;

    let (sink, live_handle) =
        LiveIngestPipeline::start(live_cfg, None, EnrichmentGrant::all_enabled())
            .expect("start Single-VM LiveIngestPipeline");
    let svm_ring = live_handle
        .hot_tail_ring()
        .expect("Single-VM LiveIngestPipeline must expose HotTailRing when enabled");

    let svm_backend =
        Arc::new(NanoOcsfBackend::open(svm_dir.path()).expect("open Single-VM NanoOcsfBackend"));
    svm_backend.attach_in_process_hot_tail_ring(Arc::clone(&svm_ring));

    let start_ms = now_ms - 60_000;
    let end_ms = now_ms + 300_000;
    let scope = ScopeSet::unrestricted();

    let t_svm = Instant::now();
    sink(make_auth_records(
        "default",
        "okta_auth",
        "singlevm@acme.test",
        "svm-01",
        now_ms,
        1,
        20,
    ));

    // Must become searchable sub-second via ZERO-HOP in-process ring BEFORE any L0 `.seg` flush!
    let (_d, pre_flush_resp) = wait_until_stats_count(
        &svm_backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        None,
        20,
        Duration::from_secs(3),
    )
    .await;
    let svm_freshness_ms = t_svm.elapsed().as_millis();
    println!("[NAN-6224] Measured Single-VM zero-hop in-process hot-tail freshness: {svm_freshness_ms}ms");
    assert!(
        svm_freshness_ms < 1_500,
        "Single-VM zero-hop freshness exceeded 1500ms: {svm_freshness_ms}ms"
    );
    assert!(!pre_flush_resp.truncated);

    // Flush to local L0 `.seg` + manifest (`committed_flush_ids`) and verify EXACT-ONCE count == 20!
    live_handle.flush_now().expect("Single-VM flush_now");
    let post_flush_resp =
        run_stats_count(&svm_backend, "* | stats count", start_ms, end_ms, &scope, None).await;
    assert_eq!(
        extract_stats_count(&post_flush_resp),
        20,
        "Single-VM zero-hop hot tail MUST deduplicate exact-once after L0 manifest flush!"
    );

    drop(sink);
    let _ = live_handle.shutdown();
}

// =============================================================================
// Chaos 8 (Fable P0-4): Hybrid Single-VM + Remote Multi-VM Catalog Exact-Once
//          (ZERO Double-Counting of Local `single-vm:<ulid>` Flushes!)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_8_fable_p0_4_hybrid_single_vm_plus_multivm_exact_once_dedup() {
    let hybrid_dir = TempDirGuard::new("nan6224_c8_hybrid");
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let store = Arc::new(InMemoryObjectStore::new());

    let mut live_cfg = LiveIngestConfig::new(hybrid_dir.path())
        .with_hot_tail(hot_tail_enabled_cfg(250, 60));
    live_cfg.flush_secs = 3_600;
    live_cfg.flush_rows = 100_000;
    live_cfg.wal_enabled = true;

    let (sink, live_handle) =
        LiveIngestPipeline::start(live_cfg, None, EnrichmentGrant::all_enabled())
            .expect("start hybrid Single-VM LiveIngestPipeline");
    let svm_ring = live_handle
        .hot_tail_ring()
        .expect("hybrid LiveIngestPipeline must expose HotTailRing");

    // Hybrid topology: SAME `hybrid_dir` local manifest + Multi-VM remote catalog simultaneously!
    let backend = Arc::new(
        NanoOcsfBackend::open_with_multi_vm(
            hybrid_dir.path(),
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            ColdTierConfig::default(),
        )
        .expect("open hybrid NanoOcsfBackend"),
    );
    backend.attach_in_process_hot_tail_ring(Arc::clone(&svm_ring));

    let now_ms = Utc::now().timestamp_millis();
    let start_ms = now_ms - 60_000;
    let end_ms = now_ms + 300_000;
    let scope = ScopeSet::unrestricted();

    sink(make_auth_records(
        "default",
        "okta_auth",
        "hybrid@acme.test",
        "hybrid-01",
        now_ms,
        1,
        20,
    ));

    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        None,
        20,
        Duration::from_secs(3),
    )
    .await;

    // Flush locally into `manifest.json` (`single-vm:<ulid>` committed_flush_ids) while remote
    // `PinnedMultiVmCatalogView` is ALSO active and does NOT contain the local `single-vm:*` ID!
    live_handle.flush_now().expect("hybrid flush_now");

    let post_flush_resp =
        run_stats_count(&backend, "* | stats count", start_ms, end_ms, &scope, None).await;
    assert_eq!(
        extract_stats_count(&post_flush_resp),
        20,
        "Fable P0-4: hybrid Single-VM + Multi-VM MUST deduplicate local single-vm flush_id exact-once (got {} != 20)!",
        extract_stats_count(&post_flush_resp)
    );

    backend.stop_multi_vm_background_tasks();
    drop(sink);
    let _ = live_handle.shutdown();
}

// =============================================================================
// Chaos 9 (Fable P1-4): Row-Expand (`fetch_log_by_id`) Resolves Unflushed
//          Hot-Tail Events & Enforces Tenant Isolation (ZERO 404 on Expand!)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_9_fable_p1_4_fetch_log_by_id_resolves_unflushed_hot_tail_event() {
    let ingest_dir = TempDirGuard::new("nan6224_c9_ingest");
    let search_dir = TempDirGuard::new("nan6224_c9_search");

    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let store = Arc::new(InMemoryObjectStore::new());
    let ht_cfg = hot_tail_enabled_cfg(250, 60);

    let mut flusher_cfg = MultiVmFlusherConfig::new("ingest-c9", ingest_dir.path())
        .with_hot_tail(ht_cfg.clone());
    flusher_cfg.flush_secs = 3_600;
    flusher_cfg.flush_rows = 100_000;

    let flusher = Arc::new(
        MultiVmIngestFlusher::open(
            flusher_cfg,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        )
        .expect("open flusher"),
    );
    let ring = flusher.hot_tail_ring().expect("hot_tail_ring");
    let server = spawn_hot_tail_ingest_server(Some(Arc::clone(&ring)), TEST_INTERNAL_TOKEN).await;
    catalog.upsert_ingest_node(ActiveIngestNode {
        node_id: "ingest-c9".to_string(),
        base_url: server.base_url(),
        boot_id: ring.epoch_id().to_string(),
        state: "ready".to_string(),
    });

    let backend = Arc::new(
        NanoOcsfBackend::open_with_multi_vm(
            search_dir.path(),
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            ColdTierConfig::default(),
        )
        .expect("open backend"),
    );
    let mirror = start_http_mirror_for_catalog(ht_cfg, Arc::clone(&catalog), TEST_INTERNAL_TOKEN);
    backend.set_hot_tail_mirror(Some(Arc::clone(&mirror)));

    let now_ms = Utc::now().timestamp_millis();
    let start_ms = now_ms - 60_000;
    let end_ms = now_ms + 300_000;
    let scope = ScopeSet::unrestricted();

    let records = make_auth_records(
        "tenant-alpha",
        "okta_auth",
        "expand@alpha.test",
        "expand-01",
        now_ms,
        42,
        5,
    );
    let target_uuid = Uuid::from_bytes(records[2].id).to_string();
    flusher.ingest_batch(records).expect("ingest");
    flusher.emit_hot_tail_chunks();

    // Confirm catalog has 0 flushed segments — event exists ONLY in hot-tail mirror!
    assert!(
        catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap()
            .is_empty()
    );

    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-alpha"),
        5,
        Duration::from_secs(3),
    )
    .await;

    // Row-expand for tenant-alpha MUST resolve the live unflushed hot-tail event (zero 404!).
    let found = backend
        .for_tenant(Some("tenant-alpha".to_string()))
        .fetch_log_by_id_for_tenant(&target_uuid, &scope, Some("tenant-alpha"))
        .await
        .expect("fetch_log_by_id for tenant-alpha");
    assert!(
        found.is_some(),
        "Fable P1-4: fetch_log_by_id MUST resolve live unflushed hot-tail event {target_uuid}"
    );

    // Cross-tenant row-expand for tenant-beta MUST return None (zero leakage!).
    let cross_tenant = backend
        .for_tenant(Some("tenant-beta".to_string()))
        .fetch_log_by_id_for_tenant(&target_uuid, &scope, Some("tenant-beta"))
        .await
        .expect("fetch_log_by_id for tenant-beta");
    assert!(
        cross_tenant.is_none(),
        "cross-tenant fetch_log_by_id MUST NOT leak tenant-alpha hot-tail event!"
    );

    backend.stop_multi_vm_background_tasks();
    server.shutdown().await;
}

// =============================================================================
// Chaos 10 (Fable P1-3): Atomic `extra_flush_ids` Commit + Retry Spill Replay
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_10_fable_p1_3_extra_flush_ids_atomic_commit_and_retry_spill_replay() {
    let dir = TempDirGuard::new("nan6224_c10_atomic");
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let base_store = Arc::new(InMemoryObjectStore::new());
    // Fail ALL PUT attempts in the first flusher so the sealed segment spills to disk with
    // `.retry` + `.retry.meta.json`!
    let dead_store = Arc::new(FailFirstPutObjectStore::new(Arc::clone(&base_store), 100));
    let ht_cfg = hot_tail_enabled_cfg(250, 60);

    let mut cfg = MultiVmFlusherConfig::new("ingest-c10", dir.path()).with_hot_tail(ht_cfg.clone());
    cfg.flush_secs = 3_600;
    cfg.flush_rows = 100_000;
    cfg.max_upload_retries = 1;
    cfg.retry_backoff_ms = 1;
    cfg.max_retry_queue_bytes = 1; // Force immediate spill to disk on upload failure!
    cfg.wal_enabled = false; // Force boot recovery to replay directly from `.retry` + `.retry.meta.json`!

    let now_ms = Utc::now().timestamp_millis();
    let flusher1 = MultiVmIngestFlusher::open(
        cfg.clone(),
        Arc::clone(&dead_store) as Arc<dyn ObjectStore>,
        Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
    )
    .expect("open flusher1");

    flusher1
        .ingest_batch(make_auth_records(
            "default",
            "okta_auth",
            "spill@acme.test",
            "spill-01",
            now_ms,
            1,
            15,
        ))
        .expect("ingest batch");
    flusher1.emit_hot_tail_chunks();
    let ring1 = flusher1.hot_tail_ring().unwrap();
    let orig_fid = ring1.poll_since(0, 1024 * 1024, 64).chunks[0]
        .meta
        .flush_id
        .clone();

    let rep = flusher1.flush_ready(true).await.expect("flush to retry spill");
    assert_eq!(rep.segments_flushed, 0);
    assert_eq!(flusher1.spilled_retry_count(), 1);
    drop(flusher1);

    // Inject a coalesced `extra_flush_ids` entry into the persisted `.retry.meta.json` to simulate
    // a SealFailed bucket merge before spill, then verify boot recovery replays BOTH `flush_id`
    // and `extra_flush_ids` atomically into the catalog!
    let spill_dir = dir.path().join("wal").join("retry_spill");
    let meta_path = std::fs::read_dir(&spill_dir)
        .expect("read spill dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.to_string_lossy().ends_with(".retry.meta.json"))
        .expect("retry meta json present");
    let mut meta_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    meta_val["extra_flush_ids"] = json!(["ingest-c10:EXTRA_COALESCED_FLUSH_1"]);
    std::fs::write(&meta_path, serde_json::to_vec(&meta_val).unwrap()).unwrap();

    // Restart flusher on healthy store -> replays spill and atomically registers BOTH flush IDs!
    let flusher2 = MultiVmIngestFlusher::open(
        cfg,
        Arc::clone(&base_store) as Arc<dyn ObjectStore>,
        Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
    )
    .expect("open flusher2");
    let rec_report = flusher2
        .recover_from_wal()
        .await
        .expect("recover_from_wal");
    assert_eq!(rec_report.rows_flushed, 15);

    let changes = catalog.list_changes_since(0).await.unwrap();
    assert!(
        changes.committed_flush_ids.contains(&orig_fid),
        "primary flush_id {orig_fid} must be committed on spill replay"
    );
    assert!(
        changes
            .committed_flush_ids
            .contains(&"ingest-c10:EXTRA_COALESCED_FLUSH_1".to_string()),
        "Fable P1-3: coalesced extra_flush_ids MUST survive retry spill and commit atomically on replay!"
    );
}

// =============================================================================
// Chaos 11 (Fable R2-P0-1): Interleaved Hot-Tail Emit During Partial AND Full
//           GDPR Bucket Erasure Never Leaves Erased PII in Ring OR Mirror!
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_11_fable_r2_p0_1_gdpr_interleaved_emit_partial_and_full_erasure() {
    let ingest_dir = TempDirGuard::new("nan6224_c11_ingest");
    let search_dir = TempDirGuard::new("nan6224_c11_search");

    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let store = Arc::new(InMemoryObjectStore::new());
    let ht_cfg = hot_tail_enabled_cfg(250, 60);

    let mut flusher_cfg = MultiVmFlusherConfig::new("ingest-c11", ingest_dir.path())
        .with_hot_tail(ht_cfg.clone());
    flusher_cfg.flush_secs = 3_600;
    flusher_cfg.flush_rows = 100_000;

    let flusher = Arc::new(
        MultiVmIngestFlusher::open(
            flusher_cfg,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        )
        .expect("open flusher"),
    );
    let ring = flusher.hot_tail_ring().expect("hot_tail_ring");
    let server = spawn_hot_tail_ingest_server(Some(Arc::clone(&ring)), TEST_INTERNAL_TOKEN).await;
    catalog.upsert_ingest_node(ActiveIngestNode {
        node_id: "ingest-c11".to_string(),
        base_url: server.base_url(),
        boot_id: ring.epoch_id().to_string(),
        state: "ready".to_string(),
    });

    let backend = Arc::new(
        NanoOcsfBackend::open_with_multi_vm(
            search_dir.path(),
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            ColdTierConfig::default(),
        )
        .expect("open backend"),
    );
    let mirror = start_http_mirror_for_catalog(ht_cfg, Arc::clone(&catalog), TEST_INTERNAL_TOKEN);
    backend.set_hot_tail_mirror(Some(Arc::clone(&mirror)));

    let now_ms = Utc::now().timestamp_millis();
    let start_ms = now_ms - 60_000;
    let end_ms = now_ms + 300_000;
    let scope = ScopeSet::unrestricted();

    // Part A: PARTIAL bucket erasure (tenant-partial has BOTH Alice + Bob in ONE bucket!).
    flusher
        .ingest_batch(make_auth_records(
            "tenant-partial",
            "okta_auth",
            "alice-erase@partial.test",
            "p-01",
            now_ms,
            1,
            8,
        ))
        .expect("ingest alice");
    flusher
        .ingest_batch(make_auth_records(
            "tenant-partial",
            "okta_auth",
            "bob-keep@partial.test",
            "p-01",
            now_ms + 100,
            20,
            6,
        ))
        .expect("ingest bob");

    flusher.emit_hot_tail_chunks();
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-partial"),
        14,
        Duration::from_secs(3),
    )
    .await;

    // Simulate an interleaved hot-tail emit racing right before `gdpr_erase` runs (and verify
    // `gdpr_erase` bumps `gdpr_epoch` AFTER rule persistence AND AFTER flush!).
    let ep_before_partial = ring.gdpr_epoch();
    flusher
        .ingest_batch(make_auth_records(
            "tenant-partial",
            "okta_auth",
            "alice-erase@partial.test",
            "p-02",
            now_ms + 300,
            60,
            3,
        ))
        .expect("ingest late alice");
    flusher.emit_hot_tail_chunks();

    let rule_partial = GdprErasureRule {
        rule_id: "r2-p0-1-partial".to_string(),
        tenant_id: "tenant-partial".to_string(),
        subject_values: vec!["alice-erase@partial.test".to_string()],
        subject_hashes: vec![gdpr_subject_hash("alice-erase@partial.test")],
        subject_lengths: vec!["alice-erase@partial.test".len()],
        created_at_ms: now_ms + 10_000,
        mode: GdprErasureMode::DropMatchingRows,
        subject_hash_alg: None,
    };
    let rep_partial = flusher
        .gdpr_erase(rule_partial)
        .await
        .expect("partial gdpr_erase");
    assert_eq!(rep_partial["complete"], json!(true));
    assert!(
        ring.gdpr_epoch() > ep_before_partial,
        "partial GDPR erasure MUST bump ring gdpr_epoch to notify remote mirrors!"
    );

    // Wait for mirror to observe the gdpr_epoch bump -> Alice MUST be 0, Bob MUST be exact 6!
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-partial"),
        6,
        Duration::from_secs(3),
    )
    .await;
    let alice_check = run_stats_count(
        &backend,
        "actor.user.email_addr == \"alice-erase@partial.test\" | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-partial"),
    )
    .await;
    assert_eq!(
        extract_stats_count(&alice_check),
        0,
        "Fable R2-P0-1: partial erasure MUST leave 0 Alice PII rows across ring + mirror + catalog!"
    );

    // Part B: FULL bucket erasure via `scrub_in_memory_state_for_gdpr` (unflushed memtable +
    // HotTailRing + remote HTTP HotTailMirror — 0 catalog segments for `tenant-full`!).
    flusher
        .ingest_batch(make_auth_records(
            "tenant-full",
            "okta_auth",
            "charlie-erase@full.test",
            "f-01",
            now_ms + 400,
            80,
            5,
        ))
        .expect("ingest charlie");
    flusher.emit_hot_tail_chunks();
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-full"),
        5,
        Duration::from_secs(3),
    )
    .await;

    let ep_before_full = ring.gdpr_epoch();
    let rule_full = GdprErasureRule {
        rule_id: "r2-p0-1-full".to_string(),
        tenant_id: "tenant-full".to_string(),
        subject_values: vec!["charlie-erase@full.test".to_string()],
        subject_hashes: vec![gdpr_subject_hash("charlie-erase@full.test")],
        subject_lengths: vec!["charlie-erase@full.test".len()],
        created_at_ms: now_ms + 10_000,
        mode: GdprErasureMode::DropMatchingRows,
        subject_hash_alg: None,
    };
    flusher
        .scrub_in_memory_state_for_gdpr(std::slice::from_ref(&rule_full))
        .expect("scrub_in_memory_state_for_gdpr");
    assert!(
        ring.gdpr_epoch() > ep_before_full,
        "scrub_in_memory_state_for_gdpr MUST bump gdpr_epoch AFTER scrubbing memtable!"
    );
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-full"),
        0,
        Duration::from_secs(3),
    )
    .await;

    // Part C: FULL bucket erasure during `flush_ready` (when a rule already exists on disk):
    // proves `flush_ready` bumps `gdpr_epoch` via `purge_tenant_for_gdpr` (not just `purge_flush_id`)
    // so remote search mirrors immediately purge any pre-flush hot-tail chunk!
    flusher
        .ingest_batch(make_auth_records(
            "tenant-full-flush",
            "okta_auth",
            "dana-erase@fullflush.test",
            "ff-01",
            now_ms + 500,
            100,
            4,
        ))
        .expect("ingest dana");
    flusher.emit_hot_tail_chunks();
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-full-flush"),
        4,
        Duration::from_secs(3),
    )
    .await;

    let rule_full_flush = GdprErasureRule {
        rule_id: "r2-p0-1-full-flush".to_string(),
        tenant_id: "tenant-full-flush".to_string(),
        subject_values: vec!["dana-erase@fullflush.test".to_string()],
        subject_hashes: vec![gdpr_subject_hash("dana-erase@fullflush.test")],
        subject_lengths: vec!["dana-erase@fullflush.test".len()],
        created_at_ms: now_ms + 10_000,
        mode: GdprErasureMode::DropMatchingRows,
        subject_hash_alg: None,
    };
    nano_spool::storage::live_store::append_gdpr_erasure_rule(ingest_dir.path(), rule_full_flush)
        .expect("persist full-flush rule");
    let ep_before_flush_drop = ring.gdpr_epoch();
    let _ = flusher.flush_ready(true).await.expect("flush_ready drops full bucket");
    assert!(
        ring.gdpr_epoch() > ep_before_flush_drop,
        "Fable R2-P0-1: full bucket GDPR drop in flush_ready MUST bump gdpr_epoch to wake remote mirrors!"
    );
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-full-flush"),
        0,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(
        ring.current_chunks(),
        0,
        "no erased tenant chunks may linger in HotTailRing"
    );

    backend.stop_multi_vm_background_tasks();
    server.shutdown().await;
}

// =============================================================================
// Chaos 12 (Fable R2-P1-2): `mirror.purge_all_for_gdpr()` (e.g. `PgListener`
//           Reconnect) Immediately Re-Syncs Surviving Uncommitted Hot Tail!
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_12_fable_r2_p1_2_purge_all_for_gdpr_resyncs_surviving_uncommitted_tail_immediately() {
    let ingest_dir = TempDirGuard::new("nan6224_c12_ingest");
    let search_dir = TempDirGuard::new("nan6224_c12_search");

    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let store = Arc::new(InMemoryObjectStore::new());
    let ht_cfg = hot_tail_enabled_cfg(250, 60);

    let mut flusher_cfg = MultiVmFlusherConfig::new("ingest-c12", ingest_dir.path())
        .with_hot_tail(ht_cfg.clone());
    flusher_cfg.flush_secs = 3_600;
    flusher_cfg.flush_rows = 100_000;

    let flusher = Arc::new(
        MultiVmIngestFlusher::open(
            flusher_cfg,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        )
        .expect("open flusher"),
    );
    let ring = flusher.hot_tail_ring().expect("hot_tail_ring");
    let server = spawn_hot_tail_ingest_server(Some(Arc::clone(&ring)), TEST_INTERNAL_TOKEN).await;
    catalog.upsert_ingest_node(ActiveIngestNode {
        node_id: "ingest-c12".to_string(),
        base_url: server.base_url(),
        boot_id: ring.epoch_id().to_string(),
        state: "ready".to_string(),
    });

    let backend = Arc::new(
        NanoOcsfBackend::open_with_multi_vm(
            search_dir.path(),
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            ColdTierConfig::default(),
        )
        .expect("open backend"),
    );
    let mirror = start_http_mirror_for_catalog(ht_cfg, Arc::clone(&catalog), TEST_INTERNAL_TOKEN);
    backend.set_hot_tail_mirror(Some(Arc::clone(&mirror)));

    let now_ms = Utc::now().timestamp_millis();
    let start_ms = now_ms - 60_000;
    let end_ms = now_ms + 300_000;
    let scope = ScopeSet::unrestricted();

    flusher
        .ingest_batch(make_auth_records(
            "tenant-survive",
            "okta_auth",
            "stay@survive.test",
            "s-01",
            now_ms,
            1,
            15,
        ))
        .expect("ingest survive");
    flusher
        .ingest_batch(make_auth_records(
            "tenant-erased",
            "okta_auth",
            "gone@erased.test",
            "e-01",
            now_ms + 100,
            30,
            10,
        ))
        .expect("ingest erased");
    flusher.emit_hot_tail_chunks();

    // Confirm BOTH uncommitted tenants are live in the mirror (0 catalog segments).
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-survive"),
        15,
        Duration::from_secs(3),
    )
    .await;
    let _ = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-erased"),
        10,
        Duration::from_secs(3),
    )
    .await;

    // Give the long-poll worker ~50ms to enter its 2,000ms server-side wait on `since_seq = 2`!
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Simulate GDPR erase of `tenant-erased` on ingest + `PgListener` reconnect calling
    // `mirror.purge_all_for_gdpr()`!
    assert_eq!(ring.purge_tenant_for_gdpr("tenant-erased"), 1);
    let t_purge = Instant::now();
    assert_eq!(mirror.purge_all_for_gdpr(), 2);

    // Surviving tenant's 15 UNCOMMITTED rows MUST re-sync immediately (cancelling the 2s wait via
    // `repoll_notify`) WITHOUT waiting for a flush!
    let (resync_dur, survive_resp) = wait_until_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-survive"),
        15,
        Duration::from_secs(2),
    )
    .await;
    let total_ms = t_purge.elapsed().as_millis();
    println!(
        "[NAN-6224] Fable R2-P1-2 post-purge_all_for_gdpr surviving hot-tail re-sync latency: {total_ms}ms (wait={:?})",
        resync_dur
    );
    assert!(
        total_ms < 1_000,
        "purge_all_for_gdpr MUST cancel 2s long-poll and re-sync surviving uncommitted chunks in <1s (took {total_ms}ms)"
    );
    assert!(!survive_resp.truncated);

    // Erased tenant MUST stay at 0!
    let erased_resp = run_stats_count(
        &backend,
        "* | stats count",
        start_ms,
        end_ms,
        &scope,
        Some("tenant-erased"),
    )
    .await;
    assert_eq!(
        extract_stats_count(&erased_resp),
        0,
        "erased tenant MUST remain 0 after mirror re-sync!"
    );

    backend.stop_multi_vm_background_tasks();
    server.shutdown().await;
}
