//! Phase 0 Truthful Inputs end-to-end integration tests for the hosted-enclave embedded
//! compactor + prevalence publisher (`NANO_EMBEDDED_COMPACTOR=true`,
//! `NANO_COMPACT_MIN_SEGMENTS=1`):
//!
//! 1. Flushing even a SINGLE L1 segment per class (realistic endpoint + hostless Cloudflare HTTP
//!    events) promotes L1 -> L2 on the first embedded compactor cycle, folds truthful prevalence
//!    observations (ZERO self-observed `src_ip`/`web_src_ip`s!), and uploads
//!    `prevalence/prevalence.snap` to ObjectStore.
//! 2. `PrevalenceSyncLoop` (with identical key prefix) loads `prevalence/prevalence.snap` and
//!    reports exact `host_count`s (`2` for a Cloudflare client hitting 2 hostnames, `None` for a
//!    bare IP with no independent observer, `1` for endpoint process).
//! 3. A second compactor cycle with no new L1 segments does NOT infinite-loop re-compacting the
//!    single L2 segment (`l1_segments_compacted == 0 && l2_segments_compacted == 0`).
//! 4. A subsequent L1 flush folds its new prevalence ONCE (no double-counting!) and merges the
//!    two small L2 segments cleanly without re-folding prevalence, after which the next idle cycle
//!    does zero compaction work.
//! 5. `run_compactor_daemon` shuts down cleanly and releases leadership well within the 5s hosted
//!    SIGTERM drain budget.

use nano_spool::ingest::enrich::{IngestEnricher, PrevalenceBuilder};
use nano_spool::storage::catalog::{
    CatalogFilter, CatalogTier, CompactorGcConfig, DistributedCompactorGc, InMemorySegmentCatalog,
    SegmentCatalog, DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY,
};
use nano_spool::storage::multivm::{
    resolve_prevalence_snapshot_object_key, run_compactor_daemon, MultiVmFlusherConfig,
    MultiVmIngestFlusher, PrevalenceSyncLoop, PrevalenceSyncOutcome,
};
use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, PrevalenceEntityKind};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn mk_record(ts: i64, class_uid: u32, seq: u64, source_type: &str, payload: serde_json::Value) -> OcsfRecord {
    OcsfRecord {
        id: mint_uuidv8(ts, class_uid, 1, seq),
        class_uid,
        ocsf_version: OcsfVersion::V1_10,
        event_time_ms: ts,
        ingest_time_ms: ts,
        source_type_id: 1,
        source_type: source_type.to_string(),
        wire_bytes: 256,
        matched_rule_ids: Vec::new(),
        payload,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase0_embedded_compactor_single_l1_publishes_truthful_prevalence_without_l2_loop() {
    let tmp = tempfile::tempdir().unwrap();
    let ingest_work = tmp.path().join("ingest_work");
    let compactor_scratch = tmp.path().join("compactor_scratch");
    let ingest_prev_disk = tmp.path().join("prevalence_disk");
    std::fs::create_dir_all(&ingest_work).unwrap();
    std::fs::create_dir_all(&compactor_scratch).unwrap();
    std::fs::create_dir_all(&ingest_prev_disk).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());

    let base_ts = 1_786_500_000_000i64;
    let tenant = "default";

    let mut fcfg = MultiVmFlusherConfig::new("enclave-cf-0", &ingest_work);
    fcfg.tenant_id = tenant.to_string();
    fcfg.uri_base = "r2://enclave-bucket/enclaves/test".to_string();
    fcfg.wal_enabled = false;
    let flusher =
        MultiVmIngestFlusher::open(fcfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();

    // Flush ONE Cloudflare HTTP L1 segment (class 4002) and ONE endpoint Process L1 segment (class 1007).
    let cf_batch = vec![
        // Hostless Cloudflare HTTP event hitting shop.example.com
        mk_record(
            base_ts + 1_000,
            4002,
            1,
            "cloudflare",
            json!({
                "class_uid": 4002,
                "src_endpoint": { "ip": "203.0.113.88" },
                "dst_endpoint": { "hostname": "shop.example.com", "ip": "192.0.2.55" },
                "http_request": { "url": { "hostname": "shop.example.com" } },
                "metadata": { "version": "1.10.0" }
            }),
        ),
        // Same external IP hitting api.example.com -> must count 2 distinct independent observers!
        mk_record(
            base_ts + 2_000,
            4002,
            2,
            "cloudflare",
            json!({
                "class_uid": 4002,
                "src_endpoint": { "ip": "203.0.113.88" },
                "dst_endpoint": { "hostname": "api.example.com", "ip": "192.0.2.56" },
                "http_request": { "url": { "hostname": "api.example.com" } },
                "metadata": { "version": "1.10.0" }
            }),
        ),
        // Hostless HTTP event with ONLY src_endpoint.ip (no independent observer) -> MUST NOT self-observe!
        mk_record(
            base_ts + 3_000,
            4002,
            3,
            "cloudflare",
            json!({
                "class_uid": 4002,
                "src_endpoint": { "ip": "198.51.100.99" },
                "http_request": { "http_method": "GET" },
                "metadata": { "version": "1.10.0" }
            }),
        ),
    ];
    let endpoint_batch = vec![mk_record(
        base_ts + 4_000,
        1007,
        4,
        "windows_sysmon",
        json!({
            "class_uid": 1007,
            "device": { "hostname": "ws-01.corp" },
            "process": {
                "name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "parent_process": { "name": "explorer.exe" }
            },
            "metadata": { "version": "1.10.0" }
        }),
    )];
    flusher.ingest_and_flush(cf_batch).await.unwrap();
    flusher.ingest_and_flush(endpoint_batch).await.unwrap();

    // Configure embedded compactor identically to `build_embedded_compactor_gc_config` for hosted enclaves.
    let mut comp_cfg = CompactorGcConfig::new("enclave-cf-0", &compactor_scratch);
    comp_cfg.uri_base = "r2://enclave-bucket/enclaves/test".to_string();
    comp_cfg.min_segments_to_compact = 1;
    comp_cfg.compaction_workers = 1;
    comp_cfg.sharded_workers_enabled = false;
    comp_cfg.compaction_cycle_budget_secs = 15;
    comp_cfg.max_chunks_per_cycle = 8;
    comp_cfg.prevalence_enabled = true;
    comp_cfg.prevalence_object_key = resolve_prevalence_snapshot_object_key("");
    comp_cfg.prevalence_upload_interval_secs = 60;
    comp_cfg.orphan_sweep_interval_secs = 3_600;
    assert_eq!(
        comp_cfg.prevalence_object_key,
        DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY
    );

    let compactor = Arc::new(DistributedCompactorGc::new(
        comp_cfg,
        Arc::clone(&catalog),
        Arc::clone(&store),
    ));

    // Cycle 1: single L1 segment per class promotes to L2, folds truthful prevalence, and publishes
    // `prevalence/prevalence.snap` immediately (last_upload == i64::MIN).
    let rep1 = compactor.run_cycle(base_ts + 10_000).await.unwrap();
    assert!(rep1.acquired_leadership);
    assert_eq!(rep1.l1_segments_compacted, 2);
    assert_eq!(rep1.l2_segments_compacted, 0);
    assert_eq!(rep1.l2_segments_written, 2);
    assert_eq!(
        rep1.prevalence_snapshots_uploaded, 1,
        "first embedded compactor cycle must publish prevalence/prevalence.snap even from 1 L1 segment per class"
    );
    assert!(
        store.head(DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY).is_ok(),
        "prevalence/prevalence.snap must exist in ObjectStore after cycle 1"
    );

    // PrevalenceSyncLoop (using matching empty key_prefix) loads `prevalence/prevalence.snap` cleanly.
    let sync_loop = PrevalenceSyncLoop::new(Arc::clone(&store), "", Duration::from_millis(50))
        .with_disk_cache_dir(&ingest_prev_disk);
    assert_eq!(
        sync_loop.object_key(),
        DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY
    );
    let ingest_builder = Arc::new(Mutex::new(PrevalenceBuilder::new(30)));
    let enricher = Arc::new(IngestEnricher::new_empty());
    let outcome1 = sync_loop
        .sync_once_into_builder(Arc::clone(&ingest_builder), Some(Arc::clone(&enricher)))
        .await
        .unwrap();
    assert!(
        matches!(outcome1, PrevalenceSyncOutcome::Updated { .. }),
        "PrevalenceSyncLoop must load newly published prevalence.snap, got {outcome1:?}"
    );
    let snap1 = enricher
        .prevalence_snapshot()
        .expect("IngestEnricher must have hot-swapped PrevalenceSnapshot");
    assert_eq!(
        snap1
            .lookup_for_tenant(tenant, PrevalenceEntityKind::WebSrcIp, "203.0.113.88")
            .map(|r| r.host_count),
        Some(2),
        "hostless Cloudflare HTTP client hitting 2 sites must report host_count=2 (never self-observed 1)"
    );
    assert!(
        snap1
            .lookup_for_tenant(tenant, PrevalenceEntityKind::WebSrcIp, "198.51.100.99")
            .is_none(),
        "hostless event without an independent observer must produce ZERO WebSrcIp observations"
    );
    assert!(
        snap1
            .lookup_for_tenant(tenant, PrevalenceEntityKind::SrcIp, "198.51.100.99")
            .is_none(),
        "hostless event without an independent observer must produce ZERO SrcIp observations"
    );
    assert_eq!(
        snap1
            .lookup_for_tenant(tenant, PrevalenceEntityKind::ProcessName, "powershell.exe")
            .map(|r| r.host_count),
        Some(1)
    );

    // Cycle 2 (no new L1 segments): MUST NOT infinite-loop re-compacting single L2 segments!
    let rep2 = compactor.run_cycle(base_ts + 90_000).await.unwrap();
    assert!(rep2.acquired_leadership);
    assert_eq!(
        rep2.l1_segments_compacted, 0,
        "idle cycle 2 must compact 0 L1 segments"
    );
    assert_eq!(
        rep2.l2_segments_compacted, 0,
        "idle cycle 2 must NEVER re-compact a single L2 segment (infinite-loop guard)"
    );
    assert_eq!(rep2.l2_segments_written, 0);
    assert_eq!(rep2.prevalence_snapshots_uploaded, 0);

    // Cycle 3: flush a 2nd Cloudflare L1 segment from the same IP hitting a 3rd site ("checkout.example.com").
    // Phase 1a promotes the new L1 -> L2 and folds its prevalence ONCE (host_count -> 3).
    // Phase 1b runs before Phase 1a (NAN-6220), so it does not see the L2 written in this cycle.
    flusher
        .ingest_and_flush(vec![mk_record(
            base_ts + 100_000,
            4002,
            5,
            "cloudflare",
            json!({
                "class_uid": 4002,
                "src_endpoint": { "ip": "203.0.113.88" },
                "dst_endpoint": { "hostname": "checkout.example.com" },
                "http_request": { "url": { "hostname": "checkout.example.com" } },
                "metadata": { "version": "1.10.0" }
            }),
        )])
        .await
        .unwrap();

    let rep3 = compactor.run_cycle(base_ts + 120_000).await.unwrap();
    assert_eq!(rep3.l1_segments_compacted, 1);
    assert_eq!(rep3.l2_segments_compacted, 0, "the new L2 is merged in the next cycle");
    assert_eq!(rep3.prevalence_snapshots_uploaded, 1);

    // Cycle 4: Phase 1b merges the 2 small Cloudflare L2s into 1 L2 (`is_l1_pass = false`, zero
    // double-counting!).
    let rep4 = compactor.run_cycle(base_ts + 160_000).await.unwrap();
    assert_eq!(rep4.l1_segments_compacted, 0);
    assert_eq!(
        rep4.l2_segments_compacted, 2,
        "2 small L2 segments in the same bucket should merge cleanly into 1 L2"
    );
    assert_eq!(rep4.l2_segments_written, 1);

    let outcome3 = sync_loop
        .sync_once_into_builder(Arc::clone(&ingest_builder), Some(Arc::clone(&enricher)))
        .await
        .unwrap();
    assert!(matches!(outcome3, PrevalenceSyncOutcome::Updated { .. }));
    let snap3 = enricher.prevalence_snapshot().unwrap();
    let rec3 = snap3
        .lookup_for_tenant(tenant, PrevalenceEntityKind::WebSrcIp, "203.0.113.88")
        .expect("WebSrcIp entry after 2nd Cloudflare segment");
    assert_eq!(rec3.host_count, 3, "expected 3 distinct target hostnames");
    assert_eq!(
        rec3.event_count, 3,
        "small-L2 merge must NOT double-count prevalence observations"
    );

    // Verify only 1 active L2 segment remains for class 4002 and Cycle 5 does zero work!
    let active_4002 = catalog
        .list_active_segments(&CatalogFilter {
            tier: Some(CatalogTier::Hot),
            class_uid: Some(4002),
            ..CatalogFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(active_4002.len(), 1);
    assert_eq!(active_4002[0].compaction_level, 2);

    let rep5 = compactor.run_cycle(base_ts + 200_000).await.unwrap();
    assert_eq!(rep5.l1_segments_compacted, 0);
    assert_eq!(rep5.l2_segments_compacted, 0);
    assert_eq!(rep5.l2_segments_written, 0);

    // Verify `run_compactor_daemon` stops cleanly and releases leadership well within 5s SIGTERM budget.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let daemon = tokio::spawn(run_compactor_daemon(
        Arc::clone(&compactor),
        Duration::from_secs(30),
        stop_rx,
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let t_stop = Instant::now();
    compactor.request_shutdown();
    let _ = stop_tx.send(true);
    let daemon_res = tokio::time::timeout(Duration::from_secs(2), daemon)
        .await
        .expect("embedded compactor daemon must shut down well within 2s")
        .unwrap()
        .unwrap();
    assert!(
        t_stop.elapsed() < Duration::from_secs(1),
        "shutdown elapsed {:?} exceeded 1s",
        t_stop.elapsed()
    );
    assert!(!compactor.is_leader(), "leadership must be released on shutdown");
    let _ = daemon_res;
}
