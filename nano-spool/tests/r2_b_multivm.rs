// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 lane B: multi-VM catalog seams (R1 A2.1, A2.2). In-memory catalog + object store, or
//! real Postgres when `R2B_PG_TEST_URL` is set (same assertions).
//!
//! `r2_bug_*` tests assert the CORRECT behavior and print what was observed.

use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectMeta, ObjectStore};
use nano_spool::storage::{
    hex_encode, rebuild_catalog_from_object_store, sha256, CatalogFilter, CatalogSegmentRecord,
    CatalogTier, CompactorGcConfig, DistributedCompactorGc, InMemorySegmentCatalog,
    PgSegmentCatalog, SegmentCatalog, SegmentFormat, WriterConfig,
};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn watchdog(secs: u64) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(secs));
        eprintln!("R2B watchdog: test exceeded {secs}s, aborting");
        std::process::abort();
    });
}

fn rec(ts: i64, seq: u64) -> OcsfRecord {
    let payload = json!({
        "class_uid": 1007, "category_uid": 1, "activity_id": 1,
        "device": { "hostname": format!("h{}", seq % 5) },
        "raw_data": format!("r2b multivm seq={seq}")
    });
    OcsfRecord {
        id: mint_uuidv8(ts, 1007, 1, seq),
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 7,
        source_type: "r2b_mvm".to_string(),
        wire_bytes: 64,
        payload,
        matched_rule_ids: Vec::new(),
    }
}

/// Upload one `.seg` object and return its catalog record (not yet registered).
fn upload(store: &dyn ObjectStore, scratch: &Path, seg_id: &str, key: &str, recs: Vec<OcsfRecord>, created_at_ms: i64) -> CatalogSegmentRecord {
    let min_t = recs.iter().map(|r| r.event_time_ms).min().unwrap();
    let max_t = recs.iter().map(|r| r.event_time_ms).max().unwrap();
    let rows = recs.len() as u64;
    let p = scratch.join(format!("{seg_id}.seg"));
    let cfg = WriterConfig {
        segment_id: seg_id.to_string(),
        tenant_id: "default".to_string(),
        logical_path: Some(key.to_string()),
        ..WriterConfig::default()
    };
    write_segment_atomic_with_sidecar(&p, recs, cfg).unwrap();
    let bytes = std::fs::read(&p).unwrap();
    let _ = std::fs::remove_file(&p);
    store.put(key, &bytes).unwrap();
    CatalogSegmentRecord {
        segment_id: seg_id.to_string(),
        node_id: "ingest-1".to_string(),
        object_key: key.to_string(),
        object_uri: key.to_string(),
        format: SegmentFormat::Seg,
        sha256: hex_encode(&sha256(&bytes)),
        class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10,
        min_event_time_ms: min_t,
        max_event_time_ms: max_t,
        row_count: rows,
        bytes: bytes.len() as u64,
        raw_wire_bytes: 0,
        source_type_ids: vec![7],
        source_type_names: BTreeMap::from([(7, "r2b_mvm".to_string())]),
        source_type_counts: BTreeMap::from([(7, rows)]),
        tenant_ids: vec!["default".to_string()],
        tier: CatalogTier::Hot,
        compaction_level: 1,
        created_at_ms,
        tombstoned_at_ms: None,
        flush_id: None,
    }
}

async fn active_rows(cat: &dyn SegmentCatalog) -> (usize, u64) {
    let a = cat.list_active_segments(&CatalogFilter::default()).await.unwrap();
    (a.len(), a.iter().map(|s| s.row_count).sum())
}

/// Fresh catalog: in-memory by default, or a Postgres database when `R2B_PG_TEST_URL` is set
/// (the URL must point at an EMPTY throwaway database; `{n}` in the URL is replaced per call).
async fn new_catalog(n: usize) -> (Arc<dyn SegmentCatalog>, &'static str) {
    match nanosiem_test_db::dedicated_url(nanosiem_test_db::Db::Postgres, "R2B_PG_TEST_URL") {
        Ok(url) => {
            let url = url.replace("{n}", &n.to_string());
            let c: Arc<dyn SegmentCatalog> =
                Arc::new(PgSegmentCatalog::connect(&url).await.expect("connect test Postgres"));
            (c, "postgres")
        }
        _ => {
            let c: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
            (c, "in-memory")
        }
    }
}

// ---------------------------------------------------------------------------------------------
// A2.2 part 1: rebuild-catalog on a bucket holding compaction inputs AND their output.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_bug_rebuild_catalog_with_inputs_and_output_keeps_row_count() {
    watchdog(240);
    let scratch = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::new());
    let (catalog, kind) = new_catalog(1).await;
    let now = chrono::Utc::now().timestamp_millis();
    let ts = now - 3_600_000;
    for s in 0..4u64 {
        let recs = (0..5u64).map(|i| rec(ts + (s * 10 + i) as i64, s * 10 + i)).collect();
        let r = upload(store.as_ref(), scratch.path(), &format!("seg-r2b-{s}"), &format!("segments/node=ingest-1/day=2026-11-27/seg_01J0000000000000000100{s:04}.seg"), recs, now - 60_000);
        catalog.register_segment(r).await.unwrap();
    }
    let mut cfg = CompactorGcConfig::new("compactor-a", scratch.path());
    cfg.min_segments_to_compact = 4;
    cfg.gc_grace_secs = 600; // inputs stay in the bucket, tombstoned, for 10 minutes (default is longer)
    cfg.prevalence_enabled = false;
    let comp = DistributedCompactorGc::new(cfg, Arc::clone(&catalog), store.clone());
    let rep = comp.run_cycle(now).await.unwrap();
    let before = active_rows(catalog.as_ref()).await;
    println!("R2B rebuild [{kind}]: after compaction: groups={} l2_written={} active (segments, rows)={before:?} objects in bucket={}", rep.compaction_groups_merged, rep.l2_segments_written, store.object_count());
    assert_eq!(before.1, 20, "setup: 20 rows after compaction");

    // (i) Disaster case: catalog lost, rebuilt from the bucket into an empty catalog.
    let (fresh, _) = new_catalog(2).await;
    let rrep = rebuild_catalog_from_object_store(fresh.as_ref(), store.as_ref(), "segments", false).await.unwrap();
    let after_fresh = active_rows(fresh.as_ref()).await;
    let recs = fresh.list_active_segments(&CatalogFilter::default()).await.unwrap();
    let summary: Vec<String> = recs.iter().map(|r| format!("{} lvl={} tier={} node={} rows={}", r.object_key, r.compaction_level, r.tier.as_str(), r.node_id, r.row_count)).collect();
    println!("R2B rebuild [{kind}]: (i) empty catalog + rebuild: report seg_rebuilt={} already_present={} errors={:?}; active (segments, rows)={after_fresh:?} (20 rows expected)", rrep.seg_rebuilt, rrep.already_present, rrep.errors);
    println!("R2B rebuild [{kind}]: (i) rebuilt rows: {summary:#?}");

    // (ii) "Repair" case: operator runs rebuild-catalog against the intact, live catalog.
    let rrep2 = rebuild_catalog_from_object_store(catalog.as_ref(), store.as_ref(), "segments", false).await.unwrap();
    let after_live = active_rows(catalog.as_ref()).await;
    println!("R2B rebuild [{kind}]: (ii) rebuild on the intact catalog: seg_rebuilt={} already_present={} errors={:?}; active (segments, rows)={after_live:?} (20 rows expected)", rrep2.seg_rebuilt, rrep2.already_present, rrep2.errors);

    assert_eq!(after_fresh.1, 20, "rebuild into an empty catalog made compaction inputs AND output live: {} rows, 20 expected", after_fresh.1);
    assert_eq!(after_live.1, 20, "rebuild on an intact catalog resurrected tombstoned inputs: {} rows, 20 expected", after_live.1);
}

// ---------------------------------------------------------------------------------------------
// A2.2 part 2: orphan sweeper after a Postgres restore to an older state.
// ---------------------------------------------------------------------------------------------

async fn restore_scenario(total: usize, lost: usize, tag: usize) -> (usize, bool, usize, &'static str) {
    let scratch = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::new());
    let (restored, kind) = new_catalog(tag).await;
    let now = chrono::Utc::now().timestamp_millis();
    let ts = now - 3_600_000;
    let mut lost_keys = Vec::new();
    for s in 0..total {
        let key = format!("segments/node=ingest-1/day=2026-11-27/seg_01J0000000000000{tag:04}{s:06}.seg");
        let r = upload(store.as_ref(), scratch.path(), &format!("seg-r2b-{tag}-{s}"), &key, vec![rec(ts + s as i64, s as u64)], now - 60_000);
        // The restored (older) dump only knows the first `total - lost` segments. The newest
        // `lost` objects were committed and acked after the dump was taken.
        if s < total - lost {
            restored.register_segment(r).await.unwrap();
        } else {
            lost_keys.push(key);
        }
    }
    let mut cfg = CompactorGcConfig::new("compactor-a", scratch.path());
    cfg.min_segments_to_compact = 1_000_000; // isolate the sweeper
    cfg.prevalence_enabled = false;
    cfg.otel_gc_enabled = false;
    cfg.orphan_sweep_override_safety = false;
    // The sweeper is throttled: its first full-bucket pass runs `orphan_sweep_interval_secs`
    // (default 6 h) after the compactor process starts, and only touches objects older than
    // `orphan_grace_secs` (default 1 h). Simulate the compactor having been up that long.
    let grace_ms = (cfg.orphan_sweep_interval_secs.max(cfg.orphan_grace_secs) as i64 + 60) * 1000;
    let comp = DistributedCompactorGc::new(cfg, Arc::clone(&restored), store.clone());
    // First compactor cycles after the restore, once the objects are older than the orphan grace.
    let mut swept = 0usize;
    let mut aborted = false;
    for c in 0..3 {
        // Later cycles are again one sweep interval apart (the per-cycle delete cap is 500).
        let rep = comp.run_cycle(now + grace_ms * (c + 1)).await.unwrap();
        swept += rep.orphans_swept;
        aborted |= rep.orphan_sweep_aborted_safety;
    }
    let deleted_committed = lost_keys.iter().filter(|k| store.head(k).is_err()).count();
    (deleted_committed, aborted, swept, kind)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_bug_orphan_sweeper_after_catalog_restore_keeps_committed_objects() {
    watchdog(600);
    // (total objects in bucket, objects committed after the restored dump was taken)
    let cases = [(300usize, 40usize), (600, 100), (300, 100), (60, 60)];
    let mut worst = 0usize;
    for (i, (total, lost)) in cases.iter().enumerate() {
        let (deleted, aborted, swept, kind) = restore_scenario(*total, *lost, 10 + i).await;
        println!("R2B restore [{kind}]: bucket={total} objects, catalog restored to a dump missing the newest {lost} ({}%): guard aborted={aborted}, orphans_swept={swept}, COMMITTED objects deleted={deleted}", lost * 100 / total);
        worst = worst.max(deleted);
    }
    assert_eq!(worst, 0, "the orphan sweeper permanently deleted {worst} committed objects after a catalog restore");
}

/// Astra P0-07:
/// 1. Partial catalog restore + a new catalog write (L2 compaction or fresh ingest advancing
///    `catalog_newest_ms` past the missing committed object) MUST NOT turn the missing readable
///    segment into a deletable orphan!
/// 2. A transient footer `get_range` I/O error MUST NEVER be misclassified as a corrupt partial
///    upload or cause deletion!
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn astra_p0_07_post_restore_l2_write_and_transient_footer_io_error_preserve_committed_segments() {
    watchdog(600);

    // Part A: Partial restore missing 1 committed segment + post-restore L2 write advancing
    // `catalog_newest_ms` past that segment!
    {
        let scratch = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let (restored, _kind) = new_catalog(40).await;
        let now = chrono::Utc::now().timestamp_millis();
        let ts = now - 3_600_000;

        let mut missing_key = String::new();
        for s in 0..10usize {
            let key = format!("segments/node=ingest-1/day=2026-11-27/seg_01J0000000000000000200{s:04}.seg");
            let r = upload(
                store.as_ref(),
                scratch.path(),
                &format!("seg-p007-{s}"),
                &key,
                vec![rec(ts + s as i64, s as u64)],
                now - 120_000,
            );
            if s < 9 {
                restored.register_segment(r).await.unwrap();
            } else {
                missing_key = key;
            }
        }
        // Make the missing segment older than `catalog_newest_ms` by committing a NEWER L2 segment
        // (simulating normal ingest or compactor L2 write after restore!). Note: `upload()` puts
        // `missing_key` at wall-clock `~now`, while `l2` carries `created_at_ms = now + 60_000`, so
        // `missing_key.last_modified_ms <= catalog_newest_ms`!
        let l2_key = "segments/compacted/day=2026-11-27/l2_01J00000000000000002009999.seg";
        let mut l2 = upload(
            store.as_ref(),
            scratch.path(),
            "l2-post-restore",
            l2_key,
            vec![rec(ts + 500, 999)],
            now + 60_000,
        );
        l2.compaction_level = 2;
        restored.register_segment(l2).await.unwrap();

        let mut cfg = CompactorGcConfig::new("compactor-p007-a", scratch.path());
        cfg.min_segments_to_compact = 1_000_000;
        cfg.prevalence_enabled = false;
        cfg.otel_gc_enabled = false;
        cfg.orphan_sweep_override_safety = false;
        cfg.orphan_sweep_interval_secs = 0;
        cfg.orphan_grace_secs = 60;

        let comp = DistributedCompactorGc::new(cfg, Arc::clone(&restored), store.clone());
        let rep = comp.run_cycle(now + 600_000).await.unwrap();
        assert_eq!(
            rep.orphans_swept, 0,
            "unexplained readable committed segment must NEVER be deleted even after catalog_newest_ms advances"
        );
        assert!(
            rep.orphan_sweep_aborted_safety,
            "readable unregistered segment must trip quarantine safety guard"
        );
        assert_eq!(rep.orphans_quarantined_readable, 1);
        assert!(
            store.head(&missing_key).is_ok(),
            "committed segment missing from restored catalog must survive in object store"
        );
    }

    // Part B: Transient footer `get_range` I/O error MUST NOT be misclassified as partial garbage!
    {
        struct FailRangeStore {
            inner: Arc<InMemoryObjectStore>,
            fail_key: String,
            mtime_overrides: Mutex<BTreeMap<String, i64>>,
        }
        impl ObjectStore for FailRangeStore {
            fn head(&self, key: &str) -> nano_spool::storage::Result<ObjectMeta> {
                let mut m = self.inner.head(key)?;
                if let Some(&lm) = self.mtime_overrides.lock().unwrap().get(key) {
                    m.last_modified_ms = Some(lm);
                }
                Ok(m)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> nano_spool::storage::Result<Vec<u8>> {
                if key == self.fail_key {
                    return Err(nano_spool::storage::StorageError::ObjectStore {
                        backend: "sim-s3",
                        detail: "HTTP 503 SlowDown transient footer read error".into(),
                    });
                }
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> nano_spool::storage::Result<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> nano_spool::storage::Result<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> nano_spool::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> nano_spool::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> nano_spool::storage::Result<Vec<ObjectMeta>> {
                let mut list = self.inner.list_prefix(prefix)?;
                let overrides = self.mtime_overrides.lock().unwrap();
                for m in &mut list {
                    if let Some(&lm) = overrides.get(&m.key) {
                        m.last_modified_ms = Some(lm);
                    }
                }
                Ok(list)
            }
        }

        let scratch = tempfile::tempdir().unwrap();
        let inner = Arc::new(InMemoryObjectStore::new());
        let (restored, _kind) = new_catalog(41).await;
        let now = chrono::Utc::now().timestamp_millis();
        let ts = now - 3_600_000;

        let live = upload(
            inner.as_ref(),
            scratch.path(),
            "seg-p007-live",
            "segments/node=ingest-1/day=2026-11-27/seg_01J00000000000000003000001.seg",
            vec![rec(ts, 1)],
            now - 120_000,
        );
        restored.register_segment(live).await.unwrap();

        let io_err_key = "segments/node=ingest-1/day=2026-11-27/seg_01J00000000000000003000002.seg".to_string();
        let _ = upload(
            inner.as_ref(),
            scratch.path(),
            "seg-p007-io-err",
            &io_err_key,
            vec![rec(ts + 10, 2)],
            now - 60_000,
        );
        let corrupt_key = "segments/node=crashed/day=2026-11-27/seg_01J00000000000000003000003.seg";
        inner.put(corrupt_key, b"half-written").unwrap();

        let wrapped = Arc::new(FailRangeStore {
            inner: Arc::clone(&inner),
            fail_key: io_err_key.clone(),
            mtime_overrides: Mutex::new(BTreeMap::from([
                (io_err_key.clone(), now - 60_000),
                (corrupt_key.to_string(), now - 180_000),
            ])),
        });
        let mut cfg = CompactorGcConfig::new("compactor-p007-io", scratch.path());
        cfg.min_segments_to_compact = 1_000_000;
        cfg.prevalence_enabled = false;
        cfg.otel_gc_enabled = false;
        cfg.orphan_sweep_override_safety = false;
        cfg.orphan_sweep_interval_secs = 0;
        cfg.orphan_grace_secs = 60;

        let comp = DistributedCompactorGc::new(cfg.clone(), Arc::clone(&restored), wrapped.clone());
        // Test Case 1: newer than `catalog_newest_ms` -> must trip safety guard & delete 0!
        let rep_newer = comp.run_cycle(now + 600_000).await.unwrap();
        assert_eq!(rep_newer.orphans_swept, 0);
        assert!(
            rep_newer.orphan_sweep_aborted_safety,
            "transient footer I/O error on newer candidate must trip safety guard"
        );
        assert_eq!(rep_newer.orphans_skipped_io_error, 1);
        assert!(inner.head(&io_err_key).is_ok());

        // Test Case 2: older than `catalog_newest_ms` -> still MUST NOT delete `io_err_key`,
        // while proven corrupt partial upload `corrupt_key` IS safely swept!
        wrapped
            .mtime_overrides
            .lock()
            .unwrap()
            .insert(io_err_key.clone(), now - 300_000);
        let rep_older = comp.run_cycle(now + 601_000).await.unwrap();
        assert_eq!(rep_older.orphans_skipped_io_error, 1);
        assert_eq!(rep_older.orphans_swept, 1);
        assert_eq!(rep_older.deleted_orphan_keys, vec![corrupt_key.to_string()]);
        assert!(
            inner.head(&io_err_key).is_ok(),
            "object with transient footer I/O error MUST NEVER be deleted"
        );
        assert!(inner.head(corrupt_key).is_err());
    }
}

/// Astra P1-11:
/// 1. Running `rebuild_catalog_from_object_store` twice on the same destination with nonzero GC
///    grace MUST NOT resurrect compacted L1 inputs (and must ALSO exclude L1 inputs covered by
///    already-active L2 parents!).
/// 2. Coexisting hot L2 `.seg` + byte-identical cold `.seg` copy during grace MUST deduplicate to
///    ONE active Cold segment across repeated rebuilds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn astra_p1_11_double_rebuild_is_idempotent_and_deduplicates_hot_cold_byte_copies() {
    watchdog(600);
    let scratch = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::new());
    let (live_cat, _kind) = new_catalog(50).await;
    let now = chrono::Utc::now().timestamp_millis();
    let ts = now - 3_600_000;

    for s in 0..4u64 {
        let recs = (0..5u64)
            .map(|i| rec(ts + (s * 10 + i) as i64, s * 10 + i))
            .collect();
        let r = upload(
            store.as_ref(),
            scratch.path(),
            &format!("seg-p111-{s}"),
            &format!("segments/node=ingest-1/day=2026-11-27/seg_01J0000000000000000400{s:04}.seg"),
            recs,
            now - 60_000,
        );
        live_cat.register_segment(r).await.unwrap();
    }
    let mut cfg = CompactorGcConfig::new("compactor-p111", scratch.path());
    cfg.min_segments_to_compact = 4;
    cfg.gc_grace_secs = 600;
    cfg.prevalence_enabled = false;
    cfg.otel_gc_enabled = false;
    let comp = DistributedCompactorGc::new(cfg, Arc::clone(&live_cat), store.clone());
    let rep = comp.run_cycle(now).await.unwrap();
    assert_eq!(rep.l2_segments_written, 1);
    assert_eq!(active_rows(live_cat.as_ref()).await, (1, 20));

    // Part A1: Double rebuild on fresh empty catalog with L1 inputs + L2 output still in bucket.
    let (fresh, _) = new_catalog(51).await;
    let run1 = rebuild_catalog_from_object_store(fresh.as_ref(), store.as_ref(), "segments", false)
        .await
        .unwrap();
    assert_eq!(run1.seg_rebuilt, 1);
    assert_eq!(run1.compaction_inputs_skipped, 4);
    assert_eq!(active_rows(fresh.as_ref()).await, (1, 20));

    let run2 = rebuild_catalog_from_object_store(fresh.as_ref(), store.as_ref(), "segments", false)
        .await
        .unwrap();
    assert_eq!(run2.seg_rebuilt, 0, "second rebuild must be 100% idempotent");
    assert_eq!(run2.compaction_inputs_skipped, 0);
    assert_eq!(run2.already_present, 5);
    assert_eq!(
        active_rows(fresh.as_ref()).await,
        (1, 20),
        "running rebuild-catalog twice MUST NOT resurrect compacted L1 inputs"
    );

    // Part A2: Pre-existing catalog containing ONLY the active L2 (no tombstoned L1 rows yet,
    // e.g. from an earlier rebuild or partial backup) -> rebuild MUST consult already-active L2
    // parents so L1 inputs are skipped & tombstoned, never activated!
    let l2_active = live_cat
        .list_active_segments(&CatalogFilter::default())
        .await
        .unwrap()
        .pop()
        .unwrap();
    let (partial_cat, _) = new_catalog(52).await;
    partial_cat.register_segment(l2_active.clone()).await.unwrap();
    let run_partial =
        rebuild_catalog_from_object_store(partial_cat.as_ref(), store.as_ref(), "segments", false)
            .await
            .unwrap();
    assert_eq!(run_partial.seg_rebuilt, 0);
    assert_eq!(run_partial.compaction_inputs_skipped, 4);
    assert_eq!(active_rows(partial_cat.as_ref()).await, (1, 20));

    // Part B: Byte-identical Cold `.seg` copy coexisting with Hot L2 `.seg` during grace!
    let l2_bytes = store.get_all(&l2_active.object_key).unwrap();
    let cold_key = "segments/cold/tenant=default/class=1007/day=2026-11-27/l2_p111_01J00000000000000004009999.seg";
    store.put(cold_key, &l2_bytes).unwrap();

    let (cold_fresh, _) = new_catalog(53).await;
    let c_run1 =
        rebuild_catalog_from_object_store(cold_fresh.as_ref(), store.as_ref(), "segments", false)
            .await
            .unwrap();
    assert_eq!(c_run1.seg_rebuilt, 1, "errors: {:?}", c_run1.errors);
    assert_eq!(c_run1.compaction_inputs_skipped, 5); // 4 L1 inputs + 1 superseded hot L2 copy
    let active_cold = cold_fresh
        .list_active_segments(&CatalogFilter::default())
        .await
        .unwrap();
    assert_eq!(active_cold.len(), 1);
    assert_eq!(active_cold[0].row_count, 20);
    assert_eq!(
        active_cold[0].tier,
        CatalogTier::Cold,
        "byte-copy deduplication must prefer the Cold tier copy over its superseded Hot predecessor"
    );

    // Second rebuild with hot+cold copies still in bucket -> still 1 active Cold segment, 20 rows!
    let c_run2 =
        rebuild_catalog_from_object_store(cold_fresh.as_ref(), store.as_ref(), "segments", false)
            .await
            .unwrap();
    assert_eq!(c_run2.seg_rebuilt, 0);
    assert_eq!(active_rows(cold_fresh.as_ref()).await, (1, 20));
}

// ---------------------------------------------------------------------------------------------
// A2.1: stale compactor leader. A is mid-upload of its L2 object when it loses the lock and B
// takes over and compacts the same group. Expected to hold.
// ---------------------------------------------------------------------------------------------

struct HookStore {
    inner: Arc<InMemoryObjectStore>,
    armed: AtomicBool,
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    deletes: Mutex<Vec<String>>,
}

impl ObjectStore for HookStore {
    fn head(&self, key: &str) -> nano_spool::storage::Result<ObjectMeta> {
        self.inner.head(key)
    }
    fn get_range(&self, key: &str, offset: u64, len: usize) -> nano_spool::storage::Result<Vec<u8>> {
        self.inner.get_range(key, offset, len)
    }
    fn get_all(&self, key: &str) -> nano_spool::storage::Result<Vec<u8>> {
        self.inner.get_all(key)
    }
    fn put(&self, key: &str, data: &[u8]) -> nano_spool::storage::Result<ObjectMeta> {
        let meta = self.inner.put(key, data)?;
        if key.contains("compacted/") && self.armed.swap(false, Ordering::SeqCst) {
            if let Some(h) = self.hook.lock().unwrap().take() {
                h();
            }
        }
        Ok(meta)
    }
    fn put_if_match(&self, key: &str, data: &[u8], expected_etag: Option<&str>) -> nano_spool::storage::Result<ObjectMeta> {
        self.inner.put_if_match(key, data, expected_etag)
    }
    fn delete(&self, key: &str) -> nano_spool::storage::Result<()> {
        self.deletes.lock().unwrap().push(key.to_string());
        self.inner.delete(key)
    }
    fn list_prefix(&self, prefix: &str) -> nano_spool::storage::Result<Vec<ObjectMeta>> {
        self.inner.list_prefix(prefix)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_multivm_stale_leader_mid_compaction_causes_no_loss_or_duplicates() {
    watchdog(240);
    let scratch = tempfile::tempdir().unwrap();
    let inner = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(HookStore { inner: inner.clone(), armed: AtomicBool::new(false), hook: Mutex::new(None), deletes: Mutex::new(Vec::new()) });
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let now = chrono::Utc::now().timestamp_millis();
    let ts = now - 3_600_000;
    for s in 0..4u64 {
        let recs = (0..5u64).map(|i| rec(ts + (s * 10 + i) as i64, s * 10 + i)).collect();
        let r = upload(inner.as_ref(), scratch.path(), &format!("seg-r2b-f{s}"), &format!("segments/node=ingest-1/day=2026-11-27/seg_01J0000000000000000500{s:04}.seg"), recs, now - 60_000);
        catalog.register_segment(r).await.unwrap();
    }
    let mk = |holder: &str| {
        let mut cfg = CompactorGcConfig::new(holder, scratch.path());
        cfg.min_segments_to_compact = 4;
        cfg.gc_grace_secs = 0;
        cfg.prevalence_enabled = false;
        cfg.otel_gc_enabled = false;
        cfg
    };
    let cat_dyn: Arc<dyn SegmentCatalog> = catalog.clone();
    let comp_a = DistributedCompactorGc::new(mk("compactor-a"), Arc::clone(&cat_dyn), store.clone());
    let comp_b = Arc::new(DistributedCompactorGc::new(mk("compactor-b"), Arc::clone(&cat_dyn), store.clone()));

    let b_report = Arc::new(Mutex::new(String::new()));
    {
        let (catalog, comp_b, b_report) = (catalog.clone(), comp_b.clone(), b_report.clone());
        *store.hook.lock().unwrap() = Some(Box::new(move || {
            // A has uploaded its L2 object and not yet committed. Its Postgres session dies.
            let lost = catalog.simulate_lock_loss("compactor-a");
            let t = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                rt.block_on(comp_b.run_cycle(now + 1))
            });
            let r = t.join().unwrap();
            *b_report.lock().unwrap() = format!("lock_loss={lost} B cycle={:?}", r.map(|r| (r.acquired_leadership, r.compaction_groups_merged, r.l2_segments_written, r.tombstones_gc_deleted)).map_err(|e| e.to_string()));
        }));
        store.armed.store(true, Ordering::SeqCst);
    }
    let a_res = comp_a.run_cycle(now).await;
    println!("R2B fencing: A cycle result={:?}", a_res.as_ref().map(|r| (r.compaction_groups_merged, r.l2_segments_written)).map_err(|e| e.to_string()));
    println!("R2B fencing: {}", b_report.lock().unwrap());
    // Let both run a few more cycles (GC of tombstones, orphan handling).
    for c in 2..5 {
        let _ = comp_b.run_cycle(now + c).await;
        let _ = comp_a.run_cycle(now + c).await;
    }
    let active = catalog.list_active_segments(&CatalogFilter::default()).await.unwrap();
    let rows: u64 = active.iter().map(|s| s.row_count).sum();
    let missing: Vec<&str> = active.iter().filter(|s| inner.head(&s.object_key).is_err()).map(|s| s.object_key.as_str()).collect();
    println!("R2B fencing: final active segments={} rows={rows} (20 expected) active rows pointing at a missing object={missing:?} deletes issued={:?} epoch={}", active.len(), store.deletes.lock().unwrap(), catalog.current_fencing_epoch());
    assert!(missing.is_empty(), "catalog points at deleted objects: {missing:?}");
    assert_eq!(rows, 20, "loss or duplication after stale-leader handoff");
}

/// Same attack against real Postgres (only when a test Postgres is configured): every
/// backend of compactor A (pool + pinned advisory-lock session) is terminated while A is between
/// its L2 upload and its catalog commit; B then takes the lease and compacts the same group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_multivm_pg_stale_leader_session_killed_mid_compaction() {
    let Ok(test_db) = nanosiem_test_db::PgDatabase::create("multivm").await else {
        println!("R2B pg fencing: skipped (NANOSIEM_TEST_DATABASE_URL not set)");
        return;
    };
    let url = test_db.url.clone();
    watchdog(240);
    let scratch = tempfile::tempdir().unwrap();
    let inner = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(HookStore { inner: inner.clone(), armed: AtomicBool::new(false), hook: Mutex::new(None), deletes: Mutex::new(Vec::new()) });
    let pg_a = PgSegmentCatalog::connect(&url).await.expect("connect pg A");
    pg_a.ensure_schema().await.expect("create catalog schema");
    let cat_a: Arc<dyn SegmentCatalog> = Arc::new(pg_a);
    let now = chrono::Utc::now().timestamp_millis();
    let ts = now - 3_600_000;
    for s in 0..4u64 {
        let recs = (0..5u64).map(|i| rec(ts + (s * 10 + i) as i64, s * 10 + i)).collect();
        let r = upload(inner.as_ref(), scratch.path(), &format!("seg-r2b-p{s}"), &format!("segments/node=ingest-1/day=2026-11-27/seg_01J0000000000000000600{s:04}.seg"), recs, now - 60_000);
        cat_a.register_segment(r).await.unwrap();
    }
    let mut cfg_a = CompactorGcConfig::new("compactor-a", scratch.path());
    cfg_a.min_segments_to_compact = 4;
    cfg_a.gc_grace_secs = 0;
    cfg_a.prevalence_enabled = false;
    cfg_a.otel_gc_enabled = false;
    let mut cfg_b = cfg_a.clone();
    cfg_b.holder_id = "compactor-b".to_string();
    let comp_a = DistributedCompactorGc::new(cfg_a, Arc::clone(&cat_a), store.clone());
    let b_report = Arc::new(Mutex::new(None));
    {
        let (url, store_b, b_report) = (url.clone(), store.clone(), b_report.clone());
        *store.hook.lock().unwrap() = Some(Box::new(move || {
            let t = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                rt.block_on(async move {
                    let admin = sqlx::PgPool::connect(&url).await.map_err(|e| e.to_string())?;
                    let killed: i64 = sqlx::query_scalar(
                        "SELECT count(*) FILTER (WHERE pg_terminate_backend(pid)) FROM pg_stat_activity \
                         WHERE datname = current_database() AND pid <> pg_backend_pid()",
                    )
                    .fetch_one(&admin)
                    .await
                    .map_err(|e| e.to_string())?;
                    let c = PgSegmentCatalog::connect(&url).await.map_err(|e| e.to_string())?;
                    let cat_b: Arc<dyn SegmentCatalog> = Arc::new(c);
                    let comp_b = DistributedCompactorGc::new(cfg_b, cat_b, store_b);
                    let r = comp_b.run_cycle(now + 1).await.map_err(|e| e.to_string())?;
                    Ok::<_, String>((killed, r.acquired_leadership, r.fencing_epoch, r.compaction_groups_merged, r.l2_segments_written))
                })
            });
            let b = t.join().unwrap();
            println!("R2B pg fencing: B (A backends terminated, leader, epoch, groups, l2_written)={b:?}");
            *b_report.lock().unwrap() = Some(b);
        }));
        store.armed.store(true, Ordering::SeqCst);
    }
    let a_res = comp_a.run_cycle(now).await;
    println!("R2B pg fencing: A cycle result={:?}", a_res.as_ref().map(|r| (r.fencing_epoch, r.compaction_groups_merged, r.l2_segments_written)).map_err(|e| e.to_string()));
    let (killed, b_leader, ..) = b_report.lock().unwrap().take().expect("hook ran").expect("compactor B cycle");
    assert!(killed > 0, "the test must really end compactor A's sessions");
    assert!(b_leader, "B takes the lease once A's session is gone");
    let a2 = comp_a.run_cycle(now + 5).await;
    println!("R2B pg fencing: A next cycle={:?}", a2.as_ref().map(|r| (r.acquired_leadership, r.fencing_epoch, r.compaction_groups_merged, r.orphans_swept)).map_err(|e| e.to_string()));
    let cat_v = PgSegmentCatalog::connect(&url).await.expect("connect pg verify");
    let active = cat_v.list_active_segments(&CatalogFilter::default()).await.unwrap();
    let rows: u64 = active.iter().map(|s| s.row_count).sum();
    let missing: Vec<&str> = active.iter().filter(|s| inner.head(&s.object_key).is_err()).map(|s| s.object_key.as_str()).collect();
    println!("R2B pg fencing: final active segments={} rows={rows} (20 expected) missing objects={missing:?} deletes issued={:?} objects in bucket={}", active.len(), store.deletes.lock().unwrap(), inner.object_count());
    assert!(missing.is_empty(), "catalog points at deleted objects: {missing:?}");
    assert_eq!(rows, 20, "loss or duplication after stale-leader handoff on Postgres");
}

// ---------------------------------------------------------------------------------------------
// Node-local state behind a load balancer: two ingest replicas, one retry, one tenant quota.
// ---------------------------------------------------------------------------------------------

mod nodelocal {
    use nano_spool::ingest::{
        serve_with_config, EnrichmentGrant, FallibleIngestSink, IngestServerConfig, ParserRegistry,
    };
    use nano_spool::storage::live_store::{
        read_all_records_from_segment, LiveIngestConfig, LiveIngestPipeline, ManifestCoordinator,
    };
    use nano_spool::storage::SegmentReader;
    use serde_json::{json, Value};
    use std::collections::HashSet;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    fn ndjson(prefix: &str, n: usize, ts: i64) -> String {
        let mut out = String::new();
        for i in 0..n {
            let ev = json!({
                "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": ts + i as i64,
                "process": { "name": "r2b_probe", "cmd_line": format!("{prefix}-{i}") },
                "metadata": { "version": "1.10.0", "log_source": "r2b_nodelocal" }
            });
            out.push_str(&serde_json::to_string(&ev).unwrap());
            out.push('\n');
        }
        out
    }

    fn rows_and_ids(dir: &Path) -> (usize, HashSet<[u8; 16]>) {
        let coord = ManifestCoordinator::open(dir).unwrap();
        let mut ids = HashSet::new();
        let mut rows = 0;
        for e in &coord.snapshot().segments {
            let r = SegmentReader::open_local(dir.join(&e.file_name)).unwrap();
            for rec in read_all_records_from_segment(&r).unwrap() {
                rows += 1;
                ids.insert(rec.id);
            }
        }
        (rows, ids)
    }

    /// One client batch, acked by replica A. The client (or the LB) retries the same request with
    /// the same Idempotency-Key and it lands on replica B. Then the tenant sends its full
    /// per-second quota to each replica.
    ///
    /// Round 3 #4 fix: both replicas use one shared admission state, a real Postgres when
    /// a test Postgres is configured (the production backend), else the in-process shared backend.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r2_bug_two_ingest_replicas_share_idempotency_and_quota() {
        use nano_spool::ingest::shared_state::{
            InMemorySharedIngestState, PgSharedIngestState, SharedIngestState,
        };
        super::watchdog(180);
        let test_db = nanosiem_test_db::PgDatabase::create("multivm").await;
        let shared: Arc<dyn SharedIngestState> = match &test_db {
            Ok(db) => Arc::new(PgSharedIngestState::connect(&db.url).expect("connect test Postgres")),
            Err(_) => Arc::new(InMemorySharedIngestState::new()),
        };
        println!("R2B nodelocal: shared admission backend = {}", shared.backend());
        // A per-run tenant so earlier runs against the same Postgres do not count.
        let tenant = format!("tenant-lb-{}", chrono::Utc::now().timestamp_millis());
        let tmp = tempfile::tempdir().unwrap();
        let mut servers = Vec::new();
        let mut handles = Vec::new();
        let mut dirs = Vec::new();
        for n in 0..2 {
            let dir = tmp.path().join(format!("replica{n}"));
            std::fs::create_dir_all(&dir).unwrap();
            let mut pc = LiveIngestConfig::new(&dir);
            pc.flush_rows = 10_000;
            pc.flush_secs = 60;
            pc.compact_threshold = 0;
            pc.l2_compact_threshold = 0;
            pc.disk_pressure.high_water_pct = 0;
            pc.disk_pressure.emergency_pause_pct = 0;
            let (sink, handle) = LiveIngestPipeline::start_fallible(pc, None, EnrichmentGrant::disabled()).unwrap();
            let fsink: FallibleIngestSink = Arc::new(move |b| sink(b).map_err(anyhow::Error::msg));
            let cfg = IngestServerConfig {
                ingest_tokens: vec!["r2b-token".to_string()],
                allow_unauthenticated_ingest: false,
                allow_static_key_tenant_header: true,
                fallible_sink: Some(fsink),
                idempotency_ttl: Duration::from_secs(900),
                idempotency_max_keys: 1024,
                shared_state: Some(Arc::clone(&shared)),
                tenant_max_eps: 20,
                tenant_max_bytes_per_sec: 0,
                tenant_burst_secs: 1,
                ..IngestServerConfig::for_unauthenticated_tests()
            };
            let server = serve_with_config("127.0.0.1:0".parse().unwrap(), Arc::new(ParserRegistry::new()), None, cfg).await.unwrap();
            servers.push(server);
            handles.push(handle);
            dirs.push(dir);
        }
        let client = reqwest::Client::new();
        let ts = chrono::Utc::now().timestamp_millis();
        let body = ndjson("retry", 5, ts);
        let mut retry_results = Vec::new();
        for s in &servers {
            let r = client.post(format!("{}/ingest", s.base_url()))
                .header("X-Nano-Ingest-Token", "r2b-token").header("X-Tenant-Id", tenant.as_str())
                .header("Idempotency-Key", "r2b-retry-001").body(body.clone()).send().await.unwrap();
            let st = r.status().as_u16();
            let b: Value = r.json().await.unwrap_or(Value::Null);
            retry_results.push((st, b["accepted"].clone(), b["deduplicated"].clone()));
        }
        // Same key, different body, on either replica: refused with 409, nothing stored.
        let mut conflict_statuses = Vec::new();
        for s in &servers {
            let r = client.post(format!("{}/ingest", s.base_url()))
                .header("X-Nano-Ingest-Token", "r2b-token").header("X-Tenant-Id", tenant.as_str())
                .header("Idempotency-Key", "r2b-retry-001").body(ndjson("different", 5, ts)).send().await.unwrap();
            conflict_statuses.push(r.status().as_u16());
        }
        // Quota: limit is 20 events/s per tenant. Send 15 more to each replica right away
        // (5 + 15 = 20 per replica, 40 for the tenant inside one second).
        let mut quota_results = Vec::new();
        for (i, s) in servers.iter().enumerate() {
            let r = client.post(format!("{}/ingest", s.base_url()))
                .header("X-Nano-Ingest-Token", "r2b-token").header("X-Tenant-Id", tenant.as_str())
                .body(ndjson(&format!("quota{i}"), 15, ts + 100)).send().await.unwrap();
            quota_results.push(r.status().as_u16());
        }
        for s in servers {
            s.shutdown().await;
        }
        for h in handles {
            h.shutdown().unwrap();
        }
        let (rows_a, ids_a) = rows_and_ids(&dirs[0]);
        let (rows_b, ids_b) = rows_and_ids(&dirs[1]);
        let shared_ids = ids_a.intersection(&ids_b).count();
        println!("R2B nodelocal: same Idempotency-Key to replica A then B -> (status, accepted, deduplicated) = {retry_results:?}");
        println!("R2B nodelocal: quota 20 eps: +15 events to each replica in the same second -> statuses {quota_results:?}");
        println!("R2B nodelocal: stored rows replica A={rows_a} replica B={rows_b}; record ids common to both={shared_ids} (ids in common could be removed later by cross-node compaction dedup)");
        let retry_rows_total = retry_results.iter().filter(|r| r.0 == 200 && r.2 != Value::Bool(true)).count() * 5;
        assert_eq!(retry_rows_total, 5, "a retry routed to the other replica was stored again ({retry_rows_total} rows for a 5-row batch)");
        assert_eq!(conflict_statuses, vec![409, 409], "same Idempotency-Key with a different body must be a 409 on every replica");
        assert!(retry_results[1].2 == Value::Bool(true), "the retry on replica B must be answered as a duplicate: {retry_results:?}");
        assert!(rows_a + rows_b <= 20, "tenant quota is 20 events/s but {} events were accepted in one second across 2 replicas", rows_a + rows_b);
    }
}
