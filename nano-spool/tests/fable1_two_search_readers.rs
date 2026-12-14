// SPDX-License-Identifier: AGPL-3.0-or-later

//! FABLE wave 1, scenario A (search side): two independent search readers (`LiveOcsfStore`
//! handles, as `nanosiem-search` keeps one per process) follow a live store while it ingests,
//! flushes, compacts L0->L1->L2, reparses (class 0 -> 3002) and runs GDPR redaction rewrites.
//!
//! `r2_b_reparse_race` (ignored, heavy) checks manifest snapshots from inside the writer
//! process. This test covers the reader side that was missing: each reader refreshes on its
//! own, every snapshot it serves must decode completely with no duplicated record ids and no
//! missing files, row counts never exceed what was acked, both readers converge on exactly the
//! writer's final state, and the readers leak no file descriptors.

use nano_spool::ingest::{EnrichmentGrant, ParserRegistry};
use nano_spool::storage::live_store::{
    read_all_records_from_segment, GdprErasureMode, GdprErasureRule, LiveIngestConfig,
    LiveIngestPipeline, LiveOcsfStore, ReparseOptions,
};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TENANT: &str = "tenant-f1-readers";
const SRC: &str = "f1_readers_src";
const GC_GRACE_SECS: u64 = 30;

const VRL: &str = r#"
    raw_str = string!(.message)
    parsed, err = parse_json(raw_str)
    if err == null && parsed.f1 == "yes" {
        .class_uid = 3002
        .category_uid = 3
        .activity_id = 1
        .type_uid = 300201
        .status_id = 1
        .user.name = parsed.user
        .raw_data = raw_str
    } else {
        .class_uid = 0
        .raw_data = raw_str
    }
"#;

fn mk_rec(ts: i64, n: u64) -> OcsfRecord {
    let id = mint_uuidv8(ts, 0, 1, n);
    let raw = format!(r#"{{"f1":"yes","user":"u{n}","n":{n}}}"#);
    let mut rec = OcsfRecord {
        id,
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 0,
        ocsf_version: OcsfVersion::V1_9,
        source_type_id: 0,
        source_type: SRC.to_string(),
        payload: json!({
            "class_uid": 0,
            "metadata": { "uid": uuid::Uuid::from_bytes(id).to_string() },
            "raw_data": raw,
        }),
        wire_bytes: raw.len(),
        matched_rule_ids: Vec::new(),
    };
    rec.stamp_authoritative_tenant_id(TENANT);
    rec
}

fn open_fds() -> usize {
    std::fs::read_dir("/dev/fd").map(|d| d.count()).unwrap_or(0)
}

/// Every record id the reader's current snapshot serves (with counts), or the read error.
fn read_snapshot(store: &LiveOcsfStore) -> Result<HashMap<[u8; 16], usize>, String> {
    let snap = store.snapshot();
    let mut ids: HashMap<[u8; 16], usize> = HashMap::new();
    for seg in snap.open_segments().map_err(|e| e.to_string())? {
        for r in read_all_records_from_segment(&seg).map_err(|e| e.to_string())? {
            *ids.entry(r.id).or_insert(0) += 1;
        }
    }
    Ok(ids)
}

fn cfg(dir: &Path) -> LiveIngestConfig {
    let mut cfg = LiveIngestConfig::new(dir);
    cfg.flush_rows = 200;
    cfg.flush_secs = 1;
    cfg.wal_enabled = true;
    cfg.compact_threshold = 3;
    cfg.l2_compact_threshold = 3;
    cfg.gc_grace_secs = GC_GRACE_SECS;
    cfg.retention_days = 0;
    cfg.disk_pressure.high_water_pct = 0;
    cfg.disk_pressure.emergency_pause_pct = 0;
    cfg
}

#[test]
fn fable1_two_search_readers_never_see_corrupt_or_duplicate_rows_and_converge() {
    let fds_before = open_fds();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let total: u64 = 6_000;

    let registry = Arc::new(ParserRegistry::new());
    registry
        .hot_swap_parser_for_tenant(TENANT, SRC, VRL, "1.9.0", &[], None)
        .unwrap();
    let (sink, handle) = LiveIngestPipeline::start_fallible_with_registry(
        cfg(&dir),
        None,
        EnrichmentGrant::disabled(),
        Some(Arc::clone(&registry)),
    )
    .unwrap();
    let coord = Arc::clone(handle.manifest_coordinator());
    let rh = handle.reparse_handle();
    let stop = Arc::new(AtomicBool::new(false));
    let acked = Arc::new(AtomicU64::new(0));
    let base_ts = chrono::Utc::now().timestamp_millis() - 60_000;
    let mut threads = Vec::new();

    // Writer side: ingest, flush hammer, reparse, GDPR redaction rewrites.
    let t_ingest = {
        let sink = Arc::clone(&sink);
        let acked = Arc::clone(&acked);
        std::thread::spawn(move || {
            let mut n = 0u64;
            while n < total {
                let batch: Vec<OcsfRecord> =
                    (n..(n + 50).min(total)).map(|i| mk_rec(base_ts + i as i64, i)).collect();
                let len = batch.len() as u64;
                if sink(batch).is_ok() {
                    // Publish the ack before advancing, so a reader never sees more rows than
                    // `acked` says were written.
                    acked.fetch_add(len, Ordering::SeqCst);
                    n += len;
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                }
                std::thread::sleep(Duration::from_millis(3));
            }
        })
    };
    {
        let rh = rh.clone();
        let stop = Arc::clone(&stop);
        threads.push(std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let _ = rh.flush_now();
                std::thread::sleep(Duration::from_millis(40));
            }
        }));
    }
    {
        let rh = rh.clone();
        let reg = Arc::clone(&registry);
        let stop = Arc::clone(&stop);
        threads.push(std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let opts = ReparseOptions {
                    tenant_id: Some(TENANT.to_string()),
                    newest_first: true,
                    gc_grace_secs: GC_GRACE_SECS,
                    ..ReparseOptions::default()
                };
                let _ = rh.reparse_in_place_with_registry(&reg, &opts);
                std::thread::sleep(Duration::from_millis(30));
            }
        }));
    }
    {
        let coord = Arc::clone(&coord);
        let stop = Arc::clone(&stop);
        threads.push(std::thread::spawn(move || {
            let rules = vec![GdprErasureRule {
                rule_id: String::new(),
                subject_lengths: Vec::new(),
                tenant_id: TENANT.to_string(),
                subject_values: vec!["u7".into(), "u1777".into(), "u4321".into()],
                subject_hashes: vec![],
                created_at_ms: 0,
                mode: GdprErasureMode::RedactFields,
                subject_hash_alg: None,
            }];
            while !stop.load(Ordering::SeqCst) {
                let _ = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, GC_GRACE_SECS);
                std::thread::sleep(Duration::from_millis(60));
            }
        }));
    }

    // Two independent search readers.
    let expected: BTreeSet<[u8; 16]> =
        (0..total).map(|i| mint_uuidv8(base_ts + i as i64, 0, 1, i)).collect();
    let expected = Arc::new(expected);
    let reader_errors = Arc::new(AtomicU64::new(0));
    let mut readers = Vec::new();
    for r in 0..2 {
        let dir = dir.clone();
        let stop = Arc::clone(&stop);
        let acked = Arc::clone(&acked);
        let expected = Arc::clone(&expected);
        let errors = Arc::clone(&reader_errors);
        readers.push(std::thread::spawn(move || {
            // The first flush creates the manifest.
            let deadline = Instant::now() + Duration::from_secs(20);
            let store = loop {
                match LiveOcsfStore::open(&dir) {
                    Ok(s) => break s,
                    Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
                    Err(e) => panic!("reader {r}: store never opened: {e}"),
                }
            };
            let mut scans = 0u64;
            let mut swaps = 0u64;
            let mut max_open = 0usize;
            while !stop.load(Ordering::SeqCst) {
                let acked_before = acked.load(Ordering::SeqCst) as usize;
                match store.refresh_if_changed() {
                    Ok(true) => swaps += 1,
                    Ok(false) => {}
                    Err(e) => {
                        errors.fetch_add(1, Ordering::SeqCst);
                        eprintln!("reader {r}: refresh error: {e}");
                    }
                }
                match read_snapshot(&store) {
                    Ok(ids) => {
                        scans += 1;
                        let dups = ids.values().filter(|c| **c > 1).count();
                        assert_eq!(dups, 0, "reader {r}: snapshot serves {dups} duplicated ids");
                        assert!(
                            ids.keys().all(|id| expected.contains(id)),
                            "reader {r}: snapshot serves an id that was never written"
                        );
                        // Rows a snapshot can hold: acked before the read plus one in-flight batch.
                        let acked_after = acked.load(Ordering::SeqCst) as usize;
                        assert!(
                            ids.len() <= acked_after.max(acked_before) + 50,
                            "reader {r}: {} rows but only {acked_after} acked",
                            ids.len()
                        );
                    }
                    Err(e) => {
                        errors.fetch_add(1, Ordering::SeqCst);
                        eprintln!("reader {r}: read error: {e}");
                    }
                }
                max_open = max_open.max(store.open_reader_count());
                std::thread::sleep(Duration::from_millis(15));
            }
            (store, scans, swaps, max_open)
        }));
    }

    t_ingest.join().unwrap();
    std::thread::sleep(Duration::from_secs(2));
    stop.store(true, Ordering::SeqCst);
    for t in threads {
        t.join().unwrap();
    }
    let mut stores = Vec::new();
    for (i, r) in readers.into_iter().enumerate() {
        let (store, scans, swaps, max_open) = r.join().expect("reader thread panicked");
        eprintln!("reader {i}: scans={scans} snapshot_swaps={swaps} max_open_readers={max_open}");
        assert!(scans > 10 && swaps > 3, "reader {i} did not follow the store (scans={scans}, swaps={swaps})");
        stores.push(store);
    }
    assert_eq!(reader_errors.load(Ordering::SeqCst), 0, "readers hit transient read errors");

    // Quiesce: everything flushed and reparsed, background compaction settled.
    rh.flush_now().unwrap();
    let opts = ReparseOptions {
        tenant_id: Some(TENANT.to_string()),
        gc_grace_secs: GC_GRACE_SECS,
        ..ReparseOptions::default()
    };
    rh.reparse_in_place_with_registry(&registry, &opts).unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    let writer_gen = coord.snapshot().generation;

    // Convergence: both readers serve exactly the writer's final state, all rows, once each.
    for (i, store) in stores.iter().enumerate() {
        store.refresh_if_changed().unwrap();
        let ids = read_snapshot(store).unwrap();
        let got: BTreeSet<[u8; 16]> = ids.keys().copied().collect();
        assert_eq!(ids.values().filter(|c| **c > 1).count(), 0, "reader {i}: duplicates after quiesce");
        assert_eq!(got.len(), expected.len(), "reader {i}: {} of {} rows", got.len(), expected.len());
        assert_eq!(&got, expected.as_ref(), "reader {i}: row set differs from what was written");
        assert!(store.snapshot().generation >= writer_gen.saturating_sub(1));
    }
    let class0_left: usize = stores[0]
        .snapshot()
        .open_segments()
        .unwrap()
        .iter()
        .map(|s| read_all_records_from_segment(s).unwrap().iter().filter(|r| r.class_uid == 0).count())
        .sum();
    assert_eq!(class0_left, 0, "quiesced reparse left class 0 rows visible to readers");

    drop(stores);
    drop(sink);
    handle.shutdown().unwrap();
    drop(tmp);
    // Give background threads a moment to drop their handles, then compare FDs.
    std::thread::sleep(Duration::from_millis(300));
    let fds_after = open_fds();
    eprintln!("fds before={fds_before} after={fds_after}");
    assert!(fds_after <= fds_before + 4, "file descriptors leaked: before={fds_before} after={fds_after}");
}
