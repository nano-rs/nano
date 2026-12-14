// SPDX-License-Identifier: AGPL-3.0-or-later

//! Wave 6C, pull-in 1 (A-1): snapshots hold segment metadata, readers open lazily through the
//! bounded reader cache.
//!
//! Run one test at a time under memcap-run in release; the scale test prints RSS, reader counts
//! and query latency:
//!   W6C_SEGS=5000 <test-exe> w6c_a1_lazy_readers_bounded_and_every_row_visible --nocapture --test-threads=1

use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::{
    compact_l0_segments_with_options, live_gc_grace_floor, open_matching_live_segments,
    write_segment_atomic_with_sidecar, CompactionOptions, LiveOcsfStore, ManifestCoordinator,
    ManifestSegmentEntry, MIN_LIVE_GC_GRACE_SECS, TIER_L0,
};
use nano_spool::storage::object_store::ColdTierConfig;
use nano_spool::storage::WriterConfig;
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use serde_json::json;
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const ROWS_PER_SEG: u64 = 20;

fn rss_mb() -> u64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().unwrap_or(0) / 1024
}

/// Same row shape as `r3rev_a5_memory::r3_ok_snapshot_readers_rss_per_segment`.
fn rec(event_time_ms: i64, seed: u64, cols: usize) -> OcsfRecord {
    let mut unmapped = serde_json::Map::new();
    for k in 0..cols {
        unmapped.insert(format!("f{k}"), json!(format!("v{seed}-{k}")));
    }
    let payload = json!({
        "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": event_time_ms,
        "device": { "hostname": format!("h{}", seed % 40) },
        "process": { "name": "p", "cmd_line": format!("--seed={seed}") },
        "metadata": { "version": "1.10.0", "log_source": "w6c" },
        "unmapped": unmapped,
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(event_time_ms, 1007, 1, seed),
        event_time_ms,
        ingest_time_ms: event_time_ms + 5,
        class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "w6c".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

fn write_segments(dir: &Path, coord: &ManifestCoordinator, n_segs: usize, cols: usize, now: i64) {
    for s in 0..n_segs {
        let recs: Vec<OcsfRecord> = (0..ROWS_PER_SEG)
            .map(|r| rec(now - s as i64 * 10 - r as i64, s as u64 * 100 + r, cols))
            .collect();
        let seg_id = format!("s_{s:05}");
        let file_name = format!("{seg_id}.seg");
        let (meta, _) = write_segment_atomic_with_sidecar(
            dir.join(&file_name),
            recs,
            WriterConfig {
                segment_id: seg_id.clone(),
                tenant_id: format!("tenant-{}", s % 3),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, TIER_L0), None)
            .unwrap();
    }
}

/// Count the distinct `--seed=` values a row query returned.
fn distinct_seeds(rows: &[std::collections::BTreeMap<String, serde_json::Value>]) -> usize {
    rows.iter()
        .filter_map(|r| r.get("process.cmd_line").and_then(|v| v.as_str()).map(str::to_string))
        .collect::<HashSet<String>>()
        .len()
}

/// More hot segments than the reader cache holds: every segment's rows are returned by one query,
/// the cached reader count never passes the cache cap (sampled while the query runs), and the
/// resident memory per segment is far below the old model (one held reader per segment).
#[test]
fn w6c_a1_lazy_readers_bounded_and_every_row_visible() {
    let n_segs: usize = std::env::var("W6C_SEGS").ok().and_then(|v| v.parse().ok()).unwrap_or(5_000);
    let cols: usize = std::env::var("W6C_COLS").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    let cap: usize = std::env::var("W6C_CACHE_CAP").ok().and_then(|v| v.parse().ok()).unwrap_or(2_048);
    if n_segs <= cap {
        println!("[w6c-a1] note: {n_segs} segments fit in the cache cap {cap} (latency comparison run)");
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let coord = ManifestCoordinator::open(dir).unwrap();
    let now = 1_795_950_000_000i64;
    let t = Instant::now();
    write_segments(dir, &coord, n_segs, cols, now);
    let _ = coord.checkpoint();
    drop(coord);
    let write_s = t.elapsed().as_secs_f64();

    // 1. Open: metadata handles for every segment, readers only in the bounded cache.
    let base = rss_mb();
    let t = Instant::now();
    let store = LiveOcsfStore::open_with_cache_caps(dir, ColdTierConfig::disabled(), 512, cap).unwrap();
    let open_ms = t.elapsed().as_millis();
    let snap = store.snapshot();
    let rss_lazy = rss_mb();
    assert_eq!(snap.segments.len(), n_segs, "A-1: every segment is in the snapshot");
    assert_eq!(snap.total_rows, n_segs as u64 * ROWS_PER_SEG);
    assert!(snap.segments.iter().all(|s| !s.is_resident()), "local handles hold no reader");
    let cached_after_open = store.cached_segment_reader_count();
    assert!(cached_after_open <= cap, "cached readers {cached_after_open} > cap {cap}");
    let per_seg_lazy_kb = (rss_lazy.saturating_sub(base) as f64 * 1024.0) / n_segs as f64;

    // 2. The old model for comparison: one held reader per segment (what snapshot_readers did).
    let held = snap.open_segments().unwrap();
    let rss_held = rss_mb();
    let per_seg_held_kb = (rss_held.saturating_sub(base) as f64 * 1024.0) / n_segs as f64;
    let engine = QueryEngine::new(DuckDbConfig::default());
    let rbac = RbacScope::default();
    let q = "class_uid=1007 | table process.cmd_line";
    let mut held_ms = Vec::new();
    for _ in 0..3 {
        let t = Instant::now();
        let (res, _) = engine.execute_npl(q, &held, &rbac).unwrap();
        held_ms.push(t.elapsed().as_secs_f64() * 1e3);
        assert_eq!(distinct_seeds(&res.rows), n_segs * ROWS_PER_SEG as usize);
    }
    drop(held);

    // 3. The lazy model, the way search runs a query: prune on metadata, open survivors through
    // the cache, run, drop. Sample the cache size while the query runs.
    let stop = Arc::new(AtomicBool::new(false));
    let max_cached = Arc::new(AtomicUsize::new(0));
    let peak_rss = Arc::new(AtomicU64::new(0));
    let store = Arc::new(store);
    let sampler = {
        let (stop, max_cached, peak_rss, store) =
            (Arc::clone(&stop), Arc::clone(&max_cached), Arc::clone(&peak_rss), Arc::clone(&store));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                max_cached.fetch_max(store.cached_segment_reader_count(), Ordering::Relaxed);
                peak_rss.fetch_max(rss_mb(), Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };
    let mut lazy_ms = Vec::new();
    let mut lazy_open_ms = Vec::new();
    let misses_before = store.cached_segment_reader_misses();
    for _ in 0..3 {
        let t = Instant::now();
        let snap = store.snapshot();
        let opened = open_matching_live_segments(&snap.segments, |m| m.class_uid == 1007);
        lazy_open_ms.push(t.elapsed().as_secs_f64() * 1e3);
        assert_eq!(opened.failed, 0);
        assert_eq!(opened.readers.len(), n_segs);
        let (res, _) = engine.execute_npl(q, &opened.readers, &rbac).unwrap();
        lazy_ms.push(t.elapsed().as_secs_f64() * 1e3);
        assert_eq!(
            distinct_seeds(&res.rows),
            n_segs * ROWS_PER_SEG as usize,
            "every segment's rows are returned"
        );
    }
    let misses_per_query = (store.cached_segment_reader_misses() - misses_before) / 3;
    stop.store(true, Ordering::Relaxed);
    sampler.join().unwrap();
    let rss_after_queries = rss_mb();
    let max_cached = max_cached.load(Ordering::Relaxed);

    println!(
        "[w6c-a1] segments={n_segs} cache_cap={cap} cols~{} write_s={write_s:.0} open_ms={open_ms} \
         rss_base_MB={base} rss_lazy_MB={rss_lazy} rss_held_MB={rss_held} \
         per_segment_lazy_KB={per_seg_lazy_kb:.1} per_segment_held_KB={per_seg_held_kb:.1} \
         cached_after_open={cached_after_open} max_cached_during_queries={max_cached} \
         distinct_schemas={} query_held_ms={:?} query_lazy_ms={:?} lazy_open_ms={:?} \
         cache_misses_per_query={misses_per_query} peak_rss_during_queries_MB={} rss_after_queries_MB={rss_after_queries}",
        cols + 8,
        store.distinct_segment_schemas(),
        held_ms.iter().map(|v| v.round()).collect::<Vec<_>>(),
        lazy_ms.iter().map(|v| v.round()).collect::<Vec<_>>(),
        lazy_open_ms.iter().map(|v| v.round()).collect::<Vec<_>>(),
        peak_rss.load(Ordering::Relaxed),
    );
    assert!(max_cached <= cap, "cached readers reached {max_cached} > cap {cap} during queries");
    assert!(store.cached_segment_reader_count() <= cap);
    if n_segs > cap {
        assert!(
            per_seg_lazy_kb < per_seg_held_kb,
            "lazy handles ({per_seg_lazy_kb:.1} KB/seg) must cost less than held readers ({per_seg_held_kb:.1} KB/seg)"
        );
        assert_eq!(
            misses_per_query,
            (n_segs - cap) as u64,
            "a scan wider than the cache misses only on the segments the cache cannot hold"
        );
    }
}

/// A segment file removed under an old snapshot is reported as a failed open, never skipped
/// silently; the handle still answers metadata.
#[test]
fn w6c_a1_lazy_open_of_removed_file_is_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let coord = ManifestCoordinator::open(dir).unwrap();
    write_segments(dir, &coord, 3, 4, 1_795_950_000_000);
    let store = LiveOcsfStore::open_with_cache_caps(dir, ColdTierConfig::disabled(), 8, 1).unwrap();
    let snap = store.snapshot();
    assert_eq!(snap.segments.len(), 3);
    // Cap 1: at most one reader is cached, the rest reopen on demand.
    assert!(store.cached_segment_reader_count() <= 1);
    let victim = snap.segments.iter().find(|s| s.meta().segment_id == "s_00000").unwrap();
    std::fs::remove_file(dir.join(victim.file_name())).unwrap();
    store.evict_reader_fd(&dir.join(victim.file_name()));
    // Evict it from the reader cache by opening the others (cap 1).
    for s in snap.segments.iter().filter(|s| s.meta().segment_id != "s_00000") {
        s.open().unwrap();
    }
    let before = store.lazy_segment_open_failures();
    let opened = open_matching_live_segments(&snap.segments, |_| true);
    assert_eq!(opened.readers.len(), 2);
    assert_eq!(opened.failed, 1, "the removed segment is counted, not dropped silently");
    assert_eq!(opened.failed_segment_ids, vec!["s_00000".to_string()]);
    assert_eq!(store.lazy_segment_open_failures(), before + 1);
    assert_eq!(victim.meta().row_count, ROWS_PER_SEG, "metadata needs no open");
}

/// B11 with lazy readers: a snapshot taken before a compaction still opens the compaction inputs
/// while they sit in the GC grace period, and the live grace floor is enforced.
#[test]
fn w6c_b11_old_snapshot_opens_compaction_inputs_within_grace() {
    assert_eq!(live_gc_grace_floor(0, "test"), MIN_LIVE_GC_GRACE_SECS);
    assert_eq!(live_gc_grace_floor(5, "test"), MIN_LIVE_GC_GRACE_SECS);
    assert_eq!(live_gc_grace_floor(600, "test"), 600);

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let coord = ManifestCoordinator::open(dir).unwrap();
    write_segments(dir, &coord, 4, 4, 1_795_950_000_000);
    let store = LiveOcsfStore::open_with_cache_caps(dir, ColdTierConfig::disabled(), 8, 1).unwrap();
    let old_snap = store.snapshot();
    assert_eq!(old_snap.segments.len(), 4);

    let rep = compact_l0_segments_with_options(
        &coord,
        2,
        &CompactionOptions { gc_grace_secs: live_gc_grace_floor(0, "test"), ..CompactionOptions::default() },
    )
    .unwrap();
    assert!(rep.groups_compacted >= 1, "compaction ran: {rep:?}");
    assert!(store.refresh_if_changed().unwrap());
    let new_snap = store.snapshot();
    assert!(new_snap.segments.len() < 4, "compaction replaced inputs");

    // A query still holding the old snapshot opens every input (they are in the grace period).
    let opened = open_matching_live_segments(&old_snap.segments, |_| true);
    assert_eq!(opened.failed, 0, "inputs stay readable through the grace period");
    let rows: u64 = opened.readers.iter().map(|r| r.meta().row_count).sum();
    assert_eq!(rows, 4 * ROWS_PER_SEG);
    let new_rows: u64 = new_snap.segments.iter().map(|s| s.meta().row_count).sum();
    assert_eq!(new_rows, 4 * ROWS_PER_SEG);
}
