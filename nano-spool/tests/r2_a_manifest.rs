// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 lane A: manifest / reader-cache scale cliffs.
//!
//! Run (release, one N per process so RSS is clean):
//!   R2A_SEGS=50000 cargo test --release -p nano-spool --test r2_a_manifest r2_a_manifest_scale -- --nocapture
//!
//! `r2_bug_*` tests assert the CORRECT behavior and are expected to fail at HEAD 4477b4c800.

use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::{
    write_segment_atomic_with_sidecar, LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry,
    SegmentManifest, MANIFEST_DELTAS_FILE_NAME, MANIFEST_FILE_NAME, TIER_L0, TIER_L2,
};
use nano_spool::storage::object_store::ColdTierConfig;
use nano_spool::storage::WriterConfig;
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope, SegmentMeta};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

const MS_PER_DAY: i64 = 86_400_000;
const BASE_MS: i64 = 1_795_960_000_000;
const CLASSES: [u32; 8] = [1007, 3002, 4001, 4002, 4003, 6003, 2004, 1001];

fn rss_mib() -> f64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<f64>()
        .unwrap_or(0.0)
        / 1024.0
}

fn fd_count() -> usize {
    fs::read_dir("/dev/fd").map(|d| d.count()).unwrap_or(0)
}

fn make_record(ts: i64, class_uid: u32, seed: u64) -> OcsfRecord {
    let payload = json!({
        "class_uid": class_uid,
        "category_uid": 1,
        "activity_id": 1,
        "time": ts,
        "device": { "hostname": format!("host-{}", seed % 97) },
        "user": { "name": format!("user_{}", seed % 31) },
        "src_endpoint": { "ip": format!("10.0.{}.{}", seed % 250, (seed / 250) % 250) },
        "message": format!("r2 lane a synthetic row {seed}"),
        "metadata": { "version": "1.10.0", "log_source": "r2a" }
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(ts, class_uid, 1, seed),
        event_time_ms: ts,
        ingest_time_ms: ts + 5,
        class_uid,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "r2a".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

fn write_seg(dir: &Path, seg_id: &str, class_uid: u32, base_ts: i64, rows: u64, seed0: u64) -> SegmentMeta {
    let recs: Vec<OcsfRecord> = (0..rows)
        .map(|i| make_record(base_ts + i as i64, class_uid, seed0 + i))
        .collect();
    let (meta, _) = write_segment_atomic_with_sidecar(
        dir.join(format!("{seg_id}.seg")),
        recs,
        WriterConfig {
            segment_id: seg_id.to_string(),
            ..WriterConfig::default()
        },
    )
    .unwrap();
    meta
}

fn link_or_copy(src: &Path, dst: &Path) {
    if fs::hard_link(src, dst).is_err() {
        fs::copy(src, dst).expect("copy template segment");
    }
}

/// Realistic synthetic entry: 50 tenants x 8 classes x 365 day buckets.
fn synth_entry(template: &SegmentMeta, i: usize, n: usize, tier: &str) -> ManifestSegmentEntry {
    let class_uid = CLASSES[i % CLASSES.len()];
    let day = (i * 365 / n.max(1)) as i64;
    let min_t = BASE_MS + day * MS_PER_DAY + (i as i64 % 1000);
    let file_name = format!("{tier}_c{class_uid}_d{}_{}_{i:07}.seg", 20_786 + day, min_t);
    let mut e = ManifestSegmentEntry::from_meta(template, file_name.clone(), tier);
    e.segment_id = file_name.trim_end_matches(".seg").to_string();
    e.class_uid = class_uid;
    e.tenant_id = format!("tenant-{:03}", i % 50);
    e.row_count = 500_000;
    e.min_event_time_ms = min_t;
    e.max_event_time_ms = min_t + 3_600_000;
    e.raw_wire_bytes = 420_000_000;
    e.segment_file_bytes = 38_000_000;
    e.source_type_ids = vec![1, 7];
    e.source_type_names = BTreeMap::from([
        (1u16, "windows_event_ocsf".to_string()),
        (7u16, "paloalto_traffic_ocsf".to_string()),
    ]);
    e.parser_revisions = BTreeMap::from([
        (1u16, "v3:9f2c11ab".to_string()),
        (7u16, "builtin:77aa01cd".to_string()),
    ]);
    e
}

fn pct(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx]
}

#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_a_manifest_scale() {
    let ns: Vec<usize> = std::env::var("R2A_SEGS")
        .unwrap_or_else(|_| "1000".to_string())
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    for n in ns {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let rss0 = rss_mib();

        // One real template segment, hard-linked to n names so every manifest entry opens.
        let template_meta = write_seg(dir, "template", 1007, BASE_MS, 64, 1);
        let template_path = dir.join("template.seg");
        let t = Instant::now();
        let mut entries = Vec::with_capacity(n);
        for i in 0..n {
            let e = synth_entry(&template_meta, i, n, TIER_L2);
            link_or_copy(&template_path, &dir.join(&e.file_name));
            entries.push(e);
        }
        let link_s = t.elapsed().as_secs_f64();
        let extra: Vec<ManifestSegmentEntry> = (0..400)
            .map(|k| {
                let mut e = synth_entry(&template_meta, n + k, n + 400, TIER_L0);
                // Keep the freshly committed ones OLD so they do not displace the warm set.
                e.min_event_time_ms = BASE_MS - MS_PER_DAY + k as i64;
                e.max_event_time_ms = e.min_event_time_ms + 1000;
                link_or_copy(&template_path, &dir.join(&e.file_name));
                e
            })
            .collect();
        fs::remove_file(&template_path).unwrap();

        // Full checkpoint: bytes + time.
        let mut manifest = SegmentManifest::empty();
        manifest.segments = entries;
        manifest.generation = 1;
        let t = Instant::now();
        manifest.save_atomic(dir).unwrap();
        let save_ms = t.elapsed().as_secs_f64() * 1e3;
        let manifest_bytes = fs::metadata(dir.join(MANIFEST_FILE_NAME)).unwrap().len();
        let t = Instant::now();
        let ser = serde_json::to_vec(&manifest).unwrap();
        let ser_only_ms = t.elapsed().as_secs_f64() * 1e3;
        drop(ser);
        let t = Instant::now();
        let cloned = manifest.clone();
        let clone_ms = t.elapsed().as_secs_f64() * 1e3;
        drop(cloned);
        drop(manifest);

        let t = Instant::now();
        let loaded = SegmentManifest::load(dir).unwrap().unwrap();
        let load_ms = t.elapsed().as_secs_f64() * 1e3;
        assert_eq!(loaded.segments.len(), n);
        drop(loaded);

        let t = Instant::now();
        let coord = ManifestCoordinator::open(dir).unwrap();
        let coord_open_ms = t.elapsed().as_secs_f64() * 1e3;
        let rss_coord = rss_mib();

        let t = Instant::now();
        for _ in 0..5 {
            let s = coord.snapshot();
            assert!(s.segments.len() >= n);
        }
        let snapshot_ms = t.elapsed().as_secs_f64() * 1e3 / 5.0;
        // R2 A-2 fix: the flusher now counts its bucket in place instead of cloning.
        let t = Instant::now();
        for _ in 0..5 {
            let c = coord.with_manifest(|m| m.segments.iter().filter(|s| s.class_uid == 3002).count());
            std::hint::black_box(c);
        }
        let in_place_count_ms = t.elapsed().as_secs_f64() * 1e3 / 5.0;
        println!("R2A_MANIFEST n={n} flusher_check_clone_ms={snapshot_ms:.2} flusher_check_in_place_ms={in_place_count_ms:.3}");

        // 300 commits: 127/128 are delta append + fsync, 1/128 is a full rewrite + fsync.
        let mut delta_durs = Vec::new();
        let mut ckpt_durs = Vec::new();
        let t_all = Instant::now();
        for e in extra.iter().take(300).cloned() {
            let will_ckpt = coord.uncheckpointed_deltas() + 1 >= 128;
            let t = Instant::now();
            coord.commit_segment(e, None).unwrap();
            let d = t.elapsed();
            if will_ckpt {
                ckpt_durs.push(d);
            } else {
                delta_durs.push(d);
            }
        }
        let commits_total_ms = t_all.elapsed().as_secs_f64() * 1e3;
        delta_durs.sort();
        let deltas_bytes = fs::metadata(dir.join(MANIFEST_DELTAS_FILE_NAME))
            .map(|m| m.len())
            .unwrap_or(0);
        let t = Instant::now();
        coord.checkpoint().unwrap();
        let explicit_ckpt_ms = t.elapsed().as_secs_f64() * 1e3;

        // Read side: LiveOcsfStore open / refresh.
        let fd_before = fd_count();
        let t = Instant::now();
        let store = LiveOcsfStore::open(dir).unwrap();
        let store_open_ms = t.elapsed().as_secs_f64() * 1e3;
        let rss_store = rss_mib();
        let fd_after_open = fd_count();
        let snap_resident = store.snapshot().segments.len();
        let seg_count = store.segment_count();

        let t = Instant::now();
        for _ in 0..200 {
            assert!(!store.refresh_if_changed().unwrap());
        }
        let noop_refresh_us = t.elapsed().as_secs_f64() * 1e6 / 200.0;

        let mut refresh_durs = Vec::new();
        for e in extra.iter().skip(300).take(5).cloned() {
            coord.commit_segment(e, None).unwrap();
            let t = Instant::now();
            assert!(store.refresh_if_changed().unwrap());
            refresh_durs.push(t.elapsed());
        }
        refresh_durs.sort();

        // Touch every segment through the bounded lazy reader path (twice: cold, then "warm").
        let mut pass_ms = Vec::new();
        let mut visited_total = 0usize;
        for _ in 0..2 {
            let t = Instant::now();
            let visited = store
                .for_each_matching_reader((None, None), None, &RbacScope::default(), |_e, r| {
                    std::hint::black_box(r.meta().row_count);
                    Ok(())
                })
                .unwrap();
            pass_ms.push(t.elapsed().as_secs_f64() * 1e3);
            visited_total = visited;
        }
        let rss_touch = rss_mib();
        let fd_after_touch = fd_count();

        println!(
            "R2A_MANIFEST n={n} link_s={link_s:.1} manifest_bytes={manifest_bytes} bytes_per_entry={:.0} \
             save_atomic_ms={save_ms:.1} serialize_only_ms={ser_only_ms:.1} clone_ms={clone_ms:.2} load_ms={load_ms:.1} \
             coord_open_ms={coord_open_ms:.1} coord_snapshot_clone_ms={snapshot_ms:.2} \
             delta_commit_p50_us={} delta_commit_p99_us={} delta_commit_max_us={} n_delta={} \
             ckpt_commit_ms={:?} explicit_ckpt_ms={explicit_ckpt_ms:.1} commits300_total_ms={commits_total_ms:.0} deltas_bytes_at_end={deltas_bytes} \
             store_open_ms={store_open_ms:.1} snapshot_resident_readers={snap_resident} segment_count={seg_count} \
             noop_refresh_us={noop_refresh_us:.1} changed_refresh_p50_ms={:.2} changed_refresh_max_ms={:.2} \
             touch_all_pass1_ms={:.0} touch_all_pass2_ms={:.0} visited={visited_total} per_reader_open_us={:.0} \
             cached_readers={} cache_cap={} cache_evictions={} cache_hits={} cache_misses={} open_fds_pool={} fd_pool_cap={} fd_evictions={} \
             proc_fds_before={fd_before} proc_fds_after_open={fd_after_open} proc_fds_after_touch={fd_after_touch} \
             rss_start_mib={rss0:.0} rss_coord_mib={rss_coord:.0} rss_store_mib={rss_store:.0} rss_after_touch_mib={rss_touch:.0}",
            manifest_bytes as f64 / n as f64,
            pct(&delta_durs, 0.5).as_micros(),
            pct(&delta_durs, 0.99).as_micros(),
            delta_durs.last().copied().unwrap_or_default().as_micros(),
            delta_durs.len(),
            ckpt_durs.iter().map(|d| (d.as_secs_f64() * 1e3).round()).collect::<Vec<_>>(),
            pct(&refresh_durs, 0.5).as_secs_f64() * 1e3,
            refresh_durs.last().copied().unwrap_or_default().as_secs_f64() * 1e3,
            pass_ms[0],
            pass_ms[1],
            pass_ms[1] * 1e3 / visited_total.max(1) as f64,
            store.cached_segment_reader_count(),
            store.max_cached_segment_readers(),
            store.cached_segment_reader_evictions(),
            store.cached_segment_reader_hits(),
            store.cached_segment_reader_misses(),
            store.open_reader_count(),
            store.max_open_readers(),
            store.reader_cache_evictions(),
        );
        drop(store);
        drop(coord);
    }
}

/// Single-VM search builds its segment list from `LiveStoreSnapshot::segments`
/// (`nanosiem-search/src/nano_ocsf/backend.rs:2548`). `refresh_if_changed` only puts the
/// `max_cached_segment_readers` (default 2,048) most recent segments in that Vec. Nothing in the
/// tree calls the lazy path (`get_or_open_reader` / `for_each_matching_reader`). So once a store has
/// more hot segments than the cache cap, older segments are silently invisible to queries.
#[test]
fn r2_bug_snapshot_hides_segments_beyond_reader_cache_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let coord = ManifestCoordinator::open(dir).unwrap();
    for i in 0..12u64 {
        let seg_id = format!("seg_{i:02}");
        let meta = write_seg(dir, &seg_id, 1007, BASE_MS + (i as i64) * MS_PER_DAY, 10, i * 100);
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, format!("{seg_id}.seg"), TIER_L0),
                None,
            )
            .unwrap();
    }
    // Same shape as production with 2,049+ segments and the default cap of 2,048.
    let store =
        LiveOcsfStore::open_with_cache_caps(dir, ColdTierConfig::disabled(), 512, 4).unwrap();
    let snap = store.snapshot();
    let visible_rows: u64 = snap.segments.iter().map(|s| s.meta().row_count).sum();
    let engine = QueryEngine::new(DuckDbConfig::default());
    let (res, _stats) = engine
        .execute_npl("class_uid=1007 | stats count", &snap.open_segments().unwrap(), &RbacScope::default())
        .unwrap();
    let counted = res.rows.first().and_then(|r| r.get("count")).and_then(|v| v.as_u64());
    println!(
        "R2A_BUG_HIDDEN segment_count={} snapshot.total_rows={} snapshot.segments.len()={} rows_visible_to_query={} npl_stats_count={:?} warnings=none",
        store.segment_count(),
        snap.total_rows,
        snap.segments.len(),
        visible_rows,
        counted
    );
    assert_eq!(store.segment_count(), 12);
    assert_eq!(snap.total_rows, 120, "stats advertise all rows");
    assert_eq!(
        counted,
        Some(120),
        "a query over the snapshot the search service uses must see all 120 committed rows"
    );
}
