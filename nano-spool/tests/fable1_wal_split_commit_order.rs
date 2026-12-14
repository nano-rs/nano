// SPDX-License-Identifier: AGPL-3.0-or-later

//! FABLE wave 1, scenario B regression: a WAL batch whose rows for one bucket are split across
//! two segments, where the REMAINDER segment's manifest commit lands before the PREFIX
//! segment's (the flush pool writes pieces in parallel), then the process dies.
//!
//! Before the fix the remainder committed the whole-bucket WAL token, so recovery skipped the
//! entire bucket of that batch and the prefix rows were silently lost (found by
//! `fable1_sigkill_crash_loop`). The crash image is built deterministically: segment A (prefix)
//! is committed alone, then segment B (remainder) commits, and the image drops A's manifest
//! entry and A's WAL tokens while keeping the WAL as it was before A was acked.

use nano_spool::ingest::EnrichmentGrant;
use nano_spool::storage::live_store::{
    read_all_records_from_segment, LiveIngestConfig, LiveIngestPipeline, SegmentManifest,
    WAL_DIR_NAME,
};
use nano_spool::storage::SegmentReader;
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

fn mk_rec(ts: i64, n: u64) -> OcsfRecord {
    let id = mint_uuidv8(ts, 3002, 1, n);
    OcsfRecord {
        id,
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 3002,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "fable1_split".to_string(),
        wire_bytes: 64,
        payload: json!({
            "class_uid": 3002, "category_uid": 3, "activity_id": 1, "time": ts,
            "user": { "name": format!("u{n}") },
            "metadata": { "version": "1.10.0", "uid": uuid::Uuid::from_bytes(id).to_string() }
        }),
        matched_rule_ids: Vec::new(),
    }
}

fn cfg_for(dir: &Path, flush_rows: usize) -> LiveIngestConfig {
    let mut cfg = LiveIngestConfig::new(dir);
    cfg.flush_rows = flush_rows;
    cfg.flush_secs = 3600;
    cfg.wal_enabled = true;
    cfg.compact_threshold = 0;
    cfg.l2_compact_threshold = 0;
    cfg.retention_days = 0;
    cfg.disk_pressure.high_water_pct = 0;
    cfg.disk_pressure.emergency_pause_pct = 0;
    cfg
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for ent in fs::read_dir(src).unwrap().filter_map(Result::ok) {
        let p = ent.path();
        let d = dst.join(ent.file_name());
        if p.is_dir() {
            copy_tree(&p, &d);
        } else if p.is_file() {
            let _ = fs::copy(&p, &d);
        }
    }
}

fn wait_segments(handle: &nano_spool::storage::live_store::LiveIngestHandle, n: usize) -> std::sync::Arc<SegmentManifest> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let snap = handle.manifest_coordinator().snapshot();
        if snap.segments.len() >= n {
            return snap;
        }
        assert!(Instant::now() < deadline, "{n} segments never committed");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn fable1_remainder_committed_before_prefix_loses_no_rows_after_crash() {
    let tmp = tempfile::tempdir().unwrap();
    let live = tmp.path().join("live");
    let at_a = tmp.path().join("at_a");
    let img = tmp.path().join("img");
    fs::create_dir_all(&live).unwrap();

    let (sink, handle) =
        LiveIngestPipeline::start_fallible(cfg_for(&live, 30), None, EnrichmentGrant::disabled())
            .unwrap();
    let ts = chrono::Utc::now().timestamp_millis() - 10_000;
    // Batch 1: 50 rows of one bucket. Segment A takes rows 0..30; 20 stay buffered.
    sink((0..50).map(|i| mk_rec(ts + i as i64, i)).collect()).unwrap();
    let s1 = wait_segments(&handle, 1);
    let seg_a = s1.segments[0].file_name.clone();
    let a_tokens = s1.committed_wal_batches.clone();
    copy_tree(&live, &at_a); // WAL as it is before the remainder is acked.

    // Batch 2: 10 rows fill the bucket to 30, so segment B = rows 30..50 of batch 1 + batch 2.
    sink((50..60).map(|i| mk_rec(ts + i as i64, i)).collect()).unwrap();
    let s2 = wait_segments(&handle, 2);
    copy_tree(&live, &img);
    drop(sink);
    handle.shutdown().unwrap();

    // Crash image: B committed, A not (its file is a stray), WAL from before any ack.
    let wal_img = img.join(WAL_DIR_NAME);
    let _ = fs::remove_dir_all(&wal_img);
    copy_tree(&at_a.join(WAL_DIR_NAME), &wal_img);
    let mut m = SegmentManifest::load(&img).unwrap().unwrap();
    assert_eq!(m.segments.len(), s2.segments.len());
    m.segments.retain(|e| e.file_name != seg_a);
    for (fseq, toks) in &a_tokens {
        if let Some(set) = m.committed_wal_batches.get_mut(fseq) {
            for t in toks {
                set.remove(t);
            }
        }
    }
    m.committed_wal_batches.retain(|_, set| !set.is_empty());
    m.save_atomic(&img).unwrap();

    // Boot on the image (WAL recovery runs), flush, count.
    let (sink, handle) =
        LiveIngestPipeline::start_fallible(cfg_for(&img, 65_536), None, EnrichmentGrant::disabled())
            .unwrap();
    println!("recovery: {:?}", handle.recovery_report());
    let _ = handle.flush_now();
    let snap = handle.manifest_coordinator().snapshot();
    let mut ids: HashMap<[u8; 16], usize> = HashMap::new();
    for e in &snap.segments {
        let rdr = SegmentReader::open_local(img.join(&e.file_name)).unwrap();
        for r in read_all_records_from_segment(&rdr).unwrap() {
            *ids.entry(r.id).or_insert(0) += 1;
        }
    }
    drop(sink);
    handle.shutdown().unwrap();
    let dups = ids.values().filter(|c| **c > 1).count();
    let missing: Vec<u64> = (0..60u64)
        .filter(|i| !ids.contains_key(&mk_rec(ts + *i as i64, *i).id))
        .collect();
    assert!(missing.is_empty(), "acked rows lost after crash recovery: {missing:?}");
    assert_eq!(dups, 0, "duplicated rows after crash recovery");
    assert_eq!(ids.len(), 60);
}

#[test]
fn fable1_committed_row_ranges_pair_markers_of_out_of_order_pieces() {
    use nano_spool::storage::live_store::{
        committed_wal_row_ranges, wal_bucket_partial_token, wal_bucket_range_begin_token,
        wal_bucket_range_end_token,
    };
    use std::collections::HashSet;
    let tok = 0xfab1e_u64;
    let piece = |a: u64, b: u64| [wal_bucket_range_begin_token(tok, a), wal_bucket_range_end_token(tok, b)];
    // Pieces [0,10) [10,20) [20,30): only the 2nd and 3rd committed.
    let set: HashSet<u64> = piece(10, 20).into_iter().chain(piece(20, 30)).collect();
    let r = committed_wal_row_ranges(|t| set.contains(&t), tok, 30);
    assert_eq!(r, vec![(10, 20), (20, 30)]);
    // Only the 1st and 3rd: the gap [10,20) must replay.
    let set: HashSet<u64> = piece(0, 10).into_iter().chain(piece(20, 30)).collect();
    assert_eq!(committed_wal_row_ranges(|t| set.contains(&t), tok, 30), vec![(0, 10), (20, 30)]);
    // Whole-bucket token and legacy cumulative partial token keep their meaning.
    let set: HashSet<u64> = [tok].into_iter().collect();
    assert_eq!(committed_wal_row_ranges(|t| set.contains(&t), tok, 30), vec![(0, 30)]);
    let set: HashSet<u64> = [wal_bucket_partial_token(tok, 12)].into_iter().collect();
    assert_eq!(committed_wal_row_ranges(|t| set.contains(&t), tok, 30), vec![(0, 12)]);
    assert!(committed_wal_row_ranges(|_| false, tok, 30).is_empty());
}
