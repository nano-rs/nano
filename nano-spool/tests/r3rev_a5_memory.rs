// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 adversarial review, lane a5: memory ceilings.
//! Run one test at a time (`--test-threads=1`) under memcap-run; each prints RSS numbers.

use nano_spool::query::gear2_duckdb::{DuckDbConfig, DuckDbExecutor};
use nano_spool::storage::live_store::{
    write_segment_atomic_with_sidecar, LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry,
    TIER_L0,
};
use nano_spool::storage::WriterConfig;
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::time::Instant;

fn rss_mb() -> u64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().unwrap_or(0) / 1024
}

/// The byte budget check is `bytes > cap && !rbs.is_empty()`: the FIRST Arrow batch is always
/// kept whatever its size. A batch of wide rows passes the budget many times over.
#[test]
fn r3_bug_first_arrow_batch_ignores_result_byte_budget() {
    let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
    let cap = 16 * 1024 * 1024;
    exec.set_result_byte_cap(cap);
    let base = rss_mb();
    let sql = "SELECT i, repeat('x', 100000) AS pad FROM range(4096) t(i)";
    let batches = exec.query_arrow_batches_limited(sql, 1_000_000).unwrap();
    let capped = exec.take_result_bytes_capped();
    let bytes: usize = batches.iter().map(|b| b.get_array_memory_size()).sum();
    let rows: usize = batches.iter().map(|b| b.num_rows()).sum();
    let first_rows = batches.first().map(|b| b.num_rows()).unwrap_or(0);
    let peak = rss_mb();
    println!(
        "[first-batch] cap_MB={} batches={} first_batch_rows={first_rows} rows={rows} returned_MB={} over_cap={:.1}x capped_flag={capped} rss_base_MB={base} rss_after_MB={peak}",
        cap >> 20,
        batches.len(),
        bytes >> 20,
        bytes as f64 / cap as f64
    );
    assert!(
        bytes <= cap * 2,
        "returned {} MB of Arrow batches against a {} MB budget",
        bytes >> 20,
        cap >> 20
    );
}

fn rec(event_time_ms: i64, seed: u64, cols: usize) -> OcsfRecord {
    let mut unmapped = serde_json::Map::new();
    for k in 0..cols {
        unmapped.insert(format!("f{k}"), json!(format!("v{seed}-{k}")));
    }
    let payload = json!({
        "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": event_time_ms,
        "device": { "hostname": format!("h{}", seed % 40) },
        "process": { "name": "p", "cmd_line": format!("--seed={seed}") },
        "metadata": { "version": "1.10.0", "log_source": "r3a5" },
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
        source_type: "r3a5".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

/// snapshot_readers holds a strong reader (header, footer, filters) for every healthy segment
/// (A-1). Measure resident memory per open segment.
#[test]
fn r3_ok_snapshot_readers_rss_per_segment() {
    let n_segs: usize = std::env::var("R3_SEGS").ok().and_then(|v| v.parse().ok()).unwrap_or(2_000);
    let cols: usize = std::env::var("R3_COLS").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let coord = ManifestCoordinator::open(dir).unwrap();
    let now = 1_795_950_000_000i64;
    let t = Instant::now();
    for s in 0..n_segs {
        let recs: Vec<OcsfRecord> = (0..20u64).map(|r| rec(now - s as i64 * 10 - r as i64, s as u64 * 100 + r, cols)).collect();
        let seg_id = format!("s_{s:05}");
        let file_name = format!("{seg_id}.seg");
        let (meta, _) = write_segment_atomic_with_sidecar(
            dir.join(&file_name),
            recs,
            WriterConfig { segment_id: seg_id.clone(), tenant_id: format!("tenant-{}", s % 3), ..WriterConfig::default() },
        )
        .unwrap();
        coord.commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, TIER_L0), None).unwrap();
    }
    let _ = coord.checkpoint();
    drop(coord);
    let write_s = t.elapsed().as_secs_f64();
    let base = rss_mb();
    let t = Instant::now();
    let store = LiveOcsfStore::open(dir).unwrap();
    let open_ms = t.elapsed().as_millis();
    let snap = store.snapshot();
    let after = rss_mb();
    let per_seg_kb = (after.saturating_sub(base) as f64 * 1024.0) / n_segs as f64;
    println!(
        "[snapshot-readers] segments={n_segs} cols_per_seg~{} snapshot_segments={} rss_before_open_MB={base} rss_after_open_MB={after} per_segment_KB={per_seg_kb:.1} open_ms={open_ms} write_s={write_s:.0} projected_100k_segments_GB={:.1}",
        cols + 8,
        snap.segments.len(),
        per_seg_kb * 100_000.0 / (1024.0 * 1024.0)
    );
    assert_eq!(snap.segments.len(), n_segs);
}
