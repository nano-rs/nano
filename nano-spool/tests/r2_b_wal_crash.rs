// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 lane B: WAL crash-consistency seams (A1.1, A1.2, A1.6).
//!
//! Tests named `r2_bug_*` assert the CORRECT behavior and are expected to fail at 4477b4c800.

use nano_spool::ingest::EnrichmentGrant;
use nano_spool::storage::live_store::{
    read_all_records_from_segment, recover_wal_dir, LiveIngestConfig, LiveIngestPipeline,
    ManifestCoordinator, WalWriter, WAL_DIR_NAME, WAL_FRAME_HEADER_LEN, WAL_QUARANTINE_DIR_NAME,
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
    let payload = json!({
        "class_uid": 3002, "category_uid": 3, "activity_id": 1, "time": ts,
        "user": { "name": format!("u{n}") },
        "raw_data": format!("r2b wal event {n}"),
        "metadata": { "version": "1.10.0", "uid": uuid::Uuid::from_bytes(id).to_string() }
    });
    OcsfRecord {
        id,
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 3002,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "r2b_wal".to_string(),
        wire_bytes: 64,
        payload,
        matched_rule_ids: Vec::new(),
    }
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

fn ls(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    fn walk(base: &Path, d: &Path, v: &mut Vec<String>) {
        for ent in fs::read_dir(d).unwrap().filter_map(Result::ok) {
            let p = ent.path();
            if p.is_dir() {
                walk(base, &p, v);
            } else {
                v.push(format!(
                    "{}({})",
                    p.strip_prefix(base).unwrap().display(),
                    p.metadata().map(|m| m.len()).unwrap_or(0)
                ));
            }
        }
    }
    walk(dir, dir, &mut v);
    v.sort();
    v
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

/// Boot a pipeline on `dir` (WAL recovery runs), flush, and return (rows, unique ids, dup ids).
fn boot_and_count(dir: &Path) -> (usize, usize, usize) {
    let (sink, handle) =
        LiveIngestPipeline::start_fallible(cfg_for(dir, 65_536), None, EnrichmentGrant::disabled())
            .unwrap();
    println!("  boot recovery report: {:?}", handle.recovery_report());
    let _ = handle.flush_now();
    let snap = handle.manifest_coordinator().snapshot();
    let mut ids: HashMap<[u8; 16], usize> = HashMap::new();
    let mut rows = 0usize;
    for e in &snap.segments {
        let rdr = SegmentReader::open_local(dir.join(&e.file_name)).unwrap();
        for r in read_all_records_from_segment(&rdr).unwrap() {
            rows += 1;
            *ids.entry(r.id).or_insert(0) += 1;
        }
    }
    drop(sink);
    handle.shutdown().unwrap();
    let dups = ids.values().filter(|c| **c > 1).count();
    (rows, ids.len(), dups)
}

/// A1.1: one acked WAL batch of 50 rows, `flush_rows = 30`. The flusher writes the first 30 rows
/// into segment 1 and keeps 20 buffered. Take a crash image at that instant (copy of the data
/// dir), boot from the image. Correct: exactly 50 rows.
#[test]
fn r2_bug_a1_1_split_batch_crash_image_has_no_duplicates() {
    let tmp = tempfile::tempdir().unwrap();
    let live = tmp.path().join("live");
    let img = tmp.path().join("crash_image");
    fs::create_dir_all(&live).unwrap();

    let (sink, handle) =
        LiveIngestPipeline::start_fallible(cfg_for(&live, 30), None, EnrichmentGrant::disabled())
            .unwrap();
    let ts = chrono::Utc::now().timestamp_millis() - 10_000;
    sink((0..50).map(|i| mk_rec(ts + i as i64, i)).collect()).unwrap();

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let snap = handle.manifest_coordinator().snapshot();
        if snap.segments.len() == 1 {
            println!(
                "live store: 1 segment committed with {} rows, committed_wal_batches={:?}",
                snap.segments[0].row_count, snap.committed_wal_batches
            );
            break;
        }
        assert!(Instant::now() < deadline, "segment 1 never committed");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Crash image: what a SIGKILL / power loss would leave on disk right now.
    copy_tree(&live, &img);
    println!("crash image files: {:?}", ls(&img));
    drop(sink);
    handle.shutdown().unwrap();

    let (rows, unique, dups) = boot_and_count(&img);
    println!("R2B split-batch crash image: rows={rows} unique={unique} dup_ids={dups} (expected rows=50 dup_ids=0)");
    assert_eq!(unique, 50, "acked rows lost");
    assert_eq!(dups, 0, "{dups} record ids are duplicated after crash recovery");
    assert_eq!(rows, 50);
}

/// A1.1: crash in the middle of WAL recovery on a node that has never written a manifest
/// (fresh node, crash loop or OOM during a large replay). Recovery had already written its
/// `walrec_*.seg` files but not yet saved the manifest or removed the WAL.
#[test]
fn r2_bug_a1_1_crash_during_first_wal_recovery_has_no_duplicates() {
    let tmp = tempfile::tempdir().unwrap();
    let live = tmp.path().join("live");
    let img1 = tmp.path().join("img1");
    let img2 = tmp.path().join("img2");
    fs::create_dir_all(&live).unwrap();

    let (sink, handle) = LiveIngestPipeline::start_fallible(
        cfg_for(&live, 65_536),
        None,
        EnrichmentGrant::disabled(),
    )
    .unwrap();
    let ts = chrono::Utc::now().timestamp_millis() - 10_000;
    for b in 0..4u64 {
        sink((b * 25..(b + 1) * 25).map(|i| mk_rec(ts + i as i64, i)).collect()).unwrap();
    }
    // Crash image 1: 100 acked rows, WAL only.
    copy_tree(&live, &img1);
    println!("img1 (first crash) files: {:?}", ls(&img1));
    drop(sink);
    handle.shutdown().unwrap();

    // Second boot runs recovery to completion on a scratch copy; take only the segment files it
    // wrote. Dropping them next to the untouched WAL equals "killed after the segment writes,
    // before manifest.save_atomic()" (live_store.rs:1669-1689 runs after all flush_chunk calls).
    copy_tree(&img1, &img2);
    let rep = recover_wal_dir(&img2).unwrap();
    println!("scratch recovery report: {rep:?}");
    let mut copied = 0;
    for ent in fs::read_dir(&img2).unwrap().filter_map(Result::ok) {
        let name = ent.file_name().to_string_lossy().into_owned();
        if name.ends_with(".seg") {
            fs::copy(ent.path(), img1.join(&name)).unwrap();
            copied += 1;
        }
    }
    println!("img1 after simulated mid-recovery crash ({copied} walrec segs added): {:?}", ls(&img1));

    let (rows, unique, dups) = boot_and_count(&img1);
    println!("R2B crash-during-recovery: rows={rows} unique={unique} dup_ids={dups} (expected rows=100 dup_ids=0)");
    assert_eq!(unique, 100, "acked rows lost");
    assert_eq!(dups, 0, "{dups} record ids are duplicated after a crash during WAL recovery");
    assert_eq!(rows, 100);
}

/// A1.2: bit rot inside the LAST complete frame of a WAL file. The frame is fully present by
/// length, its checksum fails, and no later magic exists. Correct: either the batch is recovered
/// or the file is kept (quarantined) and the corruption is counted.
#[test]
fn r2_bug_a1_2_bitrot_in_last_wal_frame_is_not_silently_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let ts = chrono::Utc::now().timestamp_millis() - 10_000;
    let wal_path;
    {
        let w = WalWriter::open(dir).unwrap();
        for b in 0..3u64 {
            let recs: Vec<OcsfRecord> =
                (b * 40..(b + 1) * 40).map(|i| mk_rec(ts + i as i64, i)).collect();
            w.append_batch(&recs).unwrap();
        }
        wal_path = w.current_wal_path();
    }
    let mut bytes = fs::read(&wal_path).unwrap();
    let len = bytes.len();
    // Find the last frame start and flip one payload byte well inside it.
    let magic = b"OCSFWAL1";
    let last = (0..len - 8).rev().find(|i| &bytes[*i..*i + 8] == magic).unwrap();
    let payload_len =
        u32::from_le_bytes(bytes[last + 8..last + 12].try_into().unwrap()) as usize;
    assert_eq!(last + WAL_FRAME_HEADER_LEN + payload_len, len, "last frame is complete on disk");
    let flip = last + WAL_FRAME_HEADER_LEN + payload_len / 2;
    bytes[flip] ^= 0x40;
    fs::write(&wal_path, &bytes).unwrap();
    println!("WAL {} len={len} last_frame_offset={last} payload_len={payload_len} flipped byte {flip}", wal_path.display());

    let rep = recover_wal_dir(dir).unwrap();
    let wal_dir = dir.join(WAL_DIR_NAME);
    let original_kept = wal_path.exists();
    let quarantined = wal_dir.join(WAL_QUARANTINE_DIR_NAME).is_dir()
        && fs::read_dir(wal_dir.join(WAL_QUARANTINE_DIR_NAME)).unwrap().count() > 0;
    println!("R2B last-frame bitrot: report={rep:?} original_kept={original_kept} quarantined={quarantined}");
    assert!(
        rep.records_recovered == 120 || original_kept || quarantined,
        "40 acked rows were dropped and the damaged WAL file was deleted: recovered={} corrupt_frames={} quarantined_files={} removed={}",
        rep.records_recovered, rep.wal_corrupt_frames, rep.wal_files_quarantined, rep.wal_files_removed
    );
}

/// A1.6: the data dir becomes unwritable (EACCES stands in for EIO / ENOSPC) while the WAL dir
/// stays writable. Correct: the failure is visible (health + metric), and once the fault clears
/// the rows become queryable WITHOUT a restart, with no loss and no duplicates.
///
/// Root may write to a 0555 directory, so there is no fault for root: run as root (CI), the test
/// runs itself again as an unprivileged user.
#[cfg(unix)]
#[test]
fn r2_bug_a1_6_flush_failure_heals_without_restart() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::process::CommandExt;
    let tmp = tempfile::tempdir().unwrap();
    // A new directory belongs to the effective user.
    if fs::metadata(tmp.path()).unwrap().uid() == 0 {
        const NOBODY: u32 = 65_534;
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "r2_bug_a1_6_flush_failure_heals_without_restart", "--nocapture"])
            .uid(NOBODY)
            .gid(NOBODY)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        println!("{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "the test failed as uid {NOBODY}: {}", out.status);
        assert!(stdout.contains("1 passed"), "the test did not run as uid {NOBODY}");
        return;
    }
    let dir = tmp.path().join("data");
    fs::create_dir_all(&dir).unwrap();
    let mut cfg = cfg_for(&dir, 20);
    cfg.flush_secs = 1;
    let (sink, handle) =
        LiveIngestPipeline::start_fallible(cfg, None, EnrichmentGrant::disabled()).unwrap();
    let ts = chrono::Utc::now().timestamp_millis() - 10_000;
    sink((0..20).map(|i| mk_rec(ts + i as i64, i)).collect()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while handle.manifest_coordinator().snapshot().segments.is_empty() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    // Fault: data dir read+execute only. wal/ is a subdirectory and stays writable.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
    assert!(fs::write(dir.join("probe"), b"x").is_err(), "the fault must block writes");
    let r = sink((20..40).map(|i| mk_rec(ts + i as i64, i)).collect());
    println!("sink during fault -> {r:?}");
    let t0 = Instant::now();
    while handle.flush_error_count() == 0 && t0.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(50));
    }
    // Let retries exhaust.
    let t1 = Instant::now();
    while handle.is_healthy() && t1.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let errs_during = handle.flush_error_count();
    let healthy_during = handle.is_healthy();
    println!("during fault: flush_error_count={errs_during} is_healthy={healthy_during} (after {:?})", t0.elapsed());

    // Fault clears.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let r2 = sink((40..60).map(|i| mk_rec(ts + i as i64, i)).collect());
    println!("sink after fault cleared -> {r2:?}");
    let t2 = Instant::now();
    let mut rows_live = 0u64;
    while t2.elapsed() < Duration::from_secs(15) {
        let _ = handle.flush_now();
        rows_live = handle.manifest_coordinator().snapshot().total_rows();
        if rows_live >= 60 {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let healthy_after = handle.is_healthy();
    println!("15s after fault cleared (no restart): queryable rows={rows_live} of 60 acked, is_healthy={healthy_after}, wal files={:?}",
        ls(&dir.join(WAL_DIR_NAME)));
    drop(sink);
    let shut = handle.shutdown();
    println!("shutdown -> {:?}", shut.as_ref().map(|_| ()).map_err(|e| e.to_string()));

    let (rows, unique, dups) = boot_and_count(&dir);
    println!("R2B A1.6 after restart: rows={rows} unique={unique} dup_ids={dups}");
    assert!(errs_during > 0, "flush failure was not counted");
    assert!(!healthy_during, "health stayed green during a flush failure");
    assert_eq!(unique, 60, "acked rows lost across flush failure + restart");
    assert_eq!(dups, 0, "duplicates after flush failure + restart");
    assert_eq!(rows_live, 60, "rows acked during the fault stayed invisible until restart ({rows_live}/60 queryable)");
    let _ = ManifestCoordinator::open(&dir);
}
