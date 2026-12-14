// SPDX-License-Identifier: AGPL-3.0-or-later

//! Wave 6C, R2 #59: WAL decompression and recovery memory.
//!
//! Before: a 14 KiB WAL of 24 frames with 8 MiB rows recovered with 283 MiB peak heap, because
//! each frame was decompressed into one buffer and recovery buffered rows (up to 65,536) with no
//! byte bound. Now frames decode straight from the zstd stream and recovery flushes by bytes.
//! Run under memcap-run, one test at a time.

#![allow(dead_code)]

#[path = "r2_f_harness.rs"]
mod harness;

use nano_spool::storage::live_store::{
    read_wal_file, recover_wal_dir, WalWriter, WAL_FRAME_MAGIC, WAL_RECOVERY_MAX_BUFFERED_BYTES,
};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::io::Write;
use xxhash_rust::xxh3::xxh3_64_with_seed;

/// Copy of the private `WAL_CHECKSUM_SEED` in live_store.rs (also copied by r2_f_wal_fuzz.rs).
const WAL_CHECKSUM_SEED: u64 = 0x5741_4C5F_4F43_5346;
/// Copy of the private `MAX_WAL_FRAME_UNCOMPRESSED_BYTES` (128 MiB) in live_store.rs.
const MAX_WAL_FRAME_UNCOMPRESSED_BYTES: usize = 128 * 1024 * 1024;

/// The harness allocator counts the whole process, so the heap measurements in this file are
/// only meaningful one test at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn rec(seed: u64, big: usize) -> OcsfRecord {
    let t = 1_795_900_000_000i64 + (seed as i64) * 1000;
    let payload = json!({
        "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": t,
        "message": format!("row {seed} {}", "x".repeat(big)),
        "metadata": { "version": "1.10.0", "log_source": "w6c_59" }
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(t, 1007, 1, seed),
        event_time_ms: t,
        ingest_time_ms: t + 5,
        class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "w6c_59".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

/// Recover a WAL of `n` frames, each one 8 MiB row (same class and day, one bucket), and return
/// (wal bytes on disk, peak heap growth, report).
fn recover_n_frames(n: usize) -> (u64, usize, nano_spool::storage::live_store::WalRecoveryReport) {
    let tmp = tempfile::tempdir().unwrap();
    let w = WalWriter::open(tmp.path()).unwrap();
    let path = w.current_wal_path();
    for i in 0..n {
        w.append_batch(&[rec(i as u64 * 2, 8 * 1024 * 1024)]).unwrap();
    }
    drop(w);
    let wal_len = std::fs::metadata(&path).unwrap().len();
    harness::alloc_reset_peak();
    let live0 = harness::alloc_live();
    let rep = recover_wal_dir(tmp.path()).unwrap();
    let peak = harness::alloc_peak().saturating_sub(live0);
    (wal_len, peak, rep)
}

/// Recovery memory no longer grows with the number of rows buffered: doubling the frames of a
/// tiny, highly compressible WAL leaves peak heap about the same, and well under the 283 MiB the
/// R2 lane measured for 24 frames.
#[test]
fn w6c_59_wal_recovery_heap_is_bounded_by_bytes() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    harness::process_deadline(900);
    let (len24, peak24, rep24) = recover_n_frames(24);
    let (len48, peak48, rep48) = recover_n_frames(48);
    println!(
        "[w6c-59] frames=24 wal_KiB={} peak_heap_MiB={} records={} segments={} peak_buffered_bytes_MiB={} | frames=48 wal_KiB={} peak_heap_MiB={} records={} segments={} peak_buffered_bytes_MiB={} | byte_cap_MiB={}",
        len24 / 1024, peak24 >> 20, rep24.records_recovered, rep24.segments_written, rep24.peak_buffered_bytes >> 20,
        len48 / 1024, peak48 >> 20, rep48.records_recovered, rep48.segments_written, rep48.peak_buffered_bytes >> 20,
        WAL_RECOVERY_MAX_BUFFERED_BYTES >> 20,
    );
    assert_eq!(rep24.records_recovered, 24);
    assert_eq!(rep48.records_recovered, 48);
    assert!(rep48.segments_written > 1, "the byte cap splits recovery into several segments");
    assert!(
        rep48.peak_buffered_bytes <= WAL_RECOVERY_MAX_BUFFERED_BYTES + 9 * 1024 * 1024,
        "buffered bytes stay at the cap plus one row: {}",
        rep48.peak_buffered_bytes
    );
    assert!(peak24 < 283 << 20, "24 frames peaked at {} MiB (R2 measured 283)", peak24 >> 20);
    assert!(
        (peak48 as f64) < (peak24 as f64) * 1.3,
        "peak heap grows with frame count: 24 frames {} MiB, 48 frames {} MiB",
        peak24 >> 20,
        peak48 >> 20
    );
}

fn forge_frame(compressed: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(20 + compressed.len());
    f.extend_from_slice(&WAL_FRAME_MAGIC);
    f.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    f.extend_from_slice(&xxh3_64_with_seed(compressed, WAL_CHECKSUM_SEED).to_le_bytes());
    f.extend_from_slice(compressed);
    f
}

/// Compress `[` + `pad` spaces + `]` (valid JSON for an empty batch) without materializing it.
fn compressed_padded_empty_batch(pad: usize) -> Vec<u8> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    enc.write_all(b"[").unwrap();
    let chunk = vec![b' '; 1 << 20];
    let mut left = pad;
    while left > 0 {
        let k = left.min(chunk.len());
        enc.write_all(&chunk[..k]).unwrap();
        left -= k;
    }
    enc.write_all(b"]").unwrap();
    enc.finish().unwrap()
}

/// A crafted frame whose decompressed stream is one byte over the cap is corruption (counted,
/// file kept for quarantine), never a panic and never accepted; at the cap it is accepted. The
/// decode streams, so neither case allocates the decompressed size.
#[test]
fn w6c_59_frame_over_decompressed_cap_is_corruption_not_panic() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    harness::process_deadline(600);
    let tmp = tempfile::tempdir().unwrap();

    // Exactly at the cap: `[` + spaces + `]` = cap bytes. Valid, empty batch.
    let at_cap = compressed_padded_empty_batch(MAX_WAL_FRAME_UNCOMPRESSED_BYTES - 2);
    let p_ok = tmp.path().join("at_cap.wal");
    std::fs::write(&p_ok, forge_frame(&at_cap)).unwrap();
    harness::alloc_reset_peak();
    let live0 = harness::alloc_live();
    let ok = read_wal_file(&p_ok).unwrap();
    let peak_ok = harness::alloc_peak().saturating_sub(live0);
    assert_eq!(ok.corrupt_frames, 0);
    assert!(!ok.has_mid_file_corruption);
    assert_eq!(ok.batches.len(), 1);
    assert_eq!(ok.records_count, 0);

    // One byte over: corruption of a complete frame, kept for quarantine.
    let over = compressed_padded_empty_batch(MAX_WAL_FRAME_UNCOMPRESSED_BYTES - 1);
    let p_bad = tmp.path().join("over_cap.wal");
    std::fs::write(&p_bad, forge_frame(&over)).unwrap();
    harness::alloc_reset_peak();
    let live1 = harness::alloc_live();
    let bad = read_wal_file(&p_bad).unwrap();
    let peak_bad = harness::alloc_peak().saturating_sub(live1);
    println!(
        "[w6c-59] at_cap_compressed_KiB={} at_cap_peak_heap_KiB={} over_cap_compressed_KiB={} over_cap_peak_heap_KiB={} over_cap corrupt_frames={} truncated_tail={} quarantine={}",
        at_cap.len() / 1024, peak_ok / 1024, over.len() / 1024, peak_bad / 1024,
        bad.corrupt_frames, bad.truncated_tail, bad.has_mid_file_corruption
    );
    assert_eq!(bad.batches.len(), 0, "an over-cap frame is never accepted");
    assert_eq!(bad.corrupt_frames, 1);
    assert!(bad.has_mid_file_corruption, "a complete frame over the cap is quarantined, not a torn tail");
    assert!(peak_ok < 16 << 20 && peak_bad < 16 << 20, "decode streams: no cap-sized buffer");

    // The same file through recovery: no panic, counted, nothing recovered.
    let dir = tmp.path().join("wal_dir");
    std::fs::create_dir_all(dir.join("wal")).unwrap();
    std::fs::copy(&p_bad, dir.join("wal").join("wal_00000001.zst")).unwrap();
    let rep = recover_wal_dir(&dir);
    println!("[w6c-59] recover over-cap frame: {:?}", rep.as_ref().map(|r| (r.records_recovered, r.wal_corrupt_frames)));
    let rep = rep.unwrap();
    assert_eq!(rep.records_recovered, 0);
}
