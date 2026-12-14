// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 review, lane F (2a): bounded, seeded, structure-aware fuzzing of WAL framing and
//! WAL recovery. Run ONLY on CT 261:
//!   /root/bin/r2test r2_f_wal_fuzz 2G 20m -- --test-threads=1
//! Env: R2_SEED (default 0xF00D), R2_ITERS (multiplier, default 1).
#![allow(dead_code)]

#[path = "r2_f_harness.rs"]
mod harness;

use harness::{dump, Findings, Outcome, Rng, Runner, Target};
use nano_spool::storage::live_store::{
    read_wal_file, recover_wal_dir, WalWriter, WAL_FRAME_HEADER_LEN, WAL_FRAME_MAGIC,
};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use xxhash_rust::xxh3::xxh3_64_with_seed;

/// Copy of the private `WAL_CHECKSUM_SEED` (live_store.rs:324) so the fuzzer can forge frames
/// whose checksum is valid and reach the zstd / JSON layers.
const WAL_CHECKSUM_SEED: u64 = 0x5741_4C5F_4F43_5346;

fn seed() -> u64 {
    std::env::var("R2_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0xF00D)
}
fn iters(base: usize) -> usize {
    base * std::env::var("R2_ITERS").ok().and_then(|s| s.parse::<usize>().ok()).unwrap_or(1)
}

fn rec(seed: u64, big: usize) -> OcsfRecord {
    let t = 1_795_900_000_000i64 + (seed as i64) * 1000;
    let class_uid = if seed % 2 == 0 { 1007 } else { 3002 };
    let payload = json!({
        "class_uid": class_uid, "category_uid": 1, "activity_id": 1, "time": t,
        "bytes": seed as i64 * 7,
        "user": { "name": format!("user_{}", seed % 5) },
        "device": { "hostname": format!("host-{}", seed % 3) },
        // The frame magic inside a payload string: must never confuse the resync scanner.
        "message": format!("row {seed} OCSFWAL1 {}", "x".repeat(big)),
        "metadata": { "version": "1.10.0", "log_source": "r2_f" }
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(t, class_uid, 1, seed),
        event_time_ms: t,
        ingest_time_ms: t + 5,
        class_uid,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "r2_f".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

#[derive(Clone)]
struct Frame {
    off: usize,
    len: usize, // header + payload
    ids: Vec<[u8; 16]>,
}

struct Wal {
    bytes: Vec<u8>,
    frames: Vec<Frame>,
    file_name: String,
}

/// Write a real WAL file through the product `WalWriter` and return its bytes + frame map.
fn build_wal(nframes: usize, per_frame: usize) -> Wal {
    let tmp = tempfile::tempdir().unwrap();
    let w = WalWriter::open(tmp.path()).unwrap();
    let path = w.current_wal_path();
    let mut frames = Vec::new();
    let mut s = 0u64;
    let mut offs = Vec::new();
    for _ in 0..nframes {
        let batch: Vec<OcsfRecord> = (0..per_frame)
            .map(|_| {
                s += 1;
                rec(s, (s % 4) as usize * 11)
            })
            .collect();
        let r = w.append_batch_with_token(&batch).unwrap();
        offs.push((r.frame_offset as usize, batch.iter().map(|b| b.id).collect::<Vec<_>>()));
    }
    drop(w);
    let bytes = std::fs::read(&path).unwrap();
    for (i, (off, ids)) in offs.iter().enumerate() {
        let end = offs.get(i + 1).map(|x| x.0).unwrap_or(bytes.len());
        assert_eq!(&bytes[*off..*off + 8], &WAL_FRAME_MAGIC);
        frames.push(Frame { off: *off, len: end - *off, ids: ids.clone() });
    }
    Wal {
        bytes,
        frames,
        file_name: path.file_name().unwrap().to_string_lossy().into_owned(),
    }
}

fn forge_frame(compressed: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(WAL_FRAME_HEADER_LEN + compressed.len());
    f.extend_from_slice(&WAL_FRAME_MAGIC);
    f.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    f.extend_from_slice(&xxh3_64_with_seed(compressed, WAL_CHECKSUM_SEED).to_le_bytes());
    f.extend_from_slice(compressed);
    f
}

fn zs(b: &[u8]) -> Vec<u8> {
    zstd::bulk::compress(b, 3).unwrap()
}

/// Returns (flag, mutated bytes). flag bit0 = 1 means the mutation forged checksum-valid frames,
/// so the "no never-written records" oracle is skipped for that input.
fn mutate(r: &mut Rng, w: &Wal) -> (u8, Vec<u8>) {
    let mut b = w.bytes.clone();
    let nf = w.frames.len();
    let fr = |r: &mut Rng| w.frames[r.below(nf)].clone();
    let mut flag = 0u8;
    match r.below(15) {
        0 | 1 => {
            for _ in 0..(1 + r.below(3)) {
                let o = r.below(b.len());
                b[o] ^= 1 << r.below(8);
            }
        }
        2 => b.truncate(r.below(b.len() + 1)),
        3 => {
            // length field of one frame set to an interesting value
            let f = fr(r);
            let cur = (f.len - WAL_FRAME_HEADER_LEN) as u32;
            let v = r.pick(&[
                0u32, 1, cur.wrapping_sub(1), cur + 1, u32::MAX, 0x7FFF_FFFF,
                64 * 1024 * 1024, 64 * 1024 * 1024 + 1, (b.len() - f.off - WAL_FRAME_HEADER_LEN) as u32,
                (b.len() - f.off) as u32, cur * 2,
            ]);
            b[f.off + 8..f.off + 12].copy_from_slice(&v.to_le_bytes());
        }
        4 => {
            // duplicate a frame at a frame boundary
            let f = fr(r);
            let at = fr(r).off;
            let copy = w.bytes[f.off..f.off + f.len].to_vec();
            b.splice(at..at, copy);
        }
        5 => {
            // swap two frames
            let (a, c) = (r.below(nf), r.below(nf));
            let mut order: Vec<usize> = (0..nf).collect();
            order.swap(a, c);
            b.clear();
            for i in order {
                let f = &w.frames[i];
                b.extend_from_slice(&w.bytes[f.off..f.off + f.len]);
            }
        }
        6 => {
            // write the magic at a random offset (overwrite)
            let o = r.below(b.len().saturating_sub(8).max(1));
            b[o..o + 8].copy_from_slice(&WAL_FRAME_MAGIC);
        }
        7 => {
            // insert a zero-length frame (valid checksum of empty payload) at a boundary
            flag = 1;
            let at = fr(r).off;
            b.splice(at..at, forge_frame(&[]));
        }
        8 => {
            // zero or randomize a range
            let o = r.below(b.len());
            let n = (1 + r.below(600)).min(b.len() - o);
            let zero = r.chance(50);
            for x in &mut b[o..o + n] {
                *x = if zero { 0 } else { r.next() as u8 };
            }
        }
        9 => {
            // insert garbage between frames (optionally containing a bare magic)
            let at = fr(r).off;
            let mut g = { let n_ = r.below(300); r.bytes(n_) };
            if r.chance(50) {
                g.extend_from_slice(&WAL_FRAME_MAGIC);
                g.extend_from_slice(&{ let n_ = r.below(40); r.bytes(n_) });
            }
            b.splice(at..at, g);
        }
        10 | 11 => {
            // forged checksum-valid frame with a hostile payload, inserted at a boundary
            flag = 1;
            let at = fr(r).off;
            let payload: Vec<u8> = match r.below(12) {
                0 => zs(b"not json"),
                1 => zs(b"[]"),
                2 => zs(b"null"),
                3 => zs(b"[{}]"),
                4 => zs(b"[null]"),
                5 => zs(format!("{}{}", "[".repeat(100_000), "]".repeat(100_000)).as_bytes()),
                6 => { let n_ = r.below(200); r.bytes(n_) }, // not zstd at all
                7 => {
                    let mut z = zs(b"[]");
                    let cut = r.below(z.len());
                    z.truncate(cut);
                    z
                }
                8 => zs(br#"[{"id":"x","event_time_ms":"y"}]"#),
                9 => zs(br#"[{"id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"event_time_ms":1e999,"class_uid":-1}]"#),
                10 => {
                    // a real batch re-encoded with one numeric field pushed out of range
                    let mut v = serde_json::to_value(vec![rec(9001, 3)]).unwrap();
                    let k = r.pick(&["event_time_ms", "ingest_time_ms", "class_uid", "source_type_id", "wire_bytes"]);
                    let opts = [json!(-1), json!(u64::MAX), json!(i64::MIN), json!(1e300), json!("7"), json!(null)];
                    v[0][k] = opts[r.below(opts.len())].clone();
                    zs(&serde_json::to_vec(&v).unwrap())
                }
                _ => zs(&vec![b' '; 4 * 1024 * 1024]), // 4 MiB of whitespace, tiny on disk
            };
            b.splice(at..at, forge_frame(&payload));
        }
        12 => {
            // header checksum field corrupted
            let f = fr(r);
            let o = f.off + 12 + r.below(8);
            b[o] ^= 1 << r.below(8);
        }
        13 => {
            // delete a range
            let o = r.below(b.len());
            let n = (1 + r.below(200)).min(b.len() - o);
            b.drain(o..o + n);
        }
        _ => {
            // prepend / append junk
            let g = { let n_ = 1 + r.below(64); r.bytes(n_) };
            if r.chance(50) {
                b.splice(0..0, g);
            } else {
                b.extend_from_slice(&g);
            }
        }
    }
    (flag, b)
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Target: input = [flag] ++ wal file bytes. Runs `read_wal_file` and checks the two oracles.
/// Oracle violations are raised as panics with a stable prefix so the harness dedupes them.
fn wal_target(w: Arc<Wal>) -> Target {
    let dir = tempfile::tempdir().unwrap();
    let all_ids: BTreeSet<[u8; 16]> = w.frames.iter().flat_map(|f| f.ids.iter().copied()).collect();
    Arc::new(move |input: &[u8]| {
        let _keep = &dir;
        if input.is_empty() {
            return "empty".into();
        }
        let forged = input[0] & 1 == 1;
        let body = &input[1..];
        let p = dir.path().join(format!("{:?}.wal", std::thread::current().id()));
        std::fs::write(&p, body).unwrap();
        let res = read_wal_file(&p);
        let out = match res {
            Err(_) => return "err".into(),
            Ok(o) => o,
        };
        // Oracle 1: no record that was never written (skipped for forged-frame inputs).
        let got: Vec<Vec<[u8; 16]>> = out.batches.iter().map(|b| b.iter().map(|r| r.id).collect()).collect();
        if !forged {
            for b in &got {
                if !w.frames.iter().any(|f| &f.ids == b) {
                    panic!("ORACLE never-written: recovery returned a batch that matches no written frame");
                }
            }
            for id in got.iter().flatten() {
                if !all_ids.contains(id) {
                    panic!("ORACLE never-written: unknown record id returned");
                }
            }
        }
        // Oracle 2 (salvage, R1 A1.2): every original frame whose bytes are still intact in the
        // file must be recovered.
        for (i, f) in w.frames.iter().enumerate() {
            let fb = &w.bytes[f.off..f.off + f.len];
            if find(body, fb) && !got.iter().any(|b| b == &f.ids) {
                panic!(
                    "ORACLE salvage: intact frame was not recovered (frame_idx={} of {}) corrupt={} torn={}",
                    i % 1000, // digits are normalized by the dedupe key
                    w.frames.len(),
                    out.corrupt_frames,
                    out.truncated_tail
                );
            }
        }
        format!(
            "ok mid_corrupt={} torn={} forged={forged}",
            out.has_mid_file_corruption, out.truncated_tail
        )
    })
}

fn with_flag(flag: u8, b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(b.len() + 1);
    v.push(flag);
    v.extend_from_slice(b);
    v
}

#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_fuzz_wal_read_mutations() {
    harness::process_deadline(900);
    let seed = seed();
    let w = Arc::new(build_wal(6, 3));
    println!("WAL file {} bytes, {} frames: {:?}", w.bytes.len(), w.frames.len(), w.frames.iter().map(|f| (f.off, f.len)).collect::<Vec<_>>());
    let mut runner = Runner::new(wal_target(Arc::clone(&w)), Duration::from_secs(10), 2 * 1024 * 1024);
    let mut f = Findings::default();
    // sanity: the unmutated file must pass
    let base = runner.run(&with_flag(0, &w.bytes));
    println!("baseline: {base:?}");
    assert!(matches!(&base, Outcome::Ok(s) if s.starts_with("ok mid_corrupt=false torn=false")));
    // 1) truncation at EVERY offset
    for cut in 0..=w.bytes.len() {
        let out = runner.run(&with_flag(0, &w.bytes[..cut]));
        f.record(&with_flag(0, &w.bytes[..cut]), &out);
    }
    // 2) single bit flip at EVERY byte (one random bit each)
    let mut r = Rng::new(seed);
    for o in 0..w.bytes.len() {
        let mut b = w.bytes.clone();
        b[o] ^= 1 << r.below(8);
        let inp = with_flag(0, &b);
        let out = runner.run(&inp);
        f.record(&inp, &out);
    }
    // 3) random structure-aware mutations (1 to 3 stacked)
    let mut peak = 0usize;
    for _ in 0..iters(20_000) {
        let (mut flag, mut b) = mutate(&mut r, &w);
        for _ in 0..r.below(3) {
            let tmp = Wal { bytes: b.clone(), frames: w.frames.clone(), file_name: String::new() };
            // stacked mutations use offsets of the ORIGINAL frame map on purpose (hostile, unaligned)
            if tmp.bytes.len() >= w.bytes.len() {
                let (f2, b2) = mutate(&mut r, &tmp);
                flag |= f2;
                b = b2;
            }
        }
        if b.len() > 64 * 1024 || b.is_empty() {
            continue;
        }
        let inp = with_flag(flag, &b);
        harness::alloc_reset_peak();
        let live0 = harness::alloc_live();
        let out = runner.run(&inp);
        peak = peak.max(harness::alloc_peak().saturating_sub(live0));
        f.record(&inp, &out);
    }
    println!("max per-input Rust heap growth during read_wal_file: {} KiB", peak / 1024);
    f.report("wal-read", seed, &mut runner, false);
    assert!(
        f.panics.is_empty() && f.hangs.is_empty(),
        "WAL read fuzz: {} distinct panics/oracle violations, {} hangs (seed={seed})",
        f.panics.len(),
        f.hangs.len()
    );
}

fn list_files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

fn setup_data_dir(file_name: &str, bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let wal_dir = tmp.path().join("wal");
    std::fs::create_dir_all(&wal_dir).unwrap();
    let p = wal_dir.join(file_name);
    std::fs::write(&p, bytes).unwrap();
    (tmp, p)
}

/// End-to-end `recover_wal_dir` over mutated WAL files: no panic, counts agree with
/// `read_wal_file`, and a file that lost data is never silently deleted.
#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_fuzz_wal_recover_dir() {
    harness::process_deadline(900);
    let seed = seed();
    let w = Arc::new(build_wal(5, 3));
    let total: usize = w.frames.iter().map(|f| f.ids.len()).sum();
    let w2 = Arc::clone(&w);
    let target: Target = Arc::new(move |input: &[u8]| {
        let (tmp, p) = setup_data_dir(&w2.file_name, input);
        let pre = read_wal_file(&p).map(|o| (o.records_count, o.has_mid_file_corruption, o.truncated_tail));
        let rep = match recover_wal_dir(tmp.path()) {
            Ok(r) => r,
            Err(e) => return format!("recover_err {}", format!("{e:#}").chars().take(60).collect::<String>()),
        };
        let (cnt, mid, torn) = pre.unwrap_or((usize::MAX, false, false));
        if cnt != usize::MAX && rep.records_recovered != cnt {
            panic!("ORACLE recover-count: recover_wal_dir recovered a different record count than read_wal_file");
        }
        let still_there = p.exists();
        let quarantined = !list_files(&tmp.path().join("wal").join("quarantine")).is_empty();
        format!(
            "ok lost={} mid={mid} torn={torn} deleted={} quarantined={quarantined}",
            cnt < w2.frames.iter().map(|f| f.ids.len()).sum::<usize>(),
            !still_there && !quarantined
        )
    });
    let mut runner = Runner::new(target, Duration::from_secs(30), 4 * 1024 * 1024);
    let mut f = Findings::default();
    let mut r = Rng::new(seed ^ 0xD1);
    let t0 = Instant::now();
    for _ in 0..iters(1500) {
        if t0.elapsed() > Duration::from_secs(420) {
            println!("time budget reached after {} execs", f.execs);
            break;
        }
        let (_, b) = mutate(&mut r, &w);
        if b.len() > 64 * 1024 {
            continue;
        }
        let out = runner.run(&b);
        f.record(&b, &out);
    }
    println!("records written per pristine file: {total}");
    f.report("wal-recover-dir", seed, &mut runner, false);
    let lost_and_deleted: usize = f
        .outcome_classes
        .iter()
        .filter(|(k, _)| k.contains("lost=true") && k.contains("deleted=true"))
        .map(|(_, v)| *v)
        .sum();
    println!("inputs where acked records were lost AND the WAL file was deleted (not quarantined): {lost_and_deleted} of {}", f.execs);
    assert!(f.panics.is_empty() && f.hangs.is_empty(), "WAL recover fuzz: {} panics, {} hangs", f.panics.len(), f.hangs.len());
}

// ------------------------------------------------------------------------------------------
// Minimized bug repros (assert the CORRECT behavior, so they fail today).
// ------------------------------------------------------------------------------------------

/// A complete, fsynced, acked LAST frame with one flipped payload bit is classified as a
/// "torn tail": no corrupt-frame count, no quarantine, and the WAL file is deleted.
/// A torn tail is a frame that runs past EOF. A full-length frame with a checksum mismatch is
/// corruption and the evidence should be kept.
#[test]
fn r2_bug_wal_bitflip_in_last_complete_frame_is_deleted_as_torn_tail() {
    let w = build_wal(3, 3);
    let last = w.frames.last().unwrap();
    let mut b = w.bytes.clone();
    b[last.off + WAL_FRAME_HEADER_LEN + 5] ^= 0x10;
    let (tmp, p) = setup_data_dir(&w.file_name, &b);
    let pre = read_wal_file(&p).unwrap();
    let rep = recover_wal_dir(tmp.path()).unwrap();
    let q = list_files(&tmp.path().join("wal").join("quarantine"));
    println!(
        "OBSERVED read_wal_file: batches={} corrupt_frames={} has_mid_file_corruption={} truncated_tail={}",
        pre.batches.len(), pre.corrupt_frames, pre.has_mid_file_corruption, pre.truncated_tail
    );
    println!(
        "OBSERVED recover_wal_dir: records_recovered={} (written 9) wal_corrupt_frames={} quarantined={} removed={} wal_file_still_exists={} quarantine_dir={q:?}",
        rep.records_recovered, rep.wal_corrupt_frames, rep.wal_files_quarantined, rep.wal_files_removed, p.exists()
    );
    assert!(
        rep.wal_corrupt_frames >= 1 || rep.wal_files_quarantined >= 1 || p.exists(),
        "a checksum-failed complete frame (3 acked records lost) was treated as a torn tail and the WAL file was deleted with no corruption signal"
    );
}

/// Same as above for a file with a single frame: the whole file is acked data.
#[test]
fn r2_bug_wal_single_frame_bitflip_loses_everything_silently() {
    let w = build_wal(1, 4);
    let mut b = w.bytes.clone();
    b[9] ^= 0x01; // length field
    let (tmp, p) = setup_data_dir(&w.file_name, &b);
    let rep = recover_wal_dir(tmp.path()).unwrap();
    println!(
        "OBSERVED: records_recovered={} (written 4) wal_corrupt_frames={} quarantined={} removed={} exists={}",
        rep.records_recovered, rep.wal_corrupt_frames, rep.wal_files_quarantined, rep.wal_files_removed, p.exists()
    );
    assert!(
        rep.wal_corrupt_frames >= 1 || rep.wal_files_quarantined >= 1 || p.exists(),
        "all 4 acked records lost, file deleted, no corruption signal"
    );
}

/// The writer caps only the COMPRESSED frame size (64 MiB); the reader also caps the
/// UNCOMPRESSED size (128 MiB). A compressible batch above 128 MiB is appended, fsynced and
/// acked, and can never be read back.
#[test]
fn r2_bug_wal_writer_accepts_batch_the_reader_rejects() {
    harness::process_deadline(300);
    let tmp = tempfile::tempdir().unwrap();
    let w = WalWriter::open(tmp.path()).unwrap();
    let path = w.current_wal_path();
    let big = rec(1, 130 * 1024 * 1024);
    let id = big.id;
    let appended = w.append_batch_with_token(&[big]);
    println!("OBSERVED append of a 130 MiB (uncompressed) batch: ok={} file_len={}", appended.is_ok(), std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0));
    drop(w);
    if appended.is_err() {
        return; // writer refused: correct
    }
    let out = read_wal_file(&path).unwrap();
    println!(
        "OBSERVED read back: batches={} records={} truncated_tail={} corrupt_frames={}",
        out.batches.len(), out.records_count, out.truncated_tail, out.corrupt_frames
    );
    assert!(
        out.batches.iter().flatten().any(|r| r.id == id),
        "WalWriter acked a batch that read_wal_file drops as a torn tail (uncompressed size above the reader cap)"
    );
}

/// Recovery bounds buffered ROWS (65,536), not bytes. A small WAL of highly compressible large
/// rows expands fully into RAM before the first recovered segment is written.
#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_measure_wal_recovery_memory_is_bounded_by_rows_not_bytes() {
    harness::process_deadline(600);
    let tmp = tempfile::tempdir().unwrap();
    let w = WalWriter::open(tmp.path()).unwrap();
    let path = w.current_wal_path();
    let n = 24usize;
    let row = 8 * 1024 * 1024usize;
    for i in 0..n {
        w.append_batch(&[rec(i as u64 * 2, row)]).unwrap(); // same class + day => one bucket
    }
    drop(w);
    let wal_len = std::fs::metadata(&path).unwrap().len();
    harness::alloc_reset_peak();
    let live0 = harness::alloc_live();
    let t0 = Instant::now();
    let rep = recover_wal_dir(tmp.path());
    let peak = harness::alloc_peak().saturating_sub(live0);
    println!(
        "MEASURED: wal_file={} KiB on disk, {} rows x {} MiB; recover ok={} records={:?} peak_heap_growth={} MiB elapsed={:?} amplification={}x",
        wal_len / 1024, n, row >> 20, rep.is_ok(), rep.as_ref().map(|r| (r.records_recovered, r.peak_buffered_rows)).ok(),
        peak >> 20, t0.elapsed(), peak as u64 / wal_len.max(1)
    );
    if let Err(e) = &rep {
        println!("recover error: {}", format!("{e:#}").chars().take(300).collect::<String>());
    }
}

/// Resync cost: every failed frame start triggers a fresh 64 KiB buffer + 64 KiB read to find
/// the next magic. A file made of back-to-back magics costs about 8192x its size in reads.
#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_measure_wal_resync_scan_cost() {
    harness::process_deadline(600);
    let tmp = tempfile::tempdir().unwrap();
    let mut prev = 0f64;
    for kib in [64usize, 256, 1024] {
        let mut b = Vec::with_capacity(kib * 1024);
        while b.len() < kib * 1024 {
            b.extend_from_slice(&WAL_FRAME_MAGIC);
        }
        let p = tmp.path().join(format!("m{kib}.wal"));
        std::fs::write(&p, &b).unwrap();
        let t0 = Instant::now();
        let out = read_wal_file(&p).unwrap();
        let s = t0.elapsed().as_secs_f64();
        println!(
            "MEASURED resync: file={kib} KiB corrupt_frames={} elapsed={s:.2}s ratio_vs_prev={:.1} => est. for a 64 MiB WAL file: {:.0}s",
            out.corrupt_frames,
            if prev > 0.0 { s / prev } else { 0.0 },
            s * (64.0 * 1024.0 / kib as f64)
        );
        prev = s;
    }
}

#[test]
fn r2_print_wal_layout() {
    let w = build_wal(3, 2);
    println!("wal bytes: {}", dump(&w.bytes));
}
