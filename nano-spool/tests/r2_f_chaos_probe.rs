// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 review, lane F: probes that check whether the owner's chaos tests prove what their
//! names claim. Run: r2test r2_f_chaos_probe 2G 10m -- --test-threads=1
use nano_spool::storage::live_store::{
    read_all_records_from_segment, save_gdpr_erasure_rules, write_segment_atomic_with_sidecar,
    GdprErasureMode, GdprErasureRule, LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry,
    TIER_L1,
};
use nano_spool::storage::{SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

fn rec(t: i64, seed: u64, email: &str, msg: &str) -> OcsfRecord {
    let payload = json!({
        "class_uid": 3002, "category_uid": 3, "activity_id": 1, "time": t,
        "device": { "hostname": format!("h{seed}") },
        "user": { "name": format!("user_{seed}"), "email_addr": email },
        "message": msg,
        "raw_data": format!("email={email} seed={seed} msg={msg}"),
        "unmapped": { "notes": format!("contact {email}") },
        "metadata": { "version": "1.10.0", "log_source": "r2_f" }
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(t, 3002, 1, seed), event_time_ms: t, ingest_time_ms: t + 5, class_uid: 3002,
        ocsf_version: OcsfVersion::V1_10, source_type_id: 1, source_type: "r2_f".into(), payload,
        wire_bytes, matched_rule_ids: Vec::new(),
    }
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().filter_map(Result::ok) {
        let p = e.path();
        if p.is_dir() { walk(&p, out) } else { out.push(p) }
    }
}
fn has(h: &[u8], n: &[u8]) -> bool { h.windows(n.len()).any(|w| w == n) }

/// The owner's GDPR chaos test greps `.seg` files for the plaintext email. That only proves
/// something if (a) the plaintext is visible in a `.seg` BEFORE the purge and (b) no OTHER file
/// under the data dir (sidecars, manifest, snapshots, quarantine, temp) still carries the subject.
#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_gdpr_probe_all_files_and_precondition() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let coord = ManifestCoordinator::open(dir).unwrap();
    let t = 1_795_970_000_000i64;
    let email = "alice.secret@example.com";
    let path = dir.join("gdpr_alpha_seg.seg");
    let cfg = WriterConfig {
        segment_id: "gdpr_alpha_seg".into(), tenant_id: "tenant-alpha".into(),
        logical_path: Some(path.to_string_lossy().into_owned()), ..WriterConfig::default()
    };
    let (meta, _) = write_segment_atomic_with_sidecar(
        &path,
        vec![rec(t, 1, email, "login for alice.secret@example.com"), rec(t + 1000, 2, "bob.keep@example.com", "benign")],
        cfg,
    ).unwrap();
    coord.commit_segment(ManifestSegmentEntry::from_meta(&meta, "gdpr_alpha_seg.seg".into(), TIER_L1), None).unwrap();

    let mut before = Vec::new();
    walk(dir, &mut before);
    let mut plaintext_visible_before = false;
    for p in &before {
        let b = fs::read(p).unwrap();
        let hit = has(&b, email.as_bytes());
        println!("BEFORE {} bytes={} plaintext_email={hit}", p.strip_prefix(dir).unwrap().display(), b.len());
        if hit && p.extension().and_then(|s| s.to_str()) == Some("seg") { plaintext_visible_before = true; }
    }
    println!("PRECONDITION plaintext email visible in a .seg before purge: {plaintext_visible_before}");

    let rules = vec![GdprErasureRule { rule_id: String::new(), subject_lengths: Vec::new(),
        tenant_id: "tenant-alpha".into(), subject_values: vec![email.into()], subject_hashes: Vec::new(),
        created_at_ms: t + 5000, mode: GdprErasureMode::DropMatchingRows,
        subject_hash_alg: None,
    }];
    save_gdpr_erasure_rules(dir, &rules).unwrap();
    let purge = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
    println!("PURGE {purge:?}");

    let mut after = Vec::new();
    walk(dir, &mut after);
    let mut leaks = Vec::new();
    for p in &after {
        let b = fs::read(p).unwrap();
        let hit = has(&b, email.as_bytes());
        println!("AFTER {} bytes={} plaintext_email={hit}", p.strip_prefix(dir).unwrap().display(), b.len());
        if hit { leaks.push(p.strip_prefix(dir).unwrap().display().to_string()); }
    }
    // decoded check on every remaining segment
    for p in after.iter().filter(|p| p.extension().and_then(|s| s.to_str()) == Some("seg")) {
        let r = SegmentReader::open_local(p).unwrap();
        let s = serde_json::to_string(&read_all_records_from_segment(&r).unwrap()).unwrap();
        assert!(!s.contains(email), "decoded records still contain the subject in {}", p.display());
    }
    println!("RESULT files still carrying the plaintext subject after purge: {leaks:?}");
    assert!(plaintext_visible_before, "owner's raw-byte grep is vacuous: plaintext was never visible in the .seg, so its absence after purge proves nothing");
    assert!(leaks.is_empty(), "subject bytes remain on disk after physical erasure in: {leaks:?}");
}
