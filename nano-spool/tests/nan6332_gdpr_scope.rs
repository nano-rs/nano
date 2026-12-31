// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6332: a stored record is erased only when it certainly names the erased subject. Every
//! surface is checked from both sides: the subject next to normal punctuation goes, a longer
//! name, address or host that contains it stays unchanged and is counted.

use nano_spool::ingest::EnrichmentGrant;
use nano_spool::storage::live_store::{
    load_prevalence_snapshot, read_all_records_from_segment, run_cold_tier_cycle_coordinated,
    save_gdpr_erasure_rules, write_segment_atomic_with_sidecar, ColdEligibleTiers,
    ColdTierOptions, GdprErasureMode, GdprErasureRule, GdprPurgeReport, LiveIngestConfig,
    LiveIngestPipeline, LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry, TIER_L2,
};
use nano_spool::storage::object_store::ColdTierConfig;
use nano_spool::storage::{SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

const TENANT: &str = "tenant-nan6332";
/// The shared examples of the rule, as the messages of stored events.
struct Texts {
    subjects: BTreeSet<String>,
    /// Text that names a subject for certain.
    sure: BTreeSet<String>,
    /// Text that names, or could name, someone else.
    other: BTreeSet<String>,
    /// How many of `other` could be the subject and have to be counted.
    unclear: u64,
}

/// The standalone nano-rs/spool mirror has no nanosiem-core folder, and so no examples. With the
/// folder there, a missing file fails the test in [`texts`].
fn skip_without_core() -> bool {
    let skip = !Path::new(env!("CARGO_MANIFEST_DIR")).join("../nanosiem-core").is_dir();
    if skip {
        eprintln!("skipped: nanosiem-core with the shared examples is not in this checkout");
    }
    skip
}

fn texts() -> Texts {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../nanosiem-core/src/gdpr/subject_examples.json");
    let json = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let examples: Vec<(String, String, String)> = serde_json::from_str(&json).unwrap();
    let mut t = Texts { subjects: BTreeSet::new(), sure: BTreeSet::new(), other: BTreeSet::new(), unclear: 0 };
    for (subject, text, level) in examples {
        t.subjects.insert(subject);
        t.unclear += u64::from(level == "unclear");
        let fresh = if level == "sure" { t.sure.insert(text) } else { t.other.insert(text) };
        assert!(fresh, "every example has its own text");
    }
    t
}

fn rec(ts: i64, seed: u64, text: &str) -> OcsfRecord {
    let payload = json!({
        "class_uid": 3002, "category_uid": 3, "activity_id": 1, "time": ts,
        "device": { "hostname": format!("sensor{}", seed % 3) },
        "message": text,
        "raw_data": format!("seed={seed}"),
        "metadata": { "version": "1.10.0" }
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    let mut rec = OcsfRecord {
        id: mint_uuidv8(ts, 3002, 1, seed),
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 3002,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "nan6332".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    };
    rec.stamp_authoritative_tenant_id(TENANT);
    rec
}

fn all_recs(ts: i64) -> Vec<OcsfRecord> {
    let t = texts();
    t.sure
        .iter()
        .chain(&t.other)
        .enumerate()
        .map(|(i, t)| rec(ts + i as i64, i as u64, t))
        .collect()
}

/// The same erasure with the subjects in plain text, and as the hash-only rule kept on disk.
fn rules(mode: GdprErasureMode) -> [(&'static str, Vec<GdprErasureRule>); 2] {
    let plain = GdprErasureRule {
        rule_id: String::new(),
        tenant_id: TENANT.to_string(),
        subject_values: texts().subjects.into_iter().collect(),
        subject_hashes: Vec::new(),
        subject_lengths: Vec::new(),
        created_at_ms: 0,
        mode,
        subject_hash_alg: None,
    };
    let hashed: GdprErasureRule = {
        let tmp = tempfile::tempdir().unwrap();
        save_gdpr_erasure_rules(tmp.path(), std::slice::from_ref(&plain)).unwrap();
        let json = fs::read_to_string(tmp.path().join("gdpr_erasure_rules.json")).unwrap();
        assert!(!json.contains("alice"), "the stored rule has no plain subject");
        nano_spool::storage::live_store::load_gdpr_erasure_rules(tmp.path()).unwrap().remove(0)
    };
    [("plain", vec![plain]), ("hashed", vec![hashed])]
}

fn messages_in(dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for ent in fs::read_dir(dir).unwrap().filter_map(Result::ok) {
        let p = ent.path();
        if p.extension().is_some_and(|e| e == "seg") {
            let r = SegmentReader::open_local(&p).unwrap();
            for r in read_all_records_from_segment(&r).unwrap() {
                out.insert(r.payload["message"].as_str().unwrap_or_default().to_string());
            }
        }
    }
    out
}

/// Both directions at once, so a failure lists every wrong text.
fn check(label: &str, left: &BTreeSet<String>) {
    let missed: Vec<_> = texts().sure.into_iter().filter(|t| left.contains(t)).collect();
    let destroyed: Vec<_> = texts().other.into_iter().filter(|t| !left.contains(t)).collect();
    assert!(
        missed.is_empty() && destroyed.is_empty(),
        "{label}:\n  the subject is still there: {missed:?}\n  someone else was erased: {destroyed:?}"
    );
}

/// Read through JSON so that this file also compiles against the code before the fix.
fn unclear(report: &GdprPurgeReport) -> (u64, Vec<String>) {
    let v = serde_json::to_value(report).unwrap();
    (
        v["rows_unclear"].as_u64().unwrap_or(0),
        serde_json::from_value(v["unclear_segment_ids"].clone()).unwrap_or_default(),
    )
}

fn write_seg(coord: &ManifestCoordinator, id: &str, tier: &str, recs: Vec<OcsfRecord>) {
    let file_name = format!("{id}.seg");
    let path = coord.data_dir().join(&file_name);
    let cfg = WriterConfig {
        segment_id: id.to_string(),
        tenant_id: TENANT.to_string(),
        logical_path: Some(path.to_string_lossy().into_owned()),
        ..WriterConfig::default()
    };
    let (meta, _) = write_segment_atomic_with_sidecar(&path, recs, cfg).unwrap();
    coord.commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, tier), None).unwrap();
}

fn pipe_cfg(dir: &Path) -> LiveIngestConfig {
    let mut cfg = LiveIngestConfig::new(dir);
    cfg.tenant_id = TENANT.to_string();
    cfg.flush_rows = 1_000_000;
    cfg.flush_secs = 3600;
    cfg.wal_enabled = true;
    cfg.compact_threshold = 0;
    cfg.l2_compact_threshold = 0;
    cfg.retention_days = 0;
    cfg.gc_grace_secs = 0;
    cfg.disk_pressure.high_water_pct = 0;
    cfg.disk_pressure.emergency_pause_pct = 0;
    cfg
}

#[test]
fn hot_segments_lose_only_the_subject() {
    if skip_without_core() {
        return;
    }
    for mode in [GdprErasureMode::DropMatchingRows, GdprErasureMode::RedactFields] {
        for (form, rules) in rules(mode) {
            let label = format!("hot {mode:?} {form}");
            let tmp = tempfile::tempdir().unwrap();
            let coord = ManifestCoordinator::open(tmp.path()).unwrap();
            let ts = chrono::Utc::now().timestamp_millis() - 60_000;
            write_seg(&coord, "l1_scope", "l1", all_recs(ts));
            let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
            assert!(rep.errors.is_empty(), "{label}: {:?}", rep.errors);
            check(&label, &messages_in(tmp.path()));
            assert_eq!(rep.rows_dropped + rep.rows_redacted, texts().sure.len() as u64, "{label}");
            let (rows, segments) = unclear(&rep);
            assert_eq!(rows, texts().unclear, "{label}");
            assert_eq!(segments, rep.rewritten_segment_ids, "{label}: the segment to look at");

            // An erasure that runs again changes nothing more.
            let again = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
            assert_eq!(again.rows_dropped + again.rows_redacted, 0, "{label}");
            check(&label, &messages_in(tmp.path()));
        }
    }
}

/// An event that names the subject and someone else is redacted only where it names the subject.
#[test]
fn redaction_keeps_the_other_person_in_the_same_text() {
    if skip_without_core() {
        return;
    }
    for (form, rules) in rules(GdprErasureMode::RedactFields) {
        let tmp = tempfile::tempdir().unwrap();
        let coord = ManifestCoordinator::open(tmp.path()).unwrap();
        let ts = chrono::Utc::now().timestamp_millis() - 60_000;
        let text = "alice@corp.local wrote to mary.alice@corp.local from 10.0.0.1, not 1.10.0.0.1";
        write_seg(&coord, "l1_mixed", "l1", vec![rec(ts, 1, text)]);
        let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
        let left = messages_in(tmp.path()).pop_first().unwrap();
        assert!(!left.starts_with("alice"), "{form}: {left}");
        assert!(left.contains("wrote to mary.alice@corp.local from ["), "{form}: {left}");
        assert!(left.ends_with(", not 1.10.0.0.1"), "{form}: {left}");
        assert_eq!(unclear(&rep).0, 1, "{form}");
    }
}

/// The rule on disk is replayed over the ingest buffer and over the WAL after a crash.
#[test]
fn wal_and_replay_lose_only_the_subject() {
    if skip_without_core() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    let img = tmp.path().join("crash_image");
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(&img).unwrap();
    let (sink, handle) =
        LiveIngestPipeline::start_fallible(pipe_cfg(&dir), None, EnrichmentGrant::disabled()).unwrap();
    let ts = chrono::Utc::now().timestamp_millis() - 60_000;
    sink(all_recs(ts)).unwrap();
    // The crash comes before the flush: the rows are only in the WAL.
    copy_tree(&dir, &img);

    let [_, (_, rules)] = rules(GdprErasureMode::DropMatchingRows);
    save_gdpr_erasure_rules(&dir, &rules).unwrap();
    let coord = Arc::clone(handle.manifest_coordinator());
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    drop(sink);
    handle.shutdown().unwrap();
    check("buffer", &messages_in(&dir));

    save_gdpr_erasure_rules(&img, &rules).unwrap();
    let (sink, handle) =
        LiveIngestPipeline::start_fallible(pipe_cfg(&img), None, EnrichmentGrant::disabled()).unwrap();
    handle.flush_now().unwrap();
    drop(sink);
    handle.shutdown().unwrap();
    check("WAL replay", &messages_in(&img));
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for ent in fs::read_dir(src).unwrap().filter_map(Result::ok) {
        let (from, to) = (ent.path(), dst.join(ent.file_name()));
        if from.is_dir() {
            copy_tree(&from, &to);
        } else if from.is_file() {
            let _ = fs::copy(&from, &to);
        }
    }
}

#[test]
fn cold_objects_lose_only_the_subject() {
    if skip_without_core() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (dir, cold) = (tmp.path().join("data"), tmp.path().join("cold"));
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(&cold).unwrap();
    let coord = ManifestCoordinator::open(&dir).unwrap();
    let now = chrono::Utc::now().timestamp_millis();
    write_seg(&coord, "l2_scope", TIER_L2, all_recs(now - 40 * 86_400_000));
    let cold_cfg = ColdTierConfig::local(&cold, 1, 0);
    let store = cold_cfg.build_object_store().unwrap().expect("local cold store");
    let opts = ColdTierOptions {
        hot_days: 1,
        retention_days: 0,
        gc_grace_secs: 0,
        eligible_tiers: ColdEligibleTiers::AnyTier,
        sparse_promote_age_secs: 0,
    };
    run_cold_tier_cycle_coordinated(&coord, &cold_cfg, store.as_ref(), &opts, now).unwrap();
    assert_eq!(coord.snapshot().cold_segments.len(), 1, "setup: the segment is cold");

    let [_, (_, rules)] = rules(GdprErasureMode::DropMatchingRows);
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    assert_eq!(rep.rows_dropped, texts().sure.len() as u64);
    assert_eq!(coord.snapshot().cold_segments[0].row_count, texts().other.len() as u64);
    let (rows, segments) = unclear(&rep);
    assert_eq!(rows, texts().unclear);
    assert_eq!(segments, [coord.snapshot().cold_segments[0].segment_id.clone()]);
}

/// Prevalence counts hosts by name. Erasing one host must not forget the hosts below it.
#[test]
fn prevalence_loses_only_the_subject() {
    if skip_without_core() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let (sink, handle) =
        LiveIngestPipeline::start_fallible(pipe_cfg(dir), None, EnrichmentGrant::disabled()).unwrap();
    let ts = chrono::Utc::now().timestamp_millis() - 60_000;
    let recs = ["web-1.corp.example", "db.web-1.corp.example"]
        .iter()
        .cycle()
        .take(40)
        .enumerate()
        .map(|(i, host)| {
            let mut r = rec(ts + i as i64, i as u64, "lookup");
            r.class_uid = 4003;
            r.payload["class_uid"] = json!(4003);
            r.payload["category_uid"] = json!(4);
            r.payload["query"] = json!({ "hostname": host });
            r.id = mint_uuidv8(ts + i as i64, 4003, 1, i as u64);
            r
        })
        .collect();
    sink(recs).unwrap();
    handle.flush_now().unwrap();
    let snapshot = || {
        let p = fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.file_name().is_some_and(|n| n == "prevalence.snap"))
            .expect("a prevalence snapshot");
        format!("{:?}", load_prevalence_snapshot(&p).unwrap())
    };
    assert!(snapshot().contains("\"web-1.corp.example\""), "setup");
    assert!(snapshot().contains("\"db.web-1.corp.example\""), "setup");
    let [_, (_, rules)] = rules(GdprErasureMode::DropMatchingRows);
    save_gdpr_erasure_rules(dir, &rules).unwrap();
    let coord = Arc::clone(handle.manifest_coordinator());
    LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
    let after = snapshot();
    assert!(!after.contains("\"web-1.corp.example\""), "the subject is still there");
    assert!(after.contains("\"db.web-1.corp.example\""), "someone else was erased");
    drop(sink);
    handle.shutdown().unwrap();
}
