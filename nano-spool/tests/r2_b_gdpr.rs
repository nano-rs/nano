// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 lane B: physical GDPR erasure (R1 A6.1 "Phase 2"). Where does a subject survive?
//!
//! Every `r2_bug_*` test asserts the CORRECT behavior (the subject marker is gone everywhere) and
//! prints where it was still found. Tests without `bug` in the name are expected to pass.

use nano_spool::ingest::{EnrichmentGrant, ParserRegistry};
use nano_spool::storage::live_store::{
    compact_l0_segments_with_options, load_prevalence_snapshot, read_all_records_from_segment,
    read_wal_file, reparse_segments_coordinated, run_cold_tier_cycle_coordinated,
    save_gdpr_erasure_rules, write_segment_atomic_with_sidecar, ColdEligibleTiers,
    ColdTierOptions, CompactionOptions, GdprErasureMode, GdprErasureRule, LiveIngestConfig,
    LiveIngestPipeline, LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry, ReparseOptions,
    TIER_L0, TIER_L2,
};
use nano_spool::storage::object_store::ColdTierConfig;
use nano_spool::storage::{SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const TENANT: &str = "tenant-r2b-gdpr";
const EMAIL: &str = "zq.erase.me.7731@r2b-subject.example";
const IP: &str = "44.203.77.91";
const MS_PER_DAY: i64 = 86_400_000;

fn watchdog(secs: u64) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(secs));
        eprintln!("R2B watchdog: test exceeded {secs}s, aborting");
        std::process::abort();
    });
}

/// variant 0: subject in the 8 identity paths + raw_data + message + unmapped (the covered set).
/// variant 1: subject ONLY in other, perfectly ordinary OCSF fields. raw_data does not carry it.
/// variant 2: unrelated row.
fn mk_rec(ts: i64, seed: u64, variant: u8, class_uid: u32) -> OcsfRecord {
    let id = mint_uuidv8(ts, class_uid, 1, seed);
    let payload = match variant {
        0 => json!({
            "class_uid": class_uid, "category_uid": 3, "activity_id": 1, "time": ts,
            "device": { "hostname": format!("host-{}", seed % 7) },
            "user": { "name": "zq.erase.me.7731", "email_addr": EMAIL },
            "src_endpoint": { "ip": IP },
            "dst_endpoint": { "ip": IP },
            "message": format!("login by {EMAIL} from {IP}"),
            "raw_data": format!("seed={seed} user={EMAIL} src={IP}"),
            "unmapped": { "note": format!("contact {EMAIL}") },
            "metadata": { "version": "1.10.0", "uid": uuid::Uuid::from_bytes(id).to_string() }
        }),
        1 => json!({
            "class_uid": class_uid, "category_uid": 3, "activity_id": 1, "time": ts,
            "device": { "hostname": format!("host-{}", seed % 7), "ip": IP },
            "user": { "name": "svc-mailer", "full_name": format!("Zed Q <{EMAIL}>") },
            "process": { "name": "sendmail", "cmd_line": format!("sendmail -f {EMAIL} -S {IP}") },
            "http_request": { "url": { "url_string": format!("https://app.example/reset?u={EMAIL}") } },
            "email": { "from": EMAIL, "to": ["ops@corp.example"] },
            "src_endpoint": { "ip": "10.0.0.5", "hostname": format!("laptop-of-{EMAIL}") },
            "observables": [ { "name": "email", "type_id": 5, "value": EMAIL }, { "name": "ip", "type_id": 2, "value": IP } ],
            "raw_data": format!("seed={seed} opaque-binary-frame"),
            "metadata": { "version": "1.10.0", "uid": uuid::Uuid::from_bytes(id).to_string() }
        }),
        _ => json!({
            "class_uid": class_uid, "category_uid": 3, "activity_id": 1, "time": ts,
            "device": { "hostname": format!("host-{}", seed % 7) },
            "user": { "name": "someone.else", "email_addr": "someone.else@corp.example" },
            "src_endpoint": { "ip": "10.0.0.9" },
            "dst_endpoint": { "ip": "8.8.4.4" },
            "raw_data": format!("seed={seed} user=someone.else@corp.example"),
            "metadata": { "version": "1.10.0", "uid": uuid::Uuid::from_bytes(id).to_string() }
        }),
    };
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    let mut rec = OcsfRecord {
        id,
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "r2b_gdpr".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    };
    rec.stamp_authoritative_tenant_id(TENANT);
    rec
}

fn contains(hay: &[u8], needle: &str) -> bool {
    let n = needle.as_bytes();
    hay.len() >= n.len() && hay.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.filter_map(Result::ok) {
        let p = ent.path();
        if p.is_dir() {
            walk(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

/// Every place under `roots` where the subject email or IP can still be read, either as raw bytes
/// or after decoding the file with the product's own reader. Returns "relpath [how] what".
fn find_subject<P: AsRef<Path>>(roots: &[P]) -> Vec<String> {
    let mut hits = Vec::new();
    for root in roots {
        let root = root.as_ref();
        let mut files = Vec::new();
        walk(root, &mut files);
        files.sort();
        for p in files {
            let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string();
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if name == "gdpr_erasure_rules.json" {
                continue; // the rule itself necessarily names the subject (reported separately)
            }
            let bytes = fs::read(&p).unwrap_or_default();
            let mut what = Vec::new();
            if contains(&bytes, EMAIL) {
                what.push("raw-bytes:email");
            }
            if contains(&bytes, IP) {
                what.push("raw-bytes:ip");
            }
            let decoded: Option<String> = if name.ends_with(".seg") {
                SegmentReader::open_local(&p)
                    .ok()
                    .and_then(|r| read_all_records_from_segment(&r).ok())
                    .map(|recs| serde_json::to_string(&recs).unwrap_or_default())
            } else if rel.starts_with("wal/") || rel.contains("/wal/") {
                read_wal_file(&p).ok().map(|w| serde_json::to_string(&w.batches).unwrap_or_default())
            } else if name.starts_with("prevalence") {
                load_prevalence_snapshot(&p).ok().map(|s| format!("{s:?}"))
            } else if name.ends_with(".parquet") {
                parquet_to_text(&p)
            } else {
                None
            };
            if let Some(d) = decoded {
                if contains(d.as_bytes(), EMAIL) {
                    what.push("decoded:email");
                }
                if contains(d.as_bytes(), IP) {
                    what.push("decoded:ip");
                }
            }
            if !what.is_empty() {
                hits.push(format!("{rel} [{}]", what.join(",")));
            }
        }
    }
    hits
}

fn parquet_to_text(p: &Path) -> Option<String> {
    let conn = duckdb::Connection::open_in_memory().ok()?;
    let out = p.with_extension("r2b_dump.json");
    let sql = format!(
        "COPY (SELECT * FROM read_parquet('{}')) TO '{}' (FORMAT JSON)",
        p.display(),
        out.display()
    );
    conn.execute_batch(&sql).ok()?;
    let s = fs::read_to_string(&out).ok();
    let _ = fs::remove_file(&out);
    s
}

/// Which JSON leaf paths of the decoded hot records still carry the subject.
fn leaf_paths_with_subject(dir: &Path) -> Vec<String> {
    fn rec(v: &serde_json::Value, path: &str, out: &mut std::collections::BTreeSet<String>) {
        match v {
            serde_json::Value::String(s) => {
                let l = s.to_ascii_lowercase();
                if l.contains(EMAIL) || l.contains(IP) {
                    out.insert(path.to_string());
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| rec(x, &format!("{path}[]"), out)),
            serde_json::Value::Object(m) => {
                m.iter().for_each(|(k, x)| rec(x, &format!("{path}.{k}"), out))
            }
            _ => {}
        }
    }
    let mut out = std::collections::BTreeSet::new();
    let mut files = Vec::new();
    walk(dir, &mut files);
    for p in files.iter().filter(|p| p.extension().is_some_and(|e| e == "seg")) {
        if let Ok(r) = SegmentReader::open_local(p) {
            for r in read_all_records_from_segment(&r).unwrap_or_default() {
                rec(&r.payload, "", &mut out);
            }
        }
    }
    out.into_iter().collect()
}

fn rule(mode: GdprErasureMode) -> Vec<GdprErasureRule> {
    vec![GdprErasureRule { rule_id: String::new(), subject_lengths: Vec::new(),
        tenant_id: TENANT.to_string(),
        subject_values: vec![EMAIL.to_string(), IP.to_string()],
        subject_hashes: vec![],
        created_at_ms: 0,
        mode,
        subject_hash_alg: None,
    }]
}

fn write_seg(
    coord: &ManifestCoordinator,
    seg_id: &str,
    tenant: &str,
    tier: &str,
    recs: Vec<OcsfRecord>,
) -> PathBuf {
    let dir = coord.data_dir().to_path_buf();
    let file_name = format!("{seg_id}.seg");
    let path = dir.join(&file_name);
    let cfg = WriterConfig {
        segment_id: seg_id.to_string(),
        tenant_id: tenant.to_string(),
        logical_path: Some(path.to_string_lossy().into_owned()),
        ..WriterConfig::default()
    };
    let (meta, _) = write_segment_atomic_with_sidecar(&path, recs, cfg).unwrap();
    coord.commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, tier), None).unwrap();
    path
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

// ---------------------------------------------------------------------------------------------
// 1. Field coverage: both modes, on a plain hot segment.
// ---------------------------------------------------------------------------------------------

#[test]
fn r2_bug_gdpr_redact_mode_scrubs_every_field() {
    watchdog(120);
    let tmp = tempfile::tempdir().unwrap();
    let coord = ManifestCoordinator::open(tmp.path()).unwrap();
    let ts = chrono::Utc::now().timestamp_millis() - 60_000;
    let recs: Vec<OcsfRecord> = (0..30).map(|i| mk_rec(ts + i as i64, i, (i % 3) as u8, 3002)).collect();
    write_seg(&coord, "l1_r2b_fields", TENANT, "l1", recs);
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rule(GdprErasureMode::RedactFields), 0).unwrap();
    let hits = find_subject(&[tmp.path()]);
    let leafs = leaf_paths_with_subject(tmp.path());
    println!("R2B gdpr redact: report rows_scanned={} rows_redacted={} rewritten={} errors={:?}", rep.rows_scanned, rep.rows_redacted, rep.segments_rewritten, rep.errors);
    println!("R2B gdpr redact: files still holding the subject: {hits:#?}");
    println!("R2B gdpr redact: OCSF leaf paths still holding the subject: {leafs:#?}");
    assert!(hits.is_empty(), "RedactFields left the subject readable in {} file(s); fields: {leafs:?}", hits.len());
}

#[test]
fn r2_bug_gdpr_drop_mode_drops_every_row_naming_the_subject() {
    watchdog(120);
    let tmp = tempfile::tempdir().unwrap();
    let coord = ManifestCoordinator::open(tmp.path()).unwrap();
    let ts = chrono::Utc::now().timestamp_millis() - 60_000;
    let recs: Vec<OcsfRecord> = (0..30).map(|i| mk_rec(ts + i as i64, i, (i % 3) as u8, 3002)).collect();
    write_seg(&coord, "l1_r2b_fields", TENANT, "l1", recs);
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rule(GdprErasureMode::DropMatchingRows), 0).unwrap();
    let hits = find_subject(&[tmp.path()]);
    let leafs = leaf_paths_with_subject(tmp.path());
    println!("R2B gdpr drop: report rows_scanned={} rows_dropped={} (30 rows: 10 covered-field rows, 10 other-field rows, 10 unrelated)", rep.rows_scanned, rep.rows_dropped);
    println!("R2B gdpr drop: files still holding the subject: {hits:#?}");
    println!("R2B gdpr drop: OCSF leaf paths still holding the subject: {leafs:#?}");
    assert_eq!(rep.rows_dropped, 20, "only {} of 20 rows naming the subject were dropped", rep.rows_dropped);
    assert!(hits.is_empty());
}

// ---------------------------------------------------------------------------------------------
// 2. WAL, flush buffer, crash replay.
// ---------------------------------------------------------------------------------------------

#[test]
fn r2_bug_gdpr_wal_buffer_and_crash_replay_do_not_keep_or_resurrect_subject() {
    watchdog(240);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    let img = tmp.path().join("crash_image");
    fs::create_dir_all(&dir).unwrap();
    let (sink, handle) =
        LiveIngestPipeline::start_fallible(pipe_cfg(&dir), None, EnrichmentGrant::disabled()).unwrap();
    let coord = Arc::clone(handle.manifest_coordinator());
    let ts = chrono::Utc::now().timestamp_millis() - 60_000;

    // Batch 1 is flushed to a segment. Batch 2 is acked (WAL fsynced) but still in the flush buffer.
    sink((0..20).map(|i| mk_rec(ts + i as i64, i, 0, 3002)).collect()).unwrap();
    handle.flush_now().unwrap();
    sink((100..120).map(|i| mk_rec(ts + i as i64, i, 0, 3002)).collect()).unwrap();
    println!("R2B gdpr wal: before erasure segments={} ", coord.snapshot().segments.len());

    // Erasure request arrives now.
    let rules = rule(GdprErasureMode::DropMatchingRows);
    save_gdpr_erasure_rules(&dir, &rules).unwrap();
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
    println!("R2B gdpr wal: purge report rows_dropped={} segments_fully_dropped={} errors={:?}", rep.rows_dropped, rep.segments_fully_dropped, rep.errors);

    let hits_after_purge = find_subject(&[&dir]);
    println!("R2B gdpr wal: (a) on disk right after a 'completed' erasure: {hits_after_purge:#?}");

    // Crash image taken after the erasure "completed".
    copy_tree(&dir, &img);

    // (b) The live process flushes its buffer (normal 2 s timer in production).
    handle.flush_now().unwrap();
    let snap = coord.snapshot();
    let hits_after_flush = find_subject(&[&dir]);
    println!("R2B gdpr wal: (b) after the next flush: live segments={} rows={} hits={hits_after_flush:#?}", snap.segments.len(), snap.total_rows());
    // (b2) Does L0 compaction (which loads gdpr_erasure_rules.json) clean it up?
    write_seg(&coord, "l0_r2b_filler_a", TENANT, TIER_L0, (500..505).map(|i| mk_rec(ts + i as i64, i, 2, 3002)).collect());
    write_seg(&coord, "l0_r2b_filler_b", TENANT, TIER_L0, (600..605).map(|i| mk_rec(ts + i as i64, i, 2, 3002)).collect());
    let crep = compact_l0_segments_with_options(&coord, 2, &CompactionOptions { gc_grace_secs: 0, ..CompactionOptions::default() }).unwrap();
    let seg_hits_after_compact: Vec<String> = find_subject(&[&dir]).into_iter().filter(|h| h.contains(".seg")).collect();
    println!("R2B gdpr wal: (b2) after L0 compaction (groups_compacted={}): .seg hits={seg_hits_after_compact:#?}", crep.groups_compacted);
    drop(sink);
    handle.shutdown().unwrap();

    // (c) Crash + restart from the post-erasure image: WAL recovery replays batch 2.
    let (sink2, handle2) =
        LiveIngestPipeline::start_fallible(pipe_cfg(&img), None, EnrichmentGrant::disabled()).unwrap();
    println!("R2B gdpr wal: (c) restart recovery report: {:?}", handle2.recovery_report());
    let _ = handle2.flush_now();
    let snap2 = handle2.manifest_coordinator().snapshot();
    drop(sink2);
    handle2.shutdown().unwrap();
    let hits_after_restart: Vec<String> = find_subject(&[&img]).into_iter().filter(|h| h.contains(".seg")).collect();
    println!("R2B gdpr wal: (c) after crash-restart: live segments={} rows={} .seg hits={hits_after_restart:#?}", snap2.segments.len(), snap2.total_rows());

    assert!(hits_after_purge.is_empty(), "(a) subject still on disk right after erasure: {hits_after_purge:?}");
    assert!(hits_after_flush.is_empty(), "(b) subject re-materialized by the next flush: {hits_after_flush:?}");
    assert!(hits_after_restart.is_empty(), "(c) WAL replay resurrected the subject: {hits_after_restart:?}");
}

// ---------------------------------------------------------------------------------------------
// 3. Cold Parquet tier.
// ---------------------------------------------------------------------------------------------

#[test]
fn r2_bug_gdpr_cold_parquet_objects_are_erased() {
    watchdog(240);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    let cold = tmp.path().join("cold");
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(&cold).unwrap();
    let coord = ManifestCoordinator::open(&dir).unwrap();
    let now = chrono::Utc::now().timestamp_millis();
    let old_ts = now - 40 * MS_PER_DAY;
    write_seg(&coord, "l2_r2b_old", TENANT, TIER_L2, (0..20).map(|i| mk_rec(old_ts + i as i64, i, (i % 3) as u8, 3002)).collect());

    let cold_cfg = ColdTierConfig::local(&cold, 1, 0);
    let store = cold_cfg.build_object_store().unwrap().expect("local cold store");
    let opts = ColdTierOptions {
        hot_days: 1,
        retention_days: 0,
        gc_grace_secs: 0,
        eligible_tiers: ColdEligibleTiers::AnyTier,
        sparse_promote_age_secs: 0,
    };
    let trep = run_cold_tier_cycle_coordinated(&coord, &cold_cfg, store.as_ref(), &opts, now).unwrap();
    let snap = coord.snapshot();
    println!("R2B gdpr cold: tiered={} failed={} hot segments={} cold segments={}", trep.segments_tiered, trep.segments_failed, snap.segments.len(), snap.cold_segments.len());
    assert_eq!(snap.cold_segments.len(), 1, "setup: segment must be cold before erasure");

    let rules = rule(GdprErasureMode::DropMatchingRows);
    save_gdpr_erasure_rules(&dir, &rules).unwrap();
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
    println!("R2B gdpr cold: purge report scanned={} rows_scanned={} rows_dropped={} errors={:?}", rep.segments_scanned, rep.rows_scanned, rep.rows_dropped, rep.errors);
    let hits = find_subject(&[&dir, &cold]);
    println!("R2B gdpr cold: files still holding the subject after erasure: {hits:#?}");
    assert!(hits.is_empty(), "cold tier still holds the subject: {hits:?}");
}

// ---------------------------------------------------------------------------------------------
// 4. Prevalence snapshot.
// ---------------------------------------------------------------------------------------------

#[test]
fn r2_bug_gdpr_prevalence_snapshot_is_scrubbed() {
    watchdog(240);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    fs::create_dir_all(&dir).unwrap();
    let (sink, handle) =
        LiveIngestPipeline::start_fallible(pipe_cfg(&dir), None, EnrichmentGrant::disabled()).unwrap();
    let coord = Arc::clone(handle.manifest_coordinator());
    let ts = chrono::Utc::now().timestamp_millis() - 60_000;
    // class 4001 network activity so dst_endpoint.ip feeds prevalence.
    sink((0..40).map(|i| mk_rec(ts + i as i64, i, 0, 4001)).collect()).unwrap();
    handle.flush_now().unwrap();
    let rules = rule(GdprErasureMode::DropMatchingRows);
    save_gdpr_erasure_rules(&dir, &rules).unwrap();
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
    let _ = handle.flush_now();
    drop(sink);
    handle.shutdown().unwrap();
    let hits = find_subject(&[&dir]);
    let prev_files: Vec<String> = fs::read_dir(&dir).unwrap().filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.starts_with("prevalence")).collect();
    println!("R2B gdpr prevalence: rows_dropped={} prevalence files={prev_files:?} hits after erasure + clean shutdown: {hits:#?}", rep.rows_dropped);
    assert!(!hits.iter().any(|h| h.starts_with("prevalence")), "prevalence snapshot still lists the erased subject IP: {hits:?}");
    assert!(hits.is_empty(), "subject still on disk after erasure + clean shutdown: {hits:?}");
}

// ---------------------------------------------------------------------------------------------
// 5. Default 30 s tombstone grace, then manifest loss ("catalog rebuild").
// ---------------------------------------------------------------------------------------------

#[test]
fn r2_bug_gdpr_grace_tombstone_and_manifest_rebuild_do_not_resurrect() {
    watchdog(120);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let coord = ManifestCoordinator::open(dir).unwrap();
    let ts = chrono::Utc::now().timestamp_millis() - 60_000;
    write_seg(&coord, "l1_r2b_grace", TENANT, "l1", (0..30).map(|i| mk_rec(ts + i as i64, i, if i % 2 == 0 { 0 } else { 2 }, 3002)).collect());
    // The product default gc grace is 30 s (DEFAULT_GC_GRACE_SECS); operators raise it.
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rule(GdprErasureMode::DropMatchingRows), 3600).unwrap();
    let hits = find_subject(&[dir]);
    let snap = coord.snapshot();
    println!("R2B gdpr grace: rows_dropped={} tombstoned={} unlinked={} live rows={} pending_delete={} hits={hits:#?}", rep.rows_dropped, rep.old_segments_tombstoned, rep.old_segments_unlinked, snap.total_rows(), snap.pending_delete.len());
    drop(coord);

    // "Catalog rebuild": manifest.json and its delta log are lost or restored from nothing.
    let _ = fs::remove_file(dir.join("manifest.json"));
    let _ = fs::remove_file(dir.join("manifest.deltas.jsonl"));
    let coord2 = ManifestCoordinator::open(dir).unwrap();
    let snap2 = coord2.snapshot();
    let mut live_rows_with_subject = 0usize;
    let mut live_rows = 0usize;
    for e in &snap2.segments {
        let r = SegmentReader::open_local(dir.join(&e.file_name)).unwrap();
        for rec in read_all_records_from_segment(&r).unwrap() {
            live_rows += 1;
            if serde_json::to_string(&rec.payload).unwrap().contains(EMAIL) {
                live_rows_with_subject += 1;
            }
        }
    }
    println!("R2B gdpr grace: after manifest rebuild live segments={} live rows={live_rows} (15 expected) live rows naming the subject={live_rows_with_subject}", snap2.segments.len());
    assert_eq!(live_rows_with_subject, 0, "manifest rebuild made {live_rows_with_subject} erased rows queryable again");
    assert_eq!(live_rows, 15, "manifest rebuild produced duplicates: {live_rows} live rows, 15 expected");
    assert!(hits.is_empty(), "erased segment kept on disk during grace: {hits:?}");
}

// ---------------------------------------------------------------------------------------------
// 6. One erasure pass racing reparse: the CAS loser is silently skipped.
// ---------------------------------------------------------------------------------------------

const VRL: &str = r#"
    raw_str = string!(.message)
    .class_uid = 3002
    .category_uid = 3
    .activity_id = 1
    .type_uid = 300201
    .status_id = 1
    .raw_data = raw_str
"#;

fn mk_class0(ts: i64, seed: u64, with_subject: bool) -> OcsfRecord {
    let id = mint_uuidv8(ts, 0, 1, seed);
    let raw = if with_subject {
        format!("seed={seed} login user={EMAIL} src={IP}")
    } else {
        format!("seed={seed} login user=nobody@corp.example src=10.1.1.1")
    };
    let mut rec = OcsfRecord {
        id,
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 0,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 0,
        source_type: "r2b_gdpr_src".to_string(),
        payload: json!({ "class_uid": 0, "raw_data": raw, "metadata": { "uid": uuid::Uuid::from_bytes(id).to_string() } }),
        wire_bytes: raw.len(),
        matched_rule_ids: Vec::new(),
    };
    rec.stamp_authoritative_tenant_id(TENANT);
    rec
}

#[test]
fn r2_bug_gdpr_single_purge_racing_reparse_erases_everything_or_reports_it() {
    watchdog(300);
    let segs = 150usize;
    let rounds = 4usize;
    let mut worst = (0usize, 0usize, 0usize);
    for round in 0..rounds {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let coord = Arc::new(ManifestCoordinator::open(&dir).unwrap());
        let registry = Arc::new(ParserRegistry::new());
        registry.hot_swap_parser_for_tenant(TENANT, "r2b_gdpr_src", VRL, "1.10.0", &[], None).unwrap();
        let ts = chrono::Utc::now().timestamp_millis() - 600_000;
        for s in 0..segs {
            let recs = (0..8u64).map(|i| mk_class0(ts + (s * 10) as i64 + i as i64, (s as u64) * 100 + i, i == 3)).collect();
            write_seg(&coord, &format!("l0_r2b_race_{s:04}"), TENANT, TIER_L0, recs);
        }
        let go = Arc::new(AtomicBool::new(false));
        let t_reparse = {
            let (coord, registry, go) = (Arc::clone(&coord), Arc::clone(&registry), Arc::clone(&go));
            std::thread::spawn(move || {
                while !go.load(Ordering::SeqCst) {
                    std::hint::spin_loop();
                }
                let opts = ReparseOptions { tenant_id: Some(TENANT.to_string()), gc_grace_secs: 0, ..ReparseOptions::default() };
                reparse_segments_coordinated(&coord, &registry, &opts).map(|r| r.segments_replaced).unwrap_or(0)
            })
        };
        let t_purge = {
            let (coord, go) = (Arc::clone(&coord), Arc::clone(&go));
            std::thread::spawn(move || {
                while !go.load(Ordering::SeqCst) {
                    std::hint::spin_loop();
                }
                LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rule(GdprErasureMode::DropMatchingRows), 0).unwrap()
            })
        };
        go.store(true, Ordering::SeqCst);
        let replaced = t_reparse.join().unwrap();
        let rep = t_purge.join().unwrap();
        let hits: Vec<String> = find_subject(&[&dir]).into_iter().filter(|h| h.contains(".seg")).collect();
        println!(
            "R2B gdpr race round {round}: reparse replaced {replaced} segs; purge said scanned={} rewritten={} rows_dropped={} errors={} ; segment files still holding the subject afterwards={}",
            rep.segments_scanned, rep.segments_rewritten, rep.rows_dropped, rep.errors.len(), hits.len()
        );
        if hits.len() > worst.0 {
            worst = (hits.len(), rep.rows_dropped as usize, rep.errors.len());
        }
    }
    println!("R2B gdpr race: worst round left the subject in {} of {segs} segments while the purge report showed rows_dropped={} errors={}", worst.0, worst.1, worst.2);
    assert!(worst.0 == 0 || worst.2 > 0, "a one-shot erasure racing a reparse silently skipped {} segments (report had no errors)", worst.0);
}

// ---------------------------------------------------------------------------------------------
// 7. Things expected to hold: reparse and compaction after a completed erasure; tenant scoping.
// ---------------------------------------------------------------------------------------------

#[test]
fn r2_gdpr_reparse_and_compaction_after_erasure_do_not_resurrect_hot_rows() {
    watchdog(180);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let coord = ManifestCoordinator::open(&dir).unwrap();
    let registry = ParserRegistry::new();
    registry.hot_swap_parser_for_tenant(TENANT, "r2b_gdpr_src", VRL, "1.10.0", &[], None).unwrap();
    let ts = chrono::Utc::now().timestamp_millis() - 600_000;
    for s in 0..6usize {
        let recs = (0..8u64).map(|i| mk_class0(ts + (s * 10) as i64 + i as i64, (s as u64) * 100 + i, i == 3)).collect();
        write_seg(&coord, &format!("l0_r2b_post_{s:04}"), TENANT, TIER_L0, recs);
    }
    // Same subject in another tenant: must stay.
    write_seg(&coord, "l0_r2b_other_tenant", "tenant-other", TIER_L0, (0..4u64).map(|i| { let mut r = mk_class0(ts + i as i64, 9000 + i, true); r.stamp_authoritative_tenant_id("tenant-other"); r }).collect());
    for mode in [GdprErasureMode::RedactFields, GdprErasureMode::DropMatchingRows] {
        let rules = rule(mode);
        save_gdpr_erasure_rules(&dir, &rules).unwrap();
        let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
        let rrep = reparse_segments_coordinated(&coord, &registry, &ReparseOptions { tenant_id: Some(TENANT.to_string()), gc_grace_secs: 0, ..ReparseOptions::default() }).unwrap();
        let crep = compact_l0_segments_with_options(&coord, 2, &CompactionOptions { gc_grace_secs: 0, ..CompactionOptions::default() }).unwrap();
        let snap = coord.snapshot();
        let mut tenant_hits = 0usize;
        let mut other_rows = 0usize;
        for e in &snap.segments {
            let r = SegmentReader::open_local(dir.join(&e.file_name)).unwrap();
            for rec in read_all_records_from_segment(&r).unwrap() {
                let s = serde_json::to_string(&rec.payload).unwrap();
                if e.tenant_id == TENANT && (s.contains(EMAIL) || s.contains(IP)) {
                    tenant_hits += 1;
                }
                if e.tenant_id == "tenant-other" && s.contains(EMAIL) {
                    other_rows += 1;
                }
            }
        }
        println!("R2B gdpr post ({mode:?}): purge dropped={} redacted={}; reparse replaced={}; compaction groups={}; tenant rows naming subject={tenant_hits}; other-tenant rows kept={other_rows}", rep.rows_dropped, rep.rows_redacted, rrep.segments_replaced, crep.groups_compacted);
        assert_eq!(tenant_hits, 0, "reparse or compaction resurrected the subject after {mode:?}");
        assert_eq!(other_rows, 4, "erasure crossed the tenant boundary");
    }
}

/// Default-tenant segments: a rule with tenant "default" must reach them (holds at f0cd205f3a;
/// a rule with an empty tenant is discarded by `CompiledGdprRules::compile`).
#[test]
fn r2_gdpr_default_tenant_segments_can_be_erased() {
    watchdog(120);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    fs::create_dir_all(&dir).unwrap();
    let mut cfg = pipe_cfg(&dir);
    cfg.tenant_id = LiveIngestConfig::new(&dir).tenant_id; // product default tenant
    let default_tenant = cfg.tenant_id.clone();
    let (sink, handle) = LiveIngestPipeline::start_fallible(cfg, None, EnrichmentGrant::disabled()).unwrap();
    let coord = Arc::clone(handle.manifest_coordinator());
    let ts = chrono::Utc::now().timestamp_millis() - 60_000;
    // Records as the single-tenant ingest path produces them: no explicit tenant stamp.
    sink((0..10).map(|i| { let mut r = mk_rec(ts + i as i64, i, 0, 3002); r.stamp_authoritative_tenant_id(""); r }).collect()).unwrap();
    handle.flush_now().unwrap();
    let seg_tenants: Vec<String> = coord.snapshot().segments.iter().map(|s| s.tenant_id.clone()).collect();
    let mut dropped = Vec::new();
    for t in [default_tenant.as_str(), "", "default"] {
        let rules = vec![GdprErasureRule { rule_id: String::new(), subject_lengths: Vec::new(), tenant_id: t.to_string(), subject_values: vec![EMAIL.to_string(), IP.to_string()], subject_hashes: vec![], created_at_ms: 0, mode: GdprErasureMode::DropMatchingRows, subject_hash_alg: None }];
        let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
        dropped.push((t.to_string(), rep.rows_dropped, rep.segments_scanned));
    }
    drop(sink);
    handle.shutdown().unwrap();
    let hits: Vec<String> = find_subject(&[&dir]).into_iter().filter(|h| h.contains(".seg")).collect();
    println!("R2B gdpr default tenant: config default tenant={default_tenant:?} manifest segment tenant ids={seg_tenants:?} per-rule-tenant (tenant, rows_dropped, segments_scanned)={dropped:?} remaining .seg hits={hits:?}");
    assert!(hits.is_empty(), "no rule tenant id could erase default-tenant segments: {dropped:?}");
}
