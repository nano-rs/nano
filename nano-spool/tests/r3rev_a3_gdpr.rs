// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 adversarial review, lane a3: GDPR erasure (hash-only rules, auto-prune, multi-VM).
//!
//! Every rule here is built the way the API worker sends it (round 3 #7): subject SHA-256 +
//! byte length only, no plaintext, created "now", mode as noted. `r3_bug_*` tests assert the
//! correct behavior and are expected to FAIL on the reviewed HEAD; `r3_ok_*` tests are attacks
//! the code withstood (or measurements).

use nano_spool::storage::catalog::{
    CatalogFilter, InMemorySegmentCatalog, NvmeLruCache, SegmentCatalog,
};
use nano_spool::storage::live_store::{
    compact_l0_segments_with_options, decode_prevalence_snapshot_bytes,
    encode_prevalence_snapshot_bytes, gdpr_subject_hash, read_all_records_from_segment,
    write_segment_atomic_with_sidecar, CompactionOptions, GdprErasureMode, GdprErasureRule,
    LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry, TIER_L0,
};
use nano_spool::storage::multivm::{MultiVmFlusherConfig, MultiVmIngestFlusher};
use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
use nano_spool::storage::{SegmentReader, WriterConfig, DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY};
use nano_spool::types::{
    mint_uuidv8, OcsfRecord, OcsfVersion, PrevalenceEntityKind, PrevalenceRecord,
    PrevalenceSnapshot,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn watchdog(secs: u64) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(secs));
        eprintln!("R3A3 watchdog: test exceeded {secs}s, aborting");
        std::process::abort();
    });
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// The rule exactly as `run_nanostore_gdpr_jobs_once` sends it: hash + length, no plaintext.
fn api_rule(tenant: &str, subject: &str, mode: GdprErasureMode) -> GdprErasureRule {
    GdprErasureRule {
        rule_id: String::new(),
        tenant_id: tenant.to_string(),
        subject_values: Vec::new(),
        subject_hashes: vec![gdpr_subject_hash(subject)],
        subject_lengths: vec![subject.trim().to_ascii_lowercase().len()],
        created_at_ms: now_ms(),
        mode,
        subject_hash_alg: None,
    }
}

fn rec(tenant: &str, ts: i64, seed: u64, payload: Value) -> OcsfRecord {
    let id = mint_uuidv8(ts, 3002, 1, seed);
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    let mut r = OcsfRecord {
        id,
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 3002,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "r3a3".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    };
    r.stamp_authoritative_tenant_id(tenant);
    r
}

fn write_seg(coord: &ManifestCoordinator, seg_id: &str, tenant: &str, tier: &str, recs: Vec<OcsfRecord>) {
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
}

/// Decoded payloads of every live segment of `tenant`.
fn live_payloads(coord: &ManifestCoordinator, tenant: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for e in &coord.snapshot().segments {
        if e.tenant_id != tenant {
            continue;
        }
        let r = SegmentReader::open_local(coord.data_dir().join(&e.file_name)).unwrap();
        for rec in read_all_records_from_segment(&r).unwrap() {
            out.push(rec.payload);
        }
    }
    out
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

/// Files under `root` whose bytes or decoded `.seg` content still hold `needle` (ASCII CI).
fn files_holding(root: &Path, needle: &str) -> Vec<String> {
    let n = needle.to_ascii_lowercase();
    let mut files = Vec::new();
    walk(root, &mut files);
    let mut hits = Vec::new();
    for p in files {
        let bytes = fs::read(&p).unwrap_or_default();
        let mut hit = String::from_utf8_lossy(&bytes).to_ascii_lowercase().contains(&n);
        if !hit {
            if let Ok(r) = SegmentReader::open_local(&p) {
                if let Ok(recs) = read_all_records_from_segment(&r) {
                    hit = serde_json::to_string(&recs).unwrap().to_ascii_lowercase().contains(&n);
                }
            }
        }
        if hit {
            hits.push(p.strip_prefix(root).unwrap_or(&p).display().to_string());
        }
    }
    hits
}

// ---------------------------------------------------------------------------------------------
// 1. Hashed whole-token matcher vs realistic encodings of the same subject.
// ---------------------------------------------------------------------------------------------

struct Case {
    name: &'static str,
    subject: &'static str,
    /// The event (built around the stored form of the subject).
    payload: Value,
    /// The stored form of the subject that must not survive (ASCII case-insensitive search of
    /// the decoded payload JSON).
    residue: &'static str,
}

fn run_cases(cases: Vec<Case>) -> Vec<(String, bool, String)> {
    let tmp = tempfile::tempdir().unwrap();
    let coord = ManifestCoordinator::open(tmp.path()).unwrap();
    let ts = now_ms() - 60_000;
    let mut rules = Vec::new();
    for (i, c) in cases.iter().enumerate() {
        let tenant = format!("t-case-{i}");
        write_seg(&coord, &format!("l1_case_{i}"), &tenant, "l1", vec![rec(&tenant, ts, i as u64, c.payload.clone())]);
        rules.push(api_rule(&tenant, c.subject, GdprErasureMode::RedactFields));
    }
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
    assert!(rep.errors.is_empty(), "purge errors: {:?}", rep.errors);
    let mut out = Vec::new();
    for (i, c) in cases.iter().enumerate() {
        let tenant = format!("t-case-{i}");
        let after = serde_json::to_string(&live_payloads(&coord, &tenant)).unwrap();
        // Search for the residue in the JSON-decoded strings (not the escaped JSON text): the
        // residue is written in plain text, so compare against a de-escaped view as well.
        let survived = after.to_ascii_lowercase().contains(&c.residue.to_ascii_lowercase())
            || unescape_json_strings(&live_payloads(&coord, &tenant)).to_ascii_lowercase().contains(&c.residue.to_ascii_lowercase());
        // NAN-6332: what stays is never silent.
        assert!(
            !survived || rep.unclear_segment_ids.contains(&format!("l1_case_{i}")),
            "{}: left without being counted",
            c.name
        );
        out.push((c.name.to_string(), survived, after));
    }
    out
}

fn unescape_json_strings(vals: &[Value]) -> String {
    fn rec(v: &Value, out: &mut String) {
        match v {
            Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            Value::Array(a) => a.iter().for_each(|x| rec(x, out)),
            Value::Object(m) => m.iter().for_each(|(k, x)| {
                out.push_str(k);
                out.push('\n');
                rec(x, out)
            }),
            Value::Number(n) => {
                out.push_str(&n.to_string());
                out.push('\n');
            }
            _ => {}
        }
    }
    let mut s = String::new();
    vals.iter().for_each(|v| rec(v, &mut s));
    s
}

const EMAIL: &str = "jane.doe@example.com";

#[test]
fn r3_bug_hash_matcher_misses_realistic_encodings_of_the_subject() {
    watchdog(120);
    let nfd = "jose\u{0301}.garci\u{0301}a@example.es"; // NFD of josé.garcía@example.es
    let cases = vec![
        Case { name: "percent-encoded @ in URL", subject: EMAIL,
            payload: json!({"http_request": {"url": {"url_string": "https://app.example/reset?u=jane.doe%40example.com"}}}),
            residue: "jane.doe%40example.com" },
        Case { name: "JSON \\u0040 escape inside raw_data", subject: EMAIL,
            payload: json!({"raw_data": "{\"email\":\"jane.doe\\u0040example.com\"}"}),
            residue: "jane.doe\\u0040example.com" },
        Case { name: "non-ASCII uppercase (JÖRG vs jörg)", subject: "jörg.müller@example.de",
            payload: json!({"message": "login JÖRG.MÜLLER@example.de ok"}),
            residue: "MÜLLER@example.de" },
        Case { name: "NFD vs NFC", subject: "josé.garcía@example.es",
            payload: json!({"message": format!("login {nfd} ok")}),
            residue: "example.es" },
        Case { name: "IPv6 expanded vs compressed", subject: "2001:db8::1",
            payload: json!({"message": "conn from 2001:0db8:0000:0000:0000:0000:0000:0001 ok"}),
            residue: "2001:0db8:0000:0000:0000:0000:0000:0001" },
        // R3-a3-3 fix note: a reordered name ("Doe, Jane" for "Jane Doe") is a different
        // identifier, not an encoding of the same one; the request must list it as its own
        // subject. Checked separately below as the documented boundary.
        Case { name: "name with double space", subject: "Jane Doe",
            payload: json!({"message": "owner: Jane  Doe"}),
            residue: "Jane  Doe" },
        Case { name: "subject as a JSON object key", subject: EMAIL,
            payload: json!({"unmapped": {"per_user": {"jane.doe@example.com": {"logins": 3}}}}),
            residue: EMAIL },
        Case { name: "numeric leaf (user.uid as number)", subject: "4815162342",
            payload: json!({"user": {"uid": 4815162342u64}, "message": "x"}),
            residue: "4815162342" },
    ];
    let res = run_cases(cases);
    println!("R3A3 encodings (true = PII survived a verified-clean erasure):");
    for (n, s, _) in &res {
        println!("  {s:5}  {n}");
    }
    // NAN-6332: text that has to be decoded or rewritten to show the subject is unclear. It stays
    // and is counted (`run_cases` checks the count). `%40` is the one exception.
    let survived: Vec<&str> = res.iter().filter(|r| r.1).map(|r| r.0.as_str()).collect();
    assert_eq!(
        survived,
        [
            "JSON \\u0040 escape inside raw_data",
            "non-ASCII uppercase (JÖRG vs jörg)",
            "NFD vs NFC",
            "IPv6 expanded vs compressed",
            "name with double space",
        ]
    );
    // The documented boundary: listing the reordered form as a subject erases it.
    let reordered = run_cases(vec![Case { name: "name in other order, listed as its own subject", subject: "Doe, Jane",
        payload: json!({"message": "ticket for Doe, Jane opened"}), residue: "Doe, Jane" }]);
    assert!(!reordered[0].1, "a listed reordered name must be erased");
}

#[test]
fn r3_ok_hash_matcher_handles_common_forms() {
    watchdog(120);
    let ip = "44.203.77.91";
    let cases = vec![
        Case { name: "mailto:", subject: EMAIL, payload: json!({"message": "<a href=\"mailto:jane.doe@example.com\">"}), residue: EMAIL },
        Case { name: "email in URL query", subject: EMAIL, payload: json!({"http_request": {"url": {"url_string": "https://x/r?u=jane.doe@example.com&x=1"}}}), residue: EMAIL },
        Case { name: "ASCII uppercase", subject: EMAIL, payload: json!({"message": "JANE.DOE@EXAMPLE.COM"}), residue: EMAIL },
        Case { name: "IPv6 uppercase", subject: "2001:db8::1", payload: json!({"message": "from 2001:DB8::1 ok"}), residue: "2001:db8::1" },
        Case { name: "IPv4-mapped IPv6", subject: ip, payload: json!({"src_endpoint": {"ip": "::ffff:44.203.77.91"}}), residue: ip },
        Case { name: "IPv6 zone id", subject: "fe80::1", payload: json!({"message": "link fe80::1%eth0 up"}), residue: "fe80::1%" },
        Case { name: "DOMAIN\\user", subject: "jdoe", payload: json!({"user": {"name": "CORP\\jdoe"}}), residue: "jdoe" },
        Case { name: "nested arrays/objects", subject: EMAIL, payload: json!({"observables": [{"value": [{"deep": "x jane.doe@example.com y"}]}]}), residue: EMAIL },
        Case { name: "unmapped.* and raw_data", subject: EMAIL, payload: json!({"unmapped": {"k": "jane.doe@example.com"}, "raw_data": "u=jane.doe@example.com"}), residue: EMAIL },
        Case { name: "JSON-escaped quotes around it", subject: EMAIL, payload: json!({"raw_data": "{\"u\":\"jane.doe@example.com\"}"}), residue: EMAIL },
    ];
    let res = run_cases(cases);
    println!("R3A3 common forms (true = PII survived):");
    for (n, s, _) in &res {
        println!("  {s:5}  {n}");
    }
    // NAN-6332: a zone ID or a backslash next to the name is unclear; both are counted.
    let survived: Vec<&str> = res.iter().filter(|r| r.1).map(|r| r.0.as_str()).collect();
    assert_eq!(survived, ["IPv6 zone id", "DOMAIN\\user"]);
}

// ---------------------------------------------------------------------------------------------
// 2. False matches: a short username erases parts of other people's data.
// ---------------------------------------------------------------------------------------------

#[test]
fn r3_bug_short_username_erasure_mangles_other_peoples_rows() {
    watchdog(120);
    let tenant = "t-false-match";
    let tmp = tempfile::tempdir().unwrap();
    let coord = ManifestCoordinator::open(tmp.path()).unwrap();
    let ts = now_ms() - 60_000;
    // None of these rows is about the user "john"; they belong to john.smith and johnny.
    let inputs = vec![
        json!({"user": {"name": "john.smith", "email_addr": "john.smith@corp.example"}, "message": "login ok"}),
        json!({"device": {"hostname": "john-pc"}, "process": {"cmd_line": "net user john.smith /domain"}}),
        json!({"message": "password reset for john.smith@corp.example by helpdesk"}),
    ];
    let recs: Vec<OcsfRecord> = inputs.iter().enumerate().map(|(i, p)| rec(tenant, ts + i as i64, i as u64, p.clone())).collect();
    write_seg(&coord, "l1_false", tenant, "l1", recs);
    // Compare with the rows as stored (a stored row gains an empty `metadata` object when the
    // internal tenant stamp is stripped on write, so the input payloads never compare equal).
    let others = live_payloads(&coord, tenant);
    assert_eq!(others.len(), 3);
    for mode in [GdprErasureMode::RedactFields, GdprErasureMode::DropMatchingRows] {
        let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &[api_rule(tenant, "john", mode)], 0).unwrap();
        let after = live_payloads(&coord, tenant);
        println!("R3A3 false match {mode:?}: dropped={} redacted={} rows_after={}", rep.rows_dropped, rep.rows_redacted, after.len());
        for p in &after {
            println!("    {p}");
        }
        let changed = others.iter().filter(|o| !after.contains(o)).count();
        assert_eq!(changed, 0, "{mode:?}: erasing user 'john' changed or dropped {changed} of {} unrelated rows", others.len());
    }
}

/// Wave 6B (a3-6): the narrower boundary still erases `john` where it is the subject: the
/// username field, a standalone token, and a sentence-ending `john.`. `CORP\john` is unclear since
/// NAN-6332: it stays and is counted.
#[test]
fn w6b_short_username_still_matches_its_own_occurrences() {
    watchdog(120);
    let tenant = "t-own";
    let tmp = tempfile::tempdir().unwrap();
    let coord = ManifestCoordinator::open(tmp.path()).unwrap();
    let ts = now_ms() - 60_000;
    let mine = vec![
        json!({"user": {"name": "john"}, "message": "login ok"}),
        json!({"message": "session opened for user john by sshd"}),
        json!({"process": {"cmd_line": "runas /user:CORP\\john cmd"}}),
        json!({"message": "password changed by john."}),
    ];
    let recs: Vec<OcsfRecord> = mine.iter().enumerate().map(|(i, p)| rec(tenant, ts + i as i64, i as u64, p.clone())).collect();
    write_seg(&coord, "l1_own", tenant, "l1", recs);
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &[api_rule(tenant, "john", GdprErasureMode::RedactFields)], 0).unwrap();
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    assert_eq!(rep.rows_redacted, 3, "every row certainly naming john is redacted");
    assert_eq!(rep.rows_unclear, 1, "CORP\\john is counted");
    let after = serde_json::to_string(&live_payloads(&coord, tenant)).unwrap().to_ascii_lowercase();
    assert_eq!(after.matches("john").count(), 1, "{after}");
    assert!(after.contains("corp\\\\john"), "{after}");
}

// ---------------------------------------------------------------------------------------------
// 3. Compaction inputs inside their GC grace are not erased, and a manifest rebuild revives them.
// ---------------------------------------------------------------------------------------------

#[test]
fn r3_bug_compaction_inputs_in_gc_grace_keep_subject_after_complete_erasure() {
    watchdog(180);
    let tenant = "t-grace";
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let coord = ManifestCoordinator::open(&dir).unwrap();
    let ts = now_ms() - 120_000;
    for s in 0..2u64 {
        let recs = (0..4u64)
            .map(|i| rec(tenant, ts + (s * 10 + i) as i64, s * 100 + i, if i == 0 {
                json!({"user": {"email_addr": EMAIL}, "message": format!("login {EMAIL}")})
            } else {
                json!({"user": {"email_addr": "other@corp.example"}, "message": "login other"})
            }))
            .collect();
        write_seg(&coord, &format!("l0_grace_{s}"), tenant, TIER_L0, recs);
    }
    // Operators raise the 30 s default grace for slow readers; one hour here makes it visible.
    let crep = compact_l0_segments_with_options(&coord, 2, &CompactionOptions { gc_grace_secs: 3600, ..CompactionOptions::default() }).unwrap();
    assert_eq!(crep.groups_compacted, 1, "setup: L0 compaction must run");
    let pending = coord.snapshot().pending_delete.len();

    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &[api_rule(tenant, EMAIL, GdprErasureMode::RedactFields)], 0).unwrap();
    let live_hits = serde_json::to_string(&live_payloads(&coord, tenant)).unwrap().contains(EMAIL);
    let disk_hits = files_holding(&dir, EMAIL);
    println!("R3A3 grace: pending_delete={pending} purge errors={:?} (complete={}) rows_redacted={} live rows still naming subject={live_hits} files on disk still holding the subject={disk_hits:?}",
        rep.errors, rep.errors.is_empty(), rep.rows_redacted);
    drop(coord);
    // Manifest lost -> rebuilt from the files on disk.
    let _ = fs::remove_file(dir.join("manifest.json"));
    let _ = fs::remove_file(dir.join("manifest.deltas.jsonl"));
    let coord2 = ManifestCoordinator::open(&dir).unwrap();
    let revived = live_payloads(&coord2, tenant).iter().filter(|p| p.to_string().contains(EMAIL)).count();
    println!("R3A3 grace: after manifest rebuild, live rows naming the subject={revived}");
    assert!(rep.errors.is_empty() && !live_hits, "setup: the erasure must report complete");
    assert!(disk_hits.is_empty(), "erasure reported complete but {} file(s) on disk still hold the subject: {disk_hits:?}", disk_hits.len());
    assert_eq!(revived, 0, "manifest rebuild made {revived} erased rows queryable again");
}

// ---------------------------------------------------------------------------------------------
// 4. Multi-VM: shared prevalence snapshot and search-node NVMe cache.
// ---------------------------------------------------------------------------------------------

fn mv_rec(ts: i64, idx: u64, ip: &str) -> OcsfRecord {
    let payload = json!({
        "class_uid": 4001, "category_uid": 4, "activity_id": 1,
        "user": {"name": format!("user-{idx}")},
        "dst_endpoint": {"ip": ip},
        "raw_data": format!("conn idx={idx} dst={ip}")
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(ts, 4001, 1, idx),
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 4001,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 12,
        source_type: "r3a3_net".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_bug_multivm_erasure_leaves_shared_prevalence_and_search_nvme_cache() {
    watchdog(180);
    let ip = "44.203.77.91";
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
    let node_dir = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    let mut cfg = MultiVmFlusherConfig::new("ingest-a", node_dir.path());
    cfg.uri_base = "rustfs://nanostore".into();
    let node = MultiVmIngestFlusher::open(cfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();
    let ts = now_ms() - 60_000;
    node.ingest_and_flush((0..6).map(|i| mv_rec(ts + i as i64, i, if i == 0 { ip } else { "10.0.0.9" })).collect()).await.unwrap();

    // The compactor's published fleet prevalence (what every ingest and search node syncs).
    let mut tenant_entries = HashMap::new();
    tenant_entries.insert(
        ("default".to_string(), PrevalenceEntityKind::DestIp, ip.to_string()),
        PrevalenceRecord { host_count: 1, is_exact: true, first_seen_ms: ts, last_seen_ms: ts, event_count: 1 },
    );
    let snap = PrevalenceSnapshot {
        snapshot_sha256: String::new(),
        revision: "r3a3".into(),
        built_at_ms: ts,
        window_days: 30,
        entries: HashMap::new(),
        tenant_entries,
        ..Default::default()
    };
    store.put(DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY, &encode_prevalence_snapshot_bytes(&snap).unwrap()).unwrap();

    // A search node has the segment in its NVMe LRU cache from an earlier query.
    let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 1 << 30).unwrap());
    let search = nano_spool::storage::StatelessSearchNode::new("search-a", Arc::clone(&catalog), Arc::clone(&store), Arc::clone(&cache));
    for seg in search.list_active_segments(&CatalogFilter::default()).await.unwrap() {
        let _ = cache.get_or_fetch(&seg, store.as_ref()).unwrap();
    }
    assert!(!files_holding(cache_dir.path(), ip).is_empty(), "setup: cache must hold the segment");

    let res = node.gdpr_erase(api_rule("default", ip, GdprErasureMode::RedactFields)).await.unwrap();
    // R3-a3-2 fix: the search node's catalog mirror sees the tombstoned segment on its next
    // refresh (as every query does) and drops its cached copies.
    search.invalidate_catalog_cache().await;
    let _ = search.list_active_segments(&CatalogFilter::default()).await.unwrap();
    println!("R3A3 multivm: erase complete={} rule_deleted={} rows_redacted={}", res["complete"], res["rule_deleted"], res["rows_redacted"]);

    let prev = decode_prevalence_snapshot_bytes(&store.get_all(DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY).unwrap()).unwrap();
    let prev_hit = prev.tenant_entries.keys().any(|(_, _, v)| v == ip);
    let cache_hits = files_holding(cache_dir.path(), ip);
    let mut live_hit = false;
    for seg in catalog.list_active_segments(&CatalogFilter::default()).await.unwrap() {
        let bytes = store.get_all(&seg.object_key).unwrap();
        let tmpf = node_dir.path().join("r3a3_check.seg");
        fs::write(&tmpf, &bytes).unwrap();
        let r = SegmentReader::open_local(&tmpf).unwrap();
        live_hit |= serde_json::to_string(&read_all_records_from_segment(&r).unwrap()).unwrap().contains(ip);
        drop(r);
        let _ = fs::remove_file(&tmpf);
    }
    println!("R3A3 multivm: catalog segments still naming subject={live_hit}; shared prevalence.snap still lists subject={prev_hit}; search NVMe cache files still holding subject={cache_hits:?}");
    assert_eq!(res["complete"], true, "setup: erasure must report complete");
    assert!(!live_hit, "catalog segment kept the subject");
    assert!(!prev_hit, "erasure reported complete but the shared prevalence snapshot still lists the subject");
    assert!(cache_hits.is_empty(), "erasure reported complete but the search NVMe cache still holds the old segment: {cache_hits:?}");
}

// ---------------------------------------------------------------------------------------------
// 5. Cost of hash-only matching (every flush, compaction and purge pays it per rule length).
// ---------------------------------------------------------------------------------------------

#[test]
fn r3_ok_measure_hash_only_matcher_cost() {
    watchdog(600);
    let tenant = "t-perf";
    let n = 20_000u64;
    let ts = now_ms() - 60_000;
    let mk = |i: u64| rec(tenant, ts + i as i64, i, json!({
        "user": {"name": format!("user{i}"), "email_addr": format!("user{i}@corp.example")},
        "src_endpoint": {"ip": format!("10.{}.{}.{}", i % 250, (i / 250) % 250, i % 7)},
        "process": {"cmd_line": format!("C:\\Windows\\System32\\cmd.exe /c whoami /all && net use \\\\fs{i}\\share /user:corp\\user{i}")},
        "message": format!("An account was successfully logged on. Subject: user{i} Logon Type: 3 Workstation: WS-{i} Source Network Address: 10.1.2.{}", i % 250),
        "raw_data": format!("<Event><System><EventID>4624</EventID></System><EventData><Data Name='TargetUserName'>user{i}</Data><Data Name='IpAddress'>10.1.2.{}</Data></EventData></Event>", i % 250),
    }));
    let mut lines = Vec::new();
    for n_rules in [0usize, 1, 8, 32] {
        let tmp = tempfile::tempdir().unwrap();
        let coord = ManifestCoordinator::open(tmp.path()).unwrap();
        write_seg(&coord, "l1_perf", tenant, "l1", (0..n).map(mk).collect());
        // Distinct subject lengths (one per pending erasure), none present in the data.
        let rules: Vec<GdprErasureRule> = (0..n_rules)
            .map(|k| api_rule(tenant, &format!("absent-subject-{}@x.example", "z".repeat(k)), GdprErasureMode::RedactFields))
            .collect();
        let rules = if rules.is_empty() { vec![api_rule("t-other", "nobody", GdprErasureMode::RedactFields)] } else { rules };
        let t = Instant::now();
        let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
        let el = t.elapsed();
        lines.push(format!("rules={n_rules:2} rows_scanned={} elapsed={:?} rows/s={:.0}", rep.rows_scanned, el, rep.rows_scanned as f64 / el.as_secs_f64().max(1e-9)));
    }
    println!("R3A3 matcher cost ({n} Windows-logon-like rows, debug or release as built):");
    for l in &lines {
        println!("  {l}");
    }
}

// ---------------------------------------------------------------------------------------------
// 6. Backup taken before an erasure, restored after it (driven by
//    /Users/dan/nano-scratch/scratchpad/spike-review/r3/a3/backup_restore_repro.sh). Each stage
//    runs only when R3A3_BR_DIR is set, so a plain `cargo test` skips them.
// ---------------------------------------------------------------------------------------------

const BR_TENANT: &str = "t-backup";

fn br_dir() -> Option<PathBuf> {
    std::env::var("R3A3_BR_DIR").ok().filter(|s| !s.is_empty()).map(PathBuf::from)
}

#[test]
fn r3_stage1_backup_prep_writes_subject() {
    let Some(dir) = br_dir() else { return };
    fs::create_dir_all(&dir).unwrap();
    let coord = ManifestCoordinator::open(&dir).unwrap();
    let ts = now_ms() - 60_000;
    let recs = (0..6u64).map(|i| rec(BR_TENANT, ts + i as i64, i, if i < 2 {
        json!({"user": {"email_addr": EMAIL}, "message": format!("login {EMAIL}")})
    } else {
        json!({"user": {"email_addr": "other@corp.example"}, "message": "login other"})
    })).collect();
    write_seg(&coord, "l1_backup", BR_TENANT, "l1", recs);
    coord.checkpoint().unwrap();
    println!("R3A3 backup stage1: live rows naming subject={}", live_payloads(&coord, BR_TENANT).iter().filter(|p| p.to_string().contains(EMAIL)).count());
}

#[test]
fn r3_stage2_backup_erase_like_the_route() {
    use nano_spool::storage::live_store::{append_gdpr_erasure_rule, finalize_verified_gdpr_erasure, load_gdpr_erasure_rules};
    let Some(dir) = br_dir() else { return };
    let coord = ManifestCoordinator::open(&dir).unwrap();
    // Same steps as main.rs run_gdpr_erasure: persist rule, purge, finalize when clean.
    let mut rule = api_rule(BR_TENANT, EMAIL, GdprErasureMode::RedactFields);
    rule.rule_id = rule.to_persisted().rule_id;
    append_gdpr_erasure_rule(&dir, rule.clone()).unwrap();
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, std::slice::from_ref(&rule), 0).unwrap();
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    let receipt = finalize_verified_gdpr_erasure(&dir, &rule, &rep).unwrap();
    println!("R3A3 backup stage2: redacted={} rule_left={} receipt={}", rep.rows_redacted, load_gdpr_erasure_rules(&dir).unwrap().len(), serde_json::to_string(&receipt).unwrap());
    assert_eq!(live_payloads(&coord, BR_TENANT).iter().filter(|p| p.to_string().contains(EMAIL)).count(), 0);
}

#[test]
fn r3_bug_stage3_restore_of_older_backup_resurrects_erased_subject() {
    use nano_spool::storage::live_store::load_gdpr_erasure_rules;
    let Some(dir) = br_dir() else { return };
    let coord = ManifestCoordinator::open(&dir).unwrap();
    // R3-a3-1 fix: the restore re-armed the erasure from the replaced directory's receipt
    // (rules + .gdpr_reapply_pending); nanostore re-applies it at start, before serving.
    let rearmed = load_gdpr_erasure_rules(&dir).unwrap().len();
    let marker = dir.join(".gdpr_reapply_pending").is_file();
    println!("R3A3 backup stage3 (right after restore): re-armed rules={rearmed}; reapply marker={marker}");
    let rep = nano_spool::storage::live_store::reapply_gdpr_rules_after_restore(&coord).unwrap();
    println!("R3A3 backup stage3 (after boot reapply): report={rep:?}");
    assert!(!dir.join(".gdpr_reapply_pending").is_file(), "marker removed once verified clean");
    let revived = live_payloads(&coord, BR_TENANT).iter().filter(|p| p.to_string().contains(EMAIL)).count();
    let rules = load_gdpr_erasure_rules(&dir).unwrap().len();
    let receipts = dir.join("gdpr_erasure_receipts.jsonl").is_file();
    println!("R3A3 backup stage3 (after restore): live rows naming the erased subject={revived}; active erasure rules={rules}; receipts file present={receipts}");
    assert_eq!(revived, 0, "restoring a pre-erasure backup made {revived} erased rows live again and nothing re-applies the erasure (rules={rules})");
}

// ---------------------------------------------------------------------------------------------
// Wave 6B (R3-a3-14): in-memory copies (Tier-0 signal ring, unknown-source quarantine samples
// that feed Forge) are scrubbed with the erasure's rule; other tenants are untouched.
// ---------------------------------------------------------------------------------------------

#[test]
fn w6b_memory_copies_are_scrubbed_by_the_erase_rule() {
    use nano_spool::detection::{Tier0Match, Tier0SignalRingBuffer};
    use nano_spool::ingest::fingerprint::UnknownQuarantine;
    use nano_spool::storage::live_store::GdprMemoryScrubber;
    let ts = now_ms();
    let ring = Tier0SignalRingBuffer::with_capacity(16);
    let r_a = rec("t-mem", ts, 1, json!({"user": {"email_addr": EMAIL}, "message": format!("login {EMAIL}")}));
    let r_b = rec("t-other", ts, 2, json!({"user": {"email_addr": EMAIL}}));
    let m = |idx: usize, r: &OcsfRecord| Tier0Match {
        record_index: idx,
        event_id: r.id,
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 3002,
        rule_id: 1,
        rule_uid: "r".into(),
        rule_name: "r".into(),
        severity: "high".into(),
        computed_fields: None,
    };
    ring.push_matches("t-mem", std::slice::from_ref(&r_a), &[m(0, &r_a)]);
    ring.push_matches("t-other", std::slice::from_ref(&r_b), &[m(0, &r_b)]);
    let q = UnknownQuarantine::default();
    q.record_scoped("t-mem", 0, &format!("<13>host app: login by {EMAIL} ok"), ts);
    q.record_scoped("t-other", 0, &format!("<13>host app: login by {EMAIL} ok"), ts);

    let scrubber = GdprMemoryScrubber::new(&[api_rule("t-mem", EMAIL, GdprErasureMode::DropMatchingRows)]);
    assert_eq!(ring.scrub_matched_events(&|t, v| scrubber.scrub_json(t, v)), 1);
    assert_eq!(q.scrub_samples(&|t, s| scrubber.scrub_text(t, s)), 1);

    let drained = ring.drain_since(0, 10);
    let by_tenant = |t: &str| {
        drained.signals.iter().filter(|s| s.tenant_id == t).map(|s| s.matched_event.to_string()).collect::<String>()
    };
    assert!(!by_tenant("t-mem").contains(EMAIL), "{}", by_tenant("t-mem"));
    assert!(by_tenant("t-other").contains(EMAIL), "another tenant's signal is untouched");
    assert_eq!(drained.signals.len(), 2, "signals keep their sequence numbers");
    let samples: Vec<(String, String)> = q
        .list()
        .into_iter()
        .flat_map(|e| e.samples.into_iter().map(move |s| (e.tenant_id.clone(), s)))
        .collect();
    assert!(samples.iter().all(|(t, s)| t != "t-mem" || !s.contains(EMAIL)), "{samples:?}");
    assert!(samples.iter().any(|(t, s)| t == "t-other" && s.contains(EMAIL)));
}

/// Wave 6B (R3-a3-7): the receipt key is created once (mode 0600) even when several erasures
/// finalize at the same moment, and every caller sees the same key.
#[test]
fn w6b_receipt_key_is_created_once_under_concurrency() {
    use nano_spool::storage::live_store::gdpr_receipt_key;
    if std::env::var("NANO_GDPR_RECEIPT_KEY").is_ok() {
        return; // the environment key wins; nothing to create
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let keys: Vec<[u8; 32]> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8).map(|_| s.spawn(|| gdpr_receipt_key(&dir).unwrap())).collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(keys.windows(2).all(|w| w[0] == w[1]), "one key for every caller");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.join("gdpr_receipt.key")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect();
    assert!(leftovers.is_empty(), "no temp files left");
}

/// P0-05: Both GDPR erasure rewrite and verification passes MUST include legacy upgraded
/// default-tenant segments with empty `tenant_ids = []` (matching `CatalogFilter::matches`),
/// leave them untouched when erasing a non-default tenant, and keep the multi-tenant guard intact.
#[tokio::test]
async fn astra_p0_05_gdpr_erasure_and_verify_include_legacy_empty_tenant_ids_default_segment() {
    use nano_spool::storage::catalog::{CatalogSegmentRecord, CatalogTier, SegmentFormat};
    use nano_spool::storage::multivm::{purge_gdpr_catalog_segments, GdprCatalogRewriteTarget};
    use nano_spool::storage::{hex_encode, sha256};

    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::new());
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let ts = now_ms();

    let r_erase = rec(
        "default",
        ts,
        1,
        json!({"user": {"email_addr": EMAIL}, "message": format!("legacy login {EMAIL}")}),
    );
    let r_keep = rec(
        "default",
        ts + 10,
        2,
        json!({"user": {"email_addr": "keep-legacy@example.com"}, "message": "legacy keep"}),
    );
    let seg_path = tmp.path().join("legacy_empty_tenant.seg");
    let wcfg = WriterConfig {
        segment_id: "seg_legacy_default_01".to_string(),
        tenant_id: "default".to_string(),
        logical_path: Some("segments/node=legacy/day=2026-12-11/seg_legacy_default_01.seg".into()),
        ..WriterConfig::default()
    };
    let (meta, _) = write_segment_atomic_with_sidecar(&seg_path, vec![r_erase, r_keep], wcfg).unwrap();
    let bytes = fs::read(&seg_path).unwrap();
    let obj_key = "segments/node=legacy/day=2026-12-11/seg_legacy_default_01.seg".to_string();
    store.put(&obj_key, &bytes).unwrap();

    // Register legacy catalog row with EMPTY `tenant_ids = []`!
    let legacy_rec = CatalogSegmentRecord {
        segment_id: "seg_legacy_default_01".to_string(),
        node_id: "legacy".to_string(),
        object_key: obj_key.clone(),
        object_uri: format!("mem://test/{obj_key}"),
        format: SegmentFormat::Seg,
        sha256: hex_encode(&sha256(&bytes)),
        class_uid: 3002,
        ocsf_version: OcsfVersion::V1_10,
        min_event_time_ms: meta.min_event_time_ms,
        max_event_time_ms: meta.max_event_time_ms,
        row_count: 2,
        bytes: bytes.len() as u64,
        raw_wire_bytes: meta.raw_wire_bytes,
        source_type_ids: meta.source_type_ids.clone(),
        source_type_names: meta.source_type_names.clone(),
        source_type_counts: std::collections::BTreeMap::new(),
        tenant_ids: Vec::new(),
        tier: CatalogTier::Hot,
        compaction_level: 1,
        created_at_ms: ts,
        tombstoned_at_ms: None,
        flush_id: None,
    };
    catalog.register_segment(legacy_rec).await.unwrap();

    let scratch = tmp.path().join(".gdpr_scratch");
    fs::create_dir_all(&scratch).unwrap();
    let target = GdprCatalogRewriteTarget {
        node_id: "ingest-gdpr",
        key_prefix: "",
        uri_base: "mem://test",
        scratch_dir: &scratch,
    };

    // 1. Erasing for a DIFFERENT tenant MUST NOT touch the legacy empty-`tenant_ids` default segment.
    let mut other_rep = nano_spool::storage::live_store::GdprPurgeReport::default();
    purge_gdpr_catalog_segments(
        store.as_ref(),
        catalog.as_ref(),
        &target,
        &[api_rule("tenant-other", EMAIL, GdprErasureMode::DropMatchingRows)],
        &mut other_rep,
    )
    .await;
    assert!(other_rep.errors.is_empty(), "{:?}", other_rep.errors);
    assert_eq!(other_rep.segments_scanned, 0);
    assert_eq!(other_rep.rows_dropped, 0);
    assert!(store.head(&obj_key).is_ok(), "other-tenant erase must preserve legacy default segment");

    // 2. Erasing for `"default"` MUST scan, rewrite, delete the old blob, and verify clean!
    let mut def_rep = nano_spool::storage::live_store::GdprPurgeReport::default();
    purge_gdpr_catalog_segments(
        store.as_ref(),
        catalog.as_ref(),
        &target,
        &[api_rule("default", EMAIL, GdprErasureMode::DropMatchingRows)],
        &mut def_rep,
    )
    .await;
    assert!(def_rep.errors.is_empty(), "expected clean erase: {:?}", def_rep.errors);
    assert_eq!(def_rep.segments_scanned, 1);
    assert_eq!(def_rep.rows_dropped, 1);
    assert_eq!(def_rep.segments_rewritten, 1);
    assert!(store.head(&obj_key).is_err(), "old legacy blob holding erased subject must be deleted");

    // Re-read active default segments: only `keep-legacy@example.com` remains!
    let active = catalog
        .list_active_segments(&CatalogFilter {
            tenant_id: Some("default".to_string()),
            ..CatalogFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].row_count, 1);
    assert_eq!(active[0].tenant_ids, vec!["default".to_string()]);
    let rewritten_bytes = store.get_all(&active[0].object_key).unwrap();
    let reader = SegmentReader::open_source(Arc::new(
        nano_spool::storage::object_store::MemorySource::new(rewritten_bytes.clone()),
    ))
    .unwrap();
    let rows = read_all_records_from_segment(&reader).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(
        !rows[0].payload.to_string().contains(EMAIL),
        "erased subject must be absent after re-read"
    );
    assert!(rows[0].payload.to_string().contains("keep-legacy@example.com"));

    // 3. Multi-tenant mixed-segment guard MUST stay intact (`tenant_ids.len() > 1` -> explicit error).
    let mut mixed_rec = active[0].clone();
    mixed_rec.segment_id = "seg_mixed_multi_01".to_string();
    mixed_rec.object_key =
        "segments/node=legacy/day=2026-12-11/seg_mixed_multi_01.seg".to_string();
    mixed_rec.object_uri = format!("mem://test/{}", mixed_rec.object_key);
    mixed_rec.tenant_ids = vec!["default".to_string(), "tenant-b".to_string()];
    store.put(&mixed_rec.object_key, &rewritten_bytes).unwrap();
    catalog.register_segment(mixed_rec).await.unwrap();
    let mut mixed_rep = nano_spool::storage::live_store::GdprPurgeReport::default();
    purge_gdpr_catalog_segments(
        store.as_ref(),
        catalog.as_ref(),
        &target,
        &[api_rule("default", "keep-legacy@example.com", GdprErasureMode::DropMatchingRows)],
        &mut mixed_rep,
    )
    .await;
    assert!(
        mixed_rep
            .errors
            .iter()
            .any(|e| e.contains("holds several tenants")),
        "multi-tenant guard must still reject mixed segments: {:?}",
        mixed_rep.errors
    );
}

/// P1-14: Partial GDPR erasure AND historical reparse on cold segments MUST preserve the cold
/// tenant-bearing object key (no `node=` hot ingest key!) so per-tenant KMS/CMEK headers AND
/// catalog-rebuild `CatalogTier::Cold` classification both match the source object.
#[tokio::test]
async fn astra_p1_14_cold_partial_erasure_and_reparse_preserve_tenant_cold_key_cmek_and_rebuild_tier() {
    use axum::body::Bytes;
    use axum::extract::{Path as AxumPath, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use nano_spool::ingest::ParserRegistry;
    use nano_spool::storage::catalog::{
        rebuild_catalog_from_object_store_with_uri_base, CatalogSegmentRecord, CatalogTier,
        SegmentFormat,
    };
    use nano_spool::storage::live_store::ReparseOptions;
    use nano_spool::storage::multivm::{purge_gdpr_catalog_segments, GdprCatalogRewriteTarget};
    use nano_spool::storage::object_store::ColdTierConfig;
    use nano_spool::storage::{hex_encode, sha256};
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct MockGcsState {
        objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        put_headers: Arc<Mutex<Vec<(String, HashMap<String, String>)>>>,
    }

    async fn gcs_get(
        State(st): State<MockGcsState>,
        AxumPath(key): AxumPath<String>,
        headers: HeaderMap,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let objs = st.objects.lock().unwrap();
        if let Some(b) = objs.get(&key) {
            let mut h = HeaderMap::new();
            h.insert("etag", "\"1\"".parse().unwrap());
            h.insert("x-goog-generation", "1".parse().unwrap());
            if let Some(range_val) = headers.get("range").and_then(|v| v.to_str().ok()) {
                if let Some(spec) = range_val.strip_prefix("bytes=") {
                    let mut parts = spec.split('-');
                    if let (Some(s), Some(e)) = (parts.next(), parts.next()) {
                        if let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>()) {
                            let clamped_end = end.min(b.len().saturating_sub(1));
                            if start <= clamped_end && start < b.len() {
                                let slice = &b[start..=clamped_end];
                                h.insert(
                                    "content-range",
                                    format!("bytes {start}-{clamped_end}/{}", b.len())
                                        .parse()
                                        .unwrap(),
                                );
                                h.insert("content-length", slice.len().to_string().parse().unwrap());
                                return (
                                    StatusCode::PARTIAL_CONTENT,
                                    h,
                                    Bytes::from(slice.to_vec()),
                                );
                            }
                        }
                    }
                }
            }
            h.insert("content-length", b.len().to_string().parse().unwrap());
            return (StatusCode::OK, h, Bytes::from(b.clone()));
        }
        (StatusCode::NOT_FOUND, HeaderMap::new(), Bytes::new())
    }

    async fn gcs_head(
        State(st): State<MockGcsState>,
        AxumPath(key): AxumPath<String>,
    ) -> (StatusCode, HeaderMap) {
        let objs = st.objects.lock().unwrap();
        if let Some(b) = objs.get(&key) {
            let mut h = HeaderMap::new();
            h.insert("content-length", b.len().to_string().parse().unwrap());
            h.insert("etag", "\"1\"".parse().unwrap());
            h.insert("x-goog-generation", "1".parse().unwrap());
            return (StatusCode::OK, h);
        }
        (StatusCode::NOT_FOUND, HeaderMap::new())
    }

    async fn gcs_put(
        State(st): State<MockGcsState>,
        AxumPath(key): AxumPath<String>,
        headers: HeaderMap,
        body: Bytes,
    ) -> (StatusCode, HeaderMap) {
        let hmap: HashMap<String, String> = headers
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_ascii_lowercase(), v.to_str().ok()?.to_string())))
            .collect();
        st.put_headers.lock().unwrap().push((key.clone(), hmap));
        st.objects.lock().unwrap().insert(key, body.to_vec());
        let mut out = HeaderMap::new();
        out.insert("etag", "\"1\"".parse().unwrap());
        out.insert("x-goog-generation", "1".parse().unwrap());
        (StatusCode::OK, out)
    }

    async fn gcs_delete(
        State(st): State<MockGcsState>,
        AxumPath(key): AxumPath<String>,
    ) -> StatusCode {
        st.objects.lock().unwrap().remove(&key);
        StatusCode::NO_CONTENT
    }

    async fn gcs_list(State(st): State<MockGcsState>) -> (StatusCode, String) {
        let objs = st.objects.lock().unwrap();
        let mut xml = String::from(r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>"#);
        for (k, v) in objs.iter() {
            xml.push_str(&format!(
                "<Contents><Key>{k}</Key><Size>{}</Size><ETag>\"1\"</ETag></Contents>",
                v.len()
            ));
        }
        xml.push_str("</ListBucketResult>");
        (StatusCode::OK, xml)
    }

    let gcs_state = MockGcsState::default();
    let bg_state = gcs_state.clone();
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let app = Router::new()
                .route("/gcs/gcs-bkt", get(gcs_list))
                .route(
                    "/gcs/gcs-bkt/{*key}",
                    get(gcs_get).head(gcs_head).put(gcs_put).delete(gcs_delete),
                )
                .with_state(bg_state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _ = addr_tx.send(addr);
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });
    });
    let addr = addr_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let gcs_default_key = "projects/acme/locations/us/keyRings/nano/cryptoKeys/default";
    let gcs_tenant_key = "projects/acme/locations/us/keyRings/nano/cryptoKeys/tenant-a";
    let gcs_env: HashMap<&str, String> = HashMap::from([
        ("NANO_COLD_TIER_PROVIDER", "gcs".to_string()),
        ("NANO_COLD_TIER_ENDPOINT", format!("http://{addr}/gcs")),
        ("NANO_COLD_TIER_BUCKET", "gcs-bkt".to_string()),
        ("NANO_COLD_TIER_BEARER_TOKEN", "ya29.p1-14-tok".to_string()),
        ("NANO_COLD_TIER_GCS_KMS_KEY_NAME", gcs_default_key.to_string()),
        (
            "NANO_COLD_TIER_TENANT_KMS_KEYS",
            format!(r#"{{"tenant-a":"{gcs_tenant_key}"}}"#),
        ),
    ]);
    let store = ColdTierConfig::from_lookup(|k| gcs_env.get(k).cloned())
        .unwrap()
        .build_object_store()
        .unwrap()
        .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let ts = now_ms();

    // Seed a cold `.seg` object under `cold/tenant=tenant-a/class=3002/day=2026-12-11/...`.
    let cold_key = "cold/tenant=tenant-a/class=3002/day=2026-12-11/cold_c1_01P114.seg".to_string();
    let r_erase = rec(
        "tenant-a",
        ts,
        10,
        json!({"user": {"email_addr": EMAIL}, "message": format!("cold erase {EMAIL}")}),
    );
    let r_keep = rec(
        "tenant-a",
        ts + 10,
        11,
        json!({"user": {"email_addr": "cold-keep@tenant-a.io"}, "message": "cold keep"}),
    );
    let seg_path = tmp.path().join("cold_src.seg");
    let wcfg = WriterConfig {
        segment_id: "cold_c1_01P114".to_string(),
        tenant_id: "tenant-a".to_string(),
        logical_path: Some(cold_key.clone()),
        ..WriterConfig::default()
    };
    let (meta, _) = write_segment_atomic_with_sidecar(&seg_path, vec![r_erase, r_keep], wcfg).unwrap();
    let bytes = fs::read(&seg_path).unwrap();
    store.put(&cold_key, &bytes).unwrap();
    catalog
        .register_segment(CatalogSegmentRecord {
            segment_id: "cold_c1_01P114".to_string(),
            node_id: "cold-tier".to_string(),
            object_key: cold_key.clone(),
            object_uri: format!("gs://gcs-bkt/{cold_key}"),
            format: SegmentFormat::Seg,
            sha256: hex_encode(&sha256(&bytes)),
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: meta.min_event_time_ms,
            max_event_time_ms: meta.max_event_time_ms,
            row_count: 2,
            bytes: bytes.len() as u64,
            raw_wire_bytes: meta.raw_wire_bytes,
            source_type_ids: meta.source_type_ids.clone(),
            source_type_names: meta.source_type_names.clone(),
            source_type_counts: std::collections::BTreeMap::new(),
            tenant_ids: vec!["tenant-a".to_string()],
            tier: CatalogTier::Cold,
            compaction_level: 2,
            created_at_ms: ts,
            tombstoned_at_ms: None,
            flush_id: None,
        })
        .await
        .unwrap();
    gcs_state.put_headers.lock().unwrap().clear();

    // 1. Run partial GDPR erasure on the cold segment.
    let scratch = tmp.path().join(".gdpr_scratch");
    fs::create_dir_all(&scratch).unwrap();
    let target = GdprCatalogRewriteTarget {
        node_id: "ingest-node-9",
        key_prefix: "",
        uri_base: "gs://gcs-bkt",
        scratch_dir: &scratch,
    };
    let mut gdpr_rep = nano_spool::storage::live_store::GdprPurgeReport::default();
    purge_gdpr_catalog_segments(
        store.as_ref(),
        catalog.as_ref(),
        &target,
        &[api_rule("tenant-a", EMAIL, GdprErasureMode::DropMatchingRows)],
        &mut gdpr_rep,
    )
    .await;
    assert!(gdpr_rep.errors.is_empty(), "{:?}", gdpr_rep.errors);
    assert_eq!(gdpr_rep.segments_rewritten, 1);

    let after_gdpr = catalog
        .list_active_segments(&CatalogFilter::default())
        .await
        .unwrap();
    assert_eq!(after_gdpr.len(), 1);
    let rewritten = &after_gdpr[0];
    assert_eq!(rewritten.tier, CatalogTier::Cold);
    assert!(
        rewritten.object_key.starts_with("cold/tenant=tenant-a/"),
        "cold GDPR rewrite must keep cold/tenant=tenant-a/ key, got: {}",
        rewritten.object_key
    );
    assert!(
        !rewritten.object_key.contains("node="),
        "cold GDPR rewrite must NOT move under node= hot ingest partition: {}",
        rewritten.object_key
    );

    // Verify GCS PUT used the per-tenant CMEK key (NOT cluster default!).
    {
        let puts = gcs_state.put_headers.lock().unwrap();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0]
                .1
                .get("x-goog-encryption-kms-key-name")
                .map(String::as_str),
            Some(gcs_tenant_key),
            "cold GDPR rewrite must encrypt with tenant-a CMEK key, not cluster default"
        );
    }

    // 2. Verify catalog rebuild infers `CatalogTier::Cold` and `tenant-a` from the rewritten key!
    let rebuilt_cat = InMemorySegmentCatalog::new();
    let rebuild_rep = rebuild_catalog_from_object_store_with_uri_base(
        &rebuilt_cat,
        store.as_ref(),
        "",
        "gs://gcs-bkt",
        false,
    )
    .await
    .unwrap();
    assert!(rebuild_rep.errors.is_empty(), "{:?}", rebuild_rep.errors);
    let rebuilt_active = rebuilt_cat
        .list_active_segments(&CatalogFilter::default())
        .await
        .unwrap();
    assert_eq!(rebuilt_active.len(), 1);
    assert_eq!(
        rebuilt_active[0].tier,
        CatalogTier::Cold,
        "catalog rebuild must still classify rewritten cold object as Cold"
    );
    assert_eq!(rebuilt_active[0].tenant_ids, vec!["tenant-a".to_string()]);

    // 3. Also test historical reparse on a cold unparsed (class 0) segment preserves cold tenant key + CMEK!
    let cold_reparse_key =
        "cold/tenant=tenant-a/class=0/day=2026-12-11/cold_c1_01REPARSE.seg".to_string();
    let mut raw_rec = rec(
        "tenant-a",
        ts + 20,
        12,
        json!({"class_uid": 0, "raw_data": "{\"eventName\":\"ConsoleLogin\",\"userIdentity\":{\"userName\":\"alice\"}}", "message": "raw"}),
    );
    raw_rec.class_uid = 0;
    raw_rec.source_type = "p1_14_reparse_src".to_string();
    let rp_seg_path = tmp.path().join("cold_reparse_src.seg");
    let rp_wcfg = WriterConfig {
        segment_id: "cold_c1_01REPARSE".to_string(),
        tenant_id: "tenant-a".to_string(),
        logical_path: Some(cold_reparse_key.clone()),
        ..WriterConfig::default()
    };
    let (rp_meta, _) = write_segment_atomic_with_sidecar(&rp_seg_path, vec![raw_rec], rp_wcfg).unwrap();
    let rp_bytes = fs::read(&rp_seg_path).unwrap();
    store.put(&cold_reparse_key, &rp_bytes).unwrap();
    let rp_cat: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
    rp_cat
        .register_segment(CatalogSegmentRecord {
            segment_id: "cold_c1_01REPARSE".to_string(),
            node_id: "cold-tier".to_string(),
            object_key: cold_reparse_key.clone(),
            object_uri: format!("gs://gcs-bkt/{cold_reparse_key}"),
            format: SegmentFormat::Seg,
            sha256: hex_encode(&sha256(&rp_bytes)),
            class_uid: 0,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: rp_meta.min_event_time_ms,
            max_event_time_ms: rp_meta.max_event_time_ms,
            row_count: 1,
            bytes: rp_bytes.len() as u64,
            raw_wire_bytes: rp_meta.raw_wire_bytes,
            source_type_ids: rp_meta.source_type_ids.clone(),
            source_type_names: rp_meta.source_type_names.clone(),
            source_type_counts: std::collections::BTreeMap::new(),
            tenant_ids: vec!["tenant-a".to_string()],
            tier: CatalogTier::Cold,
            compaction_level: 2,
            created_at_ms: ts,
            tombstoned_at_ms: None,
            flush_id: None,
        })
        .await
        .unwrap();

    // Register a trivial VRL parser that reclassifies `p1_14_reparse_src` to class 3002.
    let reg = ParserRegistry::new();
    let vrl = r#"
.class_uid = 3002
.category_uid = 3
.activity_id = 1
.type_uid = 300201
.severity_id = 1
.status_id = 1
.user.name = "alice"
"#;
    reg.hot_swap_parser_for_tenant(
        "tenant-a",
        "p1_14_reparse_src",
        vrl,
        "1.10.0",
        &["p1_14_reparse_src".to_string()],
        None,
    )
    .unwrap();

    gcs_state.put_headers.lock().unwrap().clear();
    let mut fcfg = MultiVmFlusherConfig::new("ingest-reparse-1", tmp.path().join("flusher"));
    fcfg.uri_base = "gs://gcs-bkt".to_string();
    fcfg.wal_enabled = false;
    let flusher = MultiVmIngestFlusher::open(fcfg, Arc::clone(&store), Arc::clone(&rp_cat)).unwrap();
    let opts = ReparseOptions {
        tenant_id: Some("tenant-a".to_string()),
        source_type: Some("p1_14_reparse_src".to_string()),
        class_uid: Some(0),
        ..ReparseOptions::default()
    };
    let rp_report = flusher.reparse_catalog_segments(&reg, &opts, false).await.unwrap();
    assert_eq!(rp_report.segments_replaced, 1);
    let rp_after = rp_cat
        .list_active_segments(&CatalogFilter::default())
        .await
        .unwrap();
    assert_eq!(rp_after.len(), 1);
    assert_eq!(rp_after[0].tier, CatalogTier::Cold);
    assert!(
        rp_after[0].object_key.starts_with("cold/tenant=tenant-a/class=3002/"),
        "cold reparse must stay under cold/tenant=tenant-a/class=3002/, got: {}",
        rp_after[0].object_key
    );
    assert!(!rp_after[0].object_key.contains("node="));
    {
        let puts = gcs_state.put_headers.lock().unwrap();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0]
                .1
                .get("x-goog-encryption-kms-key-name")
                .map(String::as_str),
            Some(gcs_tenant_key),
            "cold reparse PUT must preserve tenant-a CMEK key"
        );
    }

    let _ = tx.send(());
}

// =============================================================================
// Round-2 Track 2B GDPR Regression Tests (P0-06 & P0-09)
// =============================================================================

/// P0-06 (Multi-VM side):
/// - Part A: An access-denied (`403`) read on prevalence `.state` MUST NEVER be suppressed even
///   when `.snap` is readable or missing — `gdpr_erase` MUST fail closed (`complete == false`).
/// - Part B: When `.state` is `NotFound` during GDPR scrub, `gdpr_erase` MUST write a valid
///   versioned empty scrubbed `OCSFPBS2` `.state` marker via conditional CAS so any detached stale
///   compactor's `put_if_match(..., None)` fails with `CasConflict` instead of succeeding on absence!
#[tokio::test]
async fn astra_r2_p0_06_denied_state_read_fails_closed_and_absent_state_writes_cas_marker() {
    use nano_spool::ingest::enrich::{PrevalenceBuilder, PREVALENCE_BUILDER_STATE_SUFFIX};
    use nano_spool::storage::object_store::ObjectMeta;
    use nano_spool::storage::StorageError;

    let state_key = format!(
        "{DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY}{PREVALENCE_BUILDER_STATE_SUFFIX}"
    );

    // --- Part A: 403 AccessDenied on `.state` while `.snap` is readable -> FAIL CLOSED ---
    {
        struct DenyStateReadStore {
            inner: InMemoryObjectStore,
            denied_key: String,
        }
        impl ObjectStore for DenyStateReadStore {
            fn put(&self, key: &str, data: &[u8]) -> Result<ObjectMeta, StorageError> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> Result<ObjectMeta, StorageError> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn get_all(&self, key: &str) -> Result<Vec<u8>, StorageError> {
                if key == self.denied_key {
                    return Err(StorageError::ObjectStore {
                        backend: "mock-s3",
                        detail: "HTTP 403 AccessDenied reading prevalence .state".to_string(),
                    });
                }
                self.inner.get_all(key)
            }
            fn get_range(&self, key: &str, offset: u64, length: usize) -> Result<Vec<u8>, StorageError> {
                self.inner.get_range(key, offset, length)
            }
            fn head(&self, key: &str) -> Result<ObjectMeta, StorageError> {
                if key == self.denied_key {
                    return Err(StorageError::ObjectStore {
                        backend: "mock-s3",
                        detail: "HTTP 403 AccessDenied heading prevalence .state".to_string(),
                    });
                }
                self.inner.head(key)
            }
            fn delete(&self, key: &str) -> Result<(), StorageError> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>, StorageError> {
                self.inner.list_prefix(prefix)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(DenyStateReadStore {
            inner: InMemoryObjectStore::new(),
            denied_key: state_key.clone(),
        });
        // Seed a readable `.snap` so any regression trying to "fall back to .snap" gets caught!
        let mut entries = HashMap::new();
        entries.insert(
            (PrevalenceEntityKind::DestIp, "44.203.77.91".to_string()),
            PrevalenceRecord {
                first_seen_ms: now_ms(),
                last_seen_ms: now_ms(),
                event_count: 1,
                host_count: 1,
                is_exact: true,
            },
        );
        let snap = PrevalenceSnapshot {
            snapshot_sha256: String::new(),
            revision: "p006".to_string(),
            built_at_ms: now_ms(),
            window_days: 30,
            entries,
            tenant_entries: HashMap::new(),
            ..Default::default()
        };
        let snap_bytes = encode_prevalence_snapshot_bytes(&snap).unwrap();
        store
            .put(DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY, &snap_bytes)
            .unwrap();

        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let mut fcfg = MultiVmFlusherConfig::new("ingest-p006-403", tmp.path());
        fcfg.uri_base = "mem://p006".to_string();
        fcfg.wal_enabled = false;
        let flusher = MultiVmIngestFlusher::open(fcfg, store, catalog).unwrap();

        let report = flusher
            .gdpr_erase(api_rule(
                "default",
                "victim-403@example.com",
                GdprErasureMode::DropMatchingRows,
            ))
            .await
            .unwrap();
        assert_eq!(
            report["complete"].as_bool(),
            Some(false),
            "403 AccessDenied reading .state MUST fail closed even when .snap is readable: {report}"
        );
        let errs = report["errors"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>())
            .unwrap_or_default();
        assert!(
            errs.iter().any(|e| e.contains("403") || e.contains("AccessDenied") || e.contains("state")),
            "error report must capture .state read denial: {errs:?}"
        );
    }

    // --- Part B: Absent `.state` writes valid versioned empty scrubbed `OCSFPBS2` marker ---
    {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let mut fcfg = MultiVmFlusherConfig::new("ingest-p006-absent", tmp.path());
        fcfg.uri_base = "mem://p006-absent".to_string();
        fcfg.wal_enabled = false;
        let flusher = MultiVmIngestFlusher::open(
            fcfg,
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            catalog,
        )
        .unwrap();

        // Precondition: `.state` does NOT exist yet!
        assert!(matches!(
            store.head(&state_key),
            Err(StorageError::NotFound { .. })
        ));

        let report = flusher
            .gdpr_erase(api_rule(
                "default",
                "erased-absent-state@example.com",
                GdprErasureMode::DropMatchingRows,
            ))
            .await
            .unwrap();
        assert_eq!(
            report["complete"].as_bool(),
            Some(true),
            "absent .state scrub must succeed cleanly and materialize CAS tombstone: {report}"
        );

        // `.state` MUST now exist as a valid `OCSFPBS2` empty scrubbed state with an ETag!
        let marker_meta = store
            .head(&state_key)
            .expect("GDPR scrub must write CAS tombstone marker when .state was absent");
        assert!(!marker_meta.etag.is_empty());
        let marker_bytes = store.get_all(&state_key).unwrap();
        assert!(
            marker_bytes.starts_with(b"OCSFPBS2"),
            "marker must be valid OCSFPBS2 state bytes"
        );

        // A detached stale compactor attempting `put_if_match(..., None)` on absence MUST fail
        // with `StorageError::CasConflict`!
        let stale_state = PrevalenceBuilder::new(30)
            .to_state_bytes(now_ms())
            .unwrap();
        let stale_put = store.put_if_match(&state_key, &stale_state, None);
        assert!(
            matches!(stale_put, Err(StorageError::CasConflict { .. })),
            "detached stale compactor put_if_absent MUST fail with CasConflict, got {stale_put:?}"
        );
    }
}

/// P0-09 (Multi-VM local WAL/spill/quarantine/scratch verification):
/// `gdpr_erase` local verification MUST recursively inspect `wal/retry_spill/`,
/// `wal/retry_spill/quarantine/`, `.gdpr_scratch/`, AND `.recovery_inflight.json` and fail closed
/// (`complete == false`) whenever ANY quarantined corrupt file, unresolved spill, scratch file,
/// or in-flight recovery journal entry remains on disk!
#[tokio::test]
async fn astra_r2_p0_09_verify_gdpr_scans_retry_spill_quarantine_and_scratch_recursively() {
    use nano_spool::storage::live_store::WAL_DIR_NAME;
    use nano_spool::storage::multivm::RECOVERY_INFLIGHT_JOURNAL_FILE;

    let cases: [(&str, &str, &[u8]); 4] = [
        (
            "retry_spill_quarantine_corrupt",
            "wal/retry_spill/quarantine/000001_corrupt.retry",
            b"CORRUPT_BINARY_WITH_PII_victim-p009@example.com",
        ),
        (
            "retry_spill_unresolved_corrupt",
            "wal/retry_spill/000002_corrupt_unreadable.retry",
            b"TRUNCATED_UNREADABLE_SPILL_BYTES",
        ),
        (
            "gdpr_scratch_leftover",
            ".gdpr_scratch/leftover_rewrite.tmp",
            b"stale scratch bytes holding victim-p009@example.com",
        ),
        (
            "inflight_journal_unresolved",
            RECOVERY_INFLIGHT_JOURNAL_FILE,
            br#"{"entries":[{"segment_id":"seg_inflight"}]}"#,
        ),
    ];

    for (label, rel_path, content) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let _ = WAL_DIR_NAME;
        let target = tmp.path().join(rel_path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, content).unwrap();

        let store = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let mut fcfg = MultiVmFlusherConfig::new(format!("ingest-p009-{label}"), tmp.path());
        fcfg.uri_base = "mem://p009".to_string();
        fcfg.wal_enabled = true;
        let flusher = MultiVmIngestFlusher::open(fcfg, store, catalog).unwrap();

        let report = flusher
            .gdpr_erase(api_rule(
                "default",
                "victim-p009@example.com",
                GdprErasureMode::DropMatchingRows,
            ))
            .await
            .unwrap();
        assert_eq!(
            report["complete"].as_bool(),
            Some(false),
            "case `{label}` ({rel_path}) MUST fail closed during GDPR local verification: {report}"
        );
    }
}
