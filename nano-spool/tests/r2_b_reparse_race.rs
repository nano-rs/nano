// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 lane B: reparse vs compaction vs flush_now vs GDPR rewrite on one live store.
//!
//! In-process interleaving test plus a real-binary SIGKILL variant.

use nano_spool::ingest::{EnrichmentGrant, ParserRegistry};
use nano_spool::storage::live_store::{
    compact_l0_segments_with_options, compact_l1_segments_with_options,
    read_all_records_from_segment, CompactionOptions, GdprErasureMode, GdprErasureRule,
    LiveIngestConfig, LiveIngestPipeline, LiveOcsfStore, ManifestCoordinator, ReparseOptions,
    SegmentManifest,
};
use nano_spool::storage::SegmentReader;
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const TENANT: &str = "tenant-r2b";
const SRC: &str = "r2b_src";

const VRL: &str = r#"
    raw_str = string!(.message)
    parsed, err = parse_json(raw_str)
    if err == null && parsed.r2b == "yes" {
        .class_uid = 3002
        .category_uid = 3
        .activity_id = 1
        .type_uid = 300201
        .status_id = 1
        .user.name = parsed.user
        .raw_data = raw_str
    } else {
        .class_uid = 0
        .raw_data = raw_str
    }
"#;

fn mk_rec(ts: i64, n: u64) -> OcsfRecord {
    let id = mint_uuidv8(ts, 0, 1, n);
    let raw = format!(r#"{{"r2b":"yes","user":"u{n}","n":{n}}}"#);
    let mut rec = OcsfRecord {
        id,
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 0,
        ocsf_version: OcsfVersion::V1_9,
        source_type_id: 0,
        source_type: SRC.to_string(),
        payload: json!({
            "class_uid": 0,
            "metadata": { "uid": uuid::Uuid::from_bytes(id).to_string() },
            "raw_data": raw,
        }),
        wire_bytes: raw.len(),
        matched_rule_ids: Vec::new(),
    };
    rec.stamp_authoritative_tenant_id(TENANT);
    rec
}

#[derive(Default, Debug)]
struct Audit {
    rows: usize,
    unique: usize,
    dup_ids: usize,
    missing_files: Vec<String>,
    unreadable: Vec<String>,
    orphan_segs: Vec<String>,
    class0_rows: usize,
}

/// Read every manifest segment from disk and collect id -> occurrence count.
fn audit_dir(dir: &Path, manifest: &SegmentManifest) -> (Audit, HashMap<[u8; 16], usize>) {
    let mut a = Audit::default();
    let mut ids: HashMap<[u8; 16], usize> = HashMap::new();
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    for e in &manifest.segments {
        referenced.insert(e.file_name.clone());
        let p = dir.join(&e.file_name);
        if !p.is_file() {
            a.missing_files.push(e.file_name.clone());
            continue;
        }
        let rdr = match SegmentReader::open_local(&p) {
            Ok(r) => r,
            Err(err) => {
                a.unreadable.push(format!("{}: {err}", e.file_name));
                continue;
            }
        };
        match read_all_records_from_segment(&rdr) {
            Ok(recs) => {
                for r in recs {
                    a.rows += 1;
                    if r.class_uid == 0 {
                        a.class0_rows += 1;
                    }
                    *ids.entry(r.id).or_insert(0) += 1;
                }
            }
            Err(err) => a.unreadable.push(format!("{}: {err}", e.file_name)),
        }
    }
    for p in &manifest.pending_delete {
        referenced.insert(p.file_name.clone());
    }
    for ent in fs::read_dir(dir).unwrap().filter_map(Result::ok) {
        let name = ent.file_name().to_string_lossy().into_owned();
        if name.ends_with(".seg") && !referenced.contains(&name) {
            a.orphan_segs.push(name);
        }
    }
    a.unique = ids.len();
    a.dup_ids = ids.values().filter(|c| **c > 1).count();
    (a, ids)
}

fn run_race(gc_grace_secs: u64, secs: u64, total: u64) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();

    let registry = Arc::new(ParserRegistry::new());
    registry
        .hot_swap_parser_for_tenant(TENANT, SRC, VRL, "1.9.0", &[], None)
        .unwrap();

    let mk_cfg = |dir: &Path| {
        let mut cfg = LiveIngestConfig::new(dir);
        cfg.flush_rows = 300;
        cfg.flush_secs = 1;
        cfg.wal_enabled = true;
        cfg.compact_threshold = 3;
        cfg.l2_compact_threshold = 3;
        cfg.gc_grace_secs = gc_grace_secs;
        cfg.retention_days = 0;
        cfg.disk_pressure.high_water_pct = 0;
        cfg.disk_pressure.emergency_pause_pct = 0;
        cfg
    };

    let (sink, handle) = LiveIngestPipeline::start_fallible_with_registry(
        mk_cfg(&dir),
        None,
        EnrichmentGrant::disabled(),
        Some(Arc::clone(&registry)),
    )
    .unwrap();
    let coord: Arc<ManifestCoordinator> = Arc::clone(handle.manifest_coordinator());
    let rh = handle.reparse_handle();

    let stop = Arc::new(AtomicBool::new(false));
    let base_ts = chrono::Utc::now().timestamp_millis() - 60_000;
    let acked = Arc::new(AtomicU64::new(0));
    let sink_errs = Arc::new(AtomicU64::new(0));

    // Ingest thread: a fixed id set, 50 rows per batch, retry a batch until acked.
    let t_ingest = {
        let sink = Arc::clone(&sink);
        let acked = Arc::clone(&acked);
        let sink_errs = Arc::clone(&sink_errs);
        std::thread::spawn(move || {
            let mut n = 0u64;
            while n < total {
                let batch: Vec<OcsfRecord> =
                    (n..(n + 50).min(total)).map(|i| mk_rec(base_ts + i as i64, i)).collect();
                let len = batch.len() as u64;
                match sink(batch) {
                    Ok(()) => {
                        acked.fetch_add(len, Ordering::SeqCst);
                        n += len;
                    }
                    Err(_) => {
                        sink_errs.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                if n % 500 == 0 {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        })
    };

    let counters: Arc<BTreeMap<&'static str, AtomicU64>> = Arc::new(
        [
            "flush_ok",
            "flush_err",
            "reparse_runs",
            "reparse_replaced",
            "reparse_err",
            "l0_groups",
            "l1_groups",
            "compact_err",
            "gdpr_rewritten",
            "gdpr_err",
            "reader_scans",
            "reader_errs",
            "reader_dup_snapshots",
        ]
        .into_iter()
        .map(|k| (k, AtomicU64::new(0)))
        .collect(),
    );
    let bump = |c: &Arc<BTreeMap<&'static str, AtomicU64>>, k: &str, v: u64| {
        c.get(k).unwrap().fetch_add(v, Ordering::SeqCst);
    };

    let mut threads = Vec::new();
    // flush_now hammer.
    {
        let rh = rh.clone();
        let stop = Arc::clone(&stop);
        let c = Arc::clone(&counters);
        threads.push(std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match rh.flush_now() {
                    Ok(()) => bump(&c, "flush_ok", 1),
                    Err(_) => bump(&c, "flush_err", 1),
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        }));
    }
    // Reparse (class 0 -> 3002) hammer, two threads to also race reparse against itself.
    for _ in 0..2 {
        let rh = rh.clone();
        let reg = Arc::clone(&registry);
        let stop = Arc::clone(&stop);
        let c = Arc::clone(&counters);
        threads.push(std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let opts = ReparseOptions {
                    tenant_id: Some(TENANT.to_string()),
                    newest_first: true,
                    gc_grace_secs,
                    ..ReparseOptions::default()
                };
                match rh.reparse_in_place_with_registry(&reg, &opts) {
                    Ok(rep) => {
                        bump(&c, "reparse_runs", 1);
                        bump(&c, "reparse_replaced", rep.segments_replaced as u64);
                    }
                    Err(_) => bump(&c, "reparse_err", 1),
                }
                std::thread::sleep(Duration::from_millis(3));
            }
        }));
    }
    // Extra external compactor on the same coordinator (on top of the pipeline's own thread).
    {
        let coord = Arc::clone(&coord);
        let stop = Arc::clone(&stop);
        let c = Arc::clone(&counters);
        threads.push(std::thread::spawn(move || {
            let opts = CompactionOptions {
                gc_grace_secs,
                sparse_promote_age_secs: Some(0),
                ..CompactionOptions::default()
            };
            while !stop.load(Ordering::SeqCst) {
                match compact_l0_segments_with_options(&coord, 2, &opts) {
                    Ok(r) => bump(&c, "l0_groups", r.groups_compacted as u64),
                    Err(_) => bump(&c, "compact_err", 1),
                }
                match compact_l1_segments_with_options(&coord, 2, 262_144, &opts) {
                    Ok(r) => bump(&c, "l1_groups", r.groups_compacted as u64),
                    Err(_) => bump(&c, "compact_err", 1),
                }
                std::thread::sleep(Duration::from_millis(7));
            }
        }));
    }
    // GDPR redact rewrite of a few users (rows must survive, so the id set stays fixed).
    {
        let coord = Arc::clone(&coord);
        let stop = Arc::clone(&stop);
        let c = Arc::clone(&counters);
        threads.push(std::thread::spawn(move || {
            let rules = vec![GdprErasureRule { rule_id: String::new(), subject_lengths: Vec::new(),
                tenant_id: TENANT.to_string(),
                subject_values: vec!["u7".into(), "u1777".into(), "u9001".into()],
                subject_hashes: vec![],
                created_at_ms: 0,
                mode: GdprErasureMode::RedactFields,
                subject_hash_alg: None,
            }];
            while !stop.load(Ordering::SeqCst) {
                match LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, gc_grace_secs) {
                    Ok(r) => {
                        bump(&c, "gdpr_rewritten", r.segments_rewritten as u64);
                        bump(&c, "gdpr_err", r.errors.len() as u64);
                    }
                    Err(_) => bump(&c, "gdpr_err", 1),
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        }));
    }
    // Reader: a manifest snapshot must never contain the same record id twice.
    {
        let coord = Arc::clone(&coord);
        let dir = dir.clone();
        let stop = Arc::clone(&stop);
        let c = Arc::clone(&counters);
        threads.push(std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let snap = coord.snapshot();
                let (a, _) = audit_dir(&dir, &snap);
                bump(&c, "reader_scans", 1);
                bump(&c, "reader_errs", (a.missing_files.len() + a.unreadable.len()) as u64);
                if a.dup_ids > 0 {
                    bump(&c, "reader_dup_snapshots", 1);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }));
    }

    let started = Instant::now();
    t_ingest.join().unwrap();
    while started.elapsed() < Duration::from_secs(secs) {
        std::thread::sleep(Duration::from_millis(50));
    }
    stop.store(true, Ordering::SeqCst);
    for t in threads {
        t.join().unwrap();
    }
    let _ = rh.flush_now();
    // One final quiesced reparse + compaction so the end state is deterministic.
    let _ = rh.reparse_in_place_with_registry(
        &registry,
        &ReparseOptions {
            tenant_id: Some(TENANT.to_string()),
            gc_grace_secs,
            ..ReparseOptions::default()
        },
    );

    let snap = coord.snapshot();
    let (live, live_ids) = audit_dir(&dir, &snap);
    let cvals: BTreeMap<&str, u64> =
        counters.iter().map(|(k, v)| (*k, v.load(Ordering::SeqCst))).collect();
    println!("R2B race gc_grace={gc_grace_secs} total={total} acked={} sink_errs={}", acked.load(Ordering::SeqCst), sink_errs.load(Ordering::SeqCst));
    println!("R2B counters: {cvals:?}");
    println!(
        "R2B live audit: segs={} pending_delete={} rows={} unique={} dup_ids={} class0_rows={} missing={:?} unreadable={:?} orphans={}",
        snap.segments.len(), snap.pending_delete.len(), live.rows, live.unique, live.dup_ids,
        live.class0_rows, live.missing_files, live.unreadable, live.orphan_segs.len()
    );

    drop(sink);
    handle.shutdown().unwrap();

    // Simulated restart (WAL recovery + reconcile).
    let (sink2, handle2) = LiveIngestPipeline::start_fallible_with_registry(
        mk_cfg(&dir),
        None,
        EnrichmentGrant::disabled(),
        Some(Arc::clone(&registry)),
    )
    .unwrap();
    let _ = handle2.flush_now();
    let snap2 = handle2.manifest_coordinator().snapshot();
    let (re, re_ids) = audit_dir(&dir, &snap2);
    println!(
        "R2B reopen audit: segs={} rows={} unique={} dup_ids={} missing={:?} unreadable={:?} orphans={:?} wal_recovery={:?}",
        snap2.segments.len(), re.rows, re.unique, re.dup_ids, re.missing_files, re.unreadable,
        re.orphan_segs, handle2.recovery_report()
    );
    drop(sink2);
    handle2.shutdown().unwrap();

    let expected: BTreeSet<[u8; 16]> =
        (0..total).map(|i| mint_uuidv8(base_ts + i as i64, 0, 1, i)).collect();
    let lost_live = expected.iter().filter(|id| !live_ids.contains_key(*id)).count();
    let lost_re = expected.iter().filter(|id| !re_ids.contains_key(*id)).count();
    println!("R2B lost_live={lost_live} lost_reopen={lost_re}");

    assert_eq!(cvals["reader_dup_snapshots"], 0, "a manifest snapshot exposed duplicate record ids");
    assert_eq!(lost_live, 0, "records lost before restart");
    assert_eq!(live.dup_ids, 0, "duplicate record ids before restart");
    assert!(live.missing_files.is_empty(), "manifest points at missing files: {:?}", live.missing_files);
    assert!(live.unreadable.is_empty(), "unreadable manifest segments: {:?}", live.unreadable);
    assert!(live.orphan_segs.is_empty(), "orphan .seg files on disk: {:?}", live.orphan_segs);
    assert_eq!(lost_re, 0, "records lost after restart");
    assert_eq!(re.dup_ids, 0, "duplicate record ids after restart");
    assert_eq!(re.rows, total as usize, "row count after restart");
    assert!(re.missing_files.is_empty());
    assert_eq!(live.class0_rows, 0, "quiesced reparse left class 0 rows");
}

#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_b_reparse_compact_flush_gdpr_race_gc0() {
    run_race(0, 12, 20_000);
}

#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_b_reparse_compact_flush_gdpr_race_grace30() {
    run_race(30, 12, 20_000);
}

// ---------------------------------------------------------------------------------------------
// Crash variant: real binary, SIGKILL during reparse + compaction, restart, audit.
// ---------------------------------------------------------------------------------------------

struct ChildGuard {
    child: Option<Child>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
}

impl ChildGuard {
    fn spawn_serve(data_dir: &Path, parsers_dir: &Path, token: &str, port: u16) -> (Self, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_nano-spool"))
            .args([
                "serve",
                "--addr",
                &format!("127.0.0.1:{port}"),
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--parsers-dir",
                parsers_dir.to_str().unwrap(),
                "--flush-secs",
                "1",
                "--flush-rows",
                &std::env::var("R2B_FLUSH_ROWS").unwrap_or_else(|_| "200".to_string()),
                "--wal",
                "true",
                "--compact-threshold",
                "2",
            ])
            .env("NANO_INGEST_TOKEN", token)
            .env("NANO_INTERNAL_CONTROL_TOKEN", "r2b-internal")
            .env("NANO_OCSF_L2_COMPACT_THRESHOLD", "2")
            .env("NANO_OCSF_GC_GRACE_SECS", "0")
            .env("NANO_OCSF_DISK_HIGH_WATER_PCT", "0")
            .env("NANO_OCSF_DISK_EMERGENCY_PAUSE_PCT", "0")
            .env("NANO_OCSF_DATA_DIR", data_dir.to_str().unwrap())
            .env("RUST_LOG", "warn")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn serve");
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel::<String>();
        let th = std::thread::spawn(move || {
            let mut sent = false;
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if !sent {
                    if let Some(rest) = line.strip_prefix("Auto-OCSF front door listening on ") {
                        let _ = tx.send(rest.trim().to_string());
                        sent = true;
                    }
                }
            }
        });
        let g = Self { child: Some(child), reader_thread: Some(th) };
        let url = rx.recv_timeout(Duration::from_secs(30)).expect("serve did not print URL");
        (g, url)
    }
    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(t) = self.reader_thread.take() {
            let _ = t.join();
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill();
    }
}

async fn wait_ready(client: &reqwest::Client, base: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(r) = client.get(format!("{base}/readyz")).send().await {
            if r.status().is_success() {
                return;
            }
        }
        assert!(Instant::now() < deadline, "readyz timeout");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Parser used by the crash variant. Each round rewrites it with a new `rev` so a
/// `source_type` reparse really rewrites every segment.
fn write_parser(parsers_dir: &Path, rev: usize) {
    let d = parsers_dir.join("r2b_crash");
    fs::create_dir_all(&d).unwrap();
    let yaml = format!(
        r#"name: r2b_crash
ocsf_version: "1.9.0"
match_values: ["r2b_crash"]
parser_vrl: |
  raw_str = string!(.message)
  .class_uid = 3002
  .category_uid = 3
  .activity_id = 1
  .type_uid = 300201
  .status_id = {rev}
  .raw_data = raw_str
"#
    );
    fs::write(d.join("parser.yaml"), yaml).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
async fn r2_b_sigkill_during_reparse_and_compaction() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let parsers_dir = tmp.path().join("parsers");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&parsers_dir).unwrap();
    let token = "r2b-crash-token";
    let client = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().unwrap();

    let rounds = 8usize;
    let per_round = 1500usize;
    let mut acked: BTreeSet<u64> = BTreeSet::new();
    let mut seq = 0u64;
    let base_ts = chrono::Utc::now().timestamp_millis() - 30_000;
    let mut reparse_statuses: Vec<String> = Vec::new();

    for round in 0..rounds {
        let port = 18210 + round as u16;
        write_parser(&parsers_dir, round + 1);
        let (mut proc_, base) = ChildGuard::spawn_serve(&data_dir, &parsers_dir, token, port);
        wait_ready(&client, &base).await;

        // Ingest in batches; only count acked (HTTP 200) events.
        let mut sent_in_round = 0usize;
        let kill_after = per_round / 2 + (round * 137) % (per_round / 2);
        let mut reparse_task: Option<tokio::task::JoinHandle<String>> = None;
        while sent_in_round < per_round {
            let mut ndjson = String::new();
            let mut batch_seqs = Vec::new();
            for _ in 0..50 {
                let ev = json!({
                    "r2b_crash_marker": "yes",
                    "chaos_seq": seq,
                    "event_time_ms": base_ts + seq as i64,
                    "detail": format!("r2b crash event {seq}")
                });
                ndjson.push_str(&serde_json::to_string(&ev).unwrap());
                ndjson.push('\n');
                batch_seqs.push(seq);
                seq += 1;
            }
            let resp = client
                .post(format!("{base}/ingest"))
                .header("X-Nano-Ingest-Token", token)
                .header("x-source-type", "r2b_crash")
                .body(ndjson)
                .send()
                .await;
            match resp {
                Ok(r) if r.status().is_success() => {
                    let body: Value = r.json().await.unwrap_or(Value::Null);
                    if body["accepted"].as_u64() == Some(50) {
                        acked.extend(batch_seqs);
                    } else {
                        println!("R2B crash: partial accept body={body}");
                    }
                }
                Ok(r) => println!("R2B crash: ingest status {}", r.status()),
                Err(e) => println!("R2B crash: ingest error {e}"),
            }
            sent_in_round += 50;
            if sent_in_round >= kill_after && reparse_task.is_none() {
                // Kick a live reparse (flush first) and kill while it runs.
                let c = client.clone();
                let b = base.clone();
                reparse_task = Some(tokio::spawn(async move {
                    match c
                        .post(format!("{b}/internal/storage/reparse"))
                        .header("X-Nano-Internal-Token", "r2b-internal")
                        .json(&json!({"flush_first": true, "gc_grace_secs": 0, "source_type": "r2b_crash"}))
                        .send()
                        .await
                    {
                        Ok(r) => format!("{} {}", r.status(), r.text().await.unwrap_or_default()),
                        Err(e) => format!("err {e}"),
                    }
                }));
                tokio::time::sleep(Duration::from_millis(10 + (round as u64 * 97) % 400)).await;
                break;
            }
        }
        proc_.kill();
        if let Some(t) = reparse_task {
            if let Ok(s) = t.await {
                reparse_statuses.push(s.chars().take(160).collect());
            }
        }
    }
    println!("R2B crash reparse statuses: {reparse_statuses:#?}");

    // Final clean boot: recover, let it settle, then audit from disk.
    let (mut proc_, base) = ChildGuard::spawn_serve(&data_dir, &parsers_dir, token, 18230);
    wait_ready(&client, &base).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    proc_.kill();

    let coord = ManifestCoordinator::open(&data_dir).unwrap();
    let snap = coord.snapshot();
    let mut seen: HashMap<u64, usize> = HashMap::new();
    let mut id_seen: HashMap<[u8; 16], usize> = HashMap::new();
    let mut missing = Vec::new();
    let mut rows = 0usize;
    let mut status_hist: BTreeMap<String, usize> = BTreeMap::new();
    let mut prefix_hist: BTreeMap<String, usize> = BTreeMap::new();
    for e in &snap.segments {
        *prefix_hist
            .entry(e.file_name.split('_').next().unwrap_or("").to_string())
            .or_insert(0) += 1;
        let p = data_dir.join(&e.file_name);
        if !p.is_file() {
            missing.push(e.file_name.clone());
            continue;
        }
        let rdr = SegmentReader::open_local(&p).unwrap();
        for r in read_all_records_from_segment(&rdr).unwrap() {
            rows += 1;
            *id_seen.entry(r.id).or_insert(0) += 1;
            *status_hist
                .entry(format!("class{}_status{}", r.class_uid, r.payload["status_id"]))
                .or_insert(0) += 1;
            let s = r
                .payload
                .pointer("/unmapped/chaos_seq")
                .and_then(Value::as_u64)
                .or_else(|| {
                    r.payload
                        .get("raw_data")
                        .and_then(Value::as_str)
                        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                        .and_then(|v| v["chaos_seq"].as_u64())
                });
            if let Some(s) = s {
                *seen.entry(s).or_insert(0) += 1;
            }
        }
    }
    // Leftover WAL after the final boot would mean un-replayed data.
    let lost: Vec<u64> = acked.iter().copied().filter(|s| !seen.contains_key(s)).collect();
    let dup_seq = seen.values().filter(|c| **c > 1).count();
    let dup_ids = id_seen.values().filter(|c| **c > 1).count();
    let unacked_present = seen.keys().filter(|s| !acked.contains(s)).count();
    println!(
        "R2B crash audit: acked={} rows={} distinct_seq={} lost={} dup_seq={} dup_ids={} unacked_present={} missing_files={:?} segs={} pending_delete={}",
        acked.len(), rows, seen.len(), lost.len(), dup_seq, dup_ids, unacked_present, missing,
        snap.segments.len(), snap.pending_delete.len()
    );
    println!("R2B crash parser-rev histogram: {status_hist:?} segment prefixes: {prefix_hist:?}");
    if !lost.is_empty() {
        println!("R2B crash first lost seqs: {:?}", &lost[..lost.len().min(20)]);
    }
    assert!(missing.is_empty(), "manifest points at missing files: {missing:?}");
    assert!(lost.is_empty(), "{} acked events lost across SIGKILL rounds", lost.len());
    assert_eq!(dup_seq, 0, "duplicate events after SIGKILL rounds");
    assert_eq!(dup_ids, 0, "duplicate record ids after SIGKILL rounds");
}
