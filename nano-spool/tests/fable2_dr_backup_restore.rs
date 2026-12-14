// SPDX-License-Identifier: AGPL-3.0-or-later

//! FABLE wave 2, scenario D: disaster recovery through the operator's real backup tool.
//!
//! A real child `nano-spool serve` (release binary) on a throwaway data dir gets:
//! active forged parsers, a `.forge_control.json` with a revision guard AND a delete
//! tombstone, compacted segments, and a completed physical GDPR erasure. While it keeps
//! running, `scripts/nano-ocsf-backup.py backup --include-events` takes a hot backup;
//! `restore` puts it into a fresh dir and a fresh server boots on it. Then:
//!
//! 1. the row count and the record-id / event set match the pre-backup state exactly;
//! 2. the forged parser is active and byte-identical, an older promote is still refused, and
//!    the deleted parser cannot be resurrected by a stale push;
//! 3. the erased subject is gone from every segment, WAL replay and query, including after the
//!    restarted node has run any GDPR re-arm / re-apply step the restore set up.
//!
//! Needs `python3` on PATH (the backup tool is stdlib only). Takes about 20 s.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use nano_spool::storage::live_store::{read_all_records_from_segment, SegmentManifest, TIER_L0};
use nano_spool::storage::SegmentReader;
use serde_json::{json, Value};

const INGEST_TOKEN: &str = "fable2-dr-ingest";
const CONTROL_TOKEN: &str = "fable2-dr-control";
const ADMIN_TOKEN: &str = "fable2-dr-admin";
const SUBJECT: &str = "erase-me.fable2@example.com";

struct Server {
    child: Option<Child>,
    readers: Vec<std::thread::JoinHandle<()>>,
    base: String,
    log: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn spawn(data_dir: &Path, parsers_dir: &Path) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nano-spool"));
        cmd.env_clear();
        for k in ["PATH", "HOME", "TMPDIR"] {
            if let Ok(v) = std::env::var(k) {
                cmd.env(k, v);
            }
        }
        let mut child = cmd
            .args([
                "serve",
                "--addr",
                "127.0.0.1:0",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--parsers-dir",
                parsers_dir.to_str().unwrap(),
                "--flush-secs",
                "1",
                "--flush-rows",
                "40",
                "--compact-threshold",
                "2",
                "--l2-compact-threshold",
                "2",
                "--gc-grace-secs",
                "600",
                "--wal",
                "true",
            ])
            .env("NANO_INGEST_TOKEN", INGEST_TOKEN)
            .env("NANO_INTERNAL_CONTROL_TOKEN", CONTROL_TOKEN)
            .env("NANO_INTERNAL_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("NANO_OCSF_DISK_HIGH_WATER_PCT", "0")
            .env("NANO_OCSF_DISK_EMERGENCY_PAUSE_PCT", "0")
            .env("RUST_LOG", "warn")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn nano-spool serve");
        let log = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = mpsc::channel::<String>();
        let mut readers = Vec::new();
        let stdout = child.stdout.take().unwrap();
        {
            let log = Arc::clone(&log);
            readers.push(std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if let Some(rest) = line.strip_prefix("Auto-OCSF front door listening on ") {
                        let _ = tx.send(rest.trim().to_string());
                    }
                    log.lock().unwrap().push(line);
                }
            }));
        }
        let stderr = child.stderr.take().unwrap();
        {
            let log = Arc::clone(&log);
            readers.push(std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    log.lock().unwrap().push(line);
                }
            }));
        }
        let base = match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(b) => b,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("serve never printed its URL; log: {:?}", log.lock().unwrap());
            }
        };
        Self { child: Some(child), readers, base, log }
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        for r in self.readers.drain(..) {
            let _ = r.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn wait_ready(c: &reqwest::Client, base: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(r) = c.get(format!("{base}/readyz")).send().await {
            if r.status().is_success() {
                return;
            }
        }
        assert!(Instant::now() < deadline, "{base}/readyz never became ready");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn event(seq: u64, ts_ms: i64) -> Value {
    let user = if seq % 7 == 3 { SUBJECT.to_string() } else { format!("user{}@example.com", seq % 13) };
    json!({
        "timestamp": chrono::DateTime::from_timestamp_millis(ts_ms).unwrap().to_rfc3339(),
        "client_ip": format!("10.40.{}.{}", (seq / 250) % 250, seq % 250),
        "method": "GET",
        "host": "dr.example.com",
        "path": format!("/v1/item/{seq}"),
        "status_code": 200,
        "user": user,
        "user_agent": "fable2-dr/1",
        "bytes_out": 100 + (seq % 900),
        "fable_seq": seq,
    })
}

fn seq_of(payload: &Value) -> Option<u64> {
    let text = payload.to_string();
    let i = text.find("fable_seq")?;
    let digits: String = text[i + "fable_seq".len()..]
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

fn mentions_subject(payload: &Value) -> bool {
    payload.to_string().to_ascii_lowercase().contains(SUBJECT)
}

#[derive(Debug, PartialEq)]
struct StoreState {
    rows: u64,
    ids: BTreeSet<[u8; 16]>,
    seqs: BTreeSet<u64>,
    compacted_segments: usize,
    subject_rows_referenced: usize,
}

/// Everything the manifest references.
fn store_state(data_dir: &Path) -> StoreState {
    let manifest = SegmentManifest::load(data_dir).unwrap().expect("manifest exists");
    let mut st = StoreState {
        rows: 0,
        ids: BTreeSet::new(),
        seqs: BTreeSet::new(),
        compacted_segments: 0,
        subject_rows_referenced: 0,
    };
    for seg in &manifest.segments {
        if seg.tier != TIER_L0 {
            st.compacted_segments += 1;
        }
        let reader = SegmentReader::open_local(data_dir.join(&seg.file_name)).unwrap();
        let recs = read_all_records_from_segment(&reader).unwrap();
        assert_eq!(recs.len() as u64, seg.row_count, "{}", seg.file_name);
        for r in recs {
            st.rows += 1;
            assert!(st.ids.insert(r.id), "duplicate id in {}", seg.file_name);
            if let Some(s) = seq_of(&r.payload) {
                st.seqs.insert(s);
            }
            if mentions_subject(&r.payload) {
                st.subject_rows_referenced += 1;
            }
        }
    }
    st
}

/// Every `.seg` file anywhere under `dir` (referenced or not), decoded: the subject must not be
/// physically present in any of them.
fn subject_rows_on_disk(dir: &Path) -> (usize, usize) {
    let mut files = 0;
    let mut hits = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for ent in fs::read_dir(&d).unwrap().filter_map(Result::ok) {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "seg") {
                files += 1;
                if let Ok(reader) = SegmentReader::open_local(&p) {
                    if let Ok(recs) = read_all_records_from_segment(&reader) {
                        hits += recs.iter().filter(|r| mentions_subject(&r.payload)).count();
                    }
                }
            }
        }
    }
    (files, hits)
}

fn backup_tool() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/nano-ocsf-backup.py")
}

fn run_tool(args: &[&str]) -> String {
    let out = Command::new("python3")
        .arg("-I")
        .arg(backup_tool())
        .args(args)
        .output()
        .expect("run python3 nano-ocsf-backup.py");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "nano-ocsf-backup.py {args:?} failed: {text}");
    text
}

async fn post(c: &reqwest::Client, url: String, body: Value) -> (u16, Value) {
    let r = c
        .post(url)
        .header("x-nano-internal-token", CONTROL_TOKEN)
        .header("x-nano-internal-admin-token", ADMIN_TOKEN)
        .json(&body)
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

async fn forge_status(c: &reqwest::Client, base: &str) -> Value {
    c.get(format!("{base}/internal/parsers/forge/status"))
        .header("x-nano-internal-token", CONTROL_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fable2_hot_backup_restore_keeps_rows_forge_guards_and_gdpr_erasure() {
    if !backup_tool().exists()
        && !Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../nanosiem-core/Cargo.toml")
            .is_file()
    {
        // Standalone nano-rs/spool mirror checkout (no parent monorepo scripts/).
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let data1 = root.join("data1");
    let data2 = root.join("data2");
    let backup = root.join("backup");
    let parsers_dir = root.join("parsers");
    fs::create_dir_all(&data1).unwrap();
    fs::create_dir_all(&parsers_dir).unwrap();
    let c = reqwest::Client::builder().timeout(Duration::from_secs(30)).build().unwrap();

    let mut s1 = Server::spawn(&data1, &parsers_dir);
    wait_ready(&c, &s1.base).await;
    let base = s1.base.clone();

    // --- forged parsers: A active at revision 3; B promoted at 2 then deleted at 4 ---
    let samples: Vec<String> = (0..3).map(|i| event(1_000_000 + i, 1_795_900_000_000).to_string()).collect();
    let engine = ocsf_forge::cegis::ForgeEngine::offline(ocsf_forge::cegis::ForgeConfig::default());
    let art_a = engine.forge(&samples, Some("fable2_dr_a")).await.unwrap();
    let art_b = engine.forge(&samples, Some("fable2_dr_b")).await.unwrap();
    assert!(art_a.verification.passed && art_b.verification.passed);
    assert_ne!(art_a.parser_name, art_b.parser_name);
    let fp = nano_spool::ingest::structural_fingerprint(&samples[0]);
    let (st, body) = post(
        &c,
        format!("{base}/internal/parsers/forge/promote"),
        json!({ "parser_yaml": art_a.parser_yaml, "samples": samples, "fingerprint": fp, "revision": 3 }),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let name_a = body["parser_name"].as_str().unwrap().to_string();
    let (st, body) = post(
        &c,
        format!("{base}/internal/parsers/forge/promote"),
        json!({ "parser_yaml": art_b.parser_yaml, "samples": samples, "revision": 2 }),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let name_b = body["parser_name"].as_str().unwrap().to_string();
    let r = c
        .delete(format!("{base}/internal/parsers/forge/{name_b}"))
        .header("x-nano-internal-token", CONTROL_TOKEN)
        .header("x-nano-forge-revision", "4")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let yaml_a_before = fs::read_to_string(data1.join("auto_parsers/default").join(&name_a).join("parser.yaml")).unwrap();

    // --- traffic until there are compacted segments ---
    let mut seq = 0u64;
    let t = Instant::now();
    loop {
        let now = chrono::Utc::now().timestamp_millis();
        let mut body = String::new();
        for _ in 0..50 {
            body.push_str(&event(seq, now - 2_000 + (seq % 1_000) as i64).to_string());
            body.push('\n');
            seq += 1;
        }
        let r = c
            .post(format!("{base}/ingest"))
            .header("X-Nano-Ingest-Token", INGEST_TOKEN)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let b: Value = r.json().await.unwrap();
        assert_eq!(b["accepted"].as_u64(), Some(50), "{b}");
        if seq % 200 == 0 {
            let _ = post(&c, format!("{base}/internal/storage/reparse"), json!({ "class_uid": 0, "flush_first": true, "max_segments": 4 })).await;
            if seq >= 600 && store_state(&data1).compacted_segments > 0 {
                break;
            }
        }
        assert!(t.elapsed() < Duration::from_secs(60), "no compacted segment appeared");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Let the last flush land so the pre-backup state is quiescent.
    let _ = post(&c, format!("{base}/internal/storage/reparse"), json!({ "class_uid": 0, "flush_first": true, "max_segments": 1 })).await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let ingested = seq;
    let before_erase = store_state(&data1);
    assert!(before_erase.subject_rows_referenced > 0, "test data must contain the subject");

    // --- physical GDPR erasure ---
    let (st, rep) = post(
        &c,
        format!("{base}/internal/storage/gdpr/erase"),
        json!({ "tenant_id": "default", "subject_values": [SUBJECT], "mode": "drop_matching_rows", "request_id": "fable2-dr-1" }),
    )
    .await;
    assert_eq!(st, 200, "GDPR erasure: {rep}");
    assert_eq!(rep["complete"], true, "{rep}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = store_state(&data1);
    assert_eq!(before.subject_rows_referenced, 0, "erasure left the subject referenced");
    assert_eq!(
        before.rows,
        before_erase.rows - before_erase.subject_rows_referenced as u64,
        "erasure must drop exactly the subject's rows"
    );
    assert!(before.compacted_segments > 0);
    let ledger1 = fs::read_to_string(data1.join("auto_parsers/.forge_control.json")).expect("ledger persisted");
    assert!(ledger1.contains("\"tombstone_revision\": 4") && ledger1.contains("\"active_revision\": 3"), "{ledger1}");

    // --- hot backup while the node keeps running ---
    let out = run_tool(&["backup", "--data-dir", data1.to_str().unwrap(), "--dest", backup.to_str().unwrap(), "--include-events"]);
    eprintln!("backup: {}", out.lines().last().unwrap_or(""));
    let bm: Value = serde_json::from_str(&fs::read_to_string(backup.join("backup_manifest.json")).unwrap()).unwrap();
    let paths: HashSet<String> = bm["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap().to_string()).collect();
    assert!(paths.contains("auto_parsers/.forge_control.json"), "backup is missing the forge control ledger: {paths:?}");
    let (backup_segs, backup_subject_rows) = subject_rows_on_disk(&backup);
    assert!(backup_segs > 0);
    assert_eq!(backup_subject_rows, 0, "the backup holds erased subject rows");
    s1.stop();

    // --- restore into a fresh dir and boot a fresh node ---
    let out = run_tool(&["restore", "--backup-dir", backup.to_str().unwrap(), "--target-dir", data2.to_str().unwrap()]);
    eprintln!("restore: {}", out.lines().last().unwrap_or(""));
    let mut s2 = Server::spawn(&data2, &parsers_dir);
    wait_ready(&c, &s2.base).await;
    let base2 = s2.base.clone();
    // Give any boot-time GDPR re-apply and WAL replay a moment, then flush whatever replayed.
    let _ = post(&c, format!("{base2}/internal/storage/reparse"), json!({ "class_uid": 0, "flush_first": true, "max_segments": 1 })).await;
    tokio::time::sleep(Duration::from_millis(2_000)).await;

    // 1. rows and identities match exactly.
    let after = store_state(&data2);
    assert_eq!(after.rows, before.rows, "row count changed across backup/restore");
    assert_eq!(after.ids, before.ids, "record id set changed across backup/restore");
    assert_eq!(after.seqs, before.seqs, "event set changed across backup/restore");
    assert!(before.seqs.len() as u64 <= ingested);

    // 2. forge parser and guards survive.
    let st = forge_status(&c, &base2).await;
    let listed: Vec<&Value> = st["auto_forged_parsers"].as_array().unwrap().iter().collect();
    let a = listed.iter().find(|p| p["parser_name"] == name_a.as_str()).unwrap_or_else(|| panic!("parser A lost: {st}"));
    assert_ne!(a["disabled"], true);
    assert!(listed.iter().all(|p| p["parser_name"] != name_b.as_str()), "deleted parser B is back: {st}");
    let yaml_a_after = fs::read_to_string(data2.join("auto_parsers/default").join(&name_a).join("parser.yaml")).unwrap();
    assert_eq!(yaml_a_after, yaml_a_before);
    let (st, body) = post(
        &c,
        format!("{base2}/internal/parsers/forge/promote"),
        json!({ "parser_yaml": art_a.parser_yaml, "samples": samples, "revision": 2 }),
    )
    .await;
    assert_eq!(st, 409, "an older promote of A must still be refused after restore: {body}");
    let (st, body) = post(
        &c,
        format!("{base2}/internal/parsers/forge/promote"),
        json!({ "parser_yaml": art_b.parser_yaml, "samples": samples, "revision": 3 }),
    )
    .await;
    assert_eq!(st, 409, "the deleted parser B must not be resurrected after restore: {body}");
    assert_eq!(body["tombstone_revision"], 4);

    // 3. the erased subject stays erased: referenced segments, every segment file on disk,
    //    after re-arm / re-apply and WAL replay on the restored node.
    let (segs_on_disk, subject_on_disk) = subject_rows_on_disk(&data2);
    assert!(segs_on_disk > 0);
    assert_eq!(subject_on_disk, 0, "restored node holds erased subject rows on disk");
    assert_eq!(after.subject_rows_referenced, 0);
    let log = s2.log.lock().unwrap().clone();
    assert!(!log.iter().any(|l| l.contains("panicked")), "restored node panicked: {log:#?}");
    // Restart once more: a re-arm marker (if any) has been consumed and nothing reappears.
    s2.stop();
    let s3 = Server::spawn(&data2, &parsers_dir);
    wait_ready(&c, &s3.base).await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let again = store_state(&data2);
    assert_eq!(again.ids, before.ids);
    assert_eq!(subject_rows_on_disk(&data2).1, 0);
    eprintln!(
        "FABLE2 DR: ingested={ingested} rows={} ids={} compacted_segments={} erased_rows={} backup_files={}",
        after.rows,
        after.ids.len(),
        before.compacted_segments,
        before_erase.subject_rows_referenced,
        paths.len()
    );
    drop(s3);
}
