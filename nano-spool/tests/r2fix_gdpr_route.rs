// SPDX-License-Identifier: AGPL-3.0-or-later

//! R2 B1 fix proof: physical GDPR erasure is reachable from the product, through
//! `POST /internal/storage/gdpr/erase` on a running node and the `gdpr-erase` command on a
//! stopped one. Each test asserts the subject is gone from every file in the data dir.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const STATIC_TOKEN: &str = "r2fix-static-ingest-token";
const INTERNAL_TOKEN: &str = "r2fix-internal-control-token";
const ADMIN_TOKEN: &str = "r2fix-internal-admin-token";
const EMAIL: &str = "erase.me.r2fix@subject.example";

fn port() -> u16 {
    std::env::var("R2FIX_GDPR_PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(18950)
}

fn http(port: u16, req: &str) -> (u16, String) {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let code = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, text)
}

fn post(port: u16, path: &str, auth: &str, body: &str) -> (u16, String) {
    http(
        port,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\n{auth}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn files_naming_subject(dir: &Path) -> Vec<String> {
    fn walk(d: &Path, out: &mut Vec<std::path::PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.filter_map(Result::ok) {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else {
                    out.push(p);
                }
            }
        }
    }
    let mut files = Vec::new();
    walk(dir, &mut files);
    let mut hits = Vec::new();
    for p in files {
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        // Round 3 #7: the rules file and receipts are scanned too (no plaintext on disk).
        if name.ends_with(".log") {
            continue;
        }
        let decoded = if name.ends_with(".seg") {
            nano_spool::storage::SegmentReader::open_local(&p)
                .ok()
                .and_then(|r| nano_spool::storage::live_store::read_all_records_from_segment(&r).ok())
                .map(|recs| serde_json::to_string(&recs).unwrap_or_default())
                .unwrap_or_default()
        } else if p.to_string_lossy().contains("/wal/") {
            nano_spool::storage::live_store::read_wal_file(&p)
                .map(|w| serde_json::to_string(&w.batches).unwrap_or_default())
                .unwrap_or_default()
        } else {
            String::from_utf8_lossy(&std::fs::read(&p).unwrap_or_default()).to_string()
        };
        if decoded.contains(EMAIL) {
            hits.push(p.display().to_string());
        }
    }
    hits
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn r2fix_gdpr_erase_route_on_running_node_erases_buffer_wal_and_segments() {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(240));
        eprintln!("R2FIX watchdog: aborting");
        std::process::abort();
    });
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let parsers = tmp.path().join("parsers");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&parsers).unwrap();
    let p = port();
    let child = Command::new(env!("CARGO_BIN_EXE_nano-spool"))
        .args([
            "serve", "--addr", &format!("127.0.0.1:{p}"),
            "--data-dir", data.to_str().unwrap(),
            "--parsers-dir", parsers.to_str().unwrap(),
            "--flush-secs", "3600", "--flush-rows", "65536", "--wal", "true",
        ])
        .env("NANO_INGEST_TOKEN", STATIC_TOKEN)
        .env("NANO_INTERNAL_CONTROL_TOKEN", INTERNAL_TOKEN)
        .env("NANO_INTERNAL_ADMIN_TOKEN", ADMIN_TOKEN)
        .env("NANO_OCSF_DISK_HIGH_WATER_PCT", "0")
        .env("NANO_OCSF_DISK_EMERGENCY_PAUSE_PCT", "0")
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _srv = Server(child);
    let t0 = Instant::now();
    loop {
        if std::net::TcpStream::connect(("127.0.0.1", p)).is_ok()
            && http(p, "GET /readyz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").0 == 200
        {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(60), "server not ready");
        std::thread::sleep(Duration::from_millis(100));
    }
    // Two events naming the subject, one that does not. They stay in the flush buffer + WAL.
    let body = format!(
        "{{\"user\":\"{EMAIL}\",\"msg\":\"login\"}}\n{{\"user\":\"{EMAIL}\",\"msg\":\"logout\"}}\n{{\"user\":\"other@corp.example\",\"msg\":\"login\"}}\n"
    );
    let (code, _) = post(p, "/ingest", &format!("X-Nano-Ingest-Token: {STATIC_TOKEN}"), &body);
    assert_eq!(code, 200);
    assert!(!files_naming_subject(&data).is_empty(), "setup: the WAL must hold the subject");

    // Unauthenticated: refused.
    let req = format!("{{\"tenant_id\":\"default\",\"subject_values\":[\"{EMAIL}\"],\"mode\":\"drop_matching_rows\"}}");
    let (code, _) = post(p, "/internal/storage/gdpr/erase", "X-Nano-Internal-Token: wrong", &req);
    assert_eq!(code, 401);
    // Missing subject: 400 (with the admin token; authorization is checked first, Wave 6B).
    let (code, _) = post(
        p,
        "/internal/storage/gdpr/erase",
        &format!("X-Nano-Internal-Token: {INTERNAL_TOKEN}\r\nX-Nano-Internal-Admin-Token: {ADMIN_TOKEN}"),
        "{\"tenant_id\":\"default\"}",
    );
    assert_eq!(code, 400);

    // Wave 6B (R3-a3-10): the control token alone is not enough (an older API's call).
    let (code, text) = post(p, "/internal/storage/gdpr/erase", &format!("X-Nano-Internal-Token: {INTERNAL_TOKEN}"), &req);
    assert_eq!(code, 403, "{text}");
    assert!(text.contains("admin_scope_required"), "{text}");
    let (code, _) = post(
        p,
        "/internal/storage/gdpr/erase",
        &format!("X-Nano-Internal-Token: {INTERNAL_TOKEN}\r\nX-Nano-Internal-Admin-Token: wrong"),
        &req,
    );
    assert_eq!(code, 403);
    let (code, text) = post(
        p,
        "/internal/storage/gdpr/erase",
        &format!("X-Nano-Internal-Token: {INTERNAL_TOKEN}\r\nX-Nano-Internal-Admin-Token: {ADMIN_TOKEN}"),
        &req,
    );
    println!("R2FIX erase response: {text}");
    assert_eq!(code, 200, "erasure must complete: {text}");
    assert!(text.contains("\"complete\":true"), "{text}");
    let hits = files_naming_subject(&data);
    assert!(hits.is_empty(), "subject still on disk after a completed erasure: {hits:?}");
    // Round 3 #7: a verified-clean erasure deletes its rule and keeps a receipt without PII.
    assert!(text.contains("\"rule_deleted\":true"), "{text}");
    let rules = std::fs::read_to_string(data.join("gdpr_erasure_rules.json")).unwrap_or_default();
    assert!(!rules.contains("tenant_id"), "the rule must be gone: {rules}");
    let receipts = std::fs::read_to_string(data.join("gdpr_erasure_receipts.jsonl")).unwrap();
    let hash = nano_spool::storage::live_store::gdpr_subject_hash(EMAIL);
    // Wave 6B (R3-a3-7): the receipt holds the KEYED digest (the install's receipt key, mode
    // 0600), so it cannot be brute-forced back to the subject; never the plain SHA-256.
    let key = nano_spool::storage::live_store::gdpr_receipt_key(&data).unwrap();
    let keyed = nano_spool::storage::live_store::gdpr_keyed_subject_hash(&key, &hash);
    assert!(
        receipts.contains(&keyed) && !receipts.contains(&hash) && !receipts.contains(EMAIL),
        "{receipts}"
    );
    assert!(receipts.contains("\"subject_hash_alg\":\"hmac-sha256-v1\""), "{receipts}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(data.join("gdpr_receipt.key")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "receipt key file mode");
    }

    // A hash-only request (no plaintext sent at all) erases the subject from the WAL too.
    let other = "hash.only.r2fix@subject.example";
    let body = format!("{{\"user\":\"{other}\",\"msg\":\"x\"}}\n{{\"user\":\"keep@corp.example\",\"msg\":\"y\"}}\n");
    let (code, _) = post(p, "/ingest", &format!("X-Nano-Ingest-Token: {STATIC_TOKEN}"), &body);
    assert_eq!(code, 200);
    let req = format!(
        "{{\"tenant_id\":\"default\",\"subject_hashes\":[\"{}\"],\"subject_lengths\":[{}],\"request_id\":\"r3-7-hash\",\"mode\":\"drop_matching_rows\"}}",
        nano_spool::storage::live_store::gdpr_subject_hash(other),
        other.len()
    );
    let (code, text) = post(
        p,
        "/internal/storage/gdpr/erase",
        &format!("X-Nano-Internal-Token: {INTERNAL_TOKEN}\r\nX-Nano-Internal-Admin-Token: {ADMIN_TOKEN}"),
        &req,
    );
    assert_eq!(code, 200, "hash-only erasure must complete: {text}");
    let mut left = Vec::new();
    for f in walk_all(&data) {
        let decoded = if f.to_string_lossy().contains("/wal/") {
            nano_spool::storage::live_store::read_wal_file(&f)
                .map(|w| serde_json::to_string(&w.batches).unwrap_or_default())
                .unwrap_or_default()
        } else {
            String::from_utf8_lossy(&std::fs::read(&f).unwrap_or_default()).to_string()
        };
        if decoded.contains(other) {
            left.push(f.display().to_string());
        }
    }
    assert!(left.is_empty(), "hash-only erasure left the subject in {left:?}");
}

fn walk_all(d: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(d) {
        for e in rd.filter_map(Result::ok) {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk_all(&p));
            } else if !p.to_string_lossy().ends_with(".log") {
                out.push(p);
            }
        }
    }
    out
}

#[test]
fn r2fix_gdpr_erase_cli_on_stopped_node() {
    use nano_spool::storage::live_store::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, TIER_L0,
    };
    use nano_spool::storage::WriterConfig;
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    {
        let coord = ManifestCoordinator::open(dir).unwrap();
        let ts = chrono::Utc::now().timestamp_millis() - 60_000;
        let recs: Vec<OcsfRecord> = (0..6u64)
            .map(|i| OcsfRecord {
                id: mint_uuidv8(ts + i as i64, 3002, 1, i),
                event_time_ms: ts + i as i64,
                ingest_time_ms: ts,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "r2fix".into(),
                wire_bytes: 10,
                payload: serde_json::json!({"class_uid": 3002, "time": ts,
                    "user": {"name": if i % 2 == 0 { EMAIL } else { "someone" }}}),
                matched_rule_ids: Vec::new(),
            })
            .collect();
        let path = dir.join("l0_r2fix.seg");
        let cfg = WriterConfig {
            segment_id: "l0_r2fix".into(),
            tenant_id: "tenant-x".into(),
            logical_path: Some(path.to_string_lossy().into_owned()),
            ..WriterConfig::default()
        };
        let (meta, _) = write_segment_atomic_with_sidecar(&path, recs, cfg).unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, "l0_r2fix.seg".into(), TIER_L0), None)
            .unwrap();
        coord.checkpoint().unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_nano-spool"))
        .args(["gdpr-erase", "--dir", dir.to_str().unwrap(), "--tenant-id", "tenant-x", "--subject", EMAIL])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!("R2FIX cli: status={:?} stdout={stdout} stderr={stderr}", out.status);
    assert!(out.status.success());
    assert!(stdout.contains("\"rows_dropped\": 3"), "{stdout}");
    assert!(files_naming_subject(dir).is_empty());
    // Wave 6B (R3-a3-15): --subject still works but warns that argv is visible.
    assert!(stderr.contains("process list"), "{stderr}");
}

/// Wave 6B (R3-a3-15): the subject can come from a file, stdin or NANO_GDPR_SUBJECTS, never
/// on argv; no warning then. With no subject at all the command refuses.
#[test]
fn w6b_gdpr_erase_cli_reads_subjects_off_argv() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    {
        let _ = nano_spool::storage::live_store::ManifestCoordinator::open(dir).unwrap();
    }
    let subj_file = tmp.path().join("subjects.txt");
    std::fs::write(&subj_file, format!("# one per line\n{EMAIL}\n\n")).unwrap();
    let run = |args: &[&str], env: Option<(&str, &str)>, stdin: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nano-spool"));
        cmd.args(["gdpr-erase", "--dir", dir.to_str().unwrap(), "--tenant-id", "tenant-x"]).args(args);
        cmd.env_remove("NANO_GDPR_SUBJECTS");
        if let Some((k, v)) = env {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if let Some(text) = stdin {
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        } else {
            drop(child.stdin.take());
        }
        child.wait_with_output().unwrap()
    };
    for (args, env, stdin) in [
        (vec!["--subject-file", subj_file.to_str().unwrap()], None, None),
        (vec!["--subject-stdin"], None, Some(format!("{EMAIL}\n"))),
        (vec![], Some(("NANO_GDPR_SUBJECTS", EMAIL)), None),
    ] {
        let out = run(&args, env, stdin.as_deref());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {stderr}");
        assert!(!stderr.contains("process list"), "no argv warning for {args:?}: {stderr}");
    }
    let out = run(&[], None, None);
    assert!(!out.status.success(), "no subject: refused");
    assert!(String::from_utf8_lossy(&out.stderr).contains("no subject given"));
}
