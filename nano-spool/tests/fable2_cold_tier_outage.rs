// SPDX-License-Identifier: AGPL-3.0-or-later

//! FABLE wave 2, scenario D: searching while the cold-tier S3/RustFS endpoint is down.
//!
//! Cold Parquet objects are offloaded with the real cold-tier cycle, then read through the real
//! S3 client against a local fake endpoint on 127.0.0.1 that can refuse connections (nothing
//! listening), hang (accept and never answer), or serve the objects. Each outage must end in a
//! clean error within the client's timeout budget, with no panic, no leaked file descriptors and
//! no connection left open, and the same query must work again once the endpoint is back.
//! A hung endpoint must also not hold the shared DuckDB permit, so queries that do not need the
//! object store (cache hits) keep running during the outage.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nano_spool::query::{execute_federated_npl, QueryEngine};
use nano_spool::storage::{
    run_cold_tier_cycle_coordinated, sweep_pending_deletes_coordinated, write_segment_atomic_with_sidecar,
    ColdSegmentRef, ColdTierConfig, ColdTierFormat, ColdTierOptions, ManifestCoordinator,
    ManifestSegmentEntry, ObjectStore, S3CompatObjectStore, S3Config, WriterConfig, TIER_L2,
};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use serde_json::json;

/// The FD-leak check counts the whole process's descriptors, so the tests in this file run
/// one at a time; otherwise one test's sockets and cache files read as the other's leak.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

const MODE_HANG: u8 = 1;
const MODE_SERVE: u8 = 2;
const BUCKET: &str = "cold";
const PREFIX: &str = "siem_archive";

/// Fake S3 endpoint: `MODE_HANG` accepts and never answers; `MODE_SERVE` answers GET/HEAD
/// `/<bucket>/<key>` from `root/<key>` (path-style, signature not checked).
struct FakeS3 {
    addr: SocketAddr,
    mode: Arc<AtomicU8>,
    open_conns: Arc<AtomicUsize>,
    accepted: Arc<AtomicUsize>,
}

impl FakeS3 {
    fn start(root: PathBuf, mode: u8) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mode = Arc::new(AtomicU8::new(mode));
        let open_conns = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(AtomicUsize::new(0));
        let (m, o, a) = (Arc::clone(&mode), Arc::clone(&open_conns), Arc::clone(&accepted));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                a.fetch_add(1, Ordering::SeqCst);
                o.fetch_add(1, Ordering::SeqCst);
                let (m, o, root) = (Arc::clone(&m), Arc::clone(&o), root.clone());
                std::thread::spawn(move || {
                    handle_conn(stream, &m, &root);
                    o.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self { addr, mode, open_conns, accepted }
    }

    fn set_mode(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }

    fn wait_no_open_conns(&self, within: Duration) -> bool {
        let t = Instant::now();
        while t.elapsed() < within {
            if self.open_conns.load(Ordering::SeqCst) == 0 {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

fn handle_conn(stream: TcpStream, mode: &AtomicU8, root: &Path) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut stream = stream;
    loop {
        if mode.load(Ordering::SeqCst) == MODE_HANG {
            // Never answer; return once the client closes the connection.
            let mut buf = [0u8; 1024];
            match reader.read(&mut buf) {
                Ok(0) => return,
                Ok(_) => continue,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                Err(_) => return,
            }
        }
        let mut request_line = String::new();
        match reader.read_line(&mut request_line) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
            Err(_) => return,
        }
        let mut range: Option<(u64, u64)> = None;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("range: bytes=") {
                let v = v.trim();
                if let Some((a, b)) = v.split_once('-') {
                    if let (Ok(a), Ok(b)) = (a.parse(), b.parse()) {
                        range = Some((a, b));
                    }
                }
            }
        }
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").split('?').next().unwrap_or("").to_string();
        let key = percent_decode(path.trim_start_matches('/').strip_prefix(&format!("{BUCKET}/")).unwrap_or(""));
        let file = root.join(key);
        let resp = match std::fs::read(&file) {
            Ok(bytes) => {
                let (status, body, extra) = match range {
                    Some((a, b)) if (a as usize) < bytes.len() => {
                        let end = (b as usize).min(bytes.len() - 1);
                        (
                            "206 Partial Content",
                            bytes[a as usize..=end].to_vec(),
                            format!("Content-Range: bytes {a}-{end}/{}\r\n", bytes.len()),
                        )
                    }
                    _ => ("200 OK", bytes, String::new()),
                };
                let mut out = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nETag: \"fake\"\r\n{extra}Connection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                if method != "HEAD" {
                    out.extend_from_slice(&body);
                }
                out
            }
            Err(_) => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        };
        let _ = stream.write_all(&resp);
        let _ = stream.flush();
        return;
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn open_fd_count() -> usize {
    for dir in ["/dev/fd", "/proc/self/fd"] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            return rd.count();
        }
    }
    0
}

fn rec(ts: i64, class_uid: u32, seed: u64, host: &str) -> OcsfRecord {
    let payload = json!({
        "class_uid": class_uid,
        "time": ts,
        "device": { "hostname": host },
        "message": format!("cold row {seed} on {host}"),
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(ts, class_uid, 1, seed),
        event_time_ms: ts,
        ingest_time_ms: ts + 5,
        class_uid,
        ocsf_version: OcsfVersion::V1_9,
        source_type_id: 11,
        source_type: "fable2_cold".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

/// Two aged segments (classes 1007 and 3002, 3 rows each) offloaded to a local cold dir with
/// the real cold-tier cycle. Returns `(data_dir, cold_dir, cold refs)`.
fn offload_two_cold_segments() -> (tempfile::TempDir, tempfile::TempDir, Vec<ColdSegmentRef>) {
    let data_dir = tempfile::tempdir().unwrap();
    let cold_dir = tempfile::tempdir().unwrap();
    let coord = ManifestCoordinator::open(data_dir.path()).unwrap();
    let now = chrono::Utc::now().timestamp_millis();
    let old_ts = now - 10 * 86_400_000;
    for (class_uid, file) in [(1007u32, "l2_c1007_f2.seg"), (3002, "l2_c3002_f2.seg")] {
        let rows: Vec<OcsfRecord> = (0..3)
            .map(|i| rec(old_ts + i * 1_000, class_uid, u64::from(class_uid) * 10 + i as u64, "cold-host"))
            .collect();
        let (meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join(file),
            rows,
            WriterConfig { segment_id: file.trim_end_matches(".seg").into(), ..WriterConfig::default() },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, file.into(), TIER_L2), None)
            .unwrap();
    }
    let mut cold_cfg =
        ColdTierConfig::local(cold_dir.path(), 7, 90).with_format(ColdTierFormat::Parquet);
    cold_cfg.prefix = PREFIX.to_string();
    let local_store = cold_cfg.build_object_store().unwrap().unwrap();
    let report = run_cold_tier_cycle_coordinated(
        &coord,
        &cold_cfg,
        local_store.as_ref(),
        &ColdTierOptions::from_config(&cold_cfg, 0),
        now,
    )
    .unwrap();
    assert_eq!(report.segments_tiered, 2, "{report:?}");
    sweep_pending_deletes_coordinated(&coord, now + 1_000).unwrap();
    let cold = coord.snapshot().cold_segments.clone();
    assert_eq!(cold.len(), 2);
    (data_dir, cold_dir, cold)
}

/// The production S3 client with a short per-request timeout so the test stays fast; the
/// retry policy is the production default.
fn s3_store(addr: SocketAddr, timeout: Duration) -> Arc<dyn ObjectStore> {
    let mut cfg = S3Config::new(format!("http://{addr}"), BUCKET, "us-east-1", "fable2", "fable2-secret")
        .with_timeout(timeout);
    cfg.prefix = PREFIX.to_string();
    Arc::new(S3CompatObjectStore::new(cfg).unwrap())
}

fn query(
    engine: &QueryEngine,
    npl: &str,
    cold: &[ColdSegmentRef],
    store: &Arc<dyn ObjectStore>,
    cache_dir: &Path,
) -> anyhow::Result<usize> {
    execute_federated_npl(engine, npl, &[], cold, Some(store), cache_dir, &RbacScope::unrestricted())
        .map(|(res, _, _)| res.rows.len())
}

#[test]
fn fable2_cold_endpoint_refused_or_hung_fails_cleanly_and_recovers() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (data_dir, cold_dir, cold) = offload_two_cold_segments();
    let engine = QueryEngine::default();
    let timeout = Duration::from_millis(800);
    // Worst case for one object: every production attempt times out, plus backoff.
    let budget = timeout * nano_spool::storage::object_store::DEFAULT_OBJECT_STORE_MAX_ATTEMPTS as u32
        + Duration::from_secs(5);

    // Warm-up so lazily created pools, runtimes and caches are not counted as leaks.
    let warm = FakeS3::start(cold_dir.path().to_path_buf(), MODE_SERVE);
    let warm_store = s3_store(warm.addr, timeout);
    // One cache dir for the whole test: each new cache dir opens a process-wide cache of its
    // own, which would read as a leak. Class 3002 is cached now; class 1007 is not.
    let cache = data_dir.path().join("cold_cache");
    assert_eq!(query(&engine, "class_uid=3002", &cold, &warm_store, &cache).unwrap(), 3);
    drop(warm_store);
    assert!(warm.wait_no_open_conns(Duration::from_secs(5)));
    let fds_before = open_fd_count();

    // 1. Connection refused: nothing listens on the port.
    let refused_addr = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let store = s3_store(refused_addr, timeout);
    let t = Instant::now();
    let err = query(&engine, "class_uid=1007", &cold, &store, &cache).expect_err("refused endpoint must fail");
    let refused_elapsed = t.elapsed();
    assert!(refused_elapsed < budget, "refused took {refused_elapsed:?}");
    assert!(format!("{err:#}").contains("cold Parquet object"), "{err:#}");
    drop(store);

    // 2. Hung endpoint: accepts the connection and never answers.
    let fake = FakeS3::start(cold_dir.path().to_path_buf(), MODE_HANG);
    let store = s3_store(fake.addr, timeout);
    let t = Instant::now();
    let err = query(&engine, "class_uid=1007", &cold, &store, &cache).expect_err("hung endpoint must fail");
    let hang_elapsed = t.elapsed();
    assert!(hang_elapsed >= timeout, "a hung endpoint cannot fail before the timeout: {hang_elapsed:?}");
    assert!(hang_elapsed < budget, "hung endpoint took {hang_elapsed:?} (budget {budget:?})");
    assert!(format!("{err:#}").contains("cold Parquet object"), "{err:#}");
    assert!(fake.accepted.load(Ordering::SeqCst) >= 1);
    assert!(fake.wait_no_open_conns(Duration::from_secs(5)), "client left hung connections open");

    // 3. Recovery without a restart: the same store and query work once the endpoint answers.
    fake.set_mode(MODE_SERVE);
    assert_eq!(query(&engine, "class_uid=1007", &cold, &store, &cache).unwrap(), 3);
    assert_eq!(query(&engine, "class_uid=3002", &cold, &store, &cache).unwrap(), 3);
    drop(store);
    assert!(fake.wait_no_open_conns(Duration::from_secs(5)));

    let fds_after = open_fd_count();
    assert!(
        fds_after <= fds_before + 2,
        "file descriptors leaked across the outage: before={fds_before} after={fds_after}"
    );
    println!(
        "FABLE2 cold outage: refused={refused_elapsed:?} hang={hang_elapsed:?} budget={budget:?} fds {fds_before}->{fds_after}"
    );
    drop(data_dir);
}

/// A query waiting on a hung cold endpoint must not hold the DuckDB permit: with one permit, a
/// query served from the local cold cache still finishes at once instead of waiting for the
/// hung fetch to time out.
#[test]
fn fable2_hung_cold_fetch_does_not_hold_the_duckdb_permit() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (data_dir, cold_dir, cold) = offload_two_cold_segments();
    let engine = Arc::new(QueryEngine::default().with_max_concurrent_duckdb(1));
    let fake = FakeS3::start(cold_dir.path().to_path_buf(), MODE_SERVE);
    let timeout = Duration::from_secs(4);
    let store = s3_store(fake.addr, timeout);
    let cache = data_dir.path().join("cache_permit");

    // Cache class 1007 while the endpoint is healthy, then hang it.
    assert_eq!(query(&engine, "class_uid=1007", &cold, &store, &cache).unwrap(), 3);
    fake.set_mode(MODE_HANG);
    let accepted_before = fake.accepted.load(Ordering::SeqCst);

    let (e2, c2, s2, k2) = (Arc::clone(&engine), cold.clone(), Arc::clone(&store), cache.clone());
    let hung = std::thread::spawn(move || {
        let t = Instant::now();
        let res = query(&e2, "class_uid=3002", &c2, &s2, &k2);
        (res.is_err(), t.elapsed())
    });
    // Wait until the class 3002 fetch is in flight on the hung endpoint.
    let t = Instant::now();
    while fake.accepted.load(Ordering::SeqCst) == accepted_before {
        assert!(t.elapsed() < Duration::from_secs(10), "cold fetch never reached the endpoint");
        std::thread::sleep(Duration::from_millis(10));
    }

    let t = Instant::now();
    let rows = query(&engine, "class_uid=1007", &cold, &store, &cache).unwrap();
    let cached_elapsed = t.elapsed();
    assert_eq!(rows, 3);
    assert!(!hung.is_finished(), "the hung fetch finished before the cached query could be checked");
    assert!(
        cached_elapsed < Duration::from_secs(2),
        "a cache-hit query waited {cached_elapsed:?} behind a hung cold fetch (timeout {timeout:?})"
    );

    let (failed, hung_elapsed) = hung.join().unwrap();
    assert!(failed, "the hung fetch must fail");
    assert!(hung_elapsed >= timeout);
    drop(data_dir);
}
