// SPDX-License-Identifier: AGPL-3.0-or-later

//! FABLE wave 1, scenario B: real child-process SIGKILL crash loop.
//!
//! Spawns the release `nano-spool serve` binary on a throwaway data dir, blasts
//! `/ingest`, keeps flush, L0->L1 (and L1->L2) compaction and a backparse busy, and SIGKILLs
//! the process at seeded random points. After every restart on the same data dir it checks:
//!
//! 1. clean startup: no WAL or manifest corruption in the child's log;
//! 2. every HTTP-200-acked event is present and readable (zero silent loss);
//! 3. zero duplicate events (by the client's `fable_seq` and by record id);
//! 4. every `.seg` the manifest references exists and decodes completely, with the row count
//!    the manifest claims (unreferenced strays are counted and reported);
//! 5. the forged parser promoted before the loop is still active, byte-identical.
//!
//! Knobs: `FABLE1_CRASH_SEED` (default 20261130) and `FABLE1_CRASH_ITERS` (default 6).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use nano_spool::storage::live_store::{read_all_records_from_segment, SegmentManifest};
use nano_spool::storage::SegmentReader;
use serde_json::{json, Value};

const INGEST_TOKEN: &str = "fable1-crash-ingest";
const CONTROL_TOKEN: &str = "fable1-crash-control";

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }
}

struct Server {
    child: Option<Child>,
    readers: Vec<std::thread::JoinHandle<()>>,
    base: String,
    log: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn spawn(data_dir: &Path, parsers_dir: &Path, extra: &[&str]) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nano-spool"));
        // A clean environment: no LLM keys, cold tier or other host settings can leak in, so
        // the forge stays on its offline backend and nothing reaches an external service.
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
            .args(extra)
            .env("NANO_INGEST_TOKEN", INGEST_TOKEN)
            .env("NANO_INTERNAL_CONTROL_TOKEN", CONTROL_TOKEN)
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

    fn sigkill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill(); // SIGKILL on unix
            let _ = c.wait();
        }
        for r in self.readers.drain(..) {
            let _ = r.join();
        }
    }

    fn log_lines(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.sigkill();
    }
}

async fn wait_ready(c: &reqwest::Client, base: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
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
    json!({
        "timestamp": chrono::DateTime::from_timestamp_millis(ts_ms).unwrap().to_rfc3339(),
        "client_ip": format!("10.30.{}.{}", (seq / 250) % 250, seq % 250),
        "method": "GET",
        "host": "crash.example.com",
        "path": format!("/v1/item/{seq}"),
        "status_code": 200,
        "user_agent": "fable1-crash/1",
        "bytes_out": 100 + (seq % 900),
        "fable_seq": seq,
    })
}

/// Every `fable_seq` a stored record carries (in unmapped fields or the raw line).
fn seqs_in(payload: &Value) -> BTreeSet<u64> {
    let text = payload.to_string();
    let mut out = BTreeSet::new();
    let pat = "fable_seq";
    let mut from = 0;
    while let Some(i) = text[from..].find(pat) {
        let mut j = from + i + pat.len();
        let bytes = text.as_bytes();
        while j < bytes.len() && matches!(bytes[j], b'\\' | b'"' | b':' | b' ' | b'=') {
            j += 1;
        }
        let start = j;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j > start {
            out.insert(text[start..j].parse().unwrap());
        }
        from = j.max(from + i + pat.len());
    }
    out
}

struct Verify {
    seqs: BTreeMap<u64, usize>,
    rows: u64,
    referenced: usize,
    strays: Vec<String>,
}

/// Read everything the manifest references, while the server runs (GC grace keeps replaced
/// segments on disk, so a snapshot stays readable).
fn verify_store(data_dir: &Path) -> Verify {
    let manifest = SegmentManifest::load(data_dir)
        .expect("manifest must load without error")
        .expect("manifest must exist after a restart");
    let mut seqs: BTreeMap<u64, usize> = BTreeMap::new();
    let mut ids: HashSet<[u8; 16]> = HashSet::new();
    let mut rows = 0u64;
    let mut referenced = HashSet::new();
    for seg in &manifest.segments {
        referenced.insert(seg.file_name.clone());
        let path = data_dir.join(&seg.file_name);
        assert!(path.is_file(), "manifest references missing segment {}", seg.file_name);
        let reader = SegmentReader::open_local(&path)
            .unwrap_or_else(|e| panic!("referenced segment {} does not open: {e}", seg.file_name));
        let recs = read_all_records_from_segment(&reader)
            .unwrap_or_else(|e| panic!("referenced segment {} is partial: {e}", seg.file_name));
        assert_eq!(
            recs.len() as u64,
            seg.row_count,
            "segment {} decodes {} rows but the manifest says {}",
            seg.file_name,
            recs.len(),
            seg.row_count
        );
        for r in recs {
            rows += 1;
            assert!(ids.insert(r.id), "duplicate record id across segments in {}", seg.file_name);
            for s in seqs_in(&r.payload) {
                *seqs.entry(s).or_default() += 1;
            }
        }
    }
    for p in &manifest.pending_delete {
        referenced.insert(p.file_name.clone());
    }
    let mut strays = Vec::new();
    for ent in fs::read_dir(data_dir).unwrap().filter_map(Result::ok) {
        let name = ent.file_name().to_string_lossy().into_owned();
        if name.ends_with(".seg") && !referenced.contains(&name) {
            strays.push(name);
        }
    }
    Verify { seqs, rows, referenced: manifest.segments.len(), strays }
}

/// Log lines that would mean WAL or manifest damage (a torn trailing frame / delta line from
/// the SIGKILL itself is expected and tolerated by design).
fn corruption_lines(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter(|l| {
            let l = l.to_ascii_lowercase();
            (l.contains("corrupt") || l.contains("quarantin") || l.contains("bitrot") || l.contains("checksum mismatch"))
                && !l.contains("tolerat")
                && !l.contains("corrupt_frames=0")
        })
        .cloned()
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fable1_sigkill_crash_loop_zero_loss_zero_dupes_manifest_intact() {
    let seed: u64 = std::env::var("FABLE1_CRASH_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(20_261_130);
    let iters: u64 = std::env::var("FABLE1_CRASH_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(6);
    let mut rng = Rng(seed | 1);
    eprintln!("fable1 crash loop: seed={seed} iterations={iters}");

    let tmp = tempfile::tempdir().unwrap();
    // FABLE1_CRASH_KEEP=1 keeps the data dir for post-mortem (printed below).
    let keep = std::env::var("FABLE1_CRASH_KEEP").is_ok();
    let root: PathBuf = if keep { tmp.keep() } else { tmp.path().to_path_buf() };
    eprintln!("fable1 crash loop data root: {}", root.display());
    let data_dir: PathBuf = root.join("data");
    let parsers_dir = root.join("parsers");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&parsers_dir).unwrap();
    let c = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().unwrap();

    // A forged parser promoted before the loop must survive every crash, byte-identical.
    let samples: Vec<String> = (0..3).map(|i| event(1_000_000 + i, 1_795_900_000_000).to_string()).collect();
    let art = ocsf_forge::cegis::ForgeEngine::offline(ocsf_forge::cegis::ForgeConfig::default())
        .forge(&samples, Some("fable1_crash"))
        .await
        .unwrap();
    assert!(art.verification.passed);
    let mut forged_yaml: Option<(String, String)> = None;

    let acked: Arc<Mutex<BTreeSet<u64>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let next_seq = Arc::new(AtomicU64::new(0));
    let mut total_strays = 0usize;
    let t_start = Instant::now();

    for iter in 0..iters {
        let mut srv = Server::spawn(&data_dir, &parsers_dir, &[]);
        wait_ready(&c, &srv.base).await;
        let base = srv.base.clone();

        // ---- checks after (re)start ----
        let bad = corruption_lines(&srv.log_lines());
        assert!(bad.is_empty(), "iteration {iter}: corruption reported at startup: {bad:#?}");
        let v = verify_store(&data_dir);
        let acked_now = acked.lock().unwrap().clone();
        let missing: Vec<u64> = acked_now.iter().filter(|s| !v.seqs.contains_key(s)).copied().take(20).collect();
        assert!(missing.is_empty(), "iteration {iter}: acked events lost: {missing:?} (of {})", acked_now.len());
        let dupes: Vec<(u64, usize)> = v.seqs.iter().filter(|(_, n)| **n > 1).map(|(s, n)| (*s, *n)).take(20).collect();
        assert!(dupes.is_empty(), "iteration {iter}: duplicated events: {dupes:?}");
        total_strays = total_strays.max(v.strays.len());
        eprintln!(
            "iteration {iter}: restart ok; rows={} unique_seqs={} acked={} referenced_segments={} stray_segs={}",
            v.rows,
            v.seqs.len(),
            acked_now.len(),
            v.referenced,
            v.strays.len()
        );
        if let Some((name, yaml)) = &forged_yaml {
            let st: Value = c
                .get(format!("{base}/internal/parsers/forge/status"))
                .header("x-nano-internal-token", CONTROL_TOKEN)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let entry = st["auto_forged_parsers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["parser_name"] == name.as_str())
                .unwrap_or_else(|| panic!("iteration {iter}: forged parser {name} lost: {st}"));
            assert_ne!(entry["disabled"], true);
            let on_disk = fs::read_to_string(
                data_dir.join("auto_parsers").join("default").join(name).join("parser.yaml"),
            )
            .expect("forged parser.yaml on disk");
            assert_eq!(&on_disk, yaml, "iteration {iter}: forged parser changed across the crash");
        } else {
            let r = c
                .post(format!("{base}/internal/parsers/forge/promote"))
                .header("x-nano-internal-token", CONTROL_TOKEN)
                .json(&json!({
                    "parser_yaml": art.parser_yaml,
                    "samples": samples,
                    "fingerprint": nano_spool::ingest::structural_fingerprint(&samples[0]),
                    "revision": 1,
                }))
                .send()
                .await
                .unwrap();
            let st = r.status();
            let body: Value = r.json().await.unwrap();
            assert_eq!(st, 200, "forged parser promote: {body}");
            forged_yaml = Some((body["parser_name"].as_str().unwrap().to_string(), art.parser_yaml.clone()));
        }

        // ---- traffic + background work, then SIGKILL at a seeded random point ----
        let stop = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::new();
        for w in 0..2u64 {
            let c = c.clone();
            let base = base.clone();
            let acked = Arc::clone(&acked);
            let next_seq = Arc::clone(&next_seq);
            let stop = Arc::clone(&stop);
            workers.push(tokio::spawn(async move {
                let mut batch_no = 0u64;
                while !stop.load(Ordering::Acquire) {
                    let n = 25u64;
                    let first = next_seq.fetch_add(n, Ordering::AcqRel);
                    let now = chrono::Utc::now().timestamp_millis();
                    let mut body = String::new();
                    for s in first..first + n {
                        body.push_str(&event(s, now - 1000 + (s % 500) as i64).to_string());
                        body.push('\n');
                    }
                    let res = c
                        .post(format!("{base}/ingest"))
                        .header("X-Nano-Ingest-Token", INGEST_TOKEN)
                        .header("Idempotency-Key", format!("fable1-{iter}-{w}-{batch_no}-{first}"))
                        .body(body)
                        .send()
                        .await;
                    batch_no += 1;
                    if let Ok(r) = res {
                        if r.status() == reqwest::StatusCode::OK {
                            if let Ok(b) = r.json::<Value>().await {
                                if b["accepted"].as_u64() == Some(n) {
                                    acked.lock().unwrap().extend(first..first + n);
                                }
                            }
                        }
                    }
                }
            }));
        }
        let ops = {
            let c = c.clone();
            let base = base.clone();
            let stop = Arc::clone(&stop);
            let delays: Vec<u64> = (0..4).map(|_| rng.range(50, 600)).collect();
            tokio::spawn(async move {
                let mut k = 0usize;
                while !stop.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(delays[k % delays.len()])).await;
                    // Explicit flush + backparse of anything still unparsed.
                    let _ = c
                        .post(format!("{base}/internal/storage/reparse"))
                        .header("x-nano-internal-token", CONTROL_TOKEN)
                        .json(&json!({ "class_uid": 0, "flush_first": true, "max_segments": 4 }))
                        .send()
                        .await;
                    k += 1;
                }
            })
        };
        let kill_after = rng.range(300, 2500);
        tokio::time::sleep(Duration::from_millis(kill_after)).await;
        srv.sigkill();
        stop.store(true, Ordering::Release);
        for w in workers {
            let _ = w.await;
        }
        let _ = ops.await;
        eprintln!("iteration {iter}: SIGKILL after {kill_after} ms (acked so far {})", acked.lock().unwrap().len());
    }

    // Final restart: everything acked across all crashes is there exactly once.
    let srv = Server::spawn(&data_dir, &parsers_dir, &[]);
    wait_ready(&c, &srv.base).await;
    let bad = corruption_lines(&srv.log_lines());
    assert!(bad.is_empty(), "final restart: corruption reported: {bad:#?}");
    let v = verify_store(&data_dir);
    let acked_all = acked.lock().unwrap().clone();
    assert!(acked_all.len() as u64 >= iters * 25, "too little traffic was acked: {}", acked_all.len());
    let missing: Vec<u64> = acked_all.iter().filter(|s| !v.seqs.contains_key(s)).copied().take(20).collect();
    assert!(missing.is_empty(), "final: acked events lost: {missing:?}");
    assert!(v.seqs.values().all(|n| *n == 1), "final: duplicated events");
    eprintln!(
        "fable1 crash loop done in {:?}: acked={} stored_unique={} rows={} max_stray_segs={total_strays} final_strays={:?}",
        t_start.elapsed(),
        acked_all.len(),
        v.seqs.len(),
        v.rows,
        v.strays
    );
    // 4. Strays (segments written but never committed before a SIGKILL) are swept by the
    // orphan sweeper once older than `--orphan-min-age-secs` (default 3600 s; the sweep runs at
    // boot and on the maintenance tick). A live server never sweeps a file younger than 60 s,
    // whatever the flag says, because it may still be in flight: age the strays by two minutes
    // and leave a new file next to them, which must stay.
    drop(srv);
    let strays = verify_store(&data_dir).strays;
    let aged = std::time::SystemTime::now() - Duration::from_secs(120);
    for name in &strays {
        fs::File::options().write(true).open(data_dir.join(name)).unwrap().set_modified(aged).unwrap();
    }
    let old_stray = "live_c1007_d1_1_9998.seg".to_string();
    let young_stray = "live_c1007_d1_1_9999.seg".to_string();
    fs::write(data_dir.join(&old_stray), b"never committed").unwrap();
    fs::File::options().write(true).open(data_dir.join(&old_stray)).unwrap().set_modified(aged).unwrap();
    fs::write(data_dir.join(&young_stray), b"in flight").unwrap();
    let srv = Server::spawn(&data_dir, &parsers_dir, &["--orphan-min-age-secs", "2"]);
    wait_ready(&c, &srv.base).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let strays = verify_store(&data_dir).strays;
        assert!(strays.contains(&young_stray), "the sweeper removed a file younger than 60 s");
        if strays.len() == 1 {
            break;
        }
        assert!(Instant::now() < deadline, "orphan sweeper never removed stray segments: {strays:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    drop(srv);
}

