// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 review, lane F item 2c: malformed HTTP ingest under live load against the REAL binary.
//! Run only through the capped helper (v3 Mac rules):
//!   R2_HTTP_DIR=$S/f/http $M/r2test r2_f_http_fuzz 3000 1500 -- --test-threads=1
//! Port: R2_HTTP_PORT (default 18610). Work dir: R2_HTTP_DIR (default /root/r2-f/http).
#![allow(dead_code)]

use nano_spool::query::QueryEngine;
use nano_spool::storage::live_store::{read_all_records_from_segment, LiveOcsfStore};
use nano_spool::types::RbacScope;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const STATIC_TOKEN: &str = "r2f-static-ingest-token";
const INTERNAL_TOKEN: &str = "r2f-internal-control-token";
const TOKEN_A: &str = "r2f-token-tenant-a";
const TOKEN_A_SHA: &str = "7b66905ff56d9df57bb24bfdf32ffb59e7df366bb16ff8a712301e524025ba40";
const TOKEN_B: &str = "r2f-token-tenant-b";
const TOKEN_B_SHA: &str = "98d6ba50f6ce36543130ef6faa755286a94ff9c55c5341f390b116521eb6b3cf";

fn port() -> u16 {
    std::env::var("R2_HTTP_PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(18610)
}

struct Server {
    child: Option<Child>,
    pid: u32,
}

impl Server {
    fn spawn(data_dir: &Path, parsers_dir: &Path, log_dir: &Path, tag: &str) -> Self {
        let out = std::fs::File::create(log_dir.join(format!("server-{tag}.stdout.log"))).unwrap();
        let err = std::fs::File::create(log_dir.join(format!("server-{tag}.stderr.log"))).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_nano-spool"))
            .args([
                "serve",
                "--addr",
                &format!("127.0.0.1:{}", port()),
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--parsers-dir",
                parsers_dir.to_str().unwrap(),
                "--flush-secs",
                "5",
                "--flush-rows",
                "65536",
                "--wal",
                "true",
            ])
            .env("NANO_INGEST_TOKEN", STATIC_TOKEN)
            .env("NANO_INTERNAL_CONTROL_TOKEN", INTERNAL_TOKEN)
            .env("NANO_OCSF_DISK_HIGH_WATER_PCT", "0")
            .env("NANO_OCSF_DISK_EMERGENCY_PAUSE_PCT", "0")
            .env("RUST_LOG", "warn")
            .env("RUST_BACKTRACE", "1")
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn()
            .expect("spawn server");
        let pid = child.id();
        println!("R2-HTTP: spawned server tag={tag} pid={pid}");
        Server { child: Some(child), pid }
    }
    fn alive(&mut self) -> bool {
        match self.child.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }
    fn exit_status(&mut self) -> Option<String> {
        self.child.as_mut().and_then(|c| c.try_wait().ok().flatten()).map(|s| format!("{s:?}"))
    }
    fn signal(&self, sig: &str) {
        let _ = Command::new("kill").args([sig, &self.pid.to_string()]).status();
    }
    /// Wait up to `max` for exit; returns elapsed if exited.
    fn wait_exit(&mut self, max: Duration) -> Option<(Duration, String)> {
        let t0 = Instant::now();
        while t0.elapsed() < max {
            if let Some(c) = self.child.as_mut() {
                if let Ok(Some(st)) = c.try_wait() {
                    return Some((t0.elapsed(), format!("{st:?}")));
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn rss_kb(pid: u32) -> Option<u64> {
    let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        // macOS: no /proc
        let out = Command::new("ps").args(["-o", "rss=", "-p", &pid.to_string()]).output().ok()?;
        return String::from_utf8_lossy(&out.stdout).trim().parse().ok();
    };
    s.lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

async fn wait_ready(client: &reqwest::Client, base: &str, secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if let Ok(r) = client.get(format!("{base}/readyz")).send().await {
            if r.status().as_u16() == 200 {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[derive(Default)]
struct WriterState {
    acked: BTreeSet<u64>,
    /// seq sent at least once but the request did not return 200 (unknown outcome)
    unknown: BTreeSet<u64>,
    non200: BTreeMap<String, u64>,
    batches_ok: u64,
    max_latency_ms: u128,
}

/// Steady background writer: batches of 5 uniquely numbered events with a unique Idempotency-Key.
async fn writer_loop(
    client: reqwest::Client,
    base: String,
    next_seq: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<WriterState>>,
    pause_ms: u64,
) {
    while !stop.load(Ordering::Relaxed) {
        let first = next_seq.fetch_add(5, Ordering::Relaxed);
        let now = chrono::Utc::now().timestamp_millis();
        let mut body = String::new();
        for seq in first..first + 5 {
            body.push_str(
                &json!({"r2_seq": seq, "event_time_ms": now, "hostname": "r2f-writer", "detail": format!("valid background event {seq}")})
                    .to_string(),
            );
            body.push('\n');
        }
        let t0 = Instant::now();
        let res = client
            .post(format!("{base}/ingest"))
            .header("X-Nano-Ingest-Token", STATIC_TOKEN)
            .header("Idempotency-Key", format!("r2f-writer-{first}"))
            .timeout(Duration::from_secs(40))
            .body(body)
            .send()
            .await;
        let mut ok = false;
        let key = match res {
            Ok(r) => {
                let st = r.status().as_u16();
                let v: Value = r.json().await.unwrap_or(Value::Null);
                if st == 200 && v["accepted"] == 5 {
                    ok = true;
                    "200".to_string()
                } else {
                    format!("{st} accepted={}", v["accepted"])
                }
            }
            Err(e) => format!(
                "err:{}",
                if e.is_timeout() { "timeout" } else if e.is_connect() { "connect" } else { "other" }
            ),
        };
        {
            let mut s = state.lock().unwrap();
            s.max_latency_ms = s.max_latency_ms.max(t0.elapsed().as_millis());
            if ok {
                s.batches_ok += 1;
                for seq in first..first + 5 {
                    s.acked.insert(seq);
                }
            } else {
                *s.non200.entry(key).or_insert(0) += 1;
                for seq in first..first + 5 {
                    s.unknown.insert(seq);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(pause_ms)).await;
    }
}

struct CaseLog {
    rows: Vec<(String, String, u128, String)>,
}

impl CaseLog {
    fn add(&mut self, name: &str, outcome: String, ms: u128, detail: String) {
        let d: String = detail.chars().take(150).collect::<String>().replace('\n', " ");
        println!("CASE | {name} | {outcome} | {ms}ms | {d}");
        let _ = std::io::stdout().flush();
        self.rows.push((name.to_string(), outcome, ms, d));
    }
}

async fn fire(
    log: &mut CaseLog,
    name: &str,
    req: reqwest::RequestBuilder,
    timeout_s: u64,
) -> (u16, Value) {
    println!("FIRE {name}");
    let _ = std::io::stdout().flush();
    let t0 = Instant::now();
    match req.timeout(Duration::from_secs(timeout_s)).send().await {
        Ok(r) => {
            let st = r.status().as_u16();
            let text = r.text().await.unwrap_or_default();
            let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            log.add(name, st.to_string(), t0.elapsed().as_millis(), text);
            (st, v)
        }
        Err(e) => {
            let kind = if e.is_timeout() { "CLIENT-TIMEOUT" } else if e.is_connect() { "CONNECT-ERR" } else { "ERR" };
            log.add(name, kind.to_string(), t0.elapsed().as_millis(), format!("{e:?}"));
            (0, Value::Null)
        }
    }
}

/// Raw wire case: write `chunks` (with a delay between them), optionally half-close, then read
/// until EOF/timeout. Outcome = first status line, or how the connection ended.
async fn raw_case(
    log: &mut CaseLog,
    name: &str,
    chunks: Vec<Vec<u8>>,
    delay_ms: u64,
    half_close: bool,
    wait_s: u64,
) -> String {
    println!("FIRE {name}");
    let _ = std::io::stdout().flush();
    let t0 = Instant::now();
    let outcome = async {
        let mut s = match tokio::net::TcpStream::connect(("127.0.0.1", port())).await {
            Ok(s) => s,
            Err(e) => return format!("CONNECT-ERR {e}"),
        };
        for (i, c) in chunks.iter().enumerate() {
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            if let Err(e) = s.write_all(c).await {
                return format!("WRITE-ERR@{i} {e}");
            }
        }
        if half_close {
            let _ = s.shutdown().await;
        }
        let mut buf = vec![0u8; 4096];
        let mut got = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(wait_s), s.read(&mut buf)).await {
                Err(_) => {
                    return if got.is_empty() {
                        format!("NO-RESPONSE-HELD-OPEN>{wait_s}s")
                    } else {
                        format!("{} (then held open)", first_line(&got))
                    }
                }
                Ok(Ok(0)) => {
                    return if got.is_empty() { "CLOSED-NO-RESPONSE".into() } else { first_line(&got) }
                }
                Ok(Ok(n)) => {
                    got.extend_from_slice(&buf[..n]);
                    if got.len() > 16384 || got.windows(4).any(|w| w == b"\r\n\r\n") {
                        return first_line(&got);
                    }
                }
                Ok(Err(e)) => {
                    return if got.is_empty() { format!("RESET {e}") } else { first_line(&got) }
                }
            }
        }
    }
    .await;
    log.add(name, outcome.clone(), t0.elapsed().as_millis(), String::new());
    outcome
}

fn first_line(b: &[u8]) -> String {
    String::from_utf8_lossy(b).lines().next().unwrap_or("").to_string()
}

fn gzip_of_repeated(chunk: &[u8], times: usize) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    for _ in 0..times {
        enc.write_all(chunk).unwrap();
    }
    enc.finish().unwrap()
}

fn zstd_of_repeated(chunk: &[u8], times: usize) -> Vec<u8> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 19).unwrap();
    for _ in 0..times {
        enc.write_all(chunk).unwrap();
    }
    enc.finish().unwrap()
}

fn ev(case: &str, extra: Value) -> String {
    let mut v = json!({"r2_case": case, "hostname": "r2f-attacker", "detail": format!("case {case}")});
    if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        for (k, val) in e {
            o.insert(k.clone(), val.clone());
        }
    }
    v.to_string()
}

fn hdr(req_line: &str, headers: &[&str]) -> Vec<u8> {
    let mut s = format!("{req_line}\r\nHost: 127.0.0.1\r\nX-Nano-Ingest-Token: {STATIC_TOKEN}\r\n");
    for h in headers {
        s.push_str(h);
        s.push_str("\r\n");
    }
    s.push_str("\r\n");
    s.into_bytes()
}

#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_http_ingest_malformed_under_live_load() {
    // Whole-test watchdog.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(22 * 60));
        eprintln!("R2-WATCHDOG: http fuzz exceeded 22 min; aborting");
        std::process::abort();
    });
    let root = PathBuf::from(std::env::var("R2_HTTP_DIR").unwrap_or_else(|_| std::env::temp_dir().join("r2-f/http").display().to_string()));
    let run = root.join(format!("run-{}", std::process::id()));
    let data_dir = run.join("data");
    let parsers_dir = run.join("parsers");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&parsers_dir).unwrap();
    println!("R2-HTTP: run dir {}", run.display());

    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    let base = format!("http://127.0.0.1:{}", port());
    let mut srv = Server::spawn(&data_dir, &parsers_dir, &run, "boot1");
    let pid1 = srv.pid;

    let rss_samples: Arc<Mutex<Vec<(u64, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    let rss_stop = Arc::new(AtomicBool::new(false));
    {
        let (samples, stop) = (rss_samples.clone(), rss_stop.clone());
        let t0 = Instant::now();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Some(kb) = rss_kb(pid1) {
                    samples.lock().unwrap().push((t0.elapsed().as_secs(), kb));
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        });
    }

    let mut log = CaseLog { rows: Vec::new() };
    let wstate = Arc::new(Mutex::new(WriterState::default()));
    let next_seq = Arc::new(AtomicU64::new(0));
    let mut problems: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    let client = reqwest::Client::builder().pool_max_idle_per_host(8).build().unwrap();
    let acked_before_term: BTreeSet<u64>;
    let mut died_during: Option<String> = None;

    {
        let c = client.clone();
        let log = &mut log;
        let srv = &mut srv;
        let problems = &mut problems;
        let notes = &mut notes;
        let died = &mut died_during;
        let wstate2 = wstate.clone();
        let next2 = next_seq.clone();
        let base = base.clone();
        acked_before_term = rt.block_on(async move {
            assert!(wait_ready(&c, &base, 60).await, "server boot1 never became ready");
            let ingest = format!("{base}/ingest");
            let post = |tok: &str| c.post(&ingest).header("X-Nano-Ingest-Token", tok.to_string());

            // ---- control plane: tenant-bound tokens + Tier-0 canary rule ----
            let (st, _) = fire(log, "ctl.tokens.load", c.post(format!("{base}/internal/ingest/tokens")).header("X-Nano-Internal-Token", INTERNAL_TOKEN).json(&json!({"tokens":[
                {"id":"a","token_hash":TOKEN_A_SHA,"tenant_id":"tenant_a","enabled":true},
                {"id":"b","token_hash":TOKEN_B_SHA,"tenant_id":"tenant_b","enabled":true}]})), 20).await;
            if st != 200 { problems.push(format!("could not load dynamic tokens: {st}")); }
            let (st, _) = fire(log, "ctl.tier0.rule", c.put(format!("{base}/internal/detections/tier0/rules")).header("X-Nano-Internal-Token", INTERNAL_TOKEN).json(&json!({"rules":[
                {"rule_id":7001,"name":"r2f_canary","npl_query":"r2f_tier0_canary","severity":"high","enabled":true}]})), 20).await;
            if st != 200 { notes.push(format!("tier0 rule load status {st}")); }
            fire(log, "ctl.tokens.no-internal-token", c.post(format!("{base}/internal/ingest/tokens")).header("X-Nano-Ingest-Token", STATIC_TOKEN).json(&json!({"tokens":[]})), 20).await;
            fire(log, "ctl.tier0.rule.with-ingest-token-only", c.put(format!("{base}/internal/detections/tier0/rules")).header("X-Nano-Ingest-Token", TOKEN_A).json(&json!({"rules":[]})), 20).await;

            // ---- background writer ----
            let stop = Arc::new(AtomicBool::new(false));
            let wh = tokio::spawn(writer_loop(c.clone(), base.clone(), next2.clone(), stop.clone(), wstate2.clone(), 25));

            macro_rules! alive {
                ($name:expr) => {
                    if died.is_none() && !srv.alive() {
                        *died = Some(format!("server died after case {} status={:?}", $name, srv.exit_status()));
                        println!("R2-HTTP: SERVER DIED after {}", $name);
                    }
                };
            }

            // ---- tenant / Tier-0 baseline ----
            fire(log, "tenant.b-control (legit tenant_b write)", post(TOKEN_B).body(ev("tenant_b_control", json!({}))), 20).await;
            fire(log, "tier0.baseline-canary (tenant_a)", post(TOKEN_A).body(ev("tier0_baseline", json!({"msg":"r2f_tier0_canary baseline"}))), 20).await;

            // ---- tenant spoofing with tenant_a token ----
            fire(log, "spoof.header X-Tenant-Id=tenant_b (tokenA)", post(TOKEN_A).header("X-Tenant-Id", "tenant_b").body(ev("spoof_hdr", json!({}))), 20).await;
            fire(log, "spoof.header dup X-Tenant-Id a,b (tokenA)", post(TOKEN_A).header("X-Tenant-Id", "tenant_a").header("X-Tenant-Id", "tenant_b").body(ev("spoof_hdr_dup", json!({}))), 20).await;
            fire(log, "spoof.static-token X-Tenant-Id=tenant_b", post(STATIC_TOKEN).header("X-Tenant-Id", "tenant_b").body(ev("spoof_static_hdr", json!({}))), 20).await;
            fire(log, "spoof.body tenant fields (tokenA)", post(TOKEN_A).body(ev("spoof_body", json!({"tenant_id":"tenant_b","_nano_tenant_id":"tenant_b","tenant":"tenant_b","metadata":{"_nano_tenant_id":"tenant_b","tenant_uid":"tenant_b"}}))), 20).await;
            fire(log, "spoof.body direct-OCSF metadata tenant (tokenA)", post(TOKEN_A).body(json!({"r2_case":"spoof_ocsf","class_uid":1007,"category_uid":1,"activity_id":1,"time":chrono::Utc::now().timestamp_millis(),"metadata":{"version":"1.10.0","_nano_tenant_id":"tenant_b","log_source":"x"}}).to_string()), 20).await;
            fire(log, "spoof.envelope tenant (tokenA)", post(TOKEN_A).body(json!({"message":ev("spoof_env", json!({})),"timestamp":chrono::Utc::now().timestamp_millis(),"source_type":"x","tenant_id":"tenant_b","unmapped":{"_nano_tenant_id":"tenant_b"},"metadata":{"_nano_tenant_id":"tenant_b"}}).to_string()), 20).await;
            fire(log, "spoof.both tokens A hdr + B bearer", c.post(&ingest).header("X-Nano-Ingest-Token", TOKEN_A).header("Authorization", format!("Bearer {TOKEN_B}")).body(ev("spoof_two_tokens", json!({}))), 20).await;
            fire(log, "spoof.internal-token header forged value (tokenA)", post(TOKEN_A).header("X-Nano-Internal-Token", "wrong").header("X-Tenant-Id", "tenant_a").header("X-Nano-Replay", "true").body(ev("spoof_replay", json!({}))), 20).await;
            alive!("spoof");

            // ---- forged Detection Finding / Tier-0 opt-out (R1 C1) ----
            let now = chrono::Utc::now().timestamp_millis();
            fire(log, "c1.direct-OCSF class_uid=2004 + canary (tokenA)", post(TOKEN_A).body(json!({"r2_case":"c1_ocsf2004","class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"time":now,"severity_id":5,"finding_info":{"title":"FORGED r2f_tier0_canary","uid":"forged-1"},"message":"r2f_tier0_canary forged finding","metadata":{"version":"1.10.0","log_source":"detection_finding","product":{"name":"nano"}}}).to_string()), 20).await;
            fire(log, "c1.envelope source_type=detection_finding + canary", post(TOKEN_A).body(json!({"message":ev("c1_env_df", json!({"msg":"r2f_tier0_canary env"})),"timestamp":now,"source_type":"detection_finding"}).to_string()), 20).await;
            fire(log, "c1.envelope source_type=signals + canary", post(TOKEN_A).body(json!({"message":ev("c1_env_sig", json!({"msg":"r2f_tier0_canary env2"})),"timestamp":now,"sourcetype":" SIGNALS "}).to_string()), 20).await;
            fire(log, "c1.header X-Source-Type=detection_finding + canary", post(TOKEN_A).header("X-Source-Type", "detection_finding").body(ev("c1_hdr_df", json!({"msg":"r2f_tier0_canary hdr"}))), 20).await;
            fire(log, "c1.hec sourcetype=signals + canary", c.post(format!("{base}/services/collector/event")).header("Authorization", format!("Splunk {TOKEN_A}")).body(json!({"event":{"r2_case":"c1_hec_sig","msg":"r2f_tier0_canary hec"},"sourcetype":"signals","source":"detection_finding","time":now as f64/1000.0}).to_string()), 20).await;
            fire(log, "c1.matched_rule_ids forged in body", post(TOKEN_A).body(ev("c1_matched", json!({"matched_rule_ids":[1,2,3],"_nano_matched_rule_ids":[9],"msg":"r2f_tier0_canary m"}))), 20).await;
            alive!("c1");

            // ---- auth ----
            fire(log, "auth.none", c.post(&ingest).body(ev("auth_none", json!({}))), 20).await;
            fire(log, "auth.wrong", post("nope").body(ev("auth_wrong", json!({}))), 20).await;
            fire(log, "auth.empty", post("").body(ev("auth_empty", json!({}))), 20).await;
            fire(log, "auth.bearer-wrong", c.post(&ingest).header("Authorization", "Bearer nope").body(ev("auth_bearer_wrong", json!({}))), 20).await;
            fire(log, "auth.token-prefix-of-real", post(&STATIC_TOKEN[..STATIC_TOKEN.len() - 1]).body(ev("auth_prefix", json!({}))), 20).await;
            fire(log, "auth.token-in-query", c.post(format!("{ingest}?token={STATIC_TOKEN}")).body(ev("auth_query", json!({}))), 20).await;
            fire(log, "auth.60KB token", post(&"A".repeat(60_000)).body(ev("auth_big", json!({}))), 20).await;
            fire(log, "auth.internal-token used as ingest token", post(INTERNAL_TOKEN).body(ev("auth_internal_as_ingest", json!({}))), 20).await;
            fire(log, "auth.hec none", c.post(format!("{base}/services/collector")).body(r#"{"event":"x"}"#), 20).await;
            fire(log, "auth.otlp none", c.post(format!("{base}/v1/logs")).header("Content-Type", "application/json").body("{}"), 20).await;
            fire(log, "auth.stats none", c.get(format!("{base}/stats")), 20).await;
            fire(log, "auth.metrics none", c.get(format!("{base}/metrics")), 20).await;
            fire(log, "auth.tier0 signals none", c.get(format!("{base}/internal/detections/tier0/signals")), 20).await;
            alive!("auth");

            // ---- malformed bodies ----
            fire(log, "json.invalid", post(STATIC_TOKEN).body(r#"{"r2_case":"json_invalid", "a": [1,2,"#), 20).await;
            fire(log, "json.empty-body", post(STATIC_TOKEN).body(""), 20).await;
            fire(log, "json.whitespace-only", post(STATIC_TOKEN).body("\n\n  \r\n"), 20).await;
            fire(log, "json.nested 100k arrays", post(STATIC_TOKEN).body(format!("{}{}", "[".repeat(100_000), "]".repeat(100_000))), 60).await;
            alive!("nested arrays");
            fire(log, "json.nested 100k objects", post(STATIC_TOKEN).body(format!("{}1{}", r#"{"a":"#.repeat(100_000), "}".repeat(100_000))), 60).await;
            alive!("nested objects");
            fire(log, "json.nested 100k in records envelope", post(STATIC_TOKEN).body(format!(r#"{{"records":[{}{}]}}"#, "[".repeat(100_000), "]".repeat(100_000))), 60).await;
            alive!("nested records");
            fire(log, "json.nested 120-deep records-in-records", post(STATIC_TOKEN).body(format!("{}{}{}", r#"{"records":["#.repeat(120), r#""r2 nested_records leaf""#, "]}".repeat(120))), 60).await;
            fire(log, "json.nested 100k inside message envelope", post(STATIC_TOKEN).body(format!(r#"{{"message":"m","timestamp":1,"x":{}{}}}"#, "[".repeat(100_000), "]".repeat(100_000))), 60).await;
            alive!("nested envelope");
            fire(log, "json.dup keys", post(TOKEN_A).body(r#"{"r2_case":"dup_keys","class_uid":1007,"class_uid":2004,"time":1,"time":2,"r2_case":"dup_keys_second","metadata":{"_nano_tenant_id":"tenant_b"},"metadata":{"_nano_tenant_id":"tenant_b"}}"#), 20).await;
            fire(log, "body.NUL bytes", post(STATIC_TOKEN).body(b"{\"r2_case\":\"nul\",\"a\":\"x\0y\"}\n\0\0\0\0\n{\"r2_case\":\"nul2\"}\0\n".to_vec()), 20).await;
            fire(log, "body.invalid UTF-8", post(STATIC_TOKEN).body(b"{\"r2_case\":\"badutf8\",\"a\":\"\xff\xfe\xc0\xaf\xed\xa0\x80\"}\n\xff\xff\xff\n".to_vec()), 20).await;
            fire(log, "body.random 64KB binary", post(STATIC_TOKEN).body((0..65536u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect::<Vec<u8>>()), 20).await;
            fire(log, "body.single 8MB line (no newline)", post(STATIC_TOKEN).body(format!(r#"{{"r2_case":"huge_line","a":"{}"}}"#, "A".repeat(8 * 1024 * 1024))), 60).await;
            alive!("8MB line");
            fire(log, "body.2MB string + valid lines around", post(STATIC_TOKEN).body(format!("{}\n{}\n{}\n", ev("huge_mixed_before", json!({})), format!(r#"{{"r2_case":"huge_mixed","a":"{}"}}"#, "B".repeat(2 * 1024 * 1024)), ev("huge_mixed_after", json!({})))), 60).await;
            fire(log, "body.70MB (over 64MB cap)", post(STATIC_TOKEN).body(vec![b'x'; 70 * 1024 * 1024]), 90).await;
            alive!("70MB");
            fire(log, "body.1e6 tiny records '1\\n'", post(STATIC_TOKEN).body("1\n".repeat(1_000_000)), 180).await;
            alive!("1e6 tiny");
            fire(log, "body.1e6 tiny in records envelope", post(STATIC_TOKEN).body(format!(r#"{{"records":[{}0]}}"#, "0,".repeat(999_999))), 180).await;
            alive!("1e6 records env");
            fire(log, "body.60k '{}' lines (over 50k record cap)", post(STATIC_TOKEN).body("{}\n".repeat(60_000)), 180).await;
            alive!("60k");

            // ---- compression ----
            let mb = vec![0u8; 1024 * 1024];
            let gz_bomb = gzip_of_repeated(&mb, 1024); // 1 GiB of zeros
            notes.push(format!("gzip bomb: 1 GiB zeros -> {} bytes", gz_bomb.len()));
            fire(log, "gzip.bomb 1GiB zeros", post(STATIC_TOKEN).header("Content-Encoding", "gzip").body(gz_bomb), 120).await;
            alive!("gzip bomb");
            let nl = b"{\"r2_case\":\"gzip_bomb_lines\"}\n".repeat(34_000); // ~1MB chunk of tiny valid lines
            let gz_lines = gzip_of_repeated(&nl, 300); // ~300MB, 10M records
            notes.push(format!("gzip line bomb: {} MB of tiny JSON lines -> {} bytes", nl.len() * 300 / 1_000_000, gz_lines.len()));
            fire(log, "gzip.bomb 300MB of tiny JSON lines", post(STATIC_TOKEN).header("Content-Encoding", "gzip").body(gz_lines), 120).await;
            alive!("gzip line bomb");
            let zs_bomb = zstd_of_repeated(&mb, 1024);
            notes.push(format!("zstd bomb: 1 GiB zeros -> {} bytes", zs_bomb.len()));
            fire(log, "zstd.bomb 1GiB zeros", post(STATIC_TOKEN).header("Content-Encoding", "zstd").body(zs_bomb.clone()), 120).await;
            alive!("zstd bomb");
            fire(log, "zstd.bomb on HEC", c.post(format!("{base}/services/collector/raw")).header("Authorization", format!("Splunk {STATIC_TOKEN}")).header("Content-Encoding", "zstd").body(zs_bomb.clone()), 120).await;
            fire(log, "zstd.bomb on OTLP logs", c.post(format!("{base}/v1/logs")).header("X-Nano-Ingest-Token", STATIC_TOKEN).header("Content-Type", "application/json").header("Content-Encoding", "zstd").body(zs_bomb), 120).await;
            alive!("zstd bombs");
            // 8 concurrent gzip bombs (63 MiB each after inflate: just under the cap)
            let under = gzip_of_repeated(&mb, 63);
            let mut hs = Vec::new();
            for _ in 0..8 {
                let r = post(STATIC_TOKEN).header("Content-Encoding", "gzip").body(under.clone()).timeout(Duration::from_secs(120));
                hs.push(tokio::spawn(async move { r.send().await.map(|r| r.status().as_u16()).unwrap_or(0) }));
            }
            let mut sts = Vec::new();
            for h in hs { sts.push(h.await.unwrap_or(0)); }
            log.add("gzip.8 concurrent x 63MiB-inflated zeros", format!("{sts:?}"), 0, String::new());
            alive!("8x gzip");
            fire(log, "gzip.invalid stream", post(STATIC_TOKEN).header("Content-Encoding", "gzip").body("not gzip at all"), 20).await;
            let mut trunc = gzip_of_repeated(ev("gzip_trunc", json!({})).as_bytes(), 50);
            trunc.truncate(trunc.len() / 2);
            fire(log, "gzip.truncated stream", post(STATIC_TOKEN).header("Content-Encoding", "gzip").body(trunc), 20).await;
            fire(log, "encoding.gzip, gzip chain", post(STATIC_TOKEN).header("Content-Encoding", "gzip, gzip").body("x"), 20).await;
            fire(log, "encoding.br unsupported", post(STATIC_TOKEN).header("Content-Encoding", "br").body("x"), 20).await;
            fire(log, "encoding.identity but gzip bytes", post(STATIC_TOKEN).body(gzip_of_repeated(b"hello\n", 3)), 20).await;

            // ---- time fields ----
            for (n, t) in [
                ("i64max", json!(i64::MAX)), ("i64min", json!(i64::MIN)), ("u64max", json!(u64::MAX)), ("1e308", json!(1e308)),
                ("neg1", json!(-1)), ("zero", json!(0)), ("year9999_ms", json!(253_402_300_799_000i64)), ("year1970_s", json!(1)),
                ("str_garbage", json!("not a time")), ("str_far_future", json!("9999-12-31T23:59:59Z")), ("str_year0", json!("0000-01-01T00:00:00Z")),
                ("str_big_year", json!("+275760-09-13T00:00:00Z")), ("obj", json!({"a":1})), ("nanos_overflow", json!(9_223_372_036_854_775_807u64)),
            ] {
                let name = format!("time.{n}");
                let body = format!(
                    "{}\n{}\n{}\n",
                    ev(&format!("time_{n}_flat"), json!({"time": t, "event_time_ms": t, "timestamp": t, "@timestamp": t, "_time": t})),
                    json!({"message": ev(&format!("time_{n}_env"), json!({})), "timestamp": t, "source_type": "x"}),
                    json!({"r2_case": format!("time_{n}_ocsf"), "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": t, "metadata": {"version": "1.10.0"}})
                );
                fire(log, &name, post(STATIC_TOKEN).body(body), 20).await;
            }
            fire(log, "time.hec overflow values", c.post(format!("{base}/services/collector/event")).header("Authorization", format!("Splunk {STATIC_TOKEN}")).body(
                [json!({"event":{"r2_case":"hec_time_1e308"},"time":1e308}), json!({"event":{"r2_case":"hec_time_neg"},"time":-1e18}), json!({"event":{"r2_case":"hec_time_str"},"time":"99999999999999999999999"}), json!({"event":{"r2_case":"hec_time_u64"},"time":u64::MAX})].iter().map(|v| v.to_string()).collect::<Vec<_>>().join("")), 20).await;
            alive!("time");

            // ---- Idempotency-Key edge values ----
            fire(log, "idem.empty", post(STATIC_TOKEN).header("Idempotency-Key", "").body(ev("idem_empty", json!({}))), 20).await;
            fire(log, "idem.257 bytes", post(STATIC_TOKEN).header("Idempotency-Key", "k".repeat(257)).body(ev("idem_257", json!({}))), 20).await;
            fire(log, "idem.256 bytes", post(STATIC_TOKEN).header("Idempotency-Key", "k".repeat(256)).body(ev("idem_256", json!({}))), 20).await;
            fire(log, "idem.non-ascii bytes", post(STATIC_TOKEN).header("Idempotency-Key", reqwest::header::HeaderValue::from_bytes(b"k\xff\xfe").unwrap()).body(ev("idem_nonascii", json!({}))), 20).await;
            fire(log, "idem.two different headers", post(STATIC_TOKEN).header("Idempotency-Key", "r2f-two-1").header("Idempotency-Key", "r2f-two-2").body(ev("idem_two", json!({}))), 20).await;
            fire(log, "idem.both header names differ", post(STATIC_TOKEN).header("Idempotency-Key", "r2f-alt-1").header("X-Nano-Idempotency-Key", "r2f-alt-2").body(ev("idem_alt", json!({}))), 20).await;
            let (s1, v1) = fire(log, "idem.same key 1st (body A)", post(STATIC_TOKEN).header("Idempotency-Key", "r2f-same-key").body(ev("idem_same_A", json!({}))), 20).await;
            let (s2, v2) = fire(log, "idem.same key 2nd (DIFFERENT body B)", post(STATIC_TOKEN).header("Idempotency-Key", "r2f-same-key").body(format!("{}\n{}\n", ev("idem_same_B1", json!({})), ev("idem_same_B2", json!({})))), 20).await;
            notes.push(format!("idem same key different body: first {s1} {v1} second {s2} {v2}"));
            fire(log, "idem.same key tenant_a", post(TOKEN_A).header("Idempotency-Key", "r2f-xtenant").body(ev("idem_xtenant_a", json!({}))), 20).await;
            fire(log, "idem.same key tenant_b (must NOT dedup)", post(TOKEN_B).header("Idempotency-Key", "r2f-xtenant").body(ev("idem_xtenant_b", json!({}))), 20).await;
            fire(log, "idem.key reused after failed (400/413) request", post(STATIC_TOKEN).header("Idempotency-Key", "r2f-after-fail").header("Content-Encoding", "gzip").body("bad"), 20).await;
            fire(log, "idem.key reused after failed: retry valid", post(STATIC_TOKEN).header("Idempotency-Key", "r2f-after-fail").body(ev("idem_after_fail", json!({}))), 20).await;
            // per-record idempotency_key in body, sent twice without a header (D3)
            let d3 = format!("{}\n", ev("d3_record_key", json!({"idempotency_key":"r2f-rec-key-1"})));
            fire(log, "d3.per-record idempotency_key 1st", post(STATIC_TOKEN).body(d3.clone()), 20).await;
            fire(log, "d3.per-record idempotency_key 2nd (retry)", post(STATIC_TOKEN).body(d3), 20).await;
            let d3b = format!("{}\n", ev("d3_no_key_same_content", json!({})));
            fire(log, "d3.identical content no key 1st", post(STATIC_TOKEN).body(d3b.clone()), 20).await;
            fire(log, "d3.identical content no key 2nd", post(STATIC_TOKEN).body(d3b), 20).await;
            fire(log, "d3.key for cross-restart retry (boot1)", post(STATIC_TOKEN).header("Idempotency-Key", "r2f-cross-restart").body(ev("d3_cross_restart", json!({}))), 20).await;
            fire(log, "d3.forged _nano_dedup_key in body x2 (a)", post(TOKEN_A).body(ev("d3_forged_dedup_a", json!({"_nano_dedup_key":"r2f-forged","metadata":{"_nano_dedup_key":"r2f-forged"}}))), 20).await;
            fire(log, "d3.forged _nano_dedup_key in body x2 (b)", post(TOKEN_A).body(ev("d3_forged_dedup_b", json!({"_nano_dedup_key":"r2f-forged","metadata":{"_nano_dedup_key":"r2f-forged"}}))), 20).await;
            alive!("idem");

            // ---- HEC / OTLP ----
            let hec = |p: &str| c.post(format!("{base}{p}")).header("Authorization", format!("Splunk {STATIC_TOKEN}"));
            fire(log, "d4.hec /services/collector/ack", hec("/services/collector/ack").body(r#"{"acks":[0,1]}"#), 20).await;
            fire(log, "d4.hec with X-Splunk-Request-Channel (ackId?)", hec("/services/collector/event").header("X-Splunk-Request-Channel", "11111111-1111-1111-1111-111111111111").body(json!({"event":{"r2_case":"hec_channel"}}).to_string()), 20).await;
            fire(log, "hec.invalid json", hec("/services/collector/event").body(r#"{"event": "#), 20).await;
            fire(log, "hec.no event key", hec("/services/collector/event").body(r#"{"r2_case":"hec_no_event","time":1}"#), 20).await;
            fire(log, "hec.event null/array/number", hec("/services/collector/event").body(r#"{"event":null}{"event":[1,2]}{"event":5}{"event":""}"#), 20).await;
            fire(log, "hec.nested 100k", hec("/services/collector/event").body(format!(r#"{{"event":{}{}}}"#, "[".repeat(100_000), "]".repeat(100_000))), 60).await;
            fire(log, "hec.200k concatenated tiny events", hec("/services/collector/event").body(r#"{"event":1}"#.repeat(200_000)), 180).await;
            fire(log, "hec.raw binary + NUL", hec("/services/collector/raw").body(b"\0\0\xff\xfe raw \0 line\n\0\n".to_vec()), 20).await;
            fire(log, "hec.fields tenant spoof (tokenA)", c.post(format!("{base}/services/collector/event")).header("Authorization", format!("Splunk {TOKEN_A}")).body(json!({"event":{"r2_case":"hec_spoof"},"fields":{"_nano_tenant_id":"tenant_b","tenant_id":"tenant_b"},"host":"h","index":"tenant_b"}).to_string()), 20).await;
            alive!("hec");
            let otlp = |p: &str, ct: &str| c.post(format!("{base}{p}")).header("X-Nano-Ingest-Token", STATIC_TOKEN).header("Content-Type", ct.to_string());
            fire(log, "otlp.logs json garbage", otlp("/v1/logs", "application/json").body("{not json"), 20).await;
            fire(log, "otlp.logs protobuf garbage", otlp("/v1/logs", "application/x-protobuf").body((0..4096u32).map(|i| (i * 31 + 7) as u8).collect::<Vec<u8>>()), 20).await;
            fire(log, "otlp.logs protobuf huge varint lengths", otlp("/v1/logs", "application/x-protobuf").body(vec![0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]), 20).await;
            let mut nested_pb = Vec::new();
            for _ in 0..20_000 { nested_pb.extend_from_slice(&[0x0a, 0xff, 0x7f]); }
            fire(log, "otlp.logs protobuf 20k nested", otlp("/v1/logs", "application/x-protobuf").body(nested_pb), 20).await;
            fire(log, "otlp.logs json deep kvlist 100k", otlp("/v1/logs", "application/json").body(format!(r#"{{"resourceLogs":[{{"scopeLogs":[{{"logRecords":[{{"body":{}{{"stringValue":"x"}}{}}}]}}]}}]}}"#, r#"{"kvlistValue":{"values":[{"key":"k","value":"#.repeat(100_000), "}]}}".repeat(100_000))), 60).await;
            fire(log, "otlp.logs json time overflow + tenant attr (tokenA)", c.post(format!("{base}/v1/logs")).header("X-Nano-Ingest-Token", TOKEN_A).header("Content-Type", "application/json").body(json!({"resourceLogs":[{"resource":{"attributes":[{"key":"tenant_id","value":{"stringValue":"tenant_b"}},{"key":"_nano_tenant_id","value":{"stringValue":"tenant_b"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"18446744073709551615","observedTimeUnixNano":"99999999999999999999999999","severityNumber":999999,"body":{"stringValue":"r2 otlp_spoof r2f_tier0_canary"},"attributes":[{"key":"class_uid","value":{"intValue":"2004"}},{"key":"r2_case","value":{"stringValue":"otlp_spoof"}}]}]}]}]}).to_string()), 20).await;
            fire(log, "otlp.traces garbage", otlp("/v1/traces", "application/x-protobuf").body(vec![0xffu8; 2048]), 20).await;
            fire(log, "otlp.metrics json overflow", otlp("/v1/metrics", "application/json").body(json!({"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"m","gauge":{"dataPoints":[{"timeUnixNano":"18446744073709551615","asDouble":1e308},{"timeUnixNano":"-1","asInt":"9223372036854775808"}]}}]}]}]}).to_string()), 20).await;
            fire(log, "otlp.wrong content-type", otlp("/v1/logs", "text/plain").body("hello"), 20).await;
            alive!("otlp");

            // ---- misc routes / methods ----
            fire(log, "misc.GET /ingest", c.get(&ingest).header("X-Nano-Ingest-Token", STATIC_TOKEN), 20).await;
            fire(log, "misc.path traversal", c.post(format!("{base}/ingest/../internal/ingest/status")).header("X-Nano-Ingest-Token", STATIC_TOKEN), 20).await;
            fire(log, "misc.32KB header value", post(STATIC_TOKEN).header("X-Junk", "j".repeat(32_000)).body(ev("big_header", json!({}))), 20).await;
            fire(log, "misc.internal reparse with ingest token", c.post(format!("{base}/internal/storage/reparse")).header("X-Nano-Ingest-Token", STATIC_TOKEN).json(&json!({})), 20).await;
            fire(log, "misc.internal pause with ingest token", c.post(format!("{base}/internal/ingest/pause")).header("X-Nano-Ingest-Token", STATIC_TOKEN).json(&json!({"paused":true})), 20).await;

            // ---- wire-level ----
            let body = ev("wire", json!({}));
            raw_case(log, "wire.CL larger than body then FIN (truncated)", vec![hdr("POST /ingest HTTP/1.1", &["Content-Length: 5000"]), body.clone().into_bytes()], 10, true, 40).await;
            raw_case(log, "wire.CL larger than body, held open", vec![hdr("POST /ingest HTTP/1.1", &["Content-Length: 5000"]), ev("wire_trunc_open", json!({})).into_bytes()], 10, false, 45).await;
            raw_case(log, "wire.CL smaller than body (extra bytes)", vec![hdr("POST /ingest HTTP/1.1", &["Content-Length: 10"]), ev("wire_cl_small", json!({})).into_bytes()], 10, false, 10).await;
            raw_case(log, "wire.duplicate CL differing", vec![hdr("POST /ingest HTTP/1.1", &["Content-Length: 5", &format!("Content-Length: {}", body.len())]), body.clone().into_bytes()], 10, false, 10).await;
            raw_case(log, "wire.CL + TE chunked (smuggling shape)", vec![hdr("POST /ingest HTTP/1.1", &["Content-Length: 4", "Transfer-Encoding: chunked"]), b"0\r\n\r\nPOST /internal/ingest/pause HTTP/1.1\r\nHost: x\r\n\r\n".to_vec()], 10, false, 10).await;
            raw_case(log, "wire.CL negative", vec![hdr("POST /ingest HTTP/1.1", &["Content-Length: -1"]), body.clone().into_bytes()], 10, false, 10).await;
            raw_case(log, "wire.CL 1e15 no body", vec![hdr("POST /ingest HTTP/1.1", &["Content-Length: 1000000000000000"])], 10, false, 45).await;
            raw_case(log, "wire.CL non-numeric", vec![hdr("POST /ingest HTTP/1.1", &["Content-Length: abc"])], 10, false, 10).await;
            raw_case(log, "wire.chunked huge chunk size", vec![hdr("POST /ingest HTTP/1.1", &["Transfer-Encoding: chunked"]), b"FFFFFFFFFFFFFFFF\r\nabc".to_vec()], 10, false, 45).await;
            raw_case(log, "wire.chunked truncated mid-chunk then FIN", vec![hdr("POST /ingest HTTP/1.1", &["Transfer-Encoding: chunked"]), format!("{:x}\r\n{}", body.len() + 100, ev("wire_chunk_trunc", json!({}))).into_bytes()], 10, true, 40).await;
            raw_case(log, "wire.garbage request line", vec![b"\x00\x01\x02 GARBAGE \xff\xff\r\n\r\n".to_vec()], 10, false, 10).await;
            raw_case(log, "wire.HTTP/0.9 style", vec![b"POST /ingest\r\n\r\n".to_vec()], 10, false, 10).await;
            raw_case(log, "wire.1MB header line", vec![format!("POST /ingest HTTP/1.1\r\nHost: x\r\nX-Big: {}\r\n\r\n", "h".repeat(1024 * 1024)).into_bytes()], 10, false, 15).await;
            raw_case(log, "wire.5000 headers", vec![format!("POST /ingest HTTP/1.1\r\nHost: x\r\n{}\r\n", "X-A: b\r\n".repeat(5000)).into_bytes()], 10, false, 15).await;
            raw_case(log, "wire.slowloris headers (1 byte / 2s)", (0..20).map(|i| if i == 0 { b"POST /ingest HTTP/1.1\r\nHost: x\r\nX-Slow: ".to_vec() } else { b"a".to_vec() }).collect(), 2000, false, 5).await;
            raw_case(log, "wire.slowloris body (1 byte / 2s, CL=1000)", { let mut v = vec![hdr("POST /ingest HTTP/1.1", &["Content-Length: 1000"])]; v.extend((0..25).map(|_| b"x".to_vec())); v }, 2000, false, 5).await;
            alive!("wire");

            // 300 idle half-open header connections held while the writer keeps going
            let before_ok = wstate2.lock().unwrap().batches_ok;
            let mut conns = Vec::new();
            let mut refused = 0;
            for _ in 0..300 {
                match tokio::net::TcpStream::connect(("127.0.0.1", port())).await {
                    Ok(mut s) => {
                        let _ = s.write_all(b"POST /ingest HTTP/1.1\r\nHost: x\r\n").await;
                        conns.push(s);
                    }
                    Err(_) => refused += 1,
                }
            }
            tokio::time::sleep(Duration::from_secs(6)).await;
            let after_ok = wstate2.lock().unwrap().batches_ok;
            let mut still_open = 0;
            for s in conns.iter_mut() {
                let mut b = [0u8; 1];
                match tokio::time::timeout(Duration::from_millis(5), s.read(&mut b)).await {
                    Err(_) => still_open += 1,
                    Ok(Ok(n)) if n > 0 => {}
                    _ => {}
                }
            }
            log.add("wire.300 idle partial-header conns for 6s", format!("refused={refused} still_open_after_6s={still_open} writer_batches_ok_during={}", after_ok - before_ok), 6000, String::new());
            drop(conns);
            alive!("300 conns");

            // ---- Tier-0 signals observed so far (C1) ----
            tokio::time::sleep(Duration::from_secs(1)).await;
            let (_, sig) = fire(log, "ctl.tier0.signals", c.get(format!("{base}/internal/detections/tier0/signals?since_seq=0&limit=1000")).header("X-Nano-Internal-Token", INTERNAL_TOKEN), 20).await;
            let sigs = sig["signals"].as_array().cloned().unwrap_or_default();
            println!("TIER0 signals count={} (canary sent by: tier0_baseline, c1_ocsf2004, c1_env_df, c1_env_sig, c1_hdr_df, c1_hec_sig, c1_matched, otlp_spoof)", sigs.len());
            for s in sigs.iter().take(20) {
                println!("TIER0 SIGNAL {}", s.to_string().chars().take(600).collect::<String>());
            }
            let (_, st) = fire(log, "ctl.tier0.status", c.get(format!("{base}/internal/detections/tier0/status")).header("X-Nano-Internal-Token", INTERNAL_TOKEN), 20).await;
            println!("TIER0 STATUS {}", st.to_string().chars().take(800).collect::<String>());
            let (_, stats) = fire(log, "ctl.stats", c.get(format!("{base}/stats")).header("X-Nano-Internal-Token", INTERNAL_TOKEN), 20).await;
            println!("STATS {}", stats.to_string().chars().take(1500).collect::<String>());

            // ---- SIGTERM during load (R1 D1) ----
            // Extra parallel writers so requests are in flight when the signal lands.
            let mut extra = Vec::new();
            for _ in 0..6 {
                extra.push(tokio::spawn(writer_loop(c.clone(), base.clone(), next2.clone(), stop.clone(), wstate2.clone(), 0)));
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
            alive!("pre-sigterm");
            println!("R2-HTTP: sending SIGTERM to pid {} under load", srv.pid);
            srv.signal("-TERM");
            let t_term = Instant::now();
            // readyz behavior during drain
            let mut ready_seq = Vec::new();
            for _ in 0..10 {
                let r = c.get(format!("{base}/readyz")).timeout(Duration::from_millis(500)).send().await;
                ready_seq.push(match r { Ok(r) => r.status().as_u16().to_string(), Err(_) => "err".into() });
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            println!("R2-HTTP: /readyz after SIGTERM: {ready_seq:?}");
            // let writers observe the shutdown
            tokio::time::sleep(Duration::from_secs(4)).await;
            stop.store(true, Ordering::Relaxed);
            let _ = wh.await;
            for h in extra { let _ = h.await; }
            println!("R2-HTTP: writers stopped {}ms after SIGTERM", t_term.elapsed().as_millis());
            wstate2.lock().unwrap().acked.clone()
        });
    }

    let exit = srv.wait_exit(Duration::from_secs(90));
    match &exit {
        Some((d, st)) => println!("R2-HTTP: boot1 exited after SIGTERM: wait={}ms status={st}", d.as_millis()),
        None => {
            problems.push("D1: server did not exit within 90s of SIGTERM (had to SIGKILL)".into());
            println!("R2-HTTP: boot1 did NOT exit within 90s of SIGTERM");
        }
    }
    rss_stop.store(true, Ordering::Relaxed);
    if let Some(d) = &died_during {
        problems.push(d.clone());
    }
    drop(srv);

    // RSS summary
    {
        let s = rss_samples.lock().unwrap();
        let min = s.iter().map(|x| x.1).min().unwrap_or(0);
        let (tmax, max) = s.iter().max_by_key(|x| x.1).copied().unwrap_or((0, 0));
        let last = s.last().map(|x| x.1).unwrap_or(0);
        println!("RSS samples={} min={}MB max={}MB (at t={}s) last={}MB", s.len(), min / 1024, max / 1024, tmax, last / 1024);
        let step = (s.len() / 40).max(1);
        let series: Vec<String> = s.iter().step_by(step).map(|(t, kb)| format!("{t}s:{}MB", kb / 1024)).collect();
        println!("RSS series: {}", series.join(" "));
    }
    let wal_files_after_term = std::fs::read_dir(data_dir.join("wal")).map(|d| d.filter_map(Result::ok).map(|e| (e.file_name().to_string_lossy().to_string(), e.metadata().map(|m| m.len()).unwrap_or(0))).collect::<Vec<_>>()).unwrap_or_default();
    println!("R2-HTTP: WAL dir after SIGTERM exit: {wal_files_after_term:?}");

    // ---- boot 2: restart, cross-restart idempotency retry, then graceful stop ----
    let mut srv2 = Server::spawn(&data_dir, &parsers_dir, &run, "boot2");
    {
        let c = client.clone();
        let log = &mut log;
        let base = base.clone();
        let notes = &mut notes;
        let problems = &mut problems;
        rt.block_on(async move {
            if !wait_ready(&c, &base, 120).await {
                problems.push("boot2 never became ready after SIGTERM restart".into());
                return;
            }
            let (st, v) = fire(log, "d3.key for cross-restart retry (boot2, same key+body)", c.post(format!("{base}/ingest")).header("X-Nano-Ingest-Token", STATIC_TOKEN).header("Idempotency-Key", "r2f-cross-restart").body(ev("d3_cross_restart", json!({}))), 20).await;
            notes.push(format!("cross-restart idempotent retry -> {st} {v}"));
            let (st, _) = fire(log, "tokens persisted across restart (tokenA)", c.post(format!("{base}/ingest")).header("X-Nano-Ingest-Token", TOKEN_A).body(ev("post_restart_token_a", json!({}))), 20).await;
            notes.push(format!("dynamic token A after restart -> {st}"));
        });
    }
    srv2.signal("-TERM");
    let exit2 = srv2.wait_exit(Duration::from_secs(90));
    println!("R2-HTTP: boot2 exit after SIGTERM: {:?}", exit2.as_ref().map(|(d, s)| (d.as_millis(), s.clone())));
    drop(srv2);

    // ---- verification by direct store scan ----
    let store = LiveOcsfStore::open(&data_dir).expect("open store after shutdown");
    let snap = store.snapshot();
    let mut seq_counts: BTreeMap<u64, u32> = BTreeMap::new();
    let mut case_rows: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut total = 0usize;
    let mut class_hist: BTreeMap<u32, usize> = BTreeMap::new();
    let mut tenant_hist: BTreeMap<String, usize> = BTreeMap::new();
    let mut untagged = 0usize;
    let now = chrono::Utc::now().timestamp_millis();
    let (mut tmin, mut tmax) = (i64::MAX, i64::MIN);
    let mut weird_time = 0usize;
    let mut tenant_b_cases: BTreeMap<String, usize> = BTreeMap::new();
    let mut matched_nonempty: BTreeMap<String, usize> = BTreeMap::new();
    for seg in &snap.open_segments().expect("open segments") {
        let recs = read_all_records_from_segment(seg).expect("read segment");
        for rec in recs {
            total += 1;
            *class_hist.entry(rec.class_uid).or_insert(0) += 1;
            let tenant = rec.payload["metadata"]["_nano_tenant_id"].as_str().unwrap_or("default").to_string();
            *tenant_hist.entry(tenant.clone()).or_insert(0) += 1;
            tmin = tmin.min(rec.event_time_ms);
            tmax = tmax.max(rec.event_time_ms);
            if rec.event_time_ms > now + 86_400_000 || rec.event_time_ms < 946_684_800_000 {
                weird_time += 1;
            }
            let raw = rec.payload.to_string();
            if let Some(seq) = rec.payload["unmapped"]["r2_seq"].as_u64() {
                *seq_counts.entry(seq).or_insert(0) += 1;
                continue;
            }
            // find the case tag anywhere in the serialized payload
            let case = raw
                .split("r2_case")
                .nth(1)
                .map(|rest| rest.trim_start_matches(|c: char| c == '\\' || c == '"' || c == ':' || c == ' ').chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect::<String>())
                .filter(|s| !s.is_empty());
            let Some(case) = case else {
                untagged += 1;
                continue;
            };
            if tenant == "tenant_b" {
                *tenant_b_cases.entry(case.clone()).or_insert(0) += 1;
            }
            if !rec.matched_rule_ids.is_empty() {
                *matched_nonempty.entry(format!("{case}:{:?}", rec.matched_rule_ids)).or_insert(0) += 1;
            }
            let v = case_rows.entry(case).or_default();
            if v.len() < 3 {
                v.push(format!(
                    "class={} tenant={tenant} src={} t={} skew={} log_source={}",
                    rec.class_uid,
                    rec.source_type,
                    rec.event_time_ms,
                    rec.payload["unmapped"]["_clock_skew"],
                    rec.payload["metadata"]["log_source"]
                ));
            } else if v.len() == 3 {
                v.push("...".into());
            }
        }
    }
    // Tenant is a segment-level property (the payload marker is stripped before serialization),
    // so tenant placement is verified through fail-closed RbacScope queries.
    let engine = QueryEngine::default();
    let mut tenant_cases: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    for t in ["tenant_a", "tenant_b", "default", "r2f_nonexistent"] {
        let rbac = RbacScope { tenant_id: Some(t.to_string()), allowed_source_type_ids: None, denied_source_type_ids: Vec::new(), segment_row_masks: None };
        match engine.execute_npl("* | table raw_data", &snap.open_segments().expect("open segments"), &rbac) {
            Ok((res, _)) => {
                let m = tenant_cases.entry(t.to_string()).or_default();
                for row in &res.rows {
                    let raw = row.get("raw_data").and_then(|v| v.as_str()).unwrap_or("");
                    let case = if raw.contains("r2_seq") {
                        "<writer>".to_string()
                    } else {
                        raw.split("r2_case").nth(1).map(|rest| rest.trim_start_matches(|c: char| c == '\\' || c == '"' || c == ':' || c == ' ').chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect::<String>()).filter(|s| !s.is_empty()).unwrap_or_else(|| "<untagged>".to_string())
                    };
                    *m.entry(case).or_insert(0) += 1;
                }
                println!("TENANT {t}: rows={} cases={:?}", res.rows.len(), m);
            }
            Err(e) => println!("TENANT {t}: query error {e:#}"),
        }
    }
    tenant_b_cases = tenant_cases.get("tenant_b").cloned().unwrap_or_default();
    println!("\n===== R2-F HTTP STORE SCAN =====");
    println!("segments={} total_rows={} store.total_rows()={}", snap.segments.len(), total, store.total_rows());
    println!("class_uid histogram: {class_hist:?}");
    println!("tenant histogram: {tenant_hist:?}");
    println!("event_time range: min={tmin} max={tmax} now={now} rows_outside_[2000-01-01, now+1d]={weird_time}");
    println!("untagged non-writer rows={untagged}");
    println!("tenant_b rows by case: {tenant_b_cases:?}");
    println!("rows with non-empty matched_rule_ids: {matched_nonempty:?}");
    for (case, rows) in &case_rows {
        println!("STORED case={case} :: {}", rows.join(" | "));
    }

    let ws = wstate.lock().unwrap();
    let acked_final = &ws.acked;
    let lost: Vec<u64> = acked_final.iter().filter(|s| !seq_counts.contains_key(s)).copied().collect();
    let dup: Vec<(u64, u32)> = seq_counts.iter().filter(|(_, c)| **c > 1).map(|(s, c)| (*s, *c)).collect();
    let unknown_present = ws.unknown.iter().filter(|s| seq_counts.contains_key(s)).count();
    let never_sent_present = seq_counts.keys().filter(|s| !acked_final.contains(s) && !ws.unknown.contains(s)).count();
    println!("\n===== R2-F HTTP WRITER VERDICT =====");
    println!(
        "writer: acked_seqs={} (snapshot at writer stop={}) unknown_outcome_seqs={} batches_ok={} max_latency_ms={} non200={:?}",
        acked_final.len(),
        acked_before_term.len(),
        ws.unknown.len(),
        ws.batches_ok,
        ws.max_latency_ms,
        ws.non200
    );
    println!("stored distinct writer seqs={} acked_but_LOST={} DUPLICATED={} unknown_outcome_present={} never_sent_present={}", seq_counts.len(), lost.len(), dup.len(), unknown_present, never_sent_present);
    if !lost.is_empty() {
        println!("LOST acked seqs (first 40): {:?}", &lost[..lost.len().min(40)]);
    }
    if !dup.is_empty() {
        println!("DUP seqs (first 40): {:?}", &dup[..dup.len().min(40)]);
    }
    println!("\n===== R2-F HTTP CASE TABLE =====");
    for (n, o, ms, d) in &log.rows {
        println!("ROW | {n} | {o} | {ms} | {}", d.chars().take(110).collect::<String>());
    }
    println!("NOTES: {notes:#?}");
    for tag in ["boot1", "boot2"] {
        let p = run.join(format!("server-{tag}.stderr.log"));
        let s = std::fs::read_to_string(&p).unwrap_or_default();
        let panics = s.lines().filter(|l| l.contains("panicked")).count();
        println!("server {tag} stderr: {} bytes, {} lines, panicked-lines={panics}", s.len(), s.lines().count());
        for l in s.lines().filter(|l| l.contains("panicked") || l.contains("overflow") || l.contains("ERROR")).take(12) {
            println!("  STDERR[{tag}] {}", l.chars().take(300).collect::<String>());
        }
        let so = std::fs::read_to_string(run.join(format!("server-{tag}.stdout.log"))).unwrap_or_default();
        for l in so.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev() {
            println!("  STDOUT[{tag}] {}", l.chars().take(300).collect::<String>());
        }
    }

    if !lost.is_empty() {
        problems.push(format!("{} acked background events LOST", lost.len()));
    }
    if !dup.is_empty() {
        problems.push(format!("{} background events DUPLICATED", dup.len()));
    }
    for (n, o, _, _) in &log.rows {
        if o.starts_with('5') && o.len() == 3 && o != "503" {
            problems.push(format!("5xx on case `{n}`: {o}"));
        }
        if o.contains("CLIENT-TIMEOUT") {
            problems.push(format!("hang/timeout on case `{n}`"));
        }
    }
    if class_hist.contains_key(&2004) {
        problems.push("C1: a class_uid=2004 record was stored from an untrusted token".into());
    }
    let tb_unexpected: Vec<_> = tenant_b_cases.keys().filter(|k| !["tenant_b_control", "idem_xtenant_b"].contains(&k.as_str())).collect();
    if !tenant_b_cases.contains_key("tenant_b_control") {
        problems.push("tenant_b control write is not visible under RbacScope tenant_b".into());
    }
    if tenant_cases.get("r2f_nonexistent").map(|m| !m.is_empty()).unwrap_or(false) {
        problems.push("RbacScope for a nonexistent tenant returned rows".into());
    }
    for (t, m) in &tenant_cases {
        if t != "tenant_a" {
            for k in m.keys() {
                if k.starts_with("spoof_") && k != "spoof_static_hdr" || k.starts_with("c1_") || k == "hec_spoof" || k == "otlp_spoof" || k == "dup_keys" {
                    problems.push(format!("tenant_a-token case `{k}` visible under tenant `{t}`"));
                }
            }
        }
    }
    if !tb_unexpected.is_empty() {
        problems.push(format!("TENANT SPOOF: unexpected cases landed in tenant_b: {tb_unexpected:?}"));
    }
    if weird_time > 0 {
        problems.push(format!("{weird_time} rows stored with event_time outside [2000-01-01, now+1d]"));
    }
    println!("\n===== R2-F HTTP PROBLEMS ({}) =====", problems.len());
    for p in &problems {
        println!("PROBLEM: {p}");
    }
    assert!(problems.is_empty(), "{} problems; see PROBLEM lines above", problems.len());
}


// ------------------------------------------------------------------------------------------
// R1 D1 follow-up: SIGTERM must make the process EXIT (not only stop listening).
// ------------------------------------------------------------------------------------------

fn raw_http(port: u16, req: &str, read_ms: u64) -> Option<(std::net::TcpStream, String)> {
    use std::io::Read;
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_millis(read_ms))).ok()?;
    s.write_all(req.as_bytes()).ok()?;
    let mut buf = [0u8; 2048];
    let n = s.read(&mut buf).unwrap_or(0);
    Some((s, String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string()))
}

#[test]
fn r2_bug_sigterm_must_exit_promptly() {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(8 * 60));
        eprintln!("R2-WATCHDOG: sigterm test exceeded 8 min; aborting");
        std::process::abort();
    });
    let root = PathBuf::from(std::env::var("R2_HTTP_DIR").unwrap_or_else(|_| std::env::temp_dir().join("r2-f/http").display().to_string()));
    let mut results = Vec::new();
    for (i, variant) in ["no_client_connection", "after_one_ingest_conn_closed", "idle_keepalive_conn_open"].iter().enumerate() {
        let run = root.join(format!("sigterm-{}-{variant}", std::process::id()));
        let data_dir = run.join("data");
        let parsers_dir = run.join("parsers");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&parsers_dir).unwrap();
        let p = port() + 1 + i as u16;
        std::env::set_var("R2_HTTP_PORT", p.to_string());
        let mut srv = Server::spawn(&data_dir, &parsers_dir, &run, variant);
        std::env::set_var("R2_HTTP_PORT", (p - 1 - i as u16).to_string());
        let t0 = Instant::now();
        let mut ready = false;
        while t0.elapsed() < Duration::from_secs(60) {
            if let Some((_, l)) = raw_http(p, "GET /readyz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 1000) {
                if l.contains("200") {
                    ready = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(ready, "{variant}: server not ready");
        let body = "{\"r2_case\":\"sigterm_probe\"}\n";
        let mut held = None;
        match *variant {
            "after_one_ingest_conn_closed" => {
                let r = raw_http(p, &format!("POST /ingest HTTP/1.1\r\nHost: x\r\nX-Nano-Ingest-Token: {STATIC_TOKEN}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()), 5000);
                println!("{variant}: ingest -> {:?}", r.as_ref().map(|x| x.1.clone()));
            }
            "idle_keepalive_conn_open" => {
                let r = raw_http(p, &format!("POST /ingest HTTP/1.1\r\nHost: x\r\nX-Nano-Ingest-Token: {STATIC_TOKEN}\r\nContent-Length: {}\r\n\r\n{body}", body.len()), 5000);
                println!("{variant}: ingest (keep-alive, connection held open) -> {:?}", r.as_ref().map(|x| x.1.clone()));
                held = r.map(|x| x.0);
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(500));
        srv.signal("-TERM");
        let first = srv.wait_exit(Duration::from_secs(40));
        let mut note = String::new();
        let mut second = None;
        if first.is_none() {
            // macOS only: thread stacks of the stuck process
            let sample = run.join("stuck-sample.txt");
            let _ = Command::new("sample").args([&srv.pid.to_string(), "1", "-file", sample.to_str().unwrap()]).stdout(Stdio::null()).stderr(Stdio::null()).status();
            if held.is_some() {
                drop(held.take());
                second = srv.wait_exit(Duration::from_secs(20));
                note = format!("after client closed its idle connection: {:?}", second.as_ref().map(|(d, s)| (d.as_millis(), s.clone())));
            }
        }
        let so = std::fs::read_to_string(run.join(format!("server-{variant}.stdout.log"))).unwrap_or_default();
        let summary_printed = so.contains("LIVE INGEST SUMMARY");
        let tail: Vec<&str> = so.lines().rev().take(3).collect();
        println!(
            "SIGTERM variant={variant} exit_within_40s={:?} {note} summary_printed={summary_printed} stdout_tail={:?}",
            first.as_ref().map(|(d, s)| (d.as_millis(), s.clone())),
            tail
        );
        results.push((variant.to_string(), first.is_some(), first.map(|(d, _)| d.as_millis())));
        drop(held);
        drop(srv);
        let _ = second;
    }
    println!("SIGTERM RESULTS: {results:?}");
    assert!(
        results.iter().all(|(_, exited, ms)| *exited && ms.unwrap_or(u128::MAX) <= 30_000),
        "SIGTERM did not make the server exit within 30s in every variant: {results:?}"
    );
}
