// SPDX-License-Identifier: AGPL-3.0-or-later

//! Ingest, seal, flush and compaction benchmark for nano-spool (NAN-6178).
//!
//! Every command prints one-line results. Compare before and after on the same quiet machine, one
//! command at a time. Allocation counts, bytes per event and heap ratios are stable enough to gate
//! on; wall-clock numbers are not.
//!
//!   cargo run --release -p nano-spool --example spool_bench -- stages
//!   cargo run --release -p nano-spool --example spool_bench -- seal
//!   cargo run --release -p nano-spool --example spool_bench -- flusher --flush-concurrency 4
//!   cargo run --release -p nano-spool --example spool_bench -- compact --l1-inputs
//!   cargo run --release -p nano-spool --example spool_bench -- blast --addr 127.0.0.1:8080 --token T
//!
//! With no `--corpus` it uses a small generated corpus of OCSF events and needs no other files.
//! `--corpus file.ndjson --parsers dir` replays `{"message","source_type"}` envelopes (for example
//! from `log-blaster --output`) through real VRL parsers. `blast` needs a running
//! `nano-spool serve --role ingest`.

use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Parser, Subcommand};
use nano_spool::ingest::{EnrichmentGrant, IngestEnricher, ParserRegistry, DEFAULT_TENANT_ID};
use nano_spool::storage::catalog::InMemorySegmentCatalog;
use nano_spool::storage::live_store::{
    compact_l0_segments_with_options, compact_l1_segments_with_options, configured_l2_target_rows,
    event_utc_day_bucket, write_segment_atomic_with_sidecar, CompactionOptions,
    ManifestCoordinator, ManifestSegmentEntry, WalWriter, TIER_L0, TIER_L1,
};
use nano_spool::storage::multivm::{MultiVmFlusherConfig, MultiVmIngestFlusher};
use nano_spool::storage::object_store::LocalFsObjectStore;
use nano_spool::storage::{SegmentWriter, WriterConfig};
use nano_spool::types::{OcsfRecord, OcsfVersion};
use serde_json::{json, Value};
use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MIB: f64 = 1_048_576.0;

#[derive(Parser)]
#[command(name = "spool_bench", about = "nano-spool ingest, seal, flush and compaction benchmark")]
struct Cli {
    #[command(flatten)]
    input: Input,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args)]
struct Input {
    /// NDJSON file of `{"message","source_type"}` envelopes (default: generated corpus).
    #[arg(long, global = true, requires = "parsers")]
    corpus: Option<PathBuf>,
    /// Directory of `*/parser.yaml` files used with `--corpus`.
    #[arg(long, global = true)]
    parsers: Option<PathBuf>,
    /// Events to load.
    #[arg(long, global = true, default_value_t = 60_000)]
    events: usize,
}

#[derive(Subcommand)]
enum Cmd {
    /// Single-thread cost and allocations of each step between the socket and the flush buffer.
    Stages,
    /// Segment seal latency per OCSF class, with the ingest role's writer settings.
    Seal {
        #[arg(long, default_value_t = 65_536)]
        rows: usize,
        #[arg(long, default_value_t = 8)]
        iters: usize,
    },
    /// Buffer everything, flush once, and compare real heap with the backpressure accounting.
    Flusher {
        #[arg(long, default_value_t = 4)]
        flush_concurrency: usize,
    },
    /// One-worker compaction throughput, bytes read and written, and peak heap.
    Compact {
        #[arg(long, default_value_t = 8_192)]
        segment_rows: usize,
        /// Start from fast L1 segments (what the ingest role writes) instead of L0.
        #[arg(long)]
        l1_inputs: bool,
    },
    /// Closed-loop HTTP load against a running ingest server.
    Blast {
        #[arg(long)]
        addr: String,
        #[arg(long, default_value = "")]
        token: String,
        #[arg(long, default_value_t = 16)]
        conns: usize,
        #[arg(long, default_value_t = 1_000)]
        batch: usize,
        #[arg(long, default_value_t = 30)]
        secs: u64,
    },
}

/// jemalloc plus counters of requested bytes (heap in use, not RSS).
struct Counting;
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);
static CALLS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

#[cfg(not(target_env = "msvc"))]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(target_env = "msvc")]
static HEAP: std::alloc::System = std::alloc::System;

fn count(size: usize) {
    CALLS.fetch_add(1, Relaxed);
    BYTES.fetch_add(size as u64, Relaxed);
    let live = LIVE.fetch_add(size as u64, Relaxed) + size as u64;
    if live > PEAK.load(Relaxed) {
        PEAK.fetch_max(live, Relaxed);
    }
}

// SAFETY: every call is forwarded unchanged to `HEAP`; the counters never touch the memory.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        HEAP.alloc(layout)
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        HEAP.alloc_zeroed(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as u64, Relaxed);
        HEAP.dealloc(ptr, layout)
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE.fetch_sub(layout.size() as u64, Relaxed);
        count(new_size);
        HEAP.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn live() -> u64 {
    LIVE.load(Relaxed)
}

/// Restart peak tracking from the current heap size, which is returned.
fn reset_peak() -> u64 {
    let now = live();
    PEAK.store(now, Relaxed);
    now
}

fn percentile(samples: &mut [f64], p: f64) -> f64 {
    if samples.is_empty() {
        return f64::NAN;
    }
    samples.sort_by(f64::total_cmp);
    samples[((samples.len() - 1) as f64 * p).round() as usize]
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64
}

/// Deterministic OCSF events in a transport envelope: 60% process, 20% HTTP, 20% authentication.
fn generated_line(i: usize) -> String {
    let h = (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let h2 = (h ^ (h >> 29)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let (host, user) = (format!("lt-{:04}.corp.local", h % 2_000), format!("user{}", h2 % 3_000));
    let ip = format!("10.{}.{}.{}", h % 4, h2 % 256, (h >> 8) % 256);
    let time = 1_766_556_000_000 + i as i64 / 10;
    let (source, mut event) = match i % 5 {
        3 => ("web_proxy", json!({
            "class_uid": 4002, "category_uid": 4, "activity_id": 3,
            "src_endpoint": { "ip": ip },
            "dst_endpoint": { "ip": format!("203.0.113.{}", h2 % 256), "port": 443 },
            "http_request": {
                "http_method": "GET",
                "url": { "hostname": format!("cdn{}.example.com", h % 400), "path": format!("/a/{h2:x}") },
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            },
            "http_response": { "code": 200 + h % 5 },
            "traffic": { "bytes_in": h % 90_000, "bytes_out": h2 % 9_000 }
        })),
        4 => ("windows_security", json!({
            "class_uid": 3002, "category_uid": 3, "activity_id": 1, "logon_type_id": 3,
            "status_id": 1 + h % 2,
            "user": { "name": user, "domain": "CORP" },
            "src_endpoint": { "ip": ip, "hostname": host },
            "unmapped": { "LogonGuid": format!("{{{h:016x}-{h2:016x}}}"), "KeyLength": "0" }
        })),
        _ => ("sysmon", json!({
            "class_uid": 1007, "category_uid": 1, "activity_id": 1,
            "actor": { "user": { "name": user, "domain": "CORP" }, "process": { "name": "explorer.exe", "pid": h % 9_999 } },
            "process": {
                "name": "powershell.exe", "pid": h2 % 65_000,
                "cmd_line": format!("powershell.exe -NoProfile -File C:\\Jobs\\{}.ps1 -Run {h2:x}", h % 500),
                "file": {
                    "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "hashes": { "sha256": format!("{h:016x}{h2:016x}{h:016x}{h2:016x}") }
                },
                "parent_process": { "name": "explorer.exe", "cmd_line": "C:\\Windows\\explorer.exe" }
            },
            "unmapped": { "RuleName": "-", "ProcessGuid": format!("{{{h2:016x}}}"), "IntegrityLevel": "Medium" }
        })),
    };
    event["time"] = json!(time);
    event["severity_id"] = json!(1);
    event["device"] = json!({ "hostname": format!("lt-{:04}.corp.local", h2 % 2_000) });
    event["metadata"] = json!({ "version": "1.10.0", "log_source": source, "product": { "name": source } });
    json!({ "message": event.to_string(), "source_type": source, "timestamp": time }).to_string()
}

struct Corpus {
    lines: Vec<String>,
    registry: ParserRegistry,
    /// Generated events are already OCSF, so they use the trusted direct-OCSF path.
    direct_ocsf: bool,
    now_ms: i64,
}

impl Corpus {
    fn load(input: &Input) -> Result<Self> {
        let (lines, registry) = match (&input.corpus, &input.parsers) {
            (Some(corpus), Some(parsers)) => {
                let (registry, report) = ParserRegistry::load_from_dir(parsers)?;
                eprintln!("parsers {}/{}", report.compiled_ok, report.total_found);
                (read_lines(corpus, input.events)?, registry)
            }
            _ => ((0..input.events).map(generated_line).collect(), ParserRegistry::new()),
        };
        ensure!(!lines.is_empty(), "corpus is empty");
        Ok(Self { lines, registry, direct_ocsf: input.corpus.is_none(), now_ms: now_ms() })
    }

    fn parse(&self, raw: &str, source_type: &str) -> Option<OcsfRecord> {
        let (hint, now) = (Some(source_type), self.now_ms);
        let parsed = if self.direct_ocsf {
            self.registry.try_parse_raw_for_tenant_with_envelope_time_outcome(DEFAULT_TENANT_ID, hint, raw, None, now, 1)
        } else {
            self.registry.try_parse_raw_for_tenant_untrusted_outcome(DEFAULT_TENANT_ID, hint, raw, None, now, 1)
        };
        parsed.ok().flatten()
    }

    /// Parsed and enriched records, grouped the way the flusher buckets them.
    fn buckets(&self) -> Result<BTreeMap<(u32, OcsfVersion, i64), Vec<OcsfRecord>>> {
        let mut records = Vec::with_capacity(self.lines.len());
        for line in &self.lines {
            let (raw, source_type) = open_envelope(line)?;
            records.extend(self.parse(&raw, &source_type));
        }
        ensure!(records.len() == self.lines.len(), "only {} of {} events parsed", records.len(), self.lines.len());
        IngestEnricher::demo_builtin().enrich_batch_for_tenant(
            DEFAULT_TENANT_ID,
            &mut records,
            &EnrichmentGrant::all_enabled(),
        );
        let mut out: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for r in records {
            out.entry((r.class_uid, r.ocsf_version, event_utc_day_bucket(r.event_time_ms))).or_default().push(r);
        }
        Ok(out)
    }
}

fn read_lines(path: &Path, limit: usize) -> Result<Vec<String>> {
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    Ok(BufReader::with_capacity(1 << 20, file).lines().take(limit).collect::<std::io::Result<_>>()?)
}

fn open_envelope(line: &str) -> Result<(String, String)> {
    let mut v: Value = serde_json::from_str(line).context("corpus line is not JSON")?;
    match (v["message"].take(), v["source_type"].take()) {
        (Value::String(raw), Value::String(source_type)) => Ok((raw, source_type)),
        _ => bail!("corpus line needs string `message` and `source_type`"),
    }
}

fn fast_l1_config(segment_id: String) -> WriterConfig {
    let mut cfg = WriterConfig { segment_id, ..Default::default() }.with_fast_l1(true);
    cfg.zstd_level = 1;
    cfg
}

#[derive(Default)]
struct Stage {
    secs: f64,
    calls: u64,
    bytes: u64,
}

impl Stage {
    fn time<T>(&mut self, f: impl FnOnce() -> T) -> T {
        let (calls, bytes, start) = (CALLS.load(Relaxed), BYTES.load(Relaxed), Instant::now());
        let out = std::hint::black_box(f());
        self.secs += start.elapsed().as_secs_f64();
        self.calls += CALLS.load(Relaxed) - calls;
        self.bytes += BYTES.load(Relaxed) - bytes;
        out
    }
}

fn stages(corpus: &Corpus) -> Result<()> {
    let scratch = tempfile::tempdir()?;
    let wal = WalWriter::open(scratch.path())?.with_group_commit(Duration::ZERO, 1);
    let enricher = IngestEnricher::demo_builtin();
    let grant = EnrichmentGrant::all_enabled();
    let [mut validate, mut tree, mut parse, mut enrich, mut wal_append, mut clone]: [Stage; 6] = Default::default();
    let (mut wal_ms, mut heap) = (Vec::new(), 0u64);

    for line in corpus.lines.iter().take(3_000) {
        let (raw, source_type) = open_envelope(line)?; // warm caches and the thread-local VRL runtime
        corpus.parse(&raw, &source_type);
    }
    for batch in corpus.lines.chunks(1_000) {
        for line in batch {
            validate.time(|| serde_json::from_str::<serde::de::IgnoredAny>(line).is_ok());
            tree.time(|| serde_json::from_str::<Value>(line).is_ok());
        }
        let raws = batch.iter().map(|l| open_envelope(l)).collect::<Result<Vec<_>>>()?;
        let before = live();
        let mut records: Vec<OcsfRecord> = Vec::with_capacity(raws.len());
        for (raw, source_type) in &raws {
            records.extend(parse.time(|| corpus.parse(raw, source_type)));
        }
        ensure!(records.len() == raws.len(), "an event failed to parse");
        enrich.time(|| enricher.enrich_batch_for_tenant(DEFAULT_TENANT_ID, &mut records, &grant));
        heap += live().saturating_sub(before);
        let start = Instant::now();
        wal_append.time(|| wal.append_batch(&records))?;
        wal_ms.push(start.elapsed().as_secs_f64() * 1e3);
        drop(clone.time(|| records.clone()));
    }

    let n = corpus.lines.len() as f64;
    let wire: usize = corpus.lines.iter().map(|l| l.len() + 1).sum();
    println!("STAGES events={n} wire_B/ev={:.0} heap_B/ev={:.0}", wire as f64 / n, heap as f64 / n);
    for (name, s) in [
        ("json_validate", validate),
        ("json_tree", tree),
        ("parse_to_ocsf", parse),
        ("enrich", enrich),
        ("wal_append", wal_append),
        ("record_clone", clone),
    ] {
        println!(
            "  {name:<14} us/ev={:<8.3} allocs/ev={:<8.1} alloc_B/ev={:.0}",
            s.secs * 1e6 / n,
            s.calls as f64 / n,
            s.bytes as f64 / n
        );
    }
    let [p50, p95, p99] = [0.5, 0.95, 0.99].map(|p| percentile(&mut wal_ms, p));
    println!("  wal_append_ms per 1000-event batch p50={p50:.2} p95={p95:.2} p99={p99:.2}");
    Ok(())
}

fn seal(corpus: &Corpus, rows: usize, iters: usize) -> Result<()> {
    let (mut all_ms, mut total_us, mut total_rows) = (Vec::new(), 0f64, 0usize);
    for ((class_uid, ..), bucket) in corpus.buckets()? {
        let take = rows.min(bucket.len());
        if take < rows.min(4_000) {
            println!("  class={class_uid} skipped, only {take} rows");
            continue;
        }
        let (mut ms, mut seg_bytes, mut heap, mut extra) = (Vec::new(), 0, 0, 0);
        for i in 0..iters.max(1) {
            let before = live();
            let records = bucket[..take].to_vec();
            heap = reset_peak() - before;
            let start = Instant::now();
            let (bytes, ..) = SegmentWriter::write_shared_to_vec(
                &records,
                fast_l1_config(format!("s{i}")),
                Some((nano_spool::sizing::resolved_behavior_ledger_budget(), 0, None)),
            )?;
            ms.push(start.elapsed().as_secs_f64() * 1e3);
            seg_bytes = bytes.len();
            extra = extra.max((PEAK.load(Relaxed) - before).saturating_sub(heap));
        }
        let p50 = percentile(&mut ms, 0.5);
        println!(
            "  class={class_uid} rows={take} ms p50={p50:.0} max={:.0} us/row={:.2} records_MiB={:.0} encoder_extra_MiB={:.0} seg_B/row={:.1}",
            percentile(&mut ms, 1.0),
            p50 * 1e3 / take as f64,
            heap as f64 / MIB,
            extra as f64 / MIB,
            seg_bytes as f64 / take as f64
        );
        total_us += p50 * 1e3;
        total_rows += take;
        all_ms.extend(ms);
    }
    let [p50, p95, p99] = [0.5, 0.95, 0.99].map(|p| percentile(&mut all_ms, p));
    println!(
        "SEAL n={} ms p50={p50:.0} p95={p95:.0} p99={p99:.0} mean_us/row={:.2}",
        all_ms.len(),
        total_us / total_rows.max(1) as f64
    );
    Ok(())
}

fn flusher(corpus: Corpus, flush_concurrency: usize) -> Result<()> {
    let mut records = corpus.buckets()?.into_values().flatten().collect::<Vec<_>>().into_iter().peekable();
    drop(corpus);
    let rows = records.len();
    let scratch = tempfile::tempdir()?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let flusher = MultiVmIngestFlusher::open(
        MultiVmFlusherConfig::new("bench-0", scratch.path().join("local")).with_flush_concurrency(flush_concurrency),
        Arc::new(LocalFsObjectStore::new(scratch.path().join("objects"))?),
        Arc::new(InMemorySegmentCatalog::new()),
    )?;
    while records.peek().is_some() {
        flusher.ingest_batch(records.by_ref().take(1_000).collect())?;
    }
    let accounted = flusher.buffered_bytes_est();
    let buffered = reset_peak();
    let start = Instant::now();
    let report = rt.block_on(flusher.flush_ready(true))?;
    let secs = start.elapsed().as_secs_f64();
    ensure!(report.rows_flushed == rows as u64, "flushed {} of {rows} rows", report.rows_flushed);
    let peak = PEAK.load(Relaxed);
    println!(
        "FLUSHER rows={rows} concurrency={flush_concurrency} segments={} rows/s={:.0} heap_MiB={:.0} accounted_MiB={:.0} peak_MiB={:.0} accounted/heap={:.2} peak/heap={:.2}",
        report.segments_flushed,
        rows as f64 / secs,
        buffered as f64 / MIB,
        accounted as f64 / MIB,
        peak as f64 / MIB,
        accounted as f64 / buffered as f64,
        peak as f64 / buffered as f64
    );
    Ok(())
}

fn segment_sizes(dir: &Path) -> Result<BTreeMap<OsString, u64>> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.path().extension().is_some_and(|e| e == "seg") {
            out.insert(entry.file_name(), entry.metadata()?.len());
        }
    }
    Ok(out)
}

fn compact(corpus: Corpus, segment_rows: usize, l1_inputs: bool) -> Result<()> {
    let scratch = tempfile::tempdir()?;
    let dir = scratch.path();
    let manifest = ManifestCoordinator::open(dir)?;
    let mut segments = 0;
    for ((class_uid, ..), bucket) in corpus.buckets()? {
        for rows in bucket.chunks(segment_rows.max(1)) {
            let id = format!("in_{class_uid}_{segments:05}");
            let (cfg, tier) = if l1_inputs {
                (fast_l1_config(id.clone()), TIER_L1)
            } else {
                (WriterConfig { segment_id: id.clone(), ..Default::default() }, TIER_L0)
            };
            let file = format!("{id}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(dir.join(&file), rows.to_vec(), cfg)?;
            manifest.commit_segment(ManifestSegmentEntry::from_meta(&meta, file, tier), None)?;
            segments += 1;
        }
    }
    drop(corpus);
    let ingested: u64 = segment_sizes(dir)?.values().sum();
    let opts = CompactionOptions {
        gc_grace_secs: 0,
        sparse_promote_age_secs: Some(0),
        compaction_workers: Some(1),
        ..Default::default()
    };
    let (mut read, mut written) = (0u64, 0u64);
    for level in ["L0->L1", "L1->L2"] {
        let before = segment_sizes(dir)?;
        let heap = reset_peak();
        let start = Instant::now();
        let report = if level == "L0->L1" {
            compact_l0_segments_with_options(&manifest, 4, &opts)?
        } else {
            compact_l1_segments_with_options(&manifest, 4, configured_l2_target_rows(), &opts)?
        };
        let secs = start.elapsed().as_secs_f64();
        if report.input_rows == 0 {
            continue;
        }
        let after = segment_sizes(dir)?;
        read += before.iter().filter(|(k, _)| !after.contains_key(*k)).map(|(_, v)| v).sum::<u64>();
        written += after.iter().filter(|(k, _)| !before.contains_key(*k)).map(|(_, v)| v).sum::<u64>();
        println!(
            "  {level} rows={} groups={} rows/s={:.0} extra_heap_MiB={:.0}",
            report.input_rows,
            report.groups_compacted,
            report.input_rows as f64 / secs,
            (PEAK.load(Relaxed) - heap) as f64 / MIB
        );
    }
    println!(
        "COMPACT segments={segments} ingested_MiB={:.1} read_MiB={:.1} written_MiB={:.1} write_amplification={:.2}",
        ingested as f64 / MIB,
        read as f64 / MIB,
        written as f64 / MIB,
        (ingested + written) as f64 / ingested as f64
    );
    Ok(())
}

/// Send one pre-built request and return the status code.
fn post(stream: &mut TcpStream, request: &[u8], buf: &mut [u8]) -> Result<u16> {
    // An overloaded server may answer and close before it has read the whole body.
    let sent = stream.write_all(request);
    let mut len = 0;
    loop {
        let n = stream.read(&mut buf[len..])?;
        if n == 0 {
            sent?;
            bail!("connection closed without a response");
        }
        len += n;
        if let Some(head_len) = buf[..len].windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..head_len]).to_ascii_lowercase();
            let body: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(Ok(0), |v| v.trim().parse())?;
            if len >= head_len + 4 + body {
                return Ok(head.get(9..12).context("short status line")?.parse()?);
            }
        }
    }
}

#[derive(Default)]
struct BlastResult {
    ack_ms: Vec<f64>,
    /// Count per HTTP status; `0` is a dropped connection.
    statuses: BTreeMap<u16, u64>,
    ok_bytes: u64,
}

fn blast(lines: &[String], addr: &str, token: &str, conns: usize, batch: usize, secs: u64) -> Result<()> {
    let requests: Vec<Vec<u8>> = lines
        .chunks_exact(batch.max(1))
        .map(|chunk| {
            let body = chunk.join("\n");
            format!(
                "POST /ingest HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\
                 Content-Type: application/x-ndjson\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        })
        .collect();
    ensure!(!requests.is_empty(), "--events must be at least --batch");
    let (next, stop, total) = (AtomicUsize::new(0), AtomicBool::new(false), Mutex::new(BlastResult::default()));
    let connect = || -> Result<TcpStream> {
        let stream = TcpStream::connect(addr).with_context(|| format!("connect {addr}"))?;
        stream.set_nodelay(true)?;
        Ok(stream)
    };
    let start = Instant::now();
    std::thread::scope(|scope| -> Result<()> {
        let workers: Vec<_> = (0..conns.max(1))
            .map(|_| {
                scope.spawn(|| -> Result<()> {
                    let (mut stream, mut buf, mut mine) = (connect()?, vec![0u8; 65_536], BlastResult::default());
                    while !stop.load(Relaxed) {
                        let request = &requests[next.fetch_add(1, Relaxed) % requests.len()];
                        let sent = Instant::now();
                        let status = post(&mut stream, request, &mut buf).unwrap_or(0);
                        *mine.statuses.entry(status).or_default() += 1;
                        if status == 200 {
                            mine.ack_ms.push(sent.elapsed().as_secs_f64() * 1e3);
                            mine.ok_bytes += request.len() as u64;
                        } else {
                            std::thread::sleep(Duration::from_millis(100));
                            stream = connect()?;
                        }
                    }
                    let mut total = total.lock().unwrap_or_else(|e| e.into_inner());
                    total.ack_ms.extend(mine.ack_ms);
                    total.ok_bytes += mine.ok_bytes;
                    for (status, n) in mine.statuses {
                        *total.statuses.entry(status).or_default() += n;
                    }
                    Ok(())
                })
            })
            .collect();
        std::thread::sleep(Duration::from_secs(secs));
        stop.store(true, Relaxed);
        workers.into_iter().try_for_each(|w| w.join().unwrap_or_else(|_| bail!("load thread panicked")))
    })?;
    let secs = start.elapsed().as_secs_f64();
    let mut r = total.into_inner().unwrap_or_else(|e| e.into_inner());
    let events = r.ack_ms.len() * batch;
    let [p50, p95, p99] = [0.5, 0.95, 0.99].map(|p| percentile(&mut r.ack_ms, p));
    println!(
        "BLAST conns={conns} accepted_events={events} EPS={:.0} MB/s={:.1} statuses={:?} ack_ms p50={p50:.1} p95={p95:.1} p99={p99:.1}",
        events as f64 / secs,
        r.ok_bytes as f64 / 1e6 / secs,
        r.statuses
    );
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Cmd::Blast { addr, token, conns, batch, secs } = &cli.cmd {
        let lines = match &cli.input.corpus {
            Some(path) => read_lines(path, cli.input.events)?,
            None => (0..cli.input.events).map(generated_line).collect(),
        };
        return blast(&lines, addr, token, *conns, *batch, *secs);
    }
    let corpus = Corpus::load(&cli.input)?;
    match cli.cmd {
        Cmd::Stages => stages(&corpus),
        Cmd::Seal { rows, iters } => seal(&corpus, rows, iters),
        Cmd::Flusher { flush_concurrency } => flusher(corpus, flush_concurrency),
        Cmd::Compact { segment_rows, l1_inputs } => compact(corpus, segment_rows, l1_inputs),
        Cmd::Blast { .. } => unreachable!("handled above"),
    }
}
