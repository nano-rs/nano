//! Round 3 adversarial review, lane a5: does the Gear-2 per-query result byte budget
//! (NANO_OCSF_GEAR2_MAX_RESULT_BYTES, 256 MiB, R2 A-4) bound the memory a single-tenant
//! select-all query really uses in the production search pushdown?
//!
//! Each test prints the process RSS before, at peak, and the rows returned. Run one test at a
//! time (`--test-threads=1`) under memcap-run.

use nano_spool::query::gear2_duckdb::DuckDbConfig;
use nano_spool::storage::{MemoryByteReader, SegmentReader, SegmentWriter, WriterConfig};
use nano_spool::types::{FilterExpr, OcsfRecord, OcsfVersion, RbacScope};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::query::Command;
use nanosiem_search::nano_ocsf::duckdb_pushdown::execute_duckdb_pushdown;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static MEASURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const COLS: usize = 200;
const ROWS_PER_SEG: usize = 3_000;
const SEGS: usize = 10;

fn rss_mb() -> u64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().unwrap_or(0) / 1024
}

struct PeakSampler {
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicU64>,
    h: Option<std::thread::JoinHandle<()>>,
}
impl PeakSampler {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicU64::new(rss_mb()));
        let (s, p) = (Arc::clone(&stop), Arc::clone(&peak));
        let h = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                p.fetch_max(rss_mb(), Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(40));
            }
        });
        Self { stop, peak, h: Some(h) }
    }
    fn finish(mut self) -> u64 {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.h.take() {
            let _ = h.join();
        }
        self.peak.load(Ordering::Relaxed).max(rss_mb())
    }
}

fn wide_segments(now_ms: i64) -> Vec<Arc<SegmentReader>> {
    let mut out = Vec::new();
    for s in 0..SEGS {
        let recs: Vec<OcsfRecord> = (0..ROWS_PER_SEG)
            .map(|r| {
                let n = s * ROWS_PER_SEG + r;
                let mut unmapped = serde_json::Map::new();
                for k in 0..COLS {
                    // 64-char distinct-ish string per cell.
                    unmapped.insert(format!("f{k}"), json!(format!("{n:010}-{k:04}-{}", "v".repeat(48))));
                }
                let payload = json!({ "class_uid": 4001, "unmapped": Value::Object(unmapped) });
                let mut id = [0u8; 16];
                id[8..16].copy_from_slice(&(n as u64 + 1).to_be_bytes());
                OcsfRecord {
                    id,
                    event_time_ms: now_ms - 1_000 - n as i64,
                    ingest_time_ms: now_ms - 995 - n as i64,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "wide".to_string(),
                    wire_bytes: payload.to_string().len(),
                    payload,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let cfg = WriterConfig {
            segment_id: format!("seg_r3a5_wide_{s}"),
            tenant_id: "t1".to_string(),
            ..Default::default()
        };
        let (bytes, _) = SegmentWriter::write_to_vec(recs, cfg).unwrap();
        out.push(Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap()));
    }
    out
}

fn stages_for(q: &str) -> Vec<Command> {
    fn walk(q: &nanosiem_core::query::Query, out: &mut Vec<Command>) {
        match q {
            nanosiem_core::query::Query::Search(_) => {}
            nanosiem_core::query::Query::Piped { source, command } => {
                walk(source, out);
                out.push(command.clone());
            }
        }
    }
    let mut v = Vec::new();
    walk(&nanosiem_core::query::parse_query(q).unwrap(), &mut v);
    v
}

fn run(label: &str, stages: &[Command], result_limit: usize) -> (u64, u64, usize, bool, bool) {
    // The default budget grows with host memory; these tests are about 256 MiB.
    // Callers hold MEASURE_LOCK, so no other test reads the environment now.
    std::env::set_var("NANO_OCSF_GEAR2_MAX_RESULT_BYTES", "256MB");
    let now_ms = 1_770_000_000_000i64;
    let segs = wide_segments(now_ms);
    let base = rss_mb();
    let scoped = RbacScope { tenant_id: Some("t1".to_string()), ..RbacScope::default() };
    let sampler = PeakSampler::start();
    let t = Instant::now();
    let res = execute_duckdb_pushdown(
        &FilterExpr::True,
        stages,
        &segs,
        &[],
        None,
        None,
        &scoped,
        &ScopeSet::unrestricted(),
        DuckDbConfig::default(),
        now_ms,
        None,
        None,
        Some(4001),
        true,
        false,
        result_limit,
    )
    .expect("tenant-scoped select-all runs");
    let elapsed = t.elapsed();
    let json_bytes: usize = res.rows.iter().map(|r| r.to_string().len()).sum();
    let peak = sampler.finish();
    println!(
        "[{label}] cols={} rows_in_store={} result_limit={result_limit} rows_returned={} truncated={} late_materialized={} json_text_MB={} rss_base_MB={base} rss_peak_MB={peak} delta_MB={} elapsed={elapsed:?}",
        res.columns.len(),
        SEGS * ROWS_PER_SEG,
        res.rows.len(),
        res.truncated,
        res.late_materialized,
        json_bytes / (1024 * 1024),
        peak.saturating_sub(base)
    );
    (base, peak, res.rows.len(), res.truncated, res.late_materialized)
}

/// Single pass (no stages): Arrow results stop at 256 MiB, then become serde_json rows.
#[test]
fn r3_bug_single_pass_select_all_rss_far_above_256mib_budget() {
    // RSS is process-wide: never measure two runs at once.
    let _serial = MEASURE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (base, peak, rows, _trunc, _) = run("single-pass", &[], 50_000);
    assert!(rows > 0);
    let delta = peak.saturating_sub(base);
    assert!(
        delta <= 512,
        "one tenant-scoped select-all used {delta} MB over baseline although the per-query Gear-2 result budget is 256 MiB"
    );
}

/// Two-pass late materialization (`| sort`): pass 1 is narrow so the byte budget never trips,
/// and pass 2 hydrates every winning row's wide columns with no byte budget at all.
#[test]
fn r3_bug_two_pass_hydration_bypasses_result_byte_budget() {
    // RSS is process-wide: never measure two runs at once.
    let _serial = MEASURE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let stages = stages_for("* | sort -time");
    let (base, peak, rows, trunc, late) = run("two-pass", &stages, 50_000);
    assert!(rows > 0);
    let delta = peak.saturating_sub(base);
    println!("[two-pass] late_materialized={late} truncated={trunc}");
    assert!(
        delta <= 512,
        "two-pass select-all hydrated {rows} wide rows using {delta} MB over baseline, outside the 256 MiB result budget"
    );
}
