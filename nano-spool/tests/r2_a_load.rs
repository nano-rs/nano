// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 lane A: compaction throughput, heterogeneous-schema Gear-2 cost, reader-cache thrash,
//! and the "4 GB VM" memory-pressure experiment (queries + ingest + compaction in one process).
//!
//! Everything is env-driven so one release build covers all experiments. Run ONLY through the
//! capped r2test helper (never bare cargo):
//!   R2A_COMPACT_ROWS=500000 r2test --release r2_a_load 3G 20m -- r2_a_compaction_throughput
//!   r2test --release r2_a_load 3G 20m -- r2_a_hetero_schema
//!   R2A_ROWS=2000000 R2A_QUERY_THREADS=10 r2test --release r2_a_load 4G 25m -- r2_a_mem_pressure
//!
//! Every test is bounded (fixed rows, fixed duration) and has a watchdog that aborts the process.

use nano_spool::ingest::EnrichmentGrant;
use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::{
    compact_l0_segments_with_options, compact_l1_segments_with_options,
    write_segment_atomic_with_sidecar, CompactionOptions, LiveIngestConfig, LiveIngestPipeline,
    LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry, MANIFEST_DELTAS_FILE_NAME,
    MANIFEST_FILE_NAME, TIER_L0, TIER_L1, TIER_L2,
};
use nano_spool::storage::object_store::ColdTierConfig;
use nano_spool::storage::{SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope, SegmentMeta};
use serde_json::{json, Map, Value};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BASE_MS: i64 = 1_795_960_000_000;
const MS_PER_DAY: i64 = 86_400_000;
const CLASSES: [u32; 8] = [1007, 3002, 4001, 4002, 4003, 6003, 2004, 1001];

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(default)
}

fn say(msg: impl AsRef<str>) {
    println!("{}", msg.as_ref());
    let _ = std::io::stdout().flush();
}

static HWM_KIB: AtomicU64 = AtomicU64::new(0);

/// (RSS MiB, high-water MiB). Linux: /proc/self/status. macOS: `ps -o rss=` and the maximum of
/// all samples taken so far (so the high-water mark is a lower bound there; `/usr/bin/time -l`
/// in the run log has the true peak).
fn rss_hwm_mib() -> (f64, f64) {
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        let mut rss = 0.0;
        let mut hwm = 0.0;
        for line in s.lines() {
            let grab = |l: &str| -> f64 {
                l.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or(0.0)
                    / 1024.0
            };
            if line.starts_with("VmRSS:") {
                rss = grab(line);
            } else if line.starts_with("VmHWM:") {
                hwm = grab(line);
            }
        }
        return (rss, hwm);
    }
    let kib = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
        .unwrap_or(0);
    let hwm = HWM_KIB.fetch_max(kib, Ordering::Relaxed).max(kib);
    (kib as f64 / 1024.0, hwm as f64 / 1024.0)
}

fn fd_count() -> usize {
    fs::read_dir("/proc/self/fd")
        .or_else(|_| fs::read_dir("/dev/fd"))
        .map(|d| d.count())
        .unwrap_or(0)
}

fn thread_count() -> usize {
    fs::read_dir("/proc/self/task").map(|d| d.count()).unwrap_or(0)
}

fn dir_bytes(dir: &Path, suffix: &str) -> u64 {
    fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(suffix))
                .filter_map(|e| e.metadata().ok())
                .map(|m| m.len())
                .sum()
        })
        .unwrap_or(0)
}

fn spawn_watchdog(secs: u64, what: &'static str) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(secs));
        say(format!("R2A_WATCHDOG abort after {secs}s in {what}"));
        std::process::abort();
    });
}

/// Scratch root on the CT data disk (never tmpfs) so page cache and RSS are not mixed up.
fn scratch(name: &str) -> PathBuf {
    let root = std::env::var("R2A_SCRATCH").unwrap_or_else(|_| std::env::temp_dir().join("r2a-scratch").display().to_string());
    let p = PathBuf::from(root).join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create scratch");
    p
}

/// ~650 byte OCSF-shaped record. `ndv` controls group-by cardinality. `hetero_keys` adds
/// tenant-specific unmapped keys (`t<tenant>_k<j>`) so every tenant has a different schema.
fn make_record(
    ts: i64,
    class_uid: u32,
    seed: u64,
    tenant: usize,
    hetero_keys: usize,
    ndv: u64,
    stamp_tenant: bool,
) -> OcsfRecord {
    let mut unmapped = Map::new();
    for j in 0..hetero_keys {
        let v = if j % 3 == 0 {
            json!(seed % 1000 + j as u64)
        } else {
            json!(format!("v{}_{}", j, seed % 211))
        };
        unmapped.insert(format!("t{tenant}_k{j}"), v);
    }
    let mut metadata = Map::new();
    metadata.insert("version".into(), json!("1.10.0"));
    metadata.insert("log_source".into(), json!("r2a"));
    metadata.insert("product".into(), json!({"name": "r2a-gen", "vendor_name": "nano"}));
    if stamp_tenant {
        metadata.insert("_nano_tenant_id".into(), json!(format!("tenant-{tenant:03}")));
    }
    let u = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 16;
    let payload = json!({
        "class_uid": class_uid,
        "category_uid": class_uid / 1000,
        "activity_id": (seed % 4) + 1,
        "severity_id": (seed % 5) + 1,
        "status_id": seed % 3,
        "time": ts,
        "device": { "hostname": format!("host-{}", u % (ndv / 8).max(1)), "ip": format!("10.9.{}.{}", u % 250, (u / 250) % 250) },
        "user": { "name": format!("user_{}", u % ndv.max(1)), "uid": format!("S-1-5-21-{}", u % ndv.max(1)) },
        "src_endpoint": { "ip": format!("10.{}.{}.{}", (u >> 16) % 250, (u >> 8) % 250, u % 250), "port": 1024 + (u % 60000) },
        "dst_endpoint": { "ip": format!("172.16.{}.{}", seed % 250, (seed / 250) % 250), "port": 443 },
        "process": { "name": format!("proc{}.exe", seed % 400), "cmd_line": format!("C:\\Windows\\System32\\proc{}.exe --flag {} --id {}", seed % 400, seed % 17, seed) },
        "message": format!("r2 lane a synthetic row {seed} tenant {tenant} with some filler text to reach a realistic size"),
        "metadata": Value::Object(metadata),
        "unmapped": Value::Object(unmapped),
    });
    let wire_bytes = serde_json::to_vec(&payload).map(|v| v.len()).unwrap_or(0);
    OcsfRecord {
        id: mint_uuidv8(ts, class_uid, 1, seed),
        event_time_ms: ts,
        ingest_time_ms: ts + 5,
        class_uid,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "r2a".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn write_seg(
    dir: &Path,
    seg_id: &str,
    class_uid: u32,
    tenant: usize,
    base_ts: i64,
    rows: u64,
    seed0: u64,
    hetero_keys: usize,
    ndv: u64,
) -> SegmentMeta {
    let recs: Vec<OcsfRecord> = (0..rows)
        .map(|i| make_record(base_ts + i as i64, class_uid, seed0 + i, tenant, hetero_keys, ndv, false))
        .collect();
    let (meta, _) = write_segment_atomic_with_sidecar(
        dir.join(format!("{seg_id}.seg")),
        recs,
        WriterConfig {
            segment_id: seg_id.to_string(),
            tenant_id: format!("tenant-{tenant:03}"),
            ..WriterConfig::default()
        },
    )
    .expect("write segment");
    meta
}

fn tier_counts(entries: &[ManifestSegmentEntry]) -> (usize, usize, usize, u64) {
    let mut l0 = 0;
    let mut l1 = 0;
    let mut l2 = 0;
    let mut rows = 0u64;
    for e in entries {
        rows += e.row_count;
        if e.tier == TIER_L0 {
            l0 += 1;
        } else if e.tier == TIER_L1 {
            l1 += 1;
        } else if e.tier == TIER_L2 {
            l2 += 1;
        }
    }
    (l0, l1, l2, rows)
}

// ---------------------------------------------------------------------------------------------
// Q5: compaction throughput (single thread drives it; COMPACTOR_DECODE_POOL parallelizes decode).
// ---------------------------------------------------------------------------------------------
#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_a_compaction_throughput() {
    spawn_watchdog(1500, "r2_a_compaction_throughput");
    let total_rows = env_usize("R2A_COMPACT_ROWS", 500_000) as u64;
    let n_l0 = env_usize("R2A_COMPACT_L0_SEGS", 8) as u64;
    let hetero = env_usize("R2A_KEYS", 6);
    let dir = scratch("compact");
    let coord = ManifestCoordinator::open(&dir).unwrap();
    let per = total_rows / n_l0;

    // Phase 1: L0 -> L1 (n_l0 segments, one tenant/class/day bucket).
    let t = Instant::now();
    let mut wire = 0u64;
    for i in 0..n_l0 {
        let seg_id = format!("l0_c1007_{i:03}");
        let meta = write_seg(&dir, &seg_id, 1007, 0, BASE_MS + (i * per) as i64, per, i * per, hetero, 50_000);
        wire += meta.raw_wire_bytes;
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, format!("{seg_id}.seg"), TIER_L0), None)
            .unwrap();
    }
    let write_s = t.elapsed().as_secs_f64();
    let seg_bytes_in = dir_bytes(&dir, ".seg");
    let (rss0, _) = rss_hwm_mib();
    say(format!(
        "R2A_COMPACT phase=write_l0 rows={total_rows} segs={n_l0} write_s={write_s:.2} write_rows_per_s={:.0} wire_bytes={wire} seg_bytes={seg_bytes_in} bytes_per_row_wire={:.0} rss_mib={rss0:.0}",
        total_rows as f64 / write_s,
        wire as f64 / total_rows as f64
    ));
    let opts = CompactionOptions {
        gc_grace_secs: 0,
        sparse_promote_age_secs: Some(0),
        ..CompactionOptions::default()
    };
    let t = Instant::now();
    let rep = compact_l0_segments_with_options(&coord, n_l0 as usize, &opts).unwrap();
    let s = t.elapsed().as_secs_f64();
    let (rss1, hwm1) = rss_hwm_mib();
    say(format!(
        "R2A_COMPACT phase=l0_to_l1 input_rows={} output_rows={} groups={} l0_removed={} l1_written={} elapsed_s={s:.2} rows_per_s={:.0} wire_mib_per_s={:.1} rss_before_mib={rss0:.0} rss_after_mib={rss1:.0} hwm_mib={hwm1:.0} hwm_minus_before_mib={:.0}",
        rep.input_rows,
        rep.output_rows,
        rep.groups_compacted,
        rep.l0_segments_removed,
        rep.l1_segments_written,
        rep.input_rows as f64 / s,
        wire as f64 / 1048576.0 / s,
        hwm1 - rss0
    ));

    // Phase 2: tiny-segment L0 -> L1 (what 10k EPS / 400 buckets / 2 s flush really produces:
    // 8 segments of ~50 rows). Measures the fixed per-merge overhead (open, footer, fsync, commit).
    let tiny_groups = env_usize("R2A_TINY_GROUPS", 200);
    let tiny_rows = env_usize("R2A_TINY_ROWS", 50) as u64;
    for g in 0..tiny_groups {
        for i in 0..8u64 {
            let seg_id = format!("tiny_g{g:04}_{i}");
            // distinct tenant per group => distinct compaction bucket
            let meta = write_seg(
                &dir,
                &seg_id,
                3002,
                1 + g,
                BASE_MS + (i * tiny_rows) as i64,
                tiny_rows,
                (g as u64) * 10_000 + i * tiny_rows,
                hetero,
                500,
            );
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, format!("{seg_id}.seg"), TIER_L0), None)
                .unwrap();
        }
    }
    let t = Instant::now();
    let rep = compact_l0_segments_with_options(&coord, 8, &opts).unwrap();
    let s = t.elapsed().as_secs_f64();
    say(format!(
        "R2A_COMPACT phase=tiny_l0_to_l1 groups={} input_rows={} l0_removed={} l1_written={} elapsed_s={s:.3} ms_per_group={:.2} groups_per_s={:.0} rows_per_s={:.0}",
        rep.groups_compacted,
        rep.input_rows,
        rep.l0_segments_removed,
        rep.l1_segments_written,
        s * 1e3 / rep.groups_compacted.max(1) as f64,
        rep.groups_compacted as f64 / s,
        rep.input_rows as f64 / s
    ));

    // Phase 3: L1 -> L2 with 4 large L1 inputs (fresh class so phase 1 output is not mixed in).
    let per_l1 = total_rows / 4;
    let t = Instant::now();
    for i in 0..4u64 {
        let seg_id = format!("l1_c4001_{i:03}");
        let meta = write_seg(&dir, &seg_id, 4001, 0, BASE_MS + (i * per_l1) as i64, per_l1, 7_000_000 + i * per_l1, hetero, 50_000);
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, format!("{seg_id}.seg"), TIER_L1), None)
            .unwrap();
    }
    let write_s = t.elapsed().as_secs_f64();
    let (rss2, _) = rss_hwm_mib();
    let target = env_usize("R2A_L2_TARGET_ROWS", 500_000);
    let t = Instant::now();
    let rep = compact_l1_segments_with_options(&coord, 4, target, &opts).unwrap();
    let s = t.elapsed().as_secs_f64();
    let (rss3, hwm3) = rss_hwm_mib();
    say(format!(
        "R2A_COMPACT phase=l1_to_l2 write_l1_s={write_s:.2} input_rows={} output_rows={} groups={} l1_removed={} l2_written={} l2_removed={} elapsed_s={s:.2} rows_per_s={:.0} rss_before_mib={rss2:.0} rss_after_mib={rss3:.0} hwm_mib={hwm3:.0}",
        rep.input_rows,
        rep.output_rows,
        rep.groups_compacted,
        rep.l1_segments_removed,
        rep.l2_segments_written,
        rep.l2_segments_removed,
        rep.input_rows as f64 / s.max(1e-9)
    ));
    let snap = coord.snapshot();
    let (l0, l1, l2, rows) = tier_counts(&snap.segments);
    say(format!("R2A_COMPACT final l0={l0} l1={l1} l2={l2} rows={rows} seg_bytes={}", dir_bytes(&dir, ".seg")));
    drop(coord);
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// Q3: heterogeneous schemas x many small segments: union-schema cost + reader-cache thrash.
// ---------------------------------------------------------------------------------------------
fn default_hetero_queries() -> Vec<String> {
    vec![
        "class_uid=1007 | stats count".into(),
        "class_uid=1007 | stats count by user.name".into(),
        "class_uid=1007 | stats count by unmapped.t0_k1".into(),
        "class_uid=1007 | stats count by unmapped.t0_k1, unmapped.t7_k1, unmapped.t33_k2".into(),
        "class_uid=1007 | stats dc(src_endpoint.ip) by device.hostname".into(),
        "class_uid=1007 | head 50".into(),
        "class_uid=1007 unmapped.t3_k1=\"v1_7\" | head 50".into(),
        "filler | head 50".into(),
        "class_uid=1007 | eventstats count as c by user.name | head 50".into(),
        "class_uid=1007 | sort -time | head 50".into(),
    ]
}

fn run_query(
    engine: &QueryEngine,
    label: &str,
    q: &str,
    segs: &[Arc<SegmentReader>],
    forced: bool,
) {
    let t = Instant::now();
    let res = if forced {
        engine.execute_npl_forced_gear2(q, segs, &RbacScope::default())
    } else {
        engine.execute_npl(q, segs, &RbacScope::default())
    };
    let ms = t.elapsed().as_secs_f64() * 1e3;
    let (rss, hwm) = rss_hwm_mib();
    match res {
        Ok((r, st)) => {
            let arrow_cols = r.arrow_batches.first().map(|b| b.num_columns()).unwrap_or(0);
            let row_keys = r.rows.first().map(|m| m.len()).unwrap_or(0);
            say(format!(
                "R2A_Q {label} forced_gear2={forced} segs={} ms={ms:.1} us_per_seg={:.0} gear={} out_rows={} out_cols={} first_row_keys={row_keys} arrow_cols={arrow_cols} rows_scanned={} segs_considered={} segs_pruned={} stripes_scanned={} sql_len={} truncated={} rss_mib={rss:.0} hwm_mib={hwm:.0} q={q:?}",
                segs.len(),
                ms * 1e3 / segs.len().max(1) as f64,
                r.executed_gear,
                r.rows.len(),
                r.columns.len(),
                r.rows_scanned,
                st.segments_considered,
                st.segments_pruned_metadata,
                st.stripes_scanned,
                r.generated_sql.as_ref().map(|s| s.len()).unwrap_or(0),
                r.truncated,
            ));
        }
        Err(e) => {
            let msg = format!("{e:#}");
            say(format!(
                "R2A_Q {label} forced_gear2={forced} segs={} ms={ms:.1} ERROR={:?} q={q:?}",
                segs.len(),
                &msg[..msg.len().min(400)]
            ));
        }
    }
}

#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_a_hetero_schema() {
    spawn_watchdog(1500, "r2_a_hetero_schema");
    let tenants = env_usize("R2A_TENANTS", 50);
    let segs_per_tenant = env_usize("R2A_SEGS_PER_TENANT", 40);
    let rows_per_seg = env_usize("R2A_ROWS_PER_SEG", 200) as u64;
    let keys = env_usize("R2A_KEYS", 20);
    let cache_cap = env_usize("R2A_CACHE_CAP", 256);
    let fd_cap = env_usize("R2A_FD_CAP", 64);
    let dir = scratch("hetero");
    let coord = ManifestCoordinator::open(&dir).unwrap();

    let t = Instant::now();
    let mut n = 0usize;
    for s in 0..segs_per_tenant {
        for tn in 0..tenants {
            let seg_id = format!("h_t{tn:03}_s{s:03}");
            let meta = write_seg(
                &dir,
                &seg_id,
                1007,
                tn,
                BASE_MS + (s as i64) * 3_600_000 + tn as i64,
                rows_per_seg,
                (n as u64) * rows_per_seg,
                keys,
                2_000,
            );
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, format!("{seg_id}.seg"), TIER_L1), None)
                .unwrap();
            n += 1;
        }
    }
    coord.checkpoint().unwrap();
    say(format!(
        "R2A_HETERO built tenants={tenants} segs={n} rows_per_seg={rows_per_seg} keys_per_tenant={keys} distinct_unmapped_keys={} build_s={:.1} seg_bytes={} manifest_bytes={}",
        tenants * keys,
        t.elapsed().as_secs_f64(),
        dir_bytes(&dir, ".seg"),
        fs::metadata(dir.join(MANIFEST_FILE_NAME)).map(|m| m.len()).unwrap_or(0)
    ));
    drop(coord);

    // (a) What production single-VM search sees: snapshot.segments (bounded by cache cap).
    let (rss_a, _) = rss_hwm_mib();
    let fd_a = fd_count();
    let t = Instant::now();
    let store = LiveOcsfStore::open_with_cache_caps(&dir, ColdTierConfig::disabled(), fd_cap, cache_cap).unwrap();
    let open_ms = t.elapsed().as_secs_f64() * 1e3;
    let snap = store.snapshot();
    let (rss_b, _) = rss_hwm_mib();
    say(format!(
        "R2A_HETERO store_open_ms={open_ms:.1} segment_count={} snapshot.segments={} snapshot.total_rows={} cache_cap={cache_cap} fd_cap={fd_cap} cached_readers={} open_fds_pool={} proc_fds={} (before {fd_a}) rss_delta_mib={:.1} rss_per_cached_reader_kib={:.1}",
        store.segment_count(),
        snap.segments.len(),
        snap.total_rows,
        store.cached_segment_reader_count(),
        store.open_reader_count(),
        fd_count(),
        rss_b - rss_a,
        (rss_b - rss_a) * 1024.0 / store.cached_segment_reader_count().max(1) as f64
    ));

    // (b) Thrash: touch every segment 3 times through the bounded lazy path.
    for pass in 1..=3 {
        let h0 = store.cached_segment_reader_hits();
        let m0 = store.cached_segment_reader_misses();
        let e0 = store.cached_segment_reader_evictions();
        let fe0 = store.reader_cache_evictions();
        let t = Instant::now();
        let visited = store
            .for_each_matching_reader((None, None), None, &RbacScope::default(), |_e, r| {
                std::hint::black_box(r.meta().row_count);
                Ok(())
            })
            .unwrap();
        let ms = t.elapsed().as_secs_f64() * 1e3;
        say(format!(
            "R2A_THRASH pass={pass} visited={visited} ms={ms:.1} us_per_seg={:.0} hits={} misses={} reader_evictions={} fd_evictions={} cached_readers={} pool_fds={} proc_fds={}",
            ms * 1e3 / visited.max(1) as f64,
            store.cached_segment_reader_hits() - h0,
            store.cached_segment_reader_misses() - m0,
            store.cached_segment_reader_evictions() - e0,
            store.reader_cache_evictions() - fe0,
            store.cached_segment_reader_count(),
            store.open_reader_count(),
            fd_count()
        ));
    }

    // (c) Hold ALL readers at once (what a query over every segment must do) and run queries.
    let (rss_c, _) = rss_hwm_mib();
    let entries = store.manifest_segments();
    let t = Instant::now();
    let mut all: Vec<Arc<SegmentReader>> = Vec::with_capacity(entries.len());
    for e in entries.iter() {
        all.push(store.get_or_open_reader(&e.file_name).unwrap());
    }
    let hold_ms = t.elapsed().as_secs_f64() * 1e3;
    let (rss_d, _) = rss_hwm_mib();
    say(format!(
        "R2A_HETERO hold_all_readers n={} ms={hold_ms:.1} rss_delta_mib={:.1} kib_per_reader={:.1} cached_readers={} (cap {cache_cap}) pool_fds={} proc_fds={}",
        all.len(),
        rss_d - rss_c,
        (rss_d - rss_c) * 1024.0 / all.len().max(1) as f64,
        store.cached_segment_reader_count(),
        store.open_reader_count(),
        fd_count()
    ));

    let queries: Vec<String> = match std::env::var("R2A_QUERIES") {
        Ok(s) if !s.trim().is_empty() => s.split(";;").map(|q| q.trim().to_string()).collect(),
        _ => default_hetero_queries(),
    };
    let engine = QueryEngine::new(DuckDbConfig::default());
    // One tenant's segments only (homogeneous schema baseline), then growing heterogeneous sets.
    let one_tenant: Vec<Arc<SegmentReader>> = all
        .iter()
        .filter(|r| r.meta().tenant_id == "tenant-000")
        .cloned()
        .collect();
    for q in &queries {
        run_query(&engine, "one_tenant", q, &one_tenant, false);
        run_query(&engine, "one_tenant", q, &one_tenant, true);
    }
    let mut sizes = vec![all.len() / 8, all.len() / 2, all.len()];
    sizes.dedup();
    for sz in sizes {
        if sz == 0 {
            continue;
        }
        for q in &queries {
            run_query(&engine, "hetero", q, &all[..sz], false);
            run_query(&engine, "hetero", q, &all[..sz], true);
        }
    }
    // What production single-VM search actually passes (bounded warm set only).
    for q in queries.iter().take(2) {
        run_query(&engine, "snapshot_segments_only", q, &snap.open_segments().unwrap(), false);
    }
    drop(all);
    drop(store);
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// Q1/Q4/Q5: one process doing ingest at R2A_EPS over tenants x classes buckets, default flush and
// compaction, plus R2A_QUERY_THREADS concurrent heavy Gear-2 queries. Run under a 4G cgroup cap.
// ---------------------------------------------------------------------------------------------
fn default_heavy_queries() -> Vec<String> {
    vec![
        "* | stats count, dc(src_endpoint.ip) by user.name".into(),
        "* | stats count by src_endpoint.ip, user.name".into(),
        "* | eventstats count as c by user.name | sort -c | head 100".into(),
        "* | stats count, dc(user.name), dc(process.cmd_line) by device.hostname".into(),
        "* | sort -src_endpoint.port | head 1000".into(),
    ]
}

#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_a_mem_pressure() {
    let duration_s = env_usize("R2A_DURATION_S", 120) as u64;
    spawn_watchdog(duration_s + 900, "r2_a_mem_pressure");
    let base_rows = env_usize("R2A_ROWS", 2_000_000) as u64;
    let seg_rows = env_usize("R2A_SEG_ROWS", 125_000) as u64;
    let base_tenants = env_usize("R2A_BASE_TENANTS", 4);
    let ndv = env_usize("R2A_NDV", 300_000) as u64;
    let q_threads = env_usize("R2A_QUERY_THREADS", 10);
    let eps = env_usize("R2A_EPS", 10_000);
    let ing_tenants = env_usize("R2A_INGEST_TENANTS", 50);
    let ing_classes = env_usize("R2A_INGEST_CLASSES", 8).min(CLASSES.len());
    let forced = env_usize("R2A_FORCED_GEAR2", 1) == 1;
    let spill = env_usize("R2A_SPILL", 0) == 1;
    // R2A_MEM_DIR + R2A_PHASE=build|run lets the base data be generated in a SEPARATE process so
    // the generator's heap is not part of the measured engine RSS.
    let fixed_dir = std::env::var("R2A_MEM_DIR").ok().map(PathBuf::from);
    let phase = std::env::var("R2A_PHASE").unwrap_or_default();
    let dir = match &fixed_dir {
        Some(d) => {
            if phase != "run" {
                let _ = fs::remove_dir_all(d);
            }
            fs::create_dir_all(d).unwrap();
            d.clone()
        }
        None => scratch("mem"),
    };
    // Base tier: "l2" (default) leaves the base data alone; "l1" makes the compactor merge it
    // (4 x seg_rows per tenant) while queries and ingest run.
    let base_tier: &str = if std::env::var("R2A_BASE_TIER").as_deref() == Ok("l1") { TIER_L1 } else { TIER_L2 };

    // 1. Base data set: base_rows rows in L1 segments of seg_rows (so L1->L2 compaction has work).
    let t = Instant::now();
    if phase != "run" {
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let n_segs = base_rows / seg_rows.max(1);
        for i in 0..n_segs {
            let tenant = (i as usize) % base_tenants.max(1);
            let seg_id = format!("base_t{tenant:03}_{i:04}");
            say(format!("R2A_MEM writing base segment {seg_id} rows={seg_rows}"));
            let meta = write_seg(&dir, &seg_id, 4001, tenant, BASE_MS + (i * seg_rows) as i64 % MS_PER_DAY, seg_rows, i * seg_rows, 6, ndv);
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, format!("{seg_id}.seg"), base_tier), None)
                .unwrap();
        }
        coord.checkpoint().unwrap();
    }
    let (rss, hwm) = rss_hwm_mib();
    say(format!(
        "R2A_MEM base built rows={base_rows} seg_rows={seg_rows} build_s={:.1} seg_bytes={} rss_mib={rss:.0} hwm_mib={hwm:.0} (hwm so far is the generator, not the engine)",
        t.elapsed().as_secs_f64(),
        dir_bytes(&dir, ".seg")
    ));
    if phase == "build" {
        return;
    }

    // 2. Live ingest pipeline with DEFAULT flush (2 s / 65,536 rows) and DEFAULT compaction.
    let mut cfg = LiveIngestConfig::new(&dir);
    cfg.disk_pressure.high_water_pct = 0;
    cfg.disk_pressure.emergency_pause_pct = 0;
    if let Ok(v) = std::env::var("R2A_FLUSH_SECS") {
        cfg.flush_secs = v.parse().unwrap_or(cfg.flush_secs);
    }
    let flush_secs = cfg.flush_secs;
    let (sink, handle) = LiveIngestPipeline::start_fallible(cfg, None, EnrichmentGrant::disabled()).unwrap();
    let store = Arc::new(LiveOcsfStore::open(&dir).unwrap());
    let (rss_start, _) = rss_hwm_mib();
    say(format!(
        "R2A_MEM start segs={} snapshot.segments={} rss_mib={rss_start:.0} q_threads={q_threads} eps={eps} ingest_buckets={} flush_secs={flush_secs} forced_gear2={forced} spill={spill} duration_s={duration_s}",
        store.segment_count(),
        store.snapshot().segments.len(),
        ing_tenants * ing_classes
    ));

    let stop = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + Duration::from_secs(duration_s);
    let ingested = Arc::new(AtomicU64::new(0));
    let ingest_errs = Arc::new(AtomicU64::new(0));
    let first_ingest_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    // Sampler: prints RSS + segment tiers + refresh cost every 2 s so an OOM kill leaves a trail.
    let sampler = {
        let stop = Arc::clone(&stop);
        let store = Arc::clone(&store);
        let ingested = Arc::clone(&ingested);
        let ingest_errs = Arc::clone(&ingest_errs);
        let dir = dir.clone();
        std::thread::spawn(move || {
            let t0 = Instant::now();
            while !stop.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_secs(2));
                let t = Instant::now();
                let changed = store.refresh_if_changed().unwrap_or(false);
                let refresh_ms = t.elapsed().as_secs_f64() * 1e3;
                let entries = store.manifest_segments();
                let (l0, l1, l2, rows) = tier_counts(&entries);
                let (rss, hwm) = rss_hwm_mib();
                say(format!(
                    "R2A_SAMPLE t={:.0}s rss_mib={rss:.0} hwm_mib={hwm:.0} fds={} threads={} segs={} l0={l0} l1={l1} l2={l2} manifest_rows={rows} snapshot_segments={} refresh_ms={refresh_ms:.1} changed={changed} ingested={} ingest_errs={} manifest_bytes={} deltas_bytes={} wal_bytes={}",
                    t0.elapsed().as_secs_f64(),
                    fd_count(),
                    thread_count(),
                    entries.len(),
                    store.snapshot().segments.len(),
                    ingested.load(Ordering::Relaxed),
                    ingest_errs.load(Ordering::Relaxed),
                    fs::metadata(dir.join(MANIFEST_FILE_NAME)).map(|m| m.len()).unwrap_or(0),
                    fs::metadata(dir.join(MANIFEST_DELTAS_FILE_NAME)).map(|m| m.len()).unwrap_or(0),
                    dir_bytes(&dir.join("wal"), ""),
                ));
            }
        })
    };

    // Ingest: eps/10 records every 100 ms, spread over tenants x classes, "now"-ish event times.
    let ingester = if eps > 0 {
        let stop = Arc::clone(&stop);
        let ingested = Arc::clone(&ingested);
        let ingest_errs = Arc::clone(&ingest_errs);
        let first_err = Arc::clone(&first_ingest_err);
        Some(std::thread::spawn(move || {
            let per_tick = (eps / 10).max(1);
            let mut seed: u64 = 900_000_000;
            let t0 = Instant::now();
            let mut tick: u64 = 0;
            let mut max_sink_ms = 0.0f64;
            while !stop.load(Ordering::Acquire) {
                let ts = BASE_MS + 2 * MS_PER_DAY + t0.elapsed().as_millis() as i64;
                let batch: Vec<OcsfRecord> = (0..per_tick)
                    .map(|i| {
                        seed += 1;
                        let slot = (seed as usize) % (ing_tenants * ing_classes).max(1);
                        make_record(ts + i as i64 % 50, CLASSES[slot % ing_classes], seed, slot / ing_classes, 4, 5_000, true)
                    })
                    .collect();
                let t = Instant::now();
                match sink(batch) {
                    Ok(()) => {
                        ingested.fetch_add(per_tick as u64, Ordering::Relaxed);
                    }
                    Err(e) => {
                        ingest_errs.fetch_add(1, Ordering::Relaxed);
                        let mut g = first_err.lock().unwrap();
                        if g.is_none() {
                            *g = Some(format!("t={:.1}s {e}", t0.elapsed().as_secs_f64()));
                        }
                    }
                }
                max_sink_ms = max_sink_ms.max(t.elapsed().as_secs_f64() * 1e3);
                tick += 1;
                let next = t0 + Duration::from_millis(tick * 100);
                let now = Instant::now();
                if next > now {
                    std::thread::sleep(next - now);
                }
            }
            (tick, max_sink_ms, t0.elapsed().as_secs_f64())
        }))
    } else {
        None
    };

    // Query threads.
    let queries: Vec<String> = match std::env::var("R2A_MEM_QUERIES") {
        Ok(s) if !s.trim().is_empty() => s.split(";;").map(|q| q.trim().to_string()).collect(),
        _ => default_heavy_queries(),
    };
    let mut dcfg = DuckDbConfig::default();
    if let Ok(m) = std::env::var("R2A_DUCK_MEM") {
        dcfg.memory_limit = m;
    }
    if spill {
        let sp = dir.join("duck_spill");
        fs::create_dir_all(&sp).unwrap();
        dcfg.temp_directory = Some(sp);
    }
    say(format!("R2A_MEM duckdb_config={dcfg:?}"));
    let engine = Arc::new(QueryEngine::new(dcfg));
    let results: Arc<Mutex<Vec<(usize, String, f64, Result<(usize, usize, String), String>)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let mut qhandles = Vec::new();
    for tid in 0..q_threads {
        let engine = Arc::clone(&engine);
        let store = Arc::clone(&store);
        let queries = queries.clone();
        let results = Arc::clone(&results);
        qhandles.push(std::thread::spawn(move || {
            let mut k = tid;
            while Instant::now() < deadline {
                let q = &queries[k % queries.len()];
                k += 1;
                let snap = store.snapshot();
                say(format!("R2A_QSTART thread={tid} segs={} q={q:?}", snap.segments.len()));
                let t = Instant::now();
                let segs = snap.open_segments().unwrap();
                let res = if forced {
                    engine.execute_npl_forced_gear2(q, &segs, &RbacScope::default())
                } else {
                    engine.execute_npl(q, &segs, &RbacScope::default())
                };
                let ms = t.elapsed().as_secs_f64() * 1e3;
                let out = match res {
                    Ok((r, _)) => Ok((r.rows.len(), r.rows_scanned, r.executed_gear.clone())),
                    Err(e) => {
                        let m = format!("{e:#}");
                        Err(m[..m.len().min(300)].to_string())
                    }
                };
                let (rss, hwm) = rss_hwm_mib();
                say(format!("R2A_QDONE thread={tid} ms={ms:.0} rss_mib={rss:.0} hwm_mib={hwm:.0} result={out:?} q={q:?}"));
                results.lock().unwrap().push((tid, q.clone(), ms, out));
            }
        }));
    }
    for h in qhandles {
        let _ = h.join();
    }
    let now = Instant::now();
    if deadline > now {
        std::thread::sleep(deadline - now);
    }
    stop.store(true, Ordering::Release);
    let ing = ingester.map(|h| h.join().unwrap());
    let _ = sampler.join();

    let (rss_end, hwm_end) = rss_hwm_mib();
    let res = results.lock().unwrap();
    let ok = res.iter().filter(|r| r.3.is_ok()).count();
    let err = res.len() - ok;
    let mut ok_ms: Vec<f64> = res.iter().filter(|r| r.3.is_ok()).map(|r| r.2).collect();
    ok_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mut err_kinds: std::collections::BTreeMap<String, usize> = Default::default();
    for r in res.iter() {
        if let Err(e) = &r.3 {
            *err_kinds.entry(e[..e.len().min(90)].to_string()).or_default() += 1;
        }
    }
    say(format!(
        "R2A_MEM queries total={} ok={ok} err={err} ok_p50_ms={:.0} ok_max_ms={:.0} err_kinds={err_kinds:?}",
        res.len(),
        ok_ms.get(ok_ms.len() / 2).copied().unwrap_or(0.0),
        ok_ms.last().copied().unwrap_or(0.0)
    ));
    drop(res);
    let entries = store.manifest_segments();
    let (l0, l1, l2, rows) = tier_counts(&entries);
    say(format!(
        "R2A_MEM end rss_mib={rss_end:.0} hwm_mib={hwm_end:.0} segs={} l0={l0} l1={l1} l2={l2} manifest_rows={rows} ingested={} ingest_errs={} first_ingest_err={:?} ingest_ticks_maxsinkms_secs={ing:?} backpressured={} flush_errors={} healthy={}",
        entries.len(),
        ingested.load(Ordering::Relaxed),
        ingest_errs.load(Ordering::Relaxed),
        first_ingest_err.lock().unwrap().clone(),
        handle.is_ingest_backpressured(),
        handle.flush_error_count(),
        handle.is_healthy()
    ));
    drop(store);
    let t = Instant::now();
    match handle.shutdown() {
        Ok(s) => say(format!(
            "R2A_MEM shutdown_s={:.1} live_segments={} drain_segments={} live_rows={} total_rows={} peak_buffered_rows={} compaction_runs={} l0_compacted={} l1_written={} l2_compaction_runs={} l1_compacted={} l2_written={} compaction_skips_headroom={} wal_batches_fsynced={}",
            t.elapsed().as_secs_f64(),
            s.live_segments,
            s.drain_segments,
            s.live_rows,
            s.total_rows,
            s.peak_buffered_rows,
            s.compaction_runs,
            s.l0_compacted,
            s.l1_written,
            s.l2_compaction_runs,
            s.l1_compacted,
            s.l2_written,
            s.compaction_skips_headroom,
            s.wal_batches_fsynced
        )),
        Err(e) => say(format!("R2A_MEM shutdown ERROR {e:#}")),
    }
    let (_, hwm_final) = rss_hwm_mib();
    say(format!("R2A_MEM final hwm_mib={hwm_final:.0}"));
    if fixed_dir.is_none() {
        let _ = fs::remove_dir_all(&dir);
    }
}
