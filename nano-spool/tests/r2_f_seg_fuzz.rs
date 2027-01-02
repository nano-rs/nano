// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 review, lane F (2b): bounded, seeded fuzzing of the OCSF-Seg reader, the packfile
//! reader and the prevalence snapshot loader. Run ONLY on CT 261:
//!   /root/bin/r2test r2_f_seg_fuzz 2G 25m -- --test-threads=1
//! Env: R2_SEED (default 0xF00D), R2_ITERS (multiplier, default 1).
#![allow(dead_code)]

#[path = "r2_f_harness.rs"]
mod harness;

use harness::{Findings, Outcome, Rng, Runner, Target};
use nano_spool::ingest::enrich::PrevalenceBuilder;
use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::{
    decode_prevalence_snapshot_bytes, encode_prevalence_snapshot_bytes,
    write_segment_atomic_with_sidecar,
};
use nano_spool::storage::packfile::{PackfileBuilder, PackfilePruneQuery, PackfileReader};
use nano_spool::storage::reader::MemoryByteReader;
use nano_spool::storage::{SegmentReader, WriterConfig, SEGMENT_FORMAT_VERSION};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use xxhash_rust::xxh3::xxh3_64;

const TRAILER: usize = 52; // footer_offset u64 | footer_len u32 | sha256 [32] | magic [8]

fn seed() -> u64 {
    std::env::var("R2_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0xF00D)
}
fn iters(base: usize) -> usize {
    base * std::env::var("R2_ITERS").ok().and_then(|s| s.parse::<usize>().ok()).unwrap_or(1)
}

fn records(n: u64) -> Vec<OcsfRecord> {
    let base = 1_795_900_000_000i64;
    (0..n)
        .map(|i| {
            let t = base + (i as i64) * 60_000;
            let payload = json!({
                "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": t,
                "bytes": (i as i64) * 37 + 1,
                "device": { "hostname": format!("host-{}", i % 4) },
                "user": { "name": format!("user_{}", i % 5) },
                "process": { "name": "chaos_worker", "cmd_line": format!("chaos_worker --seed={i}") },
                "src_endpoint": { "ip": format!("10.99.0.{i}") },
                "message": format!("row {i} token{} {}", i % 7, "a".repeat((i % 4) as usize * 9)),
                "observables": [ { "name": "a", "value": "b" }, { "name": "c", "value": format!("{i}") } ],
                "unmapped": { "chaos_seed": i },
                "metadata": { "version": "1.10.0", "log_source": "r2_f" }
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(t, 1007, 1, i),
                event_time_ms: t,
                ingest_time_ms: t + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "r2_f".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        })
        .collect()
}

struct Seg {
    bytes: Vec<u8>,
    ids: Vec<[u8; 16]>,
    footer_offset: usize,
    footer_len: usize,
    footer_json: Value,
    regions: Vec<(usize, usize, String)>, // start, end, name (smallest containing wins)
}

fn build_seg() -> (Seg, nano_spool::types::SegmentPrevalenceSidecar) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("r2f.seg");
    let recs = records(64);
    let ids = recs.iter().map(|r| r.id).collect();
    let (_meta, sidecar) = write_segment_atomic_with_sidecar(
        &path,
        recs,
        WriterConfig {
            segment_id: "r2f_seg".into(),
            stripe_rows: 16,
            mini_block_rows: 4,
            ..WriterConfig::default()
        },
    )
    .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let n = bytes.len();
    let tr = &bytes[n - TRAILER..];
    let footer_offset = u64::from_le_bytes(tr[0..8].try_into().unwrap()) as usize;
    let footer_len = u32::from_le_bytes(tr[8..12].try_into().unwrap()) as usize;
    let rd = SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes.clone()))).unwrap();
    let footer_json = serde_json::to_value(rd.footer()).unwrap();
    let mut regions = vec![
        (0, 12, "preamble".to_string()),
        (12, footer_offset, "data-unmapped".to_string()),
        (
            footer_offset,
            footer_offset + footer_len,
            if rd.footer().format_version == SEGMENT_FORMAT_VERSION {
                "footer(zstd json)".to_string()
            } else {
                "footer(seg3)".to_string()
            },
        ),
        (n - 52, n - 44, "trailer.footer_offset".to_string()),
        (n - 44, n - 40, "trailer.footer_len".to_string()),
        (n - 40, n - 8, "trailer.sha256".to_string()),
        (n - 8, n, "trailer.magic".to_string()),
    ];
    collect_regions(&footer_json, "", &mut regions);
    (Seg { bytes, ids, footer_offset, footer_len, footer_json, regions }, sidecar)
}

fn collect_regions(v: &Value, path: &str, out: &mut Vec<(usize, usize, String)>) {
    match v {
        Value::Object(m) => {
            let pairs = [
                ("offset", "len", "chunk"),
                ("data_offset", "data_len", "stripe.data"),
                ("compact_offset", "compact_len", "stripe.compact"),
                ("file_offset", "compressed_len", "raw_ocsf_chunk"),
                ("filter_offset", "filter_len", "stripe.filter"),
                ("seg_raw_filter_offset", "seg_raw_filter_len", "seg_raw_filter"),
                ("zstd_dict_offset", "zstd_dict_len", "stripe.zstd_dict"),
            ];
            for (ok, lk, name) in pairs {
                if let (Some(o), Some(l)) = (m.get(ok).and_then(|x| x.as_u64()), m.get(lk).and_then(|x| x.as_u64())) {
                    if l > 0 {
                        let mut nm = name.to_string();
                        if name == "chunk" {
                            let kind = if path.contains("mini") {
                                "mini-chunk"
                            } else if path.contains("arrays") {
                                "array-chunk"
                            } else if path.contains("columns") {
                                "col-chunk"
                            } else {
                                "chunk"
                            };
                            let has = m.get("xxh3_64").map(|x| !x.is_null()).unwrap_or(false);
                            nm = format!("{kind}{}", if has { "(+xxh3)" } else { "(no xxh3)" });
                        }
                        out.push((o as usize, (o + l) as usize, nm));
                    }
                }
            }
            for (k, c) in m {
                collect_regions(c, &format!("{path}/{k}"), out);
            }
        }
        Value::Array(a) => {
            for c in a {
                collect_regions(c, path, out);
            }
        }
        _ => {}
    }
}

fn region_of(seg: &Seg, off: usize) -> String {
    seg.regions
        .iter()
        .filter(|(s, e, _)| off >= *s && off < *e)
        .min_by_key(|(s, e, _)| e - s)
        .map(|(_, _, n)| n.clone())
        .unwrap_or_else(|| "unmapped".into())
}

const QUERIES: &[&str] = &[
    "*",
    "* | table raw_data",
    "* | stats count, sum(bytes), dc(user.name) by device.hostname",
    r#"message CONTAINS "row" | stats count"#,
    r#"token3 | stats count"#,
    r#"user.name="user_3" | stats count, sum(bytes)"#,
    r#"process.cmd_line=/seed=1\d/ | table process.cmd_line, bytes"#,
    r#"elem(observables, name="c" AND value="7") | stats count"#,
    "time>=1795901800000 | stats count, min(time), max(time)",
    r#"src_endpoint.ip="10.99.0.33" | table user.name, message"#,
];

/// One digest (or error) per operation. `None` = the operation returned an error (detected).
fn eval_ops(bytes: &[u8], ids: &[[u8; 16]], engine: &QueryEngine) -> Option<Vec<Option<u64>>> {
    let rd = match SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes.to_vec()))) {
        Ok(r) => Arc::new(r),
        Err(_) => return None,
    };
    let mut ops = Vec::new();
    // op 0: whole-file sha256 (never called on the production read path, R1 A1.5)
    ops.push(rd.verify_checksum().ok().map(|_| 1));
    let segs = vec![Arc::clone(&rd)];
    for q in QUERIES {
        ops.push(match engine.execute_npl(q, &segs, &RbacScope::default()) {
            Ok((qr, _)) => {
                let mut rows: Vec<String> = qr.rows.iter().map(|r| serde_json::to_string(r).unwrap_or_default()).collect();
                rows.sort();
                Some(xxh3_64(rows.join("\n").as_bytes()))
            }
            Err(_) => None,
        });
    }
    for id in [ids[0], ids[21], ids[42], ids[63]] {
        ops.push(match rd.fetch_raw_event_by_id(&id) {
            Ok(v) => Some(xxh3_64(serde_json::to_string(&v).unwrap_or_default().as_bytes())),
            Err(_) => None,
        });
    }
    Some(ops)
}

/// Output: "OPEN_ERR" or one char per op: S same as pristine, E error (detected), D DIFFERENT
/// result with no error (silent wrong read). First char is the sha256 op.
fn seg_target(seg: Arc<Seg>) -> Target {
    let engine = QueryEngine::new(DuckDbConfig { memory_limit: "256MB".into(), threads: 1, ..DuckDbConfig::default() });
    let base = eval_ops(&seg.bytes, &seg.ids, &engine).expect("pristine segment opens");
    assert!(base.iter().all(|o| o.is_some()), "pristine segment: every op must succeed: {base:?}");
    Arc::new(move |input: &[u8]| match eval_ops(input, &seg.ids, &engine) {
        None => "OPEN_ERR".to_string(),
        Some(ops) => ops
            .iter()
            .zip(base.iter())
            .map(|(o, b)| match o {
                None => 'E',
                Some(x) if Some(*x) == *b => 'S',
                Some(_) => 'D',
            })
            .collect(),
    })
}

#[derive(Default, Clone)]
struct Tally {
    n: usize,
    open_err: usize,
    detected: usize, // no silent diff, at least one read op errored
    silent_wrong: usize,
    benign: usize,
    sha_miss: usize, // sha256 verify passed although the byte changed
}

fn classify(out: &str, t: &mut Tally) -> &'static str {
    t.n += 1;
    if out == "OPEN_ERR" {
        t.open_err += 1;
        return "open_err";
    }
    let (sha, rest) = out.split_at(1);
    if sha == "S" {
        t.sha_miss += 1;
    }
    if rest.contains('D') {
        t.silent_wrong += 1;
        "SILENT_WRONG"
    } else if rest.contains('E') {
        t.detected += 1;
        "detected"
    } else {
        t.benign += 1;
        "benign"
    }
}

/// R1 A1.5: measure how often a single flipped bit is detected on the normal read path, by
/// region, and how often it silently changes query results.
#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_measure_segment_single_bit_flip_detection() {
    harness::process_deadline(1100);
    let seed = seed();
    let (seg, _) = build_seg();
    let seg = Arc::new(seg);
    let n = seg.bytes.len();
    let mut sizes: BTreeMap<String, usize> = BTreeMap::new();
    for o in 0..n {
        *sizes.entry(region_of(&seg, o)).or_default() += 1;
    }
    println!("segment: {n} bytes, footer at {}+{}, region sizes: {sizes:?}", seg.footer_offset, seg.footer_len);
    let mut runner = Runner::new(seg_target(Arc::clone(&seg)), Duration::from_secs(20), 4 * 1024 * 1024);
    let mut f = Findings::default();
    let mut r = Rng::new(seed);
    let mut by_region: BTreeMap<String, Tally> = BTreeMap::new();
    let mut uniform = Tally::default();
    let mut examples: BTreeMap<String, Vec<(usize, u8, String)>> = BTreeMap::new();
    let mut aborts: BTreeMap<String, Vec<(usize, u8)>> = BTreeMap::new();
    let t0 = Instant::now();
    // (a) uniform random offsets, (b) stratified: up to 250 flips inside every region
    let mut plan: Vec<(usize, u8, bool)> = (0..iters(3000)).map(|_| (r.below(n), r.below(8) as u8, true)).collect();
    let names: Vec<String> = sizes.keys().cloned().collect();
    for name in &names {
        let offs: Vec<usize> = (0..n).filter(|o| &region_of(&seg, *o) == name).collect();
        for _ in 0..250.min(offs.len() * 8) {
            plan.push((offs[r.below(offs.len())], r.below(8) as u8, false));
        }
    }
    // A corrupt segment can ABORT the whole process (non-unwinding panic). The run is therefore
    // resumable: every input is logged to a progress file before it executes, and a rerun with
    // R2_RESUME=1 marks the unfinished input as ABORT and continues after it.
    use std::io::Write as _;
    let prog_path = std::env::var("R2_PROGRESS").unwrap_or_else(|_| std::env::temp_dir().join("r2-f-bitflip-progress.txt").display().to_string());
    let resume = std::env::var("R2_RESUME").map(|v| v == "1").unwrap_or(false);
    let mut done: BTreeMap<usize, String> = BTreeMap::new();
    if resume {
        let mut started: Option<usize> = None;
        for line in std::fs::read_to_string(&prog_path).unwrap_or_default().lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            match p.as_slice() {
                ["START", i] => started = i.parse().ok(),
                ["DONE", i, out] => {
                    if let Ok(i) = i.parse() {
                        done.insert(i, out.to_string());
                    }
                    started = None;
                }
                _ => {}
            }
        }
        if let Some(i) = started {
            done.insert(i, "ABORT".into());
            let mut pf = std::fs::OpenOptions::new().append(true).open(&prog_path).unwrap();
            writeln!(pf, "DONE {i} ABORT").unwrap();
        }
        println!("resuming: {} of {} inputs already done", done.len(), plan.len());
    } else {
        let _ = std::fs::remove_file(&prog_path);
    }
    let mut pf = std::fs::OpenOptions::new().create(true).append(true).open(&prog_path).unwrap();
    for (idx, (off, bit, is_uniform)) in plan.into_iter().enumerate() {
        if t0.elapsed() > Duration::from_secs(900) {
            println!("time budget reached");
            break;
        }
        let s: String = if let Some(s) = done.get(&idx) {
            s.clone()
        } else {
            let mut b = seg.bytes.clone();
            b[off] ^= 1 << bit;
            writeln!(pf, "START {idx}").unwrap();
            pf.flush().unwrap();
            let out = runner.run(&b);
            f.record(&b, &out);
            let s = match &out {
                Outcome::Ok(s) => s.clone(),
                Outcome::Panic(_) => "PANIC".to_string(),
                Outcome::Hang(_) => "HANG".to_string(),
            };
            writeln!(pf, "DONE {idx} {s}").unwrap();
            s
        };
        let region = region_of(&seg, off);
        if s == "ABORT" || s == "PANIC" || s == "HANG" {
            aborts.entry(format!("{s} {region}")).or_default().push((off, bit));
            continue;
        }
        let mut dummy = Tally::default();
        let class = classify(&s, by_region.entry(region.clone()).or_default());
        if is_uniform {
            classify(&s, &mut uniform);
        } else {
            classify(&s, &mut dummy);
        }
        if class == "SILENT_WRONG" {
            let e = examples.entry(region).or_default();
            if e.len() < 4 {
                e.push((off, bit, s.clone()));
            }
        }
    }
    for (k, v) in &aborts {
        println!("PROCESS-KILLING or PANICKING single bit flips: {k}: count={} first (offset,bit)={:?}", v.len(), &v[..v.len().min(6)]);
    }
    let pct = |a: usize, b: usize| if b == 0 { 0.0 } else { 100.0 * a as f64 / b as f64 };
    println!("\n===== A1.5 single-bit-flip detection (normal read path; ops = 10 queries + 4 id fetches) =====");
    println!(
        "UNIFORM over file: n={} open_err={} ({:.1}%) detected_on_read={} ({:.1}%) SILENT_WRONG={} ({:.1}%) benign(no visible effect)={} ({:.1}%) | sha256 verify_checksum would miss {}",
        uniform.n, uniform.open_err, pct(uniform.open_err, uniform.n), uniform.detected, pct(uniform.detected, uniform.n),
        uniform.silent_wrong, pct(uniform.silent_wrong, uniform.n), uniform.benign, pct(uniform.benign, uniform.n), uniform.sha_miss
    );
    for (name, t) in &by_region {
        println!(
            "REGION {name:<24} bytes={:<6} flips={:<5} open_err={:<5} detected={:<5} SILENT_WRONG={:<5} benign={:<5} sha_miss={}",
            sizes.get(name).copied().unwrap_or(0), t.n, t.open_err, t.detected, t.silent_wrong, t.benign, t.sha_miss
        );
    }
    for (name, ex) in &examples {
        for (off, bit, s) in ex {
            println!("SILENT_WRONG example: region={name} offset={off} bit={bit} ops(sha|10 queries|4 fetches)={s}");
        }
    }
    f.report("seg-bitflip", seed, &mut runner, false);
    assert!(f.panics.is_empty() && f.hangs.is_empty(), "segment bit-flip run: {} panics, {} hangs", f.panics.len(), f.hangs.len());
}

fn mutate_json(r: &mut Rng, v: &mut Value, depth: usize) -> bool {
    match v {
        Value::Object(m) => {
            if m.is_empty() {
                return false;
            }
            let keys: Vec<String> = m.keys().cloned().collect();
            let k = keys[r.below(keys.len())].clone();
            if r.chance(3) && depth > 0 {
                m.remove(&k);
                return true;
            }
            mutate_json(r, m.get_mut(&k).unwrap(), depth + 1)
        }
        Value::Array(a) => {
            if a.is_empty() {
                if r.chance(50) {
                    a.push(json!(r.pick(&[0u64, 1, u32::MAX as u64, u64::MAX])));
                    return true;
                }
                return false;
            }
            match r.below(10) {
                0 => {
                    a.truncate(r.below(a.len()));
                    true
                }
                1 => {
                    let x = a[r.below(a.len())].clone();
                    a.push(x);
                    true
                }
                2 => {
                    let (i, j) = (r.below(a.len()), r.below(a.len()));
                    a.swap(i, j);
                    true
                }
                _ => {
                    let i = r.below(a.len());
                    mutate_json(r, &mut a[i], depth + 1)
                }
            }
        }
        Value::Number(n) => {
            let cur = n.as_u64().unwrap_or(0);
            let nv = match r.below(14) {
                0 => json!(0),
                1 => json!(1),
                2 => json!(u32::MAX),
                3 => json!(u64::MAX),
                4 => json!(i64::MIN),
                5 => json!(-1),
                6 => json!(64u64 * 1024 * 1024),
                7 => json!(64u64 * 1024 * 1024 + 1),
                8 => json!(cur.wrapping_add(1)),
                9 => json!(cur.wrapping_sub(1)),
                10 => json!(cur.saturating_mul(2)),
                11 => json!(i32::MAX),
                12 => json!((cur as f64) + 0.5),
                _ => json!(cur ^ (1u64 << r.below(40))),
            };
            *v = nv;
            true
        }
        Value::String(s) => {
            *s = r.pick(&["", "x", "../../etc/passwd", "user.name", "raw_data", "\u{0}"]).to_string();
            true
        }
        Value::Bool(b) => {
            *b = !*b;
            true
        }
        Value::Null => {
            *v = json!(r.pick(&[0u64, 1, u64::MAX]));
            true
        }
    }
}

/// Rebuild a segment with a mutated (but well-formed v2 zstd JSON) footer and a consistent trailer.
/// The sha256 in the trailer is left stale: open never checks it.
///
/// Since `build_seg()` writes the default `SEG3` binary footer (`format_version == 3`), any caller
/// repacking a mutated JSON copy as v2 zstd JSON must stamp `format_version = 2` unless the caller
/// intentionally mutated `format_version` away from the baseline value; otherwise `open_header`
/// rejects the v2 JSON wrapper with `UnsupportedVersion(3)` before reaching footer validation.
fn with_footer(seg: &Seg, footer: &Value) -> Vec<u8> {
    let mut patched = footer.clone();
    if patched.get("format_version") == seg.footer_json.get("format_version") {
        patched["format_version"] = json!(SEGMENT_FORMAT_VERSION);
    }
    let comp = zstd::bulk::compress(&serde_json::to_vec(&patched).unwrap(), 3).unwrap();
    let n = seg.bytes.len();
    let mut b = seg.bytes[..seg.footer_offset].to_vec();
    b.extend_from_slice(&comp);
    b.extend_from_slice(&(seg.footer_offset as u64).to_le_bytes());
    b.extend_from_slice(&(comp.len() as u32).to_le_bytes());
    b.extend_from_slice(&seg.bytes[n - 40..]);
    b
}

fn mutate_seg(r: &mut Rng, seg: &Seg) -> (&'static str, Vec<u8>) {
    let n = seg.bytes.len();
    let mut b = seg.bytes.clone();
    match r.below(12) {
        0 => {
            for _ in 0..(1 + r.below(4)) {
                let o = r.below(n);
                b[o] ^= 1 << r.below(8);
            }
            ("bitflips", b)
        }
        1 => {
            b.truncate(r.below(n));
            ("truncate", b)
        }
        2 => {
            b.truncate(n - 1 - r.below(200.min(n - 1)));
            ("truncate-tail", b)
        }
        3 => {
            // trailer fields
            let fo = r.pick(&[0u64, 11, 12, seg.footer_offset as u64 - 1, seg.footer_offset as u64 + 1, n as u64, u64::MAX, u64::MAX - 51, 1 << 40]);
            let fl = r.pick(&[0u32, 1, seg.footer_len as u32 - 1, seg.footer_len as u32 + 1, u32::MAX, 64 << 20, (64 << 20) + 1]);
            if r.chance(60) {
                b[n - 52..n - 44].copy_from_slice(&fo.to_le_bytes());
            }
            if r.chance(60) {
                b[n - 44..n - 40].copy_from_slice(&fl.to_le_bytes());
            }
            ("trailer-fields", b)
        }
        4 => {
            let o = r.below(n - 8);
            let v = r.pick(&[0u64, 1, u32::MAX as u64, u64::MAX, n as u64, (64 << 20) + 1, 0x7FFF_FFFF]);
            let w = r.pick(&[1usize, 2, 4, 8]);
            b[o..o + w].copy_from_slice(&v.to_le_bytes()[..w]);
            ("int-overwrite", b)
        }
        5 => {
            let o = r.below(n);
            let len = (1 + r.below(512)).min(n - o);
            let zero = r.chance(50);
            for x in &mut b[o..o + len] {
                *x = if zero { 0 } else { r.next() as u8 };
            }
            ("range-garbage", b)
        }
        6 => {
            // footer replaced by a zstd bomb (64 MiB + 1 of zeros) or junk json
            let payload: Vec<u8> = match r.below(5) {
                0 => vec![0u8; (64 << 20) + 1],
                1 => vec![b'['; 8 << 20],
                2 => b"{}".to_vec(),
                3 => b"{\"format_version\":2}".to_vec(),
                _ => format!("{}1{}", "[".repeat(200_000), "]".repeat(200_000)).into_bytes(),
            };
            let comp = zstd::bulk::compress(&payload, 3).unwrap();
            let mut o = seg.bytes[..seg.footer_offset].to_vec();
            o.extend_from_slice(&comp);
            o.extend_from_slice(&(seg.footer_offset as u64).to_le_bytes());
            o.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            o.extend_from_slice(&seg.bytes[n - 40..]);
            ("footer-bomb", o)
        }
        7 => {
            // swap two equal-length ranges inside the data area (misdirected write)
            let len = 1 + r.below(256);
            if seg.footer_offset > 12 + 2 * len {
                let a = 12 + r.below(seg.footer_offset - 12 - len);
                let c = 12 + r.below(seg.footer_offset - 12 - len);
                let tmp = b[a..a + len].to_vec();
                let tmp2 = b[c..c + len].to_vec();
                b[a..a + len].copy_from_slice(&tmp2);
                b[c..c + len].copy_from_slice(&tmp);
            }
            ("range-swap", b)
        }
        _ => {
            // structure-aware: mutate 1 to 3 fields of the decoded footer and re-encode it
            let mut fj = seg.footer_json.clone();
            let mut any = false;
            for _ in 0..(1 + r.below(3)) {
                for _ in 0..8 {
                    if mutate_json(r, &mut fj, 0) {
                        any = true;
                        break;
                    }
                }
            }
            let _ = any;
            ("footer-field", with_footer(seg, &fj))
        }
    }
}

/// Panic / hang / allocation-bomb hunt over the segment reader.
#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_fuzz_segment_reader_mutations() {
    harness::process_deadline(1100);
    let seed = seed();
    let (seg, _) = build_seg();
    let seg = Arc::new(seg);
    let mut runner = Runner::new(seg_target(Arc::clone(&seg)), Duration::from_secs(20), 4 * 1024 * 1024);
    let mut f = Findings::default();
    let mut r = Rng::new(seed ^ 0x5E6);
    let mut by_kind: BTreeMap<&'static str, Tally> = BTreeMap::new();
    let mut peaks: Vec<(usize, &'static str, Vec<u8>)> = Vec::new();
    let mut silent_examples: BTreeMap<&'static str, usize> = BTreeMap::new();
    let t0 = Instant::now();
    for i in 0..iters(6000) {
        if t0.elapsed() > Duration::from_secs(840) {
            println!("time budget reached after {i} inputs");
            break;
        }
        let (kind, b) = mutate_seg(&mut r, &seg);
        if b.len() > 512 * 1024 {
            continue;
        }
        harness::alloc_reset_peak();
        let live0 = harness::alloc_live();
        let out = runner.run(&b);
        let grew = harness::alloc_peak().saturating_sub(live0);
        f.record(&b, &out);
        if let Outcome::Panic(p) = &out {
            println!("PANIC-INPUT kind={kind} len={} msg={}", b.len(), p.chars().take(160).collect::<String>());
        }
        if grew > 48 << 20 {
            peaks.push((grew, kind, b.clone()));
            peaks.sort_by(|a, c| c.0.cmp(&a.0));
            peaks.truncate(5);
        }
        if let Outcome::Ok(s) = &out {
            let class = classify(s, by_kind.entry(kind).or_default());
            if class == "SILENT_WRONG" {
                let c = silent_examples.entry(kind).or_default();
                *c += 1;
                if *c <= 2 {
                    println!("SILENT_WRONG kind={kind} ops={s} len={}", b.len());
                }
            }
        }
    }
    println!("\n===== segment mutation classes (input {} bytes) =====", seg.bytes.len());
    for (k, t) in &by_kind {
        println!(
            "KIND {k:<16} n={:<5} open_err={:<5} detected={:<5} SILENT_WRONG={:<5} benign={:<5}",
            t.n, t.open_err, t.detected, t.silent_wrong, t.benign
        );
    }
    for (grew, kind, b) in &peaks {
        println!("ALLOC peak heap growth {} MiB for a {} byte input (kind={kind}) amplification={}x", grew >> 20, b.len(), grew / b.len().max(1));
    }
    f.report("seg-mutations", seed, &mut runner, false);
    assert!(f.panics.is_empty() && f.hangs.is_empty(), "segment reader fuzz: {} distinct panics, {} hangs (seed={seed})", f.panics.len(), f.hangs.len());
}

fn byte_mutate(r: &mut Rng, src: &[u8]) -> Vec<u8> {
    let mut b = src.to_vec();
    let n = b.len();
    match r.below(6) {
        0 | 1 => {
            for _ in 0..(1 + r.below(3)) {
                let o = r.below(n);
                b[o] ^= 1 << r.below(8);
            }
        }
        2 => b.truncate(r.below(n)),
        3 => {
            let o = r.below(n.saturating_sub(8).max(1));
            let v = r.pick(&[0u64, 1, u32::MAX as u64, u64::MAX, n as u64, (64 << 20) + 1, 1 << 40]);
            let w = r.pick(&[1usize, 2, 4, 8]).min(n - o);
            b[o..o + w].copy_from_slice(&v.to_le_bytes()[..w]);
        }
        4 => {
            let o = r.below(n);
            let len = (1 + r.below(128)).min(n - o);
            for x in &mut b[o..o + len] {
                *x = r.next() as u8;
            }
        }
        _ => {
            let g = { let n_ = 1 + r.below(32); r.bytes(n_) };
            let o = r.below(n);
            b.splice(o..o, g);
        }
    }
    b
}

/// Packfile reader: open + prune + route + checksum over mutated bytes; also mutations of the
/// decoded bincode header re-wrapped in valid zstd (length-prefix bombs).
#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_fuzz_packfile_reader() {
    harness::process_deadline(600);
    let seed = seed();
    let (seg, _) = build_seg();
    let rd = SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg.bytes.clone()))).unwrap();
    let mut pb = PackfileBuilder::new("2026-11", "default");
    pb.add_segment_reader(&rd).unwrap();
    let pack = pb.build_bytes().unwrap();
    let hdr_len = u32::from_le_bytes(pack[12..16].try_into().unwrap()) as usize;
    println!("packfile {} bytes, zstd header {} bytes at 20", pack.len(), hdr_len);
    let ids = seg.ids.clone();
    let target: Target = Arc::new(move |input: &[u8]| {
        let p = match PackfileReader::open(Arc::new(MemoryByteReader::new(input.to_vec()))) {
            Ok(p) => p,
            Err(_) => return "open_err".into(),
        };
        let sha = p.verify_checksum().is_ok();
        let q = PackfilePruneQuery { required_tokens: vec!["token3".into()], required_values: vec!["user_3".into()], required_trigrams: vec!["seed=1".into()], ..Default::default() };
        let pr = p.prune_stripes(&q).map(|c| c.len());
        let pr2 = p.prune_stripes(&PackfilePruneQuery::default()).map(|c| c.len());
        let rt = p.route_uuidv8(&ids[5]).len();
        format!("open_ok sha={sha} prune={} prune_all={} route={rt}", pr.map(|n| n.to_string()).unwrap_or("E".into()), pr2.map(|n| n.to_string()).unwrap_or("E".into()))
    });
    let mut runner = Runner::new(target, Duration::from_secs(15), 4 * 1024 * 1024);
    let mut f = Findings::default();
    let base = runner.run(&pack);
    println!("packfile baseline: {base:?}");
    let mut r = Rng::new(seed ^ 0x9AC);
    let hdr_raw = zstd::stream::decode_all(&pack[20..20 + hdr_len]).ok();
    let mut maxgrow = 0usize;
    for _ in 0..iters(6000) {
        let b = if r.chance(35) && hdr_raw.is_some() {
            // mutate the decoded bincode header, re-compress, fix header_len
            let raw = byte_mutate(&mut r, hdr_raw.as_ref().unwrap());
            let comp = zstd::bulk::compress(&raw, 3).unwrap();
            let mut o = pack[..12].to_vec();
            o.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            o.extend_from_slice(&pack[16..20]);
            o.extend_from_slice(&comp);
            o.extend_from_slice(&pack[20 + hdr_len..]);
            o
        } else {
            byte_mutate(&mut r, &pack)
        };
        harness::alloc_reset_peak();
        let live0 = harness::alloc_live();
        let out = runner.run(&b);
        maxgrow = maxgrow.max(harness::alloc_peak().saturating_sub(live0));
        f.record(&b, &out);
    }
    println!("packfile: max heap growth for one input: {} MiB", maxgrow >> 20);
    f.report("packfile", seed, &mut runner, false);
    assert!(f.panics.is_empty() && f.hangs.is_empty(), "packfile fuzz: {} distinct panics, {} hangs", f.panics.len(), f.hangs.len());
}

/// prevalence.snap loader: outer byte mutations and inner bincode mutations (valid zstd).
#[test]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
fn r2_fuzz_prevalence_snapshot_loader() {
    harness::process_deadline(600);
    let seed = seed();
    let (_, sidecar) = build_seg();
    let mut pb = PrevalenceBuilder::new(30);
    pb.fold_sidecar(&sidecar);
    let snap = pb.build_snapshot("r2f", 1_795_900_000_000);
    let enc = encode_prevalence_snapshot_bytes(&snap).unwrap();
    let raw = zstd::stream::decode_all(&enc[..]).unwrap();
    println!("prevalence snapshot: {} bytes compressed, {} raw, entries={} tenant_entries={}", enc.len(), raw.len(), snap.entries.len(), snap.tenant_entries.len());
    let base_entries = snap.entries.len() + snap.tenant_entries.len();
    let target: Target = Arc::new(move |input: &[u8]| match decode_prevalence_snapshot_bytes(input) {
        Ok(s) => {
            let n = s.entries.len() + s.tenant_entries.len();
            format!("ok same_count={}", n == base_entries)
        }
        Err(_) => "err".into(),
    });
    let mut runner = Runner::new(target, Duration::from_secs(15), 4 * 1024 * 1024);
    let mut f = Findings::default();
    let mut r = Rng::new(seed ^ 0x93E);
    let mut maxgrow = (0usize, 0usize);
    let mut accepted_mutated = 0usize;
    // Round 3 #15: accepted inputs whose decoded body (after the 24-byte v3 header) differs
    // from the original, i.e. corruption the checksum missed.
    let mut accepted_body_changed = 0usize;
    for _ in 0..iters(12_000) {
        let inner = r.chance(60);
        let b = if inner {
            let mut m = byte_mutate(&mut r, &raw);
            if r.chance(10) {
                // huge element count right after the header
                let o = 12 + r.below(48.min(m.len().saturating_sub(21)).max(1));
                if o + 9 <= m.len() {
                    m[o] = 0xFD; // bincode varint marker for u64
                    m[o + 1..o + 9].copy_from_slice(&u64::MAX.to_le_bytes());
                }
            }
            zstd::bulk::compress(&m, 3).unwrap()
        } else {
            byte_mutate(&mut r, &enc)
        };
        harness::alloc_reset_peak();
        let live0 = harness::alloc_live();
        let out = runner.run(&b);
        let g = harness::alloc_peak().saturating_sub(live0);
        if g > maxgrow.0 {
            maxgrow = (g, b.len());
        }
        if matches!(&out, Outcome::Ok(s) if s.starts_with("ok")) && b != enc {
            accepted_mutated += 1;
            let dec = zstd::stream::decode_all(&b[..]).unwrap_or_default();
            if dec.get(24..) != raw.get(24..) {
                accepted_body_changed += 1;
            }
        }
        f.record(&b, &out);
    }
    println!(
        "prevalence: max heap growth {} MiB for a {} byte input; mutated snapshots ACCEPTED without error: {accepted_mutated} of {}, of which {accepted_body_changed} changed the checksummed body",
        maxgrow.0 >> 20, maxgrow.1, f.execs
    );
    f.report("prevalence-snap", seed, &mut runner, false);
    assert!(f.panics.is_empty() && f.hangs.is_empty(), "prevalence loader fuzz: {} distinct panics, {} hangs", f.panics.len(), f.hangs.len());
    assert_eq!(accepted_body_changed, 0, "corrupt prevalence snapshot bodies were accepted");
}

// ------------------------------------------------------------------------------------------
// Minimized bug repros (assert the CORRECT behavior, so they fail today).
// ------------------------------------------------------------------------------------------

fn numeric_paths(v: &Value, cur: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match v {
        Value::Object(m) => {
            for (k, c) in m {
                cur.push(k.clone());
                numeric_paths(c, cur, out);
                cur.pop();
            }
        }
        Value::Array(a) => {
            // first element only (and never byte arrays): keeps the sweep small
            if let Some(c) = a.first() {
                if !(a.len() > 8 && c.is_number()) {
                    cur.push("0".into());
                    numeric_paths(c, cur, out);
                    cur.pop();
                }
            }
        }
        Value::Number(_) => out.push(cur.clone()),
        _ => {}
    }
}

fn set_path(v: &mut Value, path: &[String], nv: Value) {
    let mut cur = v;
    for p in path {
        cur = match cur {
            Value::Array(a) => &mut a[p.parse::<usize>().unwrap()],
            other => &mut other[p.as_str()],
        };
    }
    *cur = nv;
}

/// The footer has no checksum and open() does no semantic validation. One out-of-range number
/// in an otherwise well-formed footer must give an error, never a panic and never different
/// query results.
#[test]
fn r2_bug_segment_footer_numeric_field_panics_or_silently_changes_results() {
    harness::process_deadline(600);
    let (seg, _) = build_seg();
    let seg = Arc::new(seg);
    let mut runner = Runner::new(seg_target(Arc::clone(&seg)), Duration::from_secs(20), 4 * 1024 * 1024);
    // Anti-vacuity guard: repacking the unmutated baseline footer via `with_footer` MUST open
    // cleanly and match pristine on every read op (op 0 is whole-file sha256, intentionally stale).
    let baseline_repacked = with_footer(&seg, &seg.footer_json);
    match runner.run(&baseline_repacked) {
        Outcome::Ok(ref s)
            if s != "OPEN_ERR" && s.len() > 1 && s[1..].bytes().all(|b| b == b'S') => {}
        other => panic!(
            "baseline with_footer(&seg, &seg.footer_json) must open cleanly and match pristine on every read op, got {other:?}"
        ),
    }
    let mut paths = Vec::new();
    numeric_paths(&seg.footer_json, &mut Vec::new(), &mut paths);
    println!("footer numeric leaf paths swept: {}", paths.len());
    // R2_SKIP_EDITS: ';'-separated "path=value" labels of edits that kill the process (stack
    // overflow / non-unwinding panic), so the sweep can continue past them.
    let skip: Vec<String> = std::env::var("R2_SKIP_EDITS").unwrap_or_default().split(';').map(|x| x.to_string()).collect();
    let (mut panics, mut silent) = (Vec::new(), Vec::new());
    for p in &paths {
        for nv in [json!(i32::MAX), json!(0), json!(u32::MAX)] {
            let mut fj = seg.footer_json.clone();
            let old = {
                let mut c = &fj;
                for s in p {
                    c = match c {
                        Value::Array(a) => &a[s.parse::<usize>().unwrap()],
                        o => &o[s.as_str()],
                    };
                }
                c.clone()
            };
            if old == nv {
                continue;
            }
            let label = format!("{}={nv}", p.join("."));
            if skip.iter().any(|k| !k.is_empty() && label == *k) {
                println!("SKIPPED (known process-killing edit): {label}");
                continue;
            }
            println!("EDIT {label}");
            {
                use std::io::Write as _;
                let _ = std::io::stdout().flush();
            }
            set_path(&mut fj, p, nv.clone());
            let b = with_footer(&seg, &fj);
            match runner.run(&b) {
                Outcome::Panic(m) => panics.push(format!("{}={nv} (was {old}) -> {}", p.join("."), m.chars().take(150).collect::<String>())),
                Outcome::Ok(s) if s != "OPEN_ERR" && s[1..].contains('D') => silent.push(format!("{}={nv} (was {old}) -> ops {s}", p.join("."))),
                _ => {}
            }
        }
    }
    println!("OBSERVED: {} panicking footer edits, {} silently-wrong footer edits", panics.len(), silent.len());
    for p in panics.iter().take(25) {
        println!("PANIC-EDIT {p}");
    }
    for p in silent.iter().take(40) {
        println!("SILENT-EDIT {p}");
    }
    assert!(panics.is_empty() && silent.is_empty(), "{} footer edits panic the reader and {} silently change query results", panics.len(), silent.len());
}

/// Packfile: one corrupted byte must be an error, not a panic inside the xorf filter probe.
#[test]
fn r2_bug_packfile_single_corrupt_byte_panics_filter_probe() {
    harness::process_deadline(600);
    let (seg, _) = build_seg();
    let rd = SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg.bytes.clone()))).unwrap();
    let mut pb = PackfileBuilder::new("2026-11", "default");
    pb.add_segment_reader(&rd).unwrap();
    let pack = pb.build_bytes().unwrap();
    let target: Target = Arc::new(move |input: &[u8]| {
        let Ok(p) = PackfileReader::open(Arc::new(MemoryByteReader::new(input.to_vec()))) else { return "open_err".into() };
        let q = PackfilePruneQuery { required_tokens: vec!["token3".into()], required_values: vec!["user_3".into()], required_trigrams: vec!["seed=1".into()], ..Default::default() };
        let a = p.prune_stripes(&q).map(|c| c.len()).ok();
        let sha = p.verify_checksum().is_ok();
        format!("ok prune={a:?} sha={sha}")
    });
    let mut runner = Runner::new(target, Duration::from_secs(15), 4 * 1024 * 1024);
    let base = match runner.run(&pack) {
        Outcome::Ok(s) => s,
        o => panic!("baseline {o:?}"),
    };
    let (mut panics, mut wrong) = (Vec::new(), 0usize);
    for off in 0..pack.len() {
        let mut b = pack.clone();
        b[off] ^= 0x80;
        match runner.run(&b) {
            Outcome::Panic(m) => panics.push((off, m)),
            // Round 3 #15: `prune=None` is a detected error (checksum / bounds), not a wrong
            // answer; only a different `prune=Some(n)` is silently wrong.
            Outcome::Ok(s)
                if s.starts_with("ok prune=Some")
                    && s.split(" sha=").next() != base.split(" sha=").next() =>
            {
                wrong += 1
            }
            _ => {}
        }
    }
    println!("OBSERVED over {} single-byte corruptions (bit 7 of every byte): {} panics, {} prune answers that differ from pristine with no error", pack.len(), panics.len(), wrong);
    for (off, m) in panics.iter().take(8) {
        println!("PANIC at offset {off}: {}", m.chars().take(170).collect::<String>());
    }
    assert!(panics.is_empty(), "{} of {} single-byte corruptions panic the packfile reader (first at offset {})", panics.len(), pack.len(), panics[0].0);
    assert_eq!(wrong, 0, "{wrong} single-byte corruptions changed the prune answer with no error");
}

/// Process abort repro (deterministic). Gated because it kills the test process:
///   R2_ABORT_REPRO=1 <test-binary> r2_bug_segment_footer_row_count_aborts_process --exact --nocapture
/// One out-of-range `stripes[0].row_count` in the (unchecksummed) footer overflows the stack of
/// a query worker thread. A stack overflow is not a panic: the whole process dies.
#[test]
fn r2_bug_segment_footer_row_count_aborts_process() {
    if std::env::var("R2_ABORT_REPRO").map(|v| v != "1").unwrap_or(true) {
        println!("skipped: set R2_ABORT_REPRO=1 (this test kills the process when the bug is present)");
        return;
    }
    let (seg, _) = build_seg();
    let mut fj = seg.footer_json.clone();
    fj["stripes"][0]["row_count"] = json!(i32::MAX);
    let b = with_footer(&seg, &fj);
    let engine = QueryEngine::new(DuckDbConfig { memory_limit: "256MB".into(), threads: 1, ..DuckDbConfig::default() });
    println!("opening segment with stripes[0].row_count=2147483647 and running the read ops ...");
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| eval_ops(&b, &seg.ids, &engine)));
    println!("OBSERVED: process survived, result={:?}", r.map(|o| o.map(|v| v.iter().filter(|x| x.is_none()).count())).ok());
}

/// Diagnostic: find single bit flips that change results with no error and show, per read op,
/// what pristine and flipped segments return. Segment layout differs between processes (record
/// ids are minted per process), so the search runs in-process. It only flips bits in regions
/// where the measurement run saw no process abort.
#[test]
fn r2_diag_segment_silent_wrong_bit_flips() {
    if std::env::var("R2_DIAG").map(|v| v != "1").unwrap_or(true) {
        println!("skipped: set R2_DIAG=1");
        return;
    }
    harness::process_deadline(600);
    let (seg, _) = build_seg();
    let seg = Arc::new(seg);
    let engine = QueryEngine::new(DuckDbConfig { memory_limit: "256MB".into(), threads: 1, ..DuckDbConfig::default() });
    let base = eval_ops(&seg.bytes, &seg.ids, &engine).unwrap();
    let offs: Vec<usize> = (0..seg.bytes.len())
        .filter(|o| {
            let r = region_of(&seg, *o);
            if std::env::var("R2_DIAG_ALL").is_ok() {
                !(r.starts_with("trailer") || r.starts_with("preamble"))
            } else {
                r.starts_with("stripe.filter") || r.starts_with("array-chunk") || r.starts_with("mini-chunk")
            }
        })
        .collect();
    let mut r = Rng::new(seed() ^ 0xD1A6);
    let mut shown = 0;
    for _ in 0..3000 {
        if shown >= 6 {
            break;
        }
        let (o, bt) = (offs[r.below(offs.len())], r.below(8) as u8);
        let mut b = seg.bytes.clone();
        b[o] ^= 1 << bt;
        println!("TRY {o} {bt}");
        let Some(ops) = eval_ops(&b, &seg.ids, &engine) else { continue };
        let diff: Vec<usize> = (1..ops.len()).filter(|i| ops[*i].is_some() && ops[*i] != base[*i]).collect();
        if diff.is_empty() {
            continue;
        }
        shown += 1;
        println!("DIAG flip offset={o} bit={bt} region={} differing ops (1..=10 queries, 11..=14 fetches): {diff:?}", region_of(&seg, o));
        for (name, bytes) in [("pristine", &seg.bytes), ("flipped ", &b)] {
            let rd = Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes.clone()))).unwrap());
            let segs = vec![Arc::clone(&rd)];
            for i in &diff {
                if *i <= QUERIES.len() {
                    let q = QUERIES[*i - 1];
                    match engine.execute_npl(q, &segs, &RbacScope::default()) {
                        Ok((qr, _)) => {
                            let mut rows: Vec<String> = qr.rows.iter().map(|r| serde_json::to_string(r).unwrap_or_default()).collect();
                            rows.sort();
                            println!("  {name}: `{q}` -> OK rows={} scanned={} first={}", qr.rows.len(), qr.rows_scanned, rows.first().map(|s| s.chars().take(200).collect::<String>()).unwrap_or_default());
                        }
                        Err(e) => println!("  {name}: `{q}` -> ERR {}", format!("{e:#}").chars().take(140).collect::<String>()),
                    }
                } else {
                    let k = [0usize, 21, 42, 63][*i - 1 - QUERIES.len()];
                    match rd.fetch_raw_event_by_id(&seg.ids[k]) {
                        Ok(None) => println!("  {name}: fetch id[{k}] -> Ok(None): NOT FOUND"),
                        Ok(Some((st, val))) => println!("  {name}: fetch id[{k}] -> Ok(Some) st={st} {}", val.to_string().chars().take(160).collect::<String>()),
                        Err(e) => println!("  {name}: fetch id[{k}] -> ERR {}", format!("{e:#}").chars().take(140).collect::<String>()),
                    }
                }
            }
        }
    }
    println!("DIAG done: {shown} silent-wrong flips shown");
}
