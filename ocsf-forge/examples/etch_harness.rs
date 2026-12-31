// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6180: performance and parity harness for Etch and the shipped parsers.
//!
//! ```text
//! cargo run --release -p ocsf-forge --example etch_harness -- <mode> <repo> [options]
//! ```
//!
//! `ocsf-forge/benchmarks/etch-perf.sh` runs every mode the way the committed
//! numbers were measured. Modes:
//!
//! * `cache --etch-cache F`: forge the benchmark feeds once and store the parsers, so the
//!   other modes time execution and not synthesis, and two builds can run the same parsers.
//! * `hot [--group shipped|etch] [--part i/n] [--ms N] [--golden-out DIR]`: per-event cost.
//!   Allocations per event repeat exactly between runs of one build; times do not.
//! * `samples <parser>`: a shipped parser's raw samples as a JSON array.
//! * `compile [--filter RE]`: VRL compile cost, as is and with unused locals added.
//! * `forge [--filter RE]`: parser synthesis latency.
//! * `prepare --rendered DIR`: per-segment cost of the rendered `_ocsf_prepare` step.
//! * `fingerprint [--part i/n]`: compile results, diagnostics and masked outputs. Equal
//!   lines from two builds mean equal compile results.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::ocsf_normalize::normalize_ocsf_event_in_place_with_hints;
use ocsf_forge::verifier::{compile_vrl_safe, CompiledVrl};
use ocsf_forge::{OcsfContract, OcsfNormalizeHints, OcsfNormalizeOptions};
use serde_json::{json, Map, Value as Json};
use vrl::compiler::runtime::Runtime;
use vrl::compiler::{Program, TargetValue, TimeZone};
use vrl::value::{KeyString, ObjectMap, Secrets, Value as Vrl};

struct Counting;
static ON: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if ON.load(Relaxed) {
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(l.size() as u64, Relaxed);
        }
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if ON.load(Relaxed) {
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(n.saturating_sub(l.size()) as u64, Relaxed);
        }
        System.realloc(p, l, n)
    }
}
#[global_allocator]
static A: Counting = Counting;

fn counted<T>(f: impl FnOnce() -> T) -> (T, u64, u64) {
    let (a, b) = (ALLOCS.load(Relaxed), BYTES.load(Relaxed));
    ON.store(true, Relaxed);
    let out = f();
    ON.store(false, Relaxed);
    (out, ALLOCS.load(Relaxed) - a, BYTES.load(Relaxed) - b)
}

thread_local!(static RT: RefCell<Runtime> = RefCell::new(Runtime::default()));

/// Mirrors nano-spool `execute_vrl_program_in_tz` (reused runtime, message + timestamp + hint).
fn resolve(p: &Program, raw: &str, hint: &str, tz: &TimeZone) -> Result<Vrl, String> {
    let mut m = ObjectMap::new();
    m.insert(
        KeyString::from("message"),
        Vrl::Bytes(raw.as_bytes().to_vec().into()),
    );
    m.insert(
        KeyString::from("timestamp"),
        Vrl::Timestamp(chrono::DateTime::from_timestamp_millis(1_766_000_000_000).unwrap()),
    );
    m.insert(
        KeyString::from("source_type"),
        Vrl::Bytes(hint.as_bytes().to_vec().into()),
    );
    let mut t = TargetValue {
        value: Vrl::Object(m),
        metadata: Vrl::Object(ObjectMap::new()),
        secrets: Secrets::default(),
    };
    RT.with(|rt| {
        let mut rt = rt.borrow_mut();
        rt.clear();
        rt.resolve(&mut t, p, tz).map_err(|e| e.to_string())
    })?;
    Ok(t.value)
}

/// Mirrors nano-spool `vrl_value_to_json`.
fn to_json(v: &Vrl) -> Json {
    match v {
        Vrl::Null => Json::Null,
        Vrl::Boolean(b) => Json::Bool(*b),
        Vrl::Integer(i) => Json::Number((*i).into()),
        Vrl::Float(f) => serde_json::Number::from_f64(f.into_inner())
            .map(Json::Number)
            .unwrap_or(Json::Null),
        Vrl::Timestamp(ts) => Json::String(ts.to_rfc3339()),
        Vrl::Array(a) => Json::Array(a.iter().map(to_json).collect()),
        Vrl::Object(o) => {
            let mut m = Map::new();
            for (k, v) in o {
                m.insert(k.to_string(), to_json(v));
            }
            Json::Object(m)
        }
        other => match other.as_bytes() {
            Some(b) => Json::String(String::from_utf8_lossy(b).into_owned()),
            None => Json::String(other.to_string()),
        },
    }
}

/// Etch stamps `metadata.uid = uuid_v4()`; drop it so outputs can be compared.
fn scrub(mut v: Json) -> Json {
    if let Some(m) = v.get_mut("metadata").and_then(Json::as_object_mut) {
        m.remove("uid");
    }
    v
}

fn normalize(v: &mut Json) {
    normalize_ocsf_event_in_place_with_hints(
        v,
        OcsfContract::v1_10_0(),
        OcsfNormalizeOptions::all(),
        OcsfNormalizeHints {
            vendor_name: Some("V"),
            product_name: Some("P"),
        },
    );
}

fn pct(v: &mut [u64], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_unstable();
    v[((v.len() - 1) as f64 * p).round() as usize] as f64 / 1000.0
}

struct Case {
    group: &'static str,
    name: String,
    vrl: String,
    samples: Vec<String>,
}

fn shipped(repo: &Path) -> Vec<Case> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(repo.join("deploy/parsers-ocsf"))
        .expect("deploy/parsers-ocsf (monorepo checkout)")
        .flatten()
        .map(|e| e.path())
        .collect();
    dirs.sort();
    dirs.iter()
        .filter_map(|d| {
            let y: serde_yaml::Value =
                serde_yaml::from_str(&std::fs::read_to_string(d.join("parser.yaml")).ok()?).ok()?;
            let samples = y
                .get("samples")?
                .as_sequence()?
                .iter()
                .filter_map(|s| Some(s.get("raw")?.as_str()?.to_string()))
                .collect();
            Some(Case {
                group: "shipped",
                name: d.file_name()?.to_string_lossy().into(),
                vrl: y.get("parser_vrl")?.as_str()?.into(),
                samples,
            })
        })
        .collect()
}

fn feeds(repo: &Path) -> Vec<(String, Vec<String>)> {
    let mut f: Vec<PathBuf> = std::fs::read_dir(repo.join("ocsf-forge/benchmarks/corpus"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    f.sort();
    f.iter()
        .filter_map(|p| {
            let v: Json = serde_json::from_str(&std::fs::read_to_string(p).ok()?).ok()?;
            let s = v["samples"]
                .as_array()?
                .iter()
                .map(|s| {
                    s.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| s.to_string())
                })
                .collect();
            Some((p.file_stem()?.to_string_lossy().into(), s))
        })
        .collect()
}

/// Etch-generated parsers for the benchmark families, forged once per process set and cached
/// (`--etch-cache FILE`), so timing runs measure execution and not synthesis.
fn etch_cases(repo: &Path, cache: Option<&Path>) -> Vec<Case> {
    if let Some(v) = cache
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice::<Json>(&b).ok())
    {
        return v
            .as_array()
            .unwrap()
            .iter()
            .map(|c| Case {
                group: "etch",
                name: c["name"].as_str().unwrap().into(),
                vrl: c["vrl"].as_str().unwrap().into(),
                samples: c["samples"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap().into())
                    .collect(),
            })
            .collect();
    }
    // Every feed instead of the timed 13: to compare two generators' output on more shapes.
    let all = std::env::var_os("ETCH_ALL").is_some();
    let todo: Vec<_> = feeds(repo)
        .into_iter()
        .filter(|(n, _)| all || ETCH.iter().any(|p| n.starts_with(p)))
        .collect();
    let mut out: Vec<Case> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..4)
            .map(|w| {
                let todo = &todo;
                sc.spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    todo.iter()
                        .skip(w)
                        .step_by(4)
                        .filter_map(|(n, s)| {
                            rt.block_on(ForgeEngine::offline(ForgeConfig::default()).forge(s, None))
                                .ok()
                                .map(|a| Case {
                                    group: "etch",
                                    name: n.clone(),
                                    vrl: a.parser_vrl,
                                    samples: s.clone(),
                                })
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    out.sort_by(|a, b| a.name.cmp(&b.name));
    if let Some(p) = cache {
        std::fs::write(
            p,
            serde_json::to_vec(
                &out.iter()
                    .map(|c| json!({"name":c.name,"vrl":c.vrl,"samples":c.samples}))
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
        )
        .unwrap();
    }
    out
}

const FALLBACK: &[&str] = &[
    "not a log line at all",
    "{\"truncated\": [1,2,",
    "<<<>>> \u{fffd} garbage | a=b | \"",
    "",
];
const ETCH: &[&str] = &[
    "04_", "07_", "08_", "01_", "03_", "10_", "11_", "18_", "20_", "23_", "24_", "29_", "31_",
];

fn hot(
    repo: &Path,
    ms: u64,
    filter: Option<&str>,
    golden: Option<&Path>,
    cache: Option<&Path>,
    group: Option<&str>,
    part: (usize, usize),
) {
    let tz = TimeZone::parse("UTC").unwrap();
    let t = Instant::now();
    black_box(OcsfContract::v1_10_0());
    println!(
        "{}",
        json!({"kind":"contract_load","ms": t.elapsed().as_secs_f64()*1e3})
    );
    let mut cases = shipped(repo);
    cases.extend(etch_cases(repo, cache));
    cases.retain(|c| filter.is_none_or(|f| c.name.contains(f)));
    let bad: Vec<String> = FALLBACK.iter().map(|s| s.to_string()).collect();
    for n in ["aws_cloudtrail", "cisco_asa", "sysmon_xml", "json_generic"] {
        if let Some(c) = cases.iter().find(|c| c.name == n && c.group == "shipped") {
            let c = Case {
                group: "fallback",
                name: n.into(),
                vrl: c.vrl.clone(),
                samples: bad.clone(),
            };
            cases.push(c);
        }
    }
    cases.retain(|c| group.is_none_or(|g| g == c.group || (g == "etch" && c.group == "fallback")));
    let cases: Vec<Case> = cases
        .into_iter()
        .enumerate()
        .filter(|(i, _)| i % part.1 == part.0)
        .map(|(_, c)| c)
        .collect();
    let (mut tot_compile, mut n_shipped) = (0.0, 0);
    for c in &cases {
        // Compile: fresh each time, median of 3 (shared registry after the first).
        let mut cms: Vec<u64> = Vec::new();
        let mut prog = None;
        for _ in 0..3 {
            let t = Instant::now();
            match compile_vrl_safe(&c.vrl).and_then(CompiledVrl::into_program) {
                Ok(p) => prog = Some(p),
                Err(e) => {
                    eprintln!("{}: compile: {}", c.name, e.lines().next().unwrap_or(""));
                    break;
                }
            }
            cms.push(t.elapsed().as_nanos() as u64);
            if t.elapsed().as_millis() > 400 {
                break;
            }
        }
        let Some(p) = prog else { continue };
        let compile_ms = pct(&mut cms, 0.5) / 1000.0;
        if c.group == "shipped" {
            tot_compile += compile_ms;
            n_shipped += 1;
        }
        if c.samples.is_empty() {
            continue;
        }
        let bytes: usize = c.samples.iter().map(|s| s.len()).sum::<usize>() / c.samples.len();
        // Outputs + allocation counts (one pass, after a warm pass).
        let (mut ra, mut rb, mut ja, mut jb, mut na, mut nb, mut ok) = (0, 0, 0, 0, 0, 0, 0u64);
        let mut plain = Vec::new();
        let mut normed = Vec::new();
        for pass in 0..2 {
            for s in &c.samples {
                let (v, a1, b1) = counted(|| resolve(&p, s, &c.name, &tz));
                let Ok(v) = v else {
                    if pass == 1 {
                        plain.push(json!({"_err": true}));
                    }
                    continue;
                };
                let (mut j, a2, b2) = counted(|| to_json(&v));
                let before = j.clone();
                let ((), a3, b3) = counted(|| normalize(&mut j));
                if pass == 1 {
                    ra += a1;
                    rb += b1;
                    ja += a2;
                    jb += b2;
                    na += a3;
                    nb += b3;
                    ok += 1;
                    plain.push(scrub(before));
                    normed.push(scrub(j));
                }
            }
        }
        if ok == 0 {
            eprintln!("{}: no sample ran", c.name);
            continue;
        }
        let digest = |v: &Vec<Json>| {
            format!(
                "{:016x}",
                xxhash_rust::xxh3::xxh3_64(serde_json::to_string(v).unwrap().as_bytes())
            )
        };
        if let Some(g) = golden {
            std::fs::create_dir_all(g).unwrap();
            std::fs::write(
                g.join(format!("{}__{}.json", c.group, c.name)),
                serde_json::to_string_pretty(&json!({"plain": plain, "normalized": normed}))
                    .unwrap(),
            )
            .unwrap();
        }
        // Timed loop: per-event, per-stage.
        let (mut tr, mut tj, mut tn, mut te) = (vec![], vec![], vec![], vec![]);
        let warm = Instant::now() + Duration::from_millis(ms / 5);
        while Instant::now() < warm {
            for s in &c.samples {
                let _ = black_box(resolve(&p, s, &c.name, &tz).map(|v| {
                    let mut j = to_json(&v);
                    normalize(&mut j);
                    j
                }));
            }
        }
        let end = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < end {
            for s in &c.samples {
                let t0 = Instant::now();
                let v = resolve(&p, s, &c.name, &tz);
                let t1 = Instant::now();
                let Ok(v) = v else { continue };
                let mut j = to_json(&v);
                let t2 = Instant::now();
                normalize(&mut j);
                let t3 = Instant::now();
                black_box((&v, &j));
                tr.push((t1 - t0).as_nanos() as u64);
                tj.push((t2 - t1).as_nanos() as u64);
                tn.push((t3 - t2).as_nanos() as u64);
                te.push((t2 - t0).as_nanos() as u64);
            }
        }
        let mean = |v: &Vec<u64>| v.iter().sum::<u64>() as f64 / v.len() as f64 / 1000.0;
        let (mr, mj, mn, me) = (mean(&tr), mean(&tj), mean(&tn), mean(&te));
        println!(
            "{}",
            json!({
            "kind":"hot","group":c.group,"name":c.name,"samples":c.samples.len(),"ok":ok,"events":te.len(),"avg_bytes":bytes,"vrl_bytes":c.vrl.len(),
            "compile_ms":compile_ms,"eps":1e6/me,"mb_s":bytes as f64/me,
            "us_mean":me,"us_p50":pct(&mut te,0.5),"us_p95":pct(&mut te,0.95),"us_p99":pct(&mut te,0.99),
            "resolve_us":mr,"to_json_us":mj,"normalize_us":mn,"normalize_p99":pct(&mut tn,0.99),
            "resolve_allocs":ra/ok,"resolve_kb":rb as f64/ok as f64/1024.0,"json_allocs":ja/ok,"json_kb":jb as f64/ok as f64/1024.0,
            "norm_allocs":na/ok,"norm_kb":nb as f64/ok as f64/1024.0,
            "digest_plain":digest(&plain),"digest_norm":digest(&normed)})
        );
    }
    println!(
        "{}",
        json!({"kind":"registry_compile","parsers":n_shipped,"total_ms_serial":tot_compile})
    );
}

fn forge(repo: &Path, filter: Option<&str>) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let re = regex::Regex::new(filter.unwrap_or("^(01|03|04|07|10|11|20|23|24|29|37)_")).unwrap();
    for (name, s) in feeds(repo).into_iter().filter(|(n, _)| re.is_match(n)) {
        let mut runs = Vec::new();
        let mut art = None;
        for _ in 0..2 {
            // Kept programs would make every run after the first look free.
            ocsf_forge::verifier::forget_shared_programs();
            let t = Instant::now();
            art = rt
                .block_on(ForgeEngine::offline(ForgeConfig::default()).forge(&s, None))
                .ok();
            runs.push(t.elapsed().as_secs_f64() * 1e3);
        }
        let t = Instant::now();
        black_box(ocsf_forge::profiler::profile_samples(&s));
        let profile_ms = t.elapsed().as_secs_f64() * 1e3;
        let Some(a) = art else {
            println!("{}", json!({"kind":"forge","name":name,"error":true}));
            continue;
        };
        let t = Instant::now();
        let _ = black_box(ocsf_forge::vrl_compiler::compile_ir_to_vrl(&a.ir));
        let lower_ms = t.elapsed().as_secs_f64() * 1e3;
        let t = Instant::now();
        let _ = black_box(compile_vrl_safe(&a.parser_vrl));
        let vrl_ms = t.elapsed().as_secs_f64() * 1e3;
        println!(
            "{}",
            json!({"kind":"forge","name":name,"samples":s.len(),"forge_ms_cold":runs[0],"forge_ms_warm":runs[1],"profile_ms":profile_ms,"lower_ms":lower_ms,"vrl_compile_ms":vrl_ms,"vrl_bytes":a.parser_vrl.len(),"rounds":a.rounds_used,"passed":a.verification.passed})
        );
    }
}

/// Compile-cost experiment: time the VRL compile of each parser as is, with N unused locals
/// added in front (type state gets larger, program logic unchanged), and parse-only.
fn compile_cost(repo: &Path, filter: &str, cache: Option<&Path>) {
    let re = regex::Regex::new(filter).unwrap();
    let mut cases = shipped(repo);
    if cache.is_some() {
        cases.extend(etch_cases(repo, cache));
    }
    for c in cases.into_iter().filter(|c| re.is_match(&c.name)) {
        let locals: std::collections::BTreeSet<&str> =
            regex::Regex::new(r"(?m)(?:^|[;{]\s*|\s)([a-z_]\w*)(?:, ?\w+)? = ")
                .unwrap()
                .captures_iter(&c.vrl)
                .map(|m| m.get(1).unwrap().as_str())
                .collect();
        let ms = |src: &str| {
            let t = Instant::now();
            let ok = compile_vrl_safe(src).is_ok();
            (t.elapsed().as_secs_f64() * 1e3, ok)
        };
        let pad = |n: usize| {
            format!(
                "{}{}",
                (0..n)
                    .map(|i| format!("_zpad{i} = {{\"a\": 1, \"b\": \"x\"}}\n"))
                    .collect::<String>(),
                c.vrl
            )
        };
        let t = Instant::now();
        let _ = black_box(vrl::parser::parse(&c.vrl));
        let parse = t.elapsed().as_secs_f64() * 1e3;
        // Padding multiplies compile time, so only parsers that are quick as shipped get it.
        let base = ms(&c.vrl);
        let (p50, p200) = if base.0 < 400.0 {
            (ms(&pad(50)), ms(&pad(200)))
        } else {
            ((f64::NAN, true), (f64::NAN, true))
        };
        println!(
            "{}",
            json!({"kind":"compile_cost","group":c.group,"name":c.name,"bytes":c.vrl.len(),"locals":locals.len(),"parse_ms":parse,
            "compile_ms":base.0,"plus50_ms":p50.0,"plus200_ms":p200.0,"ok":base.1&&p50.1&&p200.1})
        );
    }
}

/// Segment costs of the rendered `<parser>_ocsf_prepare` remap: the program is cut before each
/// top-level `# ` comment and every prefix is timed on the parser's real output; the difference
/// between neighbours is what that segment costs per event.
fn prepare(repo: &Path, rendered: &Path, names: &str, ms: u64) {
    let tz = TimeZone::parse("UTC").unwrap();
    let fns = vrl::stdlib::all();
    for c in shipped(repo)
        .into_iter()
        .filter(|c| names.split(',').any(|n| n == c.name))
    {
        let toml = std::fs::read_to_string(rendered.join(format!("parsers/{}_ocsf.toml", c.name)))
            .unwrap();
        let body = &toml[toml.find("_ocsf_prepare]").unwrap()..];
        let a = body.find("source = \'\'\'").unwrap() + 12;
        let src = &body[a..a + body[a..].find("\'\'\'").unwrap()];
        let parser = compile_vrl_safe(&c.vrl).unwrap().into_program().unwrap();
        let evs: Vec<Vrl> = c
            .samples
            .iter()
            .filter_map(|s| resolve(&parser, s, &c.name, &tz).ok())
            .collect();
        let mut cuts: Vec<usize> = src
            .match_indices("\n# ")
            .map(|(i, _)| i + 1)
            .filter(|i| {
                let prev = src[..*i - 1].rsplit('\n').next().unwrap();
                !prev.starts_with("# ")
            })
            .collect();
        cuts.push(src.len());
        let mut rows = Vec::new();
        let mut last = 0.0;
        let mut from = 0;
        for cut in cuts {
            let Ok(p) = vrl::compiler::compile(&src[..cut], &fns) else {
                continue;
            };
            let mut rt = Runtime::default();
            let mut best = f64::MAX;
            let mut allocs = 0;
            for _ in 0..3 {
                let (mut n, mut spent) = (0u64, Duration::ZERO);
                let end = Instant::now() + Duration::from_millis(ms);
                while Instant::now() < end {
                    for e in &evs {
                        let mut meta = vrl::value::ObjectMap::new();
                        meta.insert("source_type".into(), Vrl::from(c.name.as_str()));
                        let mut t = TargetValue {
                            value: e.clone(),
                            metadata: Vrl::Object(meta),
                            secrets: Secrets::new(),
                        };
                        let t0 = Instant::now();
                        let _ = black_box(rt.resolve(&mut t, &p.program, &tz));
                        spent += t0.elapsed();
                        rt.clear();
                        n += 1;
                    }
                }
                best = best.min(spent.as_secs_f64() * 1e6 / n as f64);
            }
            for e in &evs {
                let mut t = TargetValue {
                    value: e.clone(),
                    metadata: Vrl::Object(Default::default()),
                    secrets: Secrets::new(),
                };
                allocs += counted(|| rt.resolve(&mut t, &p.program, &tz)).1;
                rt.clear();
            }
            let title = src[from..cut]
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .chars()
                .take(70)
                .collect::<String>();
            rows.push(json!({"segment":title,"us":best-last,"cum_us":best,"cum_allocs":allocs/evs.len().max(1) as u64}));
            last = best;
            from = cut;
        }
        println!(
            "{}",
            json!({"kind":"prepare","name":c.name,"events":evs.len(),"total_us":last,"segments":rows})
        );
    }
}

/// Compile-result fingerprint: warnings, the final event type and the parsed output of every
/// parser, plus the diagnostics of deliberately broken variants. Equal lines from two builds
/// (for example stock and patched VRL) mean equal compile results.
fn fingerprint(repo: &Path, cache: Option<&Path>, part: (usize, usize)) {
    let fns = vrl::stdlib::all();
    let tz = TimeZone::parse("UTC").unwrap();
    let h = |s: &str| format!("{:016x}", xxhash_rust::xxh3::xxh3_64(s.as_bytes()));
    let mut cases = shipped(repo);
    cases.extend(etch_cases(repo, cache));
    for (i, c) in cases.iter().enumerate() {
        if i % part.1 != part.0 {
            continue;
        }
        let sig = |src: &str| match vrl::compiler::compile(src, &fns) {
            Ok(r) => format!(
                "ok warnings={} type={}",
                h(&format!("{:?}", r.warnings)),
                h(&format!(
                    "{:?}",
                    r.program.final_type_info().state.external.target_kind()
                ))
            ),
            Err(d) => {
                let t = vrl::diagnostic::Formatter::new(src, d).to_string();
                format!(
                    "err {} {}",
                    t.lines()
                        .find(|l| l.contains("error["))
                        .unwrap_or("?")
                        .trim(),
                    h(&t.lines()
                        .filter(|l| !l.contains("did you mean"))
                        .collect::<Vec<_>>()
                        .join("\n"))
                )
            }
        };
        // Variants that must fail or warn: an unhandled fallible call, a type error late in the
        // program (it sees the whole accumulated state), and an undefined variable.
        let bad = [
            format!("{}\nzz = parse_json(.message)", c.vrl),
            format!("{}\nzz = upcase(.)", c.vrl),
            format!("{}\n.x = zz_undefined", c.vrl),
            format!("{}\nzz = string!(\"a\") ?? \"b\"", c.vrl),
        ];
        let out = match compile_vrl_safe(&c.vrl).and_then(CompiledVrl::into_program) {
            Err(_) => "none".into(),
            Ok(p) => c
                .samples
                .iter()
                .map(|s| {
                    // Mask what depends on the clock or on uuid_v4: a leaf that differs between two runs.
                    let run = || {
                        resolve(&p, s, &c.name, &tz)
                            .map(|v| scrub(to_json(&v)))
                            .unwrap_or(json!("_err"))
                    };
                    let a = run();
                    std::thread::sleep(Duration::from_millis(2));
                    let b = run();
                    fn mask(a: &Json, b: &Json) -> Json {
                        match (a, b) {
                            (Json::Object(x), Json::Object(y)) => Json::Object(
                                x.iter()
                                    .map(|(k, v)| {
                                        (k.clone(), mask(v, y.get(k).unwrap_or(&Json::Null)))
                                    })
                                    .collect(),
                            ),
                            (Json::Array(x), Json::Array(y)) if x.len() == y.len() => {
                                Json::Array(x.iter().zip(y).map(|(v, w)| mask(v, w)).collect())
                            }
                            _ if a == b => a.clone(),
                            _ => json!("_volatile"),
                        }
                    }
                    h(&mask(&a, &b).to_string())[..8].to_string()
                })
                .collect::<Vec<_>>()
                .join(","),
        };
        println!("{} {} | {} | out={}", c.group, c.name, sig(&c.vrl), out);
        for (n, b) in bad.iter().enumerate() {
            println!("{} {}   variant{n} {}", c.group, c.name, sig(b));
        }
    }
}

fn main() {
    // It times the library itself, also on hand-written programs.
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let a: Vec<String> = std::env::args().collect();
    let repo = PathBuf::from(&a[2]);
    let opt = |k: &str| a.iter().position(|x| x == k).map(|i| a[i + 1].as_str());
    let part = {
        let v: Vec<usize> = opt("--part")
            .unwrap_or("0/1")
            .split('/')
            .map(|x| x.parse().unwrap())
            .collect();
        (v[0], v[1])
    };
    match a[1].as_str() {
        "hot" => hot(
            &repo,
            opt("--ms").map_or(250, |s| s.parse().unwrap()),
            opt("--filter"),
            opt("--golden-out").map(Path::new),
            opt("--etch-cache").map(Path::new),
            opt("--group"),
            part,
        ),
        "cache" => {
            etch_cases(&repo, opt("--etch-cache").map(Path::new));
        }
        "samples" => {
            let name = a[3].as_str();
            let case = shipped(&repo).into_iter().find(|c| c.name == name).expect("shipped parser");
            println!("{}", json!(case.samples));
        }
        "compile" => compile_cost(
            &repo,
            opt("--filter")
                .unwrap_or("^(crowdstrike_falcon|sysmon_xml|zeek|okta|aws_cloudtrail|cisco_asa)$"),
            opt("--etch-cache").map(Path::new),
        ),
        "prepare" => prepare(
            &repo,
            Path::new(opt("--rendered").unwrap()),
            opt("--names").unwrap_or("okta,aws_cloudtrail,cisco_asa"),
            60,
        ),
        "fingerprint" => fingerprint(&repo, opt("--etch-cache").map(Path::new), part),
        "forge" => forge(&repo, opt("--filter")),
        other => panic!("unknown mode {other}"),
    }
}
