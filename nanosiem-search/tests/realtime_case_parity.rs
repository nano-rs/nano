// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6343: `CONTAINS`, `STARTSWITH` and `ENDSWITH` must find the same events in a real-time
//! rule as in a search. The search side runs the shipped path: the adapter's plan over segments
//! on disk. The rule side loads every filter into one real-time engine, so the literal
//! prefilter that rules share is tested too.

use nano_spool::detection::{Tier0DetectionEngine, Tier0RuleSpec};
use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
use nano_spool::storage::{SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use nanosiem_core::query::parse_query;
use nanosiem_search::nano_ocsf::adapter::compile_core_query;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;

const BASE: i64 = 1_790_000_000_000;

type Found = BTreeSet<usize>;

fn record(i: usize, extra: &Value) -> OcsfRecord {
    let t = BASE + i as i64 * 1000;
    let mut payload = json!({
        "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": t,
        "metadata": { "uid": i.to_string(), "version": "1.10.0", "log_source": "parity" },
    });
    for (k, v) in extra.as_object().unwrap() {
        payload[k.as_str()] = v.clone();
    }
    OcsfRecord {
        id: mint_uuidv8(t, 1007, 1, i as u64),
        event_time_ms: t,
        ingest_time_ms: t + 5,
        class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "parity".into(),
        wire_bytes: payload.to_string().len(),
        payload,
        matched_rule_ids: Vec::new(),
    }
}

/// Text a command line can hold: mixed case, letters whose lowercase is another letter or
/// longer, and characters that mean something in LIKE, in wildcards and in a regex.
const TEXTS: &[&str] = &[
    "PowerShell.exe -NoP", "powershell.exe -nop", "POWERSHELL.EXE -NOP", "run PowerShell", "C:\\Win\\PowerShell",
    "cmd.exe", "x", "", "CAFÉ PowerShell", "café", "É", "é", "İstanbul", "istanbul", "i\u{307}stanbul", "ISTANBUL",
    "ıstanbul", "Straße", "STRASSE", "STRAẞE", "\u{212A}elvin", "kelvin", "KELVIN", "\u{17F}vchost", "svchost",
    "ΣΑΣ", "σας", "50% OFF", "50x off", "A_B", "a_b", "axb", "A*B", "a*b", "C:\\DIR\\Sub", "c:\\dir\\sub", "\\MSSE-12",
    "a.B", "a+B", "line one\nLINE TWO", "[\"X\"]", "null", "123", "ÀÉ 5",
];

fn events() -> Vec<Value> {
    let mut out: Vec<Value> = TEXTS.iter().map(|t| json!({ "process": { "cmd_line": t }, "unmapped": { "v": t } })).collect();
    out.extend([
        json!({}),
        json!({ "process": { "cmd_line": null }, "unmapped": { "v": null } }),
        json!({ "unmapped": { "v": 123 } }),
        json!({ "unmapped": { "v": 5.5 } }),
        json!({ "unmapped": { "v": true } }),
        json!({ "unmapped": { "v": ["PowerShell", "cmd"] } }),
        json!({ "unmapped": { "v": ["cmd", "CAFÉ"] } }),
        json!({ "unmapped": { "v": [] } }),
        json!({ "unmapped": { "v": { "K": "PowerShell" } } }),
        json!({ "file": { "hashes": [{ "value": "ABCdef" }, { "value": "123É" }] } }),
        json!({ "file": { "hashes": [{ "value": "abcDEF" }] } }),
    ]);
    out
}

struct Bench {
    records: Vec<OcsfRecord>,
    segments: Vec<Arc<SegmentReader>>,
    engine: QueryEngine,
    dir: std::path::PathBuf,
}

impl Bench {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nan6343_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let records: Vec<_> = events().iter().enumerate().map(|(i, e)| record(i, e)).collect();
        // Text only, then mixed types: a column of one type and one read back from JSON.
        let segments = [&records[..TEXTS.len()], &records[TEXTS.len()..]]
            .iter()
            .enumerate()
            .map(|(i, part)| {
                let path = dir.join(format!("{i}.seg"));
                let config = WriterConfig { segment_id: i.to_string(), tenant_id: "acme".into(), ..WriterConfig::default() };
                write_segment_atomic_with_sidecar(&path, part.to_vec(), config).unwrap();
                Arc::new(SegmentReader::open_local(&path).unwrap())
            })
            .collect();
        let engine = QueryEngine::new(DuckDbConfig { memory_limit: "256MB".into(), threads: 2, ..DuckDbConfig::default() });
        Self { records, segments, engine, dir }
    }

    /// The events a search finds.
    fn search(&self, query: &str) -> Result<Found, String> {
        let compiled = compile_core_query(query, None, BASE)?;
        if !compiled.duckdb_stages.is_empty() || !compiled.post_stages.is_empty() {
            return Err("runs outside the engine".into());
        }
        let scope = RbacScope { tenant_id: Some("acme".into()), allowed_source_type_ids: None, denied_source_type_ids: Vec::new(), segment_row_masks: None };
        let (result, _) = self.engine.execute_plan(&compiled.plan, &self.segments, &scope).map_err(|e| format!("{e:#}"))?;
        Ok(result.rows.iter().map(|row| row["metadata.uid"].as_str().unwrap().parse().unwrap()).collect())
    }

    /// The events every rule finds, with all rules in one engine.
    fn rules(&self, queries: &[String]) -> Vec<Result<Found, String>> {
        let specs = queries.iter().enumerate().map(|(i, q)| Tier0RuleSpec {
            rule_id: i as u32,
            rule_uid: i.to_string(),
            name: q.clone(),
            tenant_id: None,
            npl_query: q.clone(),
            class_uid_hint: None,
            severity: "low".into(),
            enabled: true,
        });
        let (engine, report) = Tier0DetectionEngine::with_rules(specs.collect()).unwrap();
        assert_eq!(report.skipped_tier1, 0);
        let mut out = vec![Ok(Found::new()); queries.len()];
        for error in &report.errors {
            out[error.rule_id as usize] = Err(error.error.clone());
        }
        for hit in engine.evaluate_batch(&self.records) {
            out[hit.rule_id as usize].as_mut().unwrap().insert(hit.record_index);
        }
        out
    }

    fn shown(&self, found: &Found) -> Vec<String> {
        found.iter().map(|&i| self.records[i].payload.to_string().split_once("\"process\"").map_or_else(|| format!("#{i}"), |(_, t)| t.to_string())).collect()
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const NEEDLES: &[&str] = &[
    "PowerShell", "powershell", "POWERSHELL", "shell.EXE", "é", "É", "caf\u{c9}", "İ", "i\u{307}", "istan", "ß", "ẞ", "ss",
    "\u{212A}", "k", "Kelvin", "\u{17F}", "svc", "σ", "Σ", "ς", "", "%", "0% o", "_", "A_B", "A*B", "a.b", "A+b", "X", "\\", "\\\\MSSE-",
    "\\DIR\\", "c:\\\\dir", "[", "\",\"", "123", "5", "5.5", "TRUE", "null", "BCD", "e t",
];

/// The text a needle of [`NEEDLES`] stands for, when that needs no reading of escapes.
fn plain(needle: &str) -> bool {
    !needle.contains('\\')
}

#[test]
fn contains_startswith_and_endswith_find_the_same_in_rules_and_searches() {
    let bench = Bench::new("table");
    let mut queries = Vec::new();
    let mut wanted: Vec<Option<Found>> = Vec::new();
    for op in ["CONTAINS", "STARTSWITH", "ENDSWITH"] {
        for needle in NEEDLES {
            let quoted = if needle.contains('"') { format!("'{needle}'") } else { format!("\"{needle}\"") };
            for field in ["process.cmd_line", "unmapped.v", "file.hashes.value"] {
                // A rule also reads a list of values as its JSON text, a search does not.
                if field == "file.hashes.value" && ["[", "\",\""].contains(needle) {
                    continue;
                }
                // What "ignore case" means, written out for text: both sides in lowercase.
                let yes: Found = bench
                    .records
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| {
                        let value = r.payload["process"]["cmd_line"].as_str().unwrap_or("").to_lowercase();
                        let needle = needle.to_lowercase();
                        match op {
                            "CONTAINS" => value.contains(&needle),
                            "STARTSWITH" => value.starts_with(&needle),
                            _ => value.ends_with(&needle),
                        }
                    })
                    .map(|(i, _)| i)
                    .collect();
                let no: Found = (0..bench.records.len()).filter(|i| !yes.contains(i)).collect();
                for (filter, found) in [
                    (format!("{field} {op} {quoted}"), &yes),
                    (format!("{field} NOT {op} {quoted}"), &no),
                    (format!("NOT {field} {op} {quoted}"), &no),
                    (format!("({field} {op} {quoted} OR {field} {op} \"nothing has this\")"), &yes),
                ] {
                    for query in [
                        format!("class_uid=1007 {filter}"),
                        format!("class_uid=1007 | where {filter}"),
                        format!("class_uid=1007 | eval one=1 | where {filter}"),
                    ] {
                        queries.push(query);
                        wanted.push((field == "process.cmd_line" && plain(needle)).then(|| found.clone()));
                    }
                }
            }
        }
    }
    let rules = bench.rules(&queries);
    let mut wrong = Vec::new();
    for ((query, rule), wanted) in queries.iter().zip(&rules).zip(&wanted) {
        // The main parser reads all of these, so the rule parser has no part in the search.
        parse_query(query).unwrap_or_else(|e| panic!("{query}: {e:?}"));
        let search = bench.search(query);
        if search != *rule {
            let show = |r: &Result<Found, String>| r.as_ref().map(|f| bench.shown(f)).map_err(Clone::clone);
            wrong.push(format!("{query}\n  search {:?}\n  rule   {:?}", show(&search), show(rule)));
        } else if let Some(wanted) = wanted {
            if search.as_ref() != Ok(wanted) {
                wrong.push(format!("{query}: both find {search:?}, not {wanted:?}"));
            }
        }
    }
    println!("{} filters over {} events, {} differ", queries.len(), bench.records.len(), wrong.len());
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), queries.len(), wrong.join("\n"));
}

/// Every way to write such a filter, and whether it ignores case in a search and in a rule.
#[test]
fn case_in_every_spelling() {
    let bench = Bench::new("spellings");
    let f = "process.cmd_line";
    let mut rows = Vec::new();
    for (name, filter) in [
        ("CONTAINS", format!("{f} CONTAINS \"SHELL\"")),
        ("STARTSWITH", format!("{f} STARTSWITH \"POWER\"")),
        ("ENDSWITH", format!("{f} ENDSWITH \"NOP\"")),
        ("NOT CONTAINS", format!("{f} NOT CONTAINS \"SHELL\"")),
        ("NOT STARTSWITH", format!("{f} NOT STARTSWITH \"POWER\"")),
        ("NOT ENDSWITH", format!("{f} NOT ENDSWITH \"NOP\"")),
        ("LIKE", format!("{f} LIKE \"%SHELL%\"")),
        ("contains()", format!("contains({f}, \"SHELL\")")),
        ("startswith()", format!("startswith({f}, \"POWER\")")),
        ("starts_with()", format!("starts_with({f}, \"POWER\")")),
        ("endswith()", format!("endswith({f}, \"NOP\")")),
        ("ends_with()", format!("ends_with({f}, \"NOP\")")),
        ("icontains()", format!("icontains({f}, \"SHELL\")")),
        ("like()", format!("like({f}, \"%SHELL%\")")),
        ("match()", format!("match({f}, \"SHELL\")")),
        ("=\"*x*\"", format!("{f}=\"*SHELL*\"")),
        ("=\"x*\"", format!("{f}=\"POWER*\"")),
        ("=", format!("{f}=\"CAFé\"")),
        ("!=", format!("{f}!=\"CAFé\"")),
        ("IN", format!("{f} IN (\"CAFé\", \"CMD.exe\")")),
        ("=/x/", format!("{f}=/SHELL/")),
        ("lower() CONTAINS", format!("lower({f}) CONTAINS \"SHELL\"")),
        ("icontains", format!("{f} icontains \"SHELL\"")),
        ("CONTAINS next to icontains", format!("{f} CONTAINS \"SHELL\" AND {f} icontains \"power\"")),
        ("CONTAINS in elem()", format!("elem(file.hashes, value CONTAINS \"DEF\")")),
        ("CONTAINS next to elem()", format!("file.hashes.value CONTAINS \"ABCDEF\" AND elem(file.hashes, value=*)")),
        ("CONTAINS in if()", format!("if({f} CONTAINS \"SHELL\", 1, 0)=1")),
        ("contains() in if()", format!("if(contains({f}, \"SHELL\"), 1, 0)=1")),
    ] {
        for (place, query) in [("search", format!("class_uid=1007 {filter}")), ("where", format!("class_uid=1007 | where {filter}"))] {
            rows.push((format!("{name} | {place}"), query));
        }
    }
    let queries: Vec<String> = rows.iter().map(|(_, q)| q.clone()).collect();
    let rules = bench.rules(&queries);
    let mut differ = Vec::new();
    for ((name, query), rule) in rows.iter().zip(rules) {
        let search = bench.search(query);
        let short = |r: &Result<Found, String>| match r {
            Ok(found) => format!("{found:?}"),
            Err(e) => format!("no: {}", e.lines().next().unwrap_or("").chars().take(70).collect::<String>()),
        };
        println!("SPELLING {name} | {} | {}", short(&search), short(&rule));
        if search.as_ref().ok() != rule.as_ref().ok() {
            differ.push(name.clone());
        }
    }
    // Open on NAN-6343, none of them about `CONTAINS`, `STARTSWITH` or `ENDSWITH` and case.
    let known = [
        // A search does not know these functions; a rule does, and looks at case.
        "contains() | where", "startswith() | where", "starts_with() | where", "endswith() | where", "ends_with() | where",
        "CONTAINS in if() | where", "contains() in if() | where",
        // A rule reads functions only after `where`; `lower(f)` before it becomes keywords.
        "like() | search", "match() | search", "lower() CONTAINS | search",
        // A search reads the word `icontains` as a keyword and finds nothing.
        "icontains | search", "icontains | where", "CONTAINS next to icontains | search", "CONTAINS next to icontains | where",
    ];
    assert_eq!(BTreeSet::from_iter(differ.iter().map(String::as_str)), BTreeSet::from(known));
}
