// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6310: every event that ingest accepts can be read back after a crash, after compaction
//! and by queries, whatever its shape; and the limits that guarantee it never touch real data.
//!
//! Uses the public API only, so the same file also runs against an older version of the crate:
//! `NAN6310_WRITE_DIR=<dir>` writes one segment per case, `NAN6310_READ_DIR=<dir>` reads them.

use nano_spool::ingest::EnrichmentGrant;
use nano_spool::query::{parse_and_optimize, DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::{
    compact_l0_segments, compact_l1_segments, read_all_records_from_segment,
    write_segment_atomic_with_sidecar, LiveIngestConfig, LiveIngestPipeline, ManifestCoordinator,
    ManifestSegmentEntry, SegmentManifest, WalWriter, TIER_L0, TIER_L1, TIER_L2,
};
use nano_spool::storage::{SegmentReader, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

const TS: i64 = 1_790_000_000_000;

fn rec_from(n: u64, source_type_id: u16, source_type: &str, payload: Value) -> OcsfRecord {
    let ts = TS + n as i64;
    OcsfRecord {
        id: mint_uuidv8(ts, 1007, source_type_id, n),
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id,
        source_type: source_type.to_string(),
        wire_bytes: 0,
        payload,
        matched_rule_ids: Vec::new(),
    }
}

fn rec(n: u64, mut payload: Value) -> OcsfRecord {
    payload["raw_data"] = json!(format!("raw-{n}"));
    payload["class_uid"] = json!(1007);
    rec_from(n, 1, "nan6310", payload)
}

fn nested_arrays(levels: usize) -> Value {
    let mut v = json!([{ "leaf": "bottom" }]);
    for _ in 1..levels {
        v = json!([{ "n": v, "tag": "t" }]);
    }
    v
}

fn nested_objects(levels: usize) -> Value {
    let mut v = json!("core");
    for _ in 0..levels {
        v = json!({ "k": v });
    }
    v
}

/// Payload shapes that v2.7.6 stored wrongly, or in a segment it could not open again.
fn hostile_cases() -> Vec<(&'static str, Vec<Value>)> {
    let long = "x".repeat(5_000);
    let mut cases: Vec<(&'static str, Vec<Value>)> = vec![
        ("bracket_key_object", vec![json!({ "a[]": { "b": [1, 2] } })]),
        ("bracket_key_array", vec![json!({ "a[]": [1, { "x": "y" }] })]),
        (
            "bracket_key_in_element",
            vec![json!({ "arr": [{ "k[]": [1] }, { "k[]": { "z": [{ "q": 1 }] } }, { "ok": 1 }] })],
        ),
        (
            "bracket_key_collision",
            vec![
                json!({ "a": [{ "b": ["nested"] }, { "b": ["second"] }] }),
                json!({ "a[]": { "b": ["flat"] } }),
                json!({ "a": [{ "b": ["again"] }], "a[]": { "b": ["both"] } }),
            ],
        ),
        (
            "bracket_key_collision_flat_first",
            vec![
                json!({ "a[]": { "b": ["flat"] }, "ok": [{ "x": 1 }] }),
                json!({ "a": [{ "b": ["nested"] }, { "b": ["second"] }, { "c": 1 }] }),
                json!({ "ok": [{ "x": 2 }] }),
            ],
        ),
        (
            "bracket_key_collision_many",
            (0..600)
                .map(|i| match i % 3 {
                    0 => json!({ "a[]": { "b": [i, i + 1] }, "ok": [{ "x": i }] }),
                    1 => json!({ "a": [{ "b": [i] }, { "b": [i, { "z": i }] }], "ok": [{ "x": i }] }),
                    _ => json!({ "ok": [{ "x": i }], "s": format!("needle{i}") }),
                })
                .collect(),
        ),
        // Here the offsets of the mixed array do not fit together any more.
        (
            "bracket_key_collision_uneven",
            (0..300)
                .map(|i| match i % 3 {
                    0 => json!({ "a[]": { "b": [i] }, "ok": [{ "x": i }] }),
                    1 => json!({ "a": (0..20).map(|j| json!({ "b": [j] })).collect::<Vec<_>>(), "ok": [{ "x": i }] }),
                    _ => json!({ "ok": [{ "x": i }], "s": format!("needle{i}") }),
                })
                .collect(),
        ),
        ("only_brackets", vec![json!({ "[]": { "[]": [{ "[]": [1] }] } })]),
        ("deep_arrays_17", vec![json!({ "n": nested_arrays(17), "plain": [{ "a": 1 }] })]),
        ("deep_arrays_40", vec![json!({ "n": nested_arrays(40) })]),
        (
            "long_names",
            vec![json!({
                long.clone(): 1,
                "obj": { long.clone(): "v" },
                "arr": [{ long.clone(): "leaf", "short": 1 }],
                "arr2": [{ long.clone(): [{ "x": 1 }] }],
            })],
        ),
    ];
    // Shredded `unmapped.*` arrays need the path on several rows.
    cases.push((
        "bracket_key_unmapped",
        (0..70).map(|i| json!({ "unmapped": { "u[]": { "v": [i, { "w": i }] } } })).collect(),
    ));
    cases.push((
        "many_nested_arrays",
        vec![json!({ "arr": (0..3_000).map(|i| json!({ format!("n{i}"): [i] })).collect::<Vec<_>>() })],
    ));
    cases.push((
        "sparse_elements",
        (0..8)
            .map(|r| {
                json!({ format!("arr{r}"): (0..5_000)
                    .map(|i| json!({ format!("k{i}"): i }))
                    .collect::<Vec<_>>() })
            })
            .collect(),
    ));
    cases
}

/// The largest shapes real sources send. They must keep their columns.
fn realistic_cases() -> Vec<(&'static str, Vec<Value>)> {
    let cloudtrail = |i: usize| {
        json!({
            "eventVersion": "1.08", "eventName": "AssumeRole", "awsRegion": "us-east-1",
            "eventID": format!("{i:08x}-1111-2222-3333-444444444444"),
            "sourceIPAddress": format!("203.0.113.{}", i % 250),
            "userIdentity": { "type": "AssumedRole", "arn": format!("arn:aws:sts::1:role/r{i}"),
                "sessionContext": { "attributes": { "mfaAuthenticated": "false" } } },
            "requestParameters": { format!("param{}", i % 60): "v", "roleArn": "arn:aws:iam::1:role/x" },
            "resources": [{ "ARN": format!("arn:{i}"), "type": "AWS::IAM::Role" }, { "ARN": "b" }],
            "userAgent": "aws-sdk-go/1.44.0 (go1.19; linux; amd64) S3Manager ".repeat(9),
        })
    };
    let wrapped = json!({ "Records": (0..5_000).map(cloudtrail).collect::<Vec<_>>() });
    assert!(wrapped.to_string().len() > 5 * 1024 * 1024 - 1_000_000);
    vec![
        ("cloudtrail_wrapped_5mib", vec![wrapped]),
        (
            "ten_thousand_elements",
            vec![json!({
                "ids": (0..10_000).collect::<Vec<_>>(),
                "rows": (0..10_000).map(|i| json!({ "name": format!("n{i}"), "v": i })).collect::<Vec<_>>(),
            })],
        ),
        (
            "nested_five_levels",
            (0..200)
                .map(|i| json!({ "resources": [{ "containers": [{ "ports": [{ "rules": [{ "cidrs":
                    ["10.0.0.0/8", format!("10.0.{i}.0/24")] }] }] }] }] }))
                .collect(),
        ),
        (
            "observables_full_stripe",
            (0..8_192)
                .map(|i| json!({ "observables": (0..10).map(|j| json!({
                    "name": "src_endpoint.ip", "type_id": 2, "value": format!("10.0.{j}.{}", i % 250)
                })).collect::<Vec<_>>() }))
                .collect(),
        ),
    ]
}

fn records(payloads: &[Value]) -> Vec<OcsfRecord> {
    payloads.iter().enumerate().map(|(i, p)| rec(i as u64, p.clone())).collect()
}

fn read_dir_records(dir: &Path) -> BTreeMap<String, Value> {
    let manifest = SegmentManifest::load(dir).unwrap().unwrap();
    let mut out = BTreeMap::new();
    for e in &manifest.segments {
        let rdr = SegmentReader::open_local(dir.join(&e.file_name)).unwrap();
        for r in read_all_records_from_segment(&rdr).unwrap() {
            let raw = r.payload["raw_data"].as_str().unwrap().to_string();
            assert!(out.insert(raw, r.payload).is_none(), "duplicate row");
        }
    }
    out
}

fn assert_same(case: &str, stage: &str, expected: &[OcsfRecord], got: &BTreeMap<String, Value>) {
    assert_eq!(got.len(), expected.len(), "{case} after {stage}: row count");
    for r in expected {
        let raw = r.payload["raw_data"].as_str().unwrap();
        let g = got.get(raw).unwrap_or_else(|| panic!("{case} after {stage}: {raw} is missing"));
        for (k, v) in r.payload.as_object().unwrap() {
            assert!(
                g.get(k) == Some(v),
                "{case} after {stage}: field {:.60} of {raw} changed",
                k
            );
        }
    }
}

fn cfg_for(dir: &Path) -> LiveIngestConfig {
    let mut cfg = LiveIngestConfig::new(dir);
    cfg.flush_rows = 65_536;
    cfg.flush_secs = 3600;
    cfg.wal_enabled = true;
    cfg.compact_threshold = 0;
    cfg.l2_compact_threshold = 0;
    cfg.retention_days = 0;
    cfg.disk_pressure.high_water_pct = 0;
    cfg.disk_pressure.emergency_pause_pct = 0;
    cfg
}

fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for ent in std::fs::read_dir(src).unwrap().filter_map(Result::ok) {
        let (p, d) = (ent.path(), dst.join(ent.file_name()));
        if p.is_dir() {
            copy_tree(&p, &d);
        } else {
            let _ = std::fs::copy(&p, &d);
        }
    }
}

/// Acknowledge `recs`, "crash" before anything is flushed, boot from the crash image.
fn ingest_crash_boot(recs: &[OcsfRecord], root: &Path) -> std::path::PathBuf {
    let (live, img) = (root.join("live"), root.join("img"));
    std::fs::create_dir_all(&live).unwrap();
    let (sink, handle) =
        LiveIngestPipeline::start_fallible(cfg_for(&live), None, EnrichmentGrant::disabled())
            .unwrap();
    sink(recs.to_vec()).expect("acknowledged");
    copy_tree(&live, &img);
    drop(sink);
    let _ = handle.shutdown();
    boot(&img);
    img
}

fn boot(dir: &Path) {
    let (sink, handle) =
        LiveIngestPipeline::start_fallible(cfg_for(dir), None, EnrichmentGrant::disabled()).unwrap();
    let _ = handle.flush_now();
    drop(sink);
    handle.shutdown().unwrap();
}

fn commit_l0(dir: &Path, name: &str, recs: Vec<OcsfRecord>) {
    let coord = ManifestCoordinator::open(dir).unwrap();
    let file = format!("{name}.seg");
    let cfg = WriterConfig { segment_id: name.into(), ..WriterConfig::default() };
    let (meta, _) = write_segment_atomic_with_sidecar(dir.join(&file), recs, cfg).unwrap();
    coord.commit_segment(ManifestSegmentEntry::from_meta(&meta, file, TIER_L0), None).unwrap();
}

fn tiers(dir: &Path) -> Vec<String> {
    let m = SegmentManifest::load(dir).unwrap().unwrap();
    m.segments.iter().map(|s| s.tier.to_string()).collect()
}

/// Write `recs` as four L0 segments and compact them to one L2 segment, checking every tier.
fn compact_all_tiers(case: &str, recs: &[OcsfRecord], dir: &Path) {
    let mut padded = recs.to_vec();
    while padded.len() % 4 != 0 {
        padded.push(rec(1_000 + padded.len() as u64, json!({ "pad": [{ "p": 1 }] })));
    }
    let quarter = padded.len().div_ceil(4);
    for (i, half) in padded.chunks(quarter * 2).enumerate() {
        for (j, part) in half.chunks(quarter).enumerate() {
            commit_l0(dir, &format!("l0_{i}_{j}"), part.to_vec());
        }
        assert!(tiers(dir).contains(&TIER_L0.to_string()));
        compact_l0_segments(dir, 2).unwrap();
    }
    assert_eq!(tiers(dir), vec![TIER_L1.to_string(); 2], "{case}: L1");
    assert_same(case, "L0 to L1", &padded, &read_dir_records(dir));
    compact_l1_segments(dir, 2).unwrap();
    assert_eq!(tiers(dir), vec![TIER_L2.to_string()], "{case}: L2");
    assert_same(case, "L1 to L2", &padded, &read_dir_records(dir));
}

fn full_path(case: &str, payloads: &[Value]) {
    let recs = records(payloads);
    let tmp = tempfile::tempdir().unwrap();
    let img = ingest_crash_boot(&recs, tmp.path());
    assert_same(case, "WAL replay", &recs, &read_dir_records(&img));
    let dir = tmp.path().join("tiers");
    std::fs::create_dir_all(&dir).unwrap();
    compact_all_tiers(case, &recs, &dir);
}

#[test]
fn f033_f065_hostile_shapes_survive_crash_and_all_compaction_tiers() {
    let mut failed = Vec::new();
    for (case, payloads) in hostile_cases() {
        let t = Instant::now();
        if std::panic::catch_unwind(|| full_path(case, &payloads)).is_err() {
            failed.push(case);
        }
        println!("{case}: {:?}", t.elapsed());
    }
    assert!(failed.is_empty(), "failed cases: {failed:?}");
}

#[test]
fn f033_f065_realistic_shapes_keep_their_columns() {
    for (case, payloads) in realistic_cases() {
        full_path(case, &payloads);
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("s.seg");
        write_segment_atomic_with_sidecar(&path, records(&payloads), WriterConfig::default()).unwrap();
        let rdr = SegmentReader::open_local(&path).unwrap();
        for s in &rdr.footer().stripes {
            assert!(!s.columns.contains_key("_json_meta"), "{case}: something was kept as JSON");
        }
        let expected: &[&str] = match case {
            "cloudtrail_wrapped_5mib" => &["Records", "Records[].resources"],
            "ten_thousand_elements" => &["ids", "rows"],
            "nested_five_levels" => &["resources[].containers[].ports[].rules[].cidrs"],
            _ => &["observables"],
        };
        for want in expected {
            assert!(rdr.array_paths().iter().any(|p| p == want), "{case}: no column for {want}");
        }
    }
}

#[test]
fn f014_deeply_nested_events_survive_crash_compaction_and_query() {
    // 125 levels pass serde_json's own limit (127) at the HTTP edge.
    let payloads: Vec<Value> = [20, 60, 118, 122, 125]
        .into_iter()
        .map(|levels| json!({ "deep": nested_objects(levels), "tag": "needle6310" }))
        .chain([json!({ "arr": [nested_objects(121)], "tag": "needle6310" })])
        .collect();
    let recs = records(&payloads);
    let tmp = tempfile::tempdir().unwrap();
    let img = ingest_crash_boot(&recs, tmp.path());
    let stored = read_dir_records(&img);
    assert_eq!(stored.len(), recs.len(), "acknowledged events were lost at WAL replay");
    for r in &recs {
        let g = &stored[r.payload["raw_data"].as_str().unwrap()];
        // The innermost part may be JSON text now; undo that and nothing is missing.
        let text = g["deep"].to_string().replace('\\', "").replace("\"{", "{").replace("}\"", "}");
        assert_eq!(text, r.payload.get("deep").unwrap_or(&Value::Null).to_string());
    }
    let settled: Vec<OcsfRecord> = stored.values().enumerate().map(|(i, p)| {
        let mut r = rec(i as u64, json!({}));
        r.payload = p.clone();
        r
    }).collect();
    let dir = tmp.path().join("tiers");
    std::fs::create_dir_all(&dir).unwrap();
    compact_all_tiers("deep", &settled, &dir);
    let segs = open_dir(&dir);
    for q in [r#"tag="needle6310""#, "needle6310"] {
        assert_eq!(rows(q, &segs, &RbacScope::unrestricted()), [6, 6], "{q}");
    }
}

#[test]
fn f014_wal_written_by_v2_7_6_replays() {
    let tmp = tempfile::tempdir().unwrap();
    let recs = records(&[json!({ "deep": nested_objects(125) }), json!({ "ok": 1 })]);
    {
        // The WAL writer itself does not limit depth; v2.7.6 passed events to it as they came.
        let w = WalWriter::open(tmp.path()).unwrap();
        w.append_batch(&recs).unwrap();
    }
    boot(tmp.path());
    let got = read_dir_records(tmp.path());
    assert_eq!(got.len(), 2, "acknowledged events were lost at WAL replay");
    assert!(got["raw-0"].to_string().contains("core"));
}

fn open_dir(dir: &Path) -> Vec<Arc<SegmentReader>> {
    let m = SegmentManifest::load(dir).unwrap().unwrap();
    m.segments
        .iter()
        .map(|e| Arc::new(SegmentReader::open_local(dir.join(&e.file_name)).unwrap()))
        .collect()
}

/// Rows returned by Gear-1 (or its automatic choice) and by forced Gear-2.
fn rows(q: &str, segs: &[Arc<SegmentReader>], rbac: &RbacScope) -> [usize; 2] {
    let engine = QueryEngine::new(DuckDbConfig::default());
    let plan = parse_and_optimize(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    [
        engine.execute_plan(&plan, segs, rbac).unwrap_or_else(|e| panic!("{q}: {e}")).0.rows.len(),
        engine
            .execute_plan_forced_gear2(&plan, segs, rbac)
            .unwrap_or_else(|e| panic!("{q}: {e}"))
            .0
            .rows
            .len(),
    ]
}

/// An array that did not get columns must still match field, keyword and `SELECT *` searches.
#[test]
fn f065_arrays_kept_as_json_are_still_searchable() {
    let mut payloads: Vec<Value> = (0..12)
        .map(|a| {
            let elem: Map<String, Value> =
                (0..500).map(|l| (format!("leaf{l}"), json!("v"))).collect();
            json!({ format!("wide{a}"): [elem] })
        })
        .collect();
    payloads.push(json!({ "late": [{ "tag": "needle6310", "n": 7 }, { "tag": "other" }] }));
    payloads.push(json!({ "late": [{ "tag": "nothing" }], "tier": "h1" }));
    // `early` has columns, but its nested array comes too late to get some.
    payloads.insert(0, json!({ "early": [{ "tag": "first" }] }));
    payloads.push(json!({ "early": [{ "tag": "second", "sub": [{ "x": "deep6310" }] }] }));
    let tmp = tempfile::tempdir().unwrap();
    commit_l0(tmp.path(), "s", records(&payloads));
    let segs = open_dir(tmp.path());
    let all = RbacScope::unrestricted();
    let mut wrong = Vec::new();
    let mut check = |q: &str, want: usize| {
        let got = rows(q, &segs, &all);
        if got != [want, want] {
            wrong.push(format!("{q}: {got:?}, expected {want}"));
        }
    };
    for q in [
        r#"late.tag="needle6310""#,
        r#"late[].tag="needle6310""#,
        "needle6310",
        r#"late.tag="needle*""#,
        "late.n=7",
        r#"late.tag="needle6310" | table raw_data"#,
        r#"early.sub.x="deep6310""#,
        r#"early.tag="second""#,
        r#"early.tag="first""#,
        "deep6310",
        r#"tier="h1" late.tag="nothing""#,
        r#"late.tag="other" OR tier="none""#,
    ] {
        check(q, 1);
    }
    check("*", 16);
    check(r#"NOT late.tag="needle6310""#, 15);
    check(r#"late.tag="absent6310""#, 0);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn f168_date_trunc_week_at_the_minimum_date_is_null() {
    let tmp = tempfile::tempdir().unwrap();
    commit_l0(tmp.path(), "s", records(&[json!({ "d": "-262143-01-01T00:00:00" }), json!({ "d": "2026-12-29T10:00:00" })]));
    let segs = open_dir(tmp.path());
    let engine = QueryEngine::new(DuckDbConfig::default());
    for d in [r#"d"#, "-8334601228800000", r#""-262143-01-01""#] {
        let plan = parse_and_optimize(&format!(r#"* | eval w=date_trunc("week", {d}) | table raw_data, w"#)).unwrap();
        let res = engine.execute_plan(&plan, &segs, &RbacScope::unrestricted()).unwrap().0;
        assert_eq!(res.rows.len(), 2);
        if d == "d" {
            assert!(res.rows.iter().any(|r| r["w"].to_string().contains("2026-12-28")), "{:?}", res.rows);
        }
    }
}

fn dedup_rec(n: u64, key: Option<&str>, raw: Option<&str>, name: &str) -> OcsfRecord {
    let mut p = json!({ "class_uid": 1007, "process": { "name": name }, "metadata": { "uid": format!("uid-{n}") } });
    if let Some(raw) = raw {
        p["raw_data"] = json!(raw);
    }
    if let Some(key) = key {
        p["unmapped"] = json!({ "_nano_dedup_key": key });
    }
    rec_from(n, 1, "nan6310", p)
}

/// f289: a reused idempotency key must not delete another event; a real retry still collapses.
#[test]
fn f289_client_key_only_collapses_equal_content() {
    let row = dedup_rec;
    let victim = "client:default:order-1";
    let input = [
        // Attacker reuses the key of a stored event: both stay.
        row(1, Some(victim), Some("sudo rm evidence"), "sudo"),
        row(2, Some(victim), Some("hello"), "bash"),
        // Sender retry with raw text: one row.
        row(3, Some("client:default:retry-raw"), Some("same line"), "a"),
        row(4, Some("client:default:retry-raw"), Some("same line"), "a"),
        // Sender retry of a direct OCSF event without raw text: one row.
        row(5, Some("client:default:retry-ocsf"), None, "b"),
        row(6, Some("client:default:retry-ocsf"), None, "b"),
        // Direct OCSF, same key, other content: both stay.
        row(7, Some("client:default:ocsf-diff"), None, "c1"),
        row(8, Some("client:default:ocsf-diff"), None, "c2"),
        // Keys minted by nano (ClickHouse migration) keep collapsing by key alone.
        row(9, Some("ch:nanosiem:logs:row-9"), Some("m1"), "d"),
        row(10, Some("ch:nanosiem:logs:row-9"), Some("m2"), "d"),
    ];
    let tmp = tempfile::tempdir().unwrap();
    for (i, half) in [0usize, 1].into_iter().enumerate() {
        let part: Vec<OcsfRecord> = input.iter().skip(half).step_by(2).cloned().collect();
        commit_l0(tmp.path(), &format!("s{i}"), part);
    }
    compact_l0_segments(tmp.path(), 2).unwrap();
    let segs = open_dir(tmp.path());
    assert_eq!(segs.len(), 1);
    let mut names: Vec<String> = read_all_records_from_segment(&segs[0])
        .unwrap()
        .iter()
        .map(|r| r.payload["process"]["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    assert_eq!(names, ["a", "b", "bash", "c1", "c2", "d", "sudo"]);
}

/// f239: full-access user, source-restricted user, two tenants, over a mixed-source segment.
#[test]
fn f239_select_star_does_not_name_columns_of_denied_sources() {
    let write = |dir: &Path, name: &str, tenant: &str| {
        let recs: Vec<OcsfRecord> = (0..40u64)
            .map(|i| {
                let secret = i % 2 == 1;
                let mut p = json!({ "raw_data": format!("raw-{i}"), "message": format!("raw-{i}"),
                    "class_uid": 1007, "process": { "name": "p" }, "rare": if i == 38 { json!(1) } else { Value::Null } });
                if secret {
                    p["payroll"] = json!({ "salary_band": "x", "optional": "o" });
                    p["payroll_items"] = json!([{ "iban": "DE00" }]);
                } else {
                    p["allowed_items"] = json!([{ "k": "v" }]);
                }
                let (id, src) = if secret { (20, "hr_system") } else { (10, "edr") };
                rec_from(i, id, src, p)
            })
            .collect();
        let cfg = WriterConfig {
            segment_id: name.into(),
            tenant_id: tenant.into(),
            stripe_rows: 16,
            ..WriterConfig::default()
        };
        let path = dir.join(format!("{name}.seg"));
        write_segment_atomic_with_sidecar(&path, recs, cfg).unwrap();
        Arc::new(SegmentReader::open_local(path).unwrap())
    };
    let tmp = tempfile::tempdir().unwrap();
    let segs = [write(tmp.path(), "a", "tenant-a"), write(tmp.path(), "b", "tenant-b")];
    let engine = QueryEngine::new(DuckDbConfig::default());
    let deny = |tenant: &str| RbacScope {
        tenant_id: Some(tenant.into()),
        denied_source_type_ids: vec![20],
        ..RbacScope::unrestricted()
    };
    let scopes = [
        ("admin", RbacScope::unrestricted(), 80, true),
        ("tenant-a, all sources", RbacScope { tenant_id: Some("tenant-a".into()), ..RbacScope::unrestricted() }, 40, true),
        ("tenant-a, allow list", RbacScope::for_tenant_allowlist("tenant-a", vec![10]), 20, false),
        ("tenant-b, deny list", deny("tenant-b"), 20, false),
        ("hr only", RbacScope::for_tenant_allowlist("tenant-a", vec![20]), 20, true),
        ("nothing", RbacScope::deny_all(), 0, false),
    ];
    for (who, scope, want_rows, sees_payroll) in &scopes {
        for q in ["*", r#"* | fillnull value="X""#, "* | sort event_time_ms", "* | head 100"] {
            let plan = parse_and_optimize(q).unwrap();
            for (gear, res) in [
                ("auto", engine.execute_plan(&plan, &segs, scope).unwrap().0),
                ("gear2", engine.execute_plan_forced_gear2(&plan, &segs, scope).unwrap().0),
            ] {
                let ctx = format!("{who} / {q} / {gear}");
                assert_eq!(res.rows.len(), *want_rows, "{ctx}");
                let named = |n: &str| {
                    res.columns.iter().any(|c| c.starts_with(n))
                        || res.rows.iter().any(|r| r.keys().any(|k| k.starts_with(n)))
                };
                assert_eq!(named("payroll"), *sees_payroll, "{ctx}: {:?}", res.columns);
                if *want_rows > 0 {
                    assert!(named("process.name"), "{ctx}: {:?}", res.columns);
                    assert!(named("message"), "{ctx}: {:?}", res.columns);
                    let sees_edr = !who.starts_with("hr");
                    assert_eq!(named("allowed_items"), sees_edr, "{ctx}: {:?}", res.columns);
                    assert_eq!(named("rare"), sees_edr, "{ctx}: {:?}", res.columns);
                }
            }
        }
    }
}

/// f091: the memory budget of trailing stages also covers what `fillnull` and `table` invent.
#[test]
fn f091_fillnull_and_table_respect_the_memory_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let payloads: Vec<Value> = (0..20_000).map(|i| json!({ "k": format!("key{i}") })).collect();
    commit_l0(tmp.path(), "s", records(&payloads));
    let segs = open_dir(tmp.path());
    let all = RbacScope::unrestricted();
    let engine = QueryEngine::new(DuckDbConfig::default());
    // Normal use, many groups: works and is complete.
    for q in [
        r#"* | stats count by k | fillnull value="N/A" owner, team, severity"#.to_string(),
        r#"* | stats count by k | table k, count, owner, k"#.to_string(),
        format!("* | stats count by k | table k, {}", (0..60).map(|i| format!("c{i}")).collect::<Vec<_>>().join(", ")),
    ] {
        let plan = parse_and_optimize(&q).unwrap();
        let (res, _) = engine.execute_plan(&plan, &segs, &all).unwrap_or_else(|e| panic!("{q:.80}: {e}"));
        assert_eq!(res.rows.len(), 20_000, "{q:.80}");
    }
    // 20,000 rows x 50 KB = 1 GB: refused, or done by the engine that has its own memory limit.
    let q = format!(r#"* | stats count by k | fillnull value="{}" a | table k"#, "F".repeat(50_000));
    match engine.execute_plan(&parse_and_optimize(&q).unwrap(), &segs, &all) {
        Ok((res, _)) => assert_eq!(res.rows.len(), 20_000),
        Err(e) => println!("refused: {e}"),
    }
}

fn case_files(dir: &Path) -> Vec<(String, Vec<OcsfRecord>, std::path::PathBuf)> {
    hostile_cases()
        .into_iter()
        .chain(realistic_cases())
        .map(|(case, p)| (case.to_string(), records(&p), dir.join(format!("{case}.seg"))))
        .collect()
}

/// Cross-version check, see the module comment.
#[test]
fn nan6310_write_segments_for_the_other_version() {
    let Ok(dir) = std::env::var("NAN6310_WRITE_DIR") else { return };
    std::fs::create_dir_all(&dir).unwrap();
    for (case, recs, path) in case_files(Path::new(&dir)) {
        let res = write_segment_atomic_with_sidecar(&path, recs, WriterConfig::default());
        println!("wrote {case}: {}", res.map(|_| "ok".into()).unwrap_or_else(|e| e.to_string()));
    }
}

/// v2.7.6 stored `a[].b` and `"a[]": {"b"}` as one array in these files. Which value belonged to
/// which event is lost, but nothing else may be.
fn is_mixed_field(case: &str, field: &str) -> bool {
    case.starts_with("bracket_key_collision") && (field == "a" || field == "a[]")
}

fn check_rows(case: &str, want: &[OcsfRecord], got: &[OcsfRecord]) -> Result<(), String> {
    if got.len() != want.len() {
        return Err(format!("{} of {} events", got.len(), want.len()));
    }
    for w in want {
        let g = got.iter().find(|g| g.id == w.id).ok_or("an event is missing")?;
        for (k, v) in w.payload.as_object().unwrap() {
            if !is_mixed_field(case, k) && g.payload.get(k) != Some(v) {
                return Err(format!("field {k:.40} is {:.200}", g.payload[k].to_string()));
            }
        }
    }
    Ok(())
}

/// What a reader shows for the fields of [`is_mixed_field`], to compare versions.
fn mixed_fields(got: &[OcsfRecord]) -> Vec<Value> {
    let mut out: Vec<Value> = got
        .iter()
        .map(|g| json!([g.payload["raw_data"], g.payload.get("a"), g.payload.get("a[]")]))
        .collect();
    out.sort_by_key(|v| v.to_string());
    out
}

#[test]
fn nan6310_read_segments_of_the_other_version() {
    let Ok(dir) = std::env::var("NAN6310_READ_DIR") else { return };
    let mut bad = Vec::new();
    for (case, recs, path) in case_files(Path::new(&dir)) {
        let res = SegmentReader::open_local(&path)
            .map_err(|e| e.to_string())
            .and_then(|r| read_all_records_from_segment(&r).map_err(|e| e.to_string()))
            .and_then(|rows| {
                if case.starts_with("bracket_key_collision") {
                    println!("mixed {case}: {:.600}", json!(mixed_fields(&rows)).to_string());
                }
                check_rows(&case, &recs, &rows)
            });
        println!("read {case}: {:.300}", format!("{res:?}"));
        if res.is_err() {
            bad.push(case);
        }
    }
    assert!(bad.is_empty(), "not readable: {bad:?}");
}

/// Segments of v2.7.6 are queried and compacted to L2 by this version: no segment is refused, no
/// event is lost, and compaction changes nothing.
#[test]
fn nan6310_compact_and_query_segments_of_the_other_version() {
    // Without the variable: the small segments that v2.7.6 wrote and that are kept with the tests.
    let dir = std::env::var("NAN6310_READ_DIR")
        .unwrap_or_else(|_| format!("{}/tests/fixtures/segments_v2_7_6", env!("CARGO_MANIFEST_DIR")));
    let mut done = 0;
    let all = RbacScope::unrestricted();
    let mut bad = Vec::new();
    for (case, recs, path) in case_files(Path::new(&dir)) {
        if !path.exists() {
            continue;
        }
        done += 1;
        let run = || {
            let tmp = tempfile::tempdir().unwrap();
            let other = |n: u64| vec![rec(1_000_000 + n, json!({ "ok": [{ "x": "other" }] }))];
            let old = SegmentReader::open_local(&path).unwrap();
            let before = read_all_records_from_segment(&old).unwrap();
            // Opening the coordinator adopts segments it finds, so the file comes after that.
            let coord = ManifestCoordinator::open(tmp.path()).unwrap();
            std::fs::copy(&path, tmp.path().join("old.seg")).unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(old.meta(), "old.seg".into(), TIER_L0), None)
                .unwrap();
            drop(coord);
            commit_l0(tmp.path(), "n1", other(1));
            let check = |stage: &str, others: usize| {
                let segs = open_dir(tmp.path());
                let mut got: Vec<OcsfRecord> =
                    segs.iter().flat_map(|s| read_all_records_from_segment(s).unwrap()).collect();
                got.retain(|r| r.payload["raw_data"].as_str().unwrap().len() < "raw-1000000".len());
                check_rows(&case, &recs, &got).unwrap_or_else(|e| panic!("{stage}: {e}"));
                assert_eq!(mixed_fields(&got), mixed_fields(&before), "{stage}");
                let total = recs.len() + others;
                assert_eq!(rows("* | head 100000", &segs, &all), [total; 2], "{stage}: all");
                assert_eq!(rows(r#"ok.x="other""#, &segs, &all), [others; 2], "{stage}: others");
                // Opening one event by its ID.
                for want in recs.iter().step_by(recs.len().div_ceil(50)) {
                    let (_, payload) = segs
                        .iter()
                        .find_map(|s| s.fetch_raw_event_by_id(&want.id).unwrap())
                        .unwrap_or_else(|| panic!("{stage}: event not found by ID"));
                    let mut one = want.clone();
                    one.payload = payload;
                    check_rows(&case, std::slice::from_ref(want), &[one])
                        .unwrap_or_else(|e| panic!("{stage}, by ID: {e}"));
                }
                if ["bracket_key_collision_many", "bracket_key_collision_uneven"].contains(&case.as_str()) {
                    assert_eq!(rows("needle200", &segs, &all), [1, 1], "{stage}: keyword");
                    assert_eq!(rows(r#"s="needle200""#, &segs, &all), [1, 1], "{stage}: field");
                    // The mixed field itself: any answer, but no error.
                    for q in [r#"a.b="3""#, r#"a[].b="3""#, "* | stats count by a.b"] {
                        rows(q, &segs, &all);
                    }
                }
            };
            check("L0", 1);
            compact_l0_segments(tmp.path(), 2).unwrap();
            assert_eq!(tiers(tmp.path()), [TIER_L1.to_string()]);
            check("L1", 1);
            commit_l0(tmp.path(), "n2", other(2));
            commit_l0(tmp.path(), "n3", other(3));
            compact_l0_segments(tmp.path(), 2).unwrap();
            compact_l1_segments(tmp.path(), 2).unwrap();
            assert_eq!(tiers(tmp.path()), [TIER_L2.to_string()]);
            check("L2", 3);
        };
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).is_ok();
        println!("compacted {case}: {ok}");
        if !ok {
            bad.push(case);
        }
    }
    assert!(bad.is_empty(), "failed: {bad:?}");
    assert!(done >= 4, "no segments in {dir}");
}

/// Timings for the paths this change touches: `cargo test --release -- --ignored --nocapture bench`.
#[test]
#[ignore]
fn nan6310_bench() {
    let event = |i: u64| {
        rec(i, json!({
            "process": { "name": "powershell.exe", "cmd_line": format!("powershell -enc {:x}", i * 7919), "pid": i },
            "actor": { "user": { "name": format!("user{}", i % 500) } },
            "device": { "hostname": format!("host-{}", i % 300) },
            "observables": [{ "name": "process.name", "value": "powershell.exe", "type_id": 9 },
                { "name": "ip", "value": format!("10.0.{}.{}", i % 200, i % 250), "type_id": 2 }],
            "attacks": [{ "tactics": [{ "uid": "TA0002" }], "technique": { "uid": "T1059" } }],
            "unmapped": { "x": i, "tags": ["a", "b"] },
        }))
    };
    let recs: Vec<OcsfRecord> = (0..64_000).map(event).collect();
    let mut best: BTreeMap<&str, f64> = BTreeMap::new();
    let mut note = |name: &'static str, t: Instant| {
        let s = t.elapsed().as_secs_f64();
        let e = best.entry(name).or_insert(f64::MAX);
        *e = e.min(s);
    };
    for _ in 0..5 {
        let tmp = tempfile::tempdir().unwrap();
        let live = tmp.path().join("live");
        std::fs::create_dir_all(&live).unwrap();
        let input: Vec<Vec<OcsfRecord>> = recs.chunks(1_000).map(<[_]>::to_vec).collect();
        let t = Instant::now();
        let (sink, handle) =
            LiveIngestPipeline::start_fallible(cfg_for(&live), None, EnrichmentGrant::disabled()).unwrap();
        for b in input {
            sink(b).unwrap();
        }
        let _ = handle.flush_now();
        note("1 ingest + flush", t);
        drop(sink);
        handle.shutdown().unwrap();
        for (i, c) in recs.chunks(16_000).enumerate() {
            commit_l0(tmp.path(), &format!("s{i}"), c.to_vec());
        }
        let t = Instant::now();
        compact_l0_segments(tmp.path(), 4).unwrap();
        note("2 compaction L0-L1", t);
        let segs = open_dir(tmp.path());
        let engine = QueryEngine::new(DuckDbConfig::default());
        let restricted = RbacScope::for_tenant_allowlist("default", vec![1]);
        for (name, q, scope) in [
            ("3 keyword", "T1059 | stats count", RbacScope::unrestricted()),
            ("4 select star", "* | head 1000", RbacScope::unrestricted()),
            ("5 select star restricted", "* | head 1000", restricted),
            ("6 stats fillnull", r#"* | stats count by process.pid | fillnull value="x" a | table process.pid, a"#, RbacScope::unrestricted()),
        ] {
            let plan = parse_and_optimize(q).unwrap();
            let t = Instant::now();
            engine.execute_plan(&plan, &segs, &scope).unwrap();
            note(name, t);
        }
    }
    for (name, s) in best {
        println!("BENCH {name}: {:.1} ms", s * 1000.0);
    }
}
