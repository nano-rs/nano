// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6178: pins the exact stripe-filter and `.seg` bytes that ingest writes, so a performance
//! change to filter building or segment sealing cannot silently change what is on disk.
//!
//! A missed trigram is a silent false negative: the stripe is pruned and a search returns fewer
//! events with no error. So the filter is checked two ways:
//! - against `reference_trigram_hashes`, an independent copy of the original "hash every 3-byte
//!   window, sort, dedup" algorithm, over random, non-ASCII, case-folding and cap-overflow input;
//! - against golden hashes recorded before the first NAN-6178 optimization.
//!
//! If a golden hash changes because the format was changed ON PURPOSE (codec, zone layout, zstd
//! upgrade), copy the new values from the failure message. The reference comparison has no such
//! escape hatch: it must always pass.

use nano_spool::storage::catalog::{CatalogFilter, InMemorySegmentCatalog, SegmentCatalog};
use nano_spool::storage::filter::MAX_STRIPE_TRIGRAM_KEYS;
use nano_spool::storage::multivm::{MultiVmFlusherConfig, MultiVmIngestFlusher};
use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
use nano_spool::storage::{hash_trigram, FuseFilter, SegmentWriter, StripeFilters, WriterConfig};
use nano_spool::types::{OcsfRecord, OcsfVersion, INTERNAL_TENANT_META_KEY};
use serde_json::{json, Value};
use std::sync::Arc;
use xxhash_rust::xxh3::xxh3_64;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64: tiny, seedable, identical on every platform.
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn string(&mut self, alphabet: &[char], len: usize) -> String {
        (0..len).map(|_| alphabet[self.below(alphabet.len())]).collect()
    }
}

fn record(i: usize, payload: Value) -> OcsfRecord {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&(1_766_000_000_000u64 + (i / 3) as u64).to_be_bytes());
    id[8..].copy_from_slice(&(i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes());
    OcsfRecord {
        id,
        event_time_ms: 1_766_000_000_000 + (i as i64 * 7919) % 86_400_000,
        ingest_time_ms: 1_766_000_100_000,
        class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: (i % 3) as u16 + 1,
        source_type: ["windows_sysmon", "Auditd_EXEC", "s"][i % 3].to_string(),
        wire_bytes: 700 + i % 400,
        payload,
        matched_rule_ids: Vec::new(),
    }
}

fn ascii_corpus(rows: usize) -> Vec<OcsfRecord> {
    let mut r = Rng(1);
    let hex: Vec<char> = "0123456789abcdef".chars().collect();
    (0..rows)
        .map(|i| {
            let mut p = json!({
                "class_uid": 1007,
                "activity_id": 1 + i % 2,
                "severity_id": i % 6,
                "device": { "hostname": format!("LT-Support-{:03}.corp.local", r.below(200)) },
                "actor": { "user": { "name": format!("User{}", r.below(300)), "domain": "CORP" } },
                "process": {
                    "name": (["PowerShell.exe", "cmd.exe", "svchost.exe", "a"][i % 4]),
                    "pid": r.below(65_536),
                    "cmd_line": format!(
                        "C:\\Windows\\System32\\cmd.exe /C \"start {} --id {}\"",
                        r.string(&hex, 12),
                        r.next()
                    ),
                    "file": { "hashes": { "sha256": r.string(&hex, 64) } }
                },
                "src_endpoint": { "ip": format!("10.{}.{}.{}", r.below(4), r.below(256), r.below(256)) },
                "observables": [{ "name": "ip", "value": format!("198.51.100.{}", r.below(256)) }, {}],
                "raw_data": format!("<134>host proc[{}]: x=\"{}\"", r.below(9999), r.next()),
                "unmapped": { "is_blocked": i % 2 == 0, "ratio": i as f64 / 7.0, "neg": -(i as i64),
                              "big": u64::MAX - i as u64, "empty": "", "two": "ab", "nil": null }
            });
            if i % 50 == 0 {
                p["unmapped"][format!("RareKey_{i}")] = json!(["Nested", ["deep", { "K": 1.5e300 }]]);
                p["message"] = json!("Long".repeat(60 + i % 7));
            }
            record(i, p)
        })
        .collect()
}

/// Accents, CJK and emoji, plus the three characters the index case-folds to ASCII
/// (`U+017F` to `s`, `U+212A` to `k`, `U+0130` to `i`), in values and in object keys.
fn unicode_corpus(rows: usize) -> Vec<OcsfRecord> {
    let mut r = Rng(2);
    let mixed: Vec<char> = "aZ9 ._-éÜñß日本語админ🔥\u{17f}\u{212a}\u{130}\0\u{7f}\u{80}".chars().collect();
    let folds: Vec<char> = "abSK\u{17f}\u{212a}\u{130}".chars().collect();
    (0..rows)
        .map(|i| {
            let mut unmapped = serde_json::Map::new();
            let len = r.below(6);
            unmapped.insert(format!("k{}", r.string(&folds, len)), json!(r.string(&mixed, 3)));
            let len = r.below(90);
            let p = json!({
                "class_uid": 1007,
                "actor": { "user": { "name": format!("AL\u{130}{}", r.string(&folds, 4)) } },
                "message": r.string(&mixed, len),
                "process": { "cmd_line": format!("/bin/ta\u{17f}\u{212a} {}", r.string(&mixed, 20)) },
                "unmapped": unmapped
            });
            record(i, p)
        })
        .collect()
}

/// More than `MAX_STRIPE_TRIGRAM_KEYS` distinct trigrams.
fn overflow_corpus() -> Vec<OcsfRecord> {
    let mut r = Rng(3);
    let printable: Vec<char> = (0u8..128).map(char::from).collect();
    (0..300).map(|i| record(i, json!({ "class_uid": 1007, "message": r.string(&printable, 5_000) }))).collect()
}

/// The original algorithm, written independently of `filter.rs`: every string leaf, object key,
/// number and bool contributes its trigrams, plus a second pass over the folded text when one of
/// the three folding characters is present. Returns the sorted distinct hashes.
fn reference_trigram_hashes(recs: &[OcsfRecord]) -> Vec<u64> {
    fn text(s: &str, out: &mut Vec<u64>) {
        let mut windows = |s: &str| {
            for w in s.as_bytes().windows(3) {
                out.push(hash_trigram([w[0], w[1], w[2]]));
            }
        };
        // The original skipped strings under 3 bytes before folding, so folding never rescues one.
        windows(s);
        if s.contains(['\u{17f}', '\u{212a}', '\u{130}']) {
            windows(&s.replace('\u{17f}', "s").replace('\u{212a}', "k").replace('\u{130}', "i"));
        }
    }
    fn walk(v: &Value, out: &mut Vec<u64>) {
        match v {
            Value::String(s) => text(s, out),
            Value::Bool(b) => text(&b.to_string(), out),
            Value::Number(n) => text(&n.to_string(), out),
            Value::Object(m) => m.iter().for_each(|(k, v)| {
                text(k, out);
                walk(v, out);
            }),
            Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            Value::Null => {}
        }
    }
    let mut out = Vec::new();
    for r in recs {
        text(&r.source_type, &mut out);
        text(r.ocsf_version.as_str(), &mut out);
        walk(&r.payload, &mut out);
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn assert_matches_reference(label: &str, recs: &[OcsfRecord], cap: usize) {
    let hashes = reference_trigram_hashes(recs);
    let want = if hashes.len() > cap { FuseFilter::MatchAll } else { FuseFilter::build(hashes.clone()) };
    let refs: Vec<&OcsfRecord> = recs.iter().collect();
    let (got, _) = StripeFilters::build_from_records_with_raw_keys_and_trigram_cap(&refs, cap);
    assert_eq!(
        matches!(got.trigram_filter, FuseFilter::MatchAll),
        matches!(want, FuseFilter::MatchAll),
        "{label}: overflow decision differs ({} distinct trigrams, cap {cap})",
        hashes.len()
    );
    assert!(
        got.trigram_filter.to_bytes() == want.to_bytes(),
        "{label}: trigram filter bytes differ ({} distinct trigrams, cap {cap})",
        hashes.len()
    );
}

#[test]
fn trigram_filter_bytes_match_the_reference_algorithm() {
    let (ascii, unicode) = (ascii_corpus(1_500), unicode_corpus(1_500));
    for rows in [1, 2, 17, 1_500] {
        assert_matches_reference("ascii", &ascii[..rows], MAX_STRIPE_TRIGRAM_KEYS);
        assert_matches_reference("unicode", &unicode[..rows], MAX_STRIPE_TRIGRAM_KEYS);
    }
    // Consecutive stripes on one thread, large then small then empty: scratch state reused between
    // stripes must never leak a trigram from one stripe into the next.
    assert_matches_reference("after a large stripe", &ascii[7..8], MAX_STRIPE_TRIGRAM_KEYS);
    assert_matches_reference("no records", &[], MAX_STRIPE_TRIGRAM_KEYS);

    let mut r = Rng(4);
    let any: Vec<char> = (0u32..0x250).chain([0x212a, 0x4e00, 0xfb01, 0x1f525]).filter_map(char::from_u32).collect();
    for round in 0..200 {
        let recs: Vec<OcsfRecord> = (0..1 + r.below(4))
            .map(|i| {
                let (a, b) = (r.below(40), r.below(5));
                record(i, json!({ r.string(&any, b): r.string(&any, a), "n": r.next(), "f": r.next() as f64 / 3.0 }))
            })
            .collect();
        assert_matches_reference(&format!("random round {round}"), &recs, MAX_STRIPE_TRIGRAM_KEYS);
    }
}

#[test]
fn trigram_cap_overflow_is_decided_exactly_at_the_cap() {
    for (label, recs) in [("ascii", ascii_corpus(40)), ("unicode", unicode_corpus(40))] {
        let n = reference_trigram_hashes(&recs).len();
        for cap in [0, 1, 8, 16, 17, n - 1, n, n + 1] {
            assert_matches_reference(label, &recs, cap);
        }
        // The thread that just overflowed must build the next stripe correctly.
        assert_matches_reference(label, &recs, MAX_STRIPE_TRIGRAM_KEYS);
    }
    let big = overflow_corpus();
    assert!(reference_trigram_hashes(&big).len() > MAX_STRIPE_TRIGRAM_KEYS);
    assert_matches_reference("production cap", &big, MAX_STRIPE_TRIGRAM_KEYS);
}

fn assert_golden(what: &str, got: &[(&str, u64)], want: &[(&str, u64)]) {
    let show = |v: &[(&str, u64)]| v.iter().map(|(k, h)| format!("(\"{k}\", {h:#018x}),\n")).collect::<String>();
    assert!(got == want, "{what} bytes changed.\nnow:\n{}\npinned:\n{}", show(got), show(want));
}

#[test]
fn stripe_filter_bytes_are_pinned() {
    let hash = |recs: Vec<OcsfRecord>| {
        let refs: Vec<&OcsfRecord> = recs.iter().collect();
        let (f, raw_keys) = StripeFilters::build_from_records_with_raw_keys(&refs);
        let mut bytes = f.to_bytes();
        bytes.extend(raw_keys.iter().flat_map(|k| k.to_le_bytes()));
        xxh3_64(&bytes)
    };
    let got = [
        ("ascii", hash(ascii_corpus(1_500))),
        ("unicode", hash(unicode_corpus(1_500))),
        ("overflow", hash(overflow_corpus())),
    ];
    assert_golden("stripe filter", &got, &PINNED_FILTERS);
}

#[test]
fn segment_bytes_are_pinned() {
    let mut got = Vec::new();
    for (name, recs) in [("ascii", ascii_corpus(2_500)), ("unicode", unicode_corpus(700)), ("overflow", overflow_corpus())] {
        for (mode, fast_l1, zstd_level) in [("fast_l1", true, 1), ("full", false, 3)] {
            for version in [2, 3] {
                let mut cfg = WriterConfig {
                    segment_id: "pin".into(),
                    tenant_id: "default".into(),
                    logical_path: Some("pin.seg".into()),
                    stripe_rows: 1_024, // several stripes per segment
                    zstd_level,
                    ..Default::default()
                }
                .with_fast_l1(fast_l1);
                cfg.format_version = version;
                let (bytes, _) = SegmentWriter::write_to_vec(recs.clone(), cfg).unwrap();
                got.push((format!("{name} {mode} v{version}"), xxh3_64(&bytes)));
            }
        }
    }
    let got: Vec<(&str, u64)> = got.iter().map(|(k, h)| (k.as_str(), *h)).collect();
    assert_golden("segment", &got, &PINNED_SEGMENTS);
}

const PINNED_FILTERS: [(&str, u64); 3] = [
    ("ascii", 0x0681223e3f24acde),
    ("unicode", 0x53079300a8f93557),
    ("overflow", 0x506ce01f931c089d),
];
// Updated for NAN-6525 (single-stripe `seg_raw_filter` elision) + NAN-6526 (`SEGMENT_WRITER_REVISION = 4`, `SEG3_WRITER_REVISION = 2`).
const PINNED_SEGMENTS: [(&str, u64); 12] = [
    ("ascii fast_l1 v2", 0xb944266e269037ef),
    ("ascii fast_l1 v3", 0x0fba596c06bb4a18),
    ("ascii full v2", 0xedf91f64580fc3cc),
    ("ascii full v3", 0x9f01fe5d66da8de4),
    ("unicode fast_l1 v2", 0xe39671f09068e4cb),
    ("unicode fast_l1 v3", 0xccc9dfd3a2e118ff),
    ("unicode full v2", 0xf4029bf71010f840),
    ("unicode full v3", 0x560688a2721f9dbe),
    ("overflow fast_l1 v2", 0x226fe8dadb1ca5da),
    ("overflow fast_l1 v3", 0xdb10b4ff0ea8c003),
    ("overflow full v2", 0x58cbac31b3dc1476),
    ("overflow full v3", 0x18a1444f6df44724),
];

fn seal_config(segment_id: &str, logical_path: &str) -> WriterConfig {
    let mut cfg = WriterConfig {
        segment_id: segment_id.into(),
        tenant_id: "default".into(),
        logical_path: Some(logical_path.into()),
        ..Default::default()
    }
    .with_fast_l1(true);
    cfg.zstd_level = 1;
    cfg
}

/// Seal shares the buffered rows with the encoder instead of copying them. The borrowing writer
/// must give the bytes and behavior delta of the owning one, and never change a shared row.
#[test]
fn shared_records_encode_to_the_same_bytes_and_are_never_modified() {
    let budget = nano_spool::sizing::resolved_behavior_ledger_budget();
    for (name, mut recs) in [("ascii", ascii_corpus(2_500)), ("unicode", unicode_corpus(700))] {
        // One row over the single-row cap below, and one still carrying the internal tenant key.
        recs[11].payload["unmapped"] = json!({ "huge": "x".repeat(300_000), "list": vec!["y"; 9_000] });
        recs[12].payload["metadata"][INTERNAL_TENANT_META_KEY] = json!("default");
        let before = serde_json::to_vec(&recs).unwrap();
        let cfg = || {
            let mut cfg = seal_config("shared", "shared.seg");
            cfg.stripe_rows = 1_024;
            cfg.max_single_row_bytes = 100_000;
            cfg
        };
        let (owned, _, _, owned_delta) =
            SegmentWriter::write_to_vec_with_sidecars_and_defs(recs.clone(), cfg(), budget, 0, None).unwrap();
        for attempt in 0..2 {
            let (shared, meta, delta) =
                SegmentWriter::write_shared_to_vec(&recs, cfg(), Some((budget, 0, None))).unwrap();
            assert!(shared == owned, "{name} attempt {attempt}: segment bytes differ");
            assert_eq!(meta.row_count, recs.len() as u64);
            assert_eq!(format!("{:?}", delta.unwrap()), format!("{owned_delta:?}"), "{name}: behavior delta");
        }
        let (owned, _) = SegmentWriter::write_to_vec(recs.clone(), cfg()).unwrap();
        let (shared, _, delta) = SegmentWriter::write_shared_to_vec(&recs, cfg(), None).unwrap();
        assert!(shared == owned && delta.is_none(), "{name}: segment without behavior delta differs");
        assert!(serde_json::to_vec(&recs).unwrap() == before, "{name}: a shared row was modified");
    }
}

/// A seal that errors or panics AFTER its rows are shared with the encoder keeps every row and the
/// WAL, publishes nothing, and the retry writes exactly the segment a clean first seal would have.
#[tokio::test]
async fn failed_encode_keeps_rows_and_wal_and_the_retry_writes_the_same_segment() {
    for panic_worker in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let cfg = MultiVmFlusherConfig::new("ingest-0", dir.path());
        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
        // One class, one version, one day: a single bucket holding three source types.
        let mut recs: Vec<OcsfRecord> = ascii_corpus(900);
        for (i, r) in recs.iter_mut().enumerate() {
            r.event_time_ms = 1_766_016_000_000 + (i as i64 * 7919) % 80_000_000;
        }
        flusher.ingest_batch(recs[..500].to_vec()).unwrap();
        flusher.ingest_batch(recs[500..].to_vec()).unwrap();
        let wal_bytes = || -> u64 {
            std::fs::read_dir(dir.path().join("wal"))
                .unwrap()
                .flatten()
                .filter(|e| e.path().is_file())
                .map(|e| e.metadata().unwrap().len())
                .sum()
        };
        let (wal_before, accounted) = (wal_bytes(), flusher.buffered_bytes_est());
        assert!(wal_before > 0);

        for attempt in 0..2 {
            flusher.inject_next_encode_failure_for_test(panic_worker);
            assert!(flusher.flush_ready(true).await.is_err(), "attempt {attempt} must fail");
            assert_eq!(flusher.buffered_row_count(), recs.len());
            assert_eq!(flusher.buffered_bytes_est(), accounted);
            assert!(wal_bytes() >= wal_before, "WAL pruned before the segment was published");
            assert!(catalog.list_active_segments(&CatalogFilter::default()).await.unwrap().is_empty());
        }
        // Rows that arrive between the failure and the retry join the preserved bucket.
        let mut late = recs[0].clone();
        late.id[0] ^= 0x80;
        flusher.ingest_batch(vec![late.clone()]).unwrap();
        recs.push(late);

        let report = flusher.flush_ready(true).await.unwrap();
        assert_eq!((report.segments_flushed, report.rows_flushed), (1, recs.len() as u64));
        assert!(report.wal_files_pruned > 0);
        assert_eq!((flusher.buffered_row_count(), flusher.buffered_bytes_est()), (0, 0));
        assert_eq!(flusher.failed_seal_count(), 0);

        let published = catalog.list_active_segments(&CatalogFilter::default()).await.unwrap();
        let [segment] = published.as_slice() else { panic!("one segment expected") };
        recs.sort_by_key(|r| (r.event_time_ms, r.id));
        let (direct, _) =
            SegmentWriter::write_to_vec(recs, seal_config(&segment.segment_id, &segment.object_key)).unwrap();
        assert!(
            store.get_all(&segment.object_key).unwrap() == direct,
            "segment written after a failed encode (panic={panic_worker}) differs from a clean one"
        );
    }
}
