// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6178: ingest sheds load with HTTP 429 when its ESTIMATE of buffered memory reaches a cap.
//! An estimate below the real heap means an out-of-memory kill instead of a 429, so these tests
//! compare it with what the allocator really handed out, and check that seals limited by memory
//! always make progress and give everything back.

use nano_spool::storage::catalog::InMemorySegmentCatalog;
use nano_spool::storage::multivm::{MultiVmFlushReport, MultiVmFlusherConfig, MultiVmIngestFlusher};
use nano_spool::storage::object_store::InMemoryObjectStore;
use nano_spool::types::{OcsfRecord, OcsfVersion};
use serde_json::{json, Value};
use std::alloc::{GlobalAlloc, Layout};
use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;
use tikv_jemallocator::{usable_size, Jemalloc};

/// jemalloc plus a per-thread count of the bytes it really reserves (size class, not request).
struct Metered;

thread_local! {
    static HELD: Cell<isize> = const { Cell::new(0) };
}

fn add(bytes: isize) {
    let _ = HELD.try_with(|h| h.set(h.get() + bytes));
}

// SAFETY: every call is forwarded unchanged to jemalloc; `usable_size` only sees live pointers.
unsafe impl GlobalAlloc for Metered {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = Jemalloc.alloc(layout);
        if !p.is_null() {
            add(usable_size(p) as isize);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        add(-(usable_size(p) as isize));
        Jemalloc.dealloc(p, layout)
    }
}

#[global_allocator]
static GLOBAL: Metered = Metered;

fn record(i: usize, payload: Value, wire_bytes: usize) -> OcsfRecord {
    let mut id = [0u8; 16];
    id[8..].copy_from_slice(&(i as u64).to_be_bytes());
    OcsfRecord {
        id,
        event_time_ms: 1_766_016_000_000 + i as i64,
        ingest_time_ms: 1_766_016_000_000,
        class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "windows_sysmon".into(),
        wire_bytes,
        payload,
        matched_rule_ids: Vec::new(),
    }
}

/// `rows` records whose payloads come from parsing `text(i)`, as ingest builds them.
fn parsed(rows: usize, text: impl Fn(usize) -> String) -> Vec<OcsfRecord> {
    let mut out = Vec::with_capacity(rows);
    for i in 0..rows {
        let text = text(i);
        out.push(record(i, serde_json::from_str(&text).unwrap(), text.len()));
    }
    out
}

fn process_event(i: usize) -> String {
    json!({
        "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": 1_766_016_000_000u64 + i as u64,
        "metadata": { "version": "1.10.0", "log_source": "windows_sysmon", "product": { "name": "Sysmon", "vendor_name": "Microsoft" } },
        "device": { "hostname": format!("lt-{i:04}.corp.local"), "ip": "10.1.2.3" },
        "actor": { "user": { "name": format!("user{i}"), "domain": "CORP" }, "process": { "name": "explorer.exe", "pid": i } },
        "process": {
            "name": "powershell.exe", "pid": i, "cmd_line": format!("powershell.exe -NoProfile -File C:\\Jobs\\{i}.ps1"),
            "file": { "path": "C:\\Windows\\System32\\powershell.exe", "hashes": { "sha256": "ab".repeat(32) } },
            "parent_process": { "name": "explorer.exe", "cmd_line": "C:\\Windows\\explorer.exe" }
        },
        "unmapped": { "RuleName": "-", "IntegrityLevel": "Medium", "ProcessGuid": format!("{{{i:032x}}}") }
    })
    .to_string()
}

fn flusher(dir: &std::path::Path, configure: impl FnOnce(&mut MultiVmFlusherConfig)) -> MultiVmIngestFlusher {
    let mut cfg = MultiVmFlusherConfig::new("ingest-0", dir);
    configure(&mut cfg);
    MultiVmIngestFlusher::open(cfg, Arc::new(InMemoryObjectStore::new()), Arc::new(InMemorySegmentCatalog::new()))
        .unwrap()
}

#[test]
fn buffered_estimate_matches_the_real_heap() {
    let wide = |keys: usize| {
        move |i: usize| {
            let fields: serde_json::Map<String, Value> =
                (0..keys).map(|k| (format!("field_{:03}", (k * 37) % keys), json!(format!("v{i}-{k}")))).collect();
            Value::Object(fields).to_string()
        }
    };
    for (name, build) in [
        ("process events", Box::new(|| parsed(2_000, process_event)) as Box<dyn Fn() -> Vec<OcsfRecord>>),
        ("one-key objects", Box::new(|| parsed(2_000, |i| format!(r#"{{"a":{{"b":{{"c":{{"d":{i}}}}}}}}}"#)))),
        ("12 keys", Box::new(move || parsed(1_000, wide(12)))),
        ("60 keys", Box::new(move || parsed(1_000, wide(60)))),
        ("400 keys", Box::new(move || parsed(200, wide(400)))),
        ("4 KiB raw log", Box::new(|| parsed(1_000, |i| json!({ "raw_data": "x".repeat(4_096), "n": i }).to_string()))),
        ("arrays", Box::new(|| parsed(1_000, |i| json!({ "ips": vec!["10.0.0.1"; 40], "n": [i, 1, 2] }).to_string()))),
    ] {
        let before = HELD.get();
        let records = build();
        let real = (HELD.get() - before) as f64;
        let dir = tempfile::tempdir().unwrap();
        let f = flusher(dir.path(), |_| {});
        f.ingest_batch(records).unwrap();
        let ratio = f.buffered_bytes_est() as f64 / real;
        println!("{name}: estimate / real heap = {ratio:.2}");
        assert!((0.95..=1.35).contains(&ratio), "{name}: estimate is {ratio:.2}x the real heap");
    }
}

async fn flush(f: &MultiVmIngestFlusher) -> anyhow::Result<MultiVmFlushReport> {
    tokio::time::timeout(Duration::from_secs(60), f.flush_ready(true)).await.expect("seal stalled")
}

/// Every bucket here needs more scratch memory than the whole budget. Each must still seal, one at
/// a time, and a failed seal must return its share.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seals_larger_than_the_scratch_budget_run_alone_and_never_stall() {
    let dir = tempfile::tempdir().unwrap();
    let f = flusher(dir.path(), |cfg| {
        cfg.flush_concurrency = 8;
        cfg.max_seal_scratch_bytes = 1;
    });
    let mut records = parsed(1_200, process_event);
    for (i, r) in records.iter_mut().enumerate() {
        r.class_uid = 9_001 + (i % 12) as u32; // 12 buckets
    }
    f.ingest_batch(records).unwrap();
    for panic_worker in [false, true] {
        f.inject_next_encode_failure_for_test(panic_worker);
        assert!(flush(&f).await.is_err());
        assert!(f.buffered_row_count() > 0);
    }
    flush(&f).await.unwrap();
    assert_eq!(f.total_rows_flushed(), 1_200);
    assert_eq!((f.buffered_row_count(), f.buffered_bytes_est()), (0, 0));
}
