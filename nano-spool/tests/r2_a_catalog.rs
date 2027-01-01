// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 2 lane A: cost of one full `nanostore_segments` resync on a search pod.
//!
//! Needs a throwaway Postgres: R2A_PG_TEST_URL=postgres://postgres:r2a@127.0.0.1:18132/r2a
//! Rows are inserted out of band (generate_series) so this test only measures the read side:
//! the exact `list_changes_since(0)` query the crate runs, then the same BTreeMap rebuild +
//! clone + sort that `IncrementalCatalogMirror::poll` (nanosiem-search backend.rs:516-555) and
//! `IncrementalCatalogCache::get_active_segments` (multivm.rs:2059-2110) run.

use nano_spool::storage::catalog::{CatalogSegmentRecord, PgSegmentCatalog, SegmentCatalog};
use std::collections::BTreeMap;
use std::time::Instant;

fn rss_mib() -> f64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&out.stdout).trim().parse::<f64>().unwrap_or(0.0) / 1024.0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "R2: heavy fuzz/load/measurement run; run explicitly with --ignored under memcap-run"]
async fn r2_a_catalog_full_resync_cost() {
    let Ok(url) = nanosiem_test_db::dedicated_url(nanosiem_test_db::Db::Postgres, "R2A_PG_TEST_URL") else {
        println!("R2A_CATALOG skipped: set R2A_PG_TEST_URL");
        return;
    };
    let catalog = PgSegmentCatalog::connect(&url).await.expect("connect");
    catalog.ensure_schema().await.expect("ensure_schema");
    if std::env::var("R2A_SCHEMA_ONLY").is_ok() {
        println!("R2A_CATALOG schema ensured");
        return;
    }
    let rss0 = rss_mib();

    let mut full_ms = Vec::new();
    let mut last: Option<nano_spool::storage::catalog::CatalogChanges> = None;
    let passes: usize = std::env::var("R2A_FULL_PASSES").ok().and_then(|s| s.parse().ok()).unwrap_or(3);
    for _ in 0..passes.max(1) {
        // Drop the previous copy first so only ONE fetched snapshot is live at a time.
        last = None;
        let t = Instant::now();
        let changes = catalog.list_changes_since(0).await.expect("full resync");
        full_ms.push(t.elapsed().as_secs_f64() * 1e3);
        last = Some(changes);
    }
    let changes = last.unwrap();
    let n = changes.records.len();
    let max_seq = changes.max_seq;
    let rss_fetch = rss_mib();
    let approx_json_bytes: usize = changes
        .records
        .iter()
        .take(1000)
        .map(|r| serde_json::to_vec(r).unwrap().len())
        .sum::<usize>()
        / changes.records.len().min(1000).max(1);

    // Mirror rebuild exactly as the search pod does it.
    let t = Instant::now();
    let mut active: BTreeMap<String, CatalogSegmentRecord> = BTreeMap::new();
    for rec in changes.records {
        if rec.is_active() {
            active.insert(rec.segment_id.clone(), rec);
        }
    }
    let btree_ms = t.elapsed().as_secs_f64() * 1e3;

    // This part runs on EVERY poll (2 s TTL), full or incremental, and in multivm.rs on every call.
    let mut clone_sort_ms = Vec::new();
    for _ in 0..3 {
        let t = Instant::now();
        let mut out: Vec<CatalogSegmentRecord> = active.values().cloned().collect();
        out.sort_by(|a, b| {
            b.max_event_time_ms
                .cmp(&a.max_event_time_ms)
                .then_with(|| a.segment_id.cmp(&b.segment_id))
        });
        clone_sort_ms.push(t.elapsed().as_secs_f64() * 1e3);
        std::hint::black_box(&out);
    }
    let rss_mirror = rss_mib();

    let t = Instant::now();
    let delta = catalog.list_changes_since(max_seq).await.expect("delta");
    let delta_ms = t.elapsed().as_secs_f64() * 1e3;

    println!(
        "R2A_CATALOG rows={n} full_resync_query_ms={full_ms:.0?} btree_rebuild_ms={btree_ms:.0} \
         clone_sort_every_poll_ms={clone_sort_ms:.0?} incremental_poll_ms={delta_ms:.1} delta_rows={} \
         approx_record_json_bytes={approx_json_bytes} rss_start_mib={rss0:.0} rss_after_fetch_mib={rss_fetch:.0} rss_with_mirror_mib={rss_mirror:.0}",
        delta.records.len()
    );
}
