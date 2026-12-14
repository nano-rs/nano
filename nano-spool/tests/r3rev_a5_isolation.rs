// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 adversarial review, lane a5: Tier-0 durability and noisy-neighbor isolation.
//!
//! `r3_bug_*` tests fail by design where the round 3 #9 fix (88ca1880f4) does not hold;
//! `r3_ok_*` tests are attacks the code withstood. Every test prints its measured values first.
//! Run with `--test-threads=1`.

use nano_spool::detection::{Tier0Match, Tier0SignalRingBuffer, Tier0SignalsResponse};
use nano_spool::ingest::server::IngestInflightLimiter;
use nano_spool::storage::otel_store::{OtelSpanRecord, OtelStore, OtelStoreConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::path::Path;
use std::time::Instant;

fn rec(event_time_ms: i64, seed: u64) -> OcsfRecord {
    let payload = json!({
        "class_uid": 1007, "category_uid": 1, "activity_id": 1, "time": event_time_ms,
        "device": { "hostname": format!("h{}", seed % 40) },
        "process": { "name": "p", "cmd_line": format!("--seed={seed}") },
        "metadata": { "version": "1.10.0", "log_source": "r3a5" }
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(event_time_ms, 1007, 1, seed),
        event_time_ms,
        ingest_time_ms: event_time_ms + 5,
        class_uid: 1007,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "r3a5".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

fn mk(idx: usize, rule: u32, now: i64) -> Tier0Match {
    Tier0Match {
        record_index: idx,
        event_id: [0u8; 16],
        event_time_ms: now,
        ingest_time_ms: now,
        class_uid: 1007,
        rule_id: rule,
        rule_uid: format!("rule-{rule}"),
        rule_name: format!("rule {rule}"),
        severity: "high".into(),
        computed_fields: None,
    }
}

fn push_n(ring: &Tier0SignalRingBuffer, tenant: &str, n: usize, now: i64) {
    let recs: Vec<OcsfRecord> = (0..n).map(|i| rec(now, i as u64)).collect();
    let matches: Vec<Tier0Match> = (0..n).map(|i| mk(i, 1, now)).collect();
    ring.push_matches(tenant, &recs, &matches);
}

/// Exact copy of the consumer's ring-gap predicate (nanosiem-search/src/nano_ocsf/signals.rs
/// lines 1811-1813 at fcb86d74f5).
/// The consumer's gap rule (nanosiem-search signals.rs), including the R3-a5-2 fix: a highest
/// evicted seq past the cursor is a gap even when `oldest_seq` is old.
fn consumer_sees_ring_gap(page: &Tier0SignalsResponse, since_seq: u64) -> bool {
    match page.oldest_seq {
        Some(oldest) => {
            (since_seq > 0 && oldest > since_seq.saturating_add(1))
                || (since_seq == 0 && oldest > 1 && page.dropped_total > 0)
                || (page.max_evicted_seq > since_seq && page.dropped_total > 0)
        }
        None => false,
    }
}

/// Fair eviction (round 3 #9) removes signals from the MIDDLE of the ring. The consumer only
/// detects loss through `oldest_seq > since_seq + 1`. One old, already-drained signal of a quiet
/// tenant stays at the front forever, so every later overflow of a busy tenant is silent: no ring
/// gap is recorded and no Tier-1 catch-up runs for it (only the 15-minute safety sweep remains).
#[test]
fn r3_bug_tier0_fair_eviction_hides_ring_gap_from_consumer() {
    let now = chrono::Utc::now().timestamp_millis();
    let ring = Tier0SignalRingBuffer::with_capacity(100);
    // Quiet tenant B: one signal, long ago drained.
    push_n(&ring, "tenant-b", 1, now);
    push_n(&ring, "tenant-a", 10, now);
    let first = ring.drain_since(0, 1000);
    let since_seq = first.next_seq; // consumer processed everything: seq 1..=11
    assert_eq!(since_seq, 11);

    // Tenant A bursts 200 signals before the next drain tick (100-slot ring).
    push_n(&ring, "tenant-a", 200, now);
    let page = ring.drain_since(since_seq, 1000);
    let delivered = page.signals.len() as u64;
    let produced = page.latest_seq - since_seq;
    let lost = produced - delivered;
    let gap = consumer_sees_ring_gap(&page, since_seq);
    println!(
        "[ring-gap] capacity=100 since_seq={since_seq} latest_seq={} oldest_seq={:?} produced_after_cursor={produced} delivered={delivered} lost={lost} dropped_total={} consumer_detects_gap={gap}",
        page.latest_seq, page.oldest_seq, page.dropped_total
    );
    assert!(lost > 0, "setup: the burst must overflow the ring");
    assert!(
        gap,
        "{lost} undrained Tier-0 signals were evicted after the cursor, but oldest_seq={:?} (tenant B's stale drained signal) hides the gap from the consumer",
        page.oldest_seq
    );
}

/// The same hidden gap persists: as long as B's drained signal sits at the front, every later
/// overflow is invisible.
#[test]
fn r3_bug_tier0_hidden_gap_persists_across_many_ticks() {
    let now = chrono::Utc::now().timestamp_millis();
    let ring = Tier0SignalRingBuffer::with_capacity(64);
    push_n(&ring, "tenant-b", 1, now);
    let mut since = ring.drain_since(0, 1000).next_seq;
    let (mut lost_total, mut gaps_seen) = (0u64, 0usize);
    for _tick in 0..20 {
        push_n(&ring, "tenant-a", 150, now);
        let page = ring.drain_since(since, 1000);
        lost_total += (page.latest_seq - since) - page.signals.len() as u64;
        if consumer_sees_ring_gap(&page, since) {
            gaps_seen += 1;
        }
        since = page.next_seq;
    }
    println!("[ring-gap-ticks] ticks=20 lost_total={lost_total} gaps_seen={gaps_seen} oldest_seq={:?}", ring.drain_since(0, 1).oldest_seq);
    assert!(lost_total > 0);
    assert_eq!(gaps_seen, 20, "{lost_total} signals lost over 20 ticks, consumer saw a gap on only {gaps_seen}");
}

/// Fairness is keyed on the tenant id. Many tenant ids holding one signal each (possible where
/// X-Tenant-Id is trusted: internal relay, NANO_ALLOW_STATIC_KEY_TENANT_HEADER, or many real small
/// tenants) make the large tenant B "the heaviest", so B's undrained backlog is what is evicted.
#[test]
fn r3_bug_tier0_ring_tenant_id_spray_evicts_large_tenant_backlog() {
    let now = chrono::Utc::now().timestamp_millis();
    let cap = 4096;
    let ring = Tier0SignalRingBuffer::with_capacity(cap);
    push_n(&ring, "tenant-b", 2000, now); // B's real, undrained backlog
    let t = Instant::now();
    for i in 0..4000usize {
        push_n(&ring, &format!("spray-{i:05}"), 1, now);
    }
    let push_ms = t.elapsed().as_millis();
    let page = ring.drain_since(0, 10_000);
    let b_left = page.signals.iter().filter(|s| s.tenant_id == "tenant-b").count();
    let spray_left = page.signals.len() - b_left;
    println!("[ring-spray] cap={cap} b_before=2000 b_left={b_left} spray_kept={spray_left} dropped_total={} push_ms={push_ms}", page.dropped_total);
    assert!(
        b_left >= 1000,
        "tenant B kept only {b_left} of 2000 undrained signals; 4000 one-signal tenant ids kept {spray_left}"
    );
}

/// Cost of `push_fair` when the ring is full and holds many tenants: each push scans the
/// per-tenant map (`max_by`) and the ring (`position`) under the ring lock that every ingest
/// worker and the drain route share. Baseline: the same batch into a full ring of ONE tenant.
#[test]
fn r3_bug_tier0_ring_push_cost_with_many_small_tenants() {
    let now = chrono::Utc::now().timestamp_millis();
    let cap = 16_384;
    let recs: Vec<OcsfRecord> = (0..600).map(|i| rec(now, i)).collect();
    let matches: Vec<Tier0Match> = (0..16_800usize).map(|i| mk(i % 600, (i / 600) as u32, now)).collect();

    let base = Tier0SignalRingBuffer::with_capacity(cap);
    push_n(&base, "t-only", cap, now);
    let t = Instant::now();
    base.push_matches("tenant-a", &recs, &matches);
    let base_ms = t.elapsed().as_secs_f64() * 1000.0;

    let ring = Tier0SignalRingBuffer::with_capacity(cap);
    for i in 0..cap {
        push_n(&ring, &format!("t-{i:05}"), 1, now);
    }
    // Tenant A: one batch of 16,800 matches under one lock hold (the r2 scenario size).
    let t = Instant::now();
    ring.push_matches("tenant-a", &recs, &matches);
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    println!(
        "[ring-cost] debug build cap={cap} a_batch=16800 one_tenant_ring_push_ms={base_ms:.0} many_tenant_ring_push_ms={ms:.0} ratio={:.0}x per_push_us={:.1}",
        ms / base_ms.max(0.001),
        ms * 1000.0 / 16_800.0
    );
    assert!(
        ms < base_ms * 10.0 + 500.0,
        "one push batch held the ring lock {ms:.0} ms with 16,384 tenants in the ring vs {base_ms:.0} ms with one"
    );
}

/// The per-tenant cap (all but a quarter of the pool) only protects B from ONE noisy tenant.
/// Two noisy tenants together hold every permit.
#[test]
fn r3_bug_ingest_two_noisy_tenants_take_every_permit() {
    let lim = IngestInflightLimiter::new(16, usize::MAX / 2);
    let cap = lim.per_tenant_cap();
    let mut held = Vec::new();
    let mut a1 = 0;
    while let Some(g) = lim.try_acquire_for("tenant-a1", 1024) {
        held.push(g);
        a1 += 1;
    }
    let mut a2 = 0;
    while let Some(g) = lim.try_acquire_for("tenant-a2", 1024) {
        held.push(g);
        a2 += 1;
    }
    let b = lim.try_acquire_for("tenant-b", 1024).is_some();
    println!("[ingest-permits] pool=16 per_tenant_cap={cap} a1_held={a1} a2_held={a2} b_admitted={b}");
    assert!(b, "tenant B found no permit: tenant-a1 holds {a1} and tenant-a2 holds {a2} of 16");
}

/// Forge uses the same limiter with the default pool of 2. Wave 6B: the pool is a hard
/// ceiling, so a busy tenant holds at most 1 and the other permit is kept for a tenant with
/// nothing in flight. (Before, two tenants each holding one locked everyone else out; the
/// first version of this fix admitted a third job past the pool, which is not allowed.)
#[test]
fn r3_bug_forge_two_tenants_take_both_forge_permits() {
    let lim = IngestInflightLimiter::new(2, usize::MAX);
    let mut a = Vec::new();
    while let Some(g) = lim.try_acquire_for("tenant-a1", 0) {
        a.push(g);
    }
    let b = lim.try_acquire_for("tenant-b", 0);
    let c = lim.try_acquire_for("tenant-c", 0).is_some();
    println!(
        "[forge-permits] pool=2 busy_cap={} reserve={} a1_held={} b_admitted={} c_admitted={c} in_flight={}",
        lim.per_tenant_cap(),
        lim.idle_tenant_reserve(),
        a.len(),
        b.is_some(),
        lim.inflight_permits()
    );
    assert_eq!(a.len(), 1, "a busy tenant takes at most one of two forge permits");
    assert!(b.is_some(), "tenant B's forge request is refused while tenant A holds its share");
    assert!(!c, "the pool of 2 is a hard ceiling");
    assert!(lim.inflight_permits() <= 2);
}

/// The per-tenant share counts batches, not bytes; the byte budget is global. Tenant A sends
/// 64 MiB bodies until refused; B's 4 KiB batch must still fit, and the total never exceeds
/// the configured 256 MiB (Wave 6B: A gets at most the budget minus the idle-tenant quarter,
/// 192 MiB, instead of the whole 256 MiB plus an overdraft for B).
#[test]
fn r3_bug_ingest_one_tenant_exhausts_global_inflight_bytes() {
    let mib = 1024 * 1024;
    let lim = IngestInflightLimiter::new(16, 256 * mib);
    let mut held = Vec::new();
    while let Some(g) = lim.try_acquire_for("tenant-a", 64 * mib) {
        held.push(g);
    }
    let a_bytes = lim.inflight_bytes();
    let b = lim.try_acquire_for("tenant-b", 4096);
    println!(
        "[ingest-bytes] pool=16 budget=256MiB a_bodies={}x64MiB a_bytes={a_bytes} b_4KiB_admitted={} total={}",
        held.len(),
        b.is_some(),
        lim.inflight_bytes()
    );
    assert!(b.is_some(), "tenant B's 4 KiB batch is refused: tenant A holds the whole byte budget");
    assert!(a_bytes <= 256 * mib - lim.idle_tenant_reserve_bytes());
    assert!(lim.inflight_bytes() <= 256 * mib, "byte budget exceeded");
}

/// Wave 6B: under a flood from many tenants (each acquiring and releasing as fast as it can,
/// with 1 to 32 MiB bodies) the total in flight never exceeds the configured permits or bytes.
#[test]
fn r3_ingest_limiter_totals_never_exceed_the_configured_caps() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let mib = 1024 * 1024;
    for (pool, budget) in [(16usize, 256 * mib), (2, 64 * mib), (1, 32 * mib), (5, 100 * mib)] {
        let lim = Arc::new(IngestInflightLimiter::new(pool, budget));
        let max_permits = Arc::new(AtomicUsize::new(0));
        let max_bytes = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..24)
            .map(|t| {
                let (lim, mp, mb) = (Arc::clone(&lim), Arc::clone(&max_permits), Arc::clone(&max_bytes));
                std::thread::spawn(move || {
                    let tenant = format!("t{}", t % 6);
                    let mut held = Vec::new();
                    for i in 0..2_000usize {
                        let body = ((t * 7 + i * 13) % 32 + 1) * mib;
                        if let Some(g) = lim.try_acquire_for(&tenant, body) {
                            held.push(g);
                        }
                        mp.fetch_max(lim.inflight_permits(), Ordering::Relaxed);
                        mb.fetch_max(lim.inflight_bytes(), Ordering::Relaxed);
                        if held.len() > 3 || i % 3 == 0 {
                            held.clear();
                        }
                    }
                })
            })
            .collect();
        for h in threads {
            h.join().unwrap();
        }
        let (p, b) = (max_permits.load(Ordering::Relaxed), max_bytes.load(Ordering::Relaxed));
        println!("[limiter-flood] pool={pool} budget={budget} max_in_flight_permits={p} max_in_flight_bytes={b}");
        assert!(p <= pool, "{p} permits in flight with a pool of {pool}");
        assert!(b <= budget, "{b} bytes in flight with a budget of {budget}");
    }
}

fn span(tenant: &str, i: u64, start_ms: i64) -> OtelSpanRecord {
    serde_json::from_value(json!({
        "trace_id": format!("{:032x}", (i as u128) << 8 | if tenant == "tenant-a" { 0xa } else { 0xb }),
        "span_id": format!("{:016x}", i + 1),
        "service_name": format!("svc-{tenant}"),
        "span_name": "GET /x",
        "start_time_ns": start_ms * 1_000_000,
        "end_time_ns": start_ms * 1_000_000 + 5_000_000,
        "duration_ns": 5_000_000u64,
        "attributes": { "pad": "y".repeat(256) },
        "tenant_id": tenant,
    }))
    .unwrap()
}

fn dir_bytes(p: &Path) -> u64 {
    let mut total = 0;
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let md = e.metadata().unwrap();
            if md.is_dir() {
                total += dir_bytes(&e.path());
            } else if e.path().extension().is_some_and(|x| x == "ospan") {
                total += md.len();
            }
        }
    }
    total
}

/// OTel byte cap: the r2 test flushes B alone. In real traffic B's few spans share a flush with
/// A's flood, so the segment holds tenants [A, B]; its bytes are split 50/50 and eviction of "the
/// oldest segment of the heaviest tenant (A)" takes that mixed segment, and B's trace with it.
#[test]
fn r3_bug_otel_mixed_segment_eviction_drops_tenant_b_trace() {
    let tmp = tempfile::tempdir().unwrap();
    let now = chrono::Utc::now().timestamp_millis();
    let mut cfg = OtelStoreConfig::default();
    cfg.flush_interval_secs = 0;
    cfg.compact_threshold = 0;
    let probe = OtelStore::open_with_config(tmp.path().join("probe"), cfg.clone()).unwrap();
    probe.ingest_spans((0..2000).map(|i| span("tenant-a", i, now)).collect()).unwrap();
    probe.flush().unwrap();
    let seg_bytes = dir_bytes(&tmp.path().join("probe"));
    drop(probe);

    cfg.max_otel_bytes = seg_bytes * 3;
    let store = OtelStore::open_with_config(tmp.path().join("otel"), cfg).unwrap();
    // One flush window: B's 10 spans arrive alongside A's 2,000.
    store.ingest_spans((0..10).map(|i| span("tenant-b", i, now - 60_000)).collect()).unwrap();
    store.ingest_spans((0..2000).map(|i| span("tenant-a", 1_000_000 + i, now - 60_000)).collect()).unwrap();
    store.flush().unwrap();
    let b_trace = format!("{:032x}", (7u128) << 8 | 0xb);
    let (b_before, _) = store.get_trace_for_tenant(Some("tenant-b"), &b_trace, 10).unwrap();
    for batch in 0..6u64 {
        store
            .ingest_spans((0..2000).map(|i| span("tenant-a", batch * 4096 + i, now)).collect())
            .unwrap();
        store.flush().unwrap();
    }
    let rep = store.flush_and_maintain().unwrap();
    let (b_after, _) = store.get_trace_for_tenant(Some("tenant-b"), &b_trace, 10).unwrap();
    println!(
        "[otel-mixed] seg_bytes={seg_bytes} cap={} b_before={} b_after={} eviction={:?}",
        seg_bytes * 3,
        b_before.len(),
        b_after.len(),
        rep.fifo_eviction
    );
    assert_eq!(b_before.len(), 1);
    assert_eq!(b_after.len(), 1, "tenant B's trace (10 spans) was evicted with a mixed [A, B] segment by tenant A's flood");
}
