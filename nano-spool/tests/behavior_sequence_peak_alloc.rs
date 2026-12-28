// SPDX-License-Identifier: AGPL-3.0-or-later

//! Ground-truth `#[global_allocator]` high-water-mark proof for `OpSequenceReducerState`
//! checkpoint restoration (`Fable P1-8`, `P2-38`).
//!
//! Uses a custom tracking allocator wrapping `std::alloc::System` to measure ACTUAL
//! heap allocation high-water marks (including transient `HashMap` table rehashes and
//! `BTreeMap` node splits) during `restore_from_checkpoint` under a strict 64 KiB budget.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use nano_spool::storage::behavior_sequence_signals::{
    verify_op_sequence_section_encoded_bytes, OpEventPolicy, OpSequenceCheckpointState,
    OpSequenceDelta, OpSequenceReducerState, OP_SEQ_MAX_CHECKPOINT_BYTES,
};

struct TrackingAllocator;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn record_alloc(size: usize) {
    let prev = LIVE_BYTES.fetch_add(size, Ordering::Relaxed);
    let now = prev.saturating_add(size);
    let mut peak = PEAK_BYTES.load(Ordering::Relaxed);
    while now > peak {
        match PEAK_BYTES.compare_exchange_weak(peak, now, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => peak = actual,
        }
    }
}

#[inline]
fn record_dealloc(size: usize) {
    let mut cur = LIVE_BYTES.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(size);
        match LIVE_BYTES.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

// SAFETY: Delegates directly to `std::alloc::System` while updating lock-free atomic counters.
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        record_dealloc(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            // Model transient peak conservatively: new allocation is live before old frees.
            record_alloc(new_size);
            record_dealloc(layout.size());
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOC: TrackingAllocator = TrackingAllocator;

fn live_bytes() -> usize {
    LIVE_BYTES.load(Ordering::SeqCst)
}

fn reset_peak_to_live() -> usize {
    let cur = live_bytes();
    PEAK_BYTES.store(cur, Ordering::SeqCst);
    cur
}

fn peak_bytes() -> usize {
    PEAK_BYTES.load(Ordering::SeqCst)
}

#[test]
fn fable_r5_p1_8_actual_global_allocator_peak_during_checkpoint_restore_within_64kib_budget() {
    const BUDGET: usize = 64 * 1024;
    const T0: i64 = 1_760_000_000_000;

    // 1. Build a genuinely large checkpoint whose ACTUAL serialized JSON wire size
    //    exceeds 512 KiB via the production `fold_op_events` -> `to_checkpoint()` ->
    //    JSON encode -> pre-scan -> bounded JSON decode pipeline (`Fable P1-8`),
    //    including stale early-alphabet entities/bigrams AND a freshest late-alphabet
    //    entity + hottest late-alphabet transition (`P2-38`).
    let mut big = OpSequenceReducerState::with_max_ram_bytes(32 * 1024 * 1024);
    let mut events = Vec::with_capacity(19_000);
    for e in 0..900u64 {
        let subj = format!("aaa-stale-user-{e:04}@corp.example");
        for step in 0..20u64 {
            events.push(OpSequenceDelta {
                subject: subj.clone(),
                source_name: "aws_cloudtrail".into(),
                operation: format!("aaa_op_{:02}_{:02}", e % 25, step),
                is_denied: false,
                is_success: true,
                is_privileged: false,
                status_code: None,
                event_time_ms: T0 + ((e * 20 + step) as i64) * 1_000,
                ingest_time_ms: T0 + ((e * 20 + step) as i64) * 1_000,
                event_uid: Some(format!("stale-{e}-{step}")),
                src_ip: None,
                device_hostname: None,
            });
        }
    }
    // Add hot late-alphabet transition & freshest late-alphabet entity at the very end!
    let fresh_subj = "zzz-freshest-actor@corp.example".to_string();
    for step in 0..80u64 {
        let op = if step % 2 == 0 {
            "zzz_hot_prev"
        } else {
            "zzz_hot_curr"
        };
        events.push(OpSequenceDelta {
            subject: fresh_subj.clone(),
            source_name: "aws_cloudtrail".into(),
            operation: op.into(),
            is_denied: false,
            is_success: true,
            is_privileged: false,
            status_code: None,
            event_time_ms: T0 + 100_000_000 + (step as i64) * 1_000,
            ingest_time_ms: T0 + 100_000_000 + (step as i64) * 1_000,
            event_uid: Some(format!("hot-{step}")),
            src_ip: None,
            device_hostname: None,
        });
    }
    let _ = big.fold_op_events(1, &events, |_| OpEventPolicy::live_normal());
    drop(events);

    // Export, serialize, verify actual encoded JSON > 512 KiB, pre-scan, and decode via
    // the exact production bounded Serde deserializer before measuring restore peak!
    let raw_ckpt = big.to_checkpoint();
    drop(big);
    let encoded_ckpt = serde_json::to_vec(&raw_ckpt).expect("serialize checkpoint");
    drop(raw_ckpt);
    assert!(
        encoded_ckpt.len() > 512 * 1024,
        "P1-8 exported checkpoint serialized JSON MUST exceed 512 KiB (actual: {} bytes)",
        encoded_ckpt.len()
    );
    let mut ext_wrapper = Vec::with_capacity(encoded_ckpt.len() + 32);
    ext_wrapper.extend_from_slice(br#"{"op_sequence_state":"#);
    ext_wrapper.extend_from_slice(&encoded_ckpt);
    ext_wrapper.push(b'}');
    verify_op_sequence_section_encoded_bytes(&ext_wrapper, OP_SEQ_MAX_CHECKPOINT_BYTES)
        .expect("exported >512 KiB checkpoint must pass pre-scanner");
    drop(ext_wrapper);

    let ckpt: OpSequenceCheckpointState =
        serde_json::from_slice(&encoded_ckpt).expect("decode >512 KiB checkpoint");
    drop(encoded_ckpt);

    // 2. Measure ACTUAL allocator high-water mark during `restore_from_checkpoint(ckpt)`
    //    AND ACTUAL retained heap bytes of `tiny_restore` after `ckpt` is consumed!
    let before_restore_live = live_bytes();
    let mut tiny_restore = OpSequenceReducerState::with_max_ram_bytes(BUDGET);
    let ckpt_plus_baseline = reset_peak_to_live();

    tiny_restore.restore_from_checkpoint(ckpt);

    let peak_during_restore = peak_bytes();
    let after_restore_live = live_bytes();
    let peak_delta = peak_during_restore.saturating_sub(ckpt_plus_baseline);

    // Drop `tiny_restore` to measure its EXACT retained allocator footprint!
    let est_bytes = tiny_restore.estimated_ram_bytes();
    let has_fresh_entity = tiny_restore.has_markov_entity(1, "aws_cloudtrail", &fresh_subj);
    let has_hot_bigram =
        tiny_restore.has_partition_bigram(1, "aws_cloudtrail", "zzz_hot_prev", "zzz_hot_curr");
    let has_stalest_entity =
        tiny_restore.has_markov_entity(1, "aws_cloudtrail", "aaa-stale-user-0000@corp.example");
    drop(tiny_restore);
    let after_drop_live = live_bytes();
    let actual_retained_bytes = after_restore_live.saturating_sub(after_drop_live);

    assert!(
        peak_delta <= BUDGET,
        "P1-8 ACTUAL allocator peak live delta during restore ({peak_delta} bytes) exceeded 64 KiB budget ({BUDGET} bytes)! (baseline={before_restore_live}, peak={peak_during_restore})"
    );
    assert!(
        actual_retained_bytes <= BUDGET,
        "P1-8 ACTUAL retained heap bytes of restored reducer ({actual_retained_bytes} bytes) exceeded 64 KiB budget ({BUDGET} bytes)!"
    );
    assert!(
        est_bytes <= BUDGET,
        "estimated_ram_bytes ({est_bytes}) exceeded 64 KiB budget ({BUDGET})"
    );
    assert!(
        actual_retained_bytes <= est_bytes,
        "estimator ({est_bytes} bytes) must conservatively upper-bound actual retained heap ({actual_retained_bytes} bytes)"
    );
    assert!(
        has_fresh_entity,
        "P2-38 freshest late-alphabet entity must survive constrained 64 KiB restore"
    );
    assert!(
        has_hot_bigram,
        "P2-38 hottest late-alphabet transition must survive constrained 64 KiB restore"
    );
    assert!(
        !has_stalest_entity,
        "P2-38 stalest early-alphabet entity should be shed under 64 KiB budget"
    );
}
