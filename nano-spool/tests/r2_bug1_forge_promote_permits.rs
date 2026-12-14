// SPDX-License-Identifier: AGPL-3.0-or-later

//! R2 bug 1: `/internal/parsers/forge/promote` waits (bounded) for a promote permit from its
//! own pool instead of failing at once with 429 when another promote of the same tenant (for
//! example the API's background reconcile pass) holds the tenant's share.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nano_spool::ingest::server::{
    acquire_forge_promote_permit, IngestInflightLimiter, MAX_FORGE_PROMOTE_WAITERS,
};

#[tokio::test]
async fn r2_bug1_promote_waits_for_the_tenant_share_instead_of_429() {
    // Default pool of 2: a tenant may hold 1 permit.
    let lim = Arc::new(IngestInflightLimiter::new(2, usize::MAX));
    let waiters = Arc::new(AtomicUsize::new(0));
    let held = lim.try_acquire_for("tenant-a", 0).expect("first promote");
    assert!(lim.try_acquire_for("tenant-a", 0).is_none(), "tenant share is 1");

    // The reconcile push finishes after 300 ms; the interactive promote must then get in.
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(held);
    });
    let t0 = Instant::now();
    let got = acquire_forge_promote_permit(&lim, &waiters, "tenant-a", Duration::from_secs(5)).await;
    release.await.unwrap();
    assert!(got.is_some(), "promote was refused instead of waiting for the share");
    assert!(t0.elapsed() >= Duration::from_millis(250));
    assert_eq!(waiters.load(Ordering::Acquire), 0, "waiter count must be released");
    assert!(lim.inflight_permits() <= 2);
}

#[tokio::test]
async fn r2_bug1_promote_wait_is_bounded_and_the_pool_stays_a_hard_ceiling() {
    let lim = IngestInflightLimiter::new(2, usize::MAX);
    let waiters = AtomicUsize::new(0);
    let _a = lim.try_acquire_for("tenant-a", 0).unwrap();
    let _b = lim.try_acquire_for("tenant-b", 0).unwrap();
    let t0 = Instant::now();
    let got = acquire_forge_promote_permit(&lim, &waiters, "tenant-c", Duration::from_millis(200)).await;
    assert!(got.is_none(), "a full pool must still refuse after the wait");
    assert!(t0.elapsed() >= Duration::from_millis(200));
    assert!(t0.elapsed() < Duration::from_secs(2), "wait must be bounded");
    assert_eq!(lim.inflight_permits(), 2);
    assert_eq!(waiters.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn r2_bug1_promote_waiters_are_capped() {
    let lim = IngestInflightLimiter::new(1, usize::MAX);
    let waiters = AtomicUsize::new(MAX_FORGE_PROMOTE_WAITERS);
    let _held = lim.try_acquire_for("tenant-a", 0).unwrap();
    let t0 = Instant::now();
    let got = acquire_forge_promote_permit(&lim, &waiters, "tenant-b", Duration::from_secs(5)).await;
    assert!(got.is_none());
    assert!(t0.elapsed() < Duration::from_millis(100), "over the waiter cap must refuse at once");
    assert_eq!(waiters.load(Ordering::Acquire), MAX_FORGE_PROMOTE_WAITERS);
}

#[tokio::test]
async fn r2_bug1_free_permit_is_taken_without_waiting() {
    let lim = IngestInflightLimiter::new(2, usize::MAX);
    let waiters = AtomicUsize::new(0);
    let t0 = Instant::now();
    assert!(acquire_forge_promote_permit(&lim, &waiters, "t", Duration::from_secs(5)).await.is_some());
    assert!(t0.elapsed() < Duration::from_millis(20));
}
