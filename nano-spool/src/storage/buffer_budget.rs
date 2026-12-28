// SPDX-License-Identifier: AGPL-3.0-or-later

//! Admission to the in-memory ingest buffer BEFORE a batch is parsed (NAN-6178).
//!
//! The flusher refuses a batch once its buffer is full, but it could only do that after the batch
//! had been parsed: under overload a fifth of all parsed batches were thrown away, and many
//! batches parsed at once could overshoot the cap together. A request now reserves its expected
//! share of the buffer first. The check after parsing stays as the backstop.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;

/// 1.0 in the fixed point the heap/wire ratio is kept in. Fine enough that a batch of a few bytes
/// still moves the average.
const RATIO_ONE: u64 = 1 << 32;
/// Heap bytes a buffered event takes per wire byte until real batches are seen.
const DEFAULT_RATIO: u64 = 8 * RATIO_ONE;
/// Limits on the learned ratio, so one odd batch can neither open nor close admission.
const RATIO_RANGE: (u64, u64) = (RATIO_ONE, 32 * RATIO_ONE);
/// Wire bytes after which a batch counts fully towards the learned ratio.
const FULL_WEIGHT_WIRE_BYTES: usize = 1024 * 1024;

/// Bytes buffered by the flusher plus bytes promised to requests still being parsed.
#[derive(Debug)]
pub struct IngestBufferBudget {
    /// `max_buffered_bytes`; 0 = unlimited.
    cap: usize,
    /// The flusher's own estimate of what it holds (shared with it).
    buffered: Arc<AtomicUsize>,
    reserved: AtomicUsize,
    ratio: AtomicU64,
    refused: AtomicU64,
    /// Bytes the last refused request needed, while draining the buffer would let it in; else 0.
    drain_for: AtomicUsize,
    /// Wakes the flusher.
    flush_notify: Arc<Notify>,
}

impl IngestBufferBudget {
    pub fn new(cap: usize, buffered: Arc<AtomicUsize>, flush_notify: Arc<Notify>) -> Arc<Self> {
        Arc::new(Self {
            cap,
            buffered,
            reserved: AtomicUsize::new(0),
            ratio: AtomicU64::new(DEFAULT_RATIO),
            refused: AtomicU64::new(0),
            drain_for: AtomicUsize::new(0),
            flush_notify,
        })
    }

    /// Learn from a buffered batch how much heap its wire bytes turned into (moving average).
    pub fn observe(&self, wire_bytes: usize, heap_bytes: usize) {
        if wire_bytes == 0 {
            return;
        }
        let seen = (heap_bytes as u128 * u128::from(RATIO_ONE) / wire_bytes as u128)
            .clamp(RATIO_RANGE.0.into(), RATIO_RANGE.1.into()) as i64;
        let weight = wire_bytes.min(FULL_WEIGHT_WIRE_BYTES) as i64;
        let _ = self.ratio.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
            // At most 2^37 * 2^20, so this cannot overflow.
            let old = old as i64;
            Some((old + (seen - old) * weight / (8 * FULL_WEIGHT_WIRE_BYTES as i64)) as u64)
        });
    }

    /// Bytes promised to requests that are still being parsed.
    pub fn reserved_bytes(&self) -> usize {
        self.reserved.load(Ordering::Acquire)
    }

    /// Requests refused because the buffer had no room for them.
    pub fn refused_total(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// True when nothing more fits, so a request can be refused before its body is read.
    pub fn is_full(&self) -> bool {
        self.cap > 0 && self.buffered.load(Ordering::Acquire).saturating_add(self.reserved_bytes()) >= self.cap
    }

    /// Reserve room for a request of `wire_bytes` (decompressed). `None` when it does not fit.
    ///
    /// `privileged` requests (audit events and detection signals sent with the internal token) are
    /// counted but never refused here: the flusher keeps 25% above the cap for them.
    pub fn try_reserve(self: &Arc<Self>, wire_bytes: usize, privileged: bool) -> Option<BufferReservation> {
        let reservation =
            BufferReservation { budget: Arc::clone(self), bytes: AtomicUsize::new(0), privileged };
        reservation.try_grow(wire_bytes).then_some(reservation)
    }

    /// True while a refused request is still kept out by what is buffered, so the flusher should
    /// drain without waiting for its high-water mark. Forgets the request once it would fit.
    pub fn wants_drain(&self) -> bool {
        let need = self.drain_for.load(Ordering::Acquire);
        if need == 0 {
            return false;
        }
        let buffered = self.buffered.load(Ordering::Acquire);
        let wanted = buffered > 0 && buffered.saturating_add(self.reserved_bytes()).saturating_add(need) > self.cap;
        if !wanted {
            let _ = self.drain_for.compare_exchange(need, 0, Ordering::AcqRel, Ordering::Relaxed);
        }
        wanted
    }

    /// The flusher took something to drain; only a new refusal asks for more.
    pub fn drain_started(&self) {
        self.drain_for.store(0, Ordering::Release);
    }

    /// Wake the flusher for a refused request that needed `need` bytes beyond `reserved`, unless
    /// the other reservations alone keep it out: an early flush would then only cut small segments.
    fn request_drain(&self, need: usize, reserved: usize) {
        if self.buffered.load(Ordering::Acquire) > 0 && reserved.saturating_add(need) <= self.cap {
            self.drain_for.store(need, Ordering::Release);
            self.flush_notify.notify_one();
        }
    }

    fn expected_heap(&self, wire_bytes: usize) -> usize {
        (wire_bytes as u128 * u128::from(self.ratio.load(Ordering::Relaxed)) / u128::from(RATIO_ONE))
            .min(usize::MAX as u128) as usize
    }
}

/// One request's share of the buffer, given back on drop. It lives in the request's
/// `InflightGuard`, which moves into the blocking worker, so an error, a panic or a client that
/// disconnects all release it, and only once the work is over.
#[derive(Debug)]
pub struct BufferReservation {
    budget: Arc<IngestBufferBudget>,
    bytes: AtomicUsize,
    privileged: bool,
}

impl BufferReservation {
    /// Reserve room for `wire_bytes` more, e.g. as a compressed body expands.
    pub fn try_grow(&self, wire_bytes: usize) -> bool {
        let b = &self.budget;
        let need = b.expected_heap(wire_bytes);
        let own = self.bytes.load(Ordering::Relaxed);
        let granted = b.reserved.try_update(Ordering::AcqRel, Ordering::Acquire, |reserved| {
            let next = reserved.saturating_add(need);
            let buffered = b.buffered.load(Ordering::Acquire);
            // A request bigger than the free room still goes ahead when it is the only one, or it
            // could never be accepted at all.
            let alone = reserved <= own && buffered < b.cap;
            (self.privileged || b.cap == 0 || alone || buffered.saturating_add(next) <= b.cap).then_some(next)
        });
        match granted {
            Ok(_) => {
                self.bytes.fetch_add(need, Ordering::Relaxed);
            }
            Err(reserved) => {
                b.refused.fetch_add(1, Ordering::Relaxed);
                b.request_drain(need, reserved);
            }
        }
        granted.is_ok()
    }
}

impl Drop for BufferReservation {
    fn drop(&mut self) {
        self.budget.reserved.fetch_sub(*self.bytes.get_mut(), Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(cap: usize) -> (Arc<IngestBufferBudget>, Arc<AtomicUsize>) {
        let buffered = Arc::new(AtomicUsize::new(0));
        (IngestBufferBudget::new(cap, Arc::clone(&buffered), Arc::default()), buffered)
    }

    #[test]
    fn reservations_and_buffered_bytes_share_one_cap() {
        let (b, buffered) = budget(8_000);
        let first = b.try_reserve(400, false).unwrap(); // 3,200 at the default 8x
        let second = b.try_reserve(400, false).unwrap();
        assert_eq!(b.reserved_bytes(), 6_400);
        assert!(b.try_reserve(400, false).is_none(), "9,600 is over the cap");
        assert!(!second.try_grow(400), "nor can a reservation grow past it");
        assert_eq!((b.reserved_bytes(), b.refused_total()), (6_400, 2));
        drop(first);
        buffered.store(4_800, Ordering::Relaxed);
        assert!(b.is_full());
        assert!(b.try_reserve(1, false).is_none(), "buffered bytes count too");
        drop(second);
        assert!(!b.is_full());
        assert_eq!(b.reserved_bytes(), 0);
    }

    #[test]
    fn a_request_larger_than_the_buffer_runs_alone() {
        let (b, buffered) = budget(1_000);
        let big = b.try_reserve(10_000, false).unwrap();
        assert!(big.try_grow(10_000), "and may keep growing");
        assert!(b.try_reserve(1, false).is_none());
        drop(big);
        buffered.store(1_000, Ordering::Relaxed);
        assert!(b.try_reserve(1, false).is_none(), "a full buffer refuses even a lone request");
    }

    #[test]
    fn privileged_requests_are_counted_but_never_refused() {
        let (b, buffered) = budget(1_000);
        buffered.store(1_000, Ordering::Relaxed);
        let audit = b.try_reserve(100, true).unwrap();
        assert_eq!((b.reserved_bytes(), b.refused_total()), (800, 0));
        drop(audit);
        assert_eq!(b.reserved_bytes(), 0);
    }

    #[test]
    fn ratio_follows_real_batches_and_ignores_tiny_odd_ones() {
        let (b, _) = budget(0);
        for _ in 0..100 {
            b.observe(FULL_WEIGHT_WIRE_BYTES, 3 * FULL_WEIGHT_WIRE_BYTES);
        }
        assert!((3_000..3_200).contains(&b.expected_heap(1_000)), "{}", b.expected_heap(1_000));
        b.observe(10, 1_000_000);
        b.observe(0, 5);
        assert!((3_000..3_200).contains(&b.expected_heap(1_000)));
    }

    #[test]
    fn small_batches_move_the_ratio_as_far_as_their_bytes_do() {
        const WIRE: usize = 64 * 1024 * 1024;
        for batch in [100, 1024, 10 * 1024, FULL_WEIGHT_WIRE_BYTES] {
            for (heap_per_wire, expected) in [(3, 3.0), (20, 20.0)] {
                let (b, _) = budget(0);
                let before = b.expected_heap(1 << 30);
                b.observe(batch, heap_per_wire * batch);
                assert_ne!(b.expected_heap(1 << 30), before, "one {batch} byte batch must count");
                for _ in 0..WIRE / batch {
                    b.observe(batch, heap_per_wire * batch);
                }
                let ratio = b.expected_heap(1 << 30) as f64 / (1u64 << 30) as f64;
                assert!((ratio - expected).abs() < 0.02, "{batch} byte batches: {ratio} vs {expected}");
            }
        }
    }

    #[tokio::test]
    async fn a_refusal_wakes_the_flusher_only_when_draining_would_help() {
        use std::time::Duration;
        let buffered = Arc::new(AtomicUsize::new(0));
        let wake = Arc::new(Notify::new());
        let b = IngestBufferBudget::new(8_000, Arc::clone(&buffered), Arc::clone(&wake));
        let woken = || async { tokio::time::timeout(Duration::from_millis(50), wake.notified()).await.is_ok() };

        let held = b.try_reserve(500, false).unwrap(); // 4,000 at the default 8x
        assert!(b.try_reserve(600, false).is_none());
        assert!(!woken().await && !b.wants_drain(), "nothing is buffered");

        buffered.store(2_000, Ordering::Relaxed); // well under the 60% high-water mark
        assert!(b.try_reserve(600, false).is_none());
        assert!(!woken().await && !b.wants_drain(), "the other reservation alone keeps it out");

        assert!(b.try_reserve(400, false).is_none());
        assert!(woken().await && b.wants_drain());
        b.drain_started();
        assert!(!b.wants_drain(), "one refusal asks for one drain");

        let other = b.try_reserve(100, false).unwrap();
        assert!(!held.try_grow(200), "a compressed body that expands too far asks as well");
        assert!(woken().await && b.wants_drain());
        drop((held, other));
        assert!(!b.wants_drain(), "it would fit now");
    }

    #[test]
    fn concurrent_reservations_never_pass_the_cap_and_all_come_back() {
        let (b, _) = budget(80_000);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..5_000 {
                        if let Some(r) = b.try_reserve(1_000, false) {
                            assert!(b.reserved_bytes() <= 80_000);
                            r.try_grow(500);
                        }
                    }
                });
            }
        });
        assert_eq!(b.reserved_bytes(), 0);
    }
}
