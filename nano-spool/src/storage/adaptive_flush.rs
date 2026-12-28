// SPDX-License-Identifier: AGPL-3.0-or-later

//! Lock-free EWMA live adaptive ingest flush controller (`NAN-6211`).
//!
//! Dynamically scales ingest flush cadence (`flush_secs`) and per-bucket flush row threshold
//! (`flush_rows`) from live ingest throughput (EPS) while enforcing:
//! - Zero lock contention on the hot `ingest_batch` path (single `Relaxed` `AtomicU64::fetch_add`),
//! - `±20%` hysteresis deadbands around the `2,000 EPS` and `15,000 EPS` tier boundaries so
//!   oscillating traffic never chatters between tiers,
//! - Hard pressure guardrail snapping unpinned targets immediately back to `(5s, 65,536)` whenever
//!   WAL occupancy reaches `>= 50%` (releases `< 40%`), queued buffered memory reaches `>= 80%`
//!   (releases `< 65%`, letting selective largest-bucket high-water draining relieve hot buckets
//!   first at `70% -> 60%`), Hot Tail uncommitted ring reaches `>= 75%` (releases `< 60%`), or
//!   disk pressure is active,
//! - Independent per-axis operator pinning (`flush_secs_pinned` / `flush_rows_pinned`),
//! - Container-RAM upper bound (`max_adaptive_flush_rows` from `nano_budget::RuntimeResourceBudget`).

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default per-bucket row threshold when unpinned (`65,536` rows = 8 stripes).
pub const DEFAULT_FLUSH_ROWS: usize = 65_536;

/// Adaptive Low-tier flush interval (`5s`) — crisp search latency for low-volume / idle installs.
pub const ADAPTIVE_LOW_FLUSH_SECS: u64 = 5;
/// Adaptive Low-tier per-bucket row threshold (`65,536`).
pub const ADAPTIVE_LOW_FLUSH_ROWS: usize = 65_536;

/// Adaptive Medium-tier flush interval (`10s`).
pub const ADAPTIVE_MEDIUM_FLUSH_SECS: u64 = 10;
/// Adaptive Medium-tier per-bucket row threshold (`131,072`, capped by `max_adaptive_flush_rows`).
pub const ADAPTIVE_MEDIUM_FLUSH_ROWS: usize = 131_072;

/// Adaptive High-tier flush interval (`15s`) when Mirrored Hot Tail is disabled.
pub const ADAPTIVE_HIGH_FLUSH_SECS: u64 = 15;
/// Adaptive High-tier per-bucket row threshold (`262,144`, capped by `max_adaptive_flush_rows`).
pub const ADAPTIVE_HIGH_FLUSH_ROWS: usize = 262_144;

/// Maximum adaptive L1 flush interval (`60s`) when Mirrored In-Memory Hot Tail (`NAN-6224`) is
/// enabled on high-RAM ingest nodes (`NAN-6247`).
pub const ADAPTIVE_HOT_TAIL_MAX_FLUSH_SECS: u64 = 60;
/// Cap on Low-tier flush interval (`20s`) when Mirrored In-Memory Hot Tail is enabled (`NAN-6247`).
pub const ADAPTIVE_HOT_TAIL_LOW_FLUSH_SECS_CAP: u64 = 20;
/// Engage threshold percentage for Hot Tail uncommitted ring occupancy (`75%` — committed grace
/// chunks are always evicted first, so uncommitted bytes safely use up to 75% before tightening
/// flush cadence back to `5s` to prevent uncommitted ring eviction; `NAN-6247`).
pub const ADAPTIVE_HOT_TAIL_PRESSURE_ENGAGE_PCT: u128 = 75;
/// Release threshold percentage for Hot Tail uncommitted ring occupancy (`60%`).
pub const ADAPTIVE_HOT_TAIL_PRESSURE_RELEASE_PCT: u128 = 60;

/// Resolve the effective Hot-Tail-aware adaptive flush ceiling in seconds (`NAN-6247`):
/// bounds the cgroup-RAM ceiling (`ram_max_flush_secs`, from
/// `RuntimeResourceBudget::ingest_hot_tail_max_adaptive_flush_secs()`) safely below
/// `hot_tail_grace_secs` (clamped `ADAPTIVE_LOW_FLUSH_SECS..=ADAPTIVE_HOT_TAIL_MAX_FLUSH_SECS`).
#[inline]
pub fn resolve_hot_tail_max_flush_secs(ram_max_flush_secs: u64, hot_tail_grace_secs: u64) -> u64 {
    let bounded = if hot_tail_grace_secs > 0 {
        ram_max_flush_secs.min(hot_tail_grace_secs)
    } else {
        ram_max_flush_secs
    };
    bounded.clamp(ADAPTIVE_LOW_FLUSH_SECS, ADAPTIVE_HOT_TAIL_MAX_FLUSH_SECS)
}

/// EWMA smoothing factor (`alpha = 0.25`, `ewma = 0.25 * instant_eps + 0.75 * ewma`).
pub const ADAPTIVE_EWMA_ALPHA: f64 = 0.25;

/// Hysteresis up-cross threshold from `Low` to `Medium` (`2,000 * 1.20 = 2,400 EPS`).
pub const ADAPTIVE_LOW_TO_MEDIUM_UP_EPS: f64 = 2_400.0;
/// Hysteresis down-cross threshold from `Medium` to `Low` (`2,000 * 0.80 = 1,600 EPS`).
pub const ADAPTIVE_MEDIUM_TO_LOW_DOWN_EPS: f64 = 1_600.0;
/// Hysteresis up-cross threshold from `Medium` to `High` (`15,000 * 1.20 = 18,000 EPS`).
pub const ADAPTIVE_MEDIUM_TO_HIGH_UP_EPS: f64 = 18_000.0;
/// Hysteresis down-cross threshold from `High` to `Medium` (`15,000 * 0.80 = 12,000 EPS`).
pub const ADAPTIVE_HIGH_TO_MEDIUM_DOWN_EPS: f64 = 12_000.0;

/// Release threshold percentage for the WAL pressure guardrail (`40%` — engages at
/// `>= 50%`, releases only once strictly `< 40%` so occupancy hovering near `50%` never flaps
/// `High <-> Low` at 1 Hz).
pub const ADAPTIVE_PRESSURE_RELEASE_PCT: u128 = 40;

/// Engage threshold percentage for queued ingest buffer occupancy (`80%` — allows proactive
/// largest-bucket draining at `70% -> 60%` to relieve hot buckets before slamming every
/// low-volume `class_uid` bucket down to `5s / 65k`; `NAN-6266`).
pub const ADAPTIVE_BUF_PRESSURE_ENGAGE_PCT: u128 = 80;
/// Release threshold percentage for queued ingest buffer occupancy (`65%` — engages at
/// `>= 80%`, releases only once strictly `< 65%` so buffer occupancy hovering near `80%` never
/// flaps `High <-> Low` at 1 Hz; `NAN-6266`).
pub const ADAPTIVE_BUF_PRESSURE_RELEASE_PCT: u128 = 65;

/// Minimum elapsed time between EWMA samples so sub-second startup ticks (`t = 0`) never divide
/// by near-zero durations or create false startup EPS spikes.
const MIN_EWMA_SAMPLE_ELAPSED: Duration = Duration::from_millis(250);

/// Pure hysteresis latch for local filesystem watermark occupancy:
/// - Engages at `fs_used_pct >= high_water_pct` (when `high_water_pct > 0 && fs_total_bytes > 0`).
/// - When latched and `low_water_pct > 0`, stays latched until `fs_used_pct <= low_water_pct`
///   (clamped strictly below `high_water_pct` if misconfigured) so disk occupancy hovering around
///   `high_water_pct` never flaps `High <-> Low` at 1 Hz.
///
/// Transient WAL / ingest backpressure is intentionally NOT folded into the filesystem latch so a
/// transient WAL burst at mid-band steady-state disk occupancy (e.g. `75%` with `70%/80%`
/// watermarks) never permanently wedges the disk latch once WAL pressure clears.
#[inline]
pub fn next_disk_pressure_latch(
    prev_latched: bool,
    fs_total_bytes: u64,
    fs_used_pct: u8,
    high_water_pct: u8,
    low_water_pct: u8,
) -> bool {
    if high_water_pct == 0 || fs_total_bytes == 0 {
        return false;
    }
    if fs_used_pct >= high_water_pct {
        return true;
    }
    if prev_latched && low_water_pct > 0 {
        let release_pct = low_water_pct.min(high_water_pct.saturating_sub(1));
        fs_used_pct > release_pct
    } else {
        false
    }
}

/// Discrete adaptive flush throughput tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdaptiveFlushTier {
    /// `< 2,000 EPS` (down-cross `< 1,600`): `(5s, 65,536)`.
    Low,
    /// `2,000..15,000 EPS` (up-cross `>= 2,400`, down-cross `< 12,000`): `(10s, min(131,072, cap))`.
    Medium,
    /// `>= 15,000 EPS` (up-cross `>= 18,000`): `(15s, min(262,144, cap))`.
    High,
}

impl AdaptiveFlushTier {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    #[inline]
    pub const fn target_secs(self) -> u64 {
        match self {
            Self::Low => ADAPTIVE_LOW_FLUSH_SECS,
            Self::Medium => ADAPTIVE_MEDIUM_FLUSH_SECS,
            Self::High => ADAPTIVE_HIGH_FLUSH_SECS,
        }
    }

    /// Resolve tier flush interval accounting for Mirrored In-Memory Hot Tail (`NAN-6247`):
    /// - When `hot_tail_enabled == false`: preserves low-latency `5s / 10s / 15s` unchanged.
    /// - When `hot_tail_enabled == true` and `hot_tail_max_flush_secs <= 15` (small `< 4 GiB`
    ///   Single-VM / Cloudflare Container nodes or short operator `grace_secs`): stays conservative
    ///   (`5s / min(10s, cap) / cap`).
    /// - When `hot_tail_enabled == true` and `hot_tail_max_flush_secs > 15` (`>= 4 GiB` pods with
    ///   RAM headroom): scales cleanly across tiers (`10/20/30s` @ 30s cap, `15/30/45s` @ 45s cap,
    ///   `20/40/60s` @ 60s cap) so ingest writes larger L1 segments while Hot Tail serves `< 1s`
    ///   freshness from RAM.
    #[inline]
    pub fn target_secs_for(self, hot_tail_enabled: bool, hot_tail_max_flush_secs: u64) -> u64 {
        if !hot_tail_enabled {
            return self.target_secs();
        }
        let max_secs =
            hot_tail_max_flush_secs.clamp(ADAPTIVE_LOW_FLUSH_SECS, ADAPTIVE_HOT_TAIL_MAX_FLUSH_SECS);
        if max_secs <= ADAPTIVE_HIGH_FLUSH_SECS {
            return match self {
                Self::Low => ADAPTIVE_LOW_FLUSH_SECS,
                Self::Medium => ADAPTIVE_MEDIUM_FLUSH_SECS.min(max_secs),
                Self::High => max_secs,
            };
        }
        match self {
            Self::Low => (max_secs / 3).clamp(
                ADAPTIVE_LOW_FLUSH_SECS,
                ADAPTIVE_HOT_TAIL_LOW_FLUSH_SECS_CAP,
            ),
            Self::Medium => (max_secs.saturating_mul(2) / 3)
                .clamp(ADAPTIVE_MEDIUM_FLUSH_SECS, max_secs),
            Self::High => max_secs,
        }
    }

    #[inline]
    pub fn target_rows(self, max_adaptive_flush_rows: usize) -> usize {
        let cap = max_adaptive_flush_rows.max(1);
        match self {
            Self::Low => ADAPTIVE_LOW_FLUSH_ROWS.min(cap),
            Self::Medium => ADAPTIVE_MEDIUM_FLUSH_ROWS.min(cap),
            Self::High => ADAPTIVE_HIGH_FLUSH_ROWS.min(cap),
        }
    }

    /// Apply `±20%` hysteresis transitions around `2,000 EPS` (`1,600` / `2,400`) and
    /// `15,000 EPS` (`12,000` / `18,000`).
    #[inline]
    pub fn next_with_hysteresis(self, ewma_eps: f64) -> Self {
        match self {
            Self::Low => {
                if ewma_eps >= ADAPTIVE_MEDIUM_TO_HIGH_UP_EPS {
                    Self::High
                } else if ewma_eps >= ADAPTIVE_LOW_TO_MEDIUM_UP_EPS {
                    Self::Medium
                } else {
                    Self::Low
                }
            }
            Self::Medium => {
                if ewma_eps >= ADAPTIVE_MEDIUM_TO_HIGH_UP_EPS {
                    Self::High
                } else if ewma_eps < ADAPTIVE_MEDIUM_TO_LOW_DOWN_EPS {
                    Self::Low
                } else {
                    Self::Medium
                }
            }
            Self::High => {
                if ewma_eps < ADAPTIVE_MEDIUM_TO_LOW_DOWN_EPS {
                    Self::Low
                } else if ewma_eps < ADAPTIVE_HIGH_TO_MEDIUM_DOWN_EPS {
                    Self::Medium
                } else {
                    Self::High
                }
            }
        }
    }
}

/// Configuration for [`AdaptiveFlushTuner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveFlushConfig {
    /// Base (initial or pinned) periodic flush interval in seconds.
    pub base_flush_secs: u64,
    /// Base (initial or pinned) per-bucket row flush threshold.
    pub base_flush_rows: usize,
    /// When `true`, `effective_flush_secs()` stays strictly fixed at `base_flush_secs`.
    pub flush_secs_pinned: bool,
    /// When `true`, `effective_flush_rows()` stays strictly fixed at `base_flush_rows`.
    pub flush_rows_pinned: bool,
    /// Container-RAM upper ceiling for adaptive row targets (from `RuntimeResourceBudget`).
    pub max_adaptive_flush_rows: usize,
    /// When `true`, Mirrored In-Memory Hot Tail (`NAN-6224`) is active on this ingest node,
    /// allowing unpinned flush intervals to widen up to `hot_tail_max_flush_secs` (`NAN-6247`).
    pub hot_tail_enabled: bool,
    /// Cgroup-RAM-scaled upper flush interval ceiling (seconds) when `hot_tail_enabled == true`,
    /// bounded safely below `HotTailConfig::grace_secs`. Ignored when `hot_tail_enabled == false`.
    pub hot_tail_max_flush_secs: u64,
}

impl AdaptiveFlushConfig {
    /// Fully pinned configuration (backward-compatible default for programmatic constructors/tests).
    pub fn pinned(flush_secs: u64, flush_rows: usize) -> Self {
        Self {
            base_flush_secs: flush_secs,
            base_flush_rows: flush_rows,
            flush_secs_pinned: true,
            flush_rows_pinned: true,
            max_adaptive_flush_rows: flush_rows.max(ADAPTIVE_LOW_FLUSH_ROWS),
            hot_tail_enabled: false,
            hot_tail_max_flush_secs: ADAPTIVE_HIGH_FLUSH_SECS,
        }
    }

    /// Fully adaptive configuration derived directly from a [`nano_budget::RuntimeResourceBudget`]
    /// and Hot Tail state (`NAN-6247`).
    pub fn auto_for_budget(
        budget: &nano_budget::RuntimeResourceBudget,
        hot_tail_enabled: bool,
        hot_tail_grace_secs: u64,
    ) -> Self {
        let hot_tail_max_flush_secs = if hot_tail_enabled {
            resolve_hot_tail_max_flush_secs(
                budget.ingest_hot_tail_max_adaptive_flush_secs(),
                hot_tail_grace_secs,
            )
        } else {
            ADAPTIVE_HIGH_FLUSH_SECS
        };
        Self {
            base_flush_secs: ADAPTIVE_LOW_FLUSH_SECS,
            base_flush_rows: ADAPTIVE_LOW_FLUSH_ROWS,
            flush_secs_pinned: false,
            flush_rows_pinned: false,
            max_adaptive_flush_rows: budget.ingest_max_adaptive_flush_rows(),
            hot_tail_enabled,
            hot_tail_max_flush_secs,
        }
    }
}

/// Point-in-time Hot Tail uncommitted ring occupancy passed into
/// [`AdaptiveFlushTuner::sample_adaptive_flush_tick_with_hot_tail`] (`NAN-6247`, Fable P2-1).
/// Both byte occupancy AND chunk-count occupancy are monitored against `75%` engage / `< 60%`
/// release thresholds so high-cardinality low-byte ingest cannot hit `max_chunks` blindly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HotTailPressureSample {
    pub uncommitted_bytes: usize,
    pub max_ring_bytes: usize,
    pub uncommitted_chunks: usize,
    pub max_chunks: usize,
}

/// Immutable observation returned by [`AdaptiveFlushTuner::sample_adaptive_flush_tick`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdaptiveFlushSnapshot {
    pub ewma_eps: f64,
    pub tier: AdaptiveFlushTier,
    pub effective_flush_secs: u64,
    pub effective_flush_rows: usize,
    pub pressure_clamped: bool,
    /// `true` when this tick drained `ingested_rows_window` and updated the EWMA.
    pub ewma_sampled: bool,
    /// Uncommitted Hot Tail ring bytes observed on this tick (`0` when Hot Tail is disabled).
    pub hot_tail_uncommitted_bytes: usize,
    /// Configured Hot Tail ring byte ceiling observed on this tick (`0` when Hot Tail is disabled).
    pub hot_tail_max_ring_bytes: usize,
    /// Uncommitted Hot Tail ring chunks observed on this tick (`0` when Hot Tail is disabled).
    pub hot_tail_uncommitted_chunks: usize,
    /// Configured Hot Tail ring chunk ceiling observed on this tick (`0` when Hot Tail is disabled).
    pub hot_tail_max_chunks: usize,
}

#[derive(Debug)]
struct TunerTickState {
    last_sample_at: Instant,
    ewma_eps: f64,
    tier: AdaptiveFlushTier,
    /// Latched pressure guardrail: engages at `>= 50%` WAL, `>= 80%` queued buffer, `>= 75%`
    /// Hot Tail uncommitted ring, or disk pressure, and releases only once WAL `< 40%`, queued
    /// buffer `< 65%`, Hot Tail uncommitted `< 60%`, and disk pressure is clear.
    pressure_clamped: bool,
}

/// Lock-free live EWMA adaptive flush controller shared by Multi-VM (`MultiVmIngestFlusher`) and
/// Single-VM (`LiveIngestPipeline`).
#[derive(Debug)]
pub struct AdaptiveFlushTuner {
    cfg: AdaptiveFlushConfig,
    /// Hot-path row counter incremented lock-free via `Ordering::Relaxed` in `ingest_batch`.
    ingested_rows_window: AtomicU64,
    /// Published effective flush interval in seconds (`Ordering::Release` / `Acquire`).
    effective_flush_secs: AtomicU64,
    /// Published effective per-bucket row threshold (`Ordering::Release` / `Acquire`).
    effective_flush_rows: AtomicUsize,
    /// Published IEEE-754 `f64::to_bits` representation of live EWMA EPS (`Release` / `Acquire`).
    ewma_eps_bits: AtomicU64,
    /// Latched disk-watermark pressure state (`high_water_pct` -> `low_water_pct` hysteresis).
    disk_pressure_latched: AtomicBool,
    /// Low-frequency (`1 Hz`) background tick state (never acquired on the ingest hot path).
    tick_state: Mutex<TunerTickState>,
}

impl AdaptiveFlushTuner {
    /// Construct a new [`AdaptiveFlushTuner`] anchored at `Instant::now()`.
    pub fn new(cfg: AdaptiveFlushConfig) -> Self {
        Self::new_at(Instant::now(), cfg)
    }

    /// Construct a deterministic [`AdaptiveFlushTuner`] anchored at an explicit `start` instant.
    pub fn new_at(start: Instant, cfg: AdaptiveFlushConfig) -> Self {
        let max_rows = cfg.max_adaptive_flush_rows.max(1);
        let init_secs = if cfg.flush_secs_pinned {
            cfg.base_flush_secs
        } else {
            AdaptiveFlushTier::Low.target_secs_for(cfg.hot_tail_enabled, cfg.hot_tail_max_flush_secs)
        };
        let init_rows = if cfg.flush_rows_pinned {
            cfg.base_flush_rows
        } else {
            ADAPTIVE_LOW_FLUSH_ROWS.min(max_rows)
        };
        Self {
            cfg: AdaptiveFlushConfig {
                max_adaptive_flush_rows: max_rows,
                ..cfg
            },
            ingested_rows_window: AtomicU64::new(0),
            effective_flush_secs: AtomicU64::new(init_secs),
            effective_flush_rows: AtomicUsize::new(init_rows),
            ewma_eps_bits: AtomicU64::new(0.0f64.to_bits()),
            disk_pressure_latched: AtomicBool::new(false),
            tick_state: Mutex::new(TunerTickState {
                last_sample_at: start,
                ewma_eps: 0.0,
                tier: AdaptiveFlushTier::Low,
                pressure_clamped: false,
            }),
        }
    }

    /// Evaluate and update this tuner's filesystem-watermark hysteresis latch (`>= high_water_pct`
    /// engages, `<= low_water_pct` releases when `low_water_pct > 0`), returning
    /// `ingest_backpressured || fs_latched` without letting transient `ingest_backpressured`
    /// poison the filesystem watermark latch.
    #[inline]
    pub fn update_disk_pressure_latch(
        &self,
        ingest_backpressured: bool,
        fs_total_bytes: u64,
        fs_used_pct: u8,
        high_water_pct: u8,
        low_water_pct: u8,
    ) -> bool {
        let prev = self.disk_pressure_latched.load(Ordering::Acquire);
        let fs_latched = next_disk_pressure_latch(
            prev,
            fs_total_bytes,
            fs_used_pct,
            high_water_pct,
            low_water_pct,
        );
        self.disk_pressure_latched
            .store(fs_latched, Ordering::Release);
        ingest_backpressured || fs_latched
    }

    /// Hot-path row observation: single `Relaxed` atomic increment with zero lock contention.
    #[inline]
    pub fn record_ingested_rows(&self, rows: usize) {
        if rows > 0 {
            self.ingested_rows_window
                .fetch_add(rows as u64, Ordering::Relaxed);
        }
    }

    /// Current published effective flush interval in seconds (lock-free `Acquire` load).
    #[inline]
    pub fn effective_flush_secs(&self) -> u64 {
        self.effective_flush_secs.load(Ordering::Acquire)
    }

    /// Current published effective per-bucket row threshold (lock-free `Acquire` load).
    #[inline]
    pub fn effective_flush_rows(&self) -> usize {
        self.effective_flush_rows.load(Ordering::Acquire)
    }

    /// Current published live EWMA ingest throughput in events/sec (lock-free `Acquire` load).
    #[inline]
    pub fn ewma_eps(&self) -> f64 {
        f64::from_bits(self.ewma_eps_bits.load(Ordering::Acquire))
    }

    /// Configuration snapshot used by this tuner.
    #[inline]
    pub fn config(&self) -> AdaptiveFlushConfig {
        self.cfg
    }

    /// Periodic `1 Hz` controller tick:
    /// 1. Drains `ingested_rows_window` (once `>= 250ms` elapsed since the prior sample) and
    ///    updates EWMA (`ewma = 0.25 * instant_eps + 0.75 * ewma`),
    /// 2. Evaluates `±20%` hysteresis tier transitions (`Low` / `Medium` / `High`),
    /// 3. Enforces the latched pressure guardrail: engages at `wal_bytes >= max_wal_bytes / 2`,
    ///    `queued_buffered_bytes >= 80%` of `max_buffered_bytes`, or `disk_under_pressure`, clamping
    ///    unpinned axes immediately down to `(5s, min(65_536, max_adaptive_flush_rows))`, and
    ///    releases ONLY once WAL `< 40%`, queued buffer `< 65%`, and `!disk_under_pressure`,
    /// 4. Respects `flush_secs_pinned` and `flush_rows_pinned` independently,
    /// 5. Publishes `(effective_flush_secs, effective_flush_rows, ewma_eps_bits)` via `Release`.
    pub fn sample_adaptive_flush_tick(
        &self,
        now: Instant,
        wal_bytes: u64,
        max_wal_bytes: u64,
        buffered_bytes_est: usize,
        max_buffered_bytes: usize,
        disk_under_pressure: bool,
    ) -> AdaptiveFlushSnapshot {
        self.sample_adaptive_flush_tick_with_hot_tail(
            now,
            wal_bytes,
            max_wal_bytes,
            buffered_bytes_est,
            max_buffered_bytes,
            disk_under_pressure,
            HotTailPressureSample::default(),
        )
    }

    /// Periodic `1 Hz` controller tick including Hot Tail uncommitted ring occupancy (`NAN-6247`,
    /// Fable P2-1): engages the same immediate snap-back to `5s` whenever EITHER uncommitted
    /// Hot Tail bytes reach `>= 75%` of `max_ring_bytes` OR uncommitted chunks reach `>= 75%` of
    /// `max_chunks` (releasing once both drop strictly `< 60%`) so widened Hot-Tail flush windows
    /// never overflow `HotTailRing` into uncommitted evictions on either axis.
    #[allow(clippy::too_many_arguments)]
    pub fn sample_adaptive_flush_tick_with_hot_tail(
        &self,
        now: Instant,
        wal_bytes: u64,
        max_wal_bytes: u64,
        buffered_bytes_est: usize,
        max_buffered_bytes: usize,
        disk_under_pressure: bool,
        hot_tail: HotTailPressureSample,
    ) -> AdaptiveFlushSnapshot {
        let wal_pressure = max_wal_bytes > 0 && wal_bytes >= (max_wal_bytes / 2).max(1);
        let buf_pressure = max_buffered_bytes > 0
            && (buffered_bytes_est as u128).saturating_mul(100)
                >= (max_buffered_bytes as u128)
                    .saturating_mul(ADAPTIVE_BUF_PRESSURE_ENGAGE_PCT);
        let ht_bytes_pressure = hot_tail.max_ring_bytes > 0
            && (hot_tail.uncommitted_bytes as u128).saturating_mul(100)
                >= (hot_tail.max_ring_bytes as u128)
                    .saturating_mul(ADAPTIVE_HOT_TAIL_PRESSURE_ENGAGE_PCT);
        let ht_chunks_pressure = hot_tail.max_chunks > 0
            && (hot_tail.uncommitted_chunks as u128).saturating_mul(100)
                >= (hot_tail.max_chunks as u128)
                    .saturating_mul(ADAPTIVE_HOT_TAIL_PRESSURE_ENGAGE_PCT);
        let ht_pressure = self.cfg.hot_tail_enabled && (ht_bytes_pressure || ht_chunks_pressure);
        let pressure_engage = wal_pressure || buf_pressure || disk_under_pressure || ht_pressure;

        let wal_release_ok = max_wal_bytes == 0
            || (wal_bytes as u128).saturating_mul(100)
                < (max_wal_bytes as u128).saturating_mul(ADAPTIVE_PRESSURE_RELEASE_PCT);
        let buf_release_ok = max_buffered_bytes == 0
            || (buffered_bytes_est as u128).saturating_mul(100)
                < (max_buffered_bytes as u128)
                    .saturating_mul(ADAPTIVE_BUF_PRESSURE_RELEASE_PCT);
        let ht_bytes_release_ok = hot_tail.max_ring_bytes == 0
            || (hot_tail.uncommitted_bytes as u128).saturating_mul(100)
                < (hot_tail.max_ring_bytes as u128)
                    .saturating_mul(ADAPTIVE_HOT_TAIL_PRESSURE_RELEASE_PCT);
        let ht_chunks_release_ok = hot_tail.max_chunks == 0
            || (hot_tail.uncommitted_chunks as u128).saturating_mul(100)
                < (hot_tail.max_chunks as u128)
                    .saturating_mul(ADAPTIVE_HOT_TAIL_PRESSURE_RELEASE_PCT);
        let ht_release_ok =
            !self.cfg.hot_tail_enabled || (ht_bytes_release_ok && ht_chunks_release_ok);
        let can_release = wal_release_ok && buf_release_ok && ht_release_ok && !disk_under_pressure;

        let mut st = self
            .tick_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let elapsed = now.saturating_duration_since(st.last_sample_at);
        let ewma_sampled = if elapsed >= MIN_EWMA_SAMPLE_ELAPSED {
            let delta_rows = self.ingested_rows_window.swap(0, Ordering::Relaxed);
            let elapsed_secs = elapsed.as_secs_f64();
            let instant_eps = if elapsed_secs > 0.0 {
                (delta_rows as f64) / elapsed_secs
            } else {
                0.0
            };
            let next_ewma =
                ADAPTIVE_EWMA_ALPHA * instant_eps + (1.0 - ADAPTIVE_EWMA_ALPHA) * st.ewma_eps;
            st.ewma_eps = if next_ewma.is_finite() && next_ewma >= 0.0 {
                next_ewma
            } else {
                0.0
            };
            st.last_sample_at = now;
            true
        } else {
            false
        };

        let under_pressure = if pressure_engage {
            true
        } else if st.pressure_clamped {
            !can_release
        } else {
            false
        };
        st.pressure_clamped = under_pressure;

        let prev_tier = st.tier;
        let next_tier = if under_pressure {
            AdaptiveFlushTier::Low
        } else {
            st.tier.next_with_hysteresis(st.ewma_eps)
        };
        st.tier = next_tier;

        let eff_secs = if self.cfg.flush_secs_pinned {
            self.cfg.base_flush_secs
        } else if under_pressure {
            ADAPTIVE_LOW_FLUSH_SECS
        } else {
            next_tier.target_secs_for(self.cfg.hot_tail_enabled, self.cfg.hot_tail_max_flush_secs)
        };

        let eff_rows = if self.cfg.flush_rows_pinned {
            self.cfg.base_flush_rows
        } else if under_pressure {
            AdaptiveFlushTier::Low.target_rows(self.cfg.max_adaptive_flush_rows)
        } else {
            next_tier.target_rows(self.cfg.max_adaptive_flush_rows)
        };

        let prev_secs = self.effective_flush_secs.swap(eff_secs, Ordering::Release);
        let prev_rows = self.effective_flush_rows.swap(eff_rows, Ordering::Release);
        self.ewma_eps_bits
            .store(st.ewma_eps.to_bits(), Ordering::Release);

        let snap = AdaptiveFlushSnapshot {
            ewma_eps: st.ewma_eps,
            tier: next_tier,
            effective_flush_secs: eff_secs,
            effective_flush_rows: eff_rows,
            pressure_clamped: under_pressure,
            ewma_sampled,
            hot_tail_uncommitted_bytes: if self.cfg.hot_tail_enabled {
                hot_tail.uncommitted_bytes
            } else {
                0
            },
            hot_tail_max_ring_bytes: if self.cfg.hot_tail_enabled {
                hot_tail.max_ring_bytes
            } else {
                0
            },
            hot_tail_uncommitted_chunks: if self.cfg.hot_tail_enabled {
                hot_tail.uncommitted_chunks
            } else {
                0
            },
            hot_tail_max_chunks: if self.cfg.hot_tail_enabled {
                hot_tail.max_chunks
            } else {
                0
            },
        };
        drop(st);

        if (!self.cfg.flush_secs_pinned || !self.cfg.flush_rows_pinned)
            && (prev_secs != eff_secs || prev_rows != eff_rows || prev_tier != next_tier)
        {
            tracing::info!(
                prev_tier = prev_tier.as_str(),
                tier = next_tier.as_str(),
                ewma_eps = format_args!("{:.1}", snap.ewma_eps),
                effective_flush_secs = eff_secs,
                effective_flush_rows = eff_rows,
                hot_tail_enabled = self.cfg.hot_tail_enabled,
                pressure_clamped = under_pressure,
                wal_pressure,
                buf_pressure,
                queued_buffered_bytes = buffered_bytes_est,
                max_buffered_bytes,
                ht_pressure,
                ht_bytes_pressure,
                ht_chunks_pressure,
                disk_under_pressure,
                "adaptive_ingest_flush_tier_updated"
            );
        }

        snap
    }

    /// Append the three live adaptive flush Prometheus gauges to `out`.
    pub fn write_prometheus_metrics(&self, out: &mut String) {
        use std::fmt::Write as FmtWrite;

        let ewma = self.ewma_eps();
        let eff_secs = self.effective_flush_secs().max(1);
        let eff_rows = self.effective_flush_rows().max(1);

        let _ = writeln!(
            out,
            "# HELP nanostore_ingest_ewma_eps Live EWMA ingest throughput in events per second driving adaptive flush cadence."
        );
        let _ = writeln!(out, "# TYPE nanostore_ingest_ewma_eps gauge");
        let _ = writeln!(out, "nanostore_ingest_ewma_eps {ewma:.2}");

        let _ = writeln!(
            out,
            "# HELP nanostore_ingest_effective_flush_secs Effective periodic flush interval in seconds (adaptive or operator-pinned)."
        );
        let _ = writeln!(out, "# TYPE nanostore_ingest_effective_flush_secs gauge");
        let _ = writeln!(out, "nanostore_ingest_effective_flush_secs {eff_secs}");

        let _ = writeln!(
            out,
            "# HELP nanostore_ingest_effective_flush_rows Effective per-bucket row flush threshold (adaptive or operator-pinned)."
        );
        let _ = writeln!(out, "# TYPE nanostore_ingest_effective_flush_rows gauge");
        let _ = writeln!(out, "nanostore_ingest_effective_flush_rows {eff_rows}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auto_cfg(max_adaptive_flush_rows: usize) -> AdaptiveFlushConfig {
        AdaptiveFlushConfig {
            base_flush_secs: ADAPTIVE_LOW_FLUSH_SECS,
            base_flush_rows: ADAPTIVE_LOW_FLUSH_ROWS,
            flush_secs_pinned: false,
            flush_rows_pinned: false,
            max_adaptive_flush_rows,
            hot_tail_enabled: false,
            hot_tail_max_flush_secs: ADAPTIVE_HIGH_FLUSH_SECS,
        }
    }

    #[test]
    fn adaptive_flush_transitions_low_medium_high_low_and_respects_ram_row_cap() {
        let t0 = Instant::now();
        let mut now = t0;

        // 32 GiB tier: max_adaptive_flush_rows = 262_144
        let tuner = AdaptiveFlushTuner::new_at(t0, auto_cfg(262_144));
        assert_eq!(tuner.effective_flush_secs(), 5);
        assert_eq!(tuner.effective_flush_rows(), 65_536);
        assert_eq!(tuner.ewma_eps(), 0.0);

        // Low traffic (1,000 EPS for 10 ticks) stays in Low tier (5s, 65_536).
        for _ in 0..10 {
            tuner.record_ingested_rows(1_000);
            now += Duration::from_secs(1);
            let s = tuner.sample_adaptive_flush_tick(now, 0, 2_000_000, 0, 2_000_000, false);
            assert_eq!(s.tier, AdaptiveFlushTier::Low);
            assert_eq!(s.effective_flush_secs, 5);
            assert_eq!(s.effective_flush_rows, 65_536);
        }

        // Ramp to 5,000 EPS -> crosses >= 2,400 -> Medium (10s, 131_072).
        for _ in 0..10 {
            tuner.record_ingested_rows(5_000);
            now += Duration::from_secs(1);
            tuner.sample_adaptive_flush_tick(now, 0, 2_000_000, 0, 2_000_000, false);
        }
        assert!(tuner.ewma_eps() > 4_000.0);
        assert_eq!(tuner.effective_flush_secs(), 10);
        assert_eq!(tuner.effective_flush_rows(), 131_072);

        // Ramp to 30,000 EPS -> crosses >= 18,000 -> High (15s, 262_144).
        for _ in 0..15 {
            tuner.record_ingested_rows(30_000);
            now += Duration::from_secs(1);
            tuner.sample_adaptive_flush_tick(now, 0, 2_000_000, 0, 2_000_000, false);
        }
        assert!(tuner.ewma_eps() > 25_000.0);
        assert_eq!(tuner.effective_flush_secs(), 15);
        assert_eq!(tuner.effective_flush_rows(), 262_144);

        // Drop to 6,000 EPS -> crosses < 12,000 -> Medium (10s, 131_072).
        for _ in 0..15 {
            tuner.record_ingested_rows(6_000);
            now += Duration::from_secs(1);
            tuner.sample_adaptive_flush_tick(now, 0, 2_000_000, 0, 2_000_000, false);
        }
        assert!(tuner.ewma_eps() < 12_000.0 && tuner.ewma_eps() > 2_400.0);
        assert_eq!(tuner.effective_flush_secs(), 10);
        assert_eq!(tuner.effective_flush_rows(), 131_072);

        // Drop to 0 EPS -> decays < 1,600 -> Low (5s, 65_536).
        for _ in 0..20 {
            now += Duration::from_secs(1);
            tuner.sample_adaptive_flush_tick(now, 0, 2_000_000, 0, 2_000_000, false);
        }
        assert!(tuner.ewma_eps() < 1_600.0);
        assert_eq!(tuner.effective_flush_secs(), 5);
        assert_eq!(tuner.effective_flush_rows(), 65_536);

        // Verify RAM row caps on 4 GiB (65_536) and 16 GiB (131_072) pods at High EPS!
        let small_tuner = AdaptiveFlushTuner::new_at(t0, auto_cfg(65_536));
        let mid_tuner = AdaptiveFlushTuner::new_at(t0, auto_cfg(131_072));
        let mut t = t0;
        for _ in 0..10 {
            small_tuner.record_ingested_rows(30_000);
            mid_tuner.record_ingested_rows(30_000);
            t += Duration::from_secs(1);
            small_tuner.sample_adaptive_flush_tick(t, 0, 0, 0, 0, false);
            mid_tuner.sample_adaptive_flush_tick(t, 0, 0, 0, 0, false);
        }
        assert_eq!(small_tuner.effective_flush_secs(), 15);
        assert_eq!(small_tuner.effective_flush_rows(), 65_536);
        assert_eq!(mid_tuner.effective_flush_secs(), 15);
        assert_eq!(mid_tuner.effective_flush_rows(), 131_072);
    }

    #[test]
    fn adaptive_flush_hysteresis_deadband_prevents_oscillation_chatter() {
        let t0 = Instant::now();
        let mut now = t0;
        let tuner = AdaptiveFlushTuner::new_at(t0, auto_cfg(262_144));

        // 1. Oscillating around the 2,000 EPS boundary inside the deadband (1,700 <-> 2,300)
        //    starting from Low MUST stay strictly in Low (never chatter up to Medium).
        for i in 0..30 {
            let eps = if i % 2 == 0 { 2_300 } else { 1_700 };
            tuner.record_ingested_rows(eps);
            now += Duration::from_secs(1);
            let s = tuner.sample_adaptive_flush_tick(now, 0, 0, 0, 0, false);
            assert_eq!(
                s.tier,
                AdaptiveFlushTier::Low,
                "iter {i} ewma={:.1} should stay Low inside deadband",
                s.ewma_eps
            );
        }

        // Push cleanly across 2,400 into Medium.
        for _ in 0..10 {
            tuner.record_ingested_rows(3_500);
            now += Duration::from_secs(1);
            tuner.sample_adaptive_flush_tick(now, 0, 0, 0, 0, false);
        }
        assert_eq!(tuner.effective_flush_secs(), 10);

        // 2. Now oscillate around 2,000 EPS (1,700 <-> 2,300) from Medium -> MUST stay strictly Medium!
        for i in 0..30 {
            let eps = if i % 2 == 0 { 1_700 } else { 2_300 };
            tuner.record_ingested_rows(eps);
            now += Duration::from_secs(1);
            let s = tuner.sample_adaptive_flush_tick(now, 0, 0, 0, 0, false);
            assert_eq!(
                s.tier,
                AdaptiveFlushTier::Medium,
                "iter {i} ewma={:.1} should stay Medium inside 2k deadband",
                s.ewma_eps
            );
        }

        // 3. Oscillate around 15,000 EPS (12,500 <-> 17,500) from Medium -> MUST stay Medium!
        for i in 0..30 {
            let eps = if i % 2 == 0 { 17_500 } else { 12_500 };
            tuner.record_ingested_rows(eps);
            now += Duration::from_secs(1);
            let s = tuner.sample_adaptive_flush_tick(now, 0, 0, 0, 0, false);
            assert_eq!(
                s.tier,
                AdaptiveFlushTier::Medium,
                "iter {i} ewma={:.1} should stay Medium inside 15k deadband",
                s.ewma_eps
            );
        }

        // Push cleanly across 18,000 into High.
        for _ in 0..10 {
            tuner.record_ingested_rows(22_000);
            now += Duration::from_secs(1);
            tuner.sample_adaptive_flush_tick(now, 0, 0, 0, 0, false);
        }
        assert_eq!(tuner.effective_flush_secs(), 15);

        // 4. Now oscillate around 15,000 EPS (12,500 <-> 17,500) from High -> MUST stay High!
        for i in 0..30 {
            let eps = if i % 2 == 0 { 12_500 } else { 17_500 };
            tuner.record_ingested_rows(eps);
            now += Duration::from_secs(1);
            let s = tuner.sample_adaptive_flush_tick(now, 0, 0, 0, 0, false);
            assert_eq!(
                s.tier,
                AdaptiveFlushTier::High,
                "iter {i} ewma={:.1} should stay High inside 15k deadband",
                s.ewma_eps
            );
        }
    }

    #[test]
    fn adaptive_flush_hard_pressure_guardrail_snaps_back_immediately_at_50_pct_boundary() {
        let t0 = Instant::now();
        let mut now = t0;
        let tuner = AdaptiveFlushTuner::new_at(t0, auto_cfg(262_144));

        // Drive solidly into High tier (15s, 262_144) with tight 1,024-byte caps so 511 vs 512
        // tests the exact 50% WAL boundary and 819 (< 80%) vs 820 (>= 80%) tests the exact 80%
        // queued buffer boundary (`NAN-6266`)!
        const TIGHT_CAP_U64: u64 = 1_024;
        const TIGHT_CAP_USIZE: usize = 1_024;
        for _ in 0..12 {
            tuner.record_ingested_rows(30_000);
            now += Duration::from_secs(1);
            let s = tuner.sample_adaptive_flush_tick(
                now,
                511,
                TIGHT_CAP_U64,
                819, // 79.98% of 1024 -> below 80% buf_pressure engage!
                TIGHT_CAP_USIZE,
                false,
            );
            assert!(!s.pressure_clamped);
        }
        assert_eq!(tuner.effective_flush_secs(), 15);
        assert_eq!(tuner.effective_flush_rows(), 262_144);

        // 1. WAL hits exact 50% (512 / 1024) -> immediate snap-back to (5s, 65_536)!
        tuner.record_ingested_rows(30_000);
        now += Duration::from_secs(1);
        let s_wal = tuner.sample_adaptive_flush_tick(now, 512, TIGHT_CAP_U64, 0, TIGHT_CAP_USIZE, false);
        assert!(s_wal.pressure_clamped);
        assert_eq!(s_wal.tier, AdaptiveFlushTier::Low);
        assert_eq!(s_wal.effective_flush_secs, 5);
        assert_eq!(s_wal.effective_flush_rows, 65_536);

        // Release hysteresis: dropping to 511 and 410 (>= 40% of 1024 = 409.6) MUST stay clamped!
        for wal_mid in [511u64, 450, 410] {
            tuner.record_ingested_rows(30_000);
            now += Duration::from_secs(1);
            let s_hold =
                tuner.sample_adaptive_flush_tick(now, wal_mid, TIGHT_CAP_U64, 0, TIGHT_CAP_USIZE, false);
            assert!(
                s_hold.pressure_clamped,
                "wal={wal_mid}/{TIGHT_CAP_U64} must stay clamped until < 40% (<= 409)"
            );
            assert_eq!(s_hold.effective_flush_secs, 5);
            assert_eq!(s_hold.effective_flush_rows, 65_536);
        }

        // Dropping to 409 (< 40% of 1024) releases the clamp -> resumes High immediately!
        tuner.record_ingested_rows(30_000);
        now += Duration::from_secs(1);
        let s_rec = tuner.sample_adaptive_flush_tick(now, 409, TIGHT_CAP_U64, 0, TIGHT_CAP_USIZE, false);
        assert!(!s_rec.pressure_clamped);
        assert_eq!(s_rec.effective_flush_secs, 15);
        assert_eq!(s_rec.effective_flush_rows, 262_144);

        // 2. Queued buffer pressure (`NAN-6266`): 50%..79.9% MUST NOT snap back (allows proactive
        //    largest-bucket drain at 70%->60%), hitting >= 80% (820 / 1024 = 80.08%) snaps back
        //    immediately, stays clamped at 819 & 666 (>= 65% of 1024 = 665.6), and releases only
        //    once <= 665 (< 65%)!
        for buf_ok in [512usize, 717, 819] {
            tuner.record_ingested_rows(30_000);
            now += Duration::from_secs(1);
            let s_ok =
                tuner.sample_adaptive_flush_tick(now, 0, TIGHT_CAP_U64, buf_ok, TIGHT_CAP_USIZE, false);
            assert!(
                !s_ok.pressure_clamped,
                "buf={buf_ok}/{TIGHT_CAP_USIZE} (< 80%) must NOT trip buf_pressure"
            );
            assert_eq!(s_ok.effective_flush_secs, 15);
            assert_eq!(s_ok.effective_flush_rows, 262_144);
        }

        tuner.record_ingested_rows(30_000);
        now += Duration::from_secs(1);
        let s_buf = tuner.sample_adaptive_flush_tick(now, 0, TIGHT_CAP_U64, 820, TIGHT_CAP_USIZE, false);
        assert!(s_buf.pressure_clamped);
        assert_eq!(s_buf.effective_flush_secs, 5);
        assert_eq!(s_buf.effective_flush_rows, 65_536);

        for buf_mid in [819usize, 700, 666] {
            tuner.record_ingested_rows(30_000);
            now += Duration::from_secs(1);
            let s_hold =
                tuner.sample_adaptive_flush_tick(now, 0, TIGHT_CAP_U64, buf_mid, TIGHT_CAP_USIZE, false);
            assert!(
                s_hold.pressure_clamped,
                "buf={buf_mid}/{TIGHT_CAP_USIZE} must stay clamped until < 65% (<= 665)"
            );
        }

        tuner.record_ingested_rows(30_000);
        now += Duration::from_secs(1);
        let s_buf_rel =
            tuner.sample_adaptive_flush_tick(now, 0, TIGHT_CAP_U64, 665, TIGHT_CAP_USIZE, false);
        assert!(!s_buf_rel.pressure_clamped);
        assert_eq!(tuner.effective_flush_secs(), 15);

        // 3. Disk watermark hysteresis: engages at >= high_water (80%), stays latched at 79% & 71%,
        //    releases once <= low_water (70%)!
        assert!(!tuner.update_disk_pressure_latch(false, 1_000, 79, 80, 70));
        // Transient `ingest_backpressured` (e.g. WAL cap burst) at mid-band 75% disk occupancy
        // reports pressure while active, then releases IMMEDIATELY once backpressure clears
        // without poisoning `disk_pressure_latched`!
        assert!(tuner.update_disk_pressure_latch(true, 1_000, 75, 80, 70));
        assert!(
            !tuner.update_disk_pressure_latch(false, 1_000, 75, 80, 70),
            "clearing transient ingest_backpressured at 75% disk must not wedge disk_pressure_latched"
        );
        // True filesystem crossing >= 80% DOES latch at 79% / 75% / 71% until <= 70%!
        assert!(tuner.update_disk_pressure_latch(false, 1_000, 80, 80, 70));
        for disk_mid in [79u8, 75, 71] {
            let disk_p = tuner.update_disk_pressure_latch(false, 1_000, disk_mid, 80, 70);
            assert!(disk_p, "disk={disk_mid}% must remain latched above low_water=70%");
            tuner.record_ingested_rows(30_000);
            now += Duration::from_secs(1);
            let s_disk = tuner.sample_adaptive_flush_tick(now, 0, 0, 0, 0, disk_p);
            assert!(s_disk.pressure_clamped);
            assert_eq!(s_disk.effective_flush_secs, 5);
            assert_eq!(s_disk.effective_flush_rows, 65_536);
        }
        let disk_rel = tuner.update_disk_pressure_latch(false, 1_000, 70, 80, 70);
        assert!(!disk_rel, "disk=70% (<= low_water=70%) must release latch");

        // 4. Disabled caps (`max_wal_bytes == 0`, `max_buffered_bytes == 0`) NEVER false-trigger!
        tuner.record_ingested_rows(30_000);
        now += Duration::from_secs(1);
        let s_unlim = tuner.sample_adaptive_flush_tick(now, 999_999, 0, 999_999, 0, disk_rel);
        assert!(!s_unlim.pressure_clamped);
        assert_eq!(s_unlim.effective_flush_secs, 15);
        assert_eq!(s_unlim.effective_flush_rows, 262_144);
    }

    #[test]
    fn adaptive_flush_respects_per_axis_pinning_and_emits_prometheus_gauges() {
        let t0 = Instant::now();
        let mut now = t0;

        // 1. `--flush-secs 8` pinned, `flush_rows` auto -> ONLY `flush_rows` adapts!
        let secs_pinned = AdaptiveFlushTuner::new_at(
            t0,
            AdaptiveFlushConfig {
                base_flush_secs: 8,
                base_flush_rows: 65_536,
                flush_secs_pinned: true,
                flush_rows_pinned: false,
                max_adaptive_flush_rows: 262_144,
                hot_tail_enabled: false,
                hot_tail_max_flush_secs: ADAPTIVE_HIGH_FLUSH_SECS,
            },
        );
        assert_eq!(secs_pinned.effective_flush_secs(), 8);
        assert_eq!(secs_pinned.effective_flush_rows(), 65_536);

        for _ in 0..12 {
            secs_pinned.record_ingested_rows(30_000);
            now += Duration::from_secs(1);
            secs_pinned.sample_adaptive_flush_tick(now, 0, 1_000, 0, 1_000, false);
        }
        assert_eq!(secs_pinned.effective_flush_secs(), 8, "pinned secs must stay 8");
        assert_eq!(secs_pinned.effective_flush_rows(), 262_144, "unpinned rows must scale to 262k");

        // Under pressure: pinned secs stays 8, unpinned rows snaps back to 65_536.
        now += Duration::from_secs(1);
        secs_pinned.sample_adaptive_flush_tick(now, 500, 1_000, 0, 1_000, false);
        assert_eq!(secs_pinned.effective_flush_secs(), 8);
        assert_eq!(secs_pinned.effective_flush_rows(), 65_536);

        // 2. `flush_rows` pinned at 20_000, `flush_secs` auto -> ONLY `flush_secs` adapts!
        let mut now2 = t0;
        let rows_pinned = AdaptiveFlushTuner::new_at(
            t0,
            AdaptiveFlushConfig {
                base_flush_secs: 5,
                base_flush_rows: 20_000,
                flush_secs_pinned: false,
                flush_rows_pinned: true,
                max_adaptive_flush_rows: 262_144,
                hot_tail_enabled: false,
                hot_tail_max_flush_secs: ADAPTIVE_HIGH_FLUSH_SECS,
            },
        );
        for _ in 0..12 {
            rows_pinned.record_ingested_rows(30_000);
            now2 += Duration::from_secs(1);
            rows_pinned.sample_adaptive_flush_tick(now2, 0, 0, 0, 0, false);
        }
        assert_eq!(rows_pinned.effective_flush_secs(), 15);
        assert_eq!(rows_pinned.effective_flush_rows(), 20_000);

        // 3. Both pinned (e.g. tight `--flush-secs 2 --flush-rows 1000`): EWMA still updates,
        //    both axes stay strictly pinned (even under pressure!).
        let mut now3 = t0;
        let both_pinned = AdaptiveFlushTuner::new_at(t0, AdaptiveFlushConfig::pinned(2, 1_000));
        for _ in 0..12 {
            both_pinned.record_ingested_rows(30_000);
            now3 += Duration::from_secs(1);
            both_pinned.sample_adaptive_flush_tick(now3, 1_000, 1_000, 1_000, 1_000, true);
        }
        assert_eq!(both_pinned.effective_flush_secs(), 2);
        assert_eq!(both_pinned.effective_flush_rows(), 1_000);
        assert!(both_pinned.ewma_eps() > 25_000.0);

        // 4. Verify Prometheus gauge output format.
        let mut prom = String::new();
        both_pinned.write_prometheus_metrics(&mut prom);
        assert!(
            prom.contains("# TYPE nanostore_ingest_ewma_eps gauge\nnanostore_ingest_ewma_eps "),
            "prom=\n{prom}"
        );
        assert!(
            prom.contains("nanostore_ingest_effective_flush_secs 2\n"),
            "prom=\n{prom}"
        );
        assert!(
            prom.contains("nanostore_ingest_effective_flush_rows 1000\n"),
            "prom=\n{prom}"
        );

        // 5. Pinned 0 values align with runtime `.max(1)` floor in Prometheus gauges.
        let zero_pinned = AdaptiveFlushTuner::new_at(t0, AdaptiveFlushConfig::pinned(0, 0));
        let mut prom_zero = String::new();
        zero_pinned.write_prometheus_metrics(&mut prom_zero);
        assert!(
            prom_zero.contains("nanostore_ingest_effective_flush_secs 1\n"),
            "prom_zero=\n{prom_zero}"
        );
        assert!(
            prom_zero.contains("nanostore_ingest_effective_flush_rows 1\n"),
            "prom_zero=\n{prom_zero}"
        );
    }

    #[test]
    fn adaptive_flush_ignores_zero_or_tiny_elapsed_startup_ticks_without_spiking_ewma() {
        let t0 = Instant::now();
        let tuner = AdaptiveFlushTuner::new_at(t0, auto_cfg(262_144));
        tuner.record_ingested_rows(500);

        // Immediate t = 0 tick and 10ms tick must NOT divide by ~0 or drain the row window.
        let s0 = tuner.sample_adaptive_flush_tick(t0, 0, 0, 0, 0, false);
        assert_eq!(s0.ewma_eps, 0.0);
        assert!(!s0.ewma_sampled);
        let s1 = tuner.sample_adaptive_flush_tick(t0 + Duration::from_millis(10), 0, 0, 0, 0, false);
        assert_eq!(s1.ewma_eps, 0.0);
        assert!(!s1.ewma_sampled);

        // Full 1s tick observes the 500 accumulated rows -> 500 EPS -> ewma = 0.25 * 500 = 125.0.
        let s2 = tuner.sample_adaptive_flush_tick(t0 + Duration::from_secs(1), 0, 0, 0, 0, false);
        assert!(s2.ewma_sampled);
        assert!((s2.ewma_eps - 125.0).abs() < 1e-6, "got {}", s2.ewma_eps);
        assert_eq!(s2.tier, AdaptiveFlushTier::Low);
    }

    #[test]
    fn nan_6247_hot_tail_aware_adaptive_flush_scales_with_ram_and_snaps_back_under_pressure() {
        use nano_budget::{RuntimeResourceBudget, GIB};

        let t0 = Instant::now();

        // 1. Small 2 GiB Single-VM / Cloudflare Container with Hot Tail ON stays lean (5/10/15s).
        let b2 = RuntimeResourceBudget::for_testing(2 * GIB, 2);
        let tiny_ht = AdaptiveFlushTuner::new_at(
            t0,
            AdaptiveFlushConfig::auto_for_budget(&b2, true, 60),
        );
        assert_eq!(tiny_ht.effective_flush_secs(), 5);
        let mut now = t0;
        for _ in 0..15 {
            tiny_ht.record_ingested_rows(30_000);
            now += Duration::from_secs(1);
            tiny_ht.sample_adaptive_flush_tick(now, 0, 0, 0, 0, false);
        }
        assert_eq!(tiny_ht.effective_flush_secs(), 15);
        assert_eq!(tiny_ht.effective_flush_rows(), 65_536);

        // 2. 4 GiB pod with Hot Tail ON widens modestly (6 / 13 / 20s).
        let b4 = RuntimeResourceBudget::for_testing(4 * GIB, 4);
        let pod4_ht = AdaptiveFlushTuner::new_at(
            t0,
            AdaptiveFlushConfig::auto_for_budget(&b4, true, 60),
        );
        assert_eq!(pod4_ht.effective_flush_secs(), 6);
        let mut now4 = t0;
        for _ in 0..10 {
            pod4_ht.record_ingested_rows(5_000);
            now4 += Duration::from_secs(1);
            pod4_ht.sample_adaptive_flush_tick(now4, 0, 0, 0, 0, false);
        }
        assert_eq!(pod4_ht.effective_flush_secs(), 13);
        for _ in 0..15 {
            pod4_ht.record_ingested_rows(30_000);
            now4 += Duration::from_secs(1);
            pod4_ht.sample_adaptive_flush_tick(now4, 0, 0, 0, 0, false);
        }
        assert_eq!(pod4_ht.effective_flush_secs(), 20);

        // 3. 28 GiB enterprise ingest pod with Hot Tail ON widens conservatively to 10s / 20s / 30s
        //    (Fable P1-2: slashes L1 churn 2–6× while fitting comfortably inside search mirrors!).
        let b28 = RuntimeResourceBudget::for_testing(28 * GIB, 14);
        let pod28_ht = AdaptiveFlushTuner::new_at(
            t0,
            AdaptiveFlushConfig::auto_for_budget(&b28, true, 60),
        );
        assert_eq!(pod28_ht.effective_flush_secs(), 10);
        let mut now28 = t0;
        for _ in 0..10 {
            pod28_ht.record_ingested_rows(12_000);
            now28 += Duration::from_secs(1);
            pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
                now28,
                0,
                1_000,
                0,
                1_000,
                false,
                HotTailPressureSample {
                    uncommitted_bytes: 100,
                    max_ring_bytes: 1_000,
                    uncommitted_chunks: 10,
                    max_chunks: 1_000,
                },
            );
        }
        assert_eq!(pod28_ht.effective_flush_secs(), 20, "Medium tier @ 28 GiB + Hot Tail");
        for _ in 0..15 {
            pod28_ht.record_ingested_rows(30_000);
            now28 += Duration::from_secs(1);
            pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
                now28,
                0,
                1_000,
                0,
                1_000,
                false,
                HotTailPressureSample {
                    uncommitted_bytes: 749,
                    max_ring_bytes: 1_000,
                    uncommitted_chunks: 749,
                    max_chunks: 1_000,
                },
            );
        }
        assert_eq!(pod28_ht.effective_flush_secs(), 30, "High tier @ 28 GiB + Hot Tail");
        assert_eq!(pod28_ht.effective_flush_rows(), 262_144);

        // 4a. Tight-cap scale boundary (bytes): Hot Tail uncommitted ring hitting exact 75%
        //     (750/1000) IMMEDIATELY snaps flush cadence back down to 5s (and 65,536 rows), stays
        //     latched at 60% (600/1000), and releases cleanly once strictly < 60% (599/1000)!
        pod28_ht.record_ingested_rows(30_000);
        now28 += Duration::from_secs(1);
        let s_ht_trip = pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
            now28,
            0,
            1_000,
            0,
            1_000,
            false,
            HotTailPressureSample {
                uncommitted_bytes: 750,
                max_ring_bytes: 1_000,
                uncommitted_chunks: 10,
                max_chunks: 1_000,
            },
        );
        assert!(s_ht_trip.pressure_clamped);
        assert_eq!(s_ht_trip.effective_flush_secs, 5);
        assert_eq!(s_ht_trip.effective_flush_rows, 65_536);
        assert_eq!(s_ht_trip.hot_tail_uncommitted_bytes, 750);
        assert_eq!(s_ht_trip.hot_tail_uncommitted_chunks, 10);

        pod28_ht.record_ingested_rows(30_000);
        now28 += Duration::from_secs(1);
        let s_ht_hold = pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
            now28,
            0,
            1_000,
            0,
            1_000,
            false,
            HotTailPressureSample {
                uncommitted_bytes: 600,
                max_ring_bytes: 1_000,
                uncommitted_chunks: 10,
                max_chunks: 1_000,
            },
        );
        assert!(s_ht_hold.pressure_clamped, "60% uncommitted ring must stay latched until < 60%");
        assert_eq!(s_ht_hold.effective_flush_secs, 5);

        pod28_ht.record_ingested_rows(30_000);
        now28 += Duration::from_secs(1);
        let s_ht_rel = pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
            now28,
            0,
            1_000,
            0,
            1_000,
            false,
            HotTailPressureSample {
                uncommitted_bytes: 599,
                max_ring_bytes: 1_000,
                uncommitted_chunks: 10,
                max_chunks: 1_000,
            },
        );
        assert!(!s_ht_rel.pressure_clamped, "59.9% uncommitted ring must release latch");
        assert_eq!(s_ht_rel.effective_flush_secs, 30);

        // 4b. Tight-cap scale boundary (chunks, Fable P2-1): low bytes (< 5%) but uncommitted
        //     chunk count hitting exact 75% (750/1000) MUST snap back to 5s, hold at 60%, and
        //     release cleanly at 59.9% (599/1000)!
        pod28_ht.record_ingested_rows(30_000);
        now28 += Duration::from_secs(1);
        let s_chunk_trip = pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
            now28,
            0,
            1_000,
            0,
            1_000,
            false,
            HotTailPressureSample {
                uncommitted_bytes: 10,
                max_ring_bytes: 1_000,
                uncommitted_chunks: 750,
                max_chunks: 1_000,
            },
        );
        assert!(s_chunk_trip.pressure_clamped);
        assert_eq!(s_chunk_trip.effective_flush_secs, 5);
        assert_eq!(s_chunk_trip.hot_tail_uncommitted_chunks, 750);
        assert_eq!(s_chunk_trip.hot_tail_max_chunks, 1_000);

        pod28_ht.record_ingested_rows(30_000);
        now28 += Duration::from_secs(1);
        let s_chunk_hold = pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
            now28,
            0,
            1_000,
            0,
            1_000,
            false,
            HotTailPressureSample {
                uncommitted_bytes: 10,
                max_ring_bytes: 1_000,
                uncommitted_chunks: 600,
                max_chunks: 1_000,
            },
        );
        assert!(s_chunk_hold.pressure_clamped, "60% uncommitted chunks must stay latched");
        assert_eq!(s_chunk_hold.effective_flush_secs, 5);

        pod28_ht.record_ingested_rows(30_000);
        now28 += Duration::from_secs(1);
        let s_chunk_rel = pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
            now28,
            0,
            1_000,
            0,
            1_000,
            false,
            HotTailPressureSample {
                uncommitted_bytes: 10,
                max_ring_bytes: 1_000,
                uncommitted_chunks: 599,
                max_chunks: 1_000,
            },
        );
        assert!(!s_chunk_rel.pressure_clamped, "59.9% uncommitted chunks must release latch");
        assert_eq!(s_chunk_rel.effective_flush_secs, 30);

        // 5. Memtable RAM pressure (NAN-6266): 79.9% (799/1000) stays at 30s, exact 80%
        //    (800/1000) snaps Hot-Tail mode immediately back to 5s, holds at 65% (650/1000), and
        //    releases cleanly at 64.9% (649/1000)!
        pod28_ht.record_ingested_rows(30_000);
        now28 += Duration::from_secs(1);
        let s_buf_ok = pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
            now28,
            0,
            1_000,
            799,
            1_000,
            false,
            HotTailPressureSample {
                uncommitted_bytes: 0,
                max_ring_bytes: 1_000,
                uncommitted_chunks: 0,
                max_chunks: 1_000,
            },
        );
        assert!(!s_buf_ok.pressure_clamped, "79.9% queued buffer must not clamp Hot Tail mode");
        assert_eq!(s_buf_ok.effective_flush_secs, 30);

        pod28_ht.record_ingested_rows(30_000);
        now28 += Duration::from_secs(1);
        let s_buf = pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
            now28,
            0,
            1_000,
            800,
            1_000,
            false,
            HotTailPressureSample {
                uncommitted_bytes: 0,
                max_ring_bytes: 1_000,
                uncommitted_chunks: 0,
                max_chunks: 1_000,
            },
        );
        assert!(s_buf.pressure_clamped);
        assert_eq!(s_buf.effective_flush_secs, 5);

        pod28_ht.record_ingested_rows(30_000);
        now28 += Duration::from_secs(1);
        let s_buf_hold = pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
            now28,
            0,
            1_000,
            650,
            1_000,
            false,
            HotTailPressureSample {
                uncommitted_bytes: 0,
                max_ring_bytes: 1_000,
                uncommitted_chunks: 0,
                max_chunks: 1_000,
            },
        );
        assert!(s_buf_hold.pressure_clamped, "65% queued buffer must stay latched until < 65%");
        assert_eq!(s_buf_hold.effective_flush_secs, 5);

        pod28_ht.record_ingested_rows(30_000);
        now28 += Duration::from_secs(1);
        let s_buf_rel = pod28_ht.sample_adaptive_flush_tick_with_hot_tail(
            now28,
            0,
            1_000,
            649,
            1_000,
            false,
            HotTailPressureSample {
                uncommitted_bytes: 0,
                max_ring_bytes: 1_000,
                uncommitted_chunks: 0,
                max_chunks: 1_000,
            },
        );
        assert!(!s_buf_rel.pressure_clamped, "64.9% queued buffer must release latch");
        assert_eq!(s_buf_rel.effective_flush_secs, 30);

        // 6. Hot Tail OFF on the exact same 28 GiB pod preserves fast 5s / 10s / 15s cadence!
        let pod28_off = AdaptiveFlushTuner::new_at(
            t0,
            AdaptiveFlushConfig::auto_for_budget(&b28, false, 60),
        );
        assert_eq!(pod28_off.effective_flush_secs(), 5);
        let mut now_off = t0;
        for _ in 0..15 {
            pod28_off.record_ingested_rows(30_000);
            now_off += Duration::from_secs(1);
            pod28_off.sample_adaptive_flush_tick(now_off, 0, 0, 0, 0, false);
        }
        assert_eq!(pod28_off.effective_flush_secs(), 15);

        // 7. Short operator `grace_secs` (e.g. 20s) bounds Hot Tail flush ceiling safely below grace_secs,
        //    and explicit operator pin (`--flush-secs 5`) is NEVER widened even when Hot Tail is ON!
        let short_grace = AdaptiveFlushConfig::auto_for_budget(&b28, true, 20);
        assert_eq!(short_grace.hot_tail_max_flush_secs, 20);
        assert_eq!(AdaptiveFlushTier::High.target_secs_for(true, 20), 20);

        let pinned_ht = AdaptiveFlushTuner::new_at(
            t0,
            AdaptiveFlushConfig {
                base_flush_secs: 5,
                base_flush_rows: 65_536,
                flush_secs_pinned: true,
                flush_rows_pinned: false,
                max_adaptive_flush_rows: 262_144,
                hot_tail_enabled: true,
                hot_tail_max_flush_secs: 60,
            },
        );
        assert_eq!(pinned_ht.effective_flush_secs(), 5);
        let mut now_pin = t0;
        for _ in 0..15 {
            pinned_ht.record_ingested_rows(30_000);
            now_pin += Duration::from_secs(1);
            pinned_ht.sample_adaptive_flush_tick(now_pin, 0, 0, 0, 0, false);
        }
        assert_eq!(pinned_ht.effective_flush_secs(), 5, "explicit --flush-secs pin must stay fixed even when Hot Tail is ON");
    }
}
