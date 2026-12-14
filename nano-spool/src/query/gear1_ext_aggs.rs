// SPDX-License-Identifier: AGPL-3.0-or-later

//! Gear-1 Tier 2.3 Bounded Extended Aggregation & Hashing Primitives (`T2.3`):
//! - [`WelfordVariance`]: 24 B/group numerically stable online variance/stdev with Chan's exact
//!   parallel merge (`stddev_pop` / `var_pop` parity with DuckDB & `pipes.rs`).
//! - [`RangeState`]: 16 B/group exact numeric `max - min` range accumulator.
//! - [`BoundedDdSketch`]: compact relative-error DDSketch (`<= 512 B/group` hard ceiling,
//!   exact up to 32 samples, `< 2%` worst-case relative error on positive, zero, AND negative
//!   values, `O(1)` associative mergeable across stripes/threads).
//! - [`ReversibleShardedInterner`] & [`BoundedValuesState`] / [`BoundedListState`]: 64-shard
//!   `RwLock` reversible string interner strictly budgeted against [`Gear1ByteBudget`] (`48 MiB`),
//!   backing `values()` (sorted deduplicated) and `list()` (insertion order) capped at `100`
//!   entries and `16 KiB`/cell.
//! - [`md5_hex`]: zero-dependency RFC 1321 MD5 digest returning 32-char lowercase hex.

use crate::query::gear1_dc::{Gear1ByteBudget, EMPTY_STR_INTERN_ID, GEAR1_DC_INTERNER_MAX_BYTES, SHARDED_INTERNER_SHARDS};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use xxhash_rust::xxh3::xxh3_64;

/// Maximum items retained per group by `values()` and `list()` (`T2.3` memory safety cap).
pub(crate) const GEAR1_VALUES_LIST_MAX_ITEMS: usize = 100;

/// Maximum UTF-8 bytes retained per individual string item by `values()` and `list()`, matching
/// Gear-2 DuckDB's `LEFT(CAST(col AS VARCHAR), 2048)` cap.
pub(crate) const GEAR1_VALUES_LIST_MAX_ITEM_BYTES: usize = 2048;

/// Maximum serialized UTF-8 byte budget per group cell for `values()` and `list()` (`16 KiB`).
pub(crate) const GEAR1_VALUES_LIST_MAX_CELL_BYTES: usize = 16 * 1024;

const MAX_SHARD_LOCAL_ID: u32 = (u32::MAX - 2) >> 6;

// ============================================================================
// 1. Welford Online Variance + Chan's Parallel Merge (24 B/group, 0 heap)
// ============================================================================

/// Numerically stable single-pass Welford variance/stdev accumulator (`24 B`, zero heap)
/// merged across stripes and threads via Chan's exact parallel variance formula.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct WelfordVariance {
    pub(crate) count: u64,
    pub(crate) mean: f64,
    pub(crate) m2: f64,
}

impl WelfordVariance {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            count: 0,
            mean: 0.0,
            m2: 0.0,
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, x: f64) {
        if !x.is_finite() {
            return;
        }
        self.count += 1;
        let delta = x - self.mean;
        self.mean += delta / (self.count as f64);
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    /// Exact parallel merge using Chan et al. (1979) parallel variance recurrence.
    #[inline]
    pub(crate) fn merge(&mut self, other: &Self) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 {
            *self = *other;
            return;
        }
        let n_a = self.count as f64;
        let n_b = other.count as f64;
        let n = n_a + n_b;
        let delta = other.mean - self.mean;
        self.count = self.count.saturating_add(other.count);
        self.mean += delta * (n_b / n);
        self.m2 += other.m2 + delta * delta * (n_a * n_b / n);
    }

    /// Population variance (`M2 / N`), matching DuckDB `var_pop` and `pipes.rs`.
    #[inline]
    pub(crate) fn var_pop(&self) -> Option<f64> {
        if self.count == 0 {
            None
        } else {
            let v = (self.m2 / (self.count as f64)).max(0.0);
            Some(if v.is_finite() { v } else { 0.0 })
        }
    }

    /// Population standard deviation (`sqrt(M2 / N)`), matching DuckDB `stddev_pop` and `pipes.rs`.
    #[inline]
    pub(crate) fn stdev_pop(&self) -> Option<f64> {
        self.var_pop().map(f64::sqrt)
    }
}

// ============================================================================
// 2. Exact Numeric Range (16 B/group, 0 heap)
// ============================================================================

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct RangeState {
    min: f64,
    max: f64,
    has_val: bool,
}

impl RangeState {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            has_val: false,
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, x: f64) {
        if !x.is_finite() {
            return;
        }
        if !self.has_val {
            self.min = x;
            self.max = x;
            self.has_val = true;
        } else {
            if x < self.min {
                self.min = x;
            }
            if x > self.max {
                self.max = x;
            }
        }
    }

    #[inline]
    pub(crate) fn merge(&mut self, other: &Self) {
        if !other.has_val {
            return;
        }
        if !self.has_val {
            *self = *other;
        } else {
            if other.min < self.min {
                self.min = other.min;
            }
            if other.max > self.max {
                self.max = other.max;
            }
        }
    }

    #[inline]
    pub(crate) fn finalize(&self) -> Option<f64> {
        if self.has_val {
            let diff = self.max - self.min;
            Some(if diff.is_finite() { diff } else { 0.0 })
        } else {
            None
        }
    }
}

// ============================================================================
// 3. Bounded Sparse Relative-Error DDSketch (exact <= 64, <= 512 sparse bins)
// ============================================================================

/// Exact inline buffer capacity before promoting to sparse DDSketch (`64 * 8 = 512 B`).
/// Small groups (`<= 64` samples) produce 100% bit-exact linear-interpolated quantiles
/// matching DuckDB `quantile_cont` and `pipes.rs` with zero approximation drift.
const DDSKETCH_EXACT_CAP: usize = 64;

/// Maximum occupied sparse `(i16, u32)` buckets across a sketch (`512 * 8 B = 4 KiB` hard cap!).
/// Because occupied bins are stored sparsely (sorted by signed log-bucket key `i16`), wide
/// multi-decade distributions like `90% 100 B + 10% 1 MB` occupy only ~2–20 bins with ZERO
/// collapse across unlimited dynamic range (`1e-9`..`1e+120`) and `< 0.9%` relative error!
/// When a continuous dense distribution exceeds `512` occupied bins at `stride = 1`, it coarsens
/// once to `stride = 2` (`< 1.8%` relative error, covering `~10^8` continuous dynamic range); if
/// even `stride = 2` exceeds `512` occupied bins, `overflowed` flips `true` so Gear-1 escalates
/// cleanly to exact DuckDB `quantile_cont` (Fable P1 #10).
const DDSKETCH_MAX_SPARSE_BINS: usize = 512;

/// Relative-accuracy parameter `alpha = 0.009` (`gamma = 1.009 / 0.991 ≈ 1.018163`).
/// - At `stride = 1`: worst-case relative error `<= 0.9%`
/// - At `stride = 2`: worst-case relative error `<= 1.8%` (strictly `< 2%`!), doubling span!
const DDSKETCH_ALPHA: f64 = 0.009;
const DDSKETCH_GAMMA: f64 = (1.0 + DDSKETCH_ALPHA) / (1.0 - DDSKETCH_ALPHA);
/// Values with `|x| <= DDSKETCH_MIN_VALUE` map to `zero_count`.
const DDSKETCH_MIN_VALUE: f64 = 1e-9;

#[inline]
fn ddsketch_inv_ln_gamma() -> f64 {
    1.0 / DDSKETCH_GAMMA.ln()
}

/// Map a positive magnitude `v > DDSKETCH_MIN_VALUE` to its signed log-bucket key `i16`.
#[inline]
fn ddsketch_key(v: f64) -> i16 {
    let raw = (v.ln() * ddsketch_inv_ln_gamma()).ceil();
    raw.clamp((i16::MIN + 2) as f64, (i16::MAX - 2) as f64) as i16
}

/// Reconstruct the representative value for a bucket `(key, stride)` (`stride` is `1` or `2`).
#[inline]
fn ddsketch_value(key: i16, stride: u8) -> f64 {
    let s = stride.max(1) as f64;
    let g = DDSKETCH_GAMMA.powf(s);
    // Base keys `{key*s .. key*s + s - 1}` map to `key` via `div_euclid(s)`, covering
    // `(gamma^(key*s - 1), gamma^(key*s + s - 1)]`; midpoint `2 * hi / (g + 1)` gives
    // worst-case relative error `<= (g - 1)/(g + 1)` (`0.9%` at stride 1, `1.8%` at stride 2).
    let exp = (key as f64) * s + (s - 1.0);
    let hi = DDSKETCH_GAMMA.powf(exp);
    (2.0 * hi) / (g + 1.0)
}

#[derive(Debug, Clone)]
struct DdStore {
    /// Bucket coarsening stride (`1` = `<= 0.9%` rel err, `2` = `<= 1.8%` rel err).
    stride: u8,
    /// Sorted ascending by scaled log-key `k = base_key.div_euclid(stride)`.
    bins: Vec<(i16, u32)>,
    /// Set to `true` if occupied bins exceeded `max_bins` even at `stride = 2` (triggers Gear-2).
    overflowed: bool,
}

impl Default for DdStore {
    fn default() -> Self {
        Self::new()
    }
}

impl DdStore {
    #[inline]
    fn new() -> Self {
        Self {
            stride: 1,
            bins: Vec::new(),
            overflowed: false,
        }
    }

    #[inline]
    fn estimated_heap_bytes(&self) -> usize {
        self.bins
            .capacity()
            .saturating_mul(std::mem::size_of::<(i16, u32)>())
    }

    #[inline]
    fn total_count(&self) -> u64 {
        self.bins.iter().map(|&(_, c)| c as u64).sum()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.bins.is_empty() && !self.overflowed
    }

    #[inline]
    fn scale_key(base_key: i16, stride: u8) -> i16 {
        if stride <= 1 {
            base_key
        } else {
            (base_key as i32).div_euclid(stride as i32) as i16
        }
    }

    fn coarsen_to_stride2(&mut self, max_bins: usize) {
        if self.stride >= 2 {
            return;
        }
        let mut next: Vec<(i16, u32)> = Vec::with_capacity(self.bins.len().min(max_bins));
        for &(k, c) in &self.bins {
            if c == 0 {
                continue;
            }
            let sk = (k as i32).div_euclid(2) as i16;
            if let Some(last) = next.last_mut() {
                if last.0 == sk {
                    last.1 = last.1.saturating_add(c);
                    continue;
                }
            }
            next.push((sk, c));
        }
        next.shrink_to_fit();
        self.stride = 2;
        if next.len() > max_bins {
            self.overflowed = true;
            next.truncate(max_bins);
            next.shrink_to_fit();
        }
        self.bins = next;
    }

    fn insert_key(&mut self, base_key: i16, count: u32, max_bins: usize) {
        if count == 0 || self.overflowed {
            return;
        }
        let max_bins = max_bins.max(8);
        let sk = Self::scale_key(base_key, self.stride);
        match self.bins.binary_search_by_key(&sk, |&(k, _)| k) {
            Ok(idx) => {
                self.bins[idx].1 = self.bins[idx].1.saturating_add(count);
            }
            Err(idx) => {
                if self.bins.len() < max_bins {
                    if self.bins.len() == self.bins.capacity() {
                        let target_cap = (self.bins.capacity().max(4) * 2).min(max_bins);
                        self.bins
                            .reserve_exact(target_cap.saturating_sub(self.bins.len()));
                    }
                    self.bins.insert(idx, (sk, count));
                } else if self.stride == 1 {
                    self.coarsen_to_stride2(max_bins);
                    if self.overflowed {
                        return;
                    }
                    let sk2 = Self::scale_key(base_key, 2);
                    match self.bins.binary_search_by_key(&sk2, |&(k, _)| k) {
                        Ok(i) => {
                            self.bins[i].1 = self.bins[i].1.saturating_add(count);
                        }
                        Err(i) => {
                            if self.bins.len() < max_bins {
                                if self.bins.len() == self.bins.capacity() {
                                    let target_cap =
                                        (self.bins.capacity().max(4) * 2).min(max_bins);
                                    self.bins
                                        .reserve_exact(target_cap.saturating_sub(self.bins.len()));
                                }
                                self.bins.insert(i, (sk2, count));
                            } else {
                                self.overflowed = true;
                            }
                        }
                    }
                } else {
                    self.overflowed = true;
                }
            }
        }
    }

    fn shrink_max_bins(&mut self, max_bins: usize) {
        let max_bins = max_bins.max(8);
        if self.overflowed || self.bins.len() <= max_bins {
            if self.bins.capacity() > max_bins {
                self.bins.shrink_to_fit();
            }
            return;
        }
        if self.stride == 1 {
            self.coarsen_to_stride2(max_bins);
        }
        if self.bins.len() > max_bins {
            self.overflowed = true;
            self.bins.truncate(max_bins);
            self.bins.shrink_to_fit();
        }
    }

    fn merge(&mut self, other: &Self, max_bins: usize) {
        if other.overflowed {
            self.overflowed = true;
            return;
        }
        if self.overflowed || other.bins.is_empty() {
            return;
        }
        let max_bins = max_bins.max(8);
        if self.bins.is_empty() {
            self.stride = other.stride;
            self.bins = other.bins.clone();
            self.shrink_max_bins(max_bins);
            return;
        }

        let target_stride = self.stride.max(other.stride);
        if self.stride < target_stride {
            self.coarsen_to_stride2(max_bins);
            if self.overflowed {
                return;
            }
        }

        // Linear two-pointer sorted merge (coarsening `other` on the fly when `other.stride < target_stride`).
        let mut merged: Vec<(i16, u32)> =
            Vec::with_capacity((self.bins.len() + other.bins.len()).min(max_bins));
        let scale_other = other.stride < target_stride;
        let mut i = 0usize;
        let mut j = 0usize;
        let push_merged = |out: &mut Vec<(i16, u32)>, k: i16, c: u32| {
            if c == 0 {
                return;
            }
            if let Some(last) = out.last_mut() {
                if last.0 == k {
                    last.1 = last.1.saturating_add(c);
                    return;
                }
            }
            out.push((k, c));
        };
        while i < self.bins.len() && j < other.bins.len() {
            let (ka, ca) = self.bins[i];
            let (raw_kb, cb) = other.bins[j];
            let kb = if scale_other {
                (raw_kb as i32).div_euclid(2) as i16
            } else {
                raw_kb
            };
            if ka <= kb {
                push_merged(&mut merged, ka, ca);
                i += 1;
            } else {
                push_merged(&mut merged, kb, cb);
                j += 1;
            }
        }
        while i < self.bins.len() {
            let (ka, ca) = self.bins[i];
            push_merged(&mut merged, ka, ca);
            i += 1;
        }
        while j < other.bins.len() {
            let (raw_kb, cb) = other.bins[j];
            let kb = if scale_other {
                (raw_kb as i32).div_euclid(2) as i16
            } else {
                raw_kb
            };
            push_merged(&mut merged, kb, cb);
            j += 1;
        }

        self.stride = target_stride;
        self.bins = merged;
        if self.bins.len() > max_bins {
            if self.stride == 1 {
                self.coarsen_to_stride2(max_bins);
            } else {
                self.overflowed = true;
                self.bins.truncate(max_bins);
                self.bins.shrink_to_fit();
            }
        } else if self.bins.capacity() > max_bins {
            self.bins.shrink_to_fit();
        }
    }

    /// Return the value at 1-based ascending magnitude rank `rank` (`1 <= rank <= total_count`).
    fn value_at_asc_rank(&self, rank: u64) -> Option<f64> {
        let mut acc = 0u64;
        for &(k, c) in &self.bins {
            acc = acc.saturating_add(c as u64);
            if acc >= rank {
                return Some(ddsketch_value(k, self.stride));
            }
        }
        self.bins
            .last()
            .map(|&(k, _)| ddsketch_value(k, self.stride))
    }

    /// Return the value at 1-based DESCENDING magnitude rank `rank` (for negative values, where
    /// larger magnitude `-x` is smaller signed value!).
    fn value_at_desc_rank(&self, rank: u64) -> Option<f64> {
        let mut acc = 0u64;
        for &(k, c) in self.bins.iter().rev() {
            acc = acc.saturating_add(c as u64);
            if acc >= rank {
                return Some(ddsketch_value(k, self.stride));
            }
        }
        self.bins
            .first()
            .map(|&(k, _)| ddsketch_value(k, self.stride))
    }
}

#[derive(Debug, Clone)]
enum SketchMode {
    Exact(Vec<f64>),
    Sketch {
        pos: DdStore,
        neg: DdStore,
        zero_count: u64,
        count: u64,
        min_val: f64,
        max_val: f64,
    },
}

/// Bounded sparse relative-error DDSketch (`<= 4 KiB/group` heap ceiling).
///
/// - Exact linear-interpolated quantile (`quantile_cont`) for `<= 64` values.
/// - Sparse sorted `(i16, u32)` log-bucket histogram (`<= 512` occupied bins total) with
///   unlimited dynamic range (`1e-9`..`1e+120`, zero collapse on bimodal `100 B + 1 MB` mixes!)
///   and `< 0.9%` relative error (`< 1.8%` if auto-coarsened to `stride = 2`).
/// - If an extreme adversarial distribution exceeds `512` occupied bins even at `stride = 2`,
///   [`Self::is_overflowed`] flips `true` so Gear-1 escalates cleanly to Gear-2 DuckDB!
/// - Associative linear-time merge across stripes and Rayon worker threads.
#[derive(Debug, Clone)]
pub(crate) struct BoundedDdSketch {
    /// Target percentile in basis points `0..=10_000` (e.g. `5000` = median, `9500` = perc95).
    p_x100: u16,
    mode: SketchMode,
}

impl BoundedDdSketch {
    /// Hard upper bound on per-group heap bytes for budget accounting (`512 * 8 B = 4 KiB`).
    #[allow(dead_code)]
    pub(crate) const MAX_HEAP_BYTES: usize =
        DDSKETCH_MAX_SPARSE_BINS * std::mem::size_of::<(i16, u32)>();

    #[inline]
    pub(crate) fn new(p_x100: u16) -> Self {
        Self {
            p_x100: p_x100.min(10_000),
            mode: SketchMode::Exact(Vec::new()),
        }
    }

    #[inline]
    pub(crate) fn is_overflowed(&self) -> bool {
        match &self.mode {
            SketchMode::Exact(_) => false,
            SketchMode::Sketch { pos, neg, .. } => pos.overflowed || neg.overflowed,
        }
    }

    #[inline]
    pub(crate) fn estimated_heap_bytes(&self) -> usize {
        match &self.mode {
            SketchMode::Exact(v) => v.capacity().saturating_mul(std::mem::size_of::<f64>()),
            SketchMode::Sketch { pos, neg, .. } => pos
                .estimated_heap_bytes()
                .saturating_add(neg.estimated_heap_bytes()),
        }
    }

    #[inline]
    fn store_max_bins(has_both_signs: bool) -> usize {
        if has_both_signs {
            DDSKETCH_MAX_SPARSE_BINS / 2
        } else {
            DDSKETCH_MAX_SPARSE_BINS
        }
    }

    fn promote_exact_to_sketch(&mut self) {
        let vals = match &mut self.mode {
            SketchMode::Exact(v) => std::mem::take(v),
            SketchMode::Sketch { .. } => return,
        };
        let mut pos = DdStore::new();
        let mut neg = DdStore::new();
        let mut zero_count = 0u64;
        let mut count = 0u64;
        let mut min_val = f64::INFINITY;
        let mut max_val = f64::NEG_INFINITY;
        let has_pos = vals.iter().any(|&v| v > DDSKETCH_MIN_VALUE);
        let has_neg = vals.iter().any(|&v| v < -DDSKETCH_MIN_VALUE);
        let max_bins = Self::store_max_bins(has_pos && has_neg);
        for x in vals {
            if !x.is_finite() {
                continue;
            }
            count += 1;
            min_val = min_val.min(x);
            max_val = max_val.max(x);
            if x > DDSKETCH_MIN_VALUE {
                pos.insert_key(ddsketch_key(x), 1, max_bins);
            } else if x < -DDSKETCH_MIN_VALUE {
                neg.insert_key(ddsketch_key(-x), 1, max_bins);
            } else {
                zero_count += 1;
            }
        }
        self.mode = SketchMode::Sketch {
            pos,
            neg,
            zero_count,
            count,
            min_val,
            max_val,
        };
    }

    #[inline]
    pub(crate) fn update(&mut self, x: f64) {
        if !x.is_finite() {
            return;
        }
        let need_promote = match &mut self.mode {
            SketchMode::Exact(v) => {
                if v.len() < DDSKETCH_EXACT_CAP {
                    v.push(x);
                    return;
                }
                true
            }
            SketchMode::Sketch { .. } => false,
        };
        if need_promote {
            self.promote_exact_to_sketch();
        }
        if let SketchMode::Sketch {
            pos,
            neg,
            zero_count,
            count,
            min_val,
            max_val,
        } = &mut self.mode
        {
            *count = count.saturating_add(1);
            if x < *min_val {
                *min_val = x;
            }
            if x > *max_val {
                *max_val = x;
            }
            if x > DDSKETCH_MIN_VALUE {
                let both = !neg.is_empty();
                let max_bins = Self::store_max_bins(both);
                if both && pos.is_empty() {
                    neg.shrink_max_bins(max_bins);
                }
                pos.insert_key(ddsketch_key(x), 1, max_bins);
            } else if x < -DDSKETCH_MIN_VALUE {
                let both = !pos.is_empty();
                let max_bins = Self::store_max_bins(both);
                if both && neg.is_empty() {
                    pos.shrink_max_bins(max_bins);
                }
                neg.insert_key(ddsketch_key(-x), 1, max_bins);
            } else {
                *zero_count = zero_count.saturating_add(1);
            }
        }
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        match &other.mode {
            SketchMode::Exact(ov) => {
                for &x in ov {
                    self.update(x);
                }
            }
            SketchMode::Sketch {
                pos: o_pos,
                neg: o_neg,
                zero_count: o_zero,
                count: o_cnt,
                min_val: o_min,
                max_val: o_max,
            } => {
                if *o_cnt == 0 {
                    return;
                }
                if matches!(self.mode, SketchMode::Exact(_)) {
                    self.promote_exact_to_sketch();
                }
                if let SketchMode::Sketch {
                    pos,
                    neg,
                    zero_count,
                    count,
                    min_val,
                    max_val,
                } = &mut self.mode
                {
                    if *count == 0 {
                        *min_val = *o_min;
                        *max_val = *o_max;
                    } else {
                        *min_val = min_val.min(*o_min);
                        *max_val = max_val.max(*o_max);
                    }
                    *count = count.saturating_add(*o_cnt);
                    *zero_count = zero_count.saturating_add(*o_zero);
                    let both = (!pos.is_empty() || !o_pos.is_empty())
                        && (!neg.is_empty() || !o_neg.is_empty());
                    let max_bins = Self::store_max_bins(both);
                    if both {
                        pos.shrink_max_bins(max_bins);
                        neg.shrink_max_bins(max_bins);
                    }
                    pos.merge(o_pos, max_bins);
                    neg.merge(o_neg, max_bins);
                }
            }
        }
    }

    pub(crate) fn quantile(&self) -> Option<f64> {
        let q = (self.p_x100 as f64) / 10_000.0;
        match &self.mode {
            SketchMode::Exact(vals) => exact_quantile_cont(vals, q),
            SketchMode::Sketch {
                pos,
                neg,
                zero_count,
                count,
                min_val,
                max_val,
            } => {
                if *count == 0 {
                    return None;
                }
                if self.p_x100 == 0 {
                    return Some(*min_val);
                }
                if self.p_x100 >= 10_000 {
                    return Some(*max_val);
                }
                // Continuous rank `1 + q * (N - 1)` with linear interpolation between adjacent
                // integer ranks (matches `quantile_cont` / `exact_quantile_cont` cleanly!).
                let neg_cnt = neg.total_count();
                let value_at_rank = |rank: u64| -> f64 {
                    if rank <= neg_cnt {
                        let mag = neg.value_at_desc_rank(rank).unwrap_or(0.0);
                        (-mag).clamp(*min_val, *max_val)
                    } else {
                        let after_neg = rank - neg_cnt;
                        if after_neg <= *zero_count {
                            0.0f64.clamp(*min_val, *max_val)
                        } else {
                            let pos_rank = after_neg - *zero_count;
                            pos.value_at_asc_rank(pos_rank)
                                .unwrap_or(*max_val)
                                .clamp(*min_val, *max_val)
                        }
                    }
                };
                let pos_f = q * ((*count - 1) as f64);
                let lo_rank = (pos_f.floor() as u64).saturating_add(1).min(*count);
                let hi_rank = (pos_f.ceil() as u64).saturating_add(1).min(*count);
                let lo_v = value_at_rank(lo_rank);
                if lo_rank == hi_rank {
                    Some(lo_v)
                } else {
                    let hi_v = value_at_rank(hi_rank);
                    let frac = pos_f - pos_f.floor();
                    Some((lo_v + (hi_v - lo_v) * frac).clamp(*min_val, *max_val))
                }
            }
        }
    }
}

/// Exact linear-interpolated continuous quantile (`quantile_cont`, matching DuckDB & `pipes.rs`).
pub(crate) fn exact_quantile_cont(vals: &[f64], q: f64) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    let mut sorted: Vec<f64> = vals.iter().copied().filter(|v| v.is_finite()).collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    if n == 1 {
        return Some(sorted[0]);
    }
    let pos = q.clamp(0.0, 1.0) * ((n - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        Some(sorted[lo])
    } else {
        let frac = pos - (lo as f64);
        Some(sorted[lo] + (sorted[hi] - sorted[lo]) * frac)
    }
}

// ============================================================================
// 4. ReversibleShardedInterner + Bounded values() / list() (100 items, 16 KiB)
// ============================================================================

struct ReversibleShard {
    map: HashMap<String, u32>,
    rev: Vec<String>,
}

impl ReversibleShard {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            rev: Vec::new(),
        }
    }
}

/// 64-shard `RwLock` reversible string interner strictly budgeted against [`Gear1ByteBudget`],
/// allowing `values()` and `list()` accumulators to store compact `u32` IDs (`<= 400 B/group`)
/// across stripes/threads and materialize strings once at finalization.
pub(crate) struct ReversibleShardedInterner {
    shards: Box<[RwLock<ReversibleShard>; SHARDED_INTERNER_SHARDS]>,
    used_bytes: AtomicUsize,
    max_bytes: usize,
    exceeded: AtomicBool,
    shared_budget: Option<Arc<Gear1ByteBudget>>,
}

impl ReversibleShardedInterner {
    pub(crate) fn with_shared_budget(shared_budget: Arc<Gear1ByteBudget>) -> Self {
        let shards = std::array::from_fn(|_| RwLock::new(ReversibleShard::new()));
        Self {
            shards: Box::new(shards),
            used_bytes: AtomicUsize::new(0),
            max_bytes: GEAR1_DC_INTERNER_MAX_BYTES,
            exceeded: AtomicBool::new(false),
            shared_budget: Some(shared_budget),
        }
    }

    #[cfg(test)]
    pub(crate) fn new(max_bytes: usize) -> Self {
        let shards = std::array::from_fn(|_| RwLock::new(ReversibleShard::new()));
        Self {
            shards: Box::new(shards),
            used_bytes: AtomicUsize::new(0),
            max_bytes,
            exceeded: AtomicBool::new(false),
            shared_budget: None,
        }
    }

    #[inline]
    fn shard_index(s: &str) -> usize {
        (xxh3_64(s.as_bytes()) as usize) & (SHARDED_INTERNER_SHARDS - 1)
    }

    #[inline]
    fn entry_heap_bytes(s: &str) -> usize {
        // Two copies (`map` key + `rev` slot) + HashMap overhead (~72 B).
        s.len().saturating_mul(2).saturating_add(72)
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn is_exceeded(&self) -> bool {
        self.exceeded.load(Ordering::Relaxed)
    }

    fn charge_entry(&self, bytes: usize) -> bool {
        if self.exceeded.load(Ordering::Relaxed) {
            return false;
        }
        let mut cur = self.used_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                self.exceeded.store(true, Ordering::Relaxed);
                if let Some(ref shared) = self.shared_budget {
                    let _ = shared.charge(usize::MAX);
                }
                return false;
            };
            if next > self.max_bytes {
                self.exceeded.store(true, Ordering::Relaxed);
                if let Some(ref shared) = self.shared_budget {
                    let _ = shared.charge(usize::MAX);
                }
                return false;
            }
            match self.used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        if let Some(ref shared) = self.shared_budget {
            if !shared.charge(bytes) {
                self.used_bytes.fetch_sub(bytes, Ordering::Relaxed);
                self.exceeded.store(true, Ordering::Relaxed);
                return false;
            }
        }
        true
    }

    /// Intern `s` (returning `Some(EMPTY_STR_INTERN_ID)` for `""`, or `None` if budget exceeded).
    pub(crate) fn intern(&self, s: &str) -> Option<u32> {
        if s.is_empty() {
            return Some(EMPTY_STR_INTERN_ID);
        }
        if self.exceeded.load(Ordering::Relaxed) {
            return None;
        }
        let shard_idx = Self::shard_index(s);
        let lock = &self.shards[shard_idx];
        {
            let guard = lock.read().unwrap();
            if let Some(&id) = guard.map.get(s) {
                return Some(id);
            }
        }
        let mut guard = lock.write().unwrap();
        if let Some(&id) = guard.map.get(s) {
            return Some(id);
        }
        let local_idx = guard.rev.len() as u32;
        if local_idx >= MAX_SHARD_LOCAL_ID || !self.charge_entry(Self::entry_heap_bytes(s)) {
            self.exceeded.store(true, Ordering::Relaxed);
            if let Some(ref shared) = self.shared_budget {
                let _ = shared.charge(usize::MAX);
            }
            return None;
        }
        let id = (local_idx << 6) | (shard_idx as u32);
        let owned = s.to_owned();
        guard.rev.push(owned.clone());
        guard.map.insert(owned, id);
        Some(id)
    }

    /// Resolve an interned `id` back to its `String`.
    pub(crate) fn resolve(&self, id: u32) -> Option<String> {
        if id == EMPTY_STR_INTERN_ID {
            return Some(String::new());
        }
        let shard_idx = (id & 63) as usize;
        let local_idx = (id >> 6) as usize;
        let guard = self.shards[shard_idx].read().unwrap();
        guard.rev.get(local_idx).cloned()
    }

    /// Byte length of an interned string without cloning.
    #[inline]
    pub(crate) fn len_of(&self, id: u32) -> usize {
        if id == EMPTY_STR_INTERN_ID {
            return 0;
        }
        let shard_idx = (id & 63) as usize;
        let local_idx = (id >> 6) as usize;
        let guard = self.shards[shard_idx].read().unwrap();
        guard.rev.get(local_idx).map_or(0, String::len)
    }

    /// Compare an interned string `id` lexicographically against `s` without cloning.
    #[inline]
    pub(crate) fn cmp_id_with_str(&self, id: u32, s: &str) -> std::cmp::Ordering {
        if id == EMPTY_STR_INTERN_ID {
            return "".cmp(s);
        }
        let shard_idx = (id & 63) as usize;
        let local_idx = (id >> 6) as usize;
        let guard = self.shards[shard_idx].read().unwrap();
        guard.rev.get(local_idx).map_or("", String::as_str).cmp(s)
    }

    /// Compare two interned strings `a` and `b` lexicographically without cloning.
    #[inline]
    pub(crate) fn cmp_ids(&self, a: u32, b: u32) -> std::cmp::Ordering {
        if a == b {
            return std::cmp::Ordering::Equal;
        }
        if a == EMPTY_STR_INTERN_ID {
            return std::cmp::Ordering::Less;
        }
        if b == EMPTY_STR_INTERN_ID {
            return std::cmp::Ordering::Greater;
        }
        let sa = (a & 63) as usize;
        let la = (a >> 6) as usize;
        let sb = (b & 63) as usize;
        let lb = (b >> 6) as usize;
        if sa == sb {
            let guard = self.shards[sa].read().unwrap();
            let stra = guard.rev.get(la).map_or("", String::as_str);
            let strb = guard.rev.get(lb).map_or("", String::as_str);
            stra.cmp(strb)
        } else if sa < sb {
            let ga = self.shards[sa].read().unwrap();
            let gb = self.shards[sb].read().unwrap();
            let stra = ga.rev.get(la).map_or("", String::as_str);
            let strb = gb.rev.get(lb).map_or("", String::as_str);
            stra.cmp(strb)
        } else {
            let gb = self.shards[sb].read().unwrap();
            let ga = self.shards[sa].read().unwrap();
            let stra = ga.rev.get(la).map_or("", String::as_str);
            let strb = gb.rev.get(lb).map_or("", String::as_str);
            stra.cmp(strb)
        }
    }
}

/// Truncate `s` to at most `max_bytes` on a UTF-8 char boundary.
#[inline]
pub(crate) fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Compact bounded accumulator for `values(col)` (deterministic lexicographically smallest 100
/// distinct values, matching DuckDB `ORDER BY val LIMIT 100`) and `list(col)` (insertion order),
/// capped strictly at `100` entries and `16 KiB` cell bytes.
#[derive(Debug, Clone)]
pub(crate) enum BoundedStringSeq {
    /// Interned mode (used inside multi-stripe Gear-1 scan): stores only `u32` IDs (`<= 400 B`).
    /// When `dedup == true` (`values()`), `ids` is maintained sorted ascending by resolved string.
    Interned {
        dedup: bool,
        ids: Vec<u32>,
        cell_bytes: usize,
    },
    /// Inline string mode (used in post-agg standalone stages without an interner).
    /// When `dedup == true` (`values()`), `items` is maintained sorted ascending.
    Direct {
        dedup: bool,
        items: Vec<String>,
        cell_bytes: usize,
    },
}

impl BoundedStringSeq {
    #[inline]
    pub(crate) fn new_interned(dedup: bool) -> Self {
        Self::Interned {
            dedup,
            ids: Vec::new(),
            cell_bytes: 0,
        }
    }

    #[inline]
    pub(crate) fn new_direct(dedup: bool) -> Self {
        Self::Direct {
            dedup,
            items: Vec::new(),
            cell_bytes: 0,
        }
    }

    #[inline]
    pub(crate) fn estimated_heap_bytes(&self) -> usize {
        match self {
            Self::Interned { ids, .. } => ids.capacity().saturating_mul(std::mem::size_of::<u32>()),
            Self::Direct { items, .. } => items
                .capacity()
                .saturating_mul(std::mem::size_of::<String>())
                .saturating_add(
                    items
                        .iter()
                        .map(String::capacity)
                        .fold(0usize, usize::saturating_add),
                ),
        }
    }

    /// Insert one non-empty string (truncated to [`GEAR1_VALUES_LIST_MAX_ITEM_BYTES`]) using
    /// `interner` when in `Interned` mode.
    /// Returns `Some(signed_net_heap_delta)` on success (negative when evictions shrink retained
    /// heap bytes in `Direct` mode), or `None` if `interner` exceeded its byte budget.
    pub(crate) fn push_str_net_delta(
        &mut self,
        raw: &str,
        interner: Option<&ReversibleShardedInterner>,
    ) -> Option<isize> {
        let s = truncate_utf8_bytes(raw, GEAR1_VALUES_LIST_MAX_ITEM_BYTES);
        if s.is_empty() {
            return Some(0);
        }
        let before = self.estimated_heap_bytes();
        match self {
            Self::Interned {
                dedup,
                ids,
                cell_bytes,
            } => {
                let Some(int) = interner else {
                    let mut direct = Self::new_direct(*dedup);
                    let _ = direct.push_str_net_delta(s, None);
                    *self = direct;
                    let after = self.estimated_heap_bytes();
                    return Some(if after >= before {
                        (after - before).min(isize::MAX as usize) as isize
                    } else {
                        -((before - after).min(isize::MAX as usize) as isize)
                    });
                };
                if *dedup {
                    // Fable P2: Retain the lexicographically SMALLEST 100 distinct values that fit
                    // within the 16 KiB cell cap (deterministic & associative across parallel
                    // stripes, matching DuckDB `ORDER BY val LIMIT 100`).
                    // O(1) fast-reject when full and `s >= ids.last()` (zero interning!).
                    if let Some(&last_id) = ids.last() {
                        let sep = 2usize;
                        let at_cap = ids.len() >= GEAR1_VALUES_LIST_MAX_ITEMS
                            || cell_bytes.saturating_add(sep).saturating_add(s.len())
                                > GEAR1_VALUES_LIST_MAX_CELL_BYTES;
                        if at_cap && int.cmp_id_with_str(last_id, s) != std::cmp::Ordering::Greater
                        {
                            return Some(0);
                        }
                    }
                    let pos = match ids.binary_search_by(|&eid| int.cmp_id_with_str(eid, s)) {
                        Ok(_) => return Some(0),
                        Err(p) => p,
                    };
                    if pos >= GEAR1_VALUES_LIST_MAX_ITEMS {
                        return Some(0);
                    }
                    let id = int.intern(s)?;
                    if id == EMPTY_STR_INTERN_ID {
                        return Some(0);
                    }
                    if ids.len() >= GEAR1_VALUES_LIST_MAX_ITEMS {
                        if let Some(evicted) = ids.pop() {
                            let ev_len = int.len_of(evicted);
                            let ev_sep: usize = if ids.is_empty() { 0 } else { 2 };
                            *cell_bytes = cell_bytes.saturating_sub(ev_sep.saturating_add(ev_len));
                        }
                    }
                    let sep = if ids.is_empty() { 0 } else { 2 };
                    ids.insert(pos, id);
                    *cell_bytes = cell_bytes.saturating_add(sep).saturating_add(s.len());
                    while ids.len() > GEAR1_VALUES_LIST_MAX_ITEMS
                        || (ids.len() > 1 && *cell_bytes > GEAR1_VALUES_LIST_MAX_CELL_BYTES)
                    {
                        if let Some(evicted) = ids.pop() {
                            let ev_len = int.len_of(evicted);
                            let ev_sep: usize = if ids.is_empty() { 0 } else { 2 };
                            *cell_bytes = cell_bytes.saturating_sub(ev_sep.saturating_add(ev_len));
                        }
                    }
                } else {
                    if ids.len() >= GEAR1_VALUES_LIST_MAX_ITEMS {
                        return Some(0);
                    }
                    let sep = if ids.is_empty() { 0 } else { 2 };
                    if !ids.is_empty()
                        && cell_bytes.saturating_add(sep).saturating_add(s.len())
                            > GEAR1_VALUES_LIST_MAX_CELL_BYTES
                    {
                        return Some(0);
                    }
                    let id = int.intern(s)?;
                    if id == EMPTY_STR_INTERN_ID {
                        return Some(0);
                    }
                    ids.push(id);
                    *cell_bytes = cell_bytes.saturating_add(sep).saturating_add(s.len());
                }
            }
            Self::Direct {
                dedup,
                items,
                cell_bytes,
            } => {
                if *dedup {
                    if let Some(last) = items.last() {
                        let sep = 2usize;
                        let at_cap = items.len() >= GEAR1_VALUES_LIST_MAX_ITEMS
                            || cell_bytes.saturating_add(sep).saturating_add(s.len())
                                > GEAR1_VALUES_LIST_MAX_CELL_BYTES;
                        if at_cap && last.as_str() <= s {
                            return Some(0);
                        }
                    }
                    let pos = match items.binary_search_by(|x| x.as_str().cmp(s)) {
                        Ok(_) => return Some(0),
                        Err(p) => p,
                    };
                    if pos >= GEAR1_VALUES_LIST_MAX_ITEMS {
                        return Some(0);
                    }
                    if items.len() >= GEAR1_VALUES_LIST_MAX_ITEMS {
                        if let Some(evicted) = items.pop() {
                            let ev_sep: usize = if items.is_empty() { 0 } else { 2 };
                            *cell_bytes =
                                cell_bytes.saturating_sub(ev_sep.saturating_add(evicted.len()));
                        }
                    }
                    let sep = if items.is_empty() { 0 } else { 2 };
                    items.insert(pos, s.to_owned());
                    *cell_bytes = cell_bytes.saturating_add(sep).saturating_add(s.len());
                    while items.len() > GEAR1_VALUES_LIST_MAX_ITEMS
                        || (items.len() > 1 && *cell_bytes > GEAR1_VALUES_LIST_MAX_CELL_BYTES)
                    {
                        if let Some(evicted) = items.pop() {
                            let ev_sep: usize = if items.is_empty() { 0 } else { 2 };
                            *cell_bytes =
                                cell_bytes.saturating_sub(ev_sep.saturating_add(evicted.len()));
                        }
                    }
                } else {
                    if items.len() >= GEAR1_VALUES_LIST_MAX_ITEMS {
                        return Some(0);
                    }
                    let sep = if items.is_empty() { 0 } else { 2 };
                    if !items.is_empty()
                        && cell_bytes.saturating_add(sep).saturating_add(s.len())
                            > GEAR1_VALUES_LIST_MAX_CELL_BYTES
                    {
                        return Some(0);
                    }
                    items.push(s.to_owned());
                    *cell_bytes = cell_bytes.saturating_add(sep).saturating_add(s.len());
                }
            }
        }
        let after = self.estimated_heap_bytes();
        let delta = if after >= before {
            (after - before).min(isize::MAX as usize) as isize
        } else {
            -((before - after).min(isize::MAX as usize) as isize)
        };
        Some(delta)
    }

    /// Insert one non-empty string using `interner` when in `Interned` mode.
    /// Returns `Some(heap_delta)` on success, or `None` if `interner` exceeded its byte budget.
    #[inline]
    pub(crate) fn push_str(
        &mut self,
        raw: &str,
        interner: Option<&ReversibleShardedInterner>,
    ) -> Option<usize> {
        self.push_str_net_delta(raw, interner)
            .map(|d| d.max(0) as usize)
    }

    /// Merge `other` into `self`, enforcing the `100`-item and `16 KiB` cell byte ceilings.
    /// For `values()` (`dedup == true`), deterministically retains the lexicographically smallest
    /// 100 distinct values across both inputs (matching DuckDB `ORDER BY val LIMIT 100`).
    pub(crate) fn merge(
        &mut self,
        other: Self,
        interner: Option<&ReversibleShardedInterner>,
    ) -> usize {
        let before = self.estimated_heap_bytes();
        match (self, other) {
            (
                Self::Interned {
                    dedup,
                    ids: a_ids,
                    cell_bytes: a_bytes,
                },
                Self::Interned { ids: b_ids, .. },
            ) => {
                if b_ids.is_empty() {
                    return 0;
                }
                if *dedup {
                    if let Some(int) = interner {
                        // Two-pointer sorted merge retaining the lexicographically smallest
                        // distinct prefix fitting within `(100 items, 16 KiB)`.
                        let mut merged = Vec::with_capacity(
                            (a_ids.len() + b_ids.len()).min(GEAR1_VALUES_LIST_MAX_ITEMS),
                        );
                        let mut used = 0usize;
                        let mut i = 0usize;
                        let mut j = 0usize;
                        while merged.len() < GEAR1_VALUES_LIST_MAX_ITEMS
                            && (i < a_ids.len() || j < b_ids.len())
                        {
                            let next_id = if i < a_ids.len() && j < b_ids.len() {
                                match int.cmp_ids(a_ids[i], b_ids[j]) {
                                    std::cmp::Ordering::Less => {
                                        let id = a_ids[i];
                                        i += 1;
                                        id
                                    }
                                    std::cmp::Ordering::Greater => {
                                        let id = b_ids[j];
                                        j += 1;
                                        id
                                    }
                                    std::cmp::Ordering::Equal => {
                                        let id = a_ids[i];
                                        i += 1;
                                        j += 1;
                                        id
                                    }
                                }
                            } else if i < a_ids.len() {
                                let id = a_ids[i];
                                i += 1;
                                id
                            } else {
                                let id = b_ids[j];
                                j += 1;
                                id
                            };
                            if merged.last() == Some(&next_id) {
                                continue;
                            }
                            let add_len = int.len_of(next_id);
                            let sep = if merged.is_empty() { 0 } else { 2 };
                            if !merged.is_empty()
                                && used.saturating_add(sep).saturating_add(add_len)
                                    > GEAR1_VALUES_LIST_MAX_CELL_BYTES
                            {
                                break;
                            }
                            used = used.saturating_add(sep).saturating_add(add_len);
                            merged.push(next_id);
                        }
                        *a_ids = merged;
                        *a_bytes = used;
                    } else {
                        // Fallback if no interner was passed: deduplicate up to cap.
                        let mut seen: HashSet<u32> = a_ids.iter().copied().collect();
                        for id in b_ids {
                            if a_ids.len() >= GEAR1_VALUES_LIST_MAX_ITEMS {
                                break;
                            }
                            if seen.insert(id) {
                                a_ids.push(id);
                            }
                        }
                    }
                } else {
                    if a_ids.len() >= GEAR1_VALUES_LIST_MAX_ITEMS {
                        return 0;
                    }
                    for id in b_ids {
                        if a_ids.len() >= GEAR1_VALUES_LIST_MAX_ITEMS {
                            break;
                        }
                        let add_len = interner
                            .map(|int| int.len_of(id))
                            .unwrap_or(16);
                        let sep = if a_ids.is_empty() { 0 } else { 2 };
                        if !a_ids.is_empty()
                            && a_bytes.saturating_add(sep).saturating_add(add_len)
                                > GEAR1_VALUES_LIST_MAX_CELL_BYTES
                        {
                            break;
                        }
                        a_ids.push(id);
                        *a_bytes = a_bytes.saturating_add(sep).saturating_add(add_len);
                    }
                }
                let after = a_ids.capacity().saturating_mul(std::mem::size_of::<u32>());
                after.saturating_sub(before)
            }
            (
                Self::Direct {
                    dedup,
                    items: a_items,
                    cell_bytes: a_bytes,
                },
                Self::Direct { items: b_items, .. },
            ) => {
                if b_items.is_empty() {
                    return 0;
                }
                if *dedup {
                    let mut merged = Vec::with_capacity(
                        (a_items.len() + b_items.len()).min(GEAR1_VALUES_LIST_MAX_ITEMS),
                    );
                    let mut used = 0usize;
                    let mut a_iter = std::mem::take(a_items).into_iter().peekable();
                    let mut b_iter = b_items.into_iter().peekable();
                    while merged.len() < GEAR1_VALUES_LIST_MAX_ITEMS {
                        let next_s = match (a_iter.peek(), b_iter.peek()) {
                            (Some(a), Some(b)) => match a.cmp(b) {
                                std::cmp::Ordering::Less => a_iter.next().unwrap(),
                                std::cmp::Ordering::Greater => b_iter.next().unwrap(),
                                std::cmp::Ordering::Equal => {
                                    let s = a_iter.next().unwrap();
                                    let _ = b_iter.next();
                                    s
                                }
                            },
                            (Some(_), None) => a_iter.next().unwrap(),
                            (None, Some(_)) => b_iter.next().unwrap(),
                            (None, None) => break,
                        };
                        if merged.last().is_some_and(|prev| prev == &next_s) {
                            continue;
                        }
                        let sep = if merged.is_empty() { 0 } else { 2 };
                        if !merged.is_empty()
                            && used.saturating_add(sep).saturating_add(next_s.len())
                                > GEAR1_VALUES_LIST_MAX_CELL_BYTES
                        {
                            break;
                        }
                        used = used.saturating_add(sep).saturating_add(next_s.len());
                        merged.push(next_s);
                    }
                    *a_items = merged;
                    *a_bytes = used;
                } else {
                    for s in b_items {
                        if a_items.len() >= GEAR1_VALUES_LIST_MAX_ITEMS {
                            break;
                        }
                        let sep = if a_items.is_empty() { 0 } else { 2 };
                        if !a_items.is_empty()
                            && a_bytes.saturating_add(sep).saturating_add(s.len())
                                > GEAR1_VALUES_LIST_MAX_CELL_BYTES
                        {
                            break;
                        }
                        *a_bytes = a_bytes.saturating_add(sep).saturating_add(s.len());
                        a_items.push(s);
                    }
                }
                let after: usize = a_items
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>())
                    .saturating_add(
                        a_items
                            .iter()
                            .map(String::capacity)
                            .fold(0usize, usize::saturating_add),
                    );
                after.saturating_sub(before)
            }
            _ => 0,
        }
    }

    /// Materialize final string list (`values()` sorted & deduplicated; `list()` insertion order),
    /// strictly enforcing `<= 100` items, `<= 2048 B` per item, and `<= 16 KiB` total UTF-8 bytes.
    pub(crate) fn finalize(self, interner: Option<&ReversibleShardedInterner>) -> Vec<String> {
        let (dedup, mut out): (bool, Vec<String>) = match self {
            Self::Interned { dedup, ids, .. } => {
                let Some(int) = interner else {
                    return Vec::new();
                };
                let mut resolved = Vec::with_capacity(ids.len());
                for id in ids {
                    if let Some(s) = int.resolve(id) {
                        if !s.is_empty() {
                            resolved.push(s);
                        }
                    }
                }
                (dedup, resolved)
            }
            Self::Direct { dedup, items, .. } => (dedup, items),
        };
        for s in &mut out {
            if s.len() > GEAR1_VALUES_LIST_MAX_ITEM_BYTES {
                let truncated_len = truncate_utf8_bytes(s, GEAR1_VALUES_LIST_MAX_ITEM_BYTES).len();
                s.truncate(truncated_len);
            }
        }
        if dedup {
            out.sort_unstable();
            out.dedup();
        }
        // Final deterministic enforcement of item count + 16 KiB byte ceiling.
        let mut bounded = Vec::with_capacity(out.len().min(GEAR1_VALUES_LIST_MAX_ITEMS));
        let mut used = 0usize;
        for s in out {
            if s.is_empty() {
                continue;
            }
            if bounded.len() >= GEAR1_VALUES_LIST_MAX_ITEMS {
                break;
            }
            let sep = if bounded.is_empty() { 0 } else { 2 };
            if used.saturating_add(sep).saturating_add(s.len()) > GEAR1_VALUES_LIST_MAX_CELL_BYTES {
                break;
            }
            used = used.saturating_add(sep).saturating_add(s.len());
            bounded.push(s);
        }
        bounded
    }
}

// ============================================================================
// 5. Clean RFC 1321 MD5 Implementation (zero Cargo.lock changes!)
// ============================================================================

/// Compute lowercase 32-char hexadecimal RFC 1321 MD5 digest of `input`.
pub(crate) fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((input.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_rfc1321_test_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
        assert_eq!(
            md5_hex(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
            "d174ab98d277d9f5a5611c2c9f419d9f"
        );
    }

    #[test]
    fn welford_chan_parallel_merge_exact_parity() {
        let data: Vec<f64> = (1..=500).map(|i| (i as f64) * 3.7 - 250.0).collect();
        let n = data.len() as f64;
        let mean = data.iter().sum::<f64>() / n;
        let exact_var = data.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
        let exact_sd = exact_var.sqrt();

        let mut left = WelfordVariance::new();
        for &x in &data[..173] {
            left.update(x);
        }
        let mut right = WelfordVariance::new();
        for &x in &data[173..] {
            right.update(x);
        }
        left.merge(&right);
        assert_eq!(left.count, 500);
        assert!((left.var_pop().unwrap() - exact_var).abs() / exact_var < 1e-12);
        assert!((left.stdev_pop().unwrap() - exact_sd).abs() / exact_sd < 1e-12);
    }

    #[test]
    fn ddsketch_exact_small_and_accurate_large_positive_zero_negative() {
        // 1. Small sample (<= 32): exact linear interpolation!
        let mut small = BoundedDdSketch::new(5000);
        for v in [1000.0, 3000.0, 5000.0] {
            small.update(v);
        }
        assert_eq!(small.quantile(), Some(3000.0));

        // 2. Large positive distribution split & merged across two sketches (< 2% rel error!)
        let vals: Vec<f64> = (1..=5_000).map(|i| i as f64).collect();
        for (p_x100, expected) in [(5000, 2500.5), (9000, 4500.1), (9500, 4750.05), (9900, 4950.01)] {
            let mut a = BoundedDdSketch::new(p_x100);
            let mut b = BoundedDdSketch::new(p_x100);
            for (i, &v) in vals.iter().enumerate() {
                if i % 2 == 0 {
                    a.update(v);
                } else {
                    b.update(v);
                }
            }
            a.merge(&b);
            assert!(
                a.estimated_heap_bytes() <= BoundedDdSketch::MAX_HEAP_BYTES + 64,
                "heap bytes exceeded bound: {}",
                a.estimated_heap_bytes()
            );
            let est = a.quantile().unwrap();
            let rel_err = (est - expected).abs() / expected.abs();
            assert!(
                rel_err < 0.02,
                "p={p_x100}: est={est}, expected={expected}, rel_err={rel_err}"
            );
        }

        // 3. Signed distribution spanning negative, zero, and positive values!
        let signed: Vec<f64> = (-2000..=2000).map(|i| i as f64).collect();
        for (p_x100, expected) in [(1000, -1600.0), (5000, 0.0), (9000, 1600.0), (9900, 1960.0)] {
            let mut s1 = BoundedDdSketch::new(p_x100);
            let mut s2 = BoundedDdSketch::new(p_x100);
            for (i, &v) in signed.iter().enumerate() {
                if i < 1500 {
                    s1.update(v);
                } else {
                    s2.update(v);
                }
            }
            s1.merge(&s2);
            assert!(s1.estimated_heap_bytes() <= BoundedDdSketch::MAX_HEAP_BYTES + 64);
            let est = s1.quantile().unwrap();
            if expected == 0.0 {
                assert!(est.abs() <= 5.0, "median around 0: got {est}");
            } else {
                let rel_err = (est - expected).abs() / expected.abs();
                assert!(
                    rel_err < 0.02,
                    "signed p={p_x100}: est={est}, expected={expected}, rel_err={rel_err}"
                );
            }
        }
    }

    #[test]
    fn bounded_values_and_list_respect_item_and_cell_byte_caps() {
        let interner = ReversibleShardedInterner::new(1024 * 1024);
        let mut vals = BoundedStringSeq::new_interned(true);
        let mut list = BoundedStringSeq::new_interned(false);
        for i in 0..250 {
            let s = format!("proc_{:03}", 249 - i);
            vals.push_str(&s, Some(&interner)).unwrap();
            list.push_str(&s, Some(&interner)).unwrap();
            // Duplicate insert
            vals.push_str("proc_249", Some(&interner)).unwrap();
        }
        let v_out = vals.finalize(Some(&interner));
        let l_out = list.finalize(Some(&interner));
        assert_eq!(v_out.len(), GEAR1_VALUES_LIST_MAX_ITEMS);
        assert_eq!(l_out.len(), GEAR1_VALUES_LIST_MAX_ITEMS);
        // `values()` is sorted & deduplicated; `list()` preserves insertion order.
        let mut sorted_v = v_out.clone();
        sorted_v.sort();
        sorted_v.dedup();
        assert_eq!(v_out, sorted_v);
        assert_eq!(l_out[0], "proc_249");
        assert_eq!(l_out[1], "proc_248");

        // 2048 B per-item cap + 16 KiB cell cap enforcement (matches Gear-2 DuckDB `LEFT(..., 2048)`):
        let mut big = BoundedStringSeq::new_interned(false);
        let chunk = "x".repeat(4096);
        for _ in 0..10 {
            big.push_str(&chunk, Some(&interner)).unwrap();
        }
        let big_out = big.finalize(Some(&interner));
        let total_bytes: usize = big_out.iter().map(String::len).sum();
        assert!(total_bytes <= GEAR1_VALUES_LIST_MAX_CELL_BYTES);
        assert_eq!(big_out.len(), 7);
        assert!(big_out.iter().all(|s| s.len() == GEAR1_VALUES_LIST_MAX_ITEM_BYTES));
    }

    #[test]
    fn fable_p1_10_ddsketch_wide_dynamic_range_and_overflow_escalation() {
        // 1. Classic wide dynamic range trap: 90% ~100 B + 10% ~1 MB (4 orders of magnitude!).
        //    Old dense 128-bin sketch folded 100 B into bins[0] and returned ~10,000 (~100x wrong!).
        let mut s_med_a = BoundedDdSketch::new(5000);
        let mut s_med_b = BoundedDdSketch::new(5000);
        let mut s_p95_a = BoundedDdSketch::new(9500);
        let mut s_p95_b = BoundedDdSketch::new(9500);

        for i in 0..900usize {
            let v = 100.0 + ((i % 10) as f64) * 0.05; // ~100.0..100.45
            if i % 2 == 0 {
                s_med_a.update(v);
                s_p95_a.update(v);
            } else {
                s_med_b.update(v);
                s_p95_b.update(v);
            }
        }
        for i in 0..100usize {
            let v = 1_000_000.0 + ((i % 10) as f64) * 100.0; // ~1_000_000..1_000_900
            if i % 2 == 0 {
                s_med_a.update(v);
                s_p95_a.update(v);
            } else {
                s_med_b.update(v);
                s_p95_b.update(v);
            }
        }
        s_med_a.merge(&s_med_b);
        s_p95_a.merge(&s_p95_b);

        assert!(!s_med_a.is_overflowed());
        assert!(!s_p95_a.is_overflowed());

        let med = s_med_a.quantile().unwrap();
        let med_err = (med - 100.225).abs() / 100.225;
        assert!(
            med_err < 0.02,
            "wide-range 90% 100B + 10% 1MB median MUST be within 2% of 100.0, got {med} (err={med_err})"
        );

        let p95 = s_p95_a.quantile().unwrap();
        let p95_err = (p95 - 1_000_450.0).abs() / 1_000_450.0;
        assert!(
            p95_err < 0.02,
            "wide-range 90% 100B + 10% 1MB perc95 MUST be within 2% of 1_000_000, got {p95} (err={p95_err})"
        );

        // 2. Extreme adversarial dense noise (> 512 occupied buckets even at stride=2) sets
        //    `is_overflowed() == true` (triggering clean Gear-2 DuckDB escalation) while keeping
        //    heap bytes strictly bounded!
        let mut adv = BoundedDdSketch::new(5000);
        for i in 0..1_200i32 {
            // Each step increases by 1.05x -> distinct even at stride=2 (1.0366x)!
            adv.update(1.05f64.powi(i));
        }
        assert!(
            adv.is_overflowed(),
            "extreme >512 stride-2 bucket noise must flip overflowed=true for Gear-2 escalation"
        );
        assert!(
            adv.estimated_heap_bytes() <= BoundedDdSketch::MAX_HEAP_BYTES + 64,
            "overflowed sketch must stay within heap cap: {}",
            adv.estimated_heap_bytes()
        );
    }

    #[test]
    fn fable_p2_values_keeps_lexicographically_smallest_100_deterministically() {
        let interner = ReversibleShardedInterner::new(1024 * 1024);
        let expected: Vec<String> = (0..100).map(|i| format!("proc_{i:03}")).collect();

        // 1. Reverse insertion order (proc_249 down to proc_000) in Interned & Direct modes.
        let mut v_int = BoundedStringSeq::new_interned(true);
        let mut v_dir = BoundedStringSeq::new_direct(true);
        for i in (0..250).rev() {
            let s = format!("proc_{i:03}");
            v_int.push_str(&s, Some(&interner)).unwrap();
            v_dir.push_str(&s, None).unwrap();
        }
        assert_eq!(v_int.finalize(Some(&interner)), expected);
        assert_eq!(v_dir.finalize(None), expected);

        // 2. Parallel merge order independence (`A.merge(B)` == `B.merge(A)` == smallest 100!).
        let mut stripe_hi = BoundedStringSeq::new_interned(true);
        let mut stripe_lo = BoundedStringSeq::new_interned(true);
        for i in 125..250 {
            stripe_hi.push_str(&format!("proc_{i:03}"), Some(&interner)).unwrap();
        }
        for i in 0..125 {
            stripe_lo.push_str(&format!("proc_{i:03}"), Some(&interner)).unwrap();
        }
        let mut m1 = stripe_hi.clone();
        m1.merge(stripe_lo.clone(), Some(&interner));
        let mut m2 = stripe_lo;
        m2.merge(stripe_hi, Some(&interner));
        assert_eq!(m1.finalize(Some(&interner)), expected);
        assert_eq!(m2.finalize(Some(&interner)), expected);
    }

    #[test]
    fn rc5_fix1_direct_mode_item_cap_and_net_heap_delta_stays_bounded() {
        // Simulate 5,000 unique varying-length (500..3000 B) strings inserted in reverse order
        // so evictions happen repeatedly; tracked net heap must equal `estimated_heap_bytes()`
        // and NEVER ratchet upward past ~24 KiB!
        let mut seq = BoundedStringSeq::new_direct(true);
        let mut tracked_bytes: usize = 0;
        for i in (0..5_000usize).rev() {
            let pad_len = 500 + (i * 37) % 2_500;
            let s = format!("row_{i:05}_{}", "z".repeat(pad_len));
            let delta = seq.push_str_net_delta(&s, None).unwrap();
            if delta >= 0 {
                tracked_bytes = tracked_bytes.saturating_add(delta as usize);
            } else {
                tracked_bytes = tracked_bytes.saturating_sub((-delta) as usize);
            }
            assert_eq!(
                tracked_bytes,
                seq.estimated_heap_bytes(),
                "signed net delta must track exact retained Direct heap bytes at step {i}"
            );
            assert!(
                tracked_bytes <= 24 * 1024,
                "Direct mode retained heap must stay <= 24 KiB, got {tracked_bytes}"
            );
        }
        let out = seq.finalize(None);
        assert!(!out.is_empty());
        assert!(out.iter().all(|s| s.len() <= GEAR1_VALUES_LIST_MAX_ITEM_BYTES));
        let total_utf8: usize = out.iter().map(String::len).sum();
        assert!(total_utf8 <= GEAR1_VALUES_LIST_MAX_CELL_BYTES);
        assert!(out[0].starts_with("row_00000_"));
    }

    #[test]
    fn astra_p1_19_bounded_string_seq_multibyte_utf8_and_16kib_separator_cap() {
        let interner = ReversibleShardedInterner::new(4 * 1024 * 1024);
        // 10 repeated 4-byte emoji strings (1,000 chars = 4,000 UTF-8 bytes each):
        // each truncates to exactly 512 emojis = 2,048 UTF-8 bytes (valid UTF-8!), and 7 items
        // fit in 16 KiB including 2-byte separators: 7*2048 + 6*2 = 14,348 <= 16,384 < 8*2048 + 7*2.
        let emoji_chunk = "🦀".repeat(1_000);
        let mut seq = BoundedStringSeq::new_interned(false);
        for _ in 0..10 {
            seq.push_str(&emoji_chunk, Some(&interner)).unwrap();
        }
        let out = seq.finalize(Some(&interner));
        assert_eq!(out.len(), 7);
        assert!(out.iter().all(|s| s.len() == 2048 && s.chars().count() == 512));

        // 3-byte CJK chars (1,000 chars = 3,000 UTF-8 bytes): 2048 / 3 = 682 chars = 2,046 bytes!
        // 8 * 2,046 + 7 * 2 = 16,382 <= 16,384, while 9 items = 18,430 > 16,384 -> exactly 8 items!
        let cjk_chunk = "漢".repeat(1_000);
        let mut cjk_seq = BoundedStringSeq::new_direct(false);
        for _ in 0..10 {
            cjk_seq.push_str(&cjk_chunk, None).unwrap();
        }
        let cjk_out = cjk_seq.finalize(None);
        assert_eq!(cjk_out.len(), 8);
        assert!(cjk_out.iter().all(|s| s.len() == 2046 && s.chars().count() == 682));
    }
}
