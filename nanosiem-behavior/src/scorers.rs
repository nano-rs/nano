// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure-Rust statistical & lightweight ML behavioral scoring primitives.
//!
//! Incorporates every mathematical and adversarial fix from the Fable 5.2 and
//! Gemini Carbon audits:
//! - Day-level Bernoulli occurrence + peer backoff with per-peer day-weight
//!   capping (`min(D_peer, median_g(D))`), `< 14` active-day peer exclusion,
//!   `alpha ∈ [2.0, 4.0]`, and reserved floor mass.
//! - Padding-resistant novelty propensity (`max(-log2 P(BetaBinomial >= x),
//!   -log2 P(GammaPoisson >= x))`) over a rolling 28-active-day window excluding
//!   the first 7 burn-in days, evaluated in log2-space with Lanczos `ln_gamma`
//!   and base-2 `log_sum_exp` (ZERO `f64` underflow, clamped `[0.0, 40.0]`).
//! - 28-day log-quantized volume ring (`q = round(6 * log2(1 + x))` covering
//!   `0..6.2 TiB` in 1 byte/day), MAD + IQR robust scale floor, absolute
//!   effect-size floor, and lagged long-horizon anchor (`>= 14d`) catching
//!   3%/day slow drift.
//! - Beta-Binomial outcome ratio tails (auth failures, 4xx/5xx, WAF blocks,
//!   low-BotScore share).
//! - 5-minute / hourly Seasonal EWMA fast lane (score-before-learn, capped step).
//! - 30-day Privileged Novelty Budget capped at **64** unreviewed triples per
//!   principal (`privileged_budget_saturated` latch on 65th, atomic graduation
//!   ONLY on verified human/server benign close) + Lagged CUSUM + half-speed
//!   maturity for unreviewed non-privileged edges.
//! - Compile-time `64 KiB` character 3-gram Markov perplexity table (0 heap) +
//!   stateless Shannon entropy.
//! - Shadow-flagged (`shadow: true`, NEVER usable in detection rules):
//!   128-state intra-actor kill-chain Markov transition matrix, 16-hash 32 B
//!   behavioral MinHash peer clustering, and 100-tree deterministic Isolation
//!   Forest (`< 1 MiB` RAM).

use std::collections::BTreeSet;
use std::f64::consts::{LOG2_E, PI};

use serde::{Deserialize, Serialize};
use xxhash_rust::xxh3::xxh3_64_with_seed;

use super::{MAX_SURPRISE_BITS, MIN_PEER_ACTIVE_DAYS, MIN_SUBJECT_ACTIVE_DAYS};

/// Rolling active-day window for novelty propensity (`N_s`, `K_s`) and volume rings.
pub const NOVELTY_WINDOW_DAYS: usize = 28;
/// Initial active burn-in days excluded from `N_s` / `K_s` novelty tracking.
pub const NOVELTY_BURN_IN_DAYS: u32 = 7;
/// Minimum active-day lag for long-horizon volume anchor & Lagged CUSUM.
pub const MIN_LAGGED_ANCHOR_DAYS: usize = 14;
/// Exact cap on stored unreviewed privileged triples per principal.
pub const MAX_PRIVILEGED_NOVELTY_TRIPLES: usize = 64;
/// Marker constant documenting shadow-only ML features (never detection-eligible).
pub const SHADOW_FEATURE_ONLY: bool = true;

// Calibrated defaults verified by the 30-day multi-persona + 30-attack replay
// sweep (90.2% Top-20 precision, 30/30 recall, 0/8 benign FPs; PR #11040).
/// Default Bernoulli hierarchical peer-backoff strength `α ∈ [2.0, 4.0]`.
pub const DEFAULT_BERNOULLI_ALPHA: f64 = 3.0;
/// Default novelty propensity peer prior strength `β`.
pub const DEFAULT_NOVELTY_BETA: f64 = 10.0;
/// Default novelty propensity concentration cap `M_max`.
pub const DEFAULT_NOVELTY_M_MAX: f64 = 25.0;
/// Default 5-minute Seasonal EWMA fast-lane z-score threshold.
pub const DEFAULT_EWMA_Z_THRESHOLD: f64 = 4.5;
/// Default MAD/IQR quantized scale floor for [`VolumeRing28`].
pub const DEFAULT_VOLUME_SIGMA_FLOOR: f64 = 2.5;
/// Default surprise floor (bits) for deviation admission.
pub const DEFAULT_SURPRISE_FLOOR_BITS: f64 = 8.0;

// =============================================================================
// Numerically Stable Core Math (Zero NaN / Zero Inf / Zero Underflow)
// =============================================================================

/// Clamp any surprise score strictly into `[0.0, MAX_SURPRISE_BITS]` (40.0 bits),
/// sanitizing `NaN` to `0.0` and `+∞` to `40.0`.
#[inline]
pub fn clamp_bits(bits: f64) -> f64 {
    if bits.is_nan() || bits <= 0.0 {
        0.0
    } else if bits.is_infinite() || bits >= MAX_SURPRISE_BITS {
        MAX_SURPRISE_BITS
    } else {
        bits
    }
}

/// Pure-Rust double-precision Lanczos approximation of `ln(Γ(z))` for `z > 0`.
/// Accurate to ~1e-15 across all positive inputs without external math crates.
pub fn ln_gamma(z: f64) -> f64 {
    if !z.is_finite() || z <= 0.0 {
        return f64::NAN;
    }
    const G: f64 = 7.0;
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if z < 0.5 {
        // Euler reflection formula: Γ(z)Γ(1-z) = π / sin(πz).
        let sin_pi_z = (PI * z).sin().abs().max(f64::MIN_POSITIVE);
        return PI.ln() - sin_pi_z.ln() - ln_gamma(1.0 - z);
    }
    let zm1 = z - 1.0;
    let mut x = COEFFS[0];
    for (i, &c) in COEFFS.iter().enumerate().skip(1) {
        x += c / (zm1 + i as f64);
    }
    let t = zm1 + G + 0.5;
    0.5 * (2.0 * PI).ln() + (zm1 + 0.5) * t.ln() - t + x.ln()
}

/// Base-2 log-sum-exp over finite log2 terms: returns `log2(sum_i 2^{x_i})`
/// without underflow or overflow. Empty/all-nonfinite slices return `-∞`.
pub fn log2_sum_exp(terms: &[f64]) -> f64 {
    let mut max_v = f64::NEG_INFINITY;
    for &t in terms {
        if t.is_finite() && t > max_v {
            max_v = t;
        }
    }
    if !max_v.is_finite() {
        return f64::NEG_INFINITY;
    }
    let mut sum = 0.0_f64;
    for &t in terms {
        if t.is_finite() {
            let d = t - max_v;
            if d > -60.0 {
                sum += d.exp2();
            }
        }
    }
    max_v + sum.log2()
}

/// Running base-2 log-sum-exp accumulator (zero heap allocation).
#[derive(Debug, Clone, Copy)]
struct RunningLog2SumExp {
    max_v: f64,
    scaled_sum: f64,
}

impl RunningLog2SumExp {
    const fn new() -> Self {
        Self {
            max_v: f64::NEG_INFINITY,
            scaled_sum: 0.0,
        }
    }

    #[inline]
    fn push(&mut self, log2_term: f64) {
        if !log2_term.is_finite() {
            return;
        }
        if !self.max_v.is_finite() {
            self.max_v = log2_term;
            self.scaled_sum = 1.0;
        } else if log2_term > self.max_v {
            let shift = self.max_v - log2_term;
            self.scaled_sum = if shift > -60.0 {
                self.scaled_sum * shift.exp2() + 1.0
            } else {
                1.0
            };
            self.max_v = log2_term;
        } else {
            let diff = log2_term - self.max_v;
            if diff > -60.0 {
                self.scaled_sum += diff.exp2();
            }
        }
    }

    #[inline]
    fn finish(self) -> f64 {
        if !self.max_v.is_finite() || self.scaled_sum <= 0.0 {
            f64::NEG_INFINITY
        } else {
            self.max_v + self.scaled_sum.log2()
        }
    }
}

// =============================================================================
// 1. Day-Level Bernoulli Occurrence + Capped Peer Backoff
// =============================================================================

/// Observed history for one peer group member (excluding the target subject).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerObservation {
    /// Total distinct active days for this peer.
    pub active_days: u32,
    /// Distinct active days on which this peer exhibited behavior `b`.
    pub behavior_days: u32,
}

/// Output of day-level Bernoulli occurrence scoring with hierarchical peer backoff.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BernoulliScore {
    /// Smoothed daily occurrence probability `P_d(b | s)`.
    pub expected_prob: f64,
    /// Capped peer prior `p_{g,b}` (after reserved floor mass).
    pub peer_prior: f64,
    /// `-log2(P_d(b | s))` clamped to `[0.0, 40.0]` bits.
    pub surprise_bits: f64,
    /// True only when subject has `>= 3` active days (`BaselineCoverage::Sufficient`).
    /// When `false`, callers must NOT escalate single-edge surprise alone.
    pub coverage_sufficient: bool,
}

/// Compute peer prior `p_{g,b}` with anti-poisoning and anti-skew controls:
/// - Excludes peers with `< 14` active days (`MIN_PEER_ACTIVE_DAYS`).
/// - Caps every eligible peer's day weight at `min(D_peer, median_g(D))` so one
///   hyperactive bot/service account cannot dominate intermittent humans.
/// - Applies reserved floor mass (`reserved_floor`, clamped to `[1e-12, 0.5]`)
///   so unseen behaviors never yield `∞`.
pub fn compute_peer_prior(peers: &[PeerObservation], reserved_floor: f64) -> f64 {
    let floor = if reserved_floor.is_finite() {
        reserved_floor.clamp(1e-12, 0.5)
    } else {
        1e-4
    };

    let mut eligible_days: Vec<u32> = peers
        .iter()
        .filter(|p| p.active_days >= MIN_PEER_ACTIVE_DAYS)
        .map(|p| p.active_days)
        .collect();

    if eligible_days.is_empty() {
        return floor;
    }

    eligible_days.sort_unstable();
    let mid = eligible_days.len() / 2;
    let median_d = if eligible_days.len() % 2 == 1 {
        eligible_days[mid] as f64
    } else {
        0.5 * (eligible_days[mid - 1] as f64 + eligible_days[mid] as f64)
    };

    let mut weighted_behavior = 0.0_f64;
    let mut total_weight = 0.0_f64;
    for p in peers.iter().filter(|p| p.active_days >= MIN_PEER_ACTIVE_DAYS) {
        let d_peer = p.active_days as f64;
        let b_peer = p.behavior_days.min(p.active_days) as f64;
        let weight = d_peer.min(median_d);
        let rate = b_peer / d_peer;
        weighted_behavior += rate * weight;
        total_weight += weight;
    }

    if total_weight <= 0.0 || !weighted_behavior.is_finite() {
        return floor;
    }
    (weighted_behavior / total_weight).clamp(floor, 1.0)
}

/// Score a day-level behavior occurrence `P_d(b | s) = (D_{s,b} + alpha * p_{g,b}) / (D_s + alpha)`.
///
/// `alpha` is constrained to `[2.0, 4.0]` (Carbon §2.1 #1) so legitimate cold-start
/// personal resources are not over-penalized.
pub fn bernoulli_occurrence_score(
    subject_behavior_days: u32,
    subject_active_days: u32,
    peer_prior: f64,
    alpha: f64,
) -> BernoulliScore {
    let alpha = if alpha.is_finite() {
        alpha.clamp(2.0, 4.0)
    } else {
        3.0
    };
    let p_g = if peer_prior.is_finite() {
        peer_prior.clamp(1e-12, 1.0)
    } else {
        1e-4
    };
    let d_s = subject_active_days as f64;
    let d_sb = subject_behavior_days.min(subject_active_days) as f64;
    let expected_prob = ((d_sb + alpha * p_g) / (d_s + alpha)).clamp(1e-12, 1.0);
    let surprise_bits = clamp_bits(-expected_prob.log2());
    BernoulliScore {
        expected_prob,
        peer_prior: p_g,
        surprise_bits,
        coverage_sufficient: subject_active_days >= MIN_SUBJECT_ACTIVE_DAYS,
    }
}

// =============================================================================
// 2. Padding-Resistant Novelty Propensity (Beta-Binomial / Gamma-Poisson Max)
// =============================================================================

/// Exact log2 upper tail `-log2 P(BetaBinomial(n, alpha, beta) >= x)`,
/// computed strictly in log2 space via Lanczos [`ln_gamma`] + streaming
/// base-2 log-sum-exp with zero underflow. Clamped to `[0.0, 40.0]` bits.
pub fn beta_binomial_upper_tail_bits(n: u32, x: u32, alpha: f64, beta: f64) -> f64 {
    if x == 0
        || n == 0
        || !alpha.is_finite()
        || !beta.is_finite()
        || alpha <= 0.0
        || beta <= 0.0
        || !(alpha + beta).is_finite()
    {
        return 0.0;
    }
    if x > n {
        return MAX_SURPRISE_BITS;
    }

    let nf = n as f64;
    if !(nf + alpha + beta).is_finite() {
        return 0.0;
    }
    let ln_n_fact = ln_gamma(nf + 1.0);
    let ln_beta_ab = ln_gamma(alpha) + ln_gamma(beta) - ln_gamma(alpha + beta);
    let ln_denom_n = ln_gamma(nf + alpha + beta);
    let expected_mean = nf * (alpha / (alpha + beta));
    if !ln_n_fact.is_finite()
        || !ln_beta_ab.is_finite()
        || !ln_denom_n.is_finite()
        || !expected_mean.is_finite()
    {
        return 0.0;
    }

    let log2_pmf_at = |k: u32| -> f64 {
        let kf = k as f64;
        let ln_pmf = ln_n_fact - ln_gamma(kf + 1.0) - ln_gamma(nf - kf + 1.0)
            + ln_gamma(kf + alpha)
            + ln_gamma(nf - kf + beta)
            - ln_denom_n
            - ln_beta_ab;
        ln_pmf * LOG2_E
    };

    let max_steps = 100_000u32;

    // When `x <= expected_mean`, walking forward from `x` could hit `max_steps`
    // before reaching the mode for huge `n`. Instead sum the lower tail `0..x`
    // backwards from `x - 1` (monotonically decreasing into the left tail) and
    // take `P(X >= x) = 1 - P(X < x)`.
    if (x as f64) <= expected_mean {
        let mut lower_acc = RunningLog2SumExp::new();
        let steps = x.min(max_steps);
        for offset in 1..=steps {
            let k = x - offset;
            let t = log2_pmf_at(k);
            lower_acc.push(t);
            if lower_acc.max_v.is_finite() && t < lower_acc.max_v - 53.0 {
                break;
            }
        }
        let log2_lower = lower_acc.finish();
        if !log2_lower.is_finite() {
            return 0.0;
        }
        let p_lower = log2_lower.exp2().clamp(0.0, 1.0 - 1e-12);
        let p_upper = (1.0 - p_lower).max(1e-12);
        return clamp_bits(-p_upper.log2());
    }

    // `x > expected_mean`: strictly inside the monotonically decreasing right tail.
    let mut acc = RunningLog2SumExp::new();
    let end = n.min(x.saturating_add(max_steps));
    for k in x..=end {
        let log2_pmf = log2_pmf_at(k);
        acc.push(log2_pmf);
        if acc.max_v.is_finite() && log2_pmf < acc.max_v - 53.0 {
            break;
        }
    }

    let log2_tail = acc.finish();
    if !log2_tail.is_finite() {
        MAX_SURPRISE_BITS
    } else {
        clamp_bits(-log2_tail)
    }
}

/// Exact log2 upper tail `-log2 P(GammaPoisson(shape_r, rate_c) >= x)` where
/// `Gamma(shape_r, rate_c)` has mean `shape_r / rate_c` and predictive
/// distribution `NegativeBinomial(r = shape_r, p = rate_c / (rate_c + 1))`.
/// Computed strictly in log2 space, clamped to `[0.0, 40.0]` bits.
pub fn gamma_poisson_upper_tail_bits(x: u32, shape_r: f64, rate_c: f64) -> f64 {
    if x == 0
        || !shape_r.is_finite()
        || !rate_c.is_finite()
        || shape_r <= 0.0
        || rate_c <= 0.0
        || !(rate_c + 1.0).is_finite()
        || !((x as f64) + shape_r).is_finite()
    {
        return 0.0;
    }

    let p = (rate_c / (rate_c + 1.0)).clamp(1e-12, 1.0 - 1e-12);
    let q = 1.0 - p;
    let ln_p = p.ln();
    let ln_q = q.ln();
    let ln_gamma_r = ln_gamma(shape_r);
    let mean = shape_r / rate_c;
    if !ln_gamma_r.is_finite()
        || !mean.is_finite()
        || !ln_gamma((x as f64) + shape_r).is_finite()
    {
        return 0.0;
    }

    let log2_pmf_at = |k: u32| -> f64 {
        let kf = k as f64;
        let ln_pmf = ln_gamma(kf + shape_r) - ln_gamma_r - ln_gamma(kf + 1.0)
            + shape_r * ln_p
            + kf * ln_q;
        ln_pmf * LOG2_E
    };

    let max_steps = 50_000u32;

    if (x as f64) <= mean {
        let mut lower_acc = RunningLog2SumExp::new();
        let steps = x.min(max_steps);
        for offset in 1..=steps {
            let k = x - offset;
            let t = log2_pmf_at(k);
            lower_acc.push(t);
            if lower_acc.max_v.is_finite() && t < lower_acc.max_v - 53.0 {
                break;
            }
        }
        let log2_lower = lower_acc.finish();
        if !log2_lower.is_finite() {
            return 0.0;
        }
        let p_lower = log2_lower.exp2().clamp(0.0, 1.0 - 1e-12);
        let p_upper = (1.0 - p_lower).max(1e-12);
        return clamp_bits(-p_upper.log2());
    }

    let mut acc = RunningLog2SumExp::new();
    let mut k = x;
    for _ in 0..max_steps {
        let log2_pmf = log2_pmf_at(k);
        acc.push(log2_pmf);
        if acc.max_v.is_finite() && log2_pmf < acc.max_v - 53.0 {
            break;
        }
        k = match k.checked_add(1) {
            Some(next) => next,
            None => break,
        };
    }

    let log2_tail = acc.finish();
    if !log2_tail.is_finite() {
        MAX_SURPRISE_BITS
    } else {
        clamp_bits(-log2_tail)
    }
}

/// Rolling 28-active-day novelty propensity tracker (`N_s`, `K_s`), excluding
/// the subject's first 7 active burn-in days to prevent both Day 1-7 vocabulary
/// inflation and Day-180 coupon-collector saturation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoveltyPropensityTracker {
    /// Total active days observed for this subject (including burn-in).
    pub total_active_days: u32,
    /// Fixed 28-slot ring of `(new_edges_today, distinct_edges_today)` post burn-in.
    ring: [(u32, u32); NOVELTY_WINDOW_DAYS],
    ring_len: u8,
    cursor: u8,
}

impl Default for NoveltyPropensityTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl NoveltyPropensityTracker {
    pub const fn new() -> Self {
        Self {
            total_active_days: 0,
            ring: [(0, 0); NOVELTY_WINDOW_DAYS],
            ring_len: 0,
            cursor: 0,
        }
    }

    /// Record one completed active day (`new_edges` <= `distinct_edges`).
    /// The first [`NOVELTY_BURN_IN_DAYS`] (7) active days advance
    /// `total_active_days` without entering the rolling 28-day window.
    pub fn record_active_day(&mut self, new_edges: u32, distinct_edges: u32) {
        self.total_active_days = self.total_active_days.saturating_add(1);
        if self.total_active_days <= NOVELTY_BURN_IN_DAYS {
            return;
        }
        let clamped_new = new_edges.min(distinct_edges);
        self.ring[self.cursor as usize] = (clamped_new, distinct_edges);
        self.cursor = ((self.cursor as usize + 1) % NOVELTY_WINDOW_DAYS) as u8;
        if (self.ring_len as usize) < NOVELTY_WINDOW_DAYS {
            self.ring_len += 1;
        }
    }

    /// Rolling `(N_s, K_s, window_days)` over the post-burn-in 28-day window.
    pub fn rolling_totals(&self) -> (u64, u64, u32) {
        let len = self.ring_len as usize;
        let mut n_s = 0u64;
        let mut k_s = 0u64;
        for &(new_e, dist_e) in &self.ring[..len] {
            n_s = n_s.saturating_add(u64::from(new_e));
            k_s = k_s.saturating_add(u64::from(dist_e));
        }
        (n_s, k_s, len as u32)
    }

    /// Padding-resistant novelty propensity score for today's `(distinct_today, new_today)`:
    /// `max(-log2 P(BetaBinomial >= x), -log2 P(GammaPoisson >= x))`, clamped `[0.0, 40.0]`.
    pub fn score_today(
        &self,
        distinct_today: u32,
        new_today: u32,
        peer_novelty_rate: f64,
        beta_prior: f64,
        m_max: f64,
        prior_daily_new_rate: f64,
    ) -> f64 {
        let (n_s, k_s, days) = self.rolling_totals();
        novelty_propensity_bits(
            distinct_today,
            new_today,
            n_s,
            k_s,
            days,
            peer_novelty_rate,
            beta_prior,
            m_max,
            prior_daily_new_rate,
        )
    }
}

/// Pure padding-resistant novelty propensity score:
/// `max(-log2 P(BetaBinomial(n, M*q_s, M*(1-q_s)) >= x), -log2 P(GammaPoisson(r, c) >= x))`.
#[allow(clippy::too_many_arguments)]
pub fn novelty_propensity_bits(
    distinct_today: u32,
    new_today: u32,
    rolling_new_total: u64,
    rolling_distinct_total: u64,
    rolling_days: u32,
    peer_novelty_rate: f64,
    beta_prior: f64,
    m_max: f64,
    prior_daily_new_rate: f64,
) -> f64 {
    if new_today == 0 {
        return 0.0;
    }
    let n = distinct_today.max(new_today);
    let q_g = if peer_novelty_rate.is_finite() {
        peer_novelty_rate.clamp(1e-4, 0.99)
    } else {
        0.05
    };
    let beta = if beta_prior.is_finite() && beta_prior > 0.0 {
        beta_prior
    } else {
        DEFAULT_NOVELTY_BETA
    };
    let m_cap = if m_max.is_finite() && m_max >= 2.0 {
        m_max
    } else {
        DEFAULT_NOVELTY_M_MAX
    };

    let n_s = rolling_new_total as f64;
    let k_s = rolling_distinct_total as f64;
    let q_s = ((n_s + beta * q_g) / (k_s + beta)).clamp(1e-6, 1.0 - 1e-6);
    let m = (k_s + beta).min(m_cap);
    let bb_bits = beta_binomial_upper_tail_bits(n, new_today, m * q_s, m * (1.0 - q_s));

    // Gamma-Poisson on `x` alone defeats padding attacks that flood familiar edges to inflate `n`.
    let prior_days = 4.0_f64;
    let prior_rate = if prior_daily_new_rate.is_finite() && prior_daily_new_rate > 0.0 {
        prior_daily_new_rate
    } else {
        1.0
    };
    let shape_r = prior_days * prior_rate + n_s;
    let rate_c = prior_days + rolling_days as f64;
    let gp_bits = gamma_poisson_upper_tail_bits(new_today, shape_r, rate_c);

    clamp_bits(bb_bits.max(gp_bits))
}

// =============================================================================
// 3. 28-Day Log-Quantized Volume Ring + Lagged Anchor
// =============================================================================

/// Log-quantize a non-negative volume into 1 byte: `round(6.0 * log2(1.0 + x)) as u8`.
/// Covers `0` up to `2^(255/6) - 1 ≈ 6.2 TiB` at ~12% step resolution with ZERO overflow.
#[inline]
pub fn log_quantize(x: f64) -> u8 {
    if !x.is_finite() || x <= 0.0 {
        return 0;
    }
    (6.0 * (1.0 + x).log2()).round().clamp(0.0, 255.0) as u8
}

/// Inverse of [`log_quantize`].
#[inline]
pub fn log_dequantize(q: u8) -> f64 {
    (2.0_f64.powf(f64::from(q) / 6.0) - 1.0).max(0.0)
}

/// Relation-specific absolute effect-size & scale floors for volume scoring.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct VolumeFloor {
    /// Minimum quantized scale floor (prevents zero-MAD/zero-IQR blowup).
    pub sigma_floor: f64,
    /// Minimum absolute observed value (e.g. `50 MiB` for `bytes_out`).
    pub abs_floor: f64,
    /// Minimum multiplicative ratio over historical median (e.g. `3.0`).
    pub min_ratio_over_median: f64,
}

impl Default for VolumeFloor {
    fn default() -> Self {
        Self {
            sigma_floor: DEFAULT_VOLUME_SIGMA_FLOOR,
            abs_floor: 0.0,
            min_ratio_over_median: 2.0,
        }
    }
}

/// Result of scoring an observed volume against a [`VolumeRing28`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct VolumeScore {
    /// Robust short-horizon z-score vs rolling 28-day Median/(MAD+IQR).
    pub short_z: f64,
    /// Long-horizon drift z-score vs `>= 14`-day lagged anchor (catches 3%/day slow drift).
    pub drift_z: f64,
    /// Effective score `max(short_z, drift_z)` clamped `[0.0, 40.0]` (`0.0` if below floor).
    pub effective_z: f64,
    /// Historical median raw volume.
    pub expected_median: f64,
    /// True when observation was suppressed by the absolute effect-size floor.
    pub below_floor: bool,
}

/// Fixed 28-active-day log-quantized volume ring (`28 B` data) with lagged
/// `>= 14`-day `(median, scale)` anchor to defeat slow 3%/day exfiltration
/// drift (where gradual increases would otherwise inflate both the short-term
/// median AND short-term MAD/IQR).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VolumeRing28 {
    ring: [u8; NOVELTY_WINDOW_DAYS],
    len: u8,
    cursor: u8,
    /// Total active days recorded (tracks when lagged anchor becomes mature).
    active_days: u32,
    /// Lagged long-horizon anchor `(median_q, scale_q)` (`>= 14` active days old,
    /// frozen on excursions so slow drift cannot drag median OR scale upward).
    lagged_anchor_q: Option<f64>,
    lagged_anchor_scale: Option<f64>,
    /// Ring of historical `(median_q, scale_q4)` snapshots so anchor lags by
    /// `MIN_LAGGED_ANCHOR_DAYS`.
    anchor_delay: [(u8, u8); MIN_LAGGED_ANCHOR_DAYS],
    anchor_delay_len: u8,
    anchor_delay_cursor: u8,
}

impl Default for VolumeRing28 {
    fn default() -> Self {
        Self::new()
    }
}

impl VolumeRing28 {
    pub const fn new() -> Self {
        Self {
            ring: [0; NOVELTY_WINDOW_DAYS],
            len: 0,
            cursor: 0,
            active_days: 0,
            lagged_anchor_q: None,
            lagged_anchor_scale: None,
            anchor_delay: [(0, 0); MIN_LAGGED_ANCHOR_DAYS],
            anchor_delay_len: 0,
            anchor_delay_cursor: 0,
        }
    }

    pub fn active_days(&self) -> u32 {
        self.active_days
    }

    pub fn lagged_anchor_q(&self) -> Option<f64> {
        self.lagged_anchor_q
    }

    /// Score `observed` BEFORE learning it (score-before-learn invariant).
    pub fn score(&self, observed: f64, floor: VolumeFloor) -> VolumeScore {
        if !observed.is_finite() || observed <= 0.0 || (self.len as u32) < MIN_SUBJECT_ACTIVE_DAYS {
            return VolumeScore {
                short_z: 0.0,
                drift_z: 0.0,
                effective_z: 0.0,
                expected_median: self.median_raw(),
                below_floor: true,
            };
        }

        let mut vals: [u8; NOVELTY_WINDOW_DAYS] = [0; NOVELTY_WINDOW_DAYS];
        let n = self.len as usize;
        vals[..n].copy_from_slice(&self.ring[..n]);
        vals[..n].sort_unstable();

        let med_q = quantile_sorted_u8(&vals[..n], 0.5);
        let q1 = quantile_sorted_u8(&vals[..n], 0.25);
        let q3 = quantile_sorted_u8(&vals[..n], 0.75);
        let iqr = (q3 - q1).max(0.0);

        let mut abs_devs: [f64; NOVELTY_WINDOW_DAYS] = [0.0; NOVELTY_WINDOW_DAYS];
        for i in 0..n {
            abs_devs[i] = (f64::from(vals[i]) - med_q).abs();
        }
        abs_devs[..n].sort_by(|a, b| a.total_cmp(b));
        let mad = quantile_sorted_f64(&abs_devs[..n], 0.5);

        let sigma_floor = if floor.sigma_floor.is_finite() && floor.sigma_floor > 0.0 {
            floor.sigma_floor
        } else {
            DEFAULT_VOLUME_SIGMA_FLOOR
        };
        let scale = (1.4826 * mad).max(0.7413 * iqr).max(sigma_floor);

        let expected_median = (2.0_f64.powf(med_q / 6.0) - 1.0).max(0.0);
        let anchor_median = self
            .lagged_anchor_q
            .map(|aq| (2.0_f64.powf(aq / 6.0) - 1.0).max(0.0))
            .unwrap_or(expected_median);

        let min_ratio = if floor.min_ratio_over_median.is_finite() && floor.min_ratio_over_median > 0.0 {
            floor.min_ratio_over_median
        } else {
            1.0
        };
        let abs_floor = if floor.abs_floor.is_finite() && floor.abs_floor > 0.0 {
            floor.abs_floor
        } else {
            0.0
        };

        let reference_median = expected_median.min(anchor_median);
        let meets_floor = observed >= abs_floor && observed >= min_ratio * reference_median;
        if !meets_floor {
            return VolumeScore {
                short_z: 0.0,
                drift_z: 0.0,
                effective_z: 0.0,
                expected_median,
                below_floor: true,
            };
        }

        let obs_q = f64::from(log_quantize(observed));
        let short_z = clamp_bits(((obs_q - med_q) / scale).max(0.0));
        let drift_z = match self.lagged_anchor_q {
            Some(anchor_q) => {
                // Divide by the lagged pre-drift scale (floored at sigma_floor) so
                // gradual daily drift cannot inflate its own denominator to hide.
                let anchor_scale = self
                    .lagged_anchor_scale
                    .unwrap_or(sigma_floor)
                    .max(sigma_floor);
                clamp_bits(((obs_q - anchor_q) / anchor_scale).max(0.0))
            }
            None => 0.0,
        };
        let effective_z = clamp_bits(short_z.max(drift_z));

        VolumeScore {
            short_z,
            drift_z,
            effective_z,
            expected_median,
            below_floor: false,
        }
    }

    /// Record an active day's volume. When `freeze_anchor` is `true` (active
    /// excursion / open finding), the lagged long-horizon anchor is frozen so
    /// slow-burn exfiltration cannot drag the anchor upward.
    pub fn record_active_day(&mut self, observed: f64, freeze_anchor: bool) {
        let q = log_quantize(observed);
        self.ring[self.cursor as usize] = q;
        self.cursor = ((self.cursor as usize + 1) % NOVELTY_WINDOW_DAYS) as u8;
        if (self.len as usize) < NOVELTY_WINDOW_DAYS {
            self.len += 1;
        }
        self.active_days = self.active_days.saturating_add(1);

        if !freeze_anchor {
            let (med_q, raw_scale) = self.current_median_and_scale();
            let cur_med = med_q.round().clamp(0.0, 255.0) as u8;
            let cur_scale_q4 = (raw_scale * 4.0).round().clamp(0.0, 255.0) as u8;
            let snap = (cur_med, cur_scale_q4);
            if (self.anchor_delay_len as usize) < MIN_LAGGED_ANCHOR_DAYS {
                self.anchor_delay[self.anchor_delay_cursor as usize] = snap;
                self.anchor_delay_cursor =
                    ((self.anchor_delay_cursor as usize + 1) % MIN_LAGGED_ANCHOR_DAYS) as u8;
                self.anchor_delay_len += 1;
                if (self.anchor_delay_len as usize) == MIN_LAGGED_ANCHOR_DAYS {
                    let (old_med, old_sc) = self.anchor_delay[self.anchor_delay_cursor as usize];
                    self.lagged_anchor_q = Some(f64::from(old_med));
                    self.lagged_anchor_scale = Some(f64::from(old_sc) / 4.0);
                }
            } else {
                // Pop the `>= 14`-day-old (median, scale) as the new lagged anchor.
                let (old_med, old_sc) = self.anchor_delay[self.anchor_delay_cursor as usize];
                self.lagged_anchor_q = Some(f64::from(old_med));
                self.lagged_anchor_scale = Some(f64::from(old_sc) / 4.0);
                self.anchor_delay[self.anchor_delay_cursor as usize] = snap;
                self.anchor_delay_cursor =
                    ((self.anchor_delay_cursor as usize + 1) % MIN_LAGGED_ANCHOR_DAYS) as u8;
            }
        }
    }

    fn current_median_and_scale(&self) -> (f64, f64) {
        if self.len == 0 {
            return (0.0, 0.0);
        }
        let n = self.len as usize;
        let mut vals: [u8; NOVELTY_WINDOW_DAYS] = [0; NOVELTY_WINDOW_DAYS];
        vals[..n].copy_from_slice(&self.ring[..n]);
        vals[..n].sort_unstable();
        let med_q = quantile_sorted_u8(&vals[..n], 0.5);
        let q1 = quantile_sorted_u8(&vals[..n], 0.25);
        let q3 = quantile_sorted_u8(&vals[..n], 0.75);
        let iqr = (q3 - q1).max(0.0);
        let mut abs_devs: [f64; NOVELTY_WINDOW_DAYS] = [0.0; NOVELTY_WINDOW_DAYS];
        for i in 0..n {
            abs_devs[i] = (f64::from(vals[i]) - med_q).abs();
        }
        abs_devs[..n].sort_by(|a, b| a.total_cmp(b));
        let mad = quantile_sorted_f64(&abs_devs[..n], 0.5);
        (med_q, (1.4826 * mad).max(0.7413 * iqr))
    }

    fn median_q(&self) -> f64 {
        self.current_median_and_scale().0
    }

    fn median_raw(&self) -> f64 {
        if self.len == 0 {
            return 0.0;
        }
        (2.0_f64.powf(self.median_q() / 6.0) - 1.0).max(0.0)
    }
}

fn quantile_sorted_u8(sorted: &[u8], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let pos = q.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    let frac = pos - lo as f64;
    f64::from(sorted[lo]) * (1.0 - frac) + f64::from(sorted[hi]) * frac
}

fn quantile_sorted_f64(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let pos = q.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    let frac = pos - lo as f64;
    sorted[lo] * (1.0 - frac) + sorted[hi] * frac
}

// =============================================================================
// 4. Beta-Binomial Outcome Ratio Tails
// =============================================================================

/// Score an elevated outcome ratio (auth failures, HTTP 4xx/5xx, WAF blocks,
/// low-BotScore share) against historical `(hist_events, hist_trials)` using a
/// concentration-capped Beta-Binomial upper tail in log2 space.
///
/// Requires `obs_events >= min_events` so a 1-of-1 glitch never fires.
#[allow(clippy::too_many_arguments)]
pub fn beta_binomial_ratio_bits(
    obs_events: u32,
    obs_trials: u32,
    hist_events: u64,
    hist_trials: u64,
    prior_alpha: f64,
    prior_beta: f64,
    m_max: f64,
    min_events: u32,
) -> f64 {
    if obs_events < min_events.max(1) || obs_trials == 0 {
        return 0.0;
    }
    let n = obs_trials.max(obs_events);
    let a0 = if prior_alpha.is_finite() && prior_alpha > 0.0 {
        prior_alpha
    } else {
        1.0
    };
    let b0 = if prior_beta.is_finite() && prior_beta > 0.0 {
        prior_beta
    } else {
        19.0
    };
    let m_cap = if m_max.is_finite() && m_max >= 2.0 {
        m_max
    } else {
        200.0
    };
    let h_ev = hist_events.min(hist_trials) as f64;
    let h_tr = hist_trials as f64;
    let p_hat = ((h_ev + a0) / (h_tr + a0 + b0)).clamp(1e-6, 1.0 - 1e-6);
    let m = (h_tr + a0 + b0).min(m_cap);
    beta_binomial_upper_tail_bits(n, obs_events, m * p_hat, m * (1.0 - p_hat))
}

// =============================================================================
// 5. 5-Minute / Hourly Seasonal EWMA Fast Lane
// =============================================================================

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
struct EwmaSlot {
    mean: f32,
    mad_ewma: f32,
    samples: u16,
}

/// Bounded seasonal EWMA fast lane for minute-scale bursts on routes, sources,
/// and privileged principals.
///
/// Supports either **288 five-minute slots/day** (`SeasonalEwma::five_minute()`)
/// or **24 hour-of-day slots** (`SeasonalEwma::hourly()`). Strictly enforces
/// score-before-learn and caps single-step update influence against poisoning.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeasonalEwma {
    slots: Vec<EwmaSlot>,
    alpha: f32,
    sigma_floor: f32,
    max_step_z: f32,
}

impl SeasonalEwma {
    /// 288 5-minute buckets per day (`~4.5 KiB` fixed).
    pub fn five_minute() -> Self {
        Self::with_slots(288, 0.15, 0.35, 3.0)
    }

    /// 24 hour-of-day buckets (`~384 B` fixed).
    pub fn hourly() -> Self {
        Self::with_slots(24, 0.20, 0.35, 3.0)
    }

    pub fn with_slots(num_slots: usize, alpha: f32, sigma_floor: f32, max_step_z: f32) -> Self {
        let count = num_slots.clamp(1, 288);
        Self {
            slots: vec![EwmaSlot::default(); count],
            alpha: if alpha.is_finite() { alpha.clamp(0.01, 0.5) } else { 0.15 },
            sigma_floor: if sigma_floor.is_finite() && sigma_floor > 0.0 {
                sigma_floor
            } else {
                0.35
            },
            max_step_z: if max_step_z.is_finite() && max_step_z > 0.0 {
                max_step_z
            } else {
                3.0
            },
        }
    }

    pub fn num_slots(&self) -> usize {
        self.slots.len()
    }

    /// Map minute-of-day (`0..1440`) onto the corresponding seasonal slot index.
    #[inline]
    pub fn slot_for_minute(&self, minute_of_day: u16) -> usize {
        let clamped = usize::from(minute_of_day % 1440);
        (clamped * self.slots.len()) / 1440
    }

    /// Score an observed bucket rate/count WITHOUT updating the model.
    /// Returns robust z-score clamped to `[0.0, 40.0]` (`0.0` during cold start
    /// `< min_samples` or below `abs_floor`).
    pub fn score(&self, slot_idx: usize, value: f64, min_samples: u16, abs_floor: f64) -> f64 {
        if !value.is_finite() || value <= 0.0 || value < abs_floor {
            return 0.0;
        }
        let slot = &self.slots[slot_idx % self.slots.len()];
        if slot.samples < min_samples.max(1) {
            return 0.0;
        }
        let y = (1.0 + value).ln();
        let scale = f64::from((1.4826_f32 * slot.mad_ewma).max(self.sigma_floor));
        clamp_bits(((y - f64::from(slot.mean)) / scale).max(0.0))
    }

    /// Score FIRST, then update the seasonal EWMA only when `learn == true`.
    /// Per-step influence is capped at `max_step_z * scale` so a single burst
    /// cannot poison future slots.
    pub fn score_and_update(
        &mut self,
        slot_idx: usize,
        value: f64,
        min_samples: u16,
        abs_floor: f64,
        learn: bool,
    ) -> f64 {
        let z = self.score(slot_idx, value, min_samples, abs_floor);
        if learn && value.is_finite() && value >= 0.0 {
            let idx = slot_idx % self.slots.len();
            let slot = &mut self.slots[idx];
            let y = (1.0 + value).ln() as f32;
            if slot.samples == 0 {
                slot.mean = y;
                slot.mad_ewma = 0.0;
                slot.samples = 1;
            } else {
                let scale = (1.4826_f32 * slot.mad_ewma).max(self.sigma_floor);
                let delta = (y - slot.mean).clamp(-self.max_step_z * scale, self.max_step_z * scale);
                slot.mean += self.alpha * delta;
                slot.mad_ewma = (1.0 - self.alpha) * slot.mad_ewma + self.alpha * delta.abs();
                slot.samples = slot.samples.saturating_add(1);
            }
        }
        z
    }
}

// =============================================================================
// 6. 30-Day Privileged Novelty Budget + Lagged CUSUM + Half-Speed Maturity
// =============================================================================

/// Exact privileged capability expansion triple tracked per principal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PrivilegedTriple {
    pub operation_family: String,
    pub account: String,
    pub resource_scope: String,
}

impl PrivilegedTriple {
    pub fn new(
        operation_family: impl Into<String>,
        account: impl Into<String>,
        resource_scope: impl Into<String>,
    ) -> Self {
        Self {
            operation_family: operation_family.into().trim().to_ascii_lowercase(),
            account: account.into().trim().to_ascii_lowercase(),
            resource_scope: resource_scope.into().trim().to_ascii_lowercase(),
        }
    }
}

/// Outcome of observing a privileged triple against [`PrivilegedNoveltyBudget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivilegedObservationOutcome {
    /// Triple was previously graduated into the trusted baseline via a verified benign close.
    AlreadyTrusted,
    /// Triple is already tracked in the unreviewed set (still unverified).
    AlreadyPendingUnreviewed,
    /// New unreviewed privileged capability expansion recorded; includes total pending count.
    NewCapabilityExpansion { unreviewed_count: usize },
    /// 65th distinct unreviewed triple latched `privileged_budget_saturated = true`:
    /// emit ONE high-priority capability-explosion episode instead of bloating RAM.
    BudgetSaturated,
}

/// Exact bounded 30-day privileged novelty budget per principal.
///
/// - Unreviewed privileged triples NEVER auto-age into trusted (defeats 1-op/week
///   slow-boil poisoning).
/// - Capped at **`64`** exact unreviewed triples per principal; on the 65th,
///   latches `privileged_budget_saturated = true` so a runaway Terraform deploy
///   emits one capability-explosion episode instead of OOMing or paging 1,500×.
/// - Atomic graduation into `trusted` is ONLY allowed when `verified == true`
///   (human analyst ruling or server-verified benign check — NEVER AI-only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegedNoveltyBudget {
    trusted: BTreeSet<PrivilegedTriple>,
    unreviewed: BTreeSet<PrivilegedTriple>,
    /// Rolling `(triple, first_seen_day)` log for 30-day window counting.
    unreviewed_first_seen: Vec<(PrivilegedTriple, u32)>,
    pub privileged_budget_saturated: bool,
    saturation_emitted: bool,
}

impl PrivilegedNoveltyBudget {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn unreviewed_len(&self) -> usize {
        self.unreviewed.len()
    }

    pub fn trusted_len(&self) -> usize {
        self.trusted.len()
    }

    /// Observe a privileged capability triple on `day_index`.
    pub fn observe(&mut self, triple: PrivilegedTriple, day_index: u32) -> PrivilegedObservationOutcome {
        if self.trusted.contains(&triple) {
            return PrivilegedObservationOutcome::AlreadyTrusted;
        }
        if self.unreviewed.contains(&triple) {
            return PrivilegedObservationOutcome::AlreadyPendingUnreviewed;
        }
        if self.unreviewed.len() >= MAX_PRIVILEGED_NOVELTY_TRIPLES {
            self.privileged_budget_saturated = true;
            if !self.saturation_emitted {
                self.saturation_emitted = true;
                return PrivilegedObservationOutcome::BudgetSaturated;
            }
            return PrivilegedObservationOutcome::AlreadyPendingUnreviewed;
        }
        self.unreviewed.insert(triple.clone());
        self.unreviewed_first_seen.push((triple, day_index));
        PrivilegedObservationOutcome::NewCapabilityExpansion {
            unreviewed_count: self.unreviewed.len(),
        }
    }

    /// Count distinct unreviewed privileged triples first seen within the last 30 days.
    pub fn unreviewed_count_30d(&self, current_day: u32) -> usize {
        let cutoff = current_day.saturating_sub(30);
        self.unreviewed_first_seen
            .iter()
            .filter(|(t, day)| *day >= cutoff && self.unreviewed.contains(t))
            .count()
    }

    /// Atomically graduate cited triples from `unreviewed` into `trusted` ONLY
    /// when `verified_benign == true` (human analyst ruling or server-verified
    /// benign check). Returns count graduated (`0` if unverified / AI-only).
    pub fn graduate_on_verified_benign(
        &mut self,
        triples: &[PrivilegedTriple],
        verified_benign: bool,
    ) -> usize {
        if !verified_benign {
            return 0;
        }
        let mut graduated = 0usize;
        for t in triples {
            if self.unreviewed.remove(t) {
                self.trusted.insert(t.clone());
                graduated += 1;
            }
        }
        if graduated > 0 {
            self.unreviewed_first_seen
                .retain(|(t, _)| self.unreviewed.contains(t));
            if self.unreviewed.len() < MAX_PRIVILEGED_NOVELTY_TRIPLES {
                self.privileged_budget_saturated = false;
                self.saturation_emitted = false;
            }
        }
        graduated
    }
}

/// Lagged one-sided CUSUM for privileged subjects:
/// - Reference baseline lagged `>= 14` active days.
/// - Frozen during active excursions.
/// - Per-step contribution capped at `max_step`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LaggedCusum {
    delay: [f64; MIN_LAGGED_ANCHOR_DAYS],
    delay_len: u8,
    delay_cursor: u8,
    reference_mean: Option<f64>,
    pub cusum: f64,
    pub allowance_k: f64,
    pub max_step: f64,
    pub excursion_active: bool,
}

impl LaggedCusum {
    pub fn new(allowance_k: f64, max_step: f64) -> Self {
        Self {
            delay: [0.0; MIN_LAGGED_ANCHOR_DAYS],
            delay_len: 0,
            delay_cursor: 0,
            reference_mean: None,
            cusum: 0.0,
            allowance_k: if allowance_k.is_finite() && allowance_k >= 0.0 {
                allowance_k
            } else {
                0.5
            },
            max_step: if max_step.is_finite() && max_step > 0.0 {
                max_step
            } else {
                3.0
            },
            excursion_active: false,
        }
    }

    pub fn reference_mean(&self) -> Option<f64> {
        self.reference_mean
    }

    /// Update CUSUM with normalized daily observation `z` (returns new `cusum` clamped `[0.0, 40.0]`).
    pub fn step(&mut self, value: f64, scale: f64, alarm_threshold: f64) -> f64 {
        if !value.is_finite() {
            return clamp_bits(self.cusum);
        }
        let s = if scale.is_finite() && scale > 1e-6 { scale } else { 1.0 };

        if let Some(ref_mean) = self.reference_mean {
            let z = (value - ref_mean) / s;
            let contrib = (z - self.allowance_k).clamp(-self.max_step, self.max_step);
            self.cusum = clamp_bits((self.cusum + contrib).max(0.0));
            if alarm_threshold.is_finite() && alarm_threshold > 0.0 && self.cusum >= alarm_threshold
            {
                self.excursion_active = true;
            }
        }

        // Only advance the `>= 14`-day lagged reference when NOT in an active excursion.
        if !self.excursion_active {
            if (self.delay_len as usize) < MIN_LAGGED_ANCHOR_DAYS {
                self.delay[self.delay_cursor as usize] = value;
                self.delay_cursor = ((self.delay_cursor as usize + 1) % MIN_LAGGED_ANCHOR_DAYS) as u8;
                self.delay_len += 1;
                if (self.delay_len as usize) == MIN_LAGGED_ANCHOR_DAYS {
                    self.reference_mean = Some(self.delay[self.delay_cursor as usize]);
                }
            } else {
                let oldest = self.delay[self.delay_cursor as usize];
                self.reference_mean = Some(oldest);
                self.delay[self.delay_cursor as usize] = value;
                self.delay_cursor = ((self.delay_cursor as usize + 1) % MIN_LAGGED_ANCHOR_DAYS) as u8;
            }
        }

        self.cusum
    }

    /// Clear excursion state after analyst resolution.
    pub fn reset_excursion(&mut self) {
        self.cusum = 0.0;
        self.excursion_active = false;
    }
}

/// Top-K cutoff hole defense (Fable §2 #1):
/// - Preserves permanent `first_seen_day`.
/// - Unreviewed non-privileged above-floor edges advance effective maturity at
///   **half speed (`0.5`×/day)** vs `1.0`×/day for reviewed/normal edges.
/// - Tracks a per-subject 30-day counter of edges that matured without review.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UnreviewedEdgeMaturity {
    pub first_seen_day: Option<u32>,
    pub effective_days: f32,
    pub last_seen_day: Option<u32>,
    pub matured_unreviewed_days: Vec<u32>,
}

impl UnreviewedEdgeMaturity {
    pub fn observe_day(&mut self, day_index: u32, unreviewed_above_floor: bool, maturity_threshold: f32) {
        if let Some(last) = self.last_seen_day {
            if day_index <= last {
                return;
            }
        }
        if self.first_seen_day.is_none() {
            self.first_seen_day = Some(day_index);
        }
        self.last_seen_day = Some(day_index);
        let prev = self.effective_days;
        let step = if unreviewed_above_floor { 0.5_f32 } else { 1.0_f32 };
        self.effective_days += step;
        if unreviewed_above_floor && prev < maturity_threshold && self.effective_days >= maturity_threshold {
            self.matured_unreviewed_days.push(day_index);
        }
    }

    /// Number of unreviewed above-floor edges that crossed maturity in the last 30 days.
    pub fn matured_unreviewed_30d(&self, current_day: u32) -> usize {
        let cutoff = current_day.saturating_sub(30);
        self.matured_unreviewed_days
            .iter()
            .filter(|&&d| d >= cutoff)
            .count()
    }
}

// =============================================================================
// 7. Compile-Time 64 KiB Character 3-Gram Markov Perplexity + Shannon Entropy
// =============================================================================

const TRIGRAM_ALPHA: usize = 40;
const TRIGRAM_TABLE_LEN: usize = TRIGRAM_ALPHA * TRIGRAM_ALPHA * TRIGRAM_ALPHA; // 64,000 B (~62.5 KiB)

#[inline]
const fn char_to_sym(b: u8) -> usize {
    match b {
        b'a'..=b'z' => (b - b'a') as usize,
        b'A'..=b'Z' => (b - b'A') as usize,
        b'0'..=b'9' => 26 + (b - b'0') as usize,
        b'-' => 36,
        b'.' => 37,
        b'_' => 38,
        _ => 39,
    }
}

#[inline]
const fn is_vowel_sym(s: usize) -> bool {
    matches!(s, 0 | 4 | 8 | 14 | 20 | 24) // a e i o u y
}

#[inline]
const fn is_letter_sym(s: usize) -> bool {
    s < 26
}

#[inline]
const fn is_digit_sym(s: usize) -> bool {
    s >= 26 && s < 36
}

#[inline]
const fn is_rare_consonant(s: usize) -> bool {
    matches!(s, 9 | 10 | 16 | 21 | 22 | 23 | 25) // j k q v w x z
}

/// Compile-time 64,000-byte (`< 64 KiB` `.rodata`, ZERO heap) character 3-gram
/// negative log2 probability table (`u8` fixed-point scaled by 16 → `0..15.94` bits).
const fn build_trigram_nll_table() -> [u8; TRIGRAM_TABLE_LEN] {
    // Baseline unigram surprise (scaled × 16) for a..z, 0..9, '-', '.', '_', other.
    const UNIGRAM_Q16: [u8; TRIGRAM_ALPHA] = [
        54, 88, 72, 68, 46, 84, 84, 70, 56, 124, 108, 66, 76, 56, 54, 80, 132, 58, 58, 52, 74,
        104, 88, 118, 86, 126, // a-z
        96, 94, 96, 98, 98, 98, 100, 102, 100, 102, // 0-9
        80, 76, 84, 96, // - . _ other
    ];

    let mut table = [96u8; TRIGRAM_TABLE_LEN];

    let mut c1 = 0usize;
    while c1 < TRIGRAM_ALPHA {
        let mut c2 = 0usize;
        while c2 < TRIGRAM_ALPHA {
            let mut c3 = 0usize;
            while c3 < TRIGRAM_ALPHA {
                let mut nll: i32 = UNIGRAM_Q16[c3] as i32;

                // Natural vowel-consonant alternation gets a lower surprise.
                if is_letter_sym(c2) && is_letter_sym(c3) {
                    if is_vowel_sym(c2) != is_vowel_sym(c3) {
                        nll -= 14;
                    } else if !is_vowel_sym(c1) && !is_vowel_sym(c2) && !is_vowel_sym(c3) {
                        // Triple consonant cluster (common in DGA/base64, rare in English).
                        nll += 28;
                    }
                    if is_rare_consonant(c2) && is_rare_consonant(c3) {
                        nll += 34;
                    }
                }

                // Frequent digit↔letter alternation (classic DGA / hash / hex pattern).
                if (is_letter_sym(c2) && is_digit_sym(c3)) || (is_digit_sym(c2) && is_letter_sym(c3))
                {
                    nll += 30;
                }
                if is_digit_sym(c1) && is_letter_sym(c2) && is_digit_sym(c3) {
                    nll += 26;
                }
                if is_letter_sym(c1) && is_digit_sym(c2) && is_letter_sym(c3) {
                    nll += 22;
                }

                // Digit runs (e.g. `web01`, `2026`) are slightly less surprising than alternating.
                if is_digit_sym(c2) && is_digit_sym(c3) {
                    nll -= 8;
                }

                // Boundary/delimiter transitions into common letters.
                if c2 >= 36 && is_letter_sym(c3) {
                    nll -= 10;
                }

                // Reward high-frequency English / infrastructure bigrams (c2, c3).
                let common_bigram = matches!(
                    (c2, c3),
                    (19, 7)  // th
                    | (7, 4) // he
                    | (8, 13) // in
                    | (4, 17) // er
                    | (0, 13) // an
                    | (17, 4) // re
                    | (14, 13) // on
                    | (0, 19) // at
                    | (4, 13) // en
                    | (13, 3) // nd
                    | (19, 8) // ti
                    | (4, 18) // es
                    | (14, 17) // or
                    | (19, 4) // te
                    | (14, 5) // of
                    | (4, 3) // ed
                    | (8, 18) // is
                    | (8, 19) // it
                    | (0, 11) // al
                    | (0, 17) // ar
                    | (18, 19) // st
                    | (19, 14) // to
                    | (13, 19) // nt
                    | (13, 6) // ng
                    | (18, 4) // se
                    | (7, 0) // ha
                    | (0, 18) // as
                    | (14, 20) // ou
                    | (8, 14) // io
                    | (11, 4) // le
                    | (2, 14) // co
                    | (12, 4) // me
                    | (3, 4) // de
                    | (17, 8) // ri
                    | (17, 14) // ro
                    | (8, 2) // ic
                    | (13, 4) // ne
                    | (4, 0) // ea
                    | (17, 0) // ra
                    | (2, 4) // ce
                    | (11, 8) // li
                    | (2, 7) // ch
                    | (11, 11) // ll
                    | (12, 0) // ma
                    | (18, 8) // si
                    | (14, 12) // om
                    | (20, 17) // ur
                    | (15, 17) // pr
                    | (0, 15) // ap
                    | (15, 8) // pi
                    | (11, 14) // lo
                    | (6, 8) // gi
                    | (14, 6) // og
                    | (15, 0) // pa
                    | (24, 12) // ym
                );
                if common_bigram {
                    nll -= 24;
                }

                // Reward top English & DNS/tech trigrams (c1, c2, c3).
                let common_trigram = matches!(
                    (c1, c2, c3),
                    (19, 7, 4)  // the
                    | (0, 13, 3) // and
                    | (8, 13, 6) // ing
                    | (4, 13, 19) // ent
                    | (8, 14, 13) // ion
                    | (19, 8, 14) // tio
                    | (5, 14, 17) // for
                    | (2, 14, 12) // com
                    | (13, 4, 19) // net
                    | (14, 17, 6) // org
                    | (0, 15, 8) // api
                    | (0, 15, 15) // app
                    | (3, 4, 21) // dev
                    | (15, 17, 14) // pro
                    | (17, 14, 3) // rod
                    | (11, 14, 6) // log
                    | (14, 6, 8) // ogi
                    | (6, 8, 13) // gin
                    | (0, 20, 19) // aut
                    | (20, 19, 7) // uth
                    | (12, 8, 2) // mic
                    | (2, 17, 14) // cro
                    | (18, 14, 5) // sof
                    | (14, 5, 19) // oft
                    | (14, 13, 11) // onl
                    | (11, 8, 13) // lin
                    | (6, 8, 19) // git
                    | (7, 20, 1) // hub
                    | (2, 11, 14) // clo
                    | (11, 14, 20) // lou
                    | (14, 20, 3) // oud
                    | (18, 4, 17) // ser
                    | (4, 17, 21) // erv
                    | (18, 24, 18) // sys
                    | (2, 12, 3) // cmd
                    | (4, 23, 4) // exe
                    | (18, 19, 0) // sta
                    | (19, 0, 19) // tat
                    | (0, 3, 12) // adm
                    | (3, 12, 8) // dmi
                    | (12, 8, 13) // min
                    | (15, 0, 24) // pay
                    | (12, 4, 13) // men
                    | (13, 19, 18) // nts
                    | (0, 2, 12) // acm
                );
                if common_trigram {
                    nll -= 22;
                }

                if nll < 8 {
                    nll = 8;
                }
                if nll > 240 {
                    nll = 240;
                }
                table[(c1 * TRIGRAM_ALPHA + c2) * TRIGRAM_ALPHA + c3] = nll as u8;
                c3 += 1;
            }
            c2 += 1;
        }
        c1 += 1;
    }
    table
}

static TRIGRAM_NLL_TABLE: [u8; TRIGRAM_TABLE_LEN] = build_trigram_nll_table();

/// Zero-heap character 3-gram Markov perplexity score (`bits/char` in `[0.0, 16.0]`)
/// backed by a compile-time `~62.5 KiB` `.rodata` table (`< 150 ns/str`).
///
/// Legitimate domains/identifiers score low (~2.0–3.8 bits/char); DGA domains,
/// DNS tunneling labels, and obfuscated command blobs score high (~5.5–9.0+).
pub fn lexical_perplexity_bits(s: &str) -> f64 {
    let bytes = s.as_bytes();
    if bytes.len() < 3 {
        return 0.0;
    }
    let mut prev2 = 39usize; // boundary
    let mut prev1 = 39usize;
    let mut sum_q16 = 0u64;
    let mut count = 0u64;

    // Cap work on giant adversarial strings to stay O(1) bounded.
    let limit = bytes.len().min(512);
    for &b in &bytes[..limit] {
        let sym = char_to_sym(b);
        let idx = (prev2 * TRIGRAM_ALPHA + prev1) * TRIGRAM_ALPHA + sym;
        sum_q16 += u64::from(TRIGRAM_NLL_TABLE[idx]);
        count += 1;
        prev2 = prev1;
        prev1 = sym;
    }
    if count == 0 {
        0.0
    } else {
        clamp_bits((sum_q16 as f64) / (16.0 * count as f64))
    }
}

/// Stateless byte-level Shannon entropy in `[0.0, 8.0]` bits/byte (zero heap).
pub fn shannon_entropy_bits(s: &str) -> f64 {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let limit = bytes.len().min(4096);
    for &b in &bytes[..limit] {
        counts[b as usize] += 1;
    }
    let total = limit as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / total;
            entropy -= p * p.log2();
        }
    }
    if entropy.is_finite() {
        entropy.clamp(0.0, 8.0)
    } else {
        0.0
    }
}

// =============================================================================
// 8. Shadow-Flagged Statistical/ML Features (`shadow: true` — NEVER in rules!)
// =============================================================================

/// Shadow-only output of the 128-state intra-actor kill-chain Markov scorer.
/// Always carries `shadow: true` — MUST NOT be referenced in detection rules.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ShadowSequenceScore {
    pub shadow: bool,
    pub prev_state: u8,
    pub next_state: u8,
    pub sequence_transition_bits: f64,
}

/// Compact per-actor kill-chain state (`<= 32` bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ActorSequenceState {
    pub last_state: u8,
    pub prev_state: u8,
    pub has_state: bool,
    pub transitions_seen: u32,
    pub last_ts_secs: u64,
    pub shadow_max_bits: f32,
}

const _: () = assert!(std::mem::size_of::<ActorSequenceState>() <= 32);

/// 128-state intra-actor kill-chain Markov transition matrix (`64 KiB` flat
/// `u32` counts table, shadow-only ranker feature).
#[derive(Debug, Clone)]
pub struct KillChainMarkov {
    transitions: Vec<u32>,
    row_totals: [u64; 128],
    laplace_alpha: f64,
}

impl Default for KillChainMarkov {
    fn default() -> Self {
        Self::new(0.5)
    }
}

impl KillChainMarkov {
    pub const STATES: usize = 128;

    pub fn new(laplace_alpha: f64) -> Self {
        Self {
            transitions: vec![0u32; Self::STATES * Self::STATES],
            row_totals: [0u64; Self::STATES],
            laplace_alpha: if laplace_alpha.is_finite() && laplace_alpha > 0.0 {
                laplace_alpha
            } else {
                0.5
            },
        }
    }

    /// Deterministically hash an operation/behavior family onto `[0, 128)`.
    #[inline]
    pub fn state_id(family: &str) -> u8 {
        (xxh3_64_with_seed(family.as_bytes(), 0x2730_5101) & 0x7f) as u8
    }

    /// Score a transition `prev -> next` BEFORE learning (`shadow: true`).
    pub fn score_transition(&self, prev_state: u8, next_state: u8) -> ShadowSequenceScore {
        let p = usize::from(prev_state & 0x7f);
        let n = usize::from(next_state & 0x7f);
        let count = f64::from(self.transitions[p * Self::STATES + n]);
        let row_sum = self.row_totals[p] as f64;
        let prob = (count + self.laplace_alpha)
            / (row_sum + self.laplace_alpha * Self::STATES as f64);
        ShadowSequenceScore {
            shadow: SHADOW_FEATURE_ONLY,
            prev_state: p as u8,
            next_state: n as u8,
            sequence_transition_bits: clamp_bits(-prob.clamp(1e-12, 1.0).log2()),
        }
    }

    /// Score-before-learn transition step for one actor.
    pub fn observe_actor_event(
        &mut self,
        actor: &mut ActorSequenceState,
        next_state: u8,
        ts_secs: u64,
        learn: bool,
    ) -> Option<ShadowSequenceScore> {
        let next = next_state & 0x7f;
        if !actor.has_state {
            actor.last_state = next;
            actor.prev_state = next;
            actor.has_state = true;
            actor.last_ts_secs = ts_secs;
            return None;
        }
        let prev = actor.last_state & 0x7f;
        let score = self.score_transition(prev, next);
        if learn {
            let idx = usize::from(prev) * Self::STATES + usize::from(next);
            self.transitions[idx] = self.transitions[idx].saturating_add(1);
            self.row_totals[usize::from(prev)] = self.row_totals[usize::from(prev)].saturating_add(1);
        }
        actor.prev_state = prev;
        actor.last_state = next;
        actor.last_ts_secs = ts_secs;
        actor.transitions_seen = actor.transitions_seen.saturating_add(1);
        if (score.sequence_transition_bits as f32) > actor.shadow_max_bits {
            actor.shadow_max_bits = score.sequence_transition_bits as f32;
        }
        Some(score)
    }
}

/// 16-hash Behavioral MinHash signature — exact **`32` bytes** per subject
/// (`16 × u16`), enabling shadow peer-group auto-clustering (`96 KiB` for 3,000
/// principals).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinHashSignature {
    pub hashes: [u16; 16],
}

const _: () = assert!(std::mem::size_of::<MinHashSignature>() == 32);

impl Default for MinHashSignature {
    fn default() -> Self {
        Self::new()
    }
}

impl MinHashSignature {
    const SEEDS: [u64; 16] = [
        0x243f_6a88_85a3_08d3,
        0x1319_8a2e_0370_7344,
        0xa409_3822_299f_31d0,
        0x082e_fa98_ec4e_6c89,
        0x4528_21e6_38d0_1377,
        0xbe54_66cf_34e9_0c6c,
        0xc0ac_29b7_c97c_50dd,
        0x3f84_d5b5_b547_0917,
        0x9216_d5d9_8979_fb1b,
        0xd131_0ba6_98df_b5ac,
        0x2ffd_72db_d01a_dfb7,
        0xb8e1_afed_6a26_7e96,
        0xba7c_9045_f12c_7f99,
        0x24a1_9947_b391_6cf7,
        0x0801_f2e2_858e_fc16,
        0x6369_20d8_7157_4e69,
    ];

    pub const fn new() -> Self {
        Self {
            hashes: [u16::MAX; 16],
        }
    }

    pub fn update(&mut self, behavior: &str) {
        let bytes = behavior.as_bytes();
        for (slot, &seed) in self.hashes.iter_mut().zip(Self::SEEDS.iter()) {
            let h = xxh3_64_with_seed(bytes, seed);
            let h16 = ((h ^ (h >> 32) ^ (h >> 16)) & 0xffff) as u16;
            if h16 < *slot {
                *slot = h16;
            }
        }
    }

    pub fn from_behaviors<'a>(behaviors: impl IntoIterator<Item = &'a str>) -> Self {
        let mut sig = Self::new();
        for b in behaviors {
            sig.update(b);
        }
        sig
    }

    /// Estimated Jaccard similarity in `[0.0, 1.0]` between two behavioral sets.
    pub fn jaccard_estimate(&self, other: &Self) -> f64 {
        let mut matches = 0u32;
        for (a, b) in self.hashes.iter().zip(other.hashes.iter()) {
            if *a == *b && *a != u16::MAX {
                matches += 1;
            }
        }
        f64::from(matches) / 16.0
    }
}

/// Shadow peer discovery output from behavioral MinHash clustering (`shadow: true`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowPeerCluster {
    pub shadow: bool,
    pub subject: String,
    /// `(peer_subject, estimated_jaccard)` sorted by descending Jaccard.
    pub peers: Vec<(String, f64)>,
}

/// Discover shadow behavioral peers via 16-hash MinHash Jaccard similarity.
pub fn discover_minhash_peers(
    target_subject: &str,
    target_sig: &MinHashSignature,
    population: &[(String, MinHashSignature)],
    min_jaccard: f64,
    max_peers: usize,
) -> ShadowPeerCluster {
    let thresh = if min_jaccard.is_finite() {
        min_jaccard.clamp(0.0, 1.0)
    } else {
        0.25
    };
    let mut peers: Vec<(String, f64)> = population
        .iter()
        .filter(|(name, _)| name != target_subject)
        .filter_map(|(name, sig)| {
            let j = target_sig.jaccard_estimate(sig);
            (j >= thresh).then(|| (name.clone(), j))
        })
        .collect();
    peers.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    peers.truncate(max_peers);
    ShadowPeerCluster {
        shadow: SHADOW_FEATURE_ONLY,
        subject: target_subject.to_string(),
        peers,
    }
}

/// Shadow-only output of the 100-tree pure-Rust Isolation Forest (`shadow: true`).
/// NEVER usable in detection rules — shadow ranker validation feature only.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ShadowIForestScore {
    pub shadow: bool,
    /// Standard Liu et al. (2008) anomaly score in `[0.0, 1.0]` (`> 0.6` anomalous).
    pub iforest_score: f64,
    /// Mean path length across all trees.
    pub avg_path_length: f64,
}

#[derive(Debug, Clone, Copy)]
struct IFNode {
    feature: u16,
    /// `u16::MAX` marks a leaf node; otherwise index of left child (`right = left + 1` or stored).
    left: u16,
    right: u16,
    size: u16,
    split: f32,
}

const _: () = assert!(std::mem::size_of::<IFNode>() <= 16);

#[derive(Debug, Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    fn next_f64(&mut self) -> f64 {
        // Uniform in [0, 1) using top 53 bits.
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    #[inline]
    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

/// Lightweight 100-tree pure-Rust Isolation Forest (`< 1 MiB` RAM, deterministic
/// seeded RNG, shadow-only ranker feature).
#[derive(Debug, Clone)]
pub struct ShadowIsolationForest {
    trees: Vec<Vec<IFNode>>,
    subsample_size: usize,
    feature_dim: usize,
}

impl ShadowIsolationForest {
    pub const DEFAULT_NUM_TREES: usize = 100;
    pub const DEFAULT_SUBSAMPLE: usize = 256;
    pub const DEFAULT_MAX_DEPTH: usize = 8;

    /// Fit a deterministic 100-tree Isolation Forest (`<= 256` subsample, depth 8).
    /// Total RAM footprint is `<= 100 × 511 × 12 B ≈ 613 KiB < 1 MiB`.
    pub fn fit(data: &[Vec<f64>], seed: u64) -> Self {
        Self::fit_with_params(
            data,
            Self::DEFAULT_NUM_TREES,
            Self::DEFAULT_SUBSAMPLE,
            Self::DEFAULT_MAX_DEPTH,
            seed,
        )
    }

    pub fn fit_with_params(
        data: &[Vec<f64>],
        num_trees: usize,
        subsample_size: usize,
        max_depth: usize,
        seed: u64,
    ) -> Self {
        let feature_dim = data.first().map_or(0, Vec::len);
        if data.is_empty() || feature_dim == 0 || num_trees == 0 {
            return Self {
                trees: Vec::new(),
                subsample_size: 0,
                feature_dim,
            };
        }
        let psi = subsample_size.clamp(2, 256).min(data.len());
        let depth_cap = max_depth.clamp(1, 10);
        let mut rng = SplitMix64::new(seed);
        let mut trees = Vec::with_capacity(num_trees);
        let mut all_indices: Vec<usize> = (0..data.len()).collect();

        for _ in 0..num_trees {
            // Partial Fisher-Yates for deterministic subsample without replacement.
            for i in 0..psi {
                let j = i + rng.gen_range(data.len() - i);
                all_indices.swap(i, j);
            }
            let sample = &all_indices[..psi];
            let mut nodes = Vec::with_capacity(psi * 2);
            build_if_tree(data, sample, feature_dim, 0, depth_cap, &mut rng, &mut nodes);
            trees.push(nodes);
        }

        Self {
            trees,
            subsample_size: psi,
            feature_dim,
        }
    }

    /// Approximate heap bytes consumed by the forest (pinned `< 1 MiB` in tests).
    pub fn memory_bytes(&self) -> usize {
        self.trees
            .iter()
            .map(|t| t.capacity() * std::mem::size_of::<IFNode>())
            .sum::<usize>()
            + self.trees.capacity() * std::mem::size_of::<Vec<IFNode>>()
    }

    /// Score a feature vector (`shadow: true` always; `iforest_score ∈ [0.0, 1.0]`).
    pub fn score(&self, point: &[f64]) -> ShadowIForestScore {
        if self.trees.is_empty() || self.subsample_size < 2 || point.len() < self.feature_dim {
            return ShadowIForestScore {
                shadow: SHADOW_FEATURE_ONLY,
                iforest_score: 0.0,
                avg_path_length: 0.0,
            };
        }
        let mut total_path = 0.0_f64;
        for nodes in &self.trees {
            total_path += if_path_length(nodes, point);
        }
        let avg_path = total_path / (self.trees.len() as f64);
        let cn = harmonic_c(self.subsample_size);
        let raw_score = if cn > 0.0 {
            2.0_f64.powf(-avg_path / cn)
        } else {
            0.0
        };
        let clamped = if raw_score.is_finite() {
            raw_score.clamp(0.0, 1.0)
        } else {
            0.0
        };
        ShadowIForestScore {
            shadow: SHADOW_FEATURE_ONLY,
            iforest_score: clamped,
            avg_path_length: avg_path,
        }
    }
}

fn sanitize_f32(v: f64) -> f32 {
    if v.is_finite() {
        v.clamp(-1e30, 1e30) as f32
    } else {
        0.0
    }
}

fn build_if_tree(
    data: &[Vec<f64>],
    indices: &[usize],
    feature_dim: usize,
    depth: usize,
    max_depth: usize,
    rng: &mut SplitMix64,
    nodes: &mut Vec<IFNode>,
) -> u16 {
    let my_idx = nodes.len() as u16;
    if depth >= max_depth || indices.len() <= 1 || nodes.len() >= (u16::MAX as usize - 2) {
        nodes.push(IFNode {
            feature: 0,
            left: u16::MAX,
            right: u16::MAX,
            size: indices.len().min(u16::MAX as usize) as u16,
            split: 0.0,
        });
        return my_idx;
    }

    // Try up to `feature_dim` random features to find one with non-zero spread.
    let mut chosen = None;
    for _ in 0..feature_dim.min(16) {
        let f = rng.gen_range(feature_dim);
        let mut min_v = f32::INFINITY;
        let mut max_v = f32::NEG_INFINITY;
        for &idx in indices {
            let v = data[idx].get(f).copied().map(sanitize_f32).unwrap_or(0.0);
            if v < min_v {
                min_v = v;
            }
            if v > max_v {
                max_v = v;
            }
        }
        if max_v > min_v {
            chosen = Some((f, min_v, max_v));
            break;
        }
    }

    let Some((f, min_v, max_v)) = chosen else {
        nodes.push(IFNode {
            feature: 0,
            left: u16::MAX,
            right: u16::MAX,
            size: indices.len().min(u16::MAX as usize) as u16,
            split: 0.0,
        });
        return my_idx;
    };

    let split = min_v + (rng.next_f64() as f32) * (max_v - min_v);
    let mut left_idx = Vec::with_capacity(indices.len() / 2);
    let mut right_idx = Vec::with_capacity(indices.len() / 2);
    for &idx in indices {
        let v = data[idx].get(f).copied().map(sanitize_f32).unwrap_or(0.0);
        if v < split {
            left_idx.push(idx);
        } else {
            right_idx.push(idx);
        }
    }
    if left_idx.is_empty() || right_idx.is_empty() {
        nodes.push(IFNode {
            feature: 0,
            left: u16::MAX,
            right: u16::MAX,
            size: indices.len().min(u16::MAX as usize) as u16,
            split: 0.0,
        });
        return my_idx;
    }

    // Reserve parent slot, then recurse.
    nodes.push(IFNode {
        feature: f as u16,
        left: u16::MAX,
        right: u16::MAX,
        size: indices.len().min(u16::MAX as usize) as u16,
        split,
    });
    let l = build_if_tree(data, &left_idx, feature_dim, depth + 1, max_depth, rng, nodes);
    let r = build_if_tree(data, &right_idx, feature_dim, depth + 1, max_depth, rng, nodes);
    nodes[my_idx as usize].left = l;
    nodes[my_idx as usize].right = r;
    my_idx
}

fn if_path_length(nodes: &[IFNode], point: &[f64]) -> f64 {
    if nodes.is_empty() {
        return 0.0;
    }
    let mut idx = 0usize;
    let mut depth = 0.0_f64;
    while idx < nodes.len() {
        let node = nodes[idx];
        if node.left == u16::MAX {
            return depth + harmonic_c(usize::from(node.size));
        }
        let v = point
            .get(usize::from(node.feature))
            .copied()
            .map(sanitize_f32)
            .unwrap_or(0.0);
        idx = if v < node.split {
            usize::from(node.left)
        } else {
            usize::from(node.right)
        };
        depth += 1.0;
    }
    depth
}

/// Average path length of unsuccessful search in a BST (`c(n)` from Liu et al. 2008).
fn harmonic_c(n: usize) -> f64 {
    if n <= 1 {
        0.0
    } else if n == 2 {
        1.0
    } else {
        let nf = n as f64;
        const EULER_GAMMA: f64 = 0.577_215_664_901_532_9;
        2.0 * ((nf - 1.0).ln() + EULER_GAMMA) - (2.0 * (nf - 1.0) / nf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ln_gamma_and_log2_sum_exp_are_accurate_and_underflow_free() {
        // Γ(1) = 1 -> ln = 0; Γ(5) = 24 -> ln(24); Γ(0.5) = sqrt(pi).
        assert!(ln_gamma(1.0).abs() < 1e-12);
        assert!((ln_gamma(5.0) - 24.0_f64.ln()).abs() < 1e-12);
        assert!((ln_gamma(0.5) - PI.sqrt().ln()).abs() < 1e-12);

        // Extreme negative log2 terms (would underflow raw f64 at -1075) stay exact.
        let lse = log2_sum_exp(&[-2000.0, -2000.0]);
        assert!((lse - (-1999.0)).abs() < 1e-12, "got {lse}");
        assert_eq!(clamp_bits(f64::NAN), 0.0);
        assert_eq!(clamp_bits(f64::INFINITY), MAX_SURPRISE_BITS);
        assert_eq!(clamp_bits(-5.0), 0.0);
    }

    #[test]
    fn bernoulli_peer_prior_excludes_young_peers_and_caps_hyperactive_bots() {
        // 5 humans active 20 days (0 behavior days) + 1 bot active 365 days (365 behavior days)
        // + 5 newly joined peers (< 14 days, 100% behavior days — poisoning attempt!).
        let mut peers = vec![
            PeerObservation { active_days: 365, behavior_days: 365 }, // hyperactive bot
        ];
        for _ in 0..5 {
            peers.push(PeerObservation { active_days: 20, behavior_days: 0 });
        }
        for _ in 0..5 {
            peers.push(PeerObservation { active_days: 5, behavior_days: 5 }); // < 14d poisoned peers
        }

        // Median eligible active_days = 20. Bot capped to weight 20 instead of 365!
        // Expected peer prior = 20 / (6 * 20) = 1/6 ≈ 0.1667 (NOT 365/465 = 0.78!).
        let p_g = compute_peer_prior(&peers, 1e-4);
        assert!(
            (p_g - (1.0 / 6.0)).abs() < 1e-9,
            "capped peer prior should be ~1/6, got {p_g}"
        );

        // All peers < 14 days -> falls back strictly to reserved floor.
        let young_only = vec![PeerObservation { active_days: 13, behavior_days: 13 }];
        assert!((compute_peer_prior(&young_only, 1e-4) - 1e-4).abs() < 1e-12);

        // Cold-start personal resource (D_s=2, D_{s,b}=2) with alpha clamped to [2, 4]
        // scores < 1.5 bits (not over-surprised) and reports coverage_sufficient = false.
        let cold = bernoulli_occurrence_score(2, 2, 1e-4, 10.0);
        assert!(!cold.coverage_sufficient);
        assert!(cold.surprise_bits < 1.6, "alpha must clamp to <= 4.0: {cold:?}");
    }

    #[test]
    fn novelty_propensity_defeats_padding_and_extreme_n_never_underflows() {
        let mut tracker = NoveltyPropensityTracker::new();
        // First 7 burn-in days have noisy initial discovery (20 new/day) — MUST be excluded!
        for _ in 0..7 {
            tracker.record_active_day(20, 25);
        }
        assert_eq!(tracker.rolling_totals(), (0, 0, 0));

        // Next 28 active days: calm user (~1 new edge out of 20 distinct/day).
        for _ in 0..28 {
            tracker.record_active_day(1, 20);
        }
        assert_eq!(tracker.rolling_totals(), (28, 560, 28));

        // Normal day (1 new out of 20) -> low score.
        let normal = tracker.score_today(20, 1, 0.05, 20.0, 100.0, 1.0);
        // Attack day (15 new out of 20) -> high score.
        let attack = tracker.score_today(20, 15, 0.05, 20.0, 100.0, 1.0);
        // Padding attack (attacker floods 10,000 familiar edges alongside 15 new edges!):
        // Beta-Binomial alone would shrink, but max(BB, GammaPoisson) keeps score HIGH!
        let padded = tracker.score_today(10_000, 15, 0.05, 20.0, 100.0, 1.0);
        assert!(normal < 2.0, "normal={normal}");
        assert!(attack > 10.0, "attack={attack}");
        assert!(
            padded > 10.0,
            "Gamma-Poisson arm must catch padding attack: padded={padded}"
        );

        // Carbon §2.1 #2 extreme stress test: n=5000 overflows raw f64 factorials (>1.8e308),
        // yet log2-space Lanczos + log2_sum_exp returns the exact finite tail (~2.31 bits for
        // x=150 under overdispersed Beta(2,98), and >10 bits for an extreme x=500 spike).
        let extreme_150 = beta_binomial_upper_tail_bits(5_000, 150, 2.0, 98.0);
        assert!(extreme_150.is_finite() && (1.5..=4.0).contains(&extreme_150), "extreme_150={extreme_150}");
        let extreme_500 = beta_binomial_upper_tail_bits(5_000, 500, 2.0, 98.0);
        assert!(
            extreme_500.is_finite() && extreme_500 > 10.0 && extreme_500 <= MAX_SURPRISE_BITS,
            "extreme_500={extreme_500}"
        );

        // Regression test: huge n with x far BELOW the mean must return ~0 bits
        // (via exact lower-tail complement), never falsely saturate at 40 bits!
        let below_mean_bb = beta_binomial_upper_tail_bits(1_000_000, 1, 50.0, 50.0);
        assert!(below_mean_bb < 0.01, "below_mean_bb={below_mean_bb}");
        let below_mean_gp = gamma_poisson_upper_tail_bits(1, 500_000.0, 1.0);
        assert!(below_mean_gp < 0.01, "below_mean_gp={below_mean_gp}");
    }

    #[test]
    fn volume_ring_covers_6_tib_handles_zero_mad_and_catches_slow_drift() {
        // Up to 2^(255/6) - 1 ≈ 6.22 TB (~5.65 TiB) fits in u8 without overflow!
        let five_tib = 5.0 * (1024.0_f64).powi(4);
        let q = log_quantize(five_tib);
        assert!(q == 254, "5 TiB quantized={q}");
        assert!((log_dequantize(q) - five_tib).abs() / five_tib < 0.15);
        assert_eq!(log_quantize(6.2e12), 255);

        // Constant heartbeat workload -> MAD == 0 and IQR == 0, must NOT produce NaN/Inf.
        let mut ring = VolumeRing28::new();
        for _ in 0..20 {
            ring.record_active_day(10_000_000.0, false); // 10 MB steady
        }
        let floor = VolumeFloor {
            sigma_floor: 1.5,
            abs_floor: 50_000_000.0,
            min_ratio_over_median: 2.5,
        };
        let jitter = ring.score(11_000_000.0, floor);
        assert!(jitter.effective_z == 0.0 && jitter.below_floor);
        let spike = ring.score(500_000_000.0, floor);
        assert!(spike.effective_z.is_finite() && spike.effective_z > 10.0);

        // Slow 5%/day drift over 25 days: short window shifts up, but >= 14d lagged anchor
        // catches the drift!
        let mut drift_ring = VolumeRing28::new();
        let mut vol = 20_000_000.0_f64;
        for _ in 0..16 {
            drift_ring.record_active_day(vol, false);
        }
        // Now grow 6% per day for 18 days while freezing anchor once excursion begins.
        for day in 0..18 {
            vol *= 1.06;
            let s = drift_ring.score(vol, floor);
            let freeze = s.drift_z >= 3.0;
            drift_ring.record_active_day(vol, freeze);
            if day == 17 {
                assert!(
                    s.drift_z > 3.0,
                    "lagged anchor must catch slow daily drift: {s:?}"
                );
            }
        }
    }

    #[test]
    fn beta_binomial_ratio_tail_scores_auth_failure_and_waf_spikes() {
        // Historical 2% failure rate (40 / 2000).
        let calm = beta_binomial_ratio_bits(1, 50, 40, 2000, 1.0, 19.0, 200.0, 5);
        assert_eq!(calm, 0.0, "below min_events floor");
        let spray = beta_binomial_ratio_bits(45, 50, 40, 2000, 1.0, 19.0, 200.0, 5);
        assert!(spray > 15.0 && spray <= MAX_SURPRISE_BITS, "spray={spray}");
    }

    #[test]
    fn seasonal_ewma_fast_lane_detects_5min_burst_without_self_poisoning() {
        let mut ewma = SeasonalEwma::five_minute();
        assert_eq!(ewma.num_slots(), 288);
        let slot = ewma.slot_for_minute(9 * 60 + 15);
        // 14 calm days at ~10 req/5m.
        for _ in 0..14 {
            let z = ewma.score_and_update(slot, 10.0, 5, 25.0, true);
            assert_eq!(z, 0.0);
        }
        // Sudden minute-scale burst: 500 req/5m (score-before-learn, learn=false during alert).
        let burst_z = ewma.score_and_update(slot, 500.0, 5, 25.0, false);
        assert!(burst_z > 5.0 && burst_z <= MAX_SURPRISE_BITS, "burst_z={burst_z}");
        // Even if learned once, capped step prevents next burst from disappearing.
        let _ = ewma.score_and_update(slot, 500.0, 5, 25.0, true);
        let second_z = ewma.score(slot, 500.0, 5, 25.0);
        assert!(second_z > 3.0, "capped update must resist single-burst poisoning: {second_z}");
    }

    #[test]
    fn privileged_budget_caps_at_64_and_graduates_only_on_verified_benign() {
        let mut budget = PrivilegedNoveltyBudget::new();
        for i in 0..MAX_PRIVILEGED_NOVELTY_TRIPLES {
            let t = PrivilegedTriple::new("iam:policy_write", "acct-1", format!("role-{i}"));
            assert_eq!(
                budget.observe(t, 10),
                PrivilegedObservationOutcome::NewCapabilityExpansion {
                    unreviewed_count: i + 1
                }
            );
        }
        assert!(!budget.privileged_budget_saturated);
        assert_eq!(budget.unreviewed_len(), 64);

        // 65th distinct unreviewed triple latches saturation ONCE.
        let t65 = PrivilegedTriple::new("iam:policy_write", "acct-1", "role-64");
        assert_eq!(budget.observe(t65, 10), PrivilegedObservationOutcome::BudgetSaturated);
        assert!(budget.privileged_budget_saturated);
        assert_eq!(budget.unreviewed_len(), 64);

        // 66th does NOT re-emit saturation spam or grow RAM.
        let t66 = PrivilegedTriple::new("iam:policy_write", "acct-1", "role-65");
        assert_eq!(
            budget.observe(t66, 10),
            PrivilegedObservationOutcome::AlreadyPendingUnreviewed
        );
        assert_eq!(budget.unreviewed_len(), 64);

        // AI-only unverified closure MUST NOT graduate triples!
        let target = vec![PrivilegedTriple::new("iam:policy_write", "acct-1", "role-0")];
        assert_eq!(budget.graduate_on_verified_benign(&target, false), 0);
        assert_eq!(budget.unreviewed_len(), 64);
        assert!(budget.privileged_budget_saturated);

        // Human/server-verified benign closure atomically graduates and clears saturation.
        assert_eq!(budget.graduate_on_verified_benign(&target, true), 1);
        assert_eq!(budget.unreviewed_len(), 63);
        assert_eq!(budget.trusted_len(), 1);
        assert!(!budget.privileged_budget_saturated);
        assert_eq!(
            budget.observe(target[0].clone(), 11),
            PrivilegedObservationOutcome::AlreadyTrusted
        );
    }

    #[test]
    fn lagged_cusum_and_half_speed_maturity_guard_against_slow_poisoning() {
        let mut cusum = LaggedCusum::new(0.5, 3.0);
        for _ in 0..14 {
            assert_eq!(cusum.step(10.0, 2.0, 5.0), 0.0);
        }
        assert_eq!(cusum.reference_mean(), Some(10.0));
        // Sustained elevation triggers excursion and freezes lagged reference at 10.0.
        for _ in 0..5 {
            cusum.step(16.0, 2.0, 5.0);
        }
        assert!(cusum.excursion_active);
        assert_eq!(cusum.reference_mean(), Some(10.0));

        // Half-speed unreviewed edge maturity (ignores out-of-order / duplicate days).
        let mut edge = UnreviewedEdgeMaturity::default();
        for day in 1..=6 {
            edge.observe_day(day, true, 3.0);
        }
        assert_eq!(edge.first_seen_day, Some(1));
        assert!((edge.effective_days - 3.0).abs() < 1e-6);
        assert_eq!(edge.matured_unreviewed_30d(6), 1);

        // Out-of-order / duplicate day replays must NOT inflate `effective_days`!
        edge.observe_day(4, true, 3.0);
        edge.observe_day(6, true, 3.0);
        edge.observe_day(2, false, 3.0);
        assert!((edge.effective_days - 3.0).abs() < 1e-6);
        assert_eq!(edge.last_seen_day, Some(6));
    }

    #[test]
    fn extreme_finite_inputs_never_produce_nan_inf_or_loop_hangs() {
        // Extreme finite alpha/beta overflowing `alpha + beta` or `ln_gamma` return 0.0 cleanly.
        assert_eq!(beta_binomial_upper_tail_bits(100, 10, 1e308, 1e308), 0.0);
        assert_eq!(beta_binomial_upper_tail_bits(100, 10, f64::MAX, 1.0), 0.0);
        assert_eq!(gamma_poisson_upper_tail_bits(10, 1e308, 1.0), 0.0);
        assert_eq!(gamma_poisson_upper_tail_bits(10, f64::MAX, f64::MAX), 0.0);
        // Very large `rate_c` with finite `shape_r` yields near-zero expected mean
        // -> well-defined finite clamped surprise bits (no NaN/Inf/loop hang).
        let huge_rate_bits = gamma_poisson_upper_tail_bits(10, 1.0, f64::MAX);
        assert!(huge_rate_bits.is_finite() && (0.0..=MAX_SURPRISE_BITS).contains(&huge_rate_bits));

        // ShadowIsolationForest clamps extreme finite values (`1e100`) to `[-1e30, 1e30]`
        // before `f32` conversion so splits never overflow to `Inf`/`NaN`.
        let mut data = vec![vec![0.0, 0.0]; 32];
        data.push(vec![1e100, -1e100]);
        let forest = ShadowIsolationForest::fit(&data, 42);
        let s = forest.score(&[1e100, -1e100]);
        assert!(s.iforest_score.is_finite() && (0.0..=1.0).contains(&s.iforest_score));
        assert!(s.avg_path_length.is_finite());
    }

    #[test]
    fn trigram_perplexity_and_entropy_separate_benign_from_dga() {
        let benign_domains = [
            "api.github.com",
            "login.microsoftonline.com",
            "payments-prod.acme.com",
            "console.cloud.google.com",
        ];
        let dga_domains = [
            "xj9q2kz7v4m8p1w.biz",
            "qzxjvkmpwtrb8391.top",
            "k7z3x9q2v5w8j4m1.xyz",
        ];

        let max_benign = benign_domains
            .iter()
            .map(|d| lexical_perplexity_bits(d))
            .fold(0.0_f64, f64::max);
        let min_dga = dga_domains
            .iter()
            .map(|d| lexical_perplexity_bits(d))
            .fold(f64::INFINITY, f64::min);
        assert!(
            min_dga > max_benign + 1.5,
            "DGA perplexity ({min_dga:.2}) must clearly exceed benign ({max_benign:.2})"
        );
        assert!(shannon_entropy_bits("aaaaaaaaaa") < 0.01);
        assert!(shannon_entropy_bits("aB3$kL9!pQ2@zX7#mN5%vR8&") > 4.2);
    }

    #[test]
    fn shadow_ml_features_are_tagged_shadow_and_bounded() {
        // 1. Kill-chain Markov.
        let mut km = KillChainMarkov::default();
        let mut actor = ActorSequenceState::default();
        let s_login = KillChainMarkov::state_id("auth:login");
        let s_read = KillChainMarkov::state_id("data:read");
        let s_tamper = KillChainMarkov::state_id("audit:tamper");
        for i in 0..50u64 {
            km.observe_actor_event(&mut actor, s_login, i * 2, true);
            km.observe_actor_event(&mut actor, s_read, i * 2 + 1, true);
        }
        let common = km.score_transition(s_login, s_read);
        let rare = km.score_transition(s_login, s_tamper);
        assert!(common.shadow && rare.shadow);
        assert!(rare.sequence_transition_bits > common.sequence_transition_bits + 4.0);

        // 2. MinHash 32-byte peer clustering.
        assert_eq!(std::mem::size_of::<MinHashSignature>(), 32);
        let alice = MinHashSignature::from_behaviors(["s3:get", "ec2:describe", "git:pull", "okta:login"]);
        let bob = MinHashSignature::from_behaviors(["s3:get", "ec2:describe", "git:pull", "okta:login"]);
        let carol = MinHashSignature::from_behaviors(["iam:delete", "kms:decrypt", "k8s:exec", "waf:block"]);
        assert!((alice.jaccard_estimate(&bob) - 1.0).abs() < 1e-9);
        assert!(alice.jaccard_estimate(&carol) < 0.3);
        let cluster = discover_minhash_peers(
            "alice",
            &alice,
            &[("alice".into(), alice), ("bob".into(), bob), ("carol".into(), carol)],
            0.5,
            5,
        );
        assert!(cluster.shadow);
        assert_eq!(cluster.peers.len(), 1);
        assert_eq!(cluster.peers[0].0, "bob");

        // 3. Deterministic 100-tree Isolation Forest (< 1 MiB RAM).
        let mut train = Vec::new();
        for i in 0..200 {
            let x = (i % 10) as f64 * 0.1;
            let y = (i / 10) as f64 * 0.05;
            train.push(vec![x, y, 1.0 + x * 0.2]);
        }
        let forest_a = ShadowIsolationForest::fit(&train, 42);
        let forest_b = ShadowIsolationForest::fit(&train, 42);
        assert!(
            forest_a.memory_bytes() < 1024 * 1024,
            "100-tree forest RAM must stay < 1 MiB, got {} B",
            forest_a.memory_bytes()
        );
        let normal = forest_a.score(&[0.5, 0.5, 1.1]);
        let normal_b = forest_b.score(&[0.5, 0.5, 1.1]);
        let outlier = forest_a.score(&[50.0, 50.0, 99.0]);
        assert!(normal.shadow && outlier.shadow);
        assert_eq!(normal.iforest_score, normal_b.iforest_score, "seeded forest must be deterministic");
        assert!(
            outlier.iforest_score > 0.60
                && normal.iforest_score < 0.55
                && outlier.iforest_score > normal.iforest_score + 0.10,
            "outlier ({:.3}) should score clearly higher than normal ({:.3})",
            outlier.iforest_score,
            normal.iforest_score
        );
        // NaN/Inf inputs never panic or produce NaN.
        let nan_res = forest_a.score(&[f64::NAN, f64::INFINITY, f64::NEG_INFINITY]);
        assert!(nan_res.iforest_score.is_finite());
    }
}
