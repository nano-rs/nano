// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-source rolling 14-day volume baselines for SIEM Health ingestion scoring.
//!
//! Comparing only the last 24 hours against the prior 24 hours triggers false
//! silent-source alarms and percentage-drop penalties on low-volume feeds
//! (e.g. `audit` swinging 190 -> 89 or going quiet for a day) and naturally
//! intermittent sources (weekly jobs, infrequent admin logs).
//!
//! This module computes a pure, deterministic baseline over up to 14 prior
//! completed 24-hour buckets (shared identically by both ClickHouse and
//! `nano/spool`) so steady high-volume feeds still alert immediately on an
//! outage while low-volume and intermittent feeds are evaluated against their
//! own operating range and normal quiet-gap tolerance.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use super::types::SourceVolumeMetric;

/// Number of prior completed 24-hour buckets included in each source's baseline.
pub const BASELINE_WINDOW_DAYS: usize = 14;

/// Median daily volume below which a regularly active source is treated as
/// `LowVolume` (small absolute changes produce large percentage swings).
pub const LOW_VOLUME_MEDIAN_THRESHOLD: u64 = 2_000;

/// Minimum prior/median daily volume required to flag a source in `Learning`
/// cadence (insufficient multi-day history) as unexpectedly silent on a 0-event day.
pub const LEARNING_SILENT_MIN_PRIOR_24H: u64 = 500;

/// Minimum quiet-day tolerance granted to `LowVolume` and `Intermittent` feeds
/// before flagging them as unexpectedly silent.
pub const MIN_TOLERATED_QUIET_DAYS: u8 = 2;

/// Observed behavioral cadence of a log source over its trailing baseline window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceCadence {
    /// Active nearly every day (>= 85% of days since first seen in the window)
    /// with median >= `LOW_VOLUME_MEDIAN_THRESHOLD`.
    Steady,
    /// Active regularly with no prior quiet gaps, but median daily volume is
    /// below `LOW_VOLUME_MEDIAN_THRESHOLD`, where percentage swings are noisy.
    LowVolume,
    /// Routinely has 0-event 24h windows in its recent history (bursty/sporadic).
    Intermittent,
    /// Too little multi-day history (< 3 observed days since first seen, or
    /// fewer than 2 active prior days) to establish a cadence reliably.
    Learning,
}

/// Per-source 14-day behavioral baseline attached to [`super::types::SourceVolumeMetric`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceVolumeBaseline {
    /// Number of prior completed 24h buckets observed for this deployment (0..=14).
    pub baseline_days: u8,
    /// Number of prior 24h buckets in the baseline window where this source had > 0 events.
    pub active_days: u8,
    /// Median daily event count across active prior days (0 if no active prior days).
    pub median_daily: u64,
    /// Median Absolute Deviation (MAD) across active prior days.
    pub mad_daily: u64,
    /// Minimum daily count observed on active prior days (0 if none).
    pub min_active_daily: u64,
    /// Maximum daily count observed in the prior baseline window.
    pub max_daily: u64,
    /// Longest consecutive run of 0-event days observed strictly between prior
    /// active days in the baseline window.
    pub max_normal_quiet_days: u8,
    /// Consecutive 0-event days ending with today (0 if `count_24h > 0`, 1 if silent
    /// today after activity yesterday, etc.).
    pub current_quiet_days: u8,
    /// Classified behavioral cadence of this source.
    pub cadence: SourceCadence,
    /// True when `count_24h` is statistically anomalous compared to this source's
    /// baseline (either `unexpectedly_silent` or a severe drop below normal operating
    /// range on a `Steady` / high-volume `Learning` source).
    pub anomalous_drop: bool,
    /// True when this source has gone silent beyond its expected cadence tolerance.
    pub unexpectedly_silent: bool,
    /// Concise human-readable summary for UI tooltips and AI analyst grounding.
    pub assessment: String,
}

fn median_u64(sorted: &[u64]) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        // Overflow-safe midpoint.
        sorted[mid - 1] + (sorted[mid] - sorted[mid - 1]) / 2
    }
}

/// Day-over-day percentage change from `count_prior_24h` to `count_24h`.
pub fn compute_change_pct(count_24h: u64, count_prior_24h: u64) -> f64 {
    if count_prior_24h > 0 {
        ((count_24h as f64 - count_prior_24h as f64) / count_prior_24h as f64) * 100.0
    } else if count_24h > 0 {
        100.0
    } else {
        0.0
    }
}

/// Assemble `(source_volumes, silent_sources)` identically across ClickHouse and `nano/spool`.
///
/// - Rows with `count_24h == 0 && count_prior_24h == 0` are omitted unless their baseline
///   marks them `unexpectedly_silent` (so ancient >15d dead sources never show up as green
///   `Learning` rows).
/// - When `include_multiday_silent` is `true`, any source present in `baselines` (but absent
///   from `recent_rows`) that has crossed its silence tolerance is appended to both
///   `source_volumes` and `silent_sources`. Passing `false` when the 48h query failed ensures
///   a transient query failure cannot flag the fleet silent.
pub fn assemble_source_volumes(
    recent_rows: impl IntoIterator<Item = (String, u64, u64)>,
    baselines: Option<&BTreeMap<String, SourceVolumeBaseline>>,
    include_multiday_silent: bool,
) -> (Vec<SourceVolumeMetric>, Vec<String>) {
    let mut source_volumes = Vec::new();
    let mut silent_sources = Vec::new();
    let mut seen_sources = HashSet::new();

    for (source_type, count_24h, count_prior_24h) in recent_rows {
        let baseline = baselines.and_then(|map| map.get(&source_type).cloned());
        if count_24h == 0
            && count_prior_24h == 0
            && !baseline.as_ref().is_some_and(|b| b.unexpectedly_silent)
        {
            continue;
        }
        let change_pct = compute_change_pct(count_24h, count_prior_24h);
        let is_silent = match &baseline {
            Some(b) => b.unexpectedly_silent,
            None => count_24h == 0 && count_prior_24h > 0,
        };
        if is_silent {
            silent_sources.push(source_type.clone());
        }
        seen_sources.insert(source_type.clone());
        source_volumes.push(SourceVolumeMetric {
            source_type,
            count_24h,
            count_prior_24h,
            change_pct,
            baseline,
        });
    }

    if include_multiday_silent {
        if let Some(map) = baselines {
            for (source_type, baseline) in map {
                if seen_sources.contains(source_type) || !baseline.unexpectedly_silent {
                    continue;
                }
                silent_sources.push(source_type.clone());
                source_volumes.push(SourceVolumeMetric {
                    source_type: source_type.clone(),
                    count_24h: 0,
                    count_prior_24h: 0,
                    change_pct: 0.0,
                    baseline: Some(baseline.clone()),
                });
            }
        }
    }

    (source_volumes, silent_sources)
}

/// Compute a source's baseline classification and anomaly flags from:
/// - `count_24h`: events in the current `[now - 24h, now)` window
/// - `prior_daily_counts`: 14 prior completed 24h buckets ordered oldest -> newest
///   (index `13` is `[now - 48h, now - 24h)`, i.e. `count_prior_24h`)
/// - `observed_history_days`: how many prior completed 24h days of telemetry exist
///   for this deployment (clamped to `0..=14`).
pub fn compute_source_baseline(
    count_24h: u64,
    prior_daily_counts: &[u64; BASELINE_WINDOW_DAYS],
    observed_history_days: u8,
) -> SourceVolumeBaseline {
    let baseline_days_usize = (observed_history_days as usize).min(BASELINE_WINDOW_DAYS);
    let slice = &prior_daily_counts[BASELINE_WINDOW_DAYS - baseline_days_usize..];
    let count_prior_24h = slice.last().copied().unwrap_or(0);

    let mut active_values: Vec<u64> = slice.iter().copied().filter(|&c| c > 0).collect();
    let active_days = active_values.len() as u8;
    active_values.sort_unstable();

    let median_daily = median_u64(&active_values);
    let min_active_daily = active_values.first().copied().unwrap_or(0);
    let max_daily = active_values.last().copied().unwrap_or(0);

    let mut abs_devs: Vec<u64> = active_values
        .iter()
        .map(|&v| v.abs_diff(median_daily))
        .collect();
    abs_devs.sort_unstable();
    let mad_daily = median_u64(&abs_devs);

    // Measure cadence starting from the source's first active day in the window so a
    // recently onboarded source isn't penalized for empty days before it existed.
    let first_active_idx = slice.iter().position(|&c| c > 0);
    let effective_slice = match first_active_idx {
        Some(idx) => &slice[idx..],
        None => &[],
    };
    let effective_days = effective_slice.len();

    // Longest consecutive 0-event run strictly between prior active days (excluding any
    // current ongoing trailing silence at the very end so an active outage isn't counted
    // as a "normal" historical quiet gap!).
    let last_active_in_effective = effective_slice.iter().rposition(|&c| c > 0);
    let interior_slice = match last_active_in_effective {
        Some(last_idx) => &effective_slice[..=last_idx],
        None => &[],
    };
    let mut max_normal_quiet_days: u8 = 0;
    let mut cur_run: u8 = 0;
    for &c in interior_slice {
        if c == 0 {
            cur_run = cur_run.saturating_add(1);
            if cur_run > max_normal_quiet_days {
                max_normal_quiet_days = cur_run;
            }
        } else {
            cur_run = 0;
        }
    }

    // Current consecutive 0-event days ending with today.
    let current_quiet_days: u8 = if count_24h > 0 || first_active_idx.is_none() {
        0
    } else {
        let trailing_prior_zeros = effective_slice
            .iter()
            .rev()
            .take_while(|&&c| c == 0)
            .count() as u8;
        1u8.saturating_add(trailing_prior_zeros)
    };

    // Active ratio over the interior/observed span since first seen (excluding an ongoing
    // current outage when checking if it was historically intermittent, while still
    // measuring prior completed quiet days if today is active).
    let historical_span = if count_24h == 0 && !interior_slice.is_empty() {
        interior_slice.len()
    } else {
        effective_days
    };
    let active_ratio = if historical_span > 0 {
        active_days as f64 / historical_span as f64
    } else {
        0.0
    };

    // High-volume sources require genuine intermittency (`active_ratio < 0.85`) to leave
    // `Steady`, so a single 1-day outage or maintenance window in a 14-day span (13/14 = 93%)
    // does not demote a production feed to `Intermittent` and disarm alerting for 2 weeks.
    // Low-volume sources with any normal quiet gap (or <85% active) classify as `Intermittent`.
    let cadence = if historical_span < 3 || active_days < 2 {
        SourceCadence::Learning
    } else if median_daily >= LOW_VOLUME_MEDIAN_THRESHOLD {
        if active_ratio < 0.85 {
            SourceCadence::Intermittent
        } else {
            SourceCadence::Steady
        }
    } else if max_normal_quiet_days >= 1 || active_ratio < 0.85 {
        SourceCadence::Intermittent
    } else {
        SourceCadence::LowVolume
    };

    // Note on window limit: when `max_normal_quiet_days >= 7` (e.g., weekly/biweekly batch
    // jobs), `quiet_tolerance` clamps to `BASELINE_WINDOW_DAYS` (14), which intentionally
    // prevents false silence alarms within a 14-day lookback because a second missed cycle
    // cannot be proven from 14 days of history.
    let quiet_tolerance = max_normal_quiet_days
        .saturating_mul(2)
        .max(MIN_TOLERATED_QUIET_DAYS)
        .min(BASELINE_WINDOW_DAYS as u8);

    let (unexpectedly_silent, anomalous_drop, assessment) = match cadence {
        SourceCadence::Steady => {
            if count_24h == 0 {
                (
                    true,
                    true,
                    format!(
                        "steady source (median {median_daily}/day, active {active_days}/{historical_span}d) went silent for {current_quiet_days}d"
                    ),
                )
            } else {
                // Robust lower operating floor: require >50% below median AND either:
                // - below the minimum of (median - max(3*MAD, 45% of median), half robust min),
                //   using the 2nd-smallest active day when >=5 active days exist so a single
                //   partial onboarding day cannot poison the floor, OR
                // - an extreme collapse (<10% of median, >90% drop), which still fires even
                //   when bimodal traffic pushes 3*MAD >= median (`stat_floor == 0`).
                let mad_band = mad_daily
                    .saturating_mul(3)
                    .max(median_daily.saturating_mul(45) / 100);
                let stat_floor = median_daily.saturating_sub(mad_band);
                let robust_min_daily = if active_values.len() >= 5 {
                    active_values[1]
                } else {
                    min_active_daily
                };
                let hist_floor = robust_min_daily / 2;
                let drop_floor = stat_floor.min(hist_floor);
                let extreme_collapse_floor = median_daily / 10;
                let is_drop = count_24h.saturating_mul(2) < median_daily
                    && (count_24h < drop_floor || count_24h < extreme_collapse_floor);
                if is_drop {
                    (
                        false,
                        true,
                        format!(
                            "steady source dropped to {count_24h} vs {baseline_days_usize}d median {median_daily}/day (min {min_active_daily}/day)"
                        ),
                    )
                } else {
                    (
                        false,
                        false,
                        format!(
                            "steady source within normal range ({baseline_days_usize}d median {median_daily}/day)"
                        ),
                    )
                }
            }
        }
        SourceCadence::LowVolume => {
            if count_24h == 0 {
                if current_quiet_days > quiet_tolerance {
                    (
                        true,
                        true,
                        format!(
                            "low-volume source (median {median_daily}/day) silent for {current_quiet_days}d (exceeds {quiet_tolerance}d tolerance)"
                        ),
                    )
                } else {
                    (
                        false,
                        false,
                        format!(
                            "low-volume source (median {median_daily}/day) quiet for {current_quiet_days}d (within {quiet_tolerance}d tolerance)"
                        ),
                    )
                }
            } else {
                (
                    false,
                    false,
                    format!(
                        "low-volume source within normal variance ({baseline_days_usize}d median {median_daily}/day, range {min_active_daily}..{max_daily})"
                    ),
                )
            }
        }
        SourceCadence::Intermittent => {
            if count_24h == 0 {
                if current_quiet_days > quiet_tolerance {
                    (
                        true,
                        true,
                        format!(
                            "intermittent source (active {active_days}/{historical_span}d, normal quiet <= {max_normal_quiet_days}d) silent for {current_quiet_days}d"
                        ),
                    )
                } else {
                    (
                        false,
                        false,
                        format!(
                            "intermittent source (active {active_days}/{historical_span}d) quiet for {current_quiet_days}d (normal up to {quiet_tolerance}d)"
                        ),
                    )
                }
            } else {
                (
                    false,
                    false,
                    format!(
                        "intermittent source active ({count_24h} events; active {active_days}/{historical_span}d, median {median_daily}/active day)"
                    ),
                )
            }
        }
        SourceCadence::Learning => {
            // Use `count_prior_24h.max(median_daily)` so a newly onboarded high-volume source
            // that stays dead on day 2+ (after `count_prior_24h` drops to 0) does NOT self-clear.
            let reference_vol = count_prior_24h.max(median_daily);
            if count_24h == 0 && active_days > 0 && reference_vol >= LEARNING_SILENT_MIN_PRIOR_24H {
                (
                    true,
                    true,
                    format!(
                        "new high-volume source (median {median_daily}/day, prior 24h {count_prior_24h}) silent for {current_quiet_days}d"
                    ),
                )
            } else if count_24h == 0 {
                (
                    false,
                    false,
                    format!(
                        "learning low-volume source (median {median_daily}/day, prior 24h {count_prior_24h}); insufficient baseline to treat short silence as outage"
                    ),
                )
            } else if reference_vol >= LOW_VOLUME_MEDIAN_THRESHOLD
                && count_24h.saturating_mul(2) < reference_vol
            {
                (
                    false,
                    true,
                    format!(
                        "learning source dropped >50% ({reference_vol} -> {count_24h}) while establishing baseline"
                    ),
                )
            } else {
                (
                    false,
                    false,
                    format!(
                        "learning baseline ({active_days} prior active day(s) observed)"
                    ),
                )
            }
        }
    };

    SourceVolumeBaseline {
        baseline_days: baseline_days_usize as u8,
        active_days,
        median_daily,
        mad_daily,
        min_active_daily,
        max_daily,
        max_normal_quiet_days,
        current_quiet_days,
        cadence,
        anomalous_drop,
        unexpectedly_silent,
        assessment,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kestrel_low_volume_cloudflare_and_audit_swings_are_not_anomalous() {
        // cloudflare: ~1,200/day steady low-volume, drops 1,699 -> 522 (-69%)
        let cf_prior = [
            900, 1100, 1300, 1250, 800, 1400, 1150, 1050, 1600, 950, 1200, 1350, 1500, 1699,
        ];
        let cf = compute_source_baseline(522, &cf_prior, 14);
        assert_eq!(cf.cadence, SourceCadence::LowVolume);
        assert!(!cf.unexpectedly_silent);
        assert!(!cf.anomalous_drop);

        // audit: ~140/day low-volume, drops 190 -> 89 (-53%)
        let audit_prior = [
            120, 145, 95, 160, 130, 110, 180, 140, 125, 150, 170, 135, 160, 190,
        ];
        let audit = compute_source_baseline(89, &audit_prior, 14);
        assert_eq!(audit.cadence, SourceCadence::LowVolume);
        assert!(!audit.unexpectedly_silent);
        assert!(!audit.anomalous_drop);
    }

    #[test]
    fn low_volume_feed_tolerates_short_quiet_gap_then_alerts_on_sustained_outage() {
        // Active daily at ~150/day, goes quiet 1 day -> tolerated (<= 2d).
        let daily_14 = [150; 14];
        let day1 = compute_source_baseline(0, &daily_14, 14);
        assert_eq!(day1.cadence, SourceCadence::LowVolume);
        assert_eq!(day1.current_quiet_days, 1);
        assert!(!day1.unexpectedly_silent);
        assert!(!day1.anomalous_drop);

        // Quiet for 2 days (yesterday=0, today=0) -> still within 2d tolerance.
        let mut day2_prior = [150; 14];
        day2_prior[13] = 0;
        let day2 = compute_source_baseline(0, &day2_prior, 14);
        assert_eq!(day2.cadence, SourceCadence::LowVolume);
        assert_eq!(day2.current_quiet_days, 2);
        assert!(!day2.unexpectedly_silent);

        // Quiet for 3 consecutive days (2 prior zeros + today=0) -> REAL outage!
        let mut day3_prior = [150; 14];
        day3_prior[12] = 0;
        day3_prior[13] = 0;
        let day3 = compute_source_baseline(0, &day3_prior, 14);
        assert_eq!(day3.cadence, SourceCadence::LowVolume);
        assert_eq!(day3.current_quiet_days, 3);
        assert!(day3.unexpectedly_silent);
        assert!(day3.anomalous_drop);
    }

    #[test]
    fn steady_high_volume_source_alerts_immediately_on_silence_or_severe_drop() {
        let steady_prior = [
            78_000, 81_000, 79_500, 77_000, 80_200, 76_500, 79_000, 82_000, 78_500, 80_100,
            79_200, 77_800, 81_300, 79_000,
        ];
        // Normal day-over-day variance (75,000) -> healthy
        let ok = compute_source_baseline(75_000, &steady_prior, 14);
        assert_eq!(ok.cadence, SourceCadence::Steady);
        assert!(!ok.unexpectedly_silent);
        assert!(!ok.anomalous_drop);

        // Severe drop (12,000 vs ~79,000 median) -> anomalous_drop
        let drop = compute_source_baseline(12_000, &steady_prior, 14);
        assert_eq!(drop.cadence, SourceCadence::Steady);
        assert!(!drop.unexpectedly_silent);
        assert!(drop.anomalous_drop);

        // Total silence (0 events) -> immediately unexpectedly_silent
        let silent = compute_source_baseline(0, &steady_prior, 14);
        assert_eq!(silent.cadence, SourceCadence::Steady);
        assert_eq!(silent.current_quiet_days, 1);
        assert!(silent.unexpectedly_silent);
        assert!(silent.anomalous_drop);
    }

    #[test]
    fn single_historical_outage_does_not_demote_steady_source_to_intermittent() {
        // P1 #3: 13/14 active days (1 interior outage day) at 80k/day must stay Steady,
        // NOT flip to Intermittent and suppress a repeat outage or drop for 14 days.
        let mut prior = [80_000; 14];
        prior[7] = 0;

        let repeat_outage = compute_source_baseline(0, &prior, 14);
        assert_eq!(repeat_outage.cadence, SourceCadence::Steady);
        assert!(repeat_outage.unexpectedly_silent);

        let drop = compute_source_baseline(10_000, &prior, 14);
        assert_eq!(drop.cadence, SourceCadence::Steady);
        assert!(drop.anomalous_drop);

        // Adjacent-day transition consistency: `[80k*13, 0]` today -> `[80k*12, 0, 80k]` tomorrow.
        let mut recovered_yesterday = [80_000; 14];
        recovered_yesterday[13] = 0;
        let day_a = compute_source_baseline(80_000, &recovered_yesterday, 14);
        let mut next_day = [80_000; 14];
        next_day[12] = 0;
        let day_b = compute_source_baseline(80_000, &next_day, 14);
        assert_eq!(day_a.cadence, SourceCadence::Steady);
        assert_eq!(day_b.cadence, SourceCadence::Steady);
    }

    #[test]
    fn steady_drop_detection_resists_partial_onboarding_day_and_bimodal_collapse() {
        // P1 #5a: single partial onboarding day (40 events) followed by 13 days at 80k/day
        // must NOT poison `hist_floor` and hide a 99.4% drop to 500/day.
        let mut partial_day_prior = [80_000; 14];
        partial_day_prior[0] = 40;
        let drop = compute_source_baseline(500, &partial_day_prior, 14);
        assert_eq!(drop.cadence, SourceCadence::Steady);
        assert!(drop.anomalous_drop, "partial onboarding day must not mask 99.4% drop");

        // P1 #5b: bimodal weekday/weekend traffic where 3*MAD >= median (`stat_floor == 0`):
        // normal weekend low (10k) stays healthy, but >90% collapse (1 event) still flags!
        let bimodal = [
            10_000, 10_000, 90_000, 90_000, 90_000, 90_000, 90_000,
            10_000, 10_000, 10_000, 10_000, 10_000, 90_000, 90_000,
        ];
        let normal_weekend = compute_source_baseline(10_000, &bimodal, 14);
        assert_eq!(normal_weekend.cadence, SourceCadence::Steady);
        assert!(!normal_weekend.anomalous_drop);

        let collapse = compute_source_baseline(1, &bimodal, 14);
        assert_eq!(collapse.cadence, SourceCadence::Steady);
        assert!(collapse.anomalous_drop, "extreme >90% collapse must still flag even when stat_floor == 0");
    }

    #[test]
    fn intermittent_source_scales_quiet_tolerance_from_normal_gaps() {
        // Bursty source with normal 3-day quiet gaps between sends.
        let prior = [
            0, 0, 500, 0, 0, 0, 420, 0, 0, 610, 0, 0, 0, 380,
        ];
        let quiet_1d = compute_source_baseline(0, &prior, 14);
        assert_eq!(quiet_1d.cadence, SourceCadence::Intermittent);
        assert_eq!(quiet_1d.max_normal_quiet_days, 3);
        assert_eq!(quiet_1d.current_quiet_days, 1);
        assert!(!quiet_1d.unexpectedly_silent);

        // Silent for 7 consecutive days (> 2 * 3 = 6d tolerance) -> unexpectedly_silent!
        let prior_dead = [
            500, 0, 0, 0, 420, 0, 0, 610, 0, 0, 0, 0, 0, 0,
        ];
        let dead = compute_source_baseline(0, &prior_dead, 14);
        assert_eq!(dead.cadence, SourceCadence::Intermittent);
        assert_eq!(dead.max_normal_quiet_days, 3);
        assert_eq!(dead.current_quiet_days, 7);
        assert!(dead.unexpectedly_silent);
    }

    #[test]
    fn newly_onboarded_source_ignores_pre_onboarding_zeros() {
        // Onboarded 4 days ago, steady at 50k/day every day since.
        let prior = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 48_000, 51_000, 49_500, 50_200];
        let res = compute_source_baseline(0, &prior, 14);
        assert_eq!(res.cadence, SourceCadence::Steady);
        assert_eq!(res.max_normal_quiet_days, 0);
        assert!(res.unexpectedly_silent);
        assert!(
            res.assessment.contains("active 4/4d"),
            "assessment should report effective span, not 4/14d: {}",
            res.assessment
        );
    }

    #[test]
    fn learning_source_ignores_tiny_noise_and_does_not_self_clear_on_day2_outage() {
        let mut tiny = [0; 14];
        tiny[13] = 5;
        let res_tiny = compute_source_baseline(0, &tiny, 1);
        assert_eq!(res_tiny.cadence, SourceCadence::Learning);
        assert!(!res_tiny.unexpectedly_silent);

        // Day 1 of outage on new high-volume feed
        let mut big = [0; 14];
        big[13] = 5_000;
        let res_big = compute_source_baseline(0, &big, 1);
        assert_eq!(res_big.cadence, SourceCadence::Learning);
        assert!(res_big.unexpectedly_silent);

        // P1 #4: Day 2 of outage (`prior = [..., 50_000, 50_000, 0]`, `count_24h = 0`)
        // must STAY `unexpectedly_silent` instead of self-clearing!
        let mut big_day2 = [0; 14];
        big_day2[11] = 50_000;
        big_day2[12] = 50_000;
        big_day2[13] = 0;
        let res_day2 = compute_source_baseline(0, &big_day2, 14);
        assert_eq!(res_day2.cadence, SourceCadence::Learning);
        assert_eq!(res_day2.current_quiet_days, 2);
        assert!(res_day2.unexpectedly_silent, "day-2 outage on Learning feed must not self-clear");

        // P3 #15: observed_history_days == 0 does not read outside `slice`
        let res_zero_hist = compute_source_baseline(0, &big, 0);
        assert_eq!(res_zero_hist.cadence, SourceCadence::Learning);
        assert_eq!(res_zero_hist.active_days, 0);
        assert!(!res_zero_hist.unexpectedly_silent);
    }

    #[test]
    fn assemble_source_volumes_skips_ancient_zero_rows_and_guards_multiday_silent() {
        let mut dead_prior = [150; 14];
        dead_prior[12] = 0;
        dead_prior[13] = 0;
        let dead_b = compute_source_baseline(0, &dead_prior, 14);
        assert!(dead_b.unexpectedly_silent);

        let mut baselines = BTreeMap::new();
        baselines.insert("dead_low_vol".to_string(), dead_b);

        // Ancient (0, 0) source without baseline is skipped; dead_low_vol is surfaced when guarded=true.
        let (vols, silent) = assemble_source_volumes(
            vec![
                ("ancient_dead".to_string(), 0, 0),
                ("live_ok".to_string(), 100, 100),
            ],
            Some(&baselines),
            true,
        );
        let names: Vec<&str> = vols.iter().map(|v| v.source_type.as_str()).collect();
        assert_eq!(names, vec!["live_ok", "dead_low_vol"]);
        assert_eq!(silent, vec!["dead_low_vol"]);

        // P1 #7: when include_multiday_silent == false (48h query failed), nothing is surfaced silent.
        let (vols_err, silent_err) =
            assemble_source_volumes(std::iter::empty(), Some(&baselines), false);
        assert!(vols_err.is_empty());
        assert!(silent_err.is_empty());
    }
}
