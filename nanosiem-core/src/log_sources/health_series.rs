// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-log-source health series on the ClickHouse product (NAN-4922).
//!
//! The chart contract of main's NAN-3207 (`GET /api/log-sources/health-series`):
//! hourly volume against a seasonal expected band. Main computed it from the
//! hosted lake's ingest counters; here it is read from the per-source rollup
//! `logs_per_source_5m_v2` (7-day TTL), summed per hour and keyed by each
//! source's route keys exactly like the connect-state read
//! ([`super::connect::activity_sql`]), with the caller's source scope applied.
//!
//! The detector math (seasonal median, MAD band, bucket assessment, NAN-3246
//! coverage/learning) is main's `enterprise_shared_segment_health` total-series
//! logic, without segments: this rollup carries no segment dimensions, so
//! `segments` is always empty and `segments_available` false.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Datelike, Duration, DurationRound, Utc, Weekday};
use clickhouse::Client as ClickHouseClient;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::cadence::effective_stale_threshold_minutes;
use super::types::LogSource;
use crate::auth::ScopeSet;
use crate::search::service::{bind_source_scope, source_scope_bound_predicate};

/// Same-hour look-back days the baseline draws from.
pub const BASELINE_DAYS: i64 = 7;
/// Largest window a caller may ask for (the rollup keeps 7 days).
pub const MAX_SERIES_HOURS: i64 = 168;
pub const DEFAULT_SERIES_HOURS: i64 = 24;
/// The rollup's retention: nothing older can be read.
const ROLLUP_RETENTION_HOURS: i64 = 7 * 24;

const HOUR: Duration = Duration::hours(1);

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HealthPolicy {
    /// Series whose baseline median is below this many events per hour are not judged.
    pub min_baseline_per_hour: f64,
    /// A bucket is dropped when observed <= (1 - drop_fraction) x baseline.
    pub drop_fraction: f64,
    /// A bucket is normal when observed >= recover_fraction x baseline.
    pub recover_fraction: f64,
    /// Baseline samples required (of the 7 daily look-backs).
    pub min_samples: usize,
    /// An hour is judged once it ended this long ago.
    pub settle_minutes: i64,
}

impl Default for HealthPolicy {
    fn default() -> Self {
        Self {
            min_baseline_per_hour: 30.0,
            drop_fraction: 0.9,
            recover_fraction: 0.5,
            min_samples: 3,
            settle_minutes: 10,
        }
    }
}

// ---------------------------------------------------------------------------
// Series + baseline (pure)
// ---------------------------------------------------------------------------

pub fn hour_floor(at: DateTime<Utc>) -> DateTime<Utc> {
    at.duration_trunc(HOUR).unwrap_or(at)
}

/// Hourly counts known from `covers_from` on (hours before are unknown, not
/// zero; hours inside with no entry are zero).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HourlySeries {
    pub covers_from: Option<DateTime<Utc>>,
    pub counts: BTreeMap<DateTime<Utc>, i64>,
}

impl HourlySeries {
    pub fn first_observed(&self) -> Option<DateTime<Utc>> {
        self.counts.iter().find(|(_, events)| **events > 0).map(|(hour, _)| *hour)
    }

    pub fn covered_lookback_days(&self, hour: DateTime<Utc>) -> usize {
        (1..=BASELINE_DAYS).filter(|days| self.at(hour - Duration::days(*days)).is_some()).count()
    }

    pub fn add(&mut self, hour: DateTime<Utc>, events: i64) {
        let slot = self.counts.entry(hour_floor(hour)).or_default();
        *slot = slot.saturating_add(events);
    }

    pub fn at(&self, hour: DateTime<Utc>) -> Option<i64> {
        match self.covers_from {
            Some(from) if hour >= from => Some(self.counts.get(&hour).copied().unwrap_or(0)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Baseline {
    pub expected: f64,
    pub low: f64,
    pub high: f64,
    pub samples: usize,
}

fn weekend(at: DateTime<Utc>) -> bool {
    matches!(at.weekday(), Weekday::Sat | Weekday::Sun)
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(|a, b| a.total_cmp(b));
    let n = values.len();
    if n % 2 == 1 {
        values[n / 2]
    } else {
        (values[n / 2 - 1] + values[n / 2]) / 2.0
    }
}

/// Hour-of-day x day-class seasonal median of the previous [`BASELINE_DAYS`];
/// the band is median +- 3 x 1.4826 x MAD (at least +-10 % of the median).
pub fn seasonal_baseline(series: &HourlySeries, hour: DateTime<Utc>, policy: &HealthPolicy) -> Option<Baseline> {
    let samples: Vec<(f64, bool)> = (1..=BASELINE_DAYS)
        .filter_map(|days| {
            let at = hour - Duration::days(days);
            series.at(at).map(|v| (v as f64, weekend(at) == weekend(hour)))
        })
        .collect();
    let same: Vec<f64> = samples.iter().filter(|(_, same)| *same).map(|(v, _)| *v).collect();
    let mut pool: Vec<f64> = if same.len() >= policy.min_samples.max(1) {
        same
    } else {
        samples.iter().map(|(v, _)| *v).collect()
    };
    if pool.len() < policy.min_samples.max(1) {
        return None;
    }
    let expected = median(&mut pool);
    let mut deviations: Vec<f64> = pool.iter().map(|v| (v - expected).abs()).collect();
    let spread = (1.4826 * median(&mut deviations)).max(0.1 * expected);
    Some(Baseline {
        expected,
        low: (expected - 3.0 * spread).max(0.0),
        high: expected + 3.0 * spread,
        samples: pool.len(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BucketAssessment {
    /// No usable baseline (too few samples, or below the volume floor).
    NoBaseline,
    /// The source delivered nothing that hour.
    SourceSilent,
    Dropped,
    /// Below normal but above the drop line.
    Low,
    Normal,
}

pub fn assess(observed: i64, baseline: Option<Baseline>, source_observed: Option<i64>, policy: &HealthPolicy) -> BucketAssessment {
    let Some(baseline) = baseline.filter(|b| b.expected >= policy.min_baseline_per_hour) else {
        return BucketAssessment::NoBaseline;
    };
    if source_observed.unwrap_or(0) <= 0 {
        return BucketAssessment::SourceSilent;
    }
    let observed = observed as f64;
    if observed <= baseline.expected * (1.0 - policy.drop_fraction) {
        BucketAssessment::Dropped
    } else if observed >= baseline.expected * policy.recover_fraction {
        BucketAssessment::Normal
    } else {
        BucketAssessment::Low
    }
}

/// The newest judgeable (settled) hour at `now`.
pub fn newest_judged_hour(now: DateTime<Utc>, policy: &HealthPolicy) -> DateTime<Utc> {
    hour_floor(now - Duration::minutes(policy.settle_minutes.max(0))) - HOUR
}

// ---------------------------------------------------------------------------
// Chart contract (matches main's web `LogSourceHealthSeries`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceHealthState {
    Healthy,
    /// The newest judged hour is below the source's expected band.
    Degraded,
    /// No events in the last hour (or none at all in the window).
    Stale,
    /// A segment is in a confirmed drop (never produced here: no segments).
    SegmentDrop,
    Disabled,
    /// Fewer than `baseline_days_required` same-hour days of history.
    Learning,
    /// Not judgeable for another reason.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SegmentDimension {
    Class,
    Product,
    Region,
    Account,
    Service,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct HealthSeriesPoint {
    /// Hourly, oldest first; the last point is the current (partial) hour.
    pub hour: DateTime<Utc>,
    pub events: i64,
    /// Seasonal median; absent while the baseline is unknown.
    pub expected: Option<f64>,
    pub low: Option<f64>,
    pub high: Option<f64>,
    /// Settled hours only; the current hour is never judged.
    pub assessment: Option<BucketAssessment>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SegmentHealthSeries {
    pub dimension: SegmentDimension,
    pub value: String,
    pub search_field: String,
    pub other: bool,
    pub state: SourceHealthState,
    pub dropped_since: Option<DateTime<Utc>>,
    pub baseline_days: u32,
    pub baseline_days_required: u32,
    pub window_events: i64,
    pub points: Vec<HealthSeriesPoint>,
}

/// Per-hour 24h bucket with optional 7-day same-hour-of-day learned normal band (NAN-6187).
///
/// Powers both the inline 24h sparkline in Sources Home and the 24h bar chart +
/// shaded normal band in Source Detail.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SourceHourlyBucket {
    pub hour_utc: DateTime<Utc>,
    pub events: u64,
    pub normal_low: Option<f64>,
    pub normal_median: Option<f64>,
    pub normal_high: Option<f64>,
}

/// Honest, baseline-aware health state for a log source (NAN-6187).
///
/// Replaces a flat 24-hour staleness check so sparse webhooks stop false-alarming
/// as stale and partial volume collapses (e.g. 4/min → trickle) surface clearly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SmartSourceHealthState {
    /// Events are arriving within normal bounds (or while the 7-day baseline is learning).
    Receiving,
    /// Events still arrive, but sustained volume dropped well below the learned normal band.
    VolumeDropped,
    /// Source stopped sending when its learned baseline or prior traffic expects events.
    SilentUnexpected,
    /// Quiet right now, which matches this sparse/intermittent source's normal pattern (or paused).
    QuietNormal,
    /// No events have ever been observed (and no bound token has handled requests).
    #[default]
    NeverSent,
    /// Events are arriving with no live parser (draft) or severe parse failures (<50% parsed).
    NotParsed,
}

/// All-time historical activity summary for one route key (beyond the 7-day rollup).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceHistoricalSummary {
    pub last_seen: Option<DateTime<Utc>>,
    pub total_events: u64,
}

/// Additional non-series metadata needed to classify a source's smart health state.
#[derive(Debug, Clone, Copy, Default)]
pub struct SmartHealthContext {
    pub deployed: bool,
    pub enabled: bool,
    pub stale_threshold_minutes: i32,
    pub historical_last_seen: Option<DateTime<Utc>>,
    pub historical_total_events: Option<u64>,
    pub token_last_used_at: Option<DateTime<Utc>>,
    pub token_request_count: u64,
    pub parsed_pct: Option<f64>,
    /// True when the backing store's history is capped at the 7-day rollup TTL
    /// (ClickHouse), so 0 events in 7 days on an older deployed source does NOT
    /// prove the source has never sent (NAN-6187 P1-4).
    pub history_bounded_to_7d: bool,
    /// Age in whole days since the source was deployed (or created), used with
    /// `history_bounded_to_7d` to distinguish proven `never_sent` (< 7d old)
    /// from an unknown >7d dark window.
    pub source_age_days: Option<i64>,
    /// True when the log source is deployed, non-draft, and carries non-passthrough parser VRL
    /// (`NAN-6222`).
    pub has_live_non_passthrough_parser: bool,
    /// True when a live non-passthrough parser was deployed/published within the last 24h
    /// (`NAN-6222`), so stale pre-publish `class_uid == 0` events must not mark `not_parsed`.
    pub recently_published_within_24h: bool,
    /// True when >= 1 post-publish event has been observed since the active parser was published
    /// (`NAN-6222`).
    pub post_publish_events_observed: bool,
}

/// Returns `true` when `vrl` is empty, comments-only, or a `. = .` raw passthrough placeholder.
pub fn is_passthrough_vrl(vrl: &str) -> bool {
    let mut non_comment_lines = vrl
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let Some(first) = non_comment_lines.next() else {
        return true;
    };
    if non_comment_lines.next().is_some() {
        return false;
    }
    let compact: String = first.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact == ".=."
}

/// Returns `true` when `source` has a live, deployed, non-draft, non-passthrough parser (`NAN-6222`).
pub fn is_live_non_passthrough_parser(source: &LogSource) -> bool {
    source.deployed
        && source.lifecycle_status != "draft"
        && !is_passthrough_vrl(&source.parser_vrl)
}

/// Timestamp when `source`'s live non-passthrough parser was published/deployed (`NAN-6222`).
pub fn active_parser_published_at(source: &LogSource) -> Option<DateTime<Utc>> {
    is_live_non_passthrough_parser(source)
        .then(|| source.deployed_at.or(Some(source.updated_at)))
        .flatten()
}

/// Pure smart-health + 24h sparkline + 7-day baseline evaluation for one log source.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceVolumeHealth {
    pub hourly_24h: Vec<SourceHourlyBucket>,
    pub baseline_days_observed: u8,
    pub normal_range_ready: bool,
    pub expected_events_per_hour: Option<f64>,
    pub current_rate_per_min: Option<f64>,
    pub normal_rate_per_min: Option<f64>,
    pub health_state: SmartSourceHealthState,
    pub health_reason: Option<String>,
    /// Dedicated volume-drop description derived strictly from volume rates
    /// (never mixes parse-rate reasons into a volume-drop alert; NAN-6187 P2-10/P3).
    pub volume_drop_reason: Option<String>,
    pub parsed_pct: Option<f64>,
    pub last_event_at: Option<DateTime<Utc>>,
    pub drop_duration_hours: Option<u32>,
    /// True when the latest settled hours left the learned normal range (drop or spike).
    pub volume_anomaly_active: bool,
    /// `"drop"` or `"spike"` when `volume_anomaly_active` is true.
    pub volume_anomaly_direction: Option<&'static str>,
}

fn format_rate_per_min(rate: f64) -> String {
    if !rate.is_finite() || rate <= 0.0 {
        return "0/min".to_string();
    }
    if rate >= 1000.0 {
        format!("~{:.1}K/min", rate / 1000.0)
    } else if rate >= 2.0 {
        format!("~{:.0}/min", rate.round())
    } else if rate >= 0.2 {
        format!("~{:.1}/min", rate)
    } else {
        "<0.1/min".to_string()
    }
}

fn format_volume_drop_reason(
    normal_rate_per_min: Option<f64>,
    current_rate_per_min: Option<f64>,
    drop_hours: u32,
) -> String {
    let duration = if drop_hours == 1 {
        "1 hour ago".to_string()
    } else {
        format!("{drop_hours} hours ago")
    };
    match (normal_rate_per_min, current_rate_per_min) {
        (Some(normal), Some(current)) if normal > 0.0 => {
            let from = format_rate_per_min(normal);
            let almost_none = (current < 0.1 && normal >= 0.5) || current < normal * 0.05;
            if almost_none {
                format!("Volume fell from {from} to almost none, {duration}")
            } else {
                let to = format_rate_per_min(current);
                format!("Volume fell from {from} to {to}, {duration}")
            }
        }
        _ => format!("Volume fell below normal range, {duration}"),
    }
}

fn format_silence_reason(
    silent_minutes: Option<i64>,
    normal_rate_per_min: Option<f64>,
) -> String {
    let base = match silent_minutes {
        Some(m) if m >= 48 * 60 => format!("Silent for {} days", m / (24 * 60)),
        Some(m) if m >= 24 * 60 => "Silent for 1 day".to_string(),
        Some(m) if m >= 120 => format!("Silent for {} hours", m / 60),
        Some(m) if m >= 60 => "Silent for 1 hour".to_string(),
        Some(m) if m > 0 => format!("Silent for {m} minutes"),
        _ => "No recent events".to_string(),
    };
    match normal_rate_per_min {
        Some(rate) if rate >= 0.2 => format!("{base} (normally {})", format_rate_per_min(rate)),
        _ => base,
    }
}

/// Build an [`HourlySeries`] + most recent event timestamp for `keys` from `counts`.
pub fn collect_hourly_series(
    keys: &[String],
    counts: &[HourlyCount],
    data_start: DateTime<Utc>,
    now: DateTime<Utc>,
) -> (HourlySeries, Option<DateTime<Utc>>) {
    let current = hour_floor(now);
    let mut total = HourlySeries::default();
    let mut last_event_at: Option<DateTime<Utc>> = None;
    for row in counts
        .iter()
        .filter(|r| r.hour <= current && keys.iter().any(|k| k == &r.route_key))
    {
        total.add(row.hour, row.events);
        if row.events > 0 {
            let at = row.last_event_at.unwrap_or(row.hour).min(now);
            last_event_at = last_event_at.max(Some(at));
        }
    }
    // NAN-3246: coverage starts at the first observed hour (clamped to the read).
    total.covers_from = total.first_observed().map(|first| first.max(hour_floor(data_start)));
    (total, last_event_at)
}

/// Pure smart-health, 24h sparkline, and 7-day learned normal band evaluator (NAN-6187).
pub fn evaluate_source_volume_health(
    series: &HourlySeries,
    events_24h: u64,
    last_event_in_counts: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    policy: &HealthPolicy,
    ctx: SmartHealthContext,
) -> SourceVolumeHealth {
    let current_hour = hour_floor(now);
    // NAN-6187 P2-5: give hourly batch pulls and late cloud-audit feeds at least
    // a 15-minute settle margin before judging the latest completed hour.
    let effective_policy = HealthPolicy {
        settle_minutes: policy.settle_minutes.max(15),
        ..*policy
    };
    let judged_until = newest_judged_hour(now, &effective_policy);
    let required_days = effective_policy.min_samples.max(1);

    let hours_24: Vec<DateTime<Utc>> = (0..DEFAULT_SERIES_HOURS)
        .rev()
        .map(|back| current_hour - Duration::hours(back))
        .collect();

    let mut hourly_24h = Vec::with_capacity(hours_24.len());
    let mut settled_info: Vec<(DateTime<Utc>, u64, Option<Baseline>, BucketAssessment)> =
        Vec::with_capacity(hours_24.len());

    for &hour in &hours_24 {
        let events_i64 = series.at(hour).unwrap_or(0).max(0);
        let events_u64 = events_i64 as u64;
        let baseline = seasonal_baseline(series, hour, &effective_policy);
        hourly_24h.push(SourceHourlyBucket {
            hour_utc: hour,
            events: events_u64,
            normal_low: baseline.map(|b| b.low),
            normal_median: baseline.map(|b| b.expected),
            normal_high: baseline.map(|b| b.high),
        });
        if hour <= judged_until {
            let assessment = assess(events_i64, baseline, Some(events_i64), &effective_policy);
            settled_info.push((hour, events_u64, baseline, assessment));
        }
    }

    let baseline_days_observed = series
        .covered_lookback_days(judged_until)
        .min(BASELINE_DAYS as usize) as u8;
    let normal_range_ready = (baseline_days_observed as usize) >= required_days;

    let current_baseline = if normal_range_ready {
        seasonal_baseline(series, judged_until, &effective_policy)
            .or_else(|| seasonal_baseline(series, current_hour, &effective_policy))
    } else {
        None
    };
    let expected_events_per_hour = current_baseline.map(|b| b.expected);
    let normal_rate_per_min = expected_events_per_hour.map(|e| e / 60.0);

    let last_event_at = last_event_in_counts
        .max(ctx.historical_last_seen.map(|t| t.min(now)));
    let effective_last_seen = last_event_at.max(ctx.token_last_used_at.map(|t| t.min(now)));

    let events_7d: u64 = series
        .counts
        .values()
        .copied()
        .filter(|&v| v > 0)
        .map(|v| v as u64)
        .sum();
    let effective_events_24h = events_24h.max(
        hourly_24h
            .iter()
            .map(|b| b.events)
            .fold(0u64, u64::saturating_add),
    );
    let ever_sent = effective_events_24h > 0
        || events_7d > 0
        || last_event_at.is_some()
        || ctx.historical_total_events.unwrap_or(0) > 0
        || ctx.token_last_used_at.is_some()
        || ctx.token_request_count > 0;

    // Rolling 60-minute rate estimate combining the elapsed current hour and the
    // remaining fraction of the previous hour (immune to partial-hour distortion
    // and never divides two full hours by 60).
    let elapsed_secs = (now - current_hour).num_seconds().clamp(0, 3600) as f64;
    let prev_weight = (3600.0 - elapsed_secs) / 3600.0;
    let cur_events = series.at(current_hour).unwrap_or(0).max(0) as f64;
    let prev_events = series.at(current_hour - HOUR).unwrap_or(0).max(0) as f64;
    let rolling_rate_per_min = (cur_events + prev_events * prev_weight) / 60.0;
    let current_rate_per_min = ever_sent.then_some(rolling_rate_per_min);

    let awaiting_post_publish_verification = ctx.has_live_non_passthrough_parser
        && ctx.recently_published_within_24h
        && !ctx.post_publish_events_observed;
    let effective_parsed_pct = if awaiting_post_publish_verification
        && ctx.parsed_pct.is_none_or(|p| !p.is_finite() || p < 50.0)
    {
        None
    } else {
        match ctx.parsed_pct {
            Some(p) if p.is_finite() => Some(p.clamp(0.0, 100.0)),
            _ if !ctx.deployed && effective_events_24h > 0 => Some(0.0),
            _ => None,
        }
    };

    // Overall 7-day coverage profile to recognize sparse/intermittent sources
    // whose typical hour has 0 events (e.g. stripe_events, doppler_activity).
    let (overall_hourly_median, active_hour_fraction) = match series.covers_from {
        Some(from) if from <= judged_until => {
            let span_hours = ((judged_until - from).num_hours() + 1).clamp(1, ROLLUP_RETENTION_HOURS + 2) as usize;
            let mut vals = Vec::with_capacity(span_hours);
            let mut nonzero = 0usize;
            for step in 0..span_hours {
                let h = from + Duration::hours(step as i64);
                let v = series.counts.get(&h).copied().unwrap_or(0).max(0);
                if v > 0 {
                    nonzero += 1;
                }
                vals.push(v as f64);
            }
            let med = if vals.is_empty() { 0.0 } else { median(&mut vals) };
            (med, nonzero as f64 / span_hours as f64)
        }
        _ => (0.0, 0.0),
    };

    let is_sparse_source = normal_range_ready
        && (expected_events_per_hour.unwrap_or(0.0) <= 0.0
            || (expected_events_per_hour.unwrap_or(0.0) < effective_policy.min_baseline_per_hour
                && overall_hourly_median <= 0.0
                && active_hour_fraction < 0.5));

    // Check sustained volume drop over the most recent settled hours.
    // NAN-6187 P2-6: total silence (0 events) when normal_median >= 10.0 counts
    // as a drop even on bursty sources whose MAD `low` bound clamped to 0.0.
    let is_hour_dropped = |events: u64, baseline: Option<Baseline>, assessment: BucketAssessment| -> bool {
        let Some(b) = baseline else {
            return false;
        };
        if events == 0 && b.expected >= 10.0 {
            return true;
        }
        if b.expected < effective_policy.min_baseline_per_hour {
            return false;
        }
        (events as f64) < b.low
            && matches!(
                assessment,
                BucketAssessment::Dropped | BucketAssessment::SourceSilent | BucketAssessment::Low
            )
    };

    let mut drop_duration_hours: Option<u32> = None;
    let mut drop_baseline_sum = 0.0f64;
    let mut drop_baseline_count = 0u32;
    if normal_range_ready {
        if let Some(&(_, latest_ev, latest_bl, latest_assess)) = settled_info.last() {
            if is_hour_dropped(latest_ev, latest_bl, latest_assess) {
                let mut streak = 0u32;
                for &(_, ev, bl, assess_val) in settled_info.iter().rev() {
                    if is_hour_dropped(ev, bl, assess_val) {
                        streak += 1;
                        if let Some(b) = bl {
                            drop_baseline_sum += b.expected;
                            drop_baseline_count += 1;
                        }
                    } else {
                        break;
                    }
                }
                // NAN-6187 P2-5: require at least 2 consecutive settled hours
                // below the normal band so hourly batch/delayed feeds never false-page.
                if streak >= 2 {
                    drop_duration_hours = Some(streak);
                }
            }
        }
    }

    // Also evaluate spike anomalies for the per-source "Volume leaves the normal range" alert rule.
    // Require 2 consecutive settled hours above band+2x so one-off batch bursts don't false-page.
    let spike_active = if normal_range_ready && settled_info.len() >= 2 {
        settled_info
            .iter()
            .rev()
            .take(2)
            .all(|&(_, ev, bl, _)| {
                bl.is_some_and(|b| {
                    b.expected >= effective_policy.min_baseline_per_hour
                        && (ev as f64) > b.high
                        && (ev as f64) >= b.expected * 2.0
                })
            })
    } else {
        false
    };

    let (volume_anomaly_active, volume_anomaly_direction) = if drop_duration_hours.is_some() {
        (true, Some("drop"))
    } else if spike_active {
        (true, Some("spike"))
    } else {
        (false, None)
    };

    let drop_reference_rate_per_min = if drop_baseline_count > 0 {
        Some((drop_baseline_sum / drop_baseline_count as f64) / 60.0)
    } else {
        normal_rate_per_min
    };
    let volume_drop_reason = drop_duration_hours.map(|drop_hours| {
        format_volume_drop_reason(drop_reference_rate_per_min, current_rate_per_min, drop_hours)
    });

    // Final smart health classification.
    let (health_state, health_reason) = if ctx.deployed && !ctx.enabled {
        // Deliberately paused sources never false-alarm as broken/silent.
        if effective_events_24h > 0 {
            (SmartSourceHealthState::Receiving, Some("Source is paused".to_string()))
        } else if !ever_sent {
            if ctx.history_bounded_to_7d && ctx.source_age_days.is_some_and(|d| d >= BASELINE_DAYS) {
                (SmartSourceHealthState::QuietNormal, Some("Source is paused".to_string()))
            } else {
                (SmartSourceHealthState::NeverSent, Some("Source is paused".to_string()))
            }
        } else {
            (SmartSourceHealthState::QuietNormal, Some("Source is paused".to_string()))
        }
    } else if !ever_sent {
        // NAN-6187 P1-4: on ClickHouse, `logs_per_source_5m_v2` retains only 7 days.
        // A deployed source older than 7 days with 0 rollup rows is NOT proven to
        // have never sent — report a neutral "No events in the last 7 days" state.
        if ctx.deployed
            && ctx.history_bounded_to_7d
            && ctx.source_age_days.is_none_or(|d| d >= BASELINE_DAYS)
        {
            (
                SmartSourceHealthState::QuietNormal,
                Some("No events in the last 7 days".to_string()),
            )
        } else {
            (
                SmartSourceHealthState::NeverSent,
                Some("No events received yet".to_string()),
            )
        }
    } else if !ctx.deployed && effective_events_24h > 0 {
        (
            SmartSourceHealthState::NotParsed,
            Some("Events are arriving, but no parser is live".to_string()),
        )
    } else if ctx.deployed
        && effective_events_24h > 0
        && !awaiting_post_publish_verification
        && effective_parsed_pct.is_some_and(|p| p < 50.0)
    {
        let window_desc = if ctx.recently_published_within_24h && ctx.post_publish_events_observed {
            "since parser publish"
        } else {
            "in the last 24h"
        };
        (
            SmartSourceHealthState::NotParsed,
            Some(format!(
                "Only {:.0}% of events parsed {window_desc}",
                effective_parsed_pct.unwrap_or(0.0)
            )),
        )
    } else {
        let silent_minutes = effective_last_seen.map(|t| (now - t).num_minutes().max(0));
        let expected_silence_floor_min = (ctx.stale_threshold_minutes as i64).max(60);
        let is_currently_silent = match silent_minutes {
            Some(m) => m > expected_silence_floor_min && series.at(current_hour).unwrap_or(0) == 0,
            None => effective_events_24h == 0,
        };

        if is_currently_silent {
            if events_7d == 0 {
                let historical_count = ctx.historical_total_events.unwrap_or(0);
                // Sources that only ever saw 1-2 one-off events/requests (e.g. doppler_activity)
                // stay `quiet_normal` rather than false-alarming as broken.
                if historical_count <= 2 && ctx.token_request_count <= 2 {
                    (
                        SmartSourceHealthState::QuietNormal,
                        Some("Quiet, normal here".to_string()),
                    )
                } else {
                    (
                        SmartSourceHealthState::SilentUnexpected,
                        Some(format_silence_reason(silent_minutes, normal_rate_per_min)),
                    )
                }
            } else if normal_range_ready {
                if is_sparse_source {
                    if effective_events_24h > 0 {
                        (SmartSourceHealthState::Receiving, None)
                    } else {
                        (
                            SmartSourceHealthState::QuietNormal,
                            Some("Quiet, normal here".to_string()),
                        )
                    }
                } else {
                    (
                        SmartSourceHealthState::SilentUnexpected,
                        Some(format_silence_reason(silent_minutes, normal_rate_per_min)),
                    )
                }
            } else {
                // Learning phase (< 3 days observed).
                if effective_events_24h == 0 {
                    if events_7d <= 10 {
                        (
                            SmartSourceHealthState::QuietNormal,
                            Some("Quiet, normal here".to_string()),
                        )
                    } else {
                        (
                            SmartSourceHealthState::SilentUnexpected,
                            Some(format_silence_reason(silent_minutes, None)),
                        )
                    }
                } else if effective_events_24h < 30 && silent_minutes.is_some_and(|m| m <= 24 * 60) {
                    (SmartSourceHealthState::Receiving, None)
                } else if active_hour_fraction >= 0.75 && events_7d >= 60 {
                    (
                        SmartSourceHealthState::SilentUnexpected,
                        Some(format_silence_reason(silent_minutes, None)),
                    )
                } else {
                    (
                        SmartSourceHealthState::QuietNormal,
                        Some("Quiet, normal here".to_string()),
                    )
                }
            }
        } else if volume_drop_reason.is_some() {
            (
                SmartSourceHealthState::VolumeDropped,
                volume_drop_reason.clone(),
            )
        } else {
            (SmartSourceHealthState::Receiving, None)
        }
    };

    SourceVolumeHealth {
        hourly_24h,
        baseline_days_observed,
        normal_range_ready,
        expected_events_per_hour,
        current_rate_per_min,
        normal_rate_per_min,
        health_state,
        health_reason,
        volume_drop_reason,
        parsed_pct: effective_parsed_pct,
        last_event_at,
        drop_duration_hours,
        volume_anomaly_active,
        volume_anomaly_direction,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LogSourceHealthSeries {
    #[serde(with = "crate::typeid::log_source")]
    #[schema(value_type = String)]
    pub log_source_id: Uuid,
    pub log_source_name: String,
    /// The route keys (`source_type` values) this source's events carry.
    pub source_slugs: Vec<String>,
    pub state: SourceHealthState,
    pub window_hours: i64,
    pub last_event_at: Option<DateTime<Utc>>,
    /// Same-hour look-back days of history behind the newest judged hour (0..=7).
    pub baseline_days: u32,
    /// Days needed before a baseline exists.
    pub baseline_days_required: u32,
    pub points: Vec<HealthSeriesPoint>,
    /// Always empty on this product (the rollup has no segment dimensions).
    pub segments: Vec<SegmentHealthSeries>,
    /// Always false on this product.
    pub segments_available: bool,
    /// Per-hour 24h buckets with 7-day same-hour normal bands (NAN-6187).
    #[serde(default)]
    pub hourly_24h: Vec<SourceHourlyBucket>,
    /// Number of same-hour lookback days observed behind the baseline (0..=7).
    #[serde(default)]
    pub baseline_days_observed: u8,
    /// True once >= 3 days of same-hour history exist for the learned normal band.
    #[serde(default)]
    pub normal_range_ready: bool,
    /// Expected events/hour at the current/latest judged hour from the 7-day baseline.
    #[serde(default)]
    pub expected_events_per_hour: Option<f64>,
    /// Estimated current ingest rate in events/min (rolling 60-minute window).
    #[serde(default)]
    pub current_rate_per_min: Option<f64>,
    /// Expected normal ingest rate in events/min from the 7-day baseline.
    #[serde(default)]
    pub normal_rate_per_min: Option<f64>,
    /// Honest baseline-aware smart health state (NAN-6187).
    #[serde(default)]
    pub health_state: SmartSourceHealthState,
    /// Human-readable explanation when attention is needed or quiet is normal.
    #[serde(default)]
    pub health_reason: Option<String>,
    /// 24h cleanly parsed percentage (0..=100), when parse telemetry is available.
    #[serde(default)]
    pub parsed_pct: Option<f64>,
}

/// One rollup row: a route key's events in one hour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HourlyCount {
    pub route_key: String,
    pub hour: DateTime<Utc>,
    pub events: i64,
    pub last_event_at: Option<DateTime<Utc>>,
}

/// The route keys a source's events carry: its match values (lowercased, as
/// the rollup stores them), else its safe name. Same rule as
/// [`super::connect::claimed_route_keys`], per source.
pub fn source_route_keys(source: &LogSource) -> Vec<String> {
    route_keys_for(source.match_values.as_deref(), &source.name)
}

/// [`source_route_keys`] from a source's identity alone, for callers that only
/// hold `(match_values, name)` (a deleted source's tombstone, NAN-5760).
pub fn route_keys_for(match_values: Option<&[String]>, name: &str) -> Vec<String> {
    let mut keys: Vec<String> = match match_values {
        Some(values) if !values.is_empty() => values
            .iter()
            .map(|v| v.trim().to_lowercase())
            .filter(|v| !v.is_empty())
            .collect(),
        _ => vec![crate::vector_naming::safe_name(name)],
    };
    keys.sort();
    keys.dedup();
    keys
}

/// Pure: one source's series over the last `window_hours` (current hour
/// included). `counts` may hold other sources' keys; only `keys` are summed.
/// `data_start` is the earliest hour the read covered (coverage is clamped to it).
#[allow(clippy::too_many_arguments)]
pub fn build_series(
    id: Uuid,
    name: &str,
    keys: &[String],
    enabled: bool,
    counts: &[HourlyCount],
    data_start: DateTime<Utc>,
    window_hours: i64,
    now: DateTime<Utc>,
    policy: &HealthPolicy,
) -> LogSourceHealthSeries {
    build_series_with_context(
        id,
        name,
        keys,
        enabled,
        counts,
        data_start,
        window_hours,
        now,
        policy,
        SmartHealthContext {
            deployed: true,
            enabled,
            stale_threshold_minutes: effective_stale_threshold_minutes(
                super::cadence::DEFAULT_STALE_THRESHOLD_MINUTES,
                keys,
            ),
            ..Default::default()
        },
    )
}

/// Pure: one source's health series enriched with full smart-health context
/// (deployment status, token history, historical last-seen, and 24h parse rate).
#[allow(clippy::too_many_arguments)]
pub fn build_series_with_context(
    id: Uuid,
    name: &str,
    keys: &[String],
    enabled: bool,
    counts: &[HourlyCount],
    data_start: DateTime<Utc>,
    window_hours: i64,
    now: DateTime<Utc>,
    policy: &HealthPolicy,
    ctx: SmartHealthContext,
) -> LogSourceHealthSeries {
    let window_hours = window_hours.clamp(1, MAX_SERIES_HOURS);
    let current = hour_floor(now);
    let hours: Vec<DateTime<Utc>> = (0..window_hours).rev().map(|back| current - Duration::hours(back)).collect();
    let judged_until = newest_judged_hour(now, policy);

    let (total, last_event_at) = collect_hourly_series(keys, counts, data_start, now);

    let points: Vec<HealthSeriesPoint> = hours
        .iter()
        .map(|&hour| {
            let events = total.at(hour).unwrap_or(0);
            let baseline = seasonal_baseline(&total, hour, policy);
            HealthSeriesPoint {
                hour,
                events,
                expected: baseline.map(|b| b.expected),
                low: baseline.map(|b| b.low),
                high: baseline.map(|b| b.high),
                // The source total is the observation: an empty hour is `source_silent`.
                assessment: (hour <= judged_until).then(|| assess(events, baseline, Some(events), policy)),
            }
        })
        .collect();

    let required = policy.min_samples.max(1);
    let baseline_days = total.covered_lookback_days(judged_until);
    // The exact last-event age is authoritative (at 12:59 a source last seen at
    // 11:01 is stale even though the 11:00 bucket has events); bucket totals
    // decide only when no timestamp exists.
    let silent = match last_event_at {
        Some(last) => now - last > HOUR,
        None => total.at(current).unwrap_or(0) + total.at(current - HOUR).unwrap_or(0) == 0,
    };
    let state = if !enabled {
        SourceHealthState::Disabled
    } else if silent {
        SourceHealthState::Stale
    } else {
        match points.iter().rev().find(|p| p.assessment.is_some()) {
            Some(HealthSeriesPoint { events, low: Some(low), assessment: Some(a), .. })
                if *a != BucketAssessment::NoBaseline && (*events as f64) < *low =>
            {
                SourceHealthState::Degraded
            }
            _ if baseline_days < required => SourceHealthState::Learning,
            _ if last_event_at.is_some() => SourceHealthState::Healthy,
            _ => SourceHealthState::Unknown,
        }
    };

    let events_24h: u64 = (0..DEFAULT_SERIES_HOURS)
        .map(|back| total.at(current - Duration::hours(back)).unwrap_or(0).max(0) as u64)
        .fold(0u64, u64::saturating_add);
    let volume = evaluate_source_volume_health(&total, events_24h, last_event_at, now, policy, ctx);

    LogSourceHealthSeries {
        log_source_id: id,
        log_source_name: name.to_string(),
        source_slugs: keys.to_vec(),
        state,
        window_hours,
        last_event_at,
        baseline_days: baseline_days as u32,
        baseline_days_required: required as u32,
        points,
        segments: Vec::new(),
        segments_available: false,
        hourly_24h: volume.hourly_24h,
        baseline_days_observed: volume.baseline_days_observed,
        normal_range_ready: volume.normal_range_ready,
        expected_events_per_hour: volume.expected_events_per_hour,
        current_rate_per_min: volume.current_rate_per_min,
        normal_rate_per_min: volume.normal_rate_per_min,
        health_state: volume.health_state,
        health_reason: volume.health_reason,
        parsed_pct: volume.parsed_pct,
    }
}

/// Pure: the series for every non-enrichment source, in input order.
pub fn build_all_series(
    sources: &[LogSource],
    counts: &[HourlyCount],
    data_start: DateTime<Utc>,
    window_hours: i64,
    now: DateTime<Utc>,
    policy: &HealthPolicy,
) -> Vec<LogSourceHealthSeries> {
    build_all_series_enriched(
        sources,
        counts,
        data_start,
        window_hours,
        now,
        policy,
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
        false,
    )
}

/// Pure: the series for every non-enrichment source with optional 24h parse
/// percentages, historical all-time summaries, and bound-token usage signals.
#[allow(clippy::too_many_arguments)]
pub fn build_all_series_enriched(
    sources: &[LogSource],
    counts: &[HourlyCount],
    data_start: DateTime<Utc>,
    window_hours: i64,
    now: DateTime<Utc>,
    policy: &HealthPolicy,
    parse_rates: &HashMap<Uuid, f64>,
    historical_by_key: &HashMap<String, SourceHistoricalSummary>,
    token_usage_by_source: &HashMap<Uuid, (Option<DateTime<Utc>>, u64)>,
    history_bounded_to_7d: bool,
) -> Vec<LogSourceHealthSeries> {
    sources
        .iter()
        .filter(|s| s.kind != "enrichment")
        .map(|s| {
            let keys = source_route_keys(s);
            // Same rule as `connect::connect_state`: `enabled` only matters once a
            // parser is deployed. An undeployed (draft) source receives through
            // its tokens and is judged on its data, never shown as disabled.
            let judged = s.enabled || !s.deployed;
            let hist_last = keys
                .iter()
                .filter_map(|k| historical_by_key.get(k).and_then(|h| h.last_seen))
                .max();
            let hist_total_opt = {
                let mut found = false;
                let mut sum = 0u64;
                for k in &keys {
                    if let Some(h) = historical_by_key.get(k) {
                        found = true;
                        sum = sum.saturating_add(h.total_events);
                    }
                }
                found.then_some(sum)
            };
            let (token_last_used_at, token_request_count) = token_usage_by_source
                .get(&s.id)
                .copied()
                .unwrap_or((None, 0));
            let live_since = s.first_live_at();
            let has_live_parser = is_live_non_passthrough_parser(s);
            let recently_published_within_24h = has_live_parser
                && active_parser_published_at(s).is_some_and(|t| {
                    let age = now.signed_duration_since(t);
                    age >= Duration::zero() && age <= Duration::hours(24)
                });
            let ctx = SmartHealthContext {
                deployed: s.deployed,
                enabled: s.enabled,
                stale_threshold_minutes: effective_stale_threshold_minutes(
                    s.stale_threshold_minutes,
                    &keys,
                ),
                historical_last_seen: hist_last,
                historical_total_events: hist_total_opt,
                token_last_used_at,
                token_request_count,
                parsed_pct: parse_rates.get(&s.id).copied(),
                history_bounded_to_7d,
                source_age_days: Some(now.signed_duration_since(live_since).num_days().max(0)),
                has_live_non_passthrough_parser: has_live_parser,
                recently_published_within_24h,
                post_publish_events_observed: false,
            };
            build_series_with_context(
                s.id,
                &s.name,
                &keys,
                judged,
                counts,
                data_start,
                window_hours,
                now,
                policy,
                ctx,
            )
        })
        .collect()
}

/// Hours read: the window plus the baseline look-back, capped at 7d + 2h (170h)
/// so day `-7` behind `judged_until` remains covered during the settle margin
/// at the start of every hour (`:00..:15`, preventing a 6↔7 flip; NAN-6187 P3).
pub fn read_hours(window_hours: i64) -> i64 {
    (window_hours.clamp(1, MAX_SERIES_HOURS) + BASELINE_DAYS * 24).min(ROLLUP_RETENTION_HOURS + 2)
}

/// One rollup scan for exactly `keys`, hourly, with the caller's deny set
/// applied on the raw scope key (as [`super::connect::activity_sql`]).
pub fn hourly_sql(rollup_table: &str, profile: &str, hours: i64, scope: &ScopeSet, keys: &[String]) -> String {
    let list = keys
        .iter()
        .map(|k| format!("'{}'", crate::sql_hygiene::escape_sql_string(k.trim().to_lowercase())))
        .collect::<Vec<_>>()
        .join(", ");
    let scope_sql = if scope.is_restricted() {
        // NAN-5793: bound; `read` binds `scope.deny_set()`.
        let predicate = source_scope_bound_predicate("scope_source_type", scope.deny_set())
            .expect("a restricted ScopeSet always renders a predicate");
        format!(" AND scope_source_type_complete = 1 AND {predicate}")
    } else {
        String::new()
    };
    format!(
        "SELECT source_type AS route_key, \
                toUnixTimestamp(toStartOfHour(bucket_start)) AS hour_s, \
                sum(events) AS events, \
                toUnixTimestamp64Milli(max(last_event_at)) AS last_ms \
         FROM {rollup_table} \
         WHERE bucket_start >= toStartOfHour(now()) - INTERVAL {hours} HOUR \
           AND bucket_start < toStartOfHour(now()) + INTERVAL 1 HOUR \
           AND schema_profile = '{profile}'{scope_sql} AND source_type IN ({list}) \
         GROUP BY route_key, hour_s \
         ORDER BY route_key, hour_s \
         SETTINGS max_execution_time = 15, max_threads = 2",
        profile = crate::sql_hygiene::escape_sql_string(profile),
    )
}

/// Parses the scan's `JSONEachRow` output (UInt64 arrives quoted).
pub fn parse_hourly_rows(body: &str) -> Vec<HourlyCount> {
    fn num(json: &serde_json::Value, key: &str) -> Option<i64> {
        json.get(key).and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_u64().map(|u| u as i64))
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
    }
    body.lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|json| {
            Some(HourlyCount {
                route_key: json.get("route_key")?.as_str()?.to_string(),
                hour: DateTime::from_timestamp(num(&json, "hour_s")?, 0)?,
                events: num(&json, "events").unwrap_or(0).max(0),
                last_event_at: num(&json, "last_ms").filter(|ms| *ms > 0).and_then(DateTime::from_timestamp_millis),
            })
        })
        .collect()
}

/// Windowed parse health summary for one log source (NAN-6187 P2-7).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParseRateSample {
    /// Cleanly parsed percentage (0..=100).
    pub parsed_pct: f64,
    /// Total events attempted in the window.
    pub attempts: u64,
    /// Events that errored or fell back in the window.
    pub failed: u64,
    /// Window duration in hours (e.g. 1, 2, or 24).
    pub window_hours: i64,
}

/// Batched parse success rate SQL against `parser_health_5m` over `hours`,
/// scoped by the caller's source deny set (NAN-2059 / NAN-6187).
pub fn parse_rates_window_sql(
    rollup_table: &str,
    source_ids: &[Uuid],
    hours: i64,
    scope: &ScopeSet,
) -> String {
    let hours = hours.clamp(1, 24 * 7);
    let list = source_ids
        .iter()
        .map(|id| format!("'{id}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let scope_sql = source_scope_bound_predicate("source_type", scope.deny_set())
        .map(|p| format!(" AND {p}"))
        .unwrap_or_default();
    format!(
        "SELECT parser_id, \
                sum(events) AS parser_events_24h, \
                sum(parse_errors) AS parse_errors_24h, \
                sum(parse_fallbacks) AS parse_fallbacks_24h \
         FROM {rollup_table} \
         WHERE bucket_start >= now() - INTERVAL {hours} HOUR \
           AND parser_id IN ({list}){scope_sql} \
         GROUP BY parser_id \
         SETTINGS max_execution_time = 5, max_threads = 2"
    )
}

/// Batched 24h parse success rate SQL against `parser_health_5m`, scoped by
/// the caller's source deny set (NAN-2059 / NAN-6187).
pub fn parse_rates_24h_sql(rollup_table: &str, source_ids: &[Uuid], scope: &ScopeSet) -> String {
    parse_rates_window_sql(rollup_table, source_ids, 24, scope)
}

/// Parse `JSONEachRow` output from [`parse_rates_window_sql`] into `source_id -> ParseRateSample`.
pub fn parse_parse_rate_samples_rows(body: &str, window_hours: i64) -> HashMap<Uuid, ParseRateSample> {
    fn num(json: &serde_json::Value, key: &str) -> i64 {
        json.get(key)
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_u64().map(|u| u as i64))
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .unwrap_or(0)
    }
    let mut out = HashMap::new();
    for line in body.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(json) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(id) = json
            .get("parser_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            continue;
        };
        let attempts = num(&json, "parser_events_24h");
        if attempts <= 0 {
            continue;
        }
        let errors = num(&json, "parse_errors_24h").max(0);
        let fallbacks = num(&json, "parse_fallbacks_24h").max(0);
        let attempts_u64 = attempts as u64;
        let failed = (errors.saturating_add(fallbacks) as u64).min(attempts_u64);
        let attempts_f = attempts as f64;
        let err_ratio = (errors as f64 / attempts_f).clamp(0.0, 1.0);
        let fb_ratio = (fallbacks as f64 / attempts_f).clamp(0.0, 1.0);
        let pct = ((1.0 - err_ratio - fb_ratio).clamp(0.0, 1.0)) * 100.0;
        out.insert(
            id,
            ParseRateSample {
                parsed_pct: pct,
                attempts: attempts_u64,
                failed,
                window_hours,
            },
        );
    }
    out
}

/// Batched post-publish parse success rate SQL against `parser_health_5m` (`NAN-6222`):
/// fetches 5-minute buckets since the earliest recent publish cutoff (clamped to 24h) so
/// Rust can filter each source precisely to buckets at or after its own publish timestamp.
pub fn parse_rates_post_publish_sql(
    rollup_table: &str,
    source_ids: &[Uuid],
    min_cutoff_secs: i64,
    scope: &ScopeSet,
) -> String {
    let list = source_ids
        .iter()
        .map(|id| format!("'{id}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let scope_sql = source_scope_bound_predicate("source_type", scope.deny_set())
        .map(|p| format!(" AND {p}"))
        .unwrap_or_default();
    format!(
        "SELECT parser_id, \
                toUnixTimestamp(bucket_start) AS bucket_s, \
                sum(events) AS parser_events, \
                sum(parse_errors) AS parse_errors, \
                sum(parse_fallbacks) AS parse_fallbacks \
         FROM {rollup_table} \
         WHERE bucket_start >= greatest(now() - INTERVAL 24 HOUR, toDateTime({min_cutoff_secs})) \
           AND parser_id IN ({list}){scope_sql} \
         GROUP BY parser_id, bucket_s \
         SETTINGS max_execution_time = 5, max_threads = 2"
    )
}

/// Parse `JSONEachRow` output from [`parse_rates_post_publish_sql`] into
/// `source_id -> (parsed_pct, attempts)` strictly over buckets `>= cutoff` for each source.
pub fn parse_post_publish_rate_rows(
    body: &str,
    cutoffs: &HashMap<Uuid, DateTime<Utc>>,
) -> HashMap<Uuid, (f64, u64)> {
    fn num(json: &serde_json::Value, key: &str) -> i64 {
        json.get(key)
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_u64().map(|u| u as i64))
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .unwrap_or(0)
    }
    let mut agg: HashMap<Uuid, (u64, u64)> = HashMap::new();
    for line in body.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(json) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(id) = json
            .get("parser_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            continue;
        };
        let Some(cutoff) = cutoffs.get(&id) else {
            continue;
        };
        // P2-6: Strictly require `bucket_s >= cutoff_secs` so a 5-minute bucket straddling the
        // publish timestamp (containing pre-publish failures before the new parser went live)
        // can NEVER poison post-publish parse health.
        let cutoff_secs = cutoff.timestamp();
        let bucket_s = num(&json, "bucket_s");
        if bucket_s < cutoff_secs {
            continue;
        }
        let attempts = num(&json, "parser_events").max(0) as u64;
        if attempts == 0 {
            continue;
        }
        let errors = num(&json, "parse_errors").max(0) as u64;
        let fallbacks = num(&json, "parse_fallbacks").max(0) as u64;
        let failed = errors.saturating_add(fallbacks).min(attempts);
        let entry = agg.entry(id).or_default();
        entry.0 = entry.0.saturating_add(attempts);
        entry.1 = entry.1.saturating_add(failed);
    }
    agg.into_iter()
        .filter(|(_, (attempts, _))| *attempts > 0)
        .map(|(id, (attempts, failed))| {
            let pct = ((attempts.saturating_sub(failed) as f64 / attempts as f64) * 100.0)
                .clamp(0.0, 100.0);
            (id, (pct, attempts))
        })
        .collect()
}

/// Parse `JSONEachRow` output from [`parse_rates_24h_sql`] into `source_id -> parsed_pct (0..=100)`.
pub fn parse_parse_rates_rows(body: &str) -> HashMap<Uuid, f64> {
    parse_parse_rate_samples_rows(body, 24)
        .into_iter()
        .map(|(id, sample)| (id, sample.parsed_pct))
        .collect()
}

#[derive(Clone)]
pub struct HealthSeriesReader {
    ch: ClickHouseClient,
    table_names: crate::db::TableNames,
}

impl HealthSeriesReader {
    pub fn new(ch: ClickHouseClient, table_names: crate::db::TableNames) -> Self {
        Self { ch, table_names }
    }

    /// Series for `sources` over `window_hours`, visible to `scope`.
    pub async fn series(
        &self,
        sources: &[LogSource],
        window_hours: i64,
        scope: &ScopeSet,
    ) -> Result<Vec<LogSourceHealthSeries>, String> {
        self.series_with_tokens(sources, window_hours, scope, &HashMap::new())
            .await
    }

    /// Series for `sources` enriched with batched 24h parse rates and bound-token usage.
    pub async fn series_with_tokens(
        &self,
        sources: &[LogSource],
        window_hours: i64,
        scope: &ScopeSet,
        token_usage_by_source: &HashMap<Uuid, (Option<DateTime<Utc>>, u64)>,
    ) -> Result<Vec<LogSourceHealthSeries>, String> {
        let window_hours = window_hours.clamp(1, MAX_SERIES_HOURS);
        let now = Utc::now();
        let hours = read_hours(window_hours);
        let data_start = hour_floor(now) - Duration::hours(hours);
        let mut keys: Vec<String> = sources
            .iter()
            .filter(|s| s.kind != "enrichment")
            .flat_map(source_route_keys)
            .collect();
        keys.sort();
        keys.dedup();
        let counts = self.read_counts(&keys, hours, scope).await?;
        let source_ids: Vec<Uuid> = sources
            .iter()
            .filter(|s| s.kind != "enrichment" && s.deployed)
            .map(|s| s.id)
            .collect();
        let parse_rates = self.read_parse_rates_24h(&source_ids, scope).await;
        Ok(build_all_series_enriched(
            sources,
            &counts,
            data_start,
            window_hours,
            now,
            &HealthPolicy::default(),
            &parse_rates,
            &HashMap::new(),
            token_usage_by_source,
            true,
        ))
    }

    /// Read hourly counts for `keys` over the last `hours`, visible to `scope`.
    pub async fn read_counts(
        &self,
        keys: &[String],
        hours: i64,
        scope: &ScopeSet,
    ) -> Result<Vec<HourlyCount>, String> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        self.read(keys, hours, scope).await
    }

    /// Batched parse health samples over `hours` from `parser_health_5m`,
    /// returning an explicit error when ClickHouse is unavailable so background
    /// alert evaluators do not spuriously resolve active parse-failure episodes.
    pub async fn try_read_parse_rate_samples(
        &self,
        source_ids: &[Uuid],
        hours: i64,
        scope: &ScopeSet,
    ) -> Result<HashMap<Uuid, ParseRateSample>, String> {
        if source_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let hours = hours.clamp(1, 24 * 7);
        let sql = parse_rates_window_sql(
            &self.table_names.read_bare("parser_health_5m"),
            source_ids,
            hours,
            scope,
        );
        let mut cursor = bind_source_scope(self.ch.query(&sql), scope.deny_set())
            .fetch_bytes("JSONEachRow")
            .map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        while let Some(chunk) = cursor.next().await.map_err(|e| e.to_string())? {
            body.extend_from_slice(&chunk);
        }
        let text = String::from_utf8(body).map_err(|e| e.to_string())?;
        Ok(parse_parse_rate_samples_rows(&text, hours))
    }

    /// Best-effort batched post-publish parse health over `parser_health_5m` (`NAN-6222`).
    /// Fails open to an empty map if the rollup table is unavailable.
    pub async fn read_parse_rates_post_publish(
        &self,
        cutoffs: &HashMap<Uuid, DateTime<Utc>>,
        scope: &ScopeSet,
    ) -> HashMap<Uuid, (f64, u64)> {
        if cutoffs.is_empty() {
            return HashMap::new();
        }
        let source_ids: Vec<Uuid> = cutoffs.keys().copied().collect();
        let min_cutoff_secs = cutoffs
            .values()
            .map(DateTime::timestamp)
            .min()
            .unwrap_or_else(|| Utc::now().timestamp());
        let sql = parse_rates_post_publish_sql(
            &self.table_names.read_bare("parser_health_5m"),
            &source_ids,
            min_cutoff_secs,
            scope,
        );
        let mut cursor = match bind_source_scope(self.ch.query(&sql), scope.deny_set())
            .fetch_bytes("JSONEachRow")
        {
            Ok(c) => c,
            Err(err) => {
                tracing::debug!(
                    error = %format!("{err:#}"),
                    "parser_health_5m post-publish query unavailable; failing open"
                );
                return HashMap::new();
            }
        };
        let mut body = Vec::new();
        while let Some(chunk) = match cursor.next().await {
            Ok(next) => next,
            Err(err) => {
                tracing::debug!(
                    error = %format!("{err:#}"),
                    "parser_health_5m post-publish stream error; failing open"
                );
                return HashMap::new();
            }
        } {
            body.extend_from_slice(&chunk);
        }
        let Ok(text) = String::from_utf8(body) else {
            return HashMap::new();
        };
        parse_post_publish_rate_rows(&text, cutoffs)
    }

    /// Best-effort batched parse health samples over `hours` from `parser_health_5m`.
    /// Fails open to an empty map if the rollup table is unavailable.
    pub async fn read_parse_rate_samples(
        &self,
        source_ids: &[Uuid],
        hours: i64,
        scope: &ScopeSet,
    ) -> HashMap<Uuid, ParseRateSample> {
        match self.try_read_parse_rate_samples(source_ids, hours, scope).await {
            Ok(samples) => samples,
            Err(error) => {
                tracing::debug!(%error, "parser_health_5m read unavailable; omitting parsed_pct");
                HashMap::new()
            }
        }
    }

    /// Best-effort batched 24h parse success rate (%) per deployed source from `parser_health_5m`.
    /// Fails open to an empty map if the rollup table is unavailable.
    pub async fn read_parse_rates_24h(
        &self,
        source_ids: &[Uuid],
        scope: &ScopeSet,
    ) -> HashMap<Uuid, f64> {
        self.read_parse_rate_samples(source_ids, 24, scope)
            .await
            .into_iter()
            .map(|(id, s)| (id, s.parsed_pct))
            .collect()
    }

    async fn read(&self, keys: &[String], hours: i64, scope: &ScopeSet) -> Result<Vec<HourlyCount>, String> {
        let sql = hourly_sql(
            &self.table_names.read("logs_per_source_5m_v2"),
            crate::schema::active_log_telemetry_profile(),
            hours,
            scope,
            keys,
        );
        let mut cursor = bind_source_scope(self.ch.query(&sql), scope.deny_set())
            .fetch_bytes("JSONEachRow")
            .map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        while let Some(chunk) = cursor.next().await.map_err(|e| e.to_string())? {
            body.extend_from_slice(&chunk);
        }
        let body = String::from_utf8(body).map_err(|e| e.to_string())?;
        Ok(parse_hourly_rows(&body))
    }
}
