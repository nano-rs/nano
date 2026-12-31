// SPDX-License-Identifier: AGPL-3.0-or-later

//! Late, back-dated and future-dated events on nano/spool (NAN-6320 f126).
//!
//! A real-time rule normally matches at ingest, whatever the event's own time stamp says.
//! When that stream has a gap (flood breaker, ring overflow, ingest restart), the catch-up
//! sweep used to look only at events *stamped* inside the gap. An event that *arrived* in the
//! gap with an older or a slightly later time stamp was never checked. [`LateSweeper::sweep`]
//! checks those: it picks rows by arrival time, which nano sets itself, not by the sender's stamp.
//!
//! Cost follows the data that arrived, not the time range its stamps span. [`ArrivalIndex`]
//! finds the segments holding rows that arrived since the gap began and only those are opened.
//! It reads the arrival range in the segment footer, so rows that compaction or cold tiering
//! moved are still found, and moving old rows causes no scan. Each tick handles a limited number
//! of segments. The gap stays open until all of them are done.
//!
//! Alerts from this check say when the event happened and when it arrived. Each rule may raise a
//! limited number of them per gap ([`LateEventSettings`]). The rest is counted in one system
//! health warning, so an upgrade or a long outage cannot flood people. Only new alerts count:
//! matches that already alerted at ingest are taken out first.
//!
//! What falls outside the late-arrival horizon (72 hours by default) raises a system health
//! warning ([`LateArrivalHealth`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use nano_spool::types::DEFAULT_MAX_FUTURE_SKEW_MS;
use nanosiem_core::detection::late_event::LATE_EVENT_ARRIVED_AFTER_STAMP;
use nanosiem_core::system_health::{
    HealthCategory, HealthSeverity, PublishHealthEvent, SystemHealthRepository,
};
use nanosiem_rules::detection::nano_signals::{find_alerted, AlertKey};
use nanosiem_search::nano_ocsf::detections::{
    compute_rule_window_start_ms, DetectionTickReport, LateArrivalBackcheckConfig,
    NanoDetectionAlert, NanoOcsfDetectionRunner, RuleCoverageGap, RuleEvalError, LATE_EVENT_ARRIVED_STAMP,
    LATE_EVENT_TIME_STAMP, OCSF_CLASS_DEVIATION,
};
use nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane;
use nanosiem_search::nano_ocsf::NanoOcsfRuleSpec;

use super::schedulers::{
    append_npl_base_predicate, collect_backcheck_segment_meta, filter_out_replay_alerts,
    BackcheckSegmentMeta, ScheduledBackcheckState,
};

const OCSF_CLASS_DETECTION_FINDING: u32 = 2004;
/// Clock difference allowed between the ingest nodes and this process. Events read twice
/// because of it are dropped by the already-matched filter and the alert dedup hash.
const ARRIVAL_CLOCK_MARGIN_MS: i64 = 60_000;
/// Segments one tick may open for late events, oldest first. The rest waits for the next tick.
const MAX_LATE_SEGMENTS_PER_TICK: usize = 256;
/// Segment footers one tick may read to learn arrival times. Each footer is read once.
const MAX_FOOTERS_PER_TICK: usize = 512;
/// How long a segment that cannot be read is left alone.
const UNREADABLE_PAUSE_MS: i64 = 10 * 60 * 1_000;
const MAX_FAILED_RULES_PER_TICK: usize = 4;
/// At most one "too old" check per this interval, so a sender cannot turn old stamps into load.
const TOO_OLD_CHECK_INTERVAL_MS: i64 = 10 * 60 * 1_000;
/// The late-event check must run at its limit this long before it is reported as behind.
const SATURATED_WARNING_MS: i64 = 60 * 60 * 1_000;
/// A warning about lost events closes after this long without a new one.
const QUIET_RESOLVE_HOURS: i64 = 24;
/// Matches one rule may bring back from one late pass before they are compared with stored
/// alerts. Far above any sensible alert limit, and low enough to bound memory.
const MAX_LATE_MATCHES_PER_RULE: usize = 2_000;
/// While late segments keep coming, the regular catch-up runs in the first tick, so events stamped
/// inside the gap alert as soon as they did in v2.7.6, and then once in this many ticks.
const REGULAR_SWEEP_EVERY_TICKS: u32 = 20;
/// Rules named in one warning.
const MAX_RULES_NAMED: usize = 10;

const HEALTH_TOO_OLD: &str = "detection:late_events_too_old:";
const HEALTH_BEHIND: &str = "detection:late_event_check_behind";
const HEALTH_DROPPED: &str = "detection:late_event_check_dropped:";
const HEALTH_OVER_LIMIT: &str = "detection:late_alert_limit:";
const HEALTH_CATCHUP_CAPPED: &str = "detection:realtime_catchup_capped";
const HEALTH_SOURCE: &str = "late_arrival_backcheck";
/// Coverage gap reason that keeps a real-time gap open until every late segment was checked.
const LATE_CHECK_UNFINISHED: &str = "late_arrival_check_unfinished";

/// Operator settings of the late check. See `docs/configuration/environment-variables.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LateEventSettings {
    /// `NANO_TIER0_LATE_EVENTS`. Off means real-time rules work as they did in v2.7.6.
    pub enabled: bool,
    /// `NANO_TIER0_LATE_ALERT_LIMIT`: new alerts per rule and gap.
    pub alert_limit: usize,
}

impl Default for LateEventSettings {
    fn default() -> Self {
        Self { enabled: true, alert_limit: 20 }
    }
}

impl LateEventSettings {
    pub(crate) fn from_env() -> Self {
        let var = |name: &str| std::env::var(name).ok();
        Self::parse(var("NANO_TIER0_LATE_EVENTS"), var("NANO_TIER0_LATE_ALERT_LIMIT"))
    }

    fn parse(enabled: Option<String>, limit: Option<String>) -> Self {
        let default = Self::default();
        let enabled = match enabled.as_deref().map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("off" | "false" | "0" | "no") => false,
            None | Some("" | "auto" | "on" | "true" | "1" | "yes") => true,
            Some(other) => {
                tracing::warn!(value = other, "NANO_TIER0_LATE_EVENTS is not on or off; using on");
                true
            }
        };
        let alert_limit = match limit.as_deref().map(str::trim) {
            None | Some("" | "auto") => default.alert_limit,
            Some(value) => value.parse().unwrap_or_else(|_| {
                tracing::warn!(value, "NANO_TIER0_LATE_ALERT_LIMIT is not a number; using the default");
                default.alert_limit
            }),
        };
        Self { enabled, alert_limit }
    }
}

/// Late matches of one rule that got no alert because of the limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OverLimit {
    pub alerts: u64,
    /// The rule matched more than nano read, so `alerts` is a lower bound.
    pub at_least: bool,
    /// Event times of the matches, epoch milliseconds.
    pub first_ms: i64,
    pub last_ms: i64,
}

impl OverLimit {
    fn add(&mut self, other: &Self) {
        self.alerts += other.alerts;
        self.at_least |= other.at_least;
        self.first_ms = self.first_ms.min(other.first_ms);
        self.last_ms = self.last_ms.max(other.last_ms);
    }
}

/// What [`LateSweeper::limit`] decided for one tick. Give it to [`LateSweeper::commit`] once the
/// alerts are stored.
#[derive(Debug, Default)]
pub(crate) struct LateLimit {
    admitted: HashMap<String, usize>,
    pub over: BTreeMap<String, OverLimit>,
}

/// Remembers when the newest row of each segment arrived. A segment never changes, so its footer
/// is read once.
#[derive(Debug, Default)]
pub(crate) struct ArrivalIndex {
    newest_by_segment: HashMap<String, Option<i64>>,
    /// Segments that cannot be read, and when to try again. The others go on without them.
    set_aside: HashMap<String, i64>,
}

/// Segments holding rows that arrived since a given time.
#[derive(Debug, Default)]
struct Arrivals {
    segments: Vec<BackcheckSegmentMeta>,
    /// Every candidate was looked at.
    complete: bool,
    /// Candidates whose arrival times are not known yet: not read so far, or not readable.
    waiting: HashSet<String>,
}

impl ArrivalIndex {
    /// Segments that pass `wanted` and hold a row that arrived at or after `since_ms`. When a
    /// segment does not record arrival times it is kept, so nothing is missed.
    fn arrived_since(
        &mut self,
        nano: &nanosiem_search::NanoOcsfBackend,
        since_ms: i64,
        now_ms: i64,
        wanted: impl Fn(&BackcheckSegmentMeta) -> bool,
    ) -> anyhow::Result<Arrivals> {
        let live = collect_backcheck_segment_meta(nano);
        let ids: HashSet<&str> = live.iter().map(|m| m.segment_id.as_str()).collect();
        self.newest_by_segment.retain(|id, _| ids.contains(id.as_str()));
        self.set_aside.retain(|id, _| ids.contains(id.as_str()));
        // A segment written before `since_ms` cannot hold later rows. `0` means the store does
        // not record when it was written.
        let mut segments: Vec<BackcheckSegmentMeta> = live
            .into_iter()
            .filter(|m| (m.created_at_ms <= 0 || m.created_at_ms >= since_ms) && wanted(m))
            .collect();
        segments.sort_by(|a, b| {
            (a.min_event_time_ms, &a.segment_id).cmp(&(b.min_event_time_ms, &b.segment_id))
        });
        let unread: HashSet<String> = segments
            .iter()
            .filter(|m| !self.newest_by_segment.contains_key(&m.segment_id))
            .filter(|m| self.set_aside.get(&m.segment_id).is_none_or(|&retry| now_ms >= retry))
            .take(MAX_FOOTERS_PER_TICK)
            .map(|m| m.segment_id.clone())
            .collect();
        if !unread.is_empty() {
            let read = nano.segment_arrival_times(&unread)?;
            self.set_aside.retain(|id, _| !read.newest.contains_key(id));
            self.newest_by_segment.extend(read.newest);
            for id in read.unreadable {
                if self.set_aside.insert(id.clone(), now_ms + UNREADABLE_PAUSE_MS).is_none() {
                    tracing::warn!(
                        segment_id = %id,
                        "A stored segment cannot be read; the check for late events goes on without it and tries it again every ten minutes"
                    );
                }
            }
        }
        let mut complete = true;
        let mut waiting = HashSet::new();
        segments.retain(|m| match self.newest_by_segment.get(&m.segment_id) {
            Some(newest) => newest.is_none_or(|ms| ms >= since_ms),
            None => {
                complete &= self.set_aside.contains_key(&m.segment_id);
                waiting.insert(m.segment_id.clone());
                false
            }
        });
        Ok(Arrivals { segments, complete, waiting })
    }

    /// A check over these segments failed. Look at their files again, one may be gone.
    fn look_again<'a>(&mut self, ids: impl IntoIterator<Item = &'a String>) {
        for id in ids {
            self.newest_by_segment.remove(id);
        }
    }
}

/// Which gap the finished segments in [`LateSweeper`] belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SweepKey {
    gap_start_ms: i64,
    gap_end_ms: Option<i64>,
    over_horizon: bool,
}

/// One real-time gap to close.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RealtimeGap {
    pub start_ms: i64,
    /// `None` while the gap is still open.
    pub end_ms: Option<i64>,
    /// The regular sweep reads events stamped up to here.
    pub sweep_end_ms: i64,
    pub now_ms: i64,
}

/// What one late pass did.
#[derive(Debug, Default)]
pub(crate) struct LateSweep {
    pub report: DetectionTickReport,
    /// Segments this pass read. Pass them to [`LateSweeper::mark_done`] once alerts are stored.
    pub segments: Vec<String>,
    /// More segments wait for the next tick.
    pub unfinished: bool,
    /// The regular catch-up runs in this tick even though late segments wait.
    pub regular_due: bool,
}

/// A rule whose check failed, for example because its query is broken. The other rules go on.
#[derive(Debug, Default)]
struct FailedRule {
    failures: u32,
    retry_at_ms: i64,
    /// Segments it still has to read.
    missed: HashSet<String>,
}

impl FailedRule {
    fn failed_again(&mut self, now_ms: i64) {
        // One minute, then two, four and so on, up to 16.
        self.retry_at_ms = now_ms + (60_000 << self.failures.min(4));
        self.failures += 1;
    }
}

/// Checks real-time rules over events that arrived in a gap but are stamped outside it. Lives in
/// memory on the leader. After a restart a gap is simply checked again from its start.
#[derive(Debug, Default)]
pub(crate) struct LateSweeper {
    arrivals: ArrivalIndex,
    done_for: Option<SweepKey>,
    done: HashSet<String>,
    /// Late alerts stored for this gap, per rule.
    alerted: HashMap<String, usize>,
    /// Ticks in a row that left late segments for the next one.
    unfinished_ticks: u32,
    failed: HashMap<String, FailedRule>,
    /// Segments failed rules caught up on in this tick. Done once the alerts are stored.
    caught_up: Vec<(String, HashSet<String>)>,
    /// Matches over the limit since `over_since_ms`, for the one summary warning.
    over: BTreeMap<String, OverLimit>,
    over_last_ms: i64,
}

impl LateSweeper {
    /// Evaluate real-time rules over rows that arrived since the gap began and are stamped before
    /// the window the regular sweep reads, or after it (nano accepts stamps up to 15 minutes
    /// ahead). The three windows touch and never overlap.
    pub(crate) fn sweep(
        &mut self,
        nano: &Arc<nanosiem_search::NanoOcsfBackend>,
        rt_specs: &[NanoOcsfRuleSpec],
        gap: RealtimeGap,
        max_late_arrival_hours: u64,
        max_catchup_secs: u64,
    ) -> anyhow::Result<LateSweep> {
        let cutoff_ms = gap.now_ms.saturating_sub(hours_ms(max_late_arrival_hours));
        let since_ms = gap.start_ms.saturating_sub(ARRIVAL_CLOCK_MARGIN_MS);
        let future_end_ms = gap
            .sweep_end_ms
            .saturating_add(DEFAULT_MAX_FUTURE_SKEW_MS)
            .saturating_add(ARRIVAL_CLOCK_MARGIN_MS);

        let mut over_horizon = false;
        let mut rules: Vec<LateRule> = Vec::new();
        for spec in rt_specs.iter().filter(|s| s.enabled) {
            // Same start as the regular sweep.
            let (regular_start_ms, skipped) = compute_rule_window_start_ms(
                gap.sweep_end_ms,
                (spec.lookback_secs.max(1) as i64).saturating_mul(1_000),
                Some(gap.start_ms),
                (max_catchup_secs.max(1) as i64).saturating_mul(1_000),
            );
            over_horizon |= skipped.is_some();
            let class_uid = spec.class_uid_hint.or_else(|| {
                nano_spool::query::parse_npl(&spec.npl_query)
                    .ok()
                    .and_then(|plan| nano_spool::detection::extract_class_uid_hint(&plan.search))
            });
            let mut spec = spec.clone();
            spec.npl_query = append_npl_base_predicate(
                &spec.npl_query,
                &format!("ingest_time_ms>={since_ms}"),
            );
            rules.push(LateRule { spec, class_uid, regular_start_ms });
        }
        let key = SweepKey { gap_start_ms: gap.start_ms, gap_end_ms: gap.end_ms, over_horizon };
        if self.done_for.as_ref() != Some(&key) {
            self.done_for = Some(key);
            self.done.clear();
            self.alerted.clear();
            self.unfinished_ticks = 0;
            self.failed.clear();
        }
        self.caught_up.clear();
        self.failed.retain(|id, _| rules.iter().any(|r| r.spec.id == *id));
        // A gap longer than one catch-up run is closed in slices, newest first. Older stamps are
        // checked once, with the last slice.
        // With segments left for the next tick, the regular sweep does not run in this one and may
        // start a little later in that one (its start can follow the rule's lookback). So this
        // part then reads up to the gap itself.
        let past_until = |r: &LateRule, unfinished: bool| {
            let regular_start_ms = match unfinished {
                true => r.regular_start_ms.max(gap.start_ms),
                false => r.regular_start_ms,
            };
            (!over_horizon).then(|| (cutoff_ms, regular_start_ms.saturating_sub(1)))
        };
        let future = |_: &LateRule| Some((gap.sweep_end_ms.saturating_add(1), future_end_ms));
        let touches = |m: &BackcheckSegmentMeta, r: &LateRule, window: Option<(i64, i64)>| {
            r.class_uid.is_none_or(|c| c == m.class_uid)
                && m.holds_tenant(r.spec.tenant_id.as_deref())
                && window.is_some_and(|(start, end)| {
                    m.max_event_time_ms >= start && m.min_event_time_ms <= end && start <= end
                })
        };

        let found = self.arrivals.arrived_since(nano, since_ms, gap.now_ms, |m| {
            rules.iter().any(|r| touches(m, r, past_until(r, true)) || touches(m, r, future(r)))
        })?;
        let live = found.segments;
        let mut segments: Vec<&BackcheckSegmentMeta> =
            live.iter().filter(|m| !self.done.contains(&m.segment_id)).collect();
        let unfinished = !found.waiting.is_empty()
            || !self.failed.is_empty()
            || segments.len() > MAX_LATE_SEGMENTS_PER_TICK;
        segments.truncate(MAX_LATE_SEGMENTS_PER_TICK);

        let run_at_ms = gap.now_ms.max(future_end_ms);
        let past = |r: &LateRule| past_until(r, unfinished);
        let mut report = DetectionTickReport::default();
        let windows: [&dyn Fn(&LateRule) -> Option<(i64, i64)>; 2] = [&past, &future];
        let healthy: Vec<&LateRule> =
            rules.iter().filter(|r| !self.failed.contains_key(&r.spec.id)).collect();
        for window in windows {
            let mut specs = Vec::new();
            let mut planned = HashMap::new();
            for &rule in &healthy {
                if segments.iter().any(|m| touches(m, rule, window(rule))) {
                    planned.extend(window(rule).map(|w| (rule.spec.id.clone(), w)));
                    specs.push(rule.spec.clone());
                }
            }
            if specs.is_empty() {
                continue;
            }
            let ids = segments
                .iter()
                .filter(|m| healthy.iter().any(|r| touches(m, r, window(r))))
                .map(|m| m.segment_id.clone())
                .collect();
            let found = run_over(nano, &specs, run_at_ms, &planned, &ids);
            if found.is_err() {
                self.arrivals.look_again(segments.iter().map(|m| &m.segment_id));
            }
            merge_sweep_reports(&mut report, found?);
        }
        let unreadable = report.coverage_gaps.iter().any(|g| g.reason != LATE_CHECK_UNFINISHED);
        if unreadable || !report.errors.is_empty() {
            self.arrivals.look_again(segments.iter().map(|m| &m.segment_id));
        }
        // Rules that failed before catch up on their own, a few per tick.
        let mut due: Vec<&LateRule> = rules
            .iter()
            .filter(|r| self.failed.get(&r.spec.id).is_some_and(|f| gap.now_ms >= f.retry_at_ms))
            .collect();
        due.sort_by_key(|r| self.failed[&r.spec.id].retry_at_ms);
        for rule in due.into_iter().take(MAX_FAILED_RULES_PER_TICK) {
            let missed = &self.failed[&rule.spec.id].missed;
            let ids: HashSet<String> = live
                .iter()
                .map(|m| &m.segment_id)
                .filter(|id| missed.contains(*id))
                .take(MAX_LATE_SEGMENTS_PER_TICK)
                .cloned()
                .collect();
            let mut own = DetectionTickReport::default();
            for window in [past_until(rule, true), future(rule)].into_iter().flatten() {
                let planned = HashMap::from([(rule.spec.id.clone(), window)]);
                let specs = std::slice::from_ref(&rule.spec);
                merge_sweep_reports(&mut own, run_over(nano, specs, run_at_ms, &planned, &ids)?);
            }
            if own.errors.is_empty() && own.coverage_gaps.is_empty() {
                // A segment that is gone was merged. The new one is not done yet.
                let settled = missed
                    .iter()
                    .filter(|id| {
                        ids.contains(*id)
                            || !found.waiting.contains(*id)
                                && !live.iter().any(|m| m.segment_id == **id)
                    })
                    .cloned()
                    .collect();
                self.caught_up.push((rule.spec.id.clone(), settled));
            } else {
                self.arrivals.look_again(&ids);
                if own.errors.is_empty() {
                    // Not the rule, but a segment.
                    own.alerts.clear();
                    own.coverage_gaps.clear();
                    own.errors.push(RuleEvalError {
                        rule_id: rule.spec.id.clone(),
                        rule_name: rule.spec.name.clone(),
                        error: "a stored segment cannot be read".to_string(),
                    });
                }
            }
            merge_sweep_reports(&mut report, own);
        }
        for rule_id in report.errors.iter().map(|e| &e.rule_id).collect::<HashSet<_>>() {
            self.failed.entry(rule_id.clone()).or_default().failed_again(gap.now_ms);
        }
        // `segments` are done after this tick, but not for a failed rule.
        for rule in self.failed.values_mut() {
            rule.missed.extend(segments.iter().map(|m| m.segment_id.clone()));
        }
        for alert in &mut report.alerts {
            alert.is_late_arrival_backcheck = true;
            stamp_late_event(alert, since_ms);
        }
        let regular_due = !unfinished || self.unfinished_ticks % REGULAR_SWEEP_EVERY_TICKS == 0;
        let unfinished = unfinished || !self.failed.is_empty();
        self.unfinished_ticks = if unfinished { self.unfinished_ticks.wrapping_add(1) } else { 0 };
        if unfinished {
            report.coverage_gaps.push(open_gap(&gap, LATE_CHECK_UNFINISHED.to_string()));
        }
        Ok(LateSweep {
            report,
            segments: segments.into_iter().map(|m| m.segment_id.clone()).collect(),
            unfinished,
            regular_due,
        })
    }

    /// Keep at most `limit` late alerts per rule for the current gap. Call this after matches
    /// that already have an alert were taken out, so only new ones count. `late` holds the dedup
    /// hashes of the late alerts, `capped` the rules that matched more than nano read.
    pub(crate) fn limit(
        &self,
        alerts: &mut Vec<NanoDetectionAlert>,
        late: &HashSet<String>,
        capped: &[String],
        limit: usize,
        gap: &RealtimeGap,
    ) -> LateLimit {
        let mut out = LateLimit::default();
        alerts.retain(|alert| {
            if !late.contains(&alert.dedup_hash) {
                return true;
            }
            let before = self.alerted.get(&alert.rule_id).copied().unwrap_or(0);
            let now = out.admitted.entry(alert.rule_id.clone()).or_default();
            if before + *now < limit {
                *now += 1;
                return true;
            }
            let (first_ms, last_ms) = event_times(alert);
            let one = OverLimit { alerts: 1, at_least: false, first_ms, last_ms };
            out.over.entry(alert.rule_id.clone()).and_modify(|o| o.add(&one)).or_insert(one);
            false
        });
        for rule_id in capped {
            out.over
                .entry(rule_id.clone())
                .and_modify(|o| o.at_least = true)
                .or_insert(OverLimit {
                    alerts: 0,
                    at_least: true,
                    first_ms: gap.start_ms,
                    last_ms: gap.sweep_end_ms,
                });
        }
        out
    }

    /// The alerts of this tick are stored: do not read these segments again for this gap, and
    /// count its alerts. Returns every match over the limit since the last quiet day, when this
    /// tick added one.
    pub(crate) fn commit(
        &mut self,
        segments: Vec<String>,
        limited: LateLimit,
        now_ms: i64,
    ) -> Option<&BTreeMap<String, OverLimit>> {
        for (rule_id, count) in limited.admitted {
            *self.alerted.entry(rule_id).or_default() += count;
        }
        for (rule_id, ids) in std::mem::take(&mut self.caught_up) {
            if let Some(rule) = self.failed.get_mut(&rule_id) {
                rule.missed.retain(|id| !ids.contains(id));
                (rule.failures, rule.retry_at_ms) = (0, 0);
                if rule.missed.is_empty() {
                    self.failed.remove(&rule_id);
                }
            }
        }
        // Without finished segments the same matches come again and are counted then.
        let finished = !segments.is_empty();
        self.done.extend(segments);
        if limited.over.is_empty() || !finished {
            return None;
        }
        if now_ms.saturating_sub(self.over_last_ms) >= QUIET_RESOLVE_HOURS * 3_600_000 {
            self.over.clear();
        }
        self.over_last_ms = now_ms;
        for (rule_id, more) in limited.over {
            self.over.entry(rule_id).and_modify(|o| o.add(&more)).or_insert(more);
        }
        Some(&self.over)
    }

    /// The alerts of this tick were not stored: failed rules read the same segments again.
    pub(crate) fn keep_missed(&mut self) {
        self.caught_up.clear();
    }
}

/// Take out late matches that already have an alert, so that only new ones count against the
/// limit (NAN-6342). Uses the same lookup as the limit of scheduled rules.
pub(crate) async fn take_out_alerted(
    pool: &sqlx::PgPool,
    alerts: &mut Vec<NanoDetectionAlert>,
    late: &HashSet<String>,
    rules: &HashMap<String, &nanosiem_core::models::DetectionRule>,
) -> anyhow::Result<()> {
    let keys: Vec<(usize, uuid::Uuid, AlertKey)> = alerts
        .iter()
        .enumerate()
        .filter(|(_, alert)| late.contains(&alert.dedup_hash))
        .filter_map(|(idx, alert)| {
            let rule = rules.get(&alert.rule_id)?;
            Some((idx, rule.id, AlertKey::of(alert, rule.alert_mode)))
        })
        .collect();
    let asked: Vec<(uuid::Uuid, &AlertKey)> = keys.iter().map(|(_, id, key)| (*id, key)).collect();
    let found = find_alerted(pool, &asked).await?;
    let known: HashSet<usize> =
        keys.iter().zip(found).filter(|(_, hit)| *hit).map(|((idx, _, _), _)| *idx).collect();
    let mut idx = 0;
    alerts.retain(|_| {
        idx += 1;
        !known.contains(&(idx - 1))
    });
    Ok(())
}

/// Event times of an alert's matched rows, or its window when the rows carry none.
fn event_times(alert: &NanoDetectionAlert) -> (i64, i64) {
    let times = || {
        alert.matched_rows.iter().filter_map(|r| r.get(LATE_EVENT_TIME_STAMP)?.as_i64())
    };
    (
        times().min().unwrap_or(alert.window_start_ms),
        times().max().unwrap_or(alert.window_end_ms),
    )
}

/// Complete the stamps the alert text is made from. The shared scan writes the event and arrival
/// time. A row from the per-rule scan has no trusted arrival time, so only the lower bound of
/// this pass is written.
fn stamp_late_event(alert: &mut NanoDetectionAlert, since_ms: i64) {
    let window_start_ms = alert.window_start_ms;
    for row in alert.matched_rows.iter_mut().filter_map(serde_json::Value::as_object_mut) {
        if !row.contains_key(LATE_EVENT_TIME_STAMP) {
            let event_ms = row.get("event_time_ms").and_then(|v| match v {
                serde_json::Value::String(text) => text.trim().parse().ok(),
                other => other.as_i64(),
            });
            row.insert(
                LATE_EVENT_TIME_STAMP.to_string(),
                event_ms.unwrap_or(window_start_ms).into(),
            );
        }
        if !row.contains_key(LATE_EVENT_ARRIVED_STAMP) {
            row.insert(LATE_EVENT_ARRIVED_AFTER_STAMP.to_string(), since_ms.into());
        }
    }
}

struct LateRule {
    spec: NanoOcsfRuleSpec,
    class_uid: Option<u32>,
    regular_start_ms: i64,
}

impl LateSweep {
    /// The late pass itself failed. The regular sweep still runs, and the gap stays open.
    pub(crate) fn failed(gap: &RealtimeGap, error: &anyhow::Error) -> Self {
        let mut report = DetectionTickReport::default();
        report.coverage_gaps.push(open_gap(gap, format!("late_arrival_check_failed: {error}")));
        Self { report, ..Default::default() }
    }

    /// Every rule ran over [`Self::segments`], or [`LateSweeper`] remembers that it has to. A rule
    /// that matched more than nano reads is reported in the summary warning instead of being tried
    /// again forever.
    pub(crate) fn is_clean(&self) -> bool {
        self.report.coverage_gaps.iter().all(|g| g.reason == LATE_CHECK_UNFINISHED)
    }
}

fn open_gap(gap: &RealtimeGap, reason: String) -> RuleCoverageGap {
    RuleCoverageGap {
        rule_id: String::new(),
        rule_name: "real-time rules".to_string(),
        window_start_ms: gap.start_ms,
        window_end_ms: gap.sweep_end_ms,
        reason,
    }
}

/// Run rules over the named segments only, on the background lane, so scheduled rules and
/// people's searches go first.
fn run_over(
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    specs: &[NanoOcsfRuleSpec],
    now_ms: i64,
    windows: &HashMap<String, (i64, i64)>,
    segment_ids: &HashSet<String>,
) -> anyhow::Result<DetectionTickReport> {
    let config = LateArrivalBackcheckConfig::from_env()
        .with_max_late_arrival_hours(0)
        .with_dedup_cache_capacity(0)
        .with_max_alerts_per_rule_per_tick(MAX_LATE_MATCHES_PER_RULE)
        .with_arrival_time_stamp();
    let mut report = NanoOcsfDetectionRunner::with_config(Arc::clone(nano), config)
        .with_lane(SearchLane::HeavyLongHaul)
        .tick_over_segments(specs, now_ms, windows, segment_ids)?;
    report.alerts = filter_out_replay_alerts(report.alerts);
    Ok(report)
}

/// Add one pass to another. Every error, cut-off or coverage gap is kept, so the gap is only
/// cleared when both passes were complete. An alert that both found is kept once.
pub(crate) fn merge_sweep_reports(into: &mut DetectionTickReport, late: DetectionTickReport) {
    let known: HashSet<String> = into.alerts.iter().map(|a| a.dedup_hash.clone()).collect();
    into.alerts.extend(late.alerts.into_iter().filter(|a| !known.contains(&a.dedup_hash)));
    into.errors.extend(late.errors);
    into.coverage_gaps.extend(late.coverage_gaps);
    into.truncated_alerts += late.truncated_alerts;
    into.already_alerted += late.already_alerted;
    into.segments_opened += late.segments_opened;
    into.rows_opened += late.rows_opened;
    into.truncated |= late.truncated;
    for (all, more) in [
        (&mut into.truncated_rules, late.truncated_rules),
        (&mut into.scan_cap_truncated_rules, late.scan_cap_truncated_rules),
        (&mut into.rules_with_more_alerts, late.rules_with_more_alerts),
        (&mut into.rules_without_event_id, late.rules_without_event_id),
    ] {
        for rule_id in more {
            if !all.contains(&rule_id) {
                all.push(rule_id);
            }
        }
    }
}

fn hours_ms(hours: u64) -> i64 {
    i64::try_from(hours).unwrap_or(i64::MAX).saturating_mul(3_600_000)
}

/// What one tick found that will never be checked, or is at risk of that.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LateArrivalFindings {
    /// Storage that aged out of the horizon while it still waited for its check.
    pub dropped_segments: usize,
    /// The check has run at its per-tick limit for [`SATURATED_WARNING_MS`].
    pub behind: bool,
}

/// Watches the late-arrival back-check for anything it gives up on. Lives in memory on the
/// leader. `last_tick_ms`, which is stored, tells a new leader where the last one stopped.
#[derive(Debug, Default)]
pub(crate) struct LateArrivalHealth {
    arrivals: ArrivalIndex,
    /// Rows that arrived before this time were checked for "too old".
    checked_to_ms: Option<i64>,
    /// No back-check ran between [`Self::checked_to_ms`] and the start of this leader.
    after_downtime: bool,
    /// Segments already counted in an unfinished check, and the events found so far.
    counted: HashSet<String>,
    too_old: TooOldEvents,
    /// A real-time gap was open since the last finished check.
    realtime_gap: bool,
    saturated_since_ms: Option<i64>,
    /// The "behind" warning is known to be closed, so a quiet tick needs no database call.
    behind_closed: bool,
}

/// Result of a finished "too old" check.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TooOldEvents {
    pub events: u64,
    /// What the check had to open.
    pub segments_opened: usize,
    pub rows_opened: u64,
    pub realtime_gap: bool,
}

impl LateArrivalHealth {
    /// Start watching at `now_ms`. `last_tick_ms` is when the last back-check ran, on any leader.
    pub(crate) fn resume(last_tick_ms: Option<i64>, now_ms: i64) -> Self {
        let from = last_tick_ms.unwrap_or(now_ms).min(now_ms);
        Self {
            checked_to_ms: Some(from),
            after_downtime: now_ms.saturating_sub(from) >= TOO_OLD_CHECK_INTERVAL_MS,
            ..Default::default()
        }
    }

    pub(crate) fn note_realtime_gap(&mut self) {
        self.realtime_gap = true;
    }

    /// Count events that arrived since the last check with a stamp older than the horizon, so no
    /// scheduled rule looks at them. `None` when no check is due or more segments wait for the
    /// next tick. Opens only segments that received such events.
    pub(crate) fn check_too_old(
        &mut self,
        nano: &Arc<nanosiem_search::NanoOcsfBackend>,
        tenant_id: &str,
        has_scheduled_rules: bool,
        max_late_arrival_hours: u64,
        now_ms: i64,
    ) -> anyhow::Result<Option<TooOldEvents>> {
        let from_ms = *self.checked_to_ms.get_or_insert(now_ms);
        let due = self.after_downtime
            || !self.counted.is_empty()
            || now_ms.saturating_sub(from_ms) >= TOO_OLD_CHECK_INTERVAL_MS;
        if !due {
            return Ok(None);
        }
        let mut complete = true;
        // Real-time rules look at every event when it arrives, unless their stream had a gap.
        if has_scheduled_rules || self.realtime_gap {
            let since_ms = from_ms.saturating_sub(ARRIVAL_CLOCK_MARGIN_MS);
            let horizon_ms = hours_ms(max_late_arrival_hours);
            let cutoff_ms = now_ms.saturating_sub(horizon_ms);
            let found = self.arrivals.arrived_since(nano, since_ms, now_ms, |m| {
                m.min_event_time_ms < cutoff_ms
                    && !matches!(m.class_uid, OCSF_CLASS_DETECTION_FINDING | OCSF_CLASS_DEVIATION)
            })?;
            let mut segments = found.segments;
            segments.retain(|m| !self.counted.contains(&m.segment_id));
            complete = found.complete && segments.len() <= MAX_LATE_SEGMENTS_PER_TICK;
            segments.truncate(MAX_LATE_SEGMENTS_PER_TICK);
            if let Some(start_ms) = segments.iter().map(|m| m.min_event_time_ms).min() {
                // While the check runs, an event that was in time at arrival can age past the
                // horizon before it is counted here. It was checked, so it does not count. After
                // downtime nobody checked it, so it does.
                let in_time = if self.after_downtime {
                    String::new()
                } else {
                    format!(" | eval _late_ms=ingest_time_ms-event_time_ms | where _late_ms>{horizon_ms}")
                };
                let spec = NanoOcsfRuleSpec {
                    id: HEALTH_TOO_OLD.to_string(),
                    name: "Events too old for rules".to_string(),
                    tenant_id: Some(tenant_id.to_string()),
                    // Replayed history is left out of detection on purpose.
                    npl_query: format!(
                        r#"ingest_time_ms>={since_ms} unmapped._nano_replay!="true"{in_time} | stats count"#
                    ),
                    lookback_secs: 1,
                    threshold: 1,
                    enabled: true,
                    ..Default::default()
                };
                let ids: HashSet<String> = segments.iter().map(|m| m.segment_id.clone()).collect();
                let windows =
                    HashMap::from([(spec.id.clone(), (start_ms, cutoff_ms.saturating_sub(1)))]);
                let report = run_over(nano, &[spec], now_ms, &windows, &ids)?;
                if !report.errors.is_empty() || !report.coverage_gaps.is_empty() {
                    self.arrivals.look_again(&ids);
                }
                if let Some(error) = report.errors.first() {
                    anyhow::bail!("{}", error.error);
                }
                if let Some(gap) = report.coverage_gaps.first() {
                    anyhow::bail!("{}", gap.reason);
                }
                self.too_old.events += report.alerts.iter().map(|a| a.match_count).sum::<u64>();
                self.too_old.segments_opened += report.segments_opened;
                self.too_old.rows_opened += report.rows_opened;
                self.counted.extend(ids);
            }
        }
        if !complete {
            return Ok(None);
        }
        self.checked_to_ms = Some(now_ms);
        self.after_downtime = false;
        self.counted.clear();
        Ok(Some(TooOldEvents {
            realtime_gap: std::mem::take(&mut self.realtime_gap),
            ..std::mem::take(&mut self.too_old)
        }))
    }

    /// Compare one finished back-check tick with the one before it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe(
        &mut self,
        segments: &[BackcheckSegmentMeta],
        before: &ScheduledBackcheckState,
        after: &ScheduledBackcheckState,
        windows_evaluated: usize,
        windows_cap: usize,
        max_late_arrival_hours: u64,
        now_ms: i64,
    ) -> LateArrivalFindings {
        let cutoff_ms = now_ms.saturating_sub(hours_ms(max_late_arrival_hours));
        let dropped_segments = segments
            .iter()
            .filter(|m| {
                m.max_event_time_ms < cutoff_ms
                    && before.pending_segment_evaluated.contains_key(&m.segment_id)
                    && !after.pending_segment_evaluated.contains_key(&m.segment_id)
                    && !after.seen_segment_ids.contains(&m.segment_id)
            })
            .count();

        if windows_evaluated >= windows_cap.max(1) {
            self.saturated_since_ms.get_or_insert(now_ms);
        } else {
            self.saturated_since_ms = None;
        }
        let behind = self
            .saturated_since_ms
            .is_some_and(|since| now_ms.saturating_sub(since) >= SATURATED_WARNING_MS);

        LateArrivalFindings { dropped_segments, behind }
    }

    /// Publish health warnings for what [`Self::observe`] found.
    pub(crate) async fn report(
        &mut self,
        pool: &sqlx::PgPool,
        found: LateArrivalFindings,
        max_late_arrival_hours: u64,
        now_ms: i64,
    ) {
        let repo = SystemHealthRepository::new(pool.clone());
        if found.dropped_segments > 0 {
            publish(
                &repo,
                PublishHealthEvent::new(
                    HEALTH_DROPPED,
                    HealthCategory::Service,
                    HealthSeverity::High,
                    "Some late events were not checked by scheduled rules",
                    format!(
                        "{} batches of late events waited more than {max_late_arrival_hours} hours \
                         for their check and were dropped from the queue. Search for matches in \
                         that time range by hand.",
                        found.dropped_segments
                    ),
                    "detection_engine",
                    HEALTH_SOURCE,
                ),
            )
            .await;
        }
        if found.behind {
            publish(
                &repo,
                PublishHealthEvent::new(
                    HEALTH_BEHIND,
                    HealthCategory::Service,
                    HealthSeverity::Medium,
                    "Checking late events is running behind",
                    format!(
                        "The check for late events has run at its limit for more than an hour. \
                         Events that wait longer than {max_late_arrival_hours} hours will not be \
                         checked by scheduled rules. Look for a log source that sends old time stamps."
                    ),
                    "detection_engine",
                    HEALTH_SOURCE,
                ),
            )
            .await;
            // Say it again only after another full period at the limit.
            self.saturated_since_ms = Some(now_ms);
            self.behind_closed = false;
        } else if self.saturated_since_ms.is_none() && !self.behind_closed {
            resolve(&repo, HEALTH_BEHIND).await;
            self.behind_closed = true;
        }
    }
}

/// Publish the result of a finished "too old" check, and close warnings that went quiet.
pub(crate) async fn report_too_old(
    pool: &sqlx::PgPool,
    found: TooOldEvents,
    has_scheduled_rules: bool,
    has_realtime_rules: bool,
    max_late_arrival_hours: u64,
) {
    let repo = SystemHealthRepository::new(pool.clone());
    if found.events > 0 {
        let realtime_gap = found.realtime_gap && has_realtime_rules;
        let event =
            too_old_event(found.events, has_scheduled_rules, realtime_gap, max_late_arrival_hours);
        publish(&repo, event).await;
    }
    if !has_realtime_rules {
        resolve(&repo, HEALTH_CATCHUP_CAPPED).await;
    }
    let now = chrono::Utc::now();
    let quiet = chrono::Duration::hours(QUIET_RESOLVE_HOURS);
    for prefix in [HEALTH_TOO_OLD, HEALTH_DROPPED, HEALTH_OVER_LIMIT] {
        if let Err(error) = repo.resolve_stale_by_prefix(prefix, now - quiet).await {
            tracing::debug!(%error, prefix, "Resolving quiet health warnings failed");
        }
    }
}

fn too_old_event(
    events: u64,
    has_scheduled_rules: bool,
    realtime_gap: bool,
    max_late_arrival_hours: u64,
) -> PublishHealthEvent {
    let mut summary = format!(
        "{events} events arrived with a time stamp more than {max_late_arrival_hours} hours in the \
         past."
    );
    if has_scheduled_rules {
        summary.push_str(" Scheduled rules did not check them.");
    }
    if realtime_gap {
        summary.push_str(
            " Real-time checking was interrupted during this time, so real-time rules may have \
             missed them too.",
        );
    }
    summary.push_str(" Look for a log source with a wrong clock or a long delay.");
    PublishHealthEvent::new(
        HEALTH_TOO_OLD,
        HealthCategory::LogSource,
        HealthSeverity::Medium,
        "Events arrived too late for some rules",
        summary,
        "detection_engine",
        HEALTH_SOURCE,
    )
}

/// Warn when a real-time catch-up hit an alert or row limit, and clear the warning once a
/// catch-up completes. The gap itself stays open and is tried again.
pub(crate) async fn report_realtime_catchup_limit(pool: &sqlx::PgPool, capped_rules: &[String]) {
    let repo = SystemHealthRepository::new(pool.clone());
    if capped_rules.is_empty() {
        resolve(&repo, HEALTH_CATCHUP_CAPPED).await;
        return;
    }
    publish(
        &repo,
        PublishHealthEvent::new(
            HEALTH_CATCHUP_CAPPED,
            HealthCategory::Service,
            HealthSeverity::High,
            "Real-time catch-up hit its limit",
            format!(
                "{} real-time rules matched more events than one catch-up run can handle, so some \
                 matches have no alert yet. nano keeps trying. Make these rules more specific: {}",
                capped_rules.len(),
                capped_rules.iter().take(10).cloned().collect::<Vec<_>>().join(", ")
            ),
            "detection_engine",
            HEALTH_SOURCE,
        ),
    )
    .await;
}

/// One warning for every late match that got no alert because of the limit.
pub(crate) async fn report_over_limit(
    pool: &sqlx::PgPool,
    over: &BTreeMap<String, OverLimit>,
    rule_names: &HashMap<String, String>,
    limit: usize,
) {
    let repo = SystemHealthRepository::new(pool.clone());
    publish(&repo, over_limit_event(over, rule_names, limit)).await;
}

fn over_limit_event(
    over: &BTreeMap<String, OverLimit>,
    rule_names: &HashMap<String, String>,
    limit: usize,
) -> PublishHealthEvent {
    let time = |ms: i64| {
        chrono::DateTime::from_timestamp_millis(ms)
            .map_or_else(|| ms.to_string(), |t| t.format("%Y-%m-%d %H:%M UTC").to_string())
    };
    let mut rules: Vec<_> = over.iter().collect();
    rules.sort_by(|a, b| b.1.alerts.cmp(&a.1.alerts).then_with(|| a.0.cmp(b.0)));
    let more = rules.len().saturating_sub(MAX_RULES_NAMED);
    let mut lines: Vec<String> = rules
        .iter()
        .take(MAX_RULES_NAMED)
        .map(|(id, o)| {
            let name = rule_names.get(*id).unwrap_or(id);
            let count = match (o.alerts, o.at_least) {
                (0, _) => "an unknown number of matches".to_string(),
                (n, true) => format!("more than {n} matches"),
                (n, false) => format!("{n} matches"),
            };
            format!("{name}: {count}, events from {} to {}", time(o.first_ms), time(o.last_ms))
        })
        .collect();
    if more > 0 {
        lines.push(format!("and {more} more rules"));
    }
    PublishHealthEvent::new(
        HEALTH_OVER_LIMIT,
        HealthCategory::Service,
        HealthSeverity::High,
        "Too many late events for single alerts",
        format!(
            "Late events matched real-time rules more often than the limit of {limit} alerts per \
             rule and check. These matches have no alert. Run the rule in Search for the time \
             range to see them. {}.",
            lines.join("; ")
        ),
        "detection_engine",
        HEALTH_SOURCE,
    )
}

async fn publish(repo: &SystemHealthRepository, event: PublishHealthEvent) {
    tracing::warn!(key = %event.dedup_key, summary = %event.summary, "Late-arrival coverage warning");
    if let Err(error) = repo.publish(&event).await {
        tracing::warn!(%error, key = %event.dedup_key, "Publishing a late-arrival health warning failed");
    }
}

async fn resolve(repo: &SystemHealthRepository, key: &str) {
    if let Err(error) = repo.resolve_by_dedup_key(key).await {
        tracing::debug!(%error, key, "Resolving a late-arrival health warning failed");
    }
}

#[cfg(test)]
mod tests {
    use super::super::nano_test_store::NanoTestStore;
    use super::*;

    const NOW: i64 = 1_790_000_000_000;
    const HOUR: i64 = 3_600_000;

    fn seg(id: &str, min: i64, max: i64) -> BackcheckSegmentMeta {
        BackcheckSegmentMeta {
            segment_id: id.to_string(),
            tenant_id: "default".to_string(),
            class_uid: 3002,
            min_event_time_ms: min,
            max_event_time_ms: max,
            compaction_level: 0,
            created_at_ms: 0,
            tenant_ids: Vec::new(),
        }
    }

    fn observe(
        health: &mut LateArrivalHealth,
        segments: &[BackcheckSegmentMeta],
        windows: usize,
        now_ms: i64,
    ) -> LateArrivalFindings {
        let state = ScheduledBackcheckState::default();
        health.observe(segments, &state, &state, windows, 64, 72, now_ms)
    }

    const MIN: i64 = 60_000;
    const LOGONS: &str = "class_uid=3002 status_id=2";
    const DAY_SECS: u64 = 24 * 3_600;

    fn rt_rule() -> NanoOcsfRuleSpec {
        NanoOcsfRuleSpec {
            id: "rt".to_string(),
            name: "RT".to_string(),
            npl_query: "class_uid=3002 status_id=2".to_string(),
            lookback_secs: 300,
            threshold: 1,
            enabled: true,
            alert_mode: nanosiem_core::models::AlertMode::PerEvent,
            risk_entity_field: Some("user.name".to_string()),
            ..Default::default()
        }
    }

    fn gap(start_ms: i64, end_ms: i64) -> RealtimeGap {
        RealtimeGap { start_ms, end_ms: Some(end_ms), sweep_end_ms: end_ms, now_ms: end_ms }
    }

    fn late(sweeper: &mut LateSweeper, store: &NanoTestStore, gap: RealtimeGap) -> LateSweep {
        let out = sweeper.sweep(&store.open(), &[rt_rule()], gap, 72, DAY_SECS).unwrap();
        assert!(out.report.errors.is_empty(), "{:?}", out.report.errors);
        out
    }

    fn cost(sweep: &LateSweep) -> (usize, u64, usize) {
        (sweep.report.segments_opened, sweep.report.rows_opened, sweep.report.alerts.len())
    }

    fn check_too_old(
        health: &mut LateArrivalHealth,
        store: &NanoTestStore,
        scheduled: bool,
        now_ms: i64,
    ) -> Option<TooOldEvents> {
        health.check_too_old(&store.open(), "default", scheduled, 72, now_ms).unwrap()
    }

    /// Three days of stored data: one segment of 20 rows per hour, received on time.
    fn three_stored_days(now: i64) -> NanoTestStore {
        let mut store = NanoTestStore::new("default");
        for hour in 1..=71 {
            let at = now - hour * HOUR - 30 * MIN;
            let rows = (0..20).map(|i| store.logon("stored", at + i, at + i + 5)).collect();
            store.put(&format!("stored_{hour}"), "l0", rows);
        }
        store
    }

    #[test]
    fn f126_a_quiet_install_opens_nothing_when_storage_is_compacted_or_tiered() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = three_stored_days(now);
        // Compaction and tiering write old rows into new segments.
        for (name, tier) in [("compacted", "l1"), ("compacted_again", "l2")] {
            let rows = (1..=70)
                .map(|h| store.logon("moved", now - h * HOUR, now - h * HOUR + 5))
                .collect();
            store.put(name, tier, rows);
        }
        let mut sweeper = LateSweeper::default();
        let sweep = late(&mut sweeper, &store, gap(now - 15 * MIN, now));
        assert_eq!(cost(&sweep), (0, 0, 0));
        assert!(!sweep.unfinished && sweep.is_clean());
    }

    #[test]
    fn f126_one_event_stamped_71_hours_back_opens_one_segment() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = three_stored_days(now);
        let mut sweeper = LateSweeper::default();
        for round in 0..3 {
            let at = now + round * 15 * MIN;
            let row = store.logon("late", at - 71 * HOUR, at - MIN);
            store.put(&format!("late_{round}"), "l0", vec![row]);
            let sweep = late(&mut sweeper, &store, gap(at - 13 * MIN, at));
            assert_eq!(cost(&sweep), (1, 1, 1), "round {round}");
            assert!(sweep.report.alerts[0].is_late_arrival_backcheck);
        }
    }

    #[test]
    fn f126_a_late_event_that_was_compacted_before_the_check_is_found() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = three_stored_days(now);
        let mut rows: Vec<_> = (1..=40)
            .map(|h| store.logon("moved", now - h * HOUR, now - h * HOUR + 5))
            .collect();
        rows.push(store.logon("late", now - 30 * HOUR, now - 5 * MIN));
        store.put("compacted", "l2", rows);
        let sweep = late(&mut LateSweeper::default(), &store, gap(now - 10 * MIN, now));
        assert_eq!(cost(&sweep), (1, 41, 1));
        assert_eq!(sweep.report.alerts[0].match_count, 1);
    }

    #[test]
    fn f126_a_long_outage_reads_each_late_segment_once() {
        let now = chrono::Utc::now().timestamp_millis();
        // Longer than one catch-up run: the first slice covers the last 24 hours.
        let mut store = three_stored_days(now);
        let row = store.logon("late", now - 60 * HOUR, now - 5 * MIN);
        store.put("late", "l0", vec![row]);
        let mut sweeper = LateSweeper::default();
        let first = late(&mut sweeper, &store, gap(now - 40 * HOUR, now));
        assert_eq!(cost(&first), (0, 0, 0), "older stamps wait for the last slice");
        let rest = RealtimeGap { sweep_end_ms: now - 24 * HOUR, ..gap(now - 40 * HOUR, now) };
        let last = late(&mut sweeper, &store, rest);
        assert_eq!(cost(&last), (1, 1, 1));
        // A 24 hour outage with events that kept their time needs no late scan at all.
        let mut outage = NanoTestStore::new("default");
        for hour in 0..24 {
            let at = now - hour * HOUR - MIN;
            let row = outage.logon("on_time", at, at + 5);
            outage.put(&format!("outage_{hour}"), "l0", vec![row]);
        }
        let none = late(&mut LateSweeper::default(), &outage, gap(now - 24 * HOUR, now));
        assert_eq!(cost(&none), (0, 0, 0));
    }

    #[test]
    fn f126_a_flood_of_late_segments_is_checked_in_parts_and_keeps_the_gap_open() {
        use super::super::schedulers::{
            decide_realtime_gap_reconciliation, evaluate_realtime_gap_with_late_arrivals,
            GapReconcileDecision,
        };
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        let total = MAX_LATE_SEGMENTS_PER_TICK + 10;
        for i in 0..total {
            let row = store.logon(&format!("late_{i}"), now - 40 * HOUR + i as i64, now - MIN);
            store.put(&format!("late_{i:04}"), "l0", vec![row]);
        }
        let nano = store.open();
        let gap = gap(now - 10 * MIN, now);
        let mut sweeper = LateSweeper::default();
        let run = |sweeper: &mut LateSweeper| {
            let rules = [rt_rule()];
            evaluate_realtime_gap_with_late_arrivals(
                &nano, &rules, sweeper, true, gap, 72, DAY_SECS,
            )
            .unwrap()
        };
        let first = run(&mut sweeper);
        assert_eq!(first.late_segments.len(), MAX_LATE_SEGMENTS_PER_TICK);
        assert_eq!(
            decide_realtime_gap_reconciliation(gap.start_ms, now, &first.report, 0),
            GapReconcileDecision::RetainUnchanged
        );
        // The alerts could not be stored: the same segments come again.
        let again = run(&mut sweeper);
        assert!(again.late_unfinished);
        assert_eq!(again.report.segments_opened, MAX_LATE_SEGMENTS_PER_TICK);
        assert_eq!(again.late_segments, first.late_segments);
        sweeper.commit(again.late_segments, LateLimit::default(), now);
        let last = run(&mut sweeper);
        assert!(!last.late_unfinished);
        assert_eq!(last.late_segments.len(), 10);
        assert!(matches!(
            decide_realtime_gap_reconciliation(gap.start_ms, now, &last.report, 0),
            GapReconcileDecision::FullClear { .. }
        ));
        let hashes: HashSet<&String> =
            first.report.alerts.iter().chain(&last.report.alerts).map(|a| &a.dedup_hash).collect();
        assert_eq!(hashes.len(), total, "every late event alerts once");
    }

    /// A segment is in the catalog, but its file is gone. Everything else goes on.
    #[tokio::test]
    async fn f126_a_segment_that_cannot_be_read_does_not_stop_the_others() {
        use super::super::schedulers::evaluate_realtime_gap_with_late_arrivals;
        use nano_spool::storage::{
            hex_encode, sha256, write_segment_atomic_with_sidecar, CatalogSegmentRecord,
            CatalogTier, ColdTierConfig, InMemoryObjectStore, InMemorySegmentCatalog, ObjectStore,
            SegmentCatalog, SegmentFormat, WriterConfig,
        };
        let now = chrono::Utc::now().timestamp_millis();
        let mut rows = NanoTestStore::new("default");
        let objects: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let nano = Arc::new(
            nanosiem_search::NanoOcsfBackend::open_with_multi_vm(
                &rows.dir,
                Arc::clone(&catalog),
                Arc::clone(&objects),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        let segments = [
            ("late_0", now - 40 * HOUR),
            ("late_1", now - 40 * HOUR + 1),
            ("late_gone", now - 40 * HOUR + 2),
            ("late_3", now - 40 * HOUR + 3),
            ("too_old", now - 90 * HOUR),
            ("too_old_gone", now - 91 * HOUR),
            ("in_gap", now - 5 * MIN),
        ];
        for (name, at) in segments {
            let row = rows.logon(name, at, now - MIN);
            let file = rows.dir.join(format!("{name}.tmp"));
            let config = WriterConfig {
                segment_id: name.to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            };
            let (meta, _) = write_segment_atomic_with_sidecar(&file, vec![row], config).unwrap();
            let bytes = std::fs::read(&file).unwrap();
            let key = format!("segments/{name}.seg");
            if !name.ends_with("gone") {
                objects.put(&key, &bytes).unwrap();
            }
            catalog
                .register_segment(CatalogSegmentRecord {
                    segment_id: name.to_string(),
                    node_id: "node-1".to_string(),
                    object_uri: format!("mem://{key}"),
                    object_key: key,
                    format: SegmentFormat::Seg,
                    sha256: hex_encode(&sha256(&bytes)),
                    class_uid: 3002,
                    ocsf_version: meta.ocsf_version,
                    min_event_time_ms: at,
                    max_event_time_ms: at,
                    row_count: meta.row_count,
                    bytes: bytes.len() as u64,
                    raw_wire_bytes: meta.raw_wire_bytes,
                    source_type_ids: meta.source_type_ids.clone(),
                    source_type_names: meta.source_type_names.clone(),
                    source_type_counts: meta.source_type_counts.clone(),
                    tenant_ids: vec!["default".to_string()],
                    tier: CatalogTier::Hot,
                    compaction_level: 0,
                    created_at_ms: now - MIN,
                    tombstoned_at_ms: None,
                    flush_id: None,
                })
                .await
                .unwrap();
        }
        let gone = HashSet::from(["late_gone".to_string(), "too_old_gone".to_string()]);
        assert_eq!(nano.segment_arrival_times(&gone).unwrap().unreadable, gone);
        let gap = gap(now - 10 * MIN, now);
        let mut sweeper = LateSweeper::default();
        let mut found = HashSet::new();
        let mut regular_runs = 0;
        for tick in 0..=2 * REGULAR_SWEEP_EVERY_TICKS as i64 {
            let out = evaluate_realtime_gap_with_late_arrivals(
                &nano,
                &[rt_rule()],
                &mut sweeper,
                true,
                RealtimeGap { now_ms: now + tick * 15_000, ..gap },
                72,
                DAY_SECS,
            )
            .unwrap();
            regular_runs += u32::from(!out.late_unfinished);
            assert!(!out.report.coverage_gaps.is_empty(), "the gap stays open");
            for alert in &out.report.alerts {
                found.insert(alert.matched_rows[0]["user.name"].as_str().unwrap().to_string());
            }
            sweeper.commit(out.late_segments, LateLimit::default(), now);
        }
        for user in ["late_0", "late_1", "late_3", "in_gap"] {
            assert!(found.contains(user), "{user} is missing: {found:?}");
        }
        assert!(regular_runs >= 2, "the regular catch-up still runs: {regular_runs}");
        let mut health = LateArrivalHealth::resume(Some(now - 20 * MIN), now);
        let counted = (0..3)
            .find_map(|_| health.check_too_old(&nano, "default", true, 72, now).ok().flatten())
            .expect("the check ends");
        assert_eq!(counted.events, 1);
    }

    /// A rule with an error does not hold back the others, also past the segments of one tick,
    /// and catches up once it works again.
    #[test]
    fn f126_a_rule_with_an_error_does_not_stop_the_others() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        let total = MAX_LATE_SEGMENTS_PER_TICK + 10;
        for i in 0..total {
            let row = store.logon("late", now - 40 * HOUR + i as i64, now - MIN);
            store.put(&format!("late_{i:04}"), "l0", vec![row]);
        }
        let nano = store.open();
        let other = |query: &str| NanoOcsfRuleSpec {
            id: "other".to_string(),
            npl_query: query.to_string(),
            ..rt_rule()
        };
        let mut sweeper = LateSweeper::default();
        let mut found: HashMap<String, HashSet<String>> = HashMap::new();
        let mut open = true;
        for tick in 0..20 {
            let query = if tick < 4 { "class_uid=3002 | ((( invalid syntax" } else { LOGONS };
            let at = RealtimeGap { now_ms: now + tick * 2 * MIN, ..gap(now - 10 * MIN, now) };
            let sweep = sweeper.sweep(&nano, &[rt_rule(), other(query)], at, 72, DAY_SECS).unwrap();
            assert!(sweep.is_clean(), "{:?}", sweep.report.coverage_gaps);
            open = sweep.unfinished
                || !sweep.report.errors.is_empty()
                || !sweep.report.coverage_gaps.is_empty();
            assert!(open || tick > 4, "tick {tick}: the gap is closed too early");
            for alert in sweep.report.alerts {
                found.entry(alert.rule_id).or_default().insert(alert.dedup_hash);
            }
            if tick == 3 {
                assert_eq!(found["rt"].len(), total, "the good rule is done");
            }
            sweeper.commit(sweep.segments, LateLimit::default(), now);
        }
        assert_eq!(found["other"].len(), total, "the other rule caught up");
        assert!(!open, "the gap can be closed");
    }

    #[test]
    fn f126_a_steady_flood_of_late_segments_does_not_stop_the_regular_catch_up() {
        use super::super::schedulers::{
            decide_realtime_gap_reconciliation, evaluate_realtime_gap_with_late_arrivals,
            GapReconcileDecision,
        };
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        for i in 0..=MAX_LATE_SEGMENTS_PER_TICK {
            let row = store.logon("late", now - 40 * HOUR + i as i64, now - MIN);
            store.put(&format!("late_{i:04}"), "l0", vec![row]);
        }
        let row = store.logon("in_gap", now - 5 * MIN, now - 5 * MIN);
        store.put("in_gap", "l0", vec![row]);
        let nano = store.open();
        let gap = gap(now - 10 * MIN, now);
        let mut sweeper = LateSweeper::default();
        // Nothing is committed, so late segments are always waiting.
        for tick in 0..=REGULAR_SWEEP_EVERY_TICKS {
            let rules = [rt_rule()];
            let out = evaluate_realtime_gap_with_late_arrivals(
                &nano, &rules, &mut sweeper, true, gap, 72, DAY_SECS,
            )
            .unwrap();
            let regular_ran = !out.late_unfinished;
            assert_eq!(regular_ran, tick % REGULAR_SWEEP_EVERY_TICKS == 0, "tick {tick}");
            if regular_ran {
                let regular =
                    out.report.alerts.iter().filter(|a| !out.late_hashes.contains(&a.dedup_hash));
                assert_eq!(regular.count(), 1);
                assert_eq!(
                    decide_realtime_gap_reconciliation(gap.start_ms, now, &out.report, 0),
                    GapReconcileDecision::RetainUnchanged
                );
            }
        }
    }

    /// The limit is only for events v2.7.6 missed. What is stamped inside the gap alerts as before,
    /// in the first run, however many late events came first.
    #[test]
    fn f126_the_limit_never_holds_back_an_event_stamped_inside_the_gap() {
        use super::super::schedulers::{
            evaluate_realtime_gap_catchup_shared, evaluate_realtime_gap_with_late_arrivals,
        };
        let now = chrono::Utc::now().timestamp_millis();
        for late_segments in [1, MAX_LATE_SEGMENTS_PER_TICK + 5] {
            let mut store = NanoTestStore::new("default");
            for i in 0..late_segments {
                let rows = (0..40)
                    .map(|n| store.logon("late", now - 40 * HOUR + (i * 40 + n) as i64, now - 9 * MIN))
                    .collect();
                store.put(&format!("late_{i:04}"), "l0", rows);
            }
            // One segment holds both kinds.
            let mut rows: Vec<_> =
                (0..30).map(|i| store.logon("in_gap", now - 5 * MIN + i, now - 5 * MIN)).collect();
            rows.push(store.logon("late", now - 41 * HOUR, now - 5 * MIN));
            store.put("mixed", "l0", rows);
            let nano = store.open();
            let gap = gap(now - 10 * MIN, now);
            let rules = [rt_rule()];
            let as_before =
                evaluate_realtime_gap_catchup_shared(&nano, &rules, gap.start_ms, now, DAY_SECS)
                    .unwrap();
            let expected: HashSet<String> =
                as_before.alerts.into_iter().map(|a| a.dedup_hash).collect();
            assert_eq!(expected.len(), 30);

            let mut sweeper = LateSweeper::default();
            // The limit was used up earlier in this gap.
            sweeper.sweep(&nano, &rules, gap, 72, DAY_SECS).unwrap();
            sweeper.unfinished_ticks = 0;
            sweeper.alerted.insert("rt".to_string(), 20);
            let mut out = evaluate_realtime_gap_with_late_arrivals(
                &nano, &rules, &mut sweeper, true, gap, 72, DAY_SECS,
            )
            .unwrap();
            let limited =
                sweeper.limit(&mut out.report.alerts, &out.late_hashes, &out.late_capped, 20, &gap);
            let kept: HashSet<String> =
                out.report.alerts.into_iter().map(|a| a.dedup_hash).collect();
            assert_eq!(kept, expected, "{late_segments} late segments");
            assert!(limited.over["rt"].alerts >= 40);
        }
    }

    #[test]
    fn f126_switched_off_the_catch_up_is_the_one_of_v2_7_6() {
        use super::super::schedulers::{
            evaluate_realtime_gap_catchup_shared, evaluate_realtime_gap_with_late_arrivals,
        };
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        let rows = vec![
            store.logon("in_gap", now - 5 * MIN, now - 5 * MIN),
            store.logon("late", now - 40 * HOUR, now - 5 * MIN),
            store.logon("ahead", now + 8 * MIN, now - 5 * MIN),
        ];
        store.put("rows", "l0", rows);
        let nano = store.open();
        let rules = [rt_rule()];
        let run = |enabled| {
            evaluate_realtime_gap_with_late_arrivals(
                &nano,
                &rules,
                &mut LateSweeper::default(),
                enabled,
                gap(now - 10 * MIN, now),
                72,
                DAY_SECS,
            )
            .unwrap()
        };
        let old =
            evaluate_realtime_gap_catchup_shared(&nano, &rules, now - 10 * MIN, now, DAY_SECS)
                .unwrap();
        let off = run(false);
        let rows = |r: &DetectionTickReport| {
            r.alerts.iter().map(|a| (a.dedup_hash.clone(), a.matched_rows.clone())).collect::<Vec<_>>()
        };
        assert_eq!(rows(&off.report), rows(&old));
        assert_eq!((off.report.alerts.len(), off.late_hashes.len()), (1, 0));
        let on = run(true);
        assert_eq!((on.report.alerts.len(), on.late_hashes.len()), (3, 2));
    }

    #[test]
    fn f126_the_settings_have_safe_defaults() {
        let parse = |a: Option<&str>, b: Option<&str>| {
            LateEventSettings::parse(a.map(Into::into), b.map(Into::into))
        };
        let default = LateEventSettings { enabled: true, alert_limit: 20 };
        assert_eq!(parse(None, None), default);
        assert_eq!(parse(Some("maybe"), Some("lots")), default);
        assert_eq!(parse(Some(""), Some("auto")), default);
        for off in ["off", "OFF ", "false", "0", "no"] {
            assert!(!parse(Some(off), None).enabled, "{off}");
        }
        assert_eq!(parse(Some("on"), Some("5")), LateEventSettings { alert_limit: 5, ..default });
        assert_eq!(parse(None, Some("0")).alert_limit, 0);
    }

    #[test]
    fn f126_a_late_alert_says_when_the_event_happened_and_when_it_arrived() {
        use nanosiem_core::detection::late_event::late_event_note;
        let now = chrono::Utc::now().timestamp_millis();
        let (event_ms, arrived_ms) = (now - 40 * HOUR, now - 5 * MIN);
        let mut store = NanoTestStore::new("default");
        let row = store.logon("late", event_ms, arrived_ms);
        store.put("late", "l0", vec![row]);
        let utc = |ms: i64| {
            let t = chrono::DateTime::from_timestamp_millis(ms).unwrap();
            t.format("%Y-%m-%d %H:%M:%S UTC").to_string()
        };
        for (query, reached) in [
            ("class_uid=3002 status_id=2", format!("nano at {}", utc(arrived_ms))),
            // Without a trusted arrival time per row, the text gives the lower bound.
            (
                "class_uid=3002 | where status_id=2 | dedup user.name",
                format!("nano after {}", utc(now - 11 * MIN)),
            ),
        ] {
            let rule = NanoOcsfRuleSpec { npl_query: query.to_string(), ..rt_rule() };
            let sweep = LateSweeper::default()
                .sweep(&store.open(), &[rule], gap(now - 10 * MIN, now), 72, DAY_SECS)
                .unwrap();
            assert_eq!(sweep.report.alerts.len(), 1, "{query}: {:?}", sweep.report);
            let note = late_event_note(&sweep.report.alerts[0].to_matched_events_json()).unwrap();
            assert!(note.contains(&utc(event_ms)) && note.contains(&reached), "{note}");
        }
    }

    #[test]
    fn f126_only_new_late_alerts_count_against_the_limit() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        let rows = (0..150)
            .map(|i| store.logon(&format!("u{i}"), now - 40 * HOUR + i, now - 5 * MIN))
            .collect();
        store.put("late", "l0", rows);
        let gap = gap(now - 10 * MIN, now);
        let mut sweeper = LateSweeper::default();
        let sweep = late(&mut sweeper, &store, gap);
        // The runner itself must not stop at its usual 100.
        assert_eq!(sweep.report.alerts.len(), 150);
        let hashes: HashSet<String> =
            sweep.report.alerts.iter().map(|a| a.dedup_hash.clone()).collect();
        // 120 of them alerted at ingest, so the already-matched filter took them out.
        let mut alerts = sweep.report.alerts[120..].to_vec();
        let mut regular = sweep.report.alerts[0].clone();
        regular.dedup_hash = "regular".to_string();
        alerts.push(regular);
        let limited = sweeper.limit(&mut alerts, &hashes, &[], 20, &gap);
        assert_eq!(alerts.len(), 21, "20 late alerts and the regular one");
        assert_eq!(limited.over["rt"].alerts, 10);
        assert_eq!(limited.over["rt"].last_ms, now - 40 * HOUR + 149);
        let over = sweeper.commit(sweep.segments, limited, now).unwrap();
        assert_eq!(over["rt"].alerts, 10);

        // The next tick of the same gap has nothing left of the limit. Another rule has.
        let mut more = sweep.report.alerts[..3].to_vec();
        more[2].rule_id = "other".to_string();
        let limited = sweeper.limit(&mut more, &hashes, &[], 20, &gap);
        assert_eq!(more.iter().map(|a| a.rule_id.as_str()).collect::<Vec<_>>(), ["other"]);
        // The alerts were not stored, so nothing is counted yet.
        assert!(sweeper.commit(Vec::new(), limited, now).is_none());
        // A new gap starts again.
        late(&mut sweeper, &store, RealtimeGap { start_ms: gap.start_ms + MIN, ..gap });
        let mut fresh = sweep.report.alerts[..3].to_vec();
        assert!(sweeper.limit(&mut fresh, &hashes, &[], 20, &gap).over.is_empty());
    }

    #[test]
    fn f126_a_rule_that_matches_more_than_nano_reads_is_reported_once_and_ends() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        let rows = (0..MAX_LATE_MATCHES_PER_RULE as i64 + 5)
            .map(|i| store.logon("late", now - 40 * HOUR + i, now - 5 * MIN))
            .collect();
        store.put("late", "l0", rows);
        let gap = gap(now - 10 * MIN, now);
        let mut sweeper = LateSweeper::default();
        let out = super::super::schedulers::evaluate_realtime_gap_with_late_arrivals(
            &store.open(), &[rt_rule()], &mut sweeper, true, gap, 72, DAY_SECS,
        )
        .unwrap();
        assert_eq!(out.late_capped, ["rt"]);
        assert!(out.report.truncated_rules.is_empty(), "the gap can close");
        let mut alerts = out.report.alerts;
        let limited = sweeper.limit(&mut alerts, &out.late_hashes, &out.late_capped, 20, &gap);
        assert_eq!(alerts.len(), 20);
        let over = sweeper.commit(out.late_segments, limited, now).unwrap();
        assert!(over["rt"].at_least);
        let names = HashMap::from([("rt".to_string(), "Failed logons".to_string())]);
        let text = over_limit_event(over, &names, 20).summary;
        assert!(text.contains("Failed logons: more than 1980 matches"), "{text}");
        assert!(text.contains("limit of 20 alerts"), "{text}");
        let again = late(&mut sweeper, &store, gap);
        assert_eq!(cost(&again), (0, 0, 0));
    }

    #[test]
    fn f126_one_warning_covers_every_rule_until_a_quiet_day() {
        let one = |alerts| OverLimit { alerts, at_least: false, first_ms: NOW, last_ms: NOW };
        let tick = |rule: String| LateLimit {
            over: BTreeMap::from([(rule, one(5))]),
            ..Default::default()
        };
        let mut sweeper = LateSweeper::default();
        for i in 0..12 {
            sweeper.commit(vec!["s".into()], tick(format!("rule_{i:02}")), NOW + i * HOUR);
        }
        let over = sweeper.commit(vec!["s".into()], tick("rule_00".into()), NOW + 12 * HOUR).unwrap();
        let text = over_limit_event(over, &HashMap::new(), 20).summary;
        assert!(text.contains("rule_00: 10 matches") && text.contains("and 2 more rules"), "{text}");
        let later = NOW + 40 * HOUR;
        assert_eq!(sweeper.commit(vec!["s".into()], tick("x".into()), later).unwrap().len(), 1);
    }

    #[test]
    fn f126_an_event_stamped_ahead_that_arrives_in_a_gap_is_matched_once() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        let rows = vec![
            store.logon("ahead", now + 8 * MIN, now - 5 * MIN),
            store.logon("limit", now + 15 * MIN - 1, now - MIN),
            // Arrived before the gap, so it was checked at ingest.
            store.logon("handled", now + 2 * MIN, now - 12 * MIN),
        ];
        store.put("ahead", "l0", rows);
        let sweep = late(&mut LateSweeper::default(), &store, gap(now - 10 * MIN, now));
        assert_eq!(sweep.report.alerts.len(), 2);
        let hashes = |sweep: &LateSweep| {
            sweep.report.alerts.iter().map(|a| a.dedup_hash.clone()).collect::<HashSet<_>>()
        };
        // A new leader looks again. The same hashes come out, and PostgreSQL keeps one alert each.
        let failover = late(&mut LateSweeper::default(), &store, gap(now - 10 * MIN, now));
        assert_eq!(hashes(&failover), hashes(&sweep));
        // So does a later sweep that covers the stamps themselves.
        let later = now + 20 * MIN;
        let regular = super::super::schedulers::evaluate_realtime_gap_catchup_shared(
            &store.open(),
            &[rt_rule()],
            now + 5 * MIN,
            later,
            DAY_SECS,
        )
        .unwrap();
        assert_eq!(regular.alerts.len(), 2);
        assert!(regular.alerts.iter().all(|a| hashes(&sweep).contains(&a.dedup_hash)));
    }

    #[test]
    fn f126_a_new_leader_continues_the_safety_check_where_the_last_one_stopped() {
        use super::super::schedulers::resume_safety_reconcile_ms as resume;
        // First start after an upgrade: nothing old is looked at.
        assert_eq!(resume(None, 900, DAY_SECS, NOW), NOW);
        assert_eq!(resume(Some(NOW - MIN), 900, DAY_SECS, NOW), NOW - 16 * MIN);
        assert_eq!(resume(Some(NOW - 100 * HOUR), 900, DAY_SECS, NOW), NOW - 24 * HOUR);
        assert_eq!(resume(Some(NOW + HOUR), 0, DAY_SECS, NOW), NOW);
    }

    #[test]
    fn f126_a_tiered_segment_is_opened_only_when_new_rows_are_in_it() {
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, ColdTierConfig, ColdTierFormat, ColdTierOptions,
            LiveOcsfStore, ManifestCoordinator,
        };
        let now = chrono::Utc::now().timestamp_millis();
        for (format, late_row) in [
            (ColdTierFormat::Parquet, false),
            (ColdTierFormat::Parquet, true),
            (ColdTierFormat::Seg, false),
            (ColdTierFormat::Seg, true),
        ] {
            let mut store = NanoTestStore::new("default");
            let mut rows: Vec<_> = (0..30)
                .map(|i| store.logon("moved", now - 50 * HOUR + i, now - 50 * HOUR + i + 5))
                .collect();
            if late_row {
                rows.push(store.logon("late", now - 50 * HOUR, now - 5 * MIN));
            }
            store.put("tiered", "l2", rows);
            let cold_dir = store.dir.join("cold");
            let cfg = ColdTierConfig::local(&cold_dir, 1, 90).with_format(format);
            let objects = cfg.build_object_store().unwrap().unwrap();
            let done = run_cold_tier_cycle_coordinated(
                &ManifestCoordinator::open(&store.dir).unwrap(),
                &cfg,
                objects.as_ref(),
                &ColdTierOptions::from_config(&cfg, 0),
                now,
            )
            .unwrap();
            assert_eq!(done.segments_tiered, 1);
            let live = LiveOcsfStore::open_with_cold_tier(&store.dir, cfg).unwrap();
            let nano = Arc::new(nanosiem_search::NanoOcsfBackend::from_store(Arc::new(live)));
            let arrivals = nano.segment_arrival_times(&HashSet::from(["tiered".to_string()]));
            let newest = if late_row { now - 5 * MIN } else { now - 50 * HOUR + 34 };
            assert_eq!(arrivals.unwrap().newest["tiered"], Some(newest), "{format:?}");
            let sweep = LateSweeper::default()
                .sweep(&nano, &[rt_rule()], gap(now - 10 * MIN, now), 72, DAY_SECS)
                .unwrap();
            assert!(sweep.is_clean(), "{:?}", sweep.report);
            let expected = if late_row { (1, 31, 1) } else { (0, 0, 0) };
            assert_eq!(cost(&sweep), expected, "{format:?}");
        }
    }

    #[test]
    fn f126_new_storage_older_than_the_horizon_is_reported_but_stored_data_is_not() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        let mut health = LateArrivalHealth::resume(None, now);
        let old = store.logon("stored", now - 100 * HOUR, now - 100 * HOUR + 5);
        store.put("stored", "l0", vec![old]);
        // A segment that merely grows old is not a late arrival either.
        let ageing = store.logon("ageing", now - 71 * HOUR, now - 71 * HOUR + 5);
        store.put("ageing", "l0", vec![ageing]);
        let quiet = TooOldEvents::default();
        let later = now + 2 * HOUR;
        assert_eq!(check_too_old(&mut health, &store, true, later), Some(quiet));
        // Compaction output is not an arrival, but a new event inside it is.
        let moved = store.logon("moved", now - 100 * HOUR, now - 90 * HOUR);
        store.put("l2_x", "l2", vec![moved]);
        let later = later + HOUR;
        assert_eq!(check_too_old(&mut health, &store, true, later), Some(quiet));
        let rows = vec![
            store.logon("moved", now - 90 * HOUR, now - 90 * HOUR),
            store.logon("new", now - 200 * HOUR, later + MIN),
        ];
        store.put("l2_y", "l2", rows);
        let found = check_too_old(&mut health, &store, true, later + HOUR).unwrap();
        assert_eq!((found.events, found.segments_opened, found.rows_opened), (1, 1, 2));
        // It is counted once.
        assert_eq!(check_too_old(&mut health, &store, true, later + 2 * HOUR), Some(quiet));
    }

    #[test]
    fn f126_one_event_stamped_364_days_back_opens_one_segment() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        // Stored history the old check read from end to end.
        for day in 4..=60 {
            let at = now - day * 24 * HOUR;
            let row = store.logon("stored", at, at + 5);
            store.put(&format!("day_{day}"), "l2", vec![row]);
        }
        let mut health = LateArrivalHealth::resume(None, now);
        for round in 1..=3 {
            let at = now + round * TOO_OLD_CHECK_INTERVAL_MS;
            let row = store.logon("late", at - 364 * 24 * HOUR, at - 2 * MIN);
            store.put(&format!("late_{round}"), "l0", vec![row]);
            let found = check_too_old(&mut health, &store, true, at).unwrap();
            assert_eq!((found.events, found.segments_opened, found.rows_opened), (1, 1, 1));
        }
    }

    #[test]
    fn f126_too_old_checks_are_rate_limited_and_nothing_is_forgotten() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        let mut health = LateArrivalHealth::resume(None, now);
        let total = MAX_LATE_SEGMENTS_PER_TICK + 5;
        for i in 0..total {
            let row = store.logon("late", now - 300 * HOUR + i as i64, now + MIN);
            store.put(&format!("late_{i:04}"), "l0", vec![row]);
        }
        assert_eq!(check_too_old(&mut health, &store, true, now + 2 * MIN), None);
        let due = now + TOO_OLD_CHECK_INTERVAL_MS;
        // More than one tick may open: go on next tick, however late it comes.
        assert_eq!(check_too_old(&mut health, &store, true, due), None);
        let found = check_too_old(&mut health, &store, true, due + HOUR).unwrap();
        assert_eq!((found.events, found.segments_opened), (total as u64, total));
    }

    #[test]
    fn f126_events_that_arrived_while_jobs_was_down_are_counted() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        let rows = vec![
            store.logon("before", now - 100 * HOUR, now - 9 * HOUR),
            store.logon("down", now - 100 * HOUR, now - 4 * HOUR),
            // In time at arrival, but nothing checked it before it grew too old.
            store.logon("expired", now - 73 * HOUR, now - 5 * HOUR),
        ];
        store.put("down", "l0", rows);
        let mut health = LateArrivalHealth::resume(Some(now - 8 * HOUR), now);
        assert_eq!(check_too_old(&mut health, &store, true, now).unwrap().events, 2);
        // Upgrade: no earlier tick is known, so stored data stays quiet.
        let mut fresh = LateArrivalHealth::resume(None, now);
        assert_eq!(check_too_old(&mut fresh, &store, true, now), None);
    }

    #[test]
    fn f126_realtime_only_installs_are_warned_after_a_gap() {
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        let row = store.logon("late", now - 100 * HOUR, now - MIN);
        store.put("late", "l0", vec![row]);
        let mut health = LateArrivalHealth::resume(Some(now - HOUR), now);
        // Real-time rules saw the event when it arrived.
        assert_eq!(check_too_old(&mut health, &store, false, now).unwrap().events, 0);
        let mut health = LateArrivalHealth::resume(Some(now - HOUR), now);
        health.note_realtime_gap();
        let found = check_too_old(&mut health, &store, false, now).unwrap();
        assert_eq!((found.events, found.realtime_gap), (1, true));
        let text = |scheduled, gap| too_old_event(3, scheduled, gap, 72).summary;
        assert!(text(false, true).contains("may have missed them"));
        assert!(!text(false, true).contains("Scheduled rules"));
        assert!(!text(true, false).to_lowercase().contains("real-time"));
    }

    /// `NANOSIEM_TEST_DATABASE_URL=postgres://… cargo test -p nanosiem-api --lib -- f126_ --ignored`
    #[tokio::test]
    #[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
    async fn f126_matches_with_a_stored_alert_do_not_use_up_the_limit() {
        let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        let id = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO detection_rules (id, name, query, severity, mode) \
             VALUES ($1, $2, 'class_uid=3002', 'medium', 'alerting')",
        )
        .bind(id)
        .bind(format!("late_limit_{id}"))
        .execute(&pool)
        .await
        .unwrap();
        let now = chrono::Utc::now().timestamp_millis();
        let mut store = NanoTestStore::new("default");
        let rows = (0..60)
            .map(|i| store.logon(&format!("u{i}"), now - 40 * HOUR + i, now - 5 * MIN))
            .collect();
        store.put("late", "l0", rows);
        let gap = gap(now - 10 * MIN, now);
        let mut rule = rt_rule();
        rule.id = id.to_string();
        let mut sweeper = LateSweeper::default();
        let sweep = sweeper.sweep(&store.open(), &[rule], gap, 72, DAY_SECS).unwrap();
        let mut alerts = sweep.report.alerts;
        assert_eq!(alerts.len(), 60);
        let hashes: HashSet<String> = alerts.iter().map(|a| a.dedup_hash.clone()).collect();
        for alert in &alerts[..50] {
            sqlx::query(
                "INSERT INTO alerts (rule_id, severity, matched_events, event_hash) \
                 VALUES ($1, 'medium', '[]', $2)",
            )
            .bind(id)
            .bind(&alert.dedup_hash)
            .execute(&pool)
            .await
            .unwrap();
        }
        let mut detection =
            super::super::schedulers::tests::test_detection_rule(id, "late", chrono::Utc::now());
        detection.alert_mode = nanosiem_core::models::AlertMode::PerEvent;
        let rules = HashMap::from([(id.to_string(), &detection)]);
        take_out_alerted(&pool, &mut alerts, &hashes, &rules).await.unwrap();
        let limited = sweeper.limit(&mut alerts, &hashes, &[], 20, &gap);
        assert_eq!(alerts.len(), 10);
        assert!(limited.over.is_empty(), "no warning about alerts that exist");
    }

    /// `NANOSIEM_TEST_DATABASE_URL=postgres://… cargo test -p nanosiem-api --lib -- f126_ --ignored`
    #[tokio::test]
    #[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
    async fn f126_quiet_warnings_are_closed_after_a_day() {
        let schema = nanosiem_test_db::PgSchema::create("nan6320_health", 2).await.unwrap();
        schema.clone_public_tables(&["system_health_events", "system_health_outbox", "webhooks"]).await;
        let repo = SystemHealthRepository::new(schema.pool.clone());
        let status = |key: &'static str| {
            let pool = schema.pool.clone();
            async move {
                sqlx::query_scalar::<_, String>(
                    "SELECT status FROM system_health_events WHERE dedup_key = $1",
                )
                .bind(key)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        let found = TooOldEvents { events: 3, ..Default::default() };
        report_too_old(&schema.pool, found, true, true, 72).await;
        for key in [HEALTH_DROPPED, HEALTH_CATCHUP_CAPPED, HEALTH_OVER_LIMIT] {
            let event = PublishHealthEvent::new(
                key, HealthCategory::Service, HealthSeverity::Medium, "t", "s", "r", HEALTH_SOURCE,
            );
            repo.publish(&event).await.unwrap();
        }
        report_too_old(&schema.pool, TooOldEvents::default(), true, true, 72).await;
        for key in [HEALTH_TOO_OLD, HEALTH_DROPPED, HEALTH_CATCHUP_CAPPED, HEALTH_OVER_LIMIT] {
            assert_eq!(status(key).await, "active", "{key}");
        }
        sqlx::query("UPDATE system_health_events SET last_seen_at = NOW() - INTERVAL '25 hours'")
            .execute(&schema.pool)
            .await
            .unwrap();
        // Real-time rules are gone, so nothing can hit their limit any more.
        report_too_old(&schema.pool, TooOldEvents::default(), true, false, 72).await;
        for key in [HEALTH_TOO_OLD, HEALTH_DROPPED, HEALTH_CATCHUP_CAPPED, HEALTH_OVER_LIMIT] {
            assert_eq!(status(key).await, "resolved", "{key}");
        }
    }

    #[test]
    fn f126_dropped_and_backlogged_checks_are_reported() {
        let mut health = LateArrivalHealth::default();
        let expired = seg("p", NOW - 74 * HOUR, NOW - 73 * HOUR);
        let mut before = ScheduledBackcheckState::default();
        before.pending_segment_evaluated.insert("p".to_string(), HashMap::new());
        let after = ScheduledBackcheckState::default();
        let found = health.observe(&[expired], &before, &after, 64, 64, 72, NOW);
        assert_eq!((found.dropped_segments, found.behind), (1, false));
        assert!(observe(&mut health, &[], 64, NOW + SATURATED_WARNING_MS).behind);
        // One tick below the limit ends the backlog.
        assert!(!observe(&mut health, &[], 3, NOW + SATURATED_WARNING_MS + 1).behind);
        assert!(!observe(&mut health, &[], 64, NOW + SATURATED_WARNING_MS + 2).behind);
    }
}
