// SPDX-License-Identifier: AGPL-3.0-or-later
//! FROZEN copy of the v2.7.4 scan-based episode correlator (NAN-6181).
//!
//! This is the oracle for `correlator_equivalence.rs`. It walks every open episode on each
//! lookup, exactly as v2.7.4 shipped, so any faster implementation can be checked against it.
//! Do NOT optimize it or "keep it in sync" with `src/episodes.rs`: update it only when a change
//! to correlation behavior is intended, and say so in that commit.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Duration, Utc};
use nanosiem_behavior::episodes::*;
use nanosiem_behavior::temporal::{
    CrossSourceCorrelator, CrossSourceObservation, CROSS_SOURCE_MIN_WARMUP_DAYS,
    MAX_CROSS_SOURCE_ENTITIES,
};
use uuid::Uuid;

#[derive(Debug, Clone, Default)]
struct HubKeyState {
    /// `canonical_subject -> (first_seen_epoch_day, last_seen_epoch_day)`
    subjects: BTreeMap<String, (i64, i64)>,
    /// Distinct epoch days this link key was observed within [`HUB_HISTORY_DAYS`].
    seen_days: BTreeSet<i64>,
}

impl HubKeyState {
    fn last_seen_day(&self) -> i64 {
        self.seen_days
            .iter()
            .next_back()
            .copied()
            .unwrap_or(i64::MIN)
    }

    fn active_degree(&self, cutoff: i64) -> usize {
        self.subjects
            .values()
            .filter(|&&(_, last)| last >= cutoff)
            .count()
    }

    fn prior_days(&self, cutoff: i64, epoch_day: i64) -> usize {
        self.seen_days
            .iter()
            .filter(|&&d| d >= cutoff && d < epoch_day)
            .count()
    }

    fn is_hub_at(&self, epoch_day: i64, threshold: usize) -> bool {
        let cutoff = epoch_day - HUB_HISTORY_DAYS;
        if self.prior_days(cutoff, epoch_day) < MIN_HUB_PRIOR_DAYS {
            return false;
        }
        let prior_subjects = self
            .subjects
            .values()
            .filter(|&&(first, last)| last >= cutoff && first < epoch_day)
            .count();
        prior_subjects >= threshold
    }
}

#[derive(Debug, Clone)]
pub struct ReferenceHubTracker {
    threshold: usize,
    max_keys: usize,
    entries: BTreeMap<String, HubKeyState>,
}

impl ReferenceHubTracker {
    pub fn new(threshold: usize) -> Self {
        Self::with_capacity(threshold, MAX_HUB_TRACKER_KEYS)
    }

    /// Construct a [`ReferenceHubTracker`] with an explicit capacity ceiling.
    pub fn with_capacity(threshold: usize, max_keys: usize) -> Self {
        Self {
            threshold: threshold.max(2),
            max_keys: max_keys.max(1),
            entries: BTreeMap::new(),
        }
    }

    /// Number of tracked link keys currently held in memory.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Record `(link_key, subject)` on `epoch_day` and prune stale subjects older
    /// than [`HUB_HISTORY_DAYS`].
    pub fn observe(&mut self, link_key: &str, subject: &str, epoch_day: i64) {
        let key = link_key.trim().to_ascii_lowercase();
        let subj = subject.trim().to_ascii_lowercase();
        if key.is_empty() || subj.is_empty() {
            return;
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_keys {
            let ref_day = self
                .entries
                .values()
                .map(HubKeyState::last_seen_day)
                .max()
                .unwrap_or(epoch_day)
                .max(epoch_day);
            let cutoff = ref_day - HUB_HISTORY_DAYS;
            // First drop any keys completely expired beyond the rolling window.
            self.entries.retain(|_, st| st.last_seen_day() >= cutoff);
            // If still at capacity, evict the lowest-degree / oldest-last-seen
            // non-hub key (NEVER the lexicographically smallest key, which
            // would allow low-degree flooding to evict established NAT/CDN hubs!).
            if self.entries.len() >= self.max_keys {
                if let Some(victim_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, st)| {
                        (
                            st.is_hub_at(ref_day, self.threshold),
                            st.active_degree(cutoff),
                            st.last_seen_day(),
                            st.prior_days(cutoff, ref_day),
                        )
                    })
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&victim_key);
                }
            }
        }
        let state = self.entries.entry(key).or_default();
        let max_day = state
            .seen_days
            .iter()
            .next_back()
            .copied()
            .unwrap_or(epoch_day)
            .max(epoch_day);
        let cutoff = max_day - HUB_HISTORY_DAYS;
        state.subjects.retain(|_, (_, last)| *last >= cutoff);
        state.seen_days.retain(|&d| d >= cutoff);
        state.seen_days.insert(epoch_day);
        // Cap per-key map slightly above threshold so a global CDN IP never grows unbounded.
        if state.subjects.len() <= self.threshold.saturating_mul(2)
            || state.subjects.contains_key(&subj)
        {
            state
                .subjects
                .entry(subj)
                .and_modify(|(first, last)| {
                    if epoch_day < *first {
                        *first = epoch_day;
                    }
                    if epoch_day > *last {
                        *last = epoch_day;
                    }
                })
                .or_insert((epoch_day, epoch_day));
        }
    }

    /// True if `link_key` has been observed across `>= MIN_HUB_PRIOR_DAYS` (3)
    /// **strictly prior** days (`d < epoch_day`) AND `>= threshold` distinct
    /// prior-day subjects within the rolling [`HUB_HISTORY_DAYS`] window — i.e.
    /// an established shared hub (NAT/CDN/service-account) that MUST NOT perform
    /// cross-subject merges. A single-day spray across 16+ targets can NEVER
    /// promote itself into a hub and split its own intrusion!
    pub fn is_hub(&self, link_key: &str, epoch_day: i64) -> bool {
        let key = link_key.trim().to_ascii_lowercase();
        self.entries
            .get(&key)
            .map(|st| st.is_hub_at(epoch_day, self.threshold))
            .unwrap_or(false)
    }

    /// Distinct subject count for `link_key` within the active rolling window.
    pub fn distinct_degree(&self, link_key: &str, epoch_day: i64) -> usize {
        let key = link_key.trim().to_ascii_lowercase();
        let cutoff = epoch_day - HUB_HISTORY_DAYS;
        self.entries
            .get(&key)
            .map(|st| st.active_degree(cutoff))
            .unwrap_or(0)
    }
}

struct MeasurementInsertOutcome {
    admitted: bool,
    evicted: Option<BaselineMeasurementRecord>,
}

/// Private `CorrelatedEpisode` methods as shipped in v2.7.4.
trait FrozenEpisode: Sized {
    fn insert_raw_hostname(raw_hostnames: &mut BTreeSet<String>, raw: Option<&str>);
    fn open_from(
        dev: &DeviationInput,
        non_hub_anchors: BTreeSet<AnchorKey>,
        touched_ms: i64,
    ) -> Self;
    fn absorb(&mut self, dev: &DeviationInput, touched_ms: i64) -> bool;
    fn positive_provenance_uid_set(&self, extra_authorized_uids: &[String]) -> BTreeSet<String>;
    fn insert_strongest_measurement(
        measurements: &mut Vec<BaselineMeasurementRecord>,
        privileged_uids: &mut BTreeSet<String>,
        rec: BaselineMeasurementRecord,
    ) -> MeasurementInsertOutcome;
    fn within_window(&self, ts: DateTime<Utc>) -> bool;
}

impl FrozenEpisode for CorrelatedEpisode {
    fn insert_raw_hostname(raw_hostnames: &mut BTreeSet<String>, raw: Option<&str>) {
        if raw_hostnames.len() >= MAX_RAW_HOSTNAMES_PER_EPISODE {
            return;
        }
        if let Some(h) = raw.map(str::trim).filter(|s| !s.is_empty()) {
            if !raw_hostnames
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(h))
            {
                raw_hostnames.insert(h.to_string());
            }
        }
    }

    fn open_from(
        dev: &DeviationInput,
        non_hub_anchors: BTreeSet<AnchorKey>,
        touched_ms: i64,
    ) -> Self {
        let mut families = BTreeSet::new();
        families.insert(dev.family.clone());
        let mut relations = BTreeSet::new();
        relations.insert(dev.relation.clone());
        let mut origin_source_types = BTreeSet::new();
        origin_source_types.insert(dev.origin_source_type.clone());
        let mut seen_deviation_uids = BTreeSet::new();
        seen_deviation_uids.insert(dev.deviation_uid.clone());
        let mut privileged_measurement_uids = BTreeSet::new();
        if dev.privileged {
            privileged_measurement_uids.insert(dev.deviation_uid.clone());
        }
        let mut raw_hostnames = BTreeSet::new();
        Self::insert_raw_hostname(&mut raw_hostnames, dev.raw_device_hostname.as_deref());
        let entity_cohort = dev
            .cohort_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut exemplar_event_uids = Vec::new();
        for uid in &dev.exemplar_event_uids {
            if exemplar_event_uids.len() >= MAX_EXEMPLARS_PER_EPISODE {
                break;
            }
            let trimmed = uid.trim();
            if !trimmed.is_empty() && !exemplar_event_uids.iter().any(|u| u == trimmed) {
                exemplar_event_uids.push(trimmed.to_string());
            }
        }

        let fingerprint = compute_episode_fingerprint(
            &dev.tenant_id,
            &dev.subject,
            &relations,
            dev.event_time,
        );
        let priority_score = compute_episode_priority_score(
            dev.surprise_bits,
            families.len(),
            dev.privileged,
            &dev.coverage,
            dev.fast_lane_ewma,
            dev.privileged_budget_30d,
            dev.shadow,
        );
        let title = build_episode_title(&dev.subject, &families, &relations, dev.privileged);

        Self {
            id: Uuid::now_v7(),
            tenant_id: dev.tenant_id.clone(),
            fingerprint,
            title,
            primary_subject: dev.subject.clone(),
            primary_subject_kind: dev.subject_kind.clone(),
            anchor_keys: non_hub_anchors,
            families,
            relations,
            origin_source_types,
            exemplar_event_uids,
            seen_deviation_uids,
            measurements: vec![dev.to_measurement_record()],
            privileged_measurement_uids,
            deviation_count: 1,
            max_surprise_bits: dev.surprise_bits,
            max_fast_lane_ewma: dev.fast_lane_ewma,
            max_priv_budget_30d: dev.privileged_budget_30d,
            priority_score,
            coverage: dev.coverage.clone(),
            active_days: i32::try_from(dev.active_days).unwrap_or(i32::MAX),
            shadow: dev.shadow,
            privileged: dev.privileged,
            first_seen: dev.event_time,
            last_seen: dev.event_time,
            last_touched_ms: touched_ms,
            baseline_version: i32::try_from(dev.baseline_version).unwrap_or(1),
            raw_hostnames,
            tier0_asset: false,
            entity_cohort,
            fused_signals: Vec::new(),
            noisy_subject_damping: 1.0,
            cross_source_evidence: None,
            cross_source_evaluated: false,
            persisted_revision: None,
        }
    }

    fn absorb(&mut self, dev: &DeviationInput, touched_ms: i64) -> bool {
        if !self.seen_deviation_uids.insert(dev.deviation_uid.clone()) {
            return false;
        }
        self.families.insert(dev.family.clone());
        self.relations.insert(dev.relation.clone());
        self.origin_source_types.insert(dev.origin_source_type.clone());
        Self::insert_raw_hostname(&mut self.raw_hostnames, dev.raw_device_hostname.as_deref());
        if self.entity_cohort.is_none() {
            self.entity_cohort = dev
                .cohort_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
        if dev.privileged {
            self.privileged_measurement_uids
                .insert(dev.deviation_uid.clone());
        }
        let outcome = Self::insert_strongest_measurement(
            &mut self.measurements,
            &mut self.privileged_measurement_uids,
            dev.to_measurement_record(),
        );
        if let Some(evicted) = outcome.evicted {
            let surviving_uids = self.positive_provenance_uid_set(&[]);
            self.exemplar_event_uids.retain(|u| {
                let trimmed = u.trim();
                !evicted
                    .exemplar_event_uids
                    .iter()
                    .any(|eu| eu.trim() == trimmed)
                    || surviving_uids.contains(trimmed)
            });
        }
        if outcome.admitted {
            for uid in &dev.exemplar_event_uids {
                if self.exemplar_event_uids.len() >= MAX_EXEMPLARS_PER_EPISODE {
                    break;
                }
                let trimmed = uid.trim();
                if !trimmed.is_empty() && !self.exemplar_event_uids.iter().any(|u| u == trimmed) {
                    self.exemplar_event_uids.push(trimmed.to_string());
                }
            }
            self.deviation_count = self.deviation_count.saturating_add(1);
        }
        if dev.surprise_bits > self.max_surprise_bits {
            self.max_surprise_bits = dev.surprise_bits;
        }
        if dev.fast_lane_ewma > self.max_fast_lane_ewma {
            self.max_fast_lane_ewma = dev.fast_lane_ewma;
        }
        if dev.privileged_budget_30d > self.max_priv_budget_30d {
            self.max_priv_budget_30d = dev.privileged_budget_30d;
        }
        if dev.event_time < self.first_seen {
            self.first_seen = dev.event_time;
        }
        if dev.event_time > self.last_seen {
            self.last_seen = dev.event_time;
        }
        if touched_ms > self.last_touched_ms {
            self.last_touched_ms = touched_ms;
        }
        // Any non-shadow deviation promotes the episode out of shadow-only.
        self.shadow = self.shadow && dev.shadow;
        self.privileged = self.privileged || dev.privileged;
        let dev_days = i32::try_from(dev.active_days).unwrap_or(i32::MAX);
        if dev_days > self.active_days {
            self.active_days = dev_days;
            self.coverage = dev.coverage.clone();
        }
        // Notice: `self.anchor_keys` and `self.fingerprint` are NEVER mutated here:
        // - `anchor_keys` stay immutable (non-transitive correlation invariant).
        // - `fingerprint` stays immutable across absorbs so Postgres `ON CONFLICT
        //   (tenant_id, fingerprint)` updates the exact same episode row without
        //   primary-key collisions on `id` or duplicate episodes on leader restart.
        let damping = if self.noisy_subject_damping.is_finite() {
            self.noisy_subject_damping.clamp(0.5, 1.0)
        } else {
            1.0
        };
        self.noisy_subject_damping = damping;
        let base_score = compute_episode_priority_score(
            self.max_surprise_bits,
            self.families.len(),
            self.privileged,
            &self.coverage,
            self.max_fast_lane_ewma,
            self.max_priv_budget_30d,
            self.shadow,
        );
        self.priority_score = ((base_score * damping) * 100.0).round() / 100.0;
        self.title = build_episode_title(
            &self.primary_subject,
            &self.families,
            &self.relations,
            self.privileged,
        );
        self.cross_source_evidence = build_cross_source_evidence_from_measurements(
            &self.measurements,
            self.active_days.max(0) as u32,
        );
        true
    }

    fn positive_provenance_uid_set(&self, extra_authorized_uids: &[String]) -> BTreeSet<String> {
        let mut authorized = BTreeSet::new();
        for m in &self.measurements {
            for uid in &m.exemplar_event_uids {
                let trimmed = uid.trim();
                if !trimmed.is_empty() {
                    authorized.insert(trimmed.to_string());
                }
            }
        }
        for sig in &self.fused_signals {
            if let Some(uid) = sig.event_uid.as_deref() {
                let trimmed = uid.trim();
                if !trimmed.is_empty() {
                    authorized.insert(trimmed.to_string());
                }
            }
        }
        for uid in extra_authorized_uids {
            let trimmed = uid.trim();
            if !trimmed.is_empty() {
                authorized.insert(trimmed.to_string());
            }
        }
        authorized
    }

    fn insert_strongest_measurement(
        measurements: &mut Vec<BaselineMeasurementRecord>,
        privileged_uids: &mut BTreeSet<String>,
        rec: BaselineMeasurementRecord,
    ) -> MeasurementInsertOutcome {
        let incoming_uid = rec.deviation_uid.clone();
        measurements.push(rec);
        measurements.sort_by(Self::measurement_rank_cmp);
        let evicted = if measurements.len() > MAX_MEASUREMENTS_PER_EPISODE {
            measurements.pop()
        } else {
            None
        };
        privileged_uids.clear();
        for m in measurements.iter() {
            if is_measurement_rank_privileged(m) {
                privileged_uids.insert(m.deviation_uid.clone());
            }
        }
        if let Some(ev) = evicted {
            if ev.deviation_uid == incoming_uid {
                return MeasurementInsertOutcome {
                    admitted: false,
                    evicted: None,
                };
            }
            return MeasurementInsertOutcome {
                admitted: true,
                evicted: Some(ev),
            };
        }
        MeasurementInsertOutcome {
            admitted: true,
            evicted: None,
        }
    }

    fn within_window(&self, ts: DateTime<Utc>) -> bool {
        let idle_ok = if ts >= self.last_seen {
            (ts - self.last_seen).num_seconds() <= EPISODE_IDLE_WINDOW_SECS
        } else {
            (self.first_seen - ts).num_seconds() <= EPISODE_IDLE_WINDOW_SECS
        };
        let min_ts = self.first_seen.min(ts);
        let max_ts = self.last_seen.max(ts);
        let max_ok = (max_ts - min_ts).num_seconds() <= EPISODE_MAX_WINDOW_SECS;
        idle_ok && max_ok
    }
}

/// Scan-based correlator as shipped in v2.7.4.
#[derive(Debug, Clone)]
pub struct ReferenceCorrelator {
    pub episodes: Vec<CorrelatedEpisode>,
    pub hub_tracker: ReferenceHubTracker,
    cross_source: CrossSourceCorrelator,
    max_open_episodes: usize,
}

impl ReferenceCorrelator {
    pub fn new(max_open_episodes: usize, hub_degree_threshold: usize) -> Self {
        Self {
            episodes: Vec::new(),
            hub_tracker: ReferenceHubTracker::new(hub_degree_threshold),
            cross_source: CrossSourceCorrelator::new(
                MAX_CROSS_SOURCE_ENTITIES,
                EPISODE_MAX_WINDOW_SECS,
                CROSS_SOURCE_MIN_WARMUP_DAYS,
            ),
            max_open_episodes: max_open_episodes.max(1),
        }
    }

    pub fn prune_expired(&mut self, now: DateTime<Utc>) -> usize {
        let cutoff_ms = (now
            - Duration::seconds(EPISODE_MAX_WINDOW_SECS + LATE_ARRIVAL_OVERLAP_SECS))
            .timestamp_millis();
        let before = self.episodes.len();
        self.episodes
            .retain(|ep| ep.effective_last_touched_ms() >= cutoff_ms);
        before.saturating_sub(self.episodes.len())
    }

    pub fn rehydrate_episode(&mut self, ep: CorrelatedEpisode) -> bool {
        if self.episodes.len() >= self.max_open_episodes {
            return false;
        }
        let already_present = self.episodes.iter().any(|existing| {
            existing.id == ep.id
                || (existing.tenant_id == ep.tenant_id && existing.fingerprint == ep.fingerprint)
        });
        if already_present {
            return false;
        }
        let mut ep = ep;
        let steps = measurements_to_cross_source_steps(&ep.measurements);
        let seeded_ev = self.cross_source.seed_from_steps(
            &ep.tenant_id,
            &ep.primary_subject,
            &steps,
            ep.active_days.max(0) as u32,
        );
        if !ep.cross_source_evaluated {
            ep.cross_source_evidence = seeded_ev;
            ep.cross_source_evaluated = true;
        }
        self.episodes.push(ep);
        true
    }

    pub fn ingest_tracking_undo_at(
        &mut self,
        dev: DeviationInput,
        now: DateTime<Utc>,
        undo: &mut HashMap<Uuid, Option<CorrelatedEpisode>>,
    ) -> CorrelateOutcome {
        let touched_ms = dev.ingest_time.timestamp_millis().max(now.timestamp_millis());
        self.ingest_inner(dev, touched_ms, Some(undo))
    }

    pub fn rollback_episode(&mut self, episode_id: Uuid, previous: Option<CorrelatedEpisode>) {
        if let Some(idx) = self.episodes.iter().position(|ep| ep.id == episode_id) {
            match previous {
                Some(prev) => self.episodes[idx] = prev,
                None => {
                    self.episodes.swap_remove(idx);
                }
            }
        } else if let Some(prev) = previous {
            if self.episodes.len() < self.max_open_episodes {
                self.episodes.push(prev);
            }
        }
    }

    pub fn forget_deviations(&mut self, episode_id: Uuid, deviation_uids: &[String]) {
        if deviation_uids.is_empty() {
            return;
        }
        let drop_set: BTreeSet<&str> = deviation_uids.iter().map(String::as_str).collect();
        if let Some(idx) = self.episodes.iter().position(|ep| ep.id == episode_id) {
            let ep = &mut self.episodes[idx];
            let mut removed_seen = 0usize;
            for uid in &drop_set {
                if ep.seen_deviation_uids.remove(*uid) {
                    removed_seen += 1;
                }
                ep.privileged_measurement_uids.remove(*uid);
            }
            if ep.seen_deviation_uids.is_empty() {
                self.episodes.swap_remove(idx);
            } else if removed_seen > 0 {
                let before_len = ep.measurements.len();
                ep.measurements
                    .retain(|m| !drop_set.contains(m.deviation_uid.as_str()));
                let removed_measurements =
                    i32::try_from(before_len.saturating_sub(ep.measurements.len()))
                        .unwrap_or(i32::MAX);
                let retained_floor = i32::try_from(ep.measurements.len()).unwrap_or(i32::MAX);
                ep.deviation_count = ep
                    .deviation_count
                    .saturating_sub(removed_measurements)
                    .max(retained_floor)
                    .max(1);
                let steps = measurements_to_cross_source_steps(&ep.measurements);
                ep.cross_source_evidence = self.cross_source.evaluate_steps_for_entity(
                    &ep.tenant_id,
                    &ep.primary_subject,
                    &steps,
                    ep.active_days.max(0) as u32,
                );
            }
        }
    }

    fn ingest_inner(
        &mut self,
        dev: DeviationInput,
        touched_ms: i64,
        mut undo: Option<&mut HashMap<Uuid, Option<CorrelatedEpisode>>>,
    ) -> CorrelateOutcome {
        let epoch_day = dev.event_time.timestamp().div_euclid(86_400);
        let actor_key = AnchorKey::actor(&dev.subject_kind, &dev.subject);

        // Observe all link keys in the rolling hub-degree tracker first.
        let mut candidate_non_hub_links: BTreeSet<AnchorKey> = BTreeSet::new();
        for (k, v) in &dev.link_keys {
            let link = AnchorKey::link(k, v);
            if link.value.is_empty() {
                continue;
            }
            let hub_id = link.frozen_hub_key();
            self.hub_tracker.observe(&hub_id, &dev.subject, epoch_day);
            if !self.hub_tracker.is_hub(&hub_id, epoch_day) {
                candidate_non_hub_links.insert(link);
            }
        }

        // Check duplicate `deviation_uid` across open episodes first.
        for ep in &self.episodes {
            if ep.tenant_id == dev.tenant_id && ep.seen_deviation_uids.contains(&dev.deviation_uid) {
                return CorrelateOutcome::Duplicate(ep.id);
            }
        }

        // Priority 1: `DimScope::Actor` self-merge ALWAYS wins (never suppressed by hub degree!).
        let actor_match_idx = self.episodes.iter().enumerate().find_map(|(idx, ep)| {
            if ep.tenant_id == dev.tenant_id
                && ep.primary_subject.eq_ignore_ascii_case(&dev.subject)
                && ep.within_window(dev.event_time)
            {
                Some(idx)
            } else {
                None
            }
        });

        if let Some(idx) = actor_match_idx {
            let id = self.episodes[idx].id;
            if let Some(ref mut map) = undo {
                map.entry(id).or_insert_with(|| Some(self.episodes[idx].clone()));
            }
            if self.episodes[idx].absorb(&dev, touched_ms) {
                Self::record_and_evaluate_cross_source(
                    &mut self.cross_source,
                    &mut self.episodes[idx],
                    &dev,
                );
                return CorrelateOutcome::Merged(id);
            }
            return CorrelateOutcome::Duplicate(id);
        }

        // Priority 2: Non-transitive non-hub link-key match against ORIGINAL `anchor_keys` only!
        if !candidate_non_hub_links.is_empty() {
            let link_match_idx = self.episodes.iter().enumerate().find_map(|(idx, ep)| {
                if ep.tenant_id != dev.tenant_id || !ep.within_window(dev.event_time) {
                    return None;
                }
                let matches_original_anchor = candidate_non_hub_links.iter().any(|k| {
                    k.scope == DimScope::LinkKey
                        && ep.anchor_keys.contains(k)
                        && !self.hub_tracker.is_hub(&k.frozen_hub_key(), epoch_day)
                });
                matches_original_anchor.then_some(idx)
            });

            if let Some(idx) = link_match_idx {
                let id = self.episodes[idx].id;
                if let Some(ref mut map) = undo {
                    map.entry(id).or_insert_with(|| Some(self.episodes[idx].clone()));
                }
                if self.episodes[idx].absorb(&dev, touched_ms) {
                    Self::record_and_evaluate_cross_source(
                        &mut self.cross_source,
                        &mut self.episodes[idx],
                        &dev,
                    );
                    return CorrelateOutcome::Merged(id);
                }
                return CorrelateOutcome::Duplicate(id);
            }
        }

        // No match -> open a new episode with immutable opening anchors.
        if self.episodes.len() >= self.max_open_episodes {
            // Evict the least-recently-touched idle episode to maintain bounded memory
            // without prematurely evicting freshly-ingested late-arriving historical episodes.
            if let Some((evict_idx, _)) = self
                .episodes
                .iter()
                .enumerate()
                .min_by_key(|(_, ep)| (ep.effective_last_touched_ms(), ep.last_seen))
            {
                self.episodes.swap_remove(evict_idx);
            }
        }

        let mut opening_anchors = candidate_non_hub_links;
        opening_anchors.insert(actor_key);
        let mut ep = CorrelatedEpisode::open_from(&dev, opening_anchors, touched_ms);
        Self::record_and_evaluate_cross_source(&mut self.cross_source, &mut ep, &dev);
        let id = ep.id;
        if let Some(ref mut map) = undo {
            map.entry(id).or_insert(None);
        }
        self.episodes.push(ep);
        CorrelateOutcome::Opened(id)
    }

    fn record_and_evaluate_cross_source(
        cross_source: &mut CrossSourceCorrelator,
        ep: &mut CorrelatedEpisode,
        dev: &DeviationInput,
    ) {
        let active_days = ep.active_days.max(0) as u32;
        let obs = CrossSourceObservation {
            tenant_id: ep.tenant_id.clone(),
            entity: ep.primary_subject.clone(),
            source_type: dev.origin_source_type.clone(),
            family: dev.family.clone(),
            relation: dev.relation.clone(),
            object: dev.object.clone(),
            event_time_utc_sec: dev.event_time.timestamp(),
            deviation_uid: Some(dev.deviation_uid.clone()),
            surprise_bits: dev.surprise_bits,
            privileged: dev.privileged,
            entity_active_days: active_days,
        };
        let _ = cross_source.observe(&obs);
        let steps = measurements_to_cross_source_steps(&ep.measurements);
        ep.cross_source_evidence = cross_source.evaluate_steps_for_entity(
            &ep.tenant_id,
            &ep.primary_subject,
            &steps,
            active_days,
        );
        ep.cross_source_evaluated = true;
    }
}

trait FrozenAnchor {
    fn frozen_hub_key(&self) -> String;
}

impl FrozenAnchor for AnchorKey {
    fn frozen_hub_key(&self) -> String {
        format!("{}:{}", self.kind, self.value)
    }
}
