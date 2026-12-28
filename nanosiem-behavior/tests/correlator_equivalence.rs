// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-6181: `EpisodeCorrelator` must behave exactly like the scan-based v2.7.4 correlator.
//!
//! Both correlators are fed the same randomized operations: several tenants, late and future
//! events, shared links, established hubs, capacity evictions, rollbacks, partial forgets,
//! rehydration and pruning. After every operation the outcome must point at the same episode,
//! and after every batch the open episodes must match in the same order, field by field, down
//! to the bytes of their JSON (including cross-source evidence).

#[path = "support/reference_correlator.rs"]
mod reference_correlator;

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, Duration, TimeZone, Utc};
use nanosiem_behavior::episodes::*;
use reference_correlator::{ReferenceCorrelator, ReferenceHubTracker};
use uuid::Uuid;

/// SplitMix64: deterministic, so a failure is reproducible from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

#[derive(Clone, Copy, Debug)]
struct Shape {
    seed: u64,
    max_open: usize,
    hub_threshold: usize,
    hub_keys: usize,
    subjects: usize,
    links: usize,
    batches: usize,
    batch_size: usize,
}

/// How often each interesting path ran, so the test fails if the generator stops reaching one.
#[derive(Default)]
struct Coverage {
    opened: usize,
    merged_same_subject: usize,
    merged_by_link: usize,
    duplicate: usize,
    capacity_evictions: usize,
    hub_keys_established: usize,
    rollbacks: usize,
    forgets: usize,
    rehydrated: usize,
    pruned: usize,
    measurement_evictions: usize,
    with_evidence: usize,
}

const RELATIONS: &[(&str, &str, &str)] = &[
    ("process.host_process", "process", "curl"),
    ("iam.principal_operation", "cloud_iam", "iam:policy_write"),
    ("auth.user_source_ip", "auth", "10.0.0.1"),
    ("sequence.rare_op_transition", "cloud_iam", "read->iam:trust_policy_write"),
    ("registry.run_key", "registry", "hklm\\run"),
    ("file.write ", "file", "sensitive:shadow"),
    ("IAM.assume::secret:read", "cloud_iam", " "),
    ("network.host_dest", "network", "private-link"),
];
const SOURCES: &[&str] = &["okta", "aws_cloudtrail", "m365", "crowdstrike", "unknown", ""];

impl Coverage {
    fn named(&self) -> [(&'static str, usize); 12] {
        [
            ("opened", self.opened),
            ("merged_same_subject", self.merged_same_subject),
            ("merged_by_link", self.merged_by_link),
            ("duplicate", self.duplicate),
            ("capacity_evictions", self.capacity_evictions),
            ("hub_keys_established", self.hub_keys_established),
            ("rollbacks", self.rollbacks),
            ("forgets", self.forgets),
            ("rehydrated", self.rehydrated),
            ("pruned", self.pruned),
            ("measurement_evictions", self.measurement_evictions),
            ("with_evidence", self.with_evidence),
        ]
    }
}

fn deviation(rng: &mut Rng, shape: &Shape, now: DateTime<Utc>, uid_pool: usize) -> DeviationInput {
    let subject_no = rng.below(shape.subjects);
    // Mixed case and non-ASCII names: matching folds ASCII case only.
    let subject = match rng.below(4) {
        0 => format!("HOST-{subject_no}"),
        1 => format!("host-{subject_no}"),
        2 => format!("Host-{subject_no}"),
        _ => format!("höst-{subject_no}"),
    };
    let (relation, family, object) = *rng.pick(RELATIONS);
    let event_time = now
        + match rng.below(20) {
            0 => Duration::hours(-(rng.below(26) as i64)),
            1 => Duration::days(-(rng.below(9) as i64)),
            2 => Duration::minutes(rng.below(90) as i64),
            _ => Duration::seconds(-(rng.below(1_500) as i64)),
        };
    let link_keys = (0..rng.below(4))
        .map(|_| {
            let n = rng.below(shape.links);
            match rng.below(6) {
                0 => ("SRC_IP".to_string(), format!(" 10.0.0.{n} ")),
                1 => ("src_ip".to_string(), String::new()),
                2 => ("host".to_string(), format!("srv-{n}")),
                _ => ("src_ip".to_string(), format!("10.0.0.{n}")),
            }
        })
        .collect();
    DeviationInput {
        deviation_uid: format!("dev-{}", rng.below(uid_pool)),
        tenant_id: rng.pick(&["t1", "t2", "T1", "acme"]).to_string(),
        relation: relation.to_string(),
        family: family.to_string(),
        subject,
        subject_kind: "host".to_string(),
        object: object.to_string(),
        observed: rng.below(50) as f64,
        expected: 1.0,
        peer_expected: 1.0,
        // Few distinct values, so rank ties are common.
        surprise_bits: rng.below(12) as f64,
        active_days: rng.below(40) as u32,
        coverage: rng.pick(&["established", "warming", "thin", "none"]).to_string(),
        baseline_version: 1,
        shadow: rng.chance(30),
        privileged: rng.chance(15),
        origin_source_type: rng.pick(SOURCES).to_string(),
        parser_quarantined: false,
        fast_lane_ewma: rng.below(9) as f64,
        lexical_perplexity_bits: 0.0,
        privileged_budget_30d: if rng.chance(10) { 2 } else { 0 },
        event_time,
        ingest_time: now - Duration::seconds(rng.below(20_000) as i64),
        exemplar_event_uids: (0..rng.below(3))
            .map(|_| format!("ev-{}", rng.below(200)))
            .collect(),
        link_keys,
        raw_device_hostname: rng.chance(20).then(|| format!("pod-{}", rng.below(12))),
        cohort_id: rng.chance(20).then(|| "web".to_string()),
    }
}

struct Pair {
    reference: ReferenceCorrelator,
    actual: EpisodeCorrelator,
    /// Episode IDs are random UUIDs, so they are paired up as episodes open.
    ids: HashMap<Uuid, Uuid>,
}

impl Pair {
    fn new(shape: &Shape) -> Self {
        let mut reference = ReferenceCorrelator::new(shape.max_open, shape.hub_threshold);
        reference.hub_tracker =
            ReferenceHubTracker::with_capacity(shape.hub_threshold, shape.hub_keys);
        let mut actual = EpisodeCorrelator::new(shape.max_open, shape.hub_threshold);
        *actual.hub_tracker_mut() =
            HubDegreeTracker::with_capacity(shape.hub_threshold, shape.hub_keys);
        Self { reference, actual, ids: HashMap::new() }
    }

    fn assert_same_outcome(&mut self, expected: CorrelateOutcome, got: CorrelateOutcome, ctx: &str) {
        match (expected, got) {
            (CorrelateOutcome::Opened(r), CorrelateOutcome::Opened(a)) => {
                self.ids.insert(r, a);
            }
            (CorrelateOutcome::Merged(r), CorrelateOutcome::Merged(a))
            | (CorrelateOutcome::Duplicate(r), CorrelateOutcome::Duplicate(a)) => {
                assert_eq!(self.ids.get(&r), Some(&a), "different episode chosen: {ctx}");
            }
            _ => panic!("outcome differs: expected {expected:?}, got {got:?}: {ctx}"),
        }
    }

    fn translated(&self, ep: &CorrelatedEpisode) -> CorrelatedEpisode {
        let mut ep = ep.clone();
        ep.id = self.ids[&ep.id];
        ep
    }

    fn assert_same_state(&self, ctx: &str) {
        let got = self.actual.episodes();
        assert_eq!(self.reference.episodes.len(), got.len(), "open episode count: {ctx}");
        for (pos, (r, a)) in self.reference.episodes.iter().zip(got).enumerate() {
            let r = self.translated(r);
            assert_eq!(&r, a, "episode at position {pos}: {ctx}");
            assert_eq!(
                serde_json::to_string(&r).unwrap(),
                serde_json::to_string(a).unwrap(),
                "episode JSON at position {pos}: {ctx}"
            );
            assert_eq!(
                self.actual.episode_by_id(a.id).map(|e| &e.fingerprint),
                Some(&a.fingerprint),
                "lookup by id: {ctx}"
            );
        }
        assert_eq!(
            self.reference.hub_tracker.len(),
            self.actual.hub_tracker().len(),
            "hub key count: {ctx}"
        );
    }
}

fn run(shape: Shape, cov: &mut Coverage) {
    let mut rng = Rng(shape.seed);
    let mut pair = Pair::new(&shape);
    let mut now = Utc.timestamp_opt(1_790_000_000, 0).unwrap();
    let uid_pool = shape.batches * shape.batch_size;
    let mut archive: Vec<CorrelatedEpisode> = Vec::new();

    for batch in 0..shape.batches {
        now += match rng.below(10) {
            0 => Duration::hours(3 + rng.below(20) as i64),
            _ => Duration::minutes(1 + rng.below(12) as i64),
        };
        let mut undo_r = HashMap::new();
        let mut undo_a = HashMap::new();
        let mut batch_uids: HashMap<Uuid, Vec<String>> = HashMap::new();

        for step in 0..shape.batch_size {
            let ctx = format!("{shape:?} batch {batch} step {step}");
            let dev = deviation(&mut rng, &shape, now, uid_pool);
            let was_full = pair.reference.episodes.len() == shape.max_open;
            let expected = pair.reference.ingest_tracking_undo_at(dev.clone(), now, &mut undo_r);
            let got = pair.actual.ingest_tracking_undo_at(dev.clone(), now, &mut undo_a);
            pair.assert_same_outcome(expected, got, &ctx);
            batch_uids.entry(expected.episode_id()).or_default().push(dev.deviation_uid.clone());
            match expected {
                CorrelateOutcome::Opened(_) => {
                    cov.opened += 1;
                    cov.capacity_evictions += usize::from(was_full);
                }
                CorrelateOutcome::Merged(id) => {
                    let ep = pair.reference.episodes.iter().find(|e| e.id == id).unwrap();
                    if ep.primary_subject.eq_ignore_ascii_case(&dev.subject) {
                        cov.merged_same_subject += 1;
                    } else {
                        cov.merged_by_link += 1;
                    }
                    cov.measurement_evictions +=
                        usize::from(ep.seen_deviation_uids.len() > MAX_MEASUREMENTS_PER_EPISODE);
                }
                CorrelateOutcome::Duplicate(_) => cov.duplicate += 1,
            }
        }
        let ctx = format!("{shape:?} after batch {batch}");
        pair.assert_same_state(&ctx);

        assert_eq!(undo_r.len(), undo_a.len(), "undo size: {ctx}");
        for (id, prev) in &undo_r {
            let translated = prev.as_ref().map(|p| pair.translated(p));
            assert_eq!(undo_a.get(&pair.ids[id]), Some(&translated), "undo snapshot: {ctx}");
        }

        // Fail some episodes' writes. Sorted so both sides see the same order.
        let mut touched: Vec<Uuid> = undo_r.keys().copied().collect();
        touched.sort_by_key(|id| {
            pair.reference.episodes.iter().position(|e| e.id == *id).unwrap_or(usize::MAX)
        });
        for id in touched {
            let mapped = pair.ids[&id];
            if rng.chance(8) {
                // An episode evicted later in the same batch is absent here, which also covers
                // rollback re-adding it.
                let prev_r = undo_r.remove(&id).unwrap();
                let prev_a = undo_a.remove(&mapped).unwrap();
                pair.reference.rollback_episode(id, prev_r);
                pair.actual.rollback_episode(mapped, prev_a);
                cov.rollbacks += 1;
            } else if rng.chance(8) {
                let all = batch_uids.get(&id).cloned().unwrap_or_default();
                let keep = rng.below(all.len() + 1);
                pair.reference.forget_deviations(id, &all[keep..]);
                pair.actual.forget_deviations(mapped, &all[keep..]);
                cov.forgets += 1;
            } else if rng.chance(30) {
                let rev = Some(rng.below(100) as i64);
                if let Some(ep) = pair.reference.episodes.iter_mut().find(|e| e.id == id) {
                    ep.persisted_revision = rev;
                }
                pair.actual.set_episode_persisted_revision(mapped, rev);
            }
        }
        pair.assert_same_state(&format!("{ctx} (after failed writes)"));

        // Reload old copies as after a restart: some already open, some with unsorted
        // measurements or a dedup set that no longer lists every measurement.
        if !pair.reference.episodes.is_empty() {
            let mut saved = rng.pick(&pair.reference.episodes).clone();
            if rng.chance(70) {
                saved.id = Uuid::from_u128(u128::from(rng.next()));
            }
            if rng.chance(50) {
                saved.fingerprint = format!("fp-{}", rng.below(40));
            }
            if rng.chance(50) {
                saved.measurements.reverse();
            }
            if rng.chance(15) {
                // Longer than the cap, with every uid held twice.
                let mut copies = saved.measurements.clone();
                copies.iter_mut().for_each(|m| m.surprise_bits += 0.5);
                saved.measurements.extend(copies);
            }
            if rng.chance(30) {
                saved.seen_deviation_uids = saved.seen_deviation_uids.into_iter().skip(1).collect();
            }
            if rng.chance(50) {
                saved.cross_source_evaluated = false;
            }
            archive.push(saved);
        }
        if rng.chance(40) && !archive.is_empty() {
            let slot = rng.below(archive.len());
            let saved = archive.swap_remove(slot);
            let mut for_actual = saved.clone();
            if let Some(id) = pair.ids.get(&saved.id) {
                for_actual.id = *id;
            }
            let (id_r, id_a) = (saved.id, for_actual.id);
            let inserted = pair.reference.rehydrate_episode(saved);
            assert_eq!(inserted, pair.actual.rehydrate_episode(for_actual), "rehydrate: {ctx}");
            if inserted {
                pair.ids.insert(id_r, id_a);
                cov.rehydrated += 1;
            }
        }
        if rng.chance(50) {
            let pruned = pair.reference.prune_expired(now);
            assert_eq!(pruned, pair.actual.prune_expired(now), "pruned count: {ctx}");
            cov.pruned += pruned;
        }
        pair.assert_same_state(&format!("{ctx} (after rehydrate and prune)"));

        let day = now.timestamp().div_euclid(86_400);
        for n in 0..shape.links {
            for key in [format!("src_ip:10.0.0.{n}"), format!("host:srv-{n}")] {
                let hub = pair.reference.hub_tracker.is_hub(&key, day);
                assert_eq!(hub, pair.actual.hub_tracker().is_hub(&key, day), "{key}: {ctx}");
                assert_eq!(
                    pair.reference.hub_tracker.distinct_degree(&key, day),
                    pair.actual.hub_tracker().distinct_degree(&key, day),
                    "{key}: {ctx}"
                );
                cov.hub_keys_established += usize::from(hub);
            }
        }
        cov.with_evidence += pair
            .reference
            .episodes
            .iter()
            .filter(|e| e.cross_source_evidence.is_some())
            .count();
    }
}

/// Run one shape over several seeds, one thread per seed, and require every named path to run.
fn check(shape: Shape, required: &[&str]) {
    // Raise NANO_EQUIVALENCE_SEEDS for a longer local soak.
    let seeds = std::env::var("NANO_EQUIVALENCE_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4u64);
    let mut totals: HashMap<&str, usize> = HashMap::new();
    for first in (0..seeds).step_by(4) {
        let runs: Vec<Coverage> = std::thread::scope(|scope| {
            let handles: Vec<_> = (first..seeds.min(first + 4))
                .map(|n| {
                    scope.spawn(move || {
                        let mut cov = Coverage::default();
                        run(Shape { seed: shape.seed + n, ..shape }, &mut cov);
                        cov
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                .collect()
        });
        for cov in runs {
            for (name, hits) in cov.named() {
                *totals.entry(name).or_default() += hits;
            }
        }
    }
    for name in required {
        let hits = totals[name];
        assert!(hits >= 20, "{name} was reached only {hits} times: {totals:?}");
    }
}

/// Small caps: constant eviction of episodes and hub keys.
#[test]
fn matches_reference_at_capacity() {
    check(
        Shape { seed: 0, max_open: 24, hub_threshold: 2, hub_keys: 12, subjects: 30, links: 14, batches: 60, batch_size: 40 },
        &["opened", "capacity_evictions", "rollbacks", "forgets", "pruned", "with_evidence"],
    );
}

/// Few subjects: long-lived episodes that overflow 64 measurements.
#[test]
fn matches_reference_with_hot_subjects() {
    check(
        Shape { seed: 1_000, max_open: 400, hub_threshold: 4, hub_keys: 4_096, subjects: 6, links: 40, batches: 25, batch_size: 220 },
        &["merged_same_subject", "duplicate", "measurement_evictions", "forgets", "with_evidence"],
    );
}

/// Many subjects sharing few links, some of which become established hubs.
#[test]
fn matches_reference_with_shared_links_and_hubs() {
    check(
        Shape { seed: 2_000, max_open: 150, hub_threshold: 3, hub_keys: 64, subjects: 300, links: 60, batches: 40, batch_size: 90 },
        &["merged_by_link", "hub_keys_established", "rollbacks", "rehydrated", "pruned", "capacity_evictions"],
    );
}

/// A tracker at capacity must evict exactly the keys v2.7.4 evicted, including after late and
/// future-dated observations move the reference day.
#[test]
fn hub_tracker_matches_the_v274_reference() {
    for seed in 0..40u64 {
        let mut rng = Rng(9_000 + seed);
        let cap = 1 + rng.below(60);
        let mut reference = ReferenceHubTracker::with_capacity(3, cap);
        let mut actual = HubDegreeTracker::with_capacity(3, cap);
        let mut day = 20_000i64;
        let mut seen = BTreeSet::new();
        for step in 0..2_500 {
            if rng.chance(1) {
                day += 1 + rng.below(5) as i64;
            }
            let at = day
                + match rng.below(25) {
                    0 => -(rng.below(12) as i64),
                    1 => rng.below(4) as i64,
                    // Some keys only ever show up late, already outside the window.
                    2 => -(rng.below(30) as i64),
                    _ => 0,
                };
            let key = if rng.chance(50) {
                format!("ip:{}", rng.below(12))
            } else {
                format!(" IP:{} ", rng.below(400))
            };
            let subject = format!("s{}", rng.below(12));
            reference.observe(&key, &subject, at);
            actual.observe(&key, &subject, at);
            seen.insert(key);
            assert_eq!(reference.len(), actual.len(), "seed {seed} step {step}");
            if step % 50 == 0 {
                for k in &seen {
                    assert_eq!(reference.is_hub(k, day), actual.is_hub(k, day), "{k} seed {seed} step {step}");
                    assert_eq!(
                        reference.distinct_degree(k, day),
                        actual.distinct_degree(k, day),
                        "{k} seed {seed} step {step}"
                    );
                }
            }
        }
    }
}

/// A flood of keys nobody has seen before (a scan, spoofed addresses) lasts for days. It only
/// ever displaces other short-lived keys, never an established hub.
#[test]
fn a_flood_of_new_keys_never_evicts_an_established_hub() {
    const CAP: usize = 2_000;
    const HUBS: usize = 100;
    const THRESHOLD: usize = 4;
    let mut tracker = HubDegreeTracker::with_capacity(THRESHOLD, CAP);
    let today = 20_000i64;
    for day in today - 4..today {
        for hub in 0..HUBS {
            for subject in 0..THRESHOLD {
                tracker.observe(&format!("ip:hub-{hub}"), &format!("s{subject}"), day);
            }
        }
    }
    let hubs_left = |tracker: &HubDegreeTracker, day: i64| {
        (0..HUBS).filter(|hub| tracker.is_hub(&format!("ip:hub-{hub}"), day)).count()
    };
    assert_eq!(hubs_left(&tracker, today), HUBS);
    // Three days, 20,000 new keys a day; `a-` sorts before the hubs and `z-` after them.
    for day in today..today + 3 {
        for n in 0..10_000 {
            for side in ["a", "z"] {
                let key = format!("{side}-{day}-{n}");
                tracker.observe(&key, "s0", day);
                if n % 7 == 0 {
                    // Fan-out on a single day does not make a key worth more than a hub.
                    for subject in 0..THRESHOLD * 2 {
                        tracker.observe(&key, &format!("s{subject}"), day);
                    }
                }
            }
            assert!(tracker.len() <= CAP);
        }
        assert_eq!(hubs_left(&tracker, day), HUBS, "day {day}");
    }
}
