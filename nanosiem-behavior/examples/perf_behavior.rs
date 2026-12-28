// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-6181 baseline harness for `nanosiem-behavior` (measurement only).
//! Deterministic inputs (SplitMix64), counting global allocator, best-of/median-of-R timing.
//! Output: one TSV row per measurement: section, case, n, ops, ns_op_med, ns_op_min, allocs_op, extra
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hint::black_box;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::time::Instant;

use chrono::{DateTime, Duration, TimeZone, Utc};
use nanosiem_behavior::*;
use serde_json::json;

struct Counting;
static LIVE: AtomicI64 = AtomicI64::new(0);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as i64, Relaxed);
        ALLOCS.fetch_add(1, Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as i64, Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n as i64 - l.size() as i64, Relaxed);
        ALLOCS.fetch_add(1, Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}
#[global_allocator]
static A: Counting = Counting;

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
}

const T0: i64 = 1_790_000_000; // fixed UTC epoch seconds
const DAY: i64 = 86_400;

fn row(section: &str, case: &str, n: usize, ops: usize, ns: &mut Vec<f64>, allocs: f64, extra: &str) {
    ns.sort_by(|a, b| a.total_cmp(b));
    println!(
        "{section}\t{case}\t{n}\t{ops}\t{:.1}\t{:.1}\t{:.2}\t{extra}",
        ns[ns.len() / 2], ns[0], allocs
    );
}

/// Time `f(state)` on a fresh clone per repetition; per-op ns and allocs. Setup is untimed.
fn bench<S>(sec: &str, case: &str, n: usize, ops: usize, reps: usize, extra: &str,
            mut setup: impl FnMut() -> S, mut f: impl FnMut(&mut S)) {
    let mut v = Vec::with_capacity(reps);
    let mut al = 0.0;
    for _ in 0..reps {
        let mut s = setup();
        let a0 = ALLOCS.load(Relaxed);
        let t = Instant::now();
        f(&mut s);
        let el = t.elapsed().as_nanos() as f64;
        al = (ALLOCS.load(Relaxed) - a0) as f64 / ops as f64;
        v.push(el / ops as f64);
        drop(black_box(s));
    }
    row(sec, case, n, ops, &mut v, al, extra);
}

fn live() -> i64 { LIVE.load(Relaxed) }

/// Retained heap bytes per entity for a state built by `build`.
fn retained<S>(sec: &str, case: &str, n: usize, build: impl FnOnce() -> S) -> S {
    let l0 = live();
    let s = build();
    let b = live() - l0;
    println!("{sec}\t{case}\t{n}\t{n}\t-\t-\t-\tretained_bytes={b} bytes_per_entity={:.0}", b as f64 / n as f64);
    s
}

// ---------------------------------------------------------------- temporal
fn subj(i: usize) -> String { format!("svc-user-{i:06}@corp.example.com") }

struct Temporal {
    tenure: GlobalSubjectTenureTracker,
    circ: CircadianProfileStore,
    dorm: DormantAccountTracker,
    roll: RollingWindowStore,
    beacon: BeaconStore,
    ratio: RatioBaselineStore,
}

fn temporal_section(quick: bool) {
    let sizes: &[usize] = if quick { &[1_000, 5_000] } else { &[1_000, 5_000, 10_000, 20_000] };
    for &n in sizes {
        let subs: Vec<String> = (0..n).map(subj).collect();
        // 20 warm observations over 20 distinct days.
        macro_rules! warm { ($store:expr, |$st:ident, $s:ident, $t:ident| $body:expr) => {{
            let mut $st = $store;
            for d in 0..20i64 { for (i, $s) in subs.iter().enumerate() {
                let $t = T0 + d * DAY + 9 * 3600 + (i as i64 % 3600);
                let _ = $body;
            } }
            $st
        }}; }
        let ten = retained("temporal_mem", "global_tenure", n, || warm!(GlobalSubjectTenureTracker::default(), |st, s, t| st.observe("acme", s, t)));
        let cir = retained("temporal_mem", "circadian_168h", n, || warm!(CircadianProfileStore::default(), |st, s, t| st.score_and_record("acme", s, t, 4.0, true)));
        let dor = retained("temporal_mem", "dormant", n, || warm!(DormantAccountTracker::default(), |st, s, t| st.observe("acme", s, t)));
        let rol = retained("temporal_mem", "rolling_30d", n, || warm!(RollingWindowStore::default(), |st, s, t| st.record_and_score("acme", s, t, 1000.0, 7, 1e4, 3.0)));
        let bea = retained("temporal_mem", "beacon", n, || {
            let mut st = BeaconStore::default();
            for k in 0..20i64 { for s in &subs { st.observe("acme", s, "203.0.113.7", T0 + 20 * DAY + k * 300, 5, 0.15); } }
            st
        });
        let rat = retained("temporal_mem", "ratio", n, || warm!(RatioBaselineStore::default(), |st, s, t| st.observe("acme", s, t, 3600, 1.0, 30.0, 20.0, 1.0, 3.0, 3)));

        let mut r = Rng(7);
        let m = if n > 16_384 { 4_000 } else { 100_000 }; // circadian over-cap path is O(N) per op
        let evs: Vec<(usize, i64)> = (0..100_000).map(|i| (r.below(n), T0 + 21 * DAY + i as i64)).collect();
        macro_rules! one { ($name:expr, $src:expr, $m:expr, |$st:ident, $s:ident, $t:ident| $body:expr) => {
            bench("temporal", $name, n, $m, 5, "", || $src.clone(), |$st| {
                for &(i, $t) in &evs[..$m] { let $s = &subs[i]; black_box($body); }
            });
        }; }
        one!("global_tenure", ten, 100_000, |st, s, t| st.observe("acme", s, t));
        one!("circadian_168h", cir, m, |st, s, t| st.score_and_record("acme", s, t, 4.0, true));
        one!("dormant", dor, 100_000, |st, s, t| st.observe("acme", s, t));
        one!("rolling_30d", rol, 100_000, |st, s, t| st.record_and_score("acme", s, t, 1000.0, 7, 1e4, 3.0));
        one!("beacon_full_score", bea, 100_000, |st, s, t| st.observe("acme", s, "203.0.113.7", t, 5, 0.15));
        one!("ratio", rat, 100_000, |st, s, t| st.observe("acme", s, t, 3600, 1.0, 30.0, 20.0, 1.0, 3.0, 3));
        let all = || Temporal { tenure: ten.clone(), circ: cir.clone(), dorm: dor.clone(), roll: rol.clone(), beacon: bea.clone(), ratio: rat.clone() };
        bench("temporal", "all_6_dimensions", n, m, 5, "", all, |st| {
            for &(i, t) in &evs[..m] {
                let s = &subs[i];
                black_box(st.tenure.observe("acme", s, t));
                black_box(st.circ.score_and_record("acme", s, t, 4.0, true));
                black_box(st.dorm.observe("acme", s, t));
                black_box(st.roll.record_and_score("acme", s, t, 1000.0, 7, 1e4, 3.0));
                black_box(st.beacon.observe("acme", s, "203.0.113.7", t, 5, 0.15));
                black_box(st.ratio.observe("acme", s, t, 3600, 1.0, 30.0, 20.0, 1.0, 3.0, 3));
            }
        });
        if n == 1_000 {
            // Tuple-keyed BTreeMap stores: does a JSON checkpoint of the store even work?
            println!("checkpoint\ttemporal_store_serde_json\t{n}\t1\t-\t-\t-\ttenure={:?} circadian={:?}",
                serde_json::to_vec(&ten).map(|v| v.len()).map_err(|e| e.to_string()),
                serde_json::to_vec(&cir).map(|v| v.len()).map_err(|e| e.to_string()));
        }
    }
    // Capacity cliff: every op inserts a NEW subject into a full store.
    for cap in [4_096usize, 16_384, 65_536] {
        let mut full = GlobalSubjectTenureTracker::new(cap);
        for i in 0..cap { full.observe("acme", &subj(i), T0 + i as i64); }
        bench("temporal_cliff", "global_tenure_insert_at_cap", cap, 300, 3, "every op evicts", || full.clone(), |st| {
            for i in 0..300 { black_box(st.observe("acme", &subj(1_000_000 + i), T0 + 100_000 + i as i64)); }
        });
    }
}

// ---------------------------------------------------------------- sequence
const OPS: &[&str] = &["GetObject","PutObject","ListBuckets","DescribeInstances","ListRoles","GetRole","AssumeRole",
    "GetCallerIdentity","DescribeVpcs","ListUsers","HeadObject","DescribeSubnets","GetBucketAcl","ListKeys",
    "DescribeImages","DescribeVolumes","GetPolicy","ListPolicies","StartInstances","DescribeKeyPairs"];
const PRIV: &[&str] = &["CreateAccessKey","AttachUserPolicy","PutRolePolicy","GetSecretValue"];

fn ocsf_api(ent: &str, op: &str, ok: bool, t_ms: i64, uid: usize) -> serde_json::Value {
    json!({"class_uid":6003,"category_uid":6,"activity_id":1,"time":t_ms,
      "metadata":{"uid":format!("ev-{uid:010}"),"log_source":"aws_cloudtrail","version":"1.10.0"},
      "actor":{"user":{"name":ent,"uid":format!("arn:aws:iam::123456789012:user/{ent}")}},
      "api":{"operation":op,"service":{"name":"iam.amazonaws.com"}},
      "status_id": if ok {1} else {2}, "status_code": if ok {"200"} else {"AccessDenied"},
      "http_response":{"code": if ok {200} else {403}},
      "src_endpoint":{"ip":"198.51.100.23"},"cloud":{"provider":"aws","account":{"uid":"123456789012"}}})
}

fn sequence_section(quick: bool) {
    let sizes: &[usize] = if quick { &[1_000, 5_000] } else { &[1_000, 4_000, 5_000, 10_000, 20_000] };
    for &n in sizes {
        let mut r = Rng(11);
        let mk = |r: &mut Rng, k: usize, base: i64| -> Vec<serde_json::Value> {
            (0..k).map(|i| {
                let e = r.below(n);
                let d = r.below(100);
                let (op, ok) = if d < 85 { (OPS[(e + r.below(5)) % OPS.len()], true) }
                    else if d < 95 { (PRIV[r.below(PRIV.len())], false) }
                    else { (PRIV[r.below(PRIV.len())], true) };
                ocsf_api(&subj(e), op, ok, base + i as i64 * 20, i)
            }).collect()
        };
        let k = 50_000usize;
        let raws = mk(&mut r, k, T0 * 1000);
        bench("sequence", "extract_from_ocsf_json", n, k, 5, "", || (), |_| {
            for v in &raws { black_box(SequenceEventInput::from_ocsf_json(v, "acme", "aws_cloudtrail")); }
        });
        let evs: Vec<SequenceEventInput> = raws.iter().filter_map(|v| SequenceEventInput::from_ocsf_json(v, "acme", "aws_cloudtrail")).collect();
        assert_eq!(evs.len(), k);
        drop(raws);
        let warm_n = (n * 20).max(k);
        let warm: Vec<SequenceEventInput> = mk(&mut r, warm_n, (T0 - 7200) * 1000).iter()
            .filter_map(|v| SequenceEventInput::from_ocsf_json(v, "acme", "aws_cloudtrail")).collect();
        for (label, cap) in [("cap_default_4096", 4_096usize), ("cap_65536", 65_536)] {
            let eng = || SequenceSignalEngine::new(
                ProbeToPrivConfig { max_entities_per_tenant: cap, ..Default::default() },
                MarkovTransitionConfig { max_entities_per_tenant: cap, ..Default::default() });
            let w = retained("sequence_mem", label, n, || { let mut e = eng(); for ev in &warm { e.observe_event(ev); } e });
            println!("sequence_mem\t{label}_selfreport\t{n}\t{n}\t-\t-\t-\tprobe_est={} markov_est={} probe_entities={} markov_entities={}",
                w.probe_tracker.estimated_memory_bytes(), w.markov_tracker.estimated_memory_bytes(),
                w.probe_tracker.active_entities_for_tenant("acme"), w.markov_tracker.active_entities_for_tenant("acme"));
            bench("sequence", &format!("probe_to_priv/{label}"), n, k, 5, "", || w.probe_tracker.clone(), |st| { for ev in &evs { black_box(st.observe_event(ev)); } });
            bench("sequence", &format!("markov/{label}"), n, k, 5, "", || w.markov_tracker.clone(), |st| { for ev in &evs { black_box(st.observe_event(ev)); } });
            let mut fired = (0usize, 0usize);
            { let mut e = w.clone(); for ev in &evs { let o = e.observe_event(ev); fired.0 += o.probe_to_priv.is_some() as usize; fired.1 += o.rare_transition.is_some() as usize; } }
            bench("sequence", &format!("engine_probe+markov/{label}"), n, k, 5, &format!("probe_fired={} markov_fired={}", fired.0, fired.1), || w.clone(), |st| { for ev in &evs { black_box(st.observe_event(ev)); } });
        }
    }
}

// ---------------------------------------------------------------- canon + scorers
fn scorer_section() {
    let k = 200_000usize;
    let cmds = ["powershell.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
        "/usr/bin/curl -sS https://203.0.113.9:8443/api/v2/items/12345?token=abc -o /tmp/x.9f8e7d",
        "java -Xmx4g -Dapp.id=7f3c1a22-9c1b-4f0e-9d64-1c2d3e4f5a6b -jar /opt/app/service-1.2.3.jar --port 8080",
        "C:\\Windows\\System32\\svchost.exe -k netsvcs -p -s Schedule"];
    let urls = ["/api/v1/users/12345/orders/7f3c1a22-9c1b-4f0e-9d64-1c2d3e4f5a6b?expand=items&page=2", "/login", "/static/js/app.9f8e7d6c5b4a.js", "https://shop.example.com/p/98123/reviews?sort=new"];
    let uas = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36", "python-requests/2.31.0", "curl/8.4.0", "Mozilla/5.0 zgrab/0.x"];
    let subs = ["CORP\\jdoe", "arn:aws:sts::123456789012:assumed-role/Admin/i-0abc123def4567890", "web-frontend-7d9f8b6c5d-x2k4q", "alice@corp.example.com"];
    macro_rules! c { ($name:expr, $e:expr) => { bench("canon", $name, 0, k, 5, "", || (), |_| { for i in 0..k { black_box($e(i)); } }); }; }
    c!("canonical_subject", |i: usize| canonical_subject(black_box(subs[i & 3])));
    c!("skeletonize_cmdline", |i: usize| skeletonize_cmdline(black_box(cmds[i & 3])));
    c!("route_template", |i: usize| route_template(black_box(urls[i & 3])));
    c!("ua_family", |i: usize| ua_family(black_box(uas[i & 3])));
    c!("operation_family", |i: usize| operation_family(Some("aws"), black_box(OPS[i % OPS.len()])));
    c!("is_privileged_operation_miss", |i: usize| is_privileged_operation(Some("aws"), black_box(OPS[i % 5])));
    c!("derive_subject_cohort", |i: usize| derive_subject_cohort(black_box(["WS-NYC-0042","db-prod-17","LAPTOP-9F3K2","web01"][i & 3]), "host"));
    macro_rules! s { ($name:expr, $e:expr) => { bench("scorer", $name, 0, k, 5, "", || (), |_| { for i in 0..k { black_box($e(i)); } }); }; }
    s!("bernoulli", |i: usize| bernoulli_occurrence_score(black_box((i % 9) as u32), 28, 0.01, 3.0));
    s!("gamma_poisson_x5", |i: usize| gamma_poisson_upper_tail_bits(black_box(5 + (i & 1) as u32), 3.0, 2.0));
    s!("gamma_poisson_x500", |i: usize| gamma_poisson_upper_tail_bits(black_box(500 + (i & 1) as u32), 3.0, 0.02));
    s!("beta_binomial_n50", |i: usize| beta_binomial_upper_tail_bits(50, black_box(5 + (i & 1) as u32), 1.0, 20.0));
    s!("novelty_propensity", |i: usize| novelty_propensity_bits(20, black_box(3 + (i & 1) as u32), 10, 300, 28, 0.02, 10.0, 25.0, 0.5));
    let floor = VolumeFloor::default();
    let mut ring = VolumeRing28::default();
    for d in 0..28 { ring.record_active_day(1e6 + d as f64 * 1e4, false); }
    s!("volume_ring28_score", |i: usize| ring.score(black_box(5e6 + i as f64), floor));
    let mut ew = SeasonalEwma::hourly();
    bench("scorer", "seasonal_ewma_score_update", 0, k, 5, "", || ew.clone(), |e| { for i in 0..k { black_box(e.score_and_update(i % 24, 10.0 + (i % 7) as f64, 3, 1.0, true)); } });
    black_box(&mut ew);
}

// ---------------------------------------------------------------- calibration
fn skey(tenant: &str, target: usize, src: usize) -> StratumKey {
    StratumKey::new(tenant, CalibrationTargetKind::CustomBaseline, &format!("custom.rel_{target}"),
        &format!("source_{src}"), 6003, CadenceBand::Medium, EntityTier::Standard)
}

fn calibration_section(quick: bool) {
    let now = T0 * 1000;
    // Offered fine strata; each observation also writes up to 3 coarser rollups.
    let sizes: &[usize] = if quick { &[128, 1_000] } else { &[128, 1_000, 5_000, 20_000] };
    for &n in sizes {
        // per-tenant cap is 512 (default) / 4096 (hard): spread strata over tenants so state stays resident.
        let tenants = n.div_ceil(1_000);
        let cfg = CalibrationConfig { max_strata_per_tenant: nanosiem_behavior::calibration::HARD_MAX_STRATA_PER_TENANT, ..Default::default() };
        let keys: Vec<StratumKey> = (0..n).map(|i| skey(&format!("tenant-{}", i % tenants), i / tenants, i % 4)).collect();
        let c = retained("calibration_mem", "16_obs_per_stratum", n, || {
            let mut c = StratumCalibrator::new(cfg.clone());
            for o in 0..16i64 { for (i, k) in keys.iter().enumerate() { c.record_observation(k, ((i as i64 * 7 + o * 13) % 40) as f64, now - (o * 5 + i as i64 % 5) * 3_600_000); } }
            c
        });
        println!("calibration_mem\tself_report\t{n}\t{n}\t-\t-\t-\testimated_memory_bytes={}", c.estimated_memory_bytes());
        let mut r = Rng(3);
        let k = 50_000usize;
        let idx: Vec<(usize, f64, i64)> = (0..k).map(|i| (r.below(n), r.below(40) as f64, now + i as i64)).collect();
        // Arc<StratumState> is copy-on-write: a clone would make the first write per stratum deep-copy, so rebuild via snapshot.
        let snap = c.to_snapshot(now);
        bench("calibration", "record_observation", n, k, 3, "4 rollup levels", || StratumCalibrator::from_snapshot(snap.clone()), |c| {
            for &(i, v, t) in &idx { c.record_observation(&keys[i], v, t); }
        });
        let q = 2_000usize;
        bench("calibration", "evaluate_readiness_fine", n, q, 5, "16-sample strata", || (), |_| {
            for i in 0..q { black_box(c.evaluate_readiness_in_window(&keys[idx[i].0], now, Some(30 * DAY * 1000), None)); }
        });
        let entries = snap.strata.len();
        bench("checkpoint", "calibrator_to_snapshot", n, 1, 5, &format!("strata={entries}"), || (), |_| { black_box(c.to_snapshot(now)); });
        let js = serde_json::to_vec(&snap).unwrap();
        bench("checkpoint", "snapshot_json_encode", n, 1, 5, &format!("json_bytes={} bytes_per_stratum={}", js.len(), js.len() / entries), || (), |_| { black_box(serde_json::to_vec(&snap).unwrap()); });
        bench("checkpoint", "snapshot_json_decode+restore", n, 1, 3, "", || (), |_| {
            let s: StratumCalibrationSnapshot = serde_json::from_slice(&js).unwrap(); black_box(StratumCalibrator::from_snapshot(s)); });
    }
    // Production shape: GET /api/calibration/summary replays <=256 rows into a FRESH calibrator per target, then evaluates once.
    for targets in [25usize, 100, 200] {
        bench("calibration", "summary_replay_256x", targets, targets, 5, "per target: build 256 obs + evaluate", || (), |_| {
            for tg in 0..targets {
                let mut c = StratumCalibrator::default();
                for o in 0..256i64 { let k = skey("acme", tg, (o % 3) as usize); c.record_observation_at(&k, (o % 40) as f64, now - o * 1_800_000, now); }
                let rk = StratumKey::for_target_with_unit("acme", CalibrationTargetKind::CustomBaseline, CalibrationUnit::default_for_target_kind(CalibrationTargetKind::CustomBaseline), &format!("custom.rel_{tg}"));
                black_box(c.evaluate_readiness_in_window(&rk, now, Some(30 * DAY * 1000), None));
            }
        });
    }
    // Deep strata: readiness + compress at the sample cap.
    for per in [256usize, 2_160, 4_000] {
        let mut c = StratumCalibrator::default();
        let k0 = skey("acme", 0, 0);
        for o in 0..per { c.record_observation(&k0, (o * 7 % 400) as f64, now - (o as i64) * 600_000); }
        bench("calibration", "evaluate_readiness_deep", per, 200, 5, "one stratum", || (), |_| { for _ in 0..200 { black_box(c.evaluate_readiness_in_window(&k0, now, Some(30 * DAY * 1000), None)); } });
    }
    bench("calibration", "record_deep_single_stratum", 1, 50_000, 3, "amortized compress at 2x2160", StratumCalibrator::default, |c| {
        let k0 = skey("acme", 0, 0);
        for o in 0..50_000i64 { c.record_observation(&k0, (o * 7 % 4001) as f64, now + o * 1_000); }
    });
}

// ---------------------------------------------------------------- correlator
fn dev(i: usize, subject: usize, uid: &str, t: DateTime<Utc>, link: bool) -> DeviationInput {
    let rel = ["process.host_process_pair", "network.host_destination", "auth.user_src_asn", "cloud.principal_operation"][i & 3];
    let (family, kind, _) = classify_deviation_relation(rel, "x", "y");
    DeviationInput {
        deviation_uid: uid.to_string(), tenant_id: "acme".into(), relation: rel.into(), family: family.into(),
        subject: format!("host-{subject:06}.corp.example.com"), subject_kind: kind.into(),
        object: format!("obj-{}", i % 97), observed: 5.0, expected: 0.2, peer_expected: 0.1,
        surprise_bits: 6.0 + (i % 200) as f64 * 0.1, active_days: 20, coverage: "established".into(), baseline_version: 1,
        shadow: i % 3 == 0, privileged: i % 11 == 0, origin_source_type: ["sysmon", "zeek", "okta", "aws_cloudtrail"][i & 3].into(),
        parser_quarantined: false, fast_lane_ewma: 1.0, lexical_perplexity_bits: 0.0, privileged_budget_30d: 0,
        event_time: t, ingest_time: t, exemplar_event_uids: vec![format!("ex-{uid}-a"), format!("ex-{uid}-b")],
        link_keys: if link { vec![("src_ip".into(), format!("10.{}.{}.{}", subject >> 16 & 255, subject >> 8 & 255, subject & 255)), ("host".into(), format!("host-{subject:06}"))] } else { vec![] },
        raw_device_hostname: Some(format!("host-{subject:06}")), cohort_id: None,
    }
}

fn open_n(n: usize) -> EpisodeCorrelator {
    let now = Utc.timestamp_opt(T0, 0).unwrap();
    let mut c = EpisodeCorrelator::default();
    for i in 0..n { c.ingest_at(dev(i, i, &format!("open-{i:08}"), now, true), now); }
    assert_eq!(c.episodes().len(), n);
    c
}

fn correlator_section(quick: bool) {
    let now = Utc.timestamp_opt(T0, 0).unwrap();
    let later = now + Duration::minutes(5);
    let sizes: &[usize] = if quick { &[100, 1_000] } else { &[100, 1_000, 5_000, 10_000, 16_384] };
    for &n in sizes {
        let base = retained("correlator_mem", "open_episodes(+hub+xsrc)", n, || open_n(n));
        let page = if n >= 5_000 { 1_000 } else { 5_000 };
        let mut r = Rng(5);
        let merges: Vec<DeviationInput> = (0..page).map(|i| dev(i, r.below(n), &format!("m-{i:08}"), later, true)).collect();
        bench("correlator", "ingest_merge", n, page, 3, "existing subject, new uid, undo snapshot", || (base.clone(), merges.clone()), |(c, p)| {
            let mut undo = HashMap::new();
            for d in p.drain(..) { black_box(c.ingest_tracking_undo_at(d, later, &mut undo)); }
        });
        let opens: Vec<DeviationInput> = (0..page).map(|i| dev(i, 1_000_000 + i, &format!("o-{i:08}"), later, true)).collect();
        bench("correlator", "ingest_open_new", n, page, 3, "new subject; at 16384 every op also evicts", || (base.clone(), opens.clone()), |(c, p)| {
            let mut undo = HashMap::new();
            for d in p.drain(..) { black_box(c.ingest_tracking_undo_at(d, later, &mut undo)); }
        });
        let dups: Vec<DeviationInput> = (0..page).map(|i| { let s = r.below(n); dev(s, s, &format!("open-{s:08}"), now, true).tap(i) }).collect();
        bench("correlator", "ingest_duplicate", n, page, 3, "overlap re-scan / restart path", || (base.clone(), dups.clone()), |(c, p)| {
            for d in p.drain(..) { black_box(c.ingest_at(d, later)); }
        });
        let ids: Vec<_> = (0..1_000).map(|_| base.episodes()[r.below(n)].id).collect();
        bench("correlator", "episode_by_id+clone", n, 1_000, 5, "per touched episode, per page", || (), |_| { for id in &ids { black_box(base.episode_by_id(*id).cloned()); } });
        bench("correlator", "set_persisted_revision", n, 1_000, 5, "per persisted episode", || base.clone(), |c| { for id in &ids { c.set_episode_persisted_revision(*id, Some(2)); } });
        let eps: Vec<CorrelatedEpisode> = base.episodes().to_vec();
        bench("correlator", "rehydrate_all", n, n, 3, "leader start/failover, O(N^2) check", || (EpisodeCorrelator::default(), eps.clone()), |(c, e)| { for x in e.drain(..) { black_box(c.rehydrate_episode(x)); } });
    }
    // Hot subject: absorb cost once the 64-measurement cap is full, and seen-uid growth/undo clone.
    for k in [64usize, 1_000, 5_000, 20_000] {
        let devs: Vec<DeviationInput> = (0..k).map(|i| dev(i, 1, &format!("hot-{i:08}"), now + Duration::seconds((i % 600) as i64), true)).collect();
        bench("correlator", "absorb_hot_subject", k, k, 3, "one episode, N deviations", || (EpisodeCorrelator::default(), devs.clone()), |(c, p)| { for d in p.drain(..) { black_box(c.ingest_at(d, now)); } });
        let hot = retained("correlator_mem", "hot_episode_seen_uids", k, || { let mut c = EpisodeCorrelator::default(); for d in &devs { c.ingest_at(d.clone(), now); } c });
        println!("correlator_mem\thot_episode_shape\t{k}\t1\t-\t-\t-\tepisodes={} seen_uids={} measurements={} exemplars={} deviation_count={}", hot.episodes().len(), hot.episodes()[0].seen_deviation_uids.len(), hot.episodes()[0].measurements.len(), hot.episodes()[0].exemplar_event_uids.len(), hot.episodes()[0].deviation_count);
    }
    // Sort/rank + evidence costs inside absorb, in isolation.
    let ms: Vec<BaselineMeasurementRecord> = (0..64).map(|i| dev(i, 1, &format!("ms-{i}"), now, true).to_measurement_record()).collect();
    bench("correlator_parts", "sort_rank_64_measurements", 64, 2_000, 5, "", || (0..2_000).map(|_| ms.clone()).collect::<Vec<_>>(), |v| { for m in v.iter_mut() { let mut p = BTreeSet::new(); CorrelatedEpisode::sort_and_truncate_measurements(m, &mut p); black_box(p); } });
    bench("correlator_parts", "cross_source_evidence_64", 64, 2_000, 5, "computed twice per absorb", || (), |_| { for _ in 0..2_000 { black_box(build_cross_source_evidence_from_measurements(&ms, 20)); } });
    // Rank maintenance per absorb once the 64 cap is full: as shipped vs a prototype with a cached privilege bit.
    let mut sorted = ms.clone();
    let mut pu = BTreeSet::new();
    CorrelatedEpisode::sort_and_truncate_measurements(&mut sorted, &mut pu);
    let inc: Vec<BaselineMeasurementRecord> = (0..2_000).map(|i| dev(i * 7, 1, &format!("in-{i}"), now, true).to_measurement_record()).collect();
    bench("correlator_parts", "is_rank_privileged(1 record)", 1, 64_000, 5, "", || (), |_| { for i in 0..64_000 { black_box(nanosiem_behavior::episodes::is_measurement_rank_privileged(&ms[i & 63])); } });
    bench("correlator_parts", "rank_insert_as_shipped", 64, 2_000, 5, "push + sort + pop + rebuild uid set", || (sorted.clone(), pu.clone(), inc.clone()), |(v, p, q)| {
        for r in q.drain(..) { v.push(r); CorrelatedEpisode::sort_and_truncate_measurements(v, p); } });
    bench("prototype", "rank_insert_cached_priv+binary_search", 64, 2_000, 5, "scratch prototype, not production code", || (sorted.iter().map(|m| (nanosiem_behavior::episodes::is_measurement_rank_privileged(m), m.clone())).collect::<Vec<_>>(), pu.clone(), inc.clone()), |(v, p, q)| {
        for r in q.drain(..) {
            let pr = nanosiem_behavior::episodes::is_measurement_rank_privileged(&r);
            let at = v.partition_point(|(vp, m)| pr.cmp(vp).then_with(|| r.surprise_bits.total_cmp(&m.surprise_bits)).then_with(|| m.deviation_uid.cmp(&r.deviation_uid)) == std::cmp::Ordering::Less);
            if at >= 64 { continue; }
            if pr { p.insert(r.deviation_uid.clone()); }
            v.insert(at, (pr, r));
            if v.len() > 64 { if let Some((true, ev)) = v.pop() { p.remove(&ev.deviation_uid); } }
        } });
    for &n in sizes {
        let uid: HashMap<(String, String), usize> = (0..n).map(|i| (("acme".to_string(), format!("open-{i:08}")), i)).collect();
        let sub: HashMap<(String, String), Vec<usize>> = (0..n).map(|i| (("acme".to_string(), format!("host-{i:06}.corp.example.com")), vec![i])).collect();
        let q: Vec<(String, String)> = (0..5_000).map(|i| (format!("m-{i:08}"), format!("Host-{:06}.corp.example.com", (i * 7919) % n))).collect();
        bench("prototype", "index_probe_uid+subject", n, 5_000, 5, "HashMap probes that would replace scans 1+2", || (), |_| {
            for (u, s) in &q { black_box(uid.get(&("acme".to_string(), u.clone()))); black_box(sub.get(&("acme".to_string(), s.to_ascii_lowercase()))); } });
    }
    // Hub tracker saturation.
    for cap in [4_096usize, 16_384, 65_536] {
        let mut h = HubDegreeTracker::with_capacity(16, cap);
        for i in 0..cap { h.observe(&format!("src_ip:10.0.{}.{}", i >> 8, i & 255), &format!("s{}", i % 50), 20_000); }
        bench("correlator_cliff", "hub_observe_new_key_at_cap", cap, 200, 3, "every op evicts", || h.clone(), |h| { for i in 0..200 { h.observe(&format!("src_ip:new-{i}"), "x", 20_000); } });
        // Few enough operations that a scan per key still finishes; the tracker has evicted before.
        let mut warm = h.clone();
        warm.observe("src_ip:first-over-cap", "x", 20_000);
        bench("correlator_cliff", "hub_observe_new_key_flood", cap, 200, 3, "same, already evicting", || warm.clone(), |h| { for i in 0..200 { h.observe(&format!("src_ip:new-{i}"), "x", 20_000); } });
        bench("correlator_cliff", "hub_observe_existing_key", cap, 20_000, 3, "", || h.clone(), |h| { for i in 0..20_000 { h.observe(&format!("src_ip:10.0.{}.{}", (i % cap) >> 8, (i % cap) & 255), "s1", 20_000); } });
    }
    // Row parse.
    let rows: Vec<serde_json::Value> = (0..5_000).map(|i| json!({
        "time": T0 * 1000, "class_uid": 2099, "metadata": {"uid": format!("d-{i}"), "log_source": "sysmon", "tenant_uid": "acme"},
        "src_endpoint": {"ip": "10.1.2.3"}, "device": {"hostname": "ws-0042"},
        "deviation": {"relation": "process.host_process_pair", "subject": format!("host-{i}"), "object": "winword.exe->powershell.exe",
            "family": "process", "observed": 3.0, "expected": 0.1, "peer_expected": 0.01, "surprise_bits": 11.5, "active_days": 22,
            "coverage": "established", "baseline_version": 1, "shadow": false, "privileged": false, "tenant_id": "acme",
            "fast_lane_ewma": 0.0, "lexical_perplexity_bits": 2.0, "privileged_budget_30d": 0, "exemplar_event_uids": ["a","b","c"]}})).collect();
    bench("correlator_parts", "deviation_from_search_row", 5_000, 5_000, 5, "", || (), |_| { for v in &rows { black_box(DeviationInput::from_search_row(v, "acme")); } });
    bench("correlator_parts", "measurements_to_json_value_64", 64, 1_000, 5, "per episode upsert", || (), |_| { for _ in 0..1_000 { black_box(serde_json::to_value(&ms).unwrap()); } });
    // Whole-tick shape: 4 pages x 5000 deviations, 20% new subjects, correlator CPU only (no PG / search).
    for &n in sizes {
        let base = open_n(n);
        let mut r = Rng(9);
        let devs: Vec<DeviationInput> = (0..20_000).map(|i| { let s = if r.below(5) == 0 { 2_000_000 + i } else { r.below(n) }; dev(i, s, &format!("tick-{i:08}"), later, true) }).collect();
        let opened = devs.iter().map(|d| d.subject.as_str()).collect::<BTreeSet<_>>().len();
        bench("correlator_tick", "4x5000_devs_20pct_new", n, 1, 3, &format!("distinct_subjects={opened}; ns_op = whole tick CPU"), || (base.clone(), devs.clone()), |(c, p)| {
            for chunk in p.chunks(5_000) {
                let mut undo = HashMap::new(); let mut touched = BTreeSet::new();
                for d in chunk { touched.insert(c.ingest_tracking_undo_at(d.clone(), later, &mut undo).episode_id()); }
                let eps: Vec<_> = touched.iter().filter_map(|id| c.episode_by_id(*id).cloned()).collect();
                for e in &eps { c.set_episode_persisted_revision(e.id, Some(1)); }
                black_box(eps);
            }
        });
    }
}

trait Tap { fn tap(self, i: usize) -> Self; }
impl Tap for DeviationInput { fn tap(self, _i: usize) -> Self { self } }

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let quick = args.iter().any(|a| a == "--quick");
    let only: BTreeSet<&str> = args.iter().filter(|a| !a.starts_with("--")).map(String::as_str).collect();
    let want = |s: &str| only.is_empty() || only.contains(s);
    println!("section\tcase\tn\tops\tns_op_median\tns_op_min\tallocs_op\textra");
    if want("temporal") { temporal_section(quick); }
    if want("sequence") { sequence_section(quick); }
    if want("scorer") { scorer_section(); }
    if want("calibration") { calibration_section(quick); }
    if want("correlator") { correlator_section(quick); }
    let _ = BTreeMap::<u8, u8>::new();
}
