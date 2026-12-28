// SPDX-License-Identifier: AGPL-3.0-or-later

//! Promoted Pure-Rust MinHash Behavioral Peer Groups (`NAN-6148`, NanoSIEM `v2.7.4`).
//!
//! Promotes behavioral peer grouping from shadow-only 16-hash sketches to a production-grade
//! bounded 64-hash `u32` MinHash + 16×4 LSH banding index ready for real-time peer damping
//! (matching the exact algorithm embedded in `nano-spool/src/storage/peer_groups.rs`).
//!
//! # Memory & Compute Bounds (20 TB/day Safe)
//! - Signature size: `64 × u32 = 256 bytes` per subject.
//! - Default entity cap: `MAX_MINHASH_SUBJECTS = 8_192` (`~2.1 MiB` signatures + bounded feature
//!   rings + bounded LSH buckets).
//! - LSH banding: `16` bands × `4` rows (`s = (1/16)^(1/4) = 0.5` S-curve threshold: pairs with
//!   Jaccard `>= 0.50` collide with `>= 64%` probability; pairs at `>= 0.65` collide `>= 96%`).
//! - Per-bucket cap: `MAX_SUBJECTS_PER_LSH_BUCKET = 64` and per-query verification cap:
//!   `MAX_LSH_CANDIDATES = 64` -> guaranteed `O(1)` lookup latency regardless of fleet size.
//! - Anti-poisoning & warm-up:
//!   - Peer maturity requires `active_days >= MIN_PEER_ACTIVE_DAYS (14)` AND `feature_count >= 5`.
//!   - Anti-worm guard requires `>= 3` distinct behavioral peers to have observed an object on a
//!     strictly prior UTC day (`first_seen_day < current_day`) before damping applies.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use xxhash_rust::xxh3::xxh3_64_with_seed;

use super::MIN_PEER_ACTIVE_DAYS;

/// Number of `u32` hash registers in [`MinHash64Signature`] (`256 B`).
pub const MINHASH64_NUM_HASHES: usize = 64;
/// Number of LSH bands (`16` bands × `4` rows = `64`).
pub const MINHASH64_LSH_BANDS: usize = 16;
/// Rows per LSH band.
pub const MINHASH64_LSH_ROWS: usize = 4;
/// Default maximum subjects tracked per [`BehavioralPeerIndex`].
pub const MAX_MINHASH_SUBJECTS: usize = 8_192;
/// Maximum distinct `(feature_hash, first_seen_day)` entries retained per subject.
pub const MAX_FEATURES_PER_SUBJECT: usize = 64;
/// Hard ceiling on subject keys stored inside a single LSH band bucket (`O(1)` query).
pub const MAX_SUBJECTS_PER_LSH_BUCKET: usize = 64;
/// Hard ceiling on candidate peers verified per query.
pub const MAX_LSH_CANDIDATES: usize = 64;
/// Minimum distinct observed features required before a subject participates in behavioral peers.
pub const MIN_FEATURES_FOR_PEER_ELIGIBILITY: usize = 5;
/// Default minimum Jaccard similarity threshold to qualify as a behavioral peer.
pub const DEFAULT_MIN_PEER_JACCARD: f64 = 0.35;
/// Minimum distinct prior-day behavioral peers required before damping an object (anti-worm).
pub const MIN_PRIOR_DAY_BEHAVIORAL_PEERS: usize = 3;

/// Deterministic 64-seed table generated via SplitMix64 from `0x6148_2740_cafe_babe`.
const fn generate_seeds() -> [u64; MINHASH64_NUM_HASHES] {
    let mut out = [0u64; MINHASH64_NUM_HASHES];
    let mut state: u64 = 0x6148_2740_cafe_babe;
    let mut i = 0;
    while i < MINHASH64_NUM_HASHES {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        out[i] = z ^ (z >> 31);
        i += 1;
    }
    out
}

const MINHASH64_SEEDS: [u64; MINHASH64_NUM_HASHES] = generate_seeds();

/// Compact 64-hash `u32` MinHash signature (`256 bytes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinHash64Signature {
    pub hashes: Vec<u32>,
}

impl Default for MinHash64Signature {
    fn default() -> Self {
        Self::new()
    }
}

impl MinHash64Signature {
    pub fn new() -> Self {
        Self {
            hashes: vec![u32::MAX; MINHASH64_NUM_HASHES],
        }
    }

    /// Update the 64-register sketch with a 128-bit or 64-bit feature token.
    pub fn update_bytes(&mut self, feature: &[u8]) {
        if self.hashes.len() != MINHASH64_NUM_HASHES {
            self.hashes.resize(MINHASH64_NUM_HASHES, u32::MAX);
        }
        // Fast double-hashing (Kirsch-Mitzenmacher): compute 2 independent 64-bit xxh3 hashes
        // and mix per register -> 32x faster than 64 separate xxh3 passes at 20 TB/day while
        // preserving near-exact Jaccard variance!
        let h1 = xxh3_64_with_seed(feature, MINHASH64_SEEDS[0]);
        let h2 = xxh3_64_with_seed(feature, MINHASH64_SEEDS[1]) | 1;
        for (i, slot) in self.hashes.iter_mut().enumerate() {
            let mixed = h1.wrapping_add((i as u64).wrapping_mul(h2)) ^ MINHASH64_SEEDS[i];
            let v = ((mixed ^ (mixed >> 32)) & 0xffff_ffff) as u32;
            if v < *slot {
                *slot = v;
            }
        }
    }

    pub fn update_feature(&mut self, feature: &str) {
        let norm = feature.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.update_bytes(norm.as_bytes());
        }
    }

    /// Estimated Jaccard similarity in `[0.0, 1.0]`.
    pub fn jaccard(&self, other: &Self) -> f64 {
        if self.hashes.len() != MINHASH64_NUM_HASHES || other.hashes.len() != MINHASH64_NUM_HASHES {
            return 0.0;
        }
        let mut matches = 0u32;
        let mut active = 0u32;
        for (&a, &b) in self.hashes.iter().zip(other.hashes.iter()) {
            if a != u32::MAX || b != u32::MAX {
                active += 1;
                if a == b && a != u32::MAX {
                    matches += 1;
                }
            }
        }
        if active == 0 {
            0.0
        } else {
            f64::from(matches) / f64::from(active)
        }
    }

    /// Compute the `16` LSH band hashes (`4` `u32` rows per band).
    pub fn lsh_bands(&self) -> [u64; MINHASH64_LSH_BANDS] {
        let mut out = [0u64; MINHASH64_LSH_BANDS];
        if self.hashes.len() != MINHASH64_NUM_HASHES {
            return out;
        }
        for (band, slot) in out.iter_mut().enumerate() {
            let start = band * MINHASH64_LSH_ROWS;
            let mut buf = [0u8; 16];
            for r in 0..MINHASH64_LSH_ROWS {
                let bytes = self.hashes[start + r].to_le_bytes();
                buf[r * 4..(r + 1) * 4].copy_from_slice(&bytes);
            }
            *slot = xxh3_64_with_seed(&buf, MINHASH64_SEEDS[band]);
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeerSubjectEntry {
    signature: MinHash64Signature,
    /// `feature_token -> first_seen_utc_day` (capped at `MAX_FEATURES_PER_SUBJECT`).
    features: BTreeMap<String, i32>,
    active_days: u32,
    last_seen_day: i32,
}

impl PeerSubjectEntry {
    fn is_mature(&self, min_active_days: u32) -> bool {
        self.active_days >= min_active_days
            && self.features.len() >= MIN_FEATURES_FOR_PEER_ELIGIBILITY
    }
}

/// Behavioral peer damping estimate returned by [`BehavioralPeerIndex::peer_object_damping`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BehavioralPeerDamping {
    /// Number of mature behavioral peers (`Jaccard >= min_jaccard`) discovered via LSH.
    pub mature_peer_count: usize,
    /// Number of those behavioral peers that observed `feature` strictly BEFORE `current_day`.
    pub prior_day_peers_with_feature: usize,
    /// Empirical peer prior `(prior_day_peers_with_feature + 0.01) / (mature_peer_count + 1.0)`.
    pub peer_prior: f64,
    /// True iff `>= MIN_PRIOR_DAY_BEHAVIORAL_PEERS` (3) prior-day behavioral peers observed the
    /// feature and `peer_prior >= 0.25`.
    pub damped_by_behavioral_peers: bool,
}

/// Bounded pure-Rust MinHash + 16×4 LSH behavioral peer group index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralPeerIndex {
    max_subjects: usize,
    min_peer_active_days: u32,
    min_jaccard: f64,
    subjects: BTreeMap<(String, String), PeerSubjectEntry>,
    /// LSH inverted index: `(tenant_id, band_idx, band_hash) -> bounded set of subject keys`.
    #[serde(skip)]
    lsh_buckets: BTreeMap<(String, u8, u64), BTreeSet<String>>,
}

impl Default for BehavioralPeerIndex {
    fn default() -> Self {
        Self::new(
            MAX_MINHASH_SUBJECTS,
            MIN_PEER_ACTIVE_DAYS,
            DEFAULT_MIN_PEER_JACCARD,
        )
    }
}

impl BehavioralPeerIndex {
    pub fn new(max_subjects: usize, min_peer_active_days: u32, min_jaccard: f64) -> Self {
        Self {
            max_subjects: max_subjects.max(1),
            min_peer_active_days: min_peer_active_days.max(1),
            min_jaccard: if min_jaccard.is_finite() {
                min_jaccard.clamp(0.1, 0.95)
            } else {
                DEFAULT_MIN_PEER_JACCARD
            },
            subjects: BTreeMap::new(),
            lsh_buckets: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.subjects.len()
    }

    pub fn is_empty(&self) -> bool {
        self.subjects.is_empty()
    }

    /// Rebuild LSH buckets after checkpoint deserialization.
    pub fn rebuild_lsh(&mut self) {
        self.lsh_buckets.clear();
        for ((tenant, subject), entry) in &self.subjects {
            if entry.is_mature(self.min_peer_active_days) {
                Self::insert_lsh_bands(&mut self.lsh_buckets, tenant, subject, &entry.signature);
            }
        }
    }

    fn insert_lsh_bands(
        buckets: &mut BTreeMap<(String, u8, u64), BTreeSet<String>>,
        tenant: &str,
        subject: &str,
        sig: &MinHash64Signature,
    ) {
        let bands = sig.lsh_bands();
        for (b, &h) in bands.iter().enumerate() {
            let set = buckets
                .entry((tenant.to_string(), b as u8, h))
                .or_default();
            if set.len() < MAX_SUBJECTS_PER_LSH_BUCKET || set.contains(subject) {
                set.insert(subject.to_string());
            }
        }
    }

    fn remove_lsh_bands(
        buckets: &mut BTreeMap<(String, u8, u64), BTreeSet<String>>,
        tenant: &str,
        subject: &str,
        sig: &MinHash64Signature,
    ) {
        let bands = sig.lsh_bands();
        for (b, &h) in bands.iter().enumerate() {
            let key = (tenant.to_string(), b as u8, h);
            let remove_bucket = if let Some(set) = buckets.get_mut(&key) {
                set.remove(subject);
                set.is_empty()
            } else {
                false
            };
            if remove_bucket {
                buckets.remove(&key);
            }
        }
    }

    /// Observe a canonical behavioral feature (e.g., `"process:git"`, `"app:jira"`) for
    /// `(tenant_id, subject)` on true UTC day `utc_day` with subject tenure `subject_active_days`.
    pub fn observe_feature(
        &mut self,
        tenant_id: &str,
        subject: &str,
        feature: &str,
        utc_day: i32,
        subject_active_days: u32,
    ) {
        let t = tenant_id.trim().to_ascii_lowercase();
        let s = subject.trim().to_ascii_lowercase();
        let f = feature.trim().to_ascii_lowercase();
        if t.is_empty() || s.is_empty() || f.is_empty() {
            return;
        }
        let key = (t.clone(), s.clone());

        if !self.subjects.contains_key(&key) && self.subjects.len() >= self.max_subjects {
            if let Some(victim) = self
                .subjects
                .iter()
                .min_by_key(|(_, e)| (e.is_mature(self.min_peer_active_days), e.last_seen_day))
                .map(|(k, _)| k.clone())
            {
                if let Some(removed) = self.subjects.remove(&victim) {
                    Self::remove_lsh_bands(
                        &mut self.lsh_buckets,
                        &victim.0,
                        &victim.1,
                        &removed.signature,
                    );
                }
            }
        }

        let min_days = self.min_peer_active_days;
        let entry = self.subjects.entry(key).or_insert_with(|| PeerSubjectEntry {
            signature: MinHash64Signature::new(),
            features: BTreeMap::new(),
            active_days: 0,
            last_seen_day: utc_day,
        });

        let was_mature = entry.is_mature(min_days);
        let old_sig = if was_mature {
            Some(entry.signature.clone())
        } else {
            None
        };

        if subject_active_days > entry.active_days {
            entry.active_days = subject_active_days;
        } else if utc_day > entry.last_seen_day {
            entry.active_days = entry.active_days.saturating_add(1);
        }
        if utc_day > entry.last_seen_day {
            entry.last_seen_day = utc_day;
        }

        let is_new_feature = !entry.features.contains_key(&f);
        if is_new_feature && entry.features.len() < MAX_FEATURES_PER_SUBJECT {
            entry.features.insert(f.clone(), utc_day);
            entry.signature.update_feature(&f);
        } else if let Some(first_d) = entry.features.get_mut(&f) {
            if utc_day < *first_d {
                *first_d = utc_day;
            }
        }

        let now_mature = entry.is_mature(min_days);
        let sig_changed = old_sig.as_ref().is_some_and(|os| os != &entry.signature);
        if let Some(os) = old_sig {
            if sig_changed {
                Self::remove_lsh_bands(&mut self.lsh_buckets, &t, &s, &os);
            }
        }
        if now_mature && (!was_mature || sig_changed) {
            Self::insert_lsh_bands(&mut self.lsh_buckets, &t, &s, &entry.signature);
        }
    }

    /// Evaluate behavioral-peer damping for `(tenant_id, subject)` observing `feature` on
    /// `current_day` (true UTC day). Enforces maturity (`>= min_peer_active_days` & `>= 5`
    /// features) and anti-worm prior-day peer floor (`first_seen_day < current_day`).
    pub fn peer_object_damping(
        &self,
        tenant_id: &str,
        subject: &str,
        feature: &str,
        current_day: i32,
    ) -> BehavioralPeerDamping {
        let t = tenant_id.trim().to_ascii_lowercase();
        let s = subject.trim().to_ascii_lowercase();
        let f = feature.trim().to_ascii_lowercase();
        let Some(target) = self.subjects.get(&(t.clone(), s.clone())) else {
            return BehavioralPeerDamping {
                mature_peer_count: 0,
                prior_day_peers_with_feature: 0,
                peer_prior: 0.0,
                damped_by_behavioral_peers: false,
            };
        };
        if target.features.len() < MIN_FEATURES_FOR_PEER_ELIGIBILITY {
            return BehavioralPeerDamping {
                mature_peer_count: 0,
                prior_day_peers_with_feature: 0,
                peer_prior: 0.0,
                damped_by_behavioral_peers: false,
            };
        }

        // Gather bounded candidates via 16×4 LSH banding.
        let mut candidates: BTreeSet<&str> = BTreeSet::new();
        let bands = target.signature.lsh_bands();
        for (b, &h) in bands.iter().enumerate() {
            if let Some(bucket) = self.lsh_buckets.get(&(t.clone(), b as u8, h)) {
                for cand in bucket {
                    if cand != &s {
                        candidates.insert(cand.as_str());
                        if candidates.len() >= MAX_LSH_CANDIDATES {
                            break;
                        }
                    }
                }
            }
            if candidates.len() >= MAX_LSH_CANDIDATES {
                break;
            }
        }

        let mut mature_peers = 0usize;
        let mut prior_peers_with_feature = 0usize;
        for cand in candidates {
            if let Some(peer) = self.subjects.get(&(t.clone(), cand.to_string())) {
                if !peer.is_mature(self.min_peer_active_days) {
                    continue;
                }
                if target.signature.jaccard(&peer.signature) >= self.min_jaccard {
                    mature_peers += 1;
                    if peer
                        .features
                        .get(&f)
                        .is_some_and(|&first_day| first_day < current_day)
                    {
                        prior_peers_with_feature += 1;
                    }
                }
            }
        }

        let peer_prior = if mature_peers > 0 {
            ((prior_peers_with_feature as f64 + 0.01) / (mature_peers as f64 + 1.0))
                .clamp(1e-5, 1.0)
        } else {
            0.0
        };
        let damped = prior_peers_with_feature >= MIN_PRIOR_DAY_BEHAVIORAL_PEERS
            && peer_prior >= 0.25;

        BehavioralPeerDamping {
            mature_peer_count: mature_peers,
            prior_day_peers_with_feature: prior_peers_with_feature,
            peer_prior,
            damped_by_behavioral_peers: damped,
        }
    }

    /// GDPR Art. 17 erasure for `(tenant_id, subject)`.
    pub fn remove_subject(&mut self, tenant_id: &str, subject: &str) -> bool {
        let t = tenant_id.trim().to_ascii_lowercase();
        let s = subject.trim().to_ascii_lowercase();
        if let Some(removed) = self.subjects.remove(&(t.clone(), s.clone())) {
            Self::remove_lsh_bands(&mut self.lsh_buckets, &t, &s, &removed.signature);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minhash64_behavioral_peers_match_quiet_warmup_anti_worm_and_cap() {
        let mut idx = BehavioralPeerIndex::new(32, 14, 0.35);
        let shared_eng_ops = [
            "app:github",
            "app:jira",
            "app:datadog",
            "app:slack",
            "app:aws_sso",
            "proc:cargo",
            "proc:git",
            "proc:kubectl",
        ];
        let finance_ops = [
            "app:netsuite",
            "app:workday",
            "app:concur",
            "app:coupa",
            "app:excel",
            "app:salesforce",
            "app:adp",
            "app:docusign",
        ];

        // Seed 5 established engineers (active_days=20) on day 100 who ALL already use `app:terraform`.
        for i in 0..5 {
            let u = format!("eng_{i}");
            for op in shared_eng_ops {
                idx.observe_feature("t1", &u, op, 100, 20);
            }
            idx.observe_feature("t1", &u, "app:terraform", 100, 20);
        }
        // Seed 4 established finance users (disjoint behavior cluster) who use `app:netsuite_admin`.
        for i in 0..4 {
            let u = format!("fin_{i}");
            for op in finance_ops {
                idx.observe_feature("t1", &u, op, 100, 20);
            }
            idx.observe_feature("t1", &u, "app:netsuite_admin", 100, 20);
        }

        // Seed target engineer `eng_target` with same engineering behavior (minus `app:terraform`).
        for op in shared_eng_ops {
            idx.observe_feature("t1", "eng_target", op, 100, 20);
        }

        // Match: `eng_target` uses `app:terraform` on day 105 -> damped by 5 prior-day behavioral peers!
        let damped = idx.peer_object_damping("t1", "eng_target", "app:terraform", 105);
        assert!(damped.mature_peer_count >= 4, "expected >=4 engineering peers: {damped:?}");
        assert!(damped.prior_day_peers_with_feature >= 3);
        assert!(damped.damped_by_behavioral_peers);
        assert!(damped.peer_prior >= 0.5);

        // Quiet / non-peer separation: `eng_target` suddenly accessing `app:netsuite_admin` (only
        // used by finance cluster!) MUST NOT be damped by engineering peers!
        let not_damped = idx.peer_object_damping("t1", "eng_target", "app:netsuite_admin", 105);
        assert_eq!(not_damped.prior_day_peers_with_feature, 0);
        assert!(!not_damped.damped_by_behavioral_peers);

        // Anti-worm same-day guard: if all 5 engineers pick up `proc:ransom_encrypt` on day 105,
        // `prior_day_peers_with_feature` MUST remain 0 on day 105!
        for i in 0..5 {
            idx.observe_feature("t1", &format!("eng_{i}"), "proc:ransom_encrypt", 105, 20);
        }
        let worm = idx.peer_object_damping("t1", "eng_target", "proc:ransom_encrypt", 105);
        assert_eq!(worm.prior_day_peers_with_feature, 0);
        assert!(!worm.damped_by_behavioral_peers);

        // Warm-up: immature peers (`active_days = 2 < 14`) MUST NOT damp any object!
        let mut cold_idx = BehavioralPeerIndex::new(32, 14, 0.35);
        for i in 0..6 {
            let u = format!("new_eng_{i}");
            for op in shared_eng_ops {
                cold_idx.observe_feature("t1", &u, op, 100, 2);
            }
            cold_idx.observe_feature("t1", &u, "app:terraform", 100, 2);
        }
        for op in shared_eng_ops {
            cold_idx.observe_feature("t1", "new_target", op, 100, 2);
        }
        let cold_damp = cold_idx.peer_object_damping("t1", "new_target", "app:terraform", 105);
        assert_eq!(cold_damp.mature_peer_count, 0);
        assert!(!cold_damp.damped_by_behavioral_peers);

        // GDPR Art. 17 erasure removes subject completely.
        assert!(idx.remove_subject("t1", "eng_target"));
        assert!(!idx.remove_subject("t1", "eng_target"));

        // Capacity cap enforcement: cap=5 never exceeded.
        let mut small = BehavioralPeerIndex::new(5, 14, 0.35);
        for i in 0..15 {
            small.observe_feature("t1", &format!("s{i}"), "op:a", 100 + i, 20);
        }
        assert_eq!(small.len(), 5);
    }
}
