// SPDX-License-Identifier: AGPL-3.0-or-later

//! Promoted Pure-Rust MinHash Behavioral Peer Groups for `nano-spool` (`NAN-6148`, `v2.7.4`).
//!
//! Computes compact 64-hash `u32` MinHash signatures (`256 B/subject`) with `16 × 4` LSH
//! banding inside `BehaviorLedgerReducer` so peer-group damping uses **real behavioral peers**
//! at ingest/scoring time (supplementing static hostname/prefix cohorts).
//!
//! # Bounds & Safety Invariants (20 TB/day Safe)
//! - Signature size: `64 × u32 = 256 bytes` per subject.
//! - Hard entity cap: `MAX_SPOOL_MINHASH_SUBJECTS = 8_192` (LRU eviction of non-mature / oldest).
//! - Hard per-subject feature cap: `MAX_SPOOL_FEATURES_PER_SUBJECT = 64` `(feature_hash, first_seen_day)`.
//! - Hard LSH bucket cap: `MAX_SUBJECTS_PER_LSH_BUCKET = 64`; candidate verification cap `= 64` -> `O(1)` scoring.
//! - Warm-up: peer eligibility requires `active_days >= 14` AND `>= 5` distinct features.
//! - Anti-worm guard: requires `>= 3` distinct behavioral peers to have observed the feature on a
//!   strictly prior UTC day (`first_seen_day < current_day`).
//! - GDPR Art. 17: `erase_subjects` removes every matching `(tenant_hash, subject_hash)` entry AND
//!   all of its LSH bucket references.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use xxhash_rust::xxh3::xxh3_64_with_seed;

use super::behavior_temporal::{bounded_serde, FairClockEvictor};

pub const MINHASH64_NUM_HASHES: usize = 64;
pub const MINHASH64_LSH_BANDS: usize = 16;
pub const MINHASH64_LSH_ROWS: usize = 4;
pub const MAX_SPOOL_MINHASH_SUBJECTS: usize = 8_192;
pub const MAX_SPOOL_FEATURES_PER_SUBJECT: usize = 64;
pub const MAX_SUBJECTS_PER_LSH_BUCKET: usize = 64;
pub const MAX_LSH_CANDIDATES: usize = 64;
pub const MIN_SPOOL_PEER_ACTIVE_DAYS: u32 = 14;
pub const MIN_SPOOL_FEATURES_FOR_PEER: usize = 5;
pub const DEFAULT_MIN_PEER_JACCARD: f64 = 0.35;
pub const MIN_PRIOR_DAY_BEHAVIORAL_PEERS: usize = 3;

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

/// Mix `(relation_u8, object_hash)` into a deterministic 128-bit feature token.
#[inline]
pub fn behavioral_feature_token(relation_u8: u8, object_hash: u128) -> u128 {
    let mut buf = [0u8; 17];
    buf[0] = relation_u8;
    buf[1..17].copy_from_slice(&object_hash.to_le_bytes());
    let lo = xxh3_64_with_seed(&buf, MINHASH64_SEEDS[2]);
    let hi = xxh3_64_with_seed(&buf, MINHASH64_SEEDS[3]);
    (u128::from(hi) << 64) | u128::from(lo)
}

/// Compact 64-hash `u32` MinHash signature (`256 bytes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoolMinHash64 {
    pub hashes: Vec<u32>,
}

impl Default for SpoolMinHash64 {
    fn default() -> Self {
        Self::new()
    }
}

impl SpoolMinHash64 {
    pub fn new() -> Self {
        Self {
            hashes: vec![u32::MAX; MINHASH64_NUM_HASHES],
        }
    }

    /// Update the 64-register sketch using Kirsch-Mitzenmacher double-hashing (`2` xxh3 ops).
    pub fn update_token(&mut self, token: u128) {
        if self.hashes.len() != MINHASH64_NUM_HASHES {
            self.hashes.resize(MINHASH64_NUM_HASHES, u32::MAX);
        }
        let bytes = token.to_le_bytes();
        let h1 = xxh3_64_with_seed(&bytes, MINHASH64_SEEDS[0]);
        let h2 = xxh3_64_with_seed(&bytes, MINHASH64_SEEDS[1]) | 1;
        for (i, slot) in self.hashes.iter_mut().enumerate() {
            let mixed = h1.wrapping_add((i as u64).wrapping_mul(h2)) ^ MINHASH64_SEEDS[i];
            let v = ((mixed ^ (mixed >> 32)) & 0xffff_ffff) as u32;
            if v < *slot {
                *slot = v;
            }
        }
    }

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

    pub fn lsh_bands(&self) -> [u64; MINHASH64_LSH_BANDS] {
        let mut out = [0u64; MINHASH64_LSH_BANDS];
        if self.hashes.len() != MINHASH64_NUM_HASHES {
            return out;
        }
        for (band, slot) in out.iter_mut().enumerate() {
            let start = band * MINHASH64_LSH_ROWS;
            let mut buf = [0u8; 16];
            for r in 0..MINHASH64_LSH_ROWS {
                let b = self.hashes[start + r].to_le_bytes();
                buf[r * 4..(r + 1) * 4].copy_from_slice(&b);
            }
            *slot = xxh3_64_with_seed(&buf, MINHASH64_SEEDS[band]);
        }
        out
    }
}

/// Compact checkpoint representation persisted in `BehaviorCheckpointExtJson`.
/// Omits the redundant 64-element signature array on disk because `SpoolMinHash64`
/// is deterministically reconstructed from `features` on restore (> 75% smaller!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoolMinHashCheckpointEntry {
    /// Bounded `(feature_token, first_seen_day)` list (max `64`, enforced during deserialization).
    #[serde(deserialize_with = "bounded_serde::deserialize_bounded_vec::<_, _, MAX_SPOOL_FEATURES_PER_SUBJECT>")]
    pub features: Vec<(u128, i32)>,
    pub active_days: u32,
    pub last_seen_day: i32,
}

/// In-memory subject state inside [`SpoolBehavioralPeerIndex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolMinHashSubjectState {
    pub signature: SpoolMinHash64,
    /// Bounded `(feature_token, first_seen_day)` list (max `64`).
    pub features: Vec<(u128, i32)>,
    pub active_days: u32,
    pub last_seen_day: i32,
}

impl SpoolMinHashSubjectState {
    fn is_mature(&self, min_days: u32) -> bool {
        self.active_days >= min_days && self.features.len() >= MIN_SPOOL_FEATURES_FOR_PEER
    }

    fn first_seen_day_of(&self, token: u128) -> Option<i32> {
        self.features
            .iter()
            .find(|&&(tok, _)| tok == token)
            .map(|&(_, d)| d)
    }

    fn record_feature(&mut self, token: u128, utc_day: i32) -> bool {
        if let Some((_, d)) = self.features.iter_mut().find(|(tok, _)| *tok == token) {
            if utc_day < *d {
                *d = utc_day;
            }
            return false;
        }
        if self.features.len() >= MAX_SPOOL_FEATURES_PER_SUBJECT {
            return false;
        }
        self.features.push((token, utc_day));
        self.signature.update_token(token);
        true
    }
}

/// Result of behavioral-peer damping lookup during edge scoring in `BehaviorLedgerReducer`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpoolBehavioralPeerDamping {
    pub mature_peer_count: usize,
    pub prior_day_peers_with_object: usize,
    pub peer_prior: f64,
    pub damped_by_behavioral_peers: bool,
}

/// Bounded MinHash + 16×4 LSH behavioral peer group index inside `BehaviorLedgerReducer`.
/// Keyed by `(tenant_hash, subject_hash, source_name_hash)` for zero-allocation hot-path scoring.
#[derive(Debug, Clone)]
pub struct SpoolBehavioralPeerIndex {
    max_subjects: usize,
    min_peer_active_days: u32,
    min_jaccard: f64,
    subjects: BTreeMap<(u64, u128, u64), SpoolMinHashSubjectState>,
    /// LSH inverted index: `(tenant_hash, source_name_hash, band_idx, band_hash) -> subject_hashes`.
    lsh_buckets: BTreeMap<(u64, u64, u8, u64), BTreeSet<u128>>,
    evictor: FairClockEvictor<(u64, u128, u64)>,
}

impl Default for SpoolBehavioralPeerIndex {
    fn default() -> Self {
        Self::new(
            MAX_SPOOL_MINHASH_SUBJECTS,
            MIN_SPOOL_PEER_ACTIVE_DAYS,
            DEFAULT_MIN_PEER_JACCARD,
        )
    }
}

impl SpoolBehavioralPeerIndex {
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
            evictor: FairClockEvictor::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.subjects.len()
    }

    pub fn is_empty(&self) -> bool {
        self.subjects.is_empty()
    }

    pub fn estimated_ram_bytes(&self) -> usize {
        self.subjects.len() * (256 + 64 * 20 + 64) + self.lsh_buckets.len() * 128
    }

    fn insert_lsh(
        buckets: &mut BTreeMap<(u64, u64, u8, u64), BTreeSet<u128>>,
        t_hash: u64,
        s_hash: u128,
        sh: u64,
        sig: &SpoolMinHash64,
    ) {
        let bands = sig.lsh_bands();
        for (b, &h) in bands.iter().enumerate() {
            let set = buckets.entry((t_hash, sh, b as u8, h)).or_default();
            if set.len() < MAX_SUBJECTS_PER_LSH_BUCKET || set.contains(&s_hash) {
                set.insert(s_hash);
            }
        }
    }

    fn remove_lsh(
        buckets: &mut BTreeMap<(u64, u64, u8, u64), BTreeSet<u128>>,
        t_hash: u64,
        s_hash: u128,
        sh: u64,
        sig: &SpoolMinHash64,
    ) {
        let bands = sig.lsh_bands();
        for (b, &h) in bands.iter().enumerate() {
            let key = (t_hash, sh, b as u8, h);
            let empty = if let Some(set) = buckets.get_mut(&key) {
                set.remove(&s_hash);
                set.is_empty()
            } else {
                false
            };
            if empty {
                buckets.remove(&key);
            }
        }
    }

    /// Learn `(relation_u8, object_hash)` into `(tenant_hash, subject_hash, source_name_hash)`'s
    /// MinHash64 sketch and update LSH buckets once the subject reaches warm-up maturity.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_edge(
        &mut self,
        t_hash: u64,
        s_hash: u128,
        sh: u64,
        relation_u8: u8,
        o_hash: u128,
        utc_day: i32,
        subject_active_days: u32,
    ) {
        let key = (t_hash, s_hash, sh);
        let min_days = self.min_peer_active_days;
        if !self.subjects.contains_key(&key) {
            while self.subjects.len() >= self.max_subjects {
                let Some((victim, removed)) =
                    self.evictor
                        .evict_one(&mut self.subjects, t_hash, self.max_subjects, |st| {
                            st.is_mature(min_days)
                        })
                else {
                    break;
                };
                Self::remove_lsh(
                    &mut self.lsh_buckets,
                    victim.0,
                    victim.1,
                    victim.2,
                    &removed.signature,
                );
            }
            self.subjects.insert(
                key,
                SpoolMinHashSubjectState {
                    signature: SpoolMinHash64::new(),
                    features: Vec::new(),
                    active_days: 0,
                    last_seen_day: utc_day,
                },
            );
            self.evictor.on_insert(t_hash, key);
        }

        let entry = self.subjects.get_mut(&key).unwrap();

        let was_mature = entry.is_mature(min_days);
        let token = behavioral_feature_token(relation_u8, o_hash);
        let can_add_feature = entry.features.len() < MAX_SPOOL_FEATURES_PER_SUBJECT
            && !entry.features.iter().any(|&(t, _)| t == token);
        // NAN-6267: Only clone `SpoolMinHash64` (`Vec<u32>`) when this feature can actually
        // mutate a mature subject's signature (eliminates 100% of clones on repeat/full subjects!).
        let old_sig = if was_mature && can_add_feature {
            Some(entry.signature.clone())
        } else {
            None
        };

        if subject_active_days > entry.active_days {
            entry.active_days = subject_active_days;
        }
        if utc_day > entry.last_seen_day {
            entry.last_seen_day = utc_day;
        }

        let _added = entry.record_feature(token, utc_day);

        let now_mature = entry.is_mature(min_days);
        let sig_changed = old_sig.as_ref().is_some_and(|os| os != &entry.signature);
        if let Some(os) = old_sig {
            if sig_changed {
                Self::remove_lsh(&mut self.lsh_buckets, t_hash, s_hash, sh, &os);
            }
        }
        if now_mature && (!was_mature || sig_changed) {
            Self::insert_lsh(&mut self.lsh_buckets, t_hash, s_hash, sh, &entry.signature);
        }
    }

    /// Score behavioral-peer damping for `(t_hash, s_hash, sh)` accessing `(relation_u8, o_hash)`
    /// on UTC `current_day`. Strict anti-worm prior-day floor (`first_seen_day < current_day`).
    pub fn damping_for_object(
        &self,
        t_hash: u64,
        s_hash: u128,
        sh: u64,
        relation_u8: u8,
        o_hash: u128,
        current_day: i32,
    ) -> SpoolBehavioralPeerDamping {
        // NAN-6267: O(1) short-circuit when no mature subjects exist in the LSH index yet
        // (avoids 16 xxh3 hashes + 16 BTreeMap lookups on every edge during Days 0–13!).
        if self.lsh_buckets.is_empty() {
            return SpoolBehavioralPeerDamping {
                mature_peer_count: 0,
                prior_day_peers_with_object: 0,
                peer_prior: 0.0,
                damped_by_behavioral_peers: false,
            };
        }
        let Some(target) = self.subjects.get(&(t_hash, s_hash, sh)) else {
            return SpoolBehavioralPeerDamping {
                mature_peer_count: 0,
                prior_day_peers_with_object: 0,
                peer_prior: 0.0,
                damped_by_behavioral_peers: false,
            };
        };
        if target.features.len() < MIN_SPOOL_FEATURES_FOR_PEER {
            return SpoolBehavioralPeerDamping {
                mature_peer_count: 0,
                prior_day_peers_with_object: 0,
                peer_prior: 0.0,
                damped_by_behavioral_peers: false,
            };
        }

        // NAN-6267: Bounded flat Vec (<= 64 elements) replaces BTreeSet node-per-element heap churn.
        let mut candidates: Vec<u128> = Vec::with_capacity(MAX_LSH_CANDIDATES);
        let bands = target.signature.lsh_bands();
        for (b, &h) in bands.iter().enumerate() {
            if let Some(bucket) = self.lsh_buckets.get(&(t_hash, sh, b as u8, h)) {
                for &cand in bucket {
                    if cand != s_hash && !candidates.contains(&cand) {
                        candidates.push(cand);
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

        let token = behavioral_feature_token(relation_u8, o_hash);
        let mut mature_peers = 0usize;
        let mut prior_peers_with_obj = 0usize;
        for cand in candidates {
            if let Some(peer) = self.subjects.get(&(t_hash, cand, sh)) {
                if !peer.is_mature(self.min_peer_active_days) {
                    continue;
                }
                if target.signature.jaccard(&peer.signature) >= self.min_jaccard {
                    mature_peers += 1;
                    if peer
                        .first_seen_day_of(token)
                        .is_some_and(|first_d| first_d < current_day)
                    {
                        prior_peers_with_obj += 1;
                    }
                }
            }
        }

        let peer_prior = if mature_peers > 0 {
            ((prior_peers_with_obj as f64 + 0.01) / (mature_peers as f64 + 1.0)).clamp(1e-5, 1.0)
        } else {
            0.0
        };
        let damped = prior_peers_with_obj >= MIN_PRIOR_DAY_BEHAVIORAL_PEERS && peer_prior >= 0.25;

        SpoolBehavioralPeerDamping {
            mature_peer_count: mature_peers,
            prior_day_peers_with_object: prior_peers_with_obj,
            peer_prior,
            damped_by_behavioral_peers: damped,
        }
    }

    /// GDPR Art. 17 scrub: removes all subjects in `erased_sub_hashes` and cleans LSH buckets.
    pub fn erase_subjects(&mut self, erased_sub_hashes: &HashSet<(u64, u128)>) -> usize {
        if erased_sub_hashes.is_empty() || self.subjects.is_empty() {
            return 0;
        }
        let victims: Vec<(u64, u128, u64)> = self
            .subjects
            .keys()
            .copied()
            .filter(|&(th, sh_e, _)| erased_sub_hashes.contains(&(th, sh_e)))
            .collect();
        let mut removed = 0usize;
        for k in victims {
            if let Some(st) = self.subjects.remove(&k) {
                Self::remove_lsh(&mut self.lsh_buckets, k.0, k.1, k.2, &st.signature);
                removed += 1;
            }
        }
        if removed > 0 {
            self.evictor
                .retain(|&(th, sh_e, _)| !erased_sub_hashes.contains(&(th, sh_e)));
        }
        removed
    }

    /// GDPR Art. 17 tenant-scoped source erasure (`P0-3`): remove all peer sketches for any
    /// erased `(tenant_hash, source_name_hash)` pair even under ordinary subjects.
    pub fn erase_sources(&mut self, erased_sources: &HashSet<(u64, u64)>) -> usize {
        if erased_sources.is_empty() || self.subjects.is_empty() {
            return 0;
        }
        let victims: Vec<(u64, u128, u64)> = self
            .subjects
            .keys()
            .copied()
            .filter(|&(th, _, snh)| erased_sources.contains(&(th, snh)))
            .collect();
        let mut removed = 0usize;
        for k in victims {
            if let Some(st) = self.subjects.remove(&k) {
                Self::remove_lsh(&mut self.lsh_buckets, k.0, k.1, k.2, &st.signature);
                removed += 1;
            }
        }
        if removed > 0 {
            self.evictor
                .retain(|&(th, _, snh)| !erased_sources.contains(&(th, snh)));
        }
        removed
    }

    pub fn collect_source_hashes(&self, out: &mut HashSet<u64>) {
        for &(_, _, snh) in self.subjects.keys() {
            out.insert(snh);
        }
    }

    /// Reconcile legacy ASCII-lowercased source hashes onto canonical Unicode-lowercased
    /// source hashes (`P1-3`) while maintaining LSH bucket & evictor consistency.
    pub fn remap_source_hashes(&mut self, remap: &HashMap<u64, u64>) {
        if remap.is_empty() || self.subjects.is_empty() {
            return;
        }
        let legacy_keys: Vec<(u64, u128, u64)> = self
            .subjects
            .keys()
            .copied()
            .filter(|(_, _, snh)| remap.contains_key(snh))
            .collect();
        if legacy_keys.is_empty() {
            return;
        }
        for old_k in legacy_keys {
            if let Some(st) = self.subjects.remove(&old_k) {
                Self::remove_lsh(&mut self.lsh_buckets, old_k.0, old_k.1, old_k.2, &st.signature);
                let new_snh = remap[&old_k.2];
                let new_k = (old_k.0, old_k.1, new_snh);
                let replace = self
                    .subjects
                    .get(&new_k)
                    .is_none_or(|cur| st.last_seen_day > cur.last_seen_day);
                if replace {
                    if let Some(prev) = self.subjects.insert(new_k, st) {
                        Self::remove_lsh(
                            &mut self.lsh_buckets,
                            new_k.0,
                            new_k.1,
                            new_k.2,
                            &prev.signature,
                        );
                    } else {
                        self.evictor.on_insert(new_k.0, new_k);
                    }
                    if let Some(inserted) = self.subjects.get(&new_k) {
                        Self::insert_lsh(
                            &mut self.lsh_buckets,
                            new_k.0,
                            new_k.1,
                            new_k.2,
                            &inserted.signature,
                        );
                    }
                }
            }
        }
        let live = &self.subjects;
        self.evictor.retain(|k| live.contains_key(k));
    }

    pub fn has_checkpoint_entries(&self) -> bool {
        self.subjects
            .values()
            .any(|st| st.active_days >= 2 && st.features.len() >= 2)
    }

    /// Zero-clone borrowed serializer for checkpoint streaming (`P1-6`).
    pub fn serialize_checkpoint_seq<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        #[derive(Serialize)]
        struct EntryRef<'a> {
            features: &'a [(u128, i32)],
            active_days: u32,
            last_seen_day: i32,
        }
        let mut seq = serializer.serialize_seq(None)?;
        for (k, st) in self
            .subjects
            .iter()
            .filter(|(_, st)| st.active_days >= 2 && st.features.len() >= 2)
        {
            let entry = EntryRef {
                features: &st.features,
                active_days: st.active_days,
                last_seen_day: st.last_seen_day,
            };
            seq.serialize_element(&(k, entry))?;
        }
        seq.end()
    }

    /// Snapshot entries for `BehaviorCheckpointExtJson` (only persisting multi-day or
    /// peer-eligible subjects, without redundant 64-hash arrays on disk).
    pub fn to_checkpoint_vec(&self) -> Vec<((u64, u128, u64), SpoolMinHashCheckpointEntry)> {
        self.subjects
            .iter()
            .filter(|(_, st)| st.active_days >= 2 && st.features.len() >= 2)
            .map(|(k, st)| {
                (
                    *k,
                    SpoolMinHashCheckpointEntry {
                        features: st.features.clone(),
                        active_days: st.active_days,
                        last_seen_day: st.last_seen_day,
                    },
                )
            })
            .collect()
    }

    /// Restore from `BehaviorCheckpointExtJson`, deterministically rebuilding MinHash64
    /// signatures and LSH buckets cleanly while validating restored invariants.
    pub fn restore_from_checkpoint(
        &mut self,
        items: Vec<((u64, u128, u64), SpoolMinHashCheckpointEntry)>,
    ) {
        self.subjects.clear();
        self.lsh_buckets.clear();
        self.evictor.clear();
        for (k, ck) in items {
            if self.subjects.len() >= self.max_subjects {
                break;
            }
            if ck.active_days > 365_000 || ck.features.len() > MAX_SPOOL_FEATURES_PER_SUBJECT {
                continue;
            }
            let mut sig = SpoolMinHash64::new();
            let mut features: Vec<(u128, i32)> = Vec::with_capacity(ck.features.len());
            for (tok, d) in ck.features {
                if !features.iter().any(|&(existing, _)| existing == tok) {
                    sig.update_token(tok);
                    features.push((tok, d));
                }
            }
            let st = SpoolMinHashSubjectState {
                signature: sig,
                features,
                active_days: ck.active_days,
                last_seen_day: ck.last_seen_day,
            };
            if st.is_mature(self.min_peer_active_days) {
                Self::insert_lsh(&mut self.lsh_buckets, k.0, k.1, k.2, &st.signature);
            }
            if self.subjects.insert(k, st).is_none() {
                self.evictor.on_insert(k.0, k);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spool_minhash64_peers_match_quiet_warmup_anti_worm_gdpr_and_cap() {
        let mut idx = SpoolBehavioralPeerIndex::new(32, 14, 0.35);
        let t = 1u64;
        let src = 99u64;
        let rel = 13u8; // AuthUserApp

        // 5 established engineers sharing 8 apps + `app_terraform = 9001` on day 100.
        for peer_id in 1u128..=5 {
            for app in 100u128..108 {
                idx.observe_edge(t, peer_id, src, rel, app, 100, 20);
            }
            idx.observe_edge(t, peer_id, src, rel, 9001, 100, 20);
        }
        // 4 finance users sharing disjoint apps 200..208 + `app_netsuite = 9002`.
        for peer_id in 51u128..=54 {
            for app in 200u128..208 {
                idx.observe_edge(t, peer_id, src, rel, app, 100, 20);
            }
            idx.observe_edge(t, peer_id, src, rel, 9002, 100, 20);
        }

        // Target engineer #99 shares 100..108.
        let target = 99u128;
        for app in 100u128..108 {
            idx.observe_edge(t, target, src, rel, app, 100, 20);
        }

        // Match: `app_terraform` is damped by prior-day engineering behavioral peers.
        let hit = idx.damping_for_object(t, target, src, rel, 9001, 105);
        assert!(hit.mature_peer_count >= 4, "got {hit:?}");
        assert!(hit.prior_day_peers_with_object >= 3);
        assert!(hit.damped_by_behavioral_peers);

        // Quiet / non-peer: `app_netsuite` (finance-only) is NOT damped!
        let miss = idx.damping_for_object(t, target, src, rel, 9002, 105);
        assert_eq!(miss.prior_day_peers_with_object, 0);
        assert!(!miss.damped_by_behavioral_peers);

        // Anti-worm same-day guard: same-day propagation on day 105 MUST NOT damp!
        for peer_id in 1u128..=5 {
            idx.observe_edge(t, peer_id, src, rel, 7777, 105, 20);
        }
        let worm = idx.damping_for_object(t, target, src, rel, 7777, 105);
        assert_eq!(worm.prior_day_peers_with_object, 0);
        assert!(!worm.damped_by_behavioral_peers);

        // Checkpoint roundtrip preserves behavioral peer damping identically!
        let snap = idx.to_checkpoint_vec();
        let mut restored = SpoolBehavioralPeerIndex::new(32, 14, 0.35);
        restored.restore_from_checkpoint(snap);
        let hit2 = restored.damping_for_object(t, target, src, rel, 9001, 105);
        assert!(hit2.damped_by_behavioral_peers);

        // GDPR Art. 17 erasure removes target cleanly.
        let mut erase_set = HashSet::new();
        erase_set.insert((t, target));
        assert_eq!(restored.erase_subjects(&erase_set), 1);
        assert_eq!(restored.damping_for_object(t, target, src, rel, 9001, 105).mature_peer_count, 0);

        // Warm-up: immature subjects (`active_days = 2`) never damp.
        let mut cold = SpoolBehavioralPeerIndex::new(32, 14, 0.35);
        for peer_id in 1u128..=5 {
            for app in 100u128..108 {
                cold.observe_edge(t, peer_id, src, rel, app, 100, 2);
            }
            cold.observe_edge(t, peer_id, src, rel, 9001, 100, 2);
        }
        for app in 100u128..108 {
            cold.observe_edge(t, target, src, rel, app, 100, 2);
        }
        assert!(!cold.damping_for_object(t, target, src, rel, 9001, 105).damped_by_behavioral_peers);

        // Cap enforcement: cap=4 never exceeded.
        let mut capped = SpoolBehavioralPeerIndex::new(4, 14, 0.35);
        for id in 1u128..=12 {
            capped.observe_edge(t, id, src, rel, 100, 100 + id as i32, 20);
        }
        assert_eq!(capped.len(), 4);
    }
}
