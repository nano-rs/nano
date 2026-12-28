// SPDX-License-Identifier: AGPL-3.0-or-later

//! Lookup index over the open episodes held by `EpisodeCorrelator` (NAN-6181).
//!
//! The correlator's rules are defined over episode *positions*: the first matching episode wins,
//! and capacity eviction takes the first least-recently-touched one. The index finds the same
//! positions without walking every episode. Each episode gets a stable slot, so moving one in the
//! list touches only its own entry rather than every key that points at it.
//!
//! Keys are stored as 64-bit hashes to keep the index small. A hash only nominates candidates:
//! the correlator checks each candidate against the real episode, so a collision cannot cause a
//! wrong match. The hasher is randomly seeded, so event data cannot be crafted to collide.

use std::collections::hash_map::{Entry, RandomState};
use std::collections::{BTreeSet, HashMap};
use std::hash::BuildHasher;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::episodes::{AnchorKey, CorrelatedEpisode, DimScope};

/// Stable handle for one open episode while it stays open.
type Slot = u32;

/// Eviction order: least recently touched, then oldest `last_seen`, then lowest position.
type Recency = (i64, DateTime<Utc>);

/// Slots sharing one key. Nearly always one, so that case avoids a heap allocation.
#[derive(Debug, Clone)]
enum Slots {
    One(Slot),
    Many(Vec<Slot>),
}

impl Slots {
    fn as_slice(&self) -> &[Slot] {
        match self {
            Self::One(slot) => std::slice::from_ref(slot),
            Self::Many(slots) => slots,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Postings(HashMap<u64, Slots>);

impl Postings {
    fn add(&mut self, key: u64, slot: Slot) {
        match self.0.entry(key) {
            Entry::Vacant(e) => {
                e.insert(Slots::One(slot));
            }
            Entry::Occupied(mut e) => match e.get_mut() {
                Slots::One(first) if *first == slot => {}
                Slots::One(first) => {
                    let first = *first;
                    e.insert(Slots::Many(vec![first, slot]));
                }
                Slots::Many(slots) if slots.contains(&slot) => {}
                Slots::Many(slots) => slots.push(slot),
            },
        }
    }

    fn remove(&mut self, key: u64, slot: Slot) {
        let Entry::Occupied(mut e) = self.0.entry(key) else {
            return;
        };
        let now_empty = match e.get_mut() {
            Slots::One(only) => *only == slot,
            Slots::Many(slots) => {
                slots.retain(|s| *s != slot);
                slots.is_empty()
            }
        };
        if now_empty {
            e.remove();
        }
    }

    fn get(&self, key: u64) -> &[Slot] {
        self.0.get(&key).map(Slots::as_slice).unwrap_or(&[])
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct EpisodeIndex {
    hasher: RandomState,
    by_id: Postings,
    by_deviation_uid: Postings,
    by_subject: Postings,
    by_link: Postings,
    by_fingerprint: Postings,
    by_recency: BTreeSet<(Recency, usize)>,
    /// Position -> slot, parallel to the correlator's episode list.
    slot_at: Vec<Slot>,
    /// Slot -> (position, recency as filed in `by_recency`).
    entries: Vec<(usize, Recency)>,
    free: Vec<Slot>,
}

fn recency(ep: &CorrelatedEpisode) -> Recency {
    (ep.effective_last_touched_ms(), ep.last_seen)
}

impl EpisodeIndex {
    fn uid_key(&self, tenant: &str, uid: &str) -> u64 {
        self.hasher.hash_one((tenant, uid))
    }

    fn subject_key(&self, tenant: &str, subject: &str) -> u64 {
        self.hasher.hash_one((tenant, subject.to_ascii_lowercase()))
    }

    fn link_key(&self, tenant: &str, link: &AnchorKey) -> u64 {
        self.hasher.hash_one((tenant, &link.kind, &link.value))
    }

    fn fingerprint_key(&self, tenant: &str, fingerprint: &str) -> u64 {
        self.hasher.hash_one((tenant, fingerprint))
    }

    /// First position (lowest index) among `slots` whose episode satisfies `matches`.
    fn first<'a>(
        &self,
        slots: impl IntoIterator<Item = &'a Slot>,
        episodes: &[CorrelatedEpisode],
        matches: impl Fn(&CorrelatedEpisode) -> bool,
    ) -> Option<usize> {
        slots
            .into_iter()
            .map(|slot| self.entries[*slot as usize].0)
            .filter(|&pos| matches(&episodes[pos]))
            .min()
    }

    pub(crate) fn find_id(&self, episodes: &[CorrelatedEpisode], id: Uuid) -> Option<usize> {
        self.first(self.by_id.get(self.hasher.hash_one(id)), episodes, |ep| ep.id == id)
    }

    /// Episode that already absorbed `uid`.
    pub(crate) fn find_deviation(
        &self,
        episodes: &[CorrelatedEpisode],
        tenant: &str,
        uid: &str,
    ) -> Option<usize> {
        self.first(self.by_deviation_uid.get(self.uid_key(tenant, uid)), episodes, |ep| {
            ep.tenant_id == tenant && ep.seen_deviation_uids.contains(uid)
        })
    }

    /// Episode about `subject` (ASCII case-insensitive) that also satisfies `in_window`.
    pub(crate) fn find_subject(
        &self,
        episodes: &[CorrelatedEpisode],
        tenant: &str,
        subject: &str,
        in_window: impl Fn(&CorrelatedEpisode) -> bool,
    ) -> Option<usize> {
        self.first(self.by_subject.get(self.subject_key(tenant, subject)), episodes, |ep| {
            ep.tenant_id == tenant
                && ep.primary_subject.eq_ignore_ascii_case(subject)
                && in_window(ep)
        })
    }

    /// Episode opened with any of `links` among its original anchors, also satisfying `in_window`.
    pub(crate) fn find_link<'a>(
        &self,
        episodes: &[CorrelatedEpisode],
        tenant: &str,
        links: impl IntoIterator<Item = &'a AnchorKey>,
        in_window: impl Fn(&CorrelatedEpisode) -> bool,
    ) -> Option<usize> {
        links
            .into_iter()
            .filter_map(|link| {
                self.first(self.by_link.get(self.link_key(tenant, link)), episodes, |ep| {
                    ep.tenant_id == tenant && ep.anchor_keys.contains(link) && in_window(ep)
                })
            })
            .min()
    }

    pub(crate) fn find_fingerprint(
        &self,
        episodes: &[CorrelatedEpisode],
        tenant: &str,
        fingerprint: &str,
    ) -> Option<usize> {
        let key = self.fingerprint_key(tenant, fingerprint);
        self.first(self.by_fingerprint.get(key), episodes, |ep| {
            ep.tenant_id == tenant && ep.fingerprint == fingerprint
        })
    }

    /// Position of the episode to evict when the correlator is full.
    pub(crate) fn least_recent(&self) -> Option<usize> {
        self.by_recency.first().map(|(_, pos)| *pos)
    }

    /// Index an episode just pushed at the end of the list.
    pub(crate) fn push(&mut self, ep: &CorrelatedEpisode) {
        let pos = self.slot_at.len();
        let filed = recency(ep);
        let slot = match self.free.pop() {
            Some(slot) => {
                self.entries[slot as usize] = (pos, filed);
                slot
            }
            None => {
                self.entries.push((pos, filed));
                (self.entries.len() - 1) as Slot
            }
        };
        self.slot_at.push(slot);
        self.by_recency.insert((filed, pos));
        self.add_keys(ep, slot);
    }

    /// Mirror `swap_remove(pos)`: drop `ep` and move the last episode into its place.
    pub(crate) fn swap_remove(&mut self, pos: usize, ep: &CorrelatedEpisode) {
        let slot = self.slot_at.swap_remove(pos);
        self.remove_keys(ep, slot);
        self.by_recency.remove(&(self.entries[slot as usize].1, pos));
        self.free.push(slot);
        if let Some(&moved) = self.slot_at.get(pos) {
            let (old_pos, filed) = self.entries[moved as usize];
            self.by_recency.remove(&(filed, old_pos));
            self.by_recency.insert((filed, pos));
            self.entries[moved as usize].0 = pos;
        }
    }

    /// Swap every key of `old` for those of `new`, which now sits at `pos`.
    pub(crate) fn replace(&mut self, pos: usize, old: &CorrelatedEpisode, new: &CorrelatedEpisode) {
        let slot = self.slot_at[pos];
        self.remove_keys(old, slot);
        self.add_keys(new, slot);
        self.refresh_recency(pos, new);
    }

    /// Record that the episode at `pos` absorbed `uid`.
    pub(crate) fn absorbed(&mut self, pos: usize, ep: &CorrelatedEpisode, uid: &str) {
        let key = self.uid_key(&ep.tenant_id, uid);
        self.by_deviation_uid.add(key, self.slot_at[pos]);
        self.refresh_recency(pos, ep);
    }

    /// Record that the episode at `pos` no longer holds `uid`.
    pub(crate) fn forgot(&mut self, pos: usize, tenant: &str, uid: &str) {
        let key = self.uid_key(tenant, uid);
        self.by_deviation_uid.remove(key, self.slot_at[pos]);
    }

    /// Rebuild after the list was compacted in place.
    pub(crate) fn rebuild(&mut self, episodes: &[CorrelatedEpisode]) {
        *self = Self {
            hasher: self.hasher.clone(),
            ..Self::default()
        };
        for ep in episodes {
            self.push(ep);
        }
    }

    fn refresh_recency(&mut self, pos: usize, ep: &CorrelatedEpisode) {
        let entry = &mut self.entries[self.slot_at[pos] as usize];
        let filed = recency(ep);
        if entry.1 != filed {
            self.by_recency.remove(&(entry.1, pos));
            self.by_recency.insert((filed, pos));
            entry.1 = filed;
        }
    }

    fn add_keys(&mut self, ep: &CorrelatedEpisode, slot: Slot) {
        self.for_each_key(ep, |postings, key| postings.add(key, slot));
    }

    fn remove_keys(&mut self, ep: &CorrelatedEpisode, slot: Slot) {
        self.for_each_key(ep, |postings, key| postings.remove(key, slot));
    }

    fn for_each_key(&mut self, ep: &CorrelatedEpisode, mut f: impl FnMut(&mut Postings, u64)) {
        let tenant = ep.tenant_id.as_str();
        f(&mut self.by_id, self.hasher.hash_one(ep.id));
        let key = self.subject_key(tenant, &ep.primary_subject);
        f(&mut self.by_subject, key);
        let key = self.fingerprint_key(tenant, &ep.fingerprint);
        f(&mut self.by_fingerprint, key);
        for link in ep.anchor_keys.iter().filter(|k| k.scope == DimScope::LinkKey) {
            let key = self.link_key(tenant, link);
            f(&mut self.by_link, key);
        }
        for uid in &ep.seen_deviation_uids {
            let key = self.uid_key(tenant, uid);
            f(&mut self.by_deviation_uid, key);
        }
    }
}
