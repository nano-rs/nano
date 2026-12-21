// SPDX-License-Identifier: AGPL-3.0-or-later

//! Control-plane revision ledger for forged parsers (FABLE wave 1, scenario A).
//!
//! `nanosiem-api` replicas push forged parsers to every ingest node with
//! `POST /internal/parsers/forge/promote` and unload them with
//! `DELETE /internal/parsers/forge/{name}`. The process-local key lock on the API
//! side does not order two API replicas, so a slow push from one replica can land
//! after a newer push (or a delete) from another. This ledger lets ingest refuse
//! those stale writes:
//!
//! - **Revision guard.** Each `(tenant, parser)` remembers the Postgres revision
//!   (`forged_parsers.current_revision`) of the last revisioned promote. A promote
//!   whose revision is LOWER is refused (HTTP 409). An EQUAL revision is accepted:
//!   it is an idempotent re-push, and Postgres may legitimately reuse a revision
//!   number after it reverts an aborted promotion. A lower revision is accepted only
//!   as a compare-and-set (`replaces_revision` equal to the active revision), which
//!   the API uses to compensate a promotion it aborted.
//! - **Tombstones.** A revisioned delete records the revision it was made at. A later
//!   promote with a LOWER revision (a stale reconcile push of the deleted parser) is
//!   refused. A re-created parser gets a higher Postgres revision and is accepted.
//! - **Who may lift a tombstone (FABLE wave 3).** Only two writes put a deleted parser
//!   back on a node: a promote whose revision is at or above the tombstone (a re-create
//!   or a newer promote, which Postgres numbers above the archived delete revision), and
//!   a compare-and-set that ALSO sets `lift_tombstone` with a `replaces_revision` at or
//!   above the tombstone. The API reconciler sets that flag only for a ghost heal, after
//!   checking that Postgres never committed the blocking revision (for example, Postgres
//!   was restored from an older backup). A compensation of an aborted promotion never
//!   sets it: if a delete reached the node in the meantime, the parser stays deleted.
//!   Before wave 3 any `replaces_revision` at or above the tombstone lifted it, so a
//!   compensation from one API replica could reinstall a parser another replica had just
//!   deleted.
//!
//!   N-1 wire compatibility: `lift_tombstone` is an additive, default-false field. An
//!   older ingest node ignores it and keeps the old rule (the API's compensate-nodes-first
//!   ordering still narrows that window). An older API never sends it, so on a newer node
//!   its compare-and-set can no longer lift a tombstone: the parser stays deleted on that
//!   node (fail closed) until an upgraded API reconciler heals it. No persisted format
//!   changes.
//!
//! FABLE wave 2 extends the same guard to `PATCH /internal/parsers/forge/{name}/status`
//! (enable/disable, checked with [`ForgeControlLedger::check_status`]; a toggle records
//! nothing because it neither changes the parser's content nor removes it) and to the
//! ingest-local `POST /internal/parsers/forge/{name}/rollback` (checked and recorded like a
//! promote, since it installs content as the parser's new state).
//!
//! Requests without a revision (an older API release, or a local tool) keep the
//! legacy unconditional behavior. They clear the remembered active revision so the
//! guard never blocks on a value it can no longer vouch for; tombstones stay.
//!
//! The ledger is persisted atomically to `<auto_parsers_dir>/.forge_control.json`
//! when the node persists parsers, so it survives an ingest restart exactly when the
//! parsers do. A record that changes nothing (the periodic reconcile re-push of the same
//! revision, a repeated delete at the same tombstone) neither rewrites nor fsyncs the file
//! and keeps the entry's `updated_at_ms`. It is bounded to [`MAX_LEDGER_ENTRIES`]; when full, the oldest pure
//! tombstones are evicted first.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// File name of the persisted ledger inside `<auto_parsers_dir>/`. Hidden, so the
/// persisted-parser loader (which skips dot entries) never treats it as a parser.
pub const FORGE_CONTROL_LEDGER_FILENAME: &str = ".forge_control.json";

/// Hard bound on ledger entries (active revisions plus tombstones).
pub const MAX_LEDGER_ENTRIES: usize = 8192;

/// Header carrying the Postgres revision of a forged-parser delete.
pub const FORGE_REVISION_HEADER: &str = "x-nano-forge-revision";

/// One `(tenant, parser)` ledger row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LedgerEntry {
    /// Postgres revision of the parser currently active on this node, when the last
    /// write carried one.
    #[serde(default)]
    pub active_revision: Option<u64>,
    /// Highest revision at which this parser was deleted on this node.
    #[serde(default)]
    pub tombstone_revision: Option<u64>,
    #[serde(default)]
    pub updated_at_ms: i64,
}

/// Why a revisioned write was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StaleWrite {
    pub requested_revision: u64,
    pub active_revision: Option<u64>,
    pub tombstone_revision: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedRow {
    tenant_id: String,
    parser_name: String,
    #[serde(flatten)]
    entry: LedgerEntry,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedLedger {
    version: u32,
    entries: Vec<PersistedRow>,
}

/// Public status row (`GET /internal/parsers/forge/status`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeControlStatus {
    pub tenant_id: String,
    pub parser_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tombstone_revision: Option<u64>,
    pub updated_at_ms: i64,
    /// SHA-256 hex digest of the currently tracked `parser.yaml` on this node, populated live
    /// by `GET /internal/parsers/forge/status` so control-plane reconcilers can skip unchanged
    /// parsers without sending YAML over HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yaml_sha256: Option<String>,
    /// Whether this parser is currently disabled on this node, populated live when tracked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// Whether this parser is actively loaded in the live `ParserRegistry` routing table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_in_registry: Option<bool>,
}

type Key = (String, String);

/// Normalized ledger key: tenant as the forge bridge stores it (`default` when empty)
/// and the parser name lowercased (the forge bridge keys tracked parsers the same way).
pub fn ledger_key(tenant_id: &str, parser_name: &str) -> Key {
    (
        crate::ingest::forge_bridge::normalize_tenant_id(tenant_id),
        parser_name.trim().to_ascii_lowercase(),
    )
}

/// See the module docs.
pub struct ForgeControlLedger {
    path: Option<PathBuf>,
    entries: Mutex<BTreeMap<Key, LedgerEntry>>,
    key_locks: Mutex<HashMap<Key, Weak<Mutex<()>>>>,
    /// Number of times the ledger file was rewritten (observability and tests).
    persist_writes: AtomicU64,
}

impl ForgeControlLedger {
    /// An in-memory ledger (the node does not persist parsers either).
    pub fn in_memory() -> Self {
        Self {
            path: None,
            entries: Mutex::new(BTreeMap::new()),
            key_locks: Mutex::new(HashMap::new()),
            persist_writes: AtomicU64::new(0),
        }
    }

    /// Load `<auto_parsers_dir>/.forge_control.json`. A missing file is an empty ledger.
    /// An unreadable or corrupt file is logged and ignored (the guard then falls back to
    /// legacy behavior for those keys); it is moved aside so the next save starts clean.
    pub fn load(auto_parsers_dir: &Path) -> Self {
        let path = auto_parsers_dir.join(FORGE_CONTROL_LEDGER_FILENAME);
        let mut entries = BTreeMap::new();
        match fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<PersistedLedger>(&bytes) {
                Ok(doc) => {
                    for row in doc.entries {
                        let key = ledger_key(&row.tenant_id, &row.parser_name);
                        entries
                            .entry(key)
                            .and_modify(|existing: &mut LedgerEntry| {
                                existing.active_revision =
                                    match (existing.active_revision, row.entry.active_revision) {
                                        (Some(a), Some(b)) => Some(a.max(b)),
                                        (a, b) => a.or(b),
                                    };
                                existing.tombstone_revision = match (
                                    existing.tombstone_revision,
                                    row.entry.tombstone_revision,
                                ) {
                                    (Some(a), Some(b)) => Some(a.max(b)),
                                    (a, b) => a.or(b),
                                };
                                existing.updated_at_ms =
                                    existing.updated_at_ms.max(row.entry.updated_at_ms);
                            })
                            .or_insert(row.entry);
                    }
                }
                Err(err) => {
                    let aside = path.with_extension("json.corrupt");
                    let _ = fs::rename(&path, &aside);
                    tracing::error!(
                        path = %path.display(),
                        moved_to = %aside.display(),
                        error = %err,
                        "forge control ledger is corrupt; starting empty (stale-revision guard falls back to legacy until the next revisioned write)"
                    );
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::error!(
                    path = %path.display(),
                    error = %err,
                    "forge control ledger is unreadable; starting empty"
                );
            }
        }
        Self {
            path: Some(path),
            entries: Mutex::new(entries),
            key_locks: Mutex::new(HashMap::new()),
            persist_writes: AtomicU64::new(0),
        }
    }

    /// Serialize every control write for one `(tenant, parser)` on this node: the guard
    /// check, the hot-swap and the ledger update happen under this lock.
    pub fn lock_key(&self, tenant_id: &str, parser_name: &str) -> Arc<Mutex<()>> {
        let key = ledger_key(tenant_id, parser_name);
        let mut map = self.key_locks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        if map.len() >= 256 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(key, Arc::downgrade(&lock));
        lock
    }

    pub fn get(&self, tenant_id: &str, parser_name: &str) -> Option<LedgerEntry> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ledger_key(tenant_id, parser_name))
            .copied()
    }

    /// Decide whether a promote may proceed. `revision: None` is a legacy write.
    ///
    /// `lift_tombstone` is the explicit opt-in that lets a compare-and-set (`replaces_revision`
    /// at or above the tombstone) reinstall a parser deleted at a revision above `revision`.
    /// Without it a tombstone above `revision` always refuses the write (see the module docs).
    pub fn check_promote(
        &self,
        tenant_id: &str,
        parser_name: &str,
        revision: Option<u64>,
        replaces_revision: Option<u64>,
        lift_tombstone: bool,
    ) -> std::result::Result<(), StaleWrite> {
        let Some(r) = revision else { return Ok(()) };
        let entry = self.get(tenant_id, parser_name).unwrap_or_default();
        let stale = StaleWrite {
            requested_revision: r,
            active_revision: entry.active_revision,
            tombstone_revision: entry.tombstone_revision,
        };
        // Only an explicit tombstone lift whose compare-and-set names a revision at least as new
        // as the tombstone (it knows of a state after the delete) may pass a newer tombstone.
        if entry.tombstone_revision.is_some_and(|t| {
            r < t && !(lift_tombstone && replaces_revision.is_some_and(|x| x >= t))
        }) {
            return Err(stale);
        }
        match entry.active_revision {
            Some(a) if r < a && replaces_revision != Some(a) => Err(stale),
            _ => Ok(()),
        }
    }

    /// Decide whether an enable/disable (`PATCH .../{name}/status`) may proceed. It is stale
    /// when its revision is older than the active revision (the parser was promoted again
    /// after the status was read) or than the delete tombstone (the parser was deleted
    /// after). An equal revision is accepted. `revision: None` is a legacy write.
    pub fn check_status(
        &self,
        tenant_id: &str,
        parser_name: &str,
        revision: Option<u64>,
    ) -> std::result::Result<(), StaleWrite> {
        self.check_promote(tenant_id, parser_name, revision, None, false)
    }

    /// Decide whether a delete may proceed: a revisioned delete older than the active
    /// revision is stale (the parser was re-created after it).
    pub fn check_delete(
        &self,
        tenant_id: &str,
        parser_name: &str,
        revision: Option<u64>,
    ) -> std::result::Result<(), StaleWrite> {
        let Some(d) = revision else { return Ok(()) };
        let entry = self.get(tenant_id, parser_name).unwrap_or_default();
        match entry.active_revision {
            Some(a) if a > d => Err(StaleWrite {
                requested_revision: d,
                active_revision: entry.active_revision,
                tombstone_revision: entry.tombstone_revision,
            }),
            _ => Ok(()),
        }
    }

    /// Record a successful promote and persist.
    pub fn record_promote(
        &self,
        tenant_id: &str,
        parser_name: &str,
        revision: Option<u64>,
    ) -> Result<()> {
        self.mutate(tenant_id, parser_name, |e| {
            e.active_revision = revision;
        })
    }

    /// Record a successful CAS ghost-tombstone-lifted promote and clear the superseded tombstone
    /// (Carbon-11 P1-4).
    pub fn record_promote_lifted(
        &self,
        tenant_id: &str,
        parser_name: &str,
        revision: Option<u64>,
    ) -> Result<()> {
        self.mutate(tenant_id, parser_name, |e| {
            e.active_revision = revision;
            e.tombstone_revision = None;
        })
    }

    /// Record a delete (applied, or a revisioned delete of a parser this node never
    /// had) and persist. The tombstone is the delete revision, or for a legacy delete
    /// the revision that was active.
    pub fn record_delete(
        &self,
        tenant_id: &str,
        parser_name: &str,
        revision: Option<u64>,
    ) -> Result<()> {
        self.mutate(tenant_id, parser_name, |e| {
            let tomb = revision.or(e.active_revision);
            e.tombstone_revision = match (e.tombstone_revision, tomb) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            e.active_revision = None;
        })
    }

    pub fn status(&self, tenant_filter: Option<&str>) -> Vec<ForgeControlStatus> {
        let norm_filter =
            tenant_filter.map(crate::ingest::forge_bridge::normalize_tenant_id);
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|((t, _), _)| norm_filter.as_deref().is_none_or(|f| f == t))
            .map(|((t, n), e)| ForgeControlStatus {
                tenant_id: t.clone(),
                parser_name: n.clone(),
                active_revision: e.active_revision,
                tombstone_revision: e.tombstone_revision,
                updated_at_ms: e.updated_at_ms,
                yaml_sha256: None,
                disabled: None,
                loaded_in_registry: None,
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many times this ledger rewrote its file since it was loaded.
    pub fn persisted_writes(&self) -> u64 {
        self.persist_writes.load(Ordering::Relaxed)
    }

    fn mutate(&self, tenant_id: &str, parser_name: &str, f: impl FnOnce(&mut LedgerEntry)) -> Result<()> {
        let key = ledger_key(tenant_id, parser_name);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let before = entries.get(&key).copied();
        let mut next = before.unwrap_or_default();
        f(&mut next);
        let unchanged = match before {
            Some(b) => {
                b.active_revision == next.active_revision
                    && b.tombstone_revision == next.tombstone_revision
            }
            None => next.active_revision.is_none() && next.tombstone_revision.is_none(),
        };
        if unchanged {
            // Nothing the guard reads changed: skip the rewrite + fsync (and keep the entry's
            // timestamp, so the eviction order reflects the last real change).
            return Ok(());
        }
        if next.active_revision.is_none() && next.tombstone_revision.is_none() {
            entries.remove(&key);
        } else {
            next.updated_at_ms = chrono::Utc::now().timestamp_millis();
            entries.insert(key.clone(), next);
        }
        evict_to_bound_protecting(&mut entries, MAX_LEDGER_ENTRIES, Some(&key));
        match &self.path {
            Some(path) => {
                persist_atomic(path, &entries)?;
                self.persist_writes.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            None => Ok(()),
        }
    }
}

/// Drop the oldest pure tombstones first, then the oldest entries, until within `max`.
#[cfg(test)]
fn evict_to_bound(entries: &mut BTreeMap<Key, LedgerEntry>, max: usize) {
    evict_to_bound_protecting(entries, max, None);
}

/// Carbon-11 P1-2: never self-evict `protected_key` (the entry just mutated by the caller, e.g.
/// a brand-new delete tombstone written when the ledger is at capacity).
fn evict_to_bound_protecting(
    entries: &mut BTreeMap<Key, LedgerEntry>,
    max: usize,
    protected_key: Option<&Key>,
) {
    if entries.len() <= max {
        return;
    }
    let mut order: Vec<(bool, bool, i64, Key)> = entries
        .iter()
        .map(|(k, e)| {
            let is_protected = protected_key.is_some_and(|pk| pk == k);
            (is_protected, e.active_revision.is_some(), e.updated_at_ms, k.clone())
        })
        .collect();
    // Unprotected tombstone-only (false, false) before active (false, true), protected last, oldest first.
    order.sort();
    let excess = entries.len() - max;
    for (_, _, _, k) in order.into_iter().take(excess) {
        entries.remove(&k);
    }
}

fn persist_atomic(path: &Path, entries: &BTreeMap<Key, LedgerEntry>) -> Result<()> {
    let doc = PersistedLedger {
        version: 1,
        entries: entries
            .iter()
            .map(|((t, n), e)| PersistedRow {
                tenant_id: t.clone(),
                parser_name: n.clone(),
                entry: *e,
            })
            .collect(),
    };
    let body = serde_json::to_vec_pretty(&doc).context("serialize forge control ledger")?;
    let dir = path.parent().context("forge control ledger has no parent dir")?;
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_revision_is_refused_equal_and_higher_accepted() {
        let l = ForgeControlLedger::in_memory();
        assert!(l.check_promote("t", "p", Some(3), None, false).is_ok());
        l.record_promote("t", "p", Some(3)).unwrap();
        let err = l.check_promote("t", "P", Some(2), None, false).unwrap_err();
        assert_eq!(err.active_revision, Some(3));
        assert!(l.check_promote("t", "p", Some(3), None, false).is_ok(), "equal is an idempotent re-push");
        assert!(l.check_promote("t", "p", Some(4), None, false).is_ok());
        assert!(l.check_promote("t", "p", None, None, false).is_ok(), "legacy writes are unguarded");
        assert!(l.check_promote("other", "p", Some(1), None, false).is_ok(), "tenants are independent");
    }

    #[test]
    fn compare_and_set_lowers_only_from_the_named_revision() {
        let l = ForgeControlLedger::in_memory();
        l.record_promote("t", "p", Some(5)).unwrap();
        assert!(l.check_promote("t", "p", Some(4), Some(5), false).is_ok());
        assert!(l.check_promote("t", "p", Some(4), Some(6), false).is_err());
    }

    #[test]
    fn tombstone_refuses_older_pushes_and_allows_recreate() {
        let l = ForgeControlLedger::in_memory();
        l.record_promote("t", "p", Some(2)).unwrap();
        l.record_delete("t", "p", Some(3)).unwrap();
        assert!(l.check_promote("t", "p", Some(2), None, false).is_err());
        assert!(l.check_promote("t", "p", Some(2), Some(2), false).is_err(), "CAS below the tombstone");
        assert!(l.check_promote("t", "p", Some(2), Some(3), true).is_ok(), "explicit lift at the tombstone");
        assert!(l.check_promote("t", "p", Some(2), Some(3), false).is_err(), "a CAS alone never lifts a tombstone");
        // Active 7 over tombstone 3: one CAS naming 7 lifts both.
        l.record_promote("t", "q", Some(2)).unwrap();
        l.record_delete("t", "q", Some(3)).unwrap();
        l.record_promote("t", "q", Some(7)).unwrap();
        assert!(l.check_promote("t", "q", Some(1), Some(3), true).is_err(), "active 7 still blocks");
        assert!(l.check_promote("t", "q", Some(1), Some(7), true).is_ok());
        assert!(l.check_promote("t", "p", Some(4), None, false).is_ok());
        // A stale delete (older than a re-created revision) is refused.
        l.record_promote("t", "p", Some(4)).unwrap();
        assert!(l.check_delete("t", "p", Some(3)).is_err());
        assert!(l.check_delete("t", "p", Some(4)).is_ok());
        assert!(l.check_delete("t", "p", None).is_ok());
    }

    /// FABLE wave 3: replica 1 pushed revision 2, its fan-out failed elsewhere, and Postgres
    /// went back to revision 1. Replica 2 then deleted the parser (Postgres archives the delete
    /// at revision 2, since the aborted history row is gone) and the node holds tombstone 2.
    /// Replica 1's compensation (`revision` 1, `replaces_revision` 2) arrives last. Before the
    /// fix the CAS lifted the tombstone and reinstalled the deleted parser.
    #[test]
    fn compensation_after_a_delete_never_lifts_the_tombstone() {
        let l = ForgeControlLedger::in_memory();
        l.record_promote("t", "p", Some(1)).unwrap();
        l.record_promote("t", "p", Some(2)).unwrap();
        assert!(l.check_delete("t", "p", Some(2)).is_ok());
        l.record_delete("t", "p", Some(2)).unwrap();
        let err = l.check_promote("t", "p", Some(1), Some(2), false).unwrap_err();
        assert_eq!(err.tombstone_revision, Some(2));
        // A compensation naming a revision above the tombstone is refused too.
        assert!(l.check_promote("t", "p", Some(1), Some(3), false).is_err());
        // The reconciler's explicit ghost heal still can, and a re-create above it always can.
        assert!(l.check_promote("t", "p", Some(1), Some(2), true).is_ok());
        assert!(l.check_promote("t", "p", Some(1), Some(1), true).is_err(), "lift names a revision below the tombstone");
        assert!(l.check_promote("t", "p", Some(3), None, false).is_ok());
        assert!(l.check_promote("t", "p", Some(2), None, false).is_ok(), "equal to the tombstone is accepted: Postgres reuses an aborted revision number");
    }

    #[test]
    fn legacy_delete_tombstones_the_active_revision() {
        let l = ForgeControlLedger::in_memory();
        l.record_promote("t", "p", Some(7)).unwrap();
        l.record_delete("t", "p", None).unwrap();
        assert_eq!(l.get("t", "p").unwrap().tombstone_revision, Some(7));
        assert!(l.check_promote("t", "p", Some(6), None, false).is_err());
    }

    #[test]
    fn ledger_survives_reload_and_corruption_is_moved_aside() {
        let dir = tempfile::tempdir().unwrap();
        {
            let l = ForgeControlLedger::load(dir.path());
            l.record_promote("t", "p", Some(9)).unwrap();
            l.record_delete("t", "gone", Some(4)).unwrap();
        }
        let l = ForgeControlLedger::load(dir.path());
        assert_eq!(l.get("t", "p").unwrap().active_revision, Some(9));
        assert_eq!(l.get("t", "gone").unwrap().tombstone_revision, Some(4));
        assert!(!dir.path().join(".forge_control.json.tmp").exists());

        fs::write(dir.path().join(FORGE_CONTROL_LEDGER_FILENAME), b"{not json").unwrap();
        let l = ForgeControlLedger::load(dir.path());
        assert!(l.is_empty());
        assert!(dir.path().join(".forge_control.json.corrupt").exists());
    }

    /// FABLE wave 3 (P2 #4): a record that changes nothing (the periodic reconcile re-push of
    /// the same revision, a repeated delete) must not rewrite and fsync the ledger file; a real
    /// change still persists and survives a reload.
    #[test]
    fn unchanged_records_do_not_rewrite_the_ledger_file() {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(FORGE_CONTROL_LEDGER_FILENAME);
        let l = ForgeControlLedger::load(dir.path());
        l.record_promote("t", "p", Some(3)).unwrap();
        l.record_delete("t", "gone", Some(4)).unwrap();
        assert_eq!(l.persisted_writes(), 2);
        let bytes = fs::read(&file).unwrap();
        #[cfg(unix)]
        let ino = fs::metadata(&file).unwrap().ino();
        let stamp = l.get("t", "p").unwrap().updated_at_ms;

        for _ in 0..5 {
            l.record_promote("t", "P", Some(3)).unwrap();
            l.record_delete("t", "gone", Some(4)).unwrap();
            l.record_delete("t", "gone", Some(2)).unwrap(); // an older tombstone keeps the max
            l.record_promote("t", "never", None).unwrap(); // legacy promote of an unknown key
        }
        assert_eq!(l.persisted_writes(), 2, "no-op records rewrote the ledger");
        assert_eq!(fs::read(&file).unwrap(), bytes);
        #[cfg(unix)]
        assert_eq!(fs::metadata(&file).unwrap().ino(), ino, "the file was replaced");
        assert_eq!(l.get("t", "p").unwrap().updated_at_ms, stamp);
        assert!(l.get("t", "never").is_none());

        // Real changes persist and survive a reload.
        l.record_promote("t", "p", Some(5)).unwrap();
        l.record_promote("t", "gone", Some(6)).unwrap();
        l.record_promote("t", "legacy", Some(1)).unwrap();
        l.record_promote("t", "legacy", None).unwrap(); // clears the remembered revision
        assert_eq!(l.persisted_writes(), 6);
        let reloaded = ForgeControlLedger::load(dir.path());
        assert_eq!(reloaded.get("t", "p").unwrap().active_revision, Some(5));
        let gone = reloaded.get("t", "gone").unwrap();
        assert_eq!((gone.active_revision, gone.tombstone_revision), (Some(6), Some(4)));
        assert!(reloaded.get("t", "legacy").is_none());
    }

    #[test]
    fn eviction_drops_oldest_tombstones_before_active_entries() {
        let mut m = BTreeMap::new();
        m.insert(("t".into(), "a".into()), LedgerEntry { active_revision: Some(1), tombstone_revision: None, updated_at_ms: 1 });
        m.insert(("t".into(), "b".into()), LedgerEntry { active_revision: None, tombstone_revision: Some(1), updated_at_ms: 5 });
        m.insert(("t".into(), "c".into()), LedgerEntry { active_revision: None, tombstone_revision: Some(1), updated_at_ms: 2 });
        evict_to_bound(&mut m, 2);
        assert!(m.contains_key(&("t".to_string(), "a".to_string())));
        assert!(m.contains_key(&("t".to_string(), "b".to_string())));
        assert!(!m.contains_key(&("t".to_string(), "c".to_string())));
    }

    #[test]
    fn rc3_ws3_ledger_normalizes_mixed_case_tenants_and_merges_legacy_entries_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let l = ForgeControlLedger::load(dir.path());
        l.record_promote("Acme", "vpn_ocsf", Some(5)).unwrap();
        assert!(
            l.check_promote("acme", "vpn_ocsf", Some(4), None, false)
                .is_err(),
            "stale lowercase promote must be rejected against mixed-case Acme ledger entry"
        );
        assert_eq!(l.status(Some("ACME")).len(), 1);
        assert_eq!(l.status(Some("acme"))[0].tenant_id, "acme");

        // Simulate a pre-upgrade ledger file containing both `"Acme"` (tombstone 7) and `"acme"` (active 3).
        let legacy_doc = serde_json::json!({
            "version": 1,
            "entries": [
                {
                    "tenant_id": "Acme",
                    "parser_name": "vpn_ocsf",
                    "active_revision": null,
                    "tombstone_revision": 7,
                    "updated_at_ms": 200
                },
                {
                    "tenant_id": "acme",
                    "parser_name": "vpn_ocsf",
                    "active_revision": 3,
                    "tombstone_revision": null,
                    "updated_at_ms": 100
                }
            ]
        });
        fs::write(
            dir.path().join(FORGE_CONTROL_LEDGER_FILENAME),
            serde_json::to_vec(&legacy_doc).unwrap(),
        )
        .unwrap();
        let reloaded = ForgeControlLedger::load(dir.path());
        let merged = reloaded.get("acme", "vpn_ocsf").unwrap();
        assert_eq!(merged.tombstone_revision, Some(7));
        assert_eq!(merged.active_revision, Some(3));
        assert!(
            reloaded
                .check_promote("acme", "vpn_ocsf", Some(5), None, false)
                .is_err(),
            "merged tombstone must still guard older promotes"
        );
    }
}
