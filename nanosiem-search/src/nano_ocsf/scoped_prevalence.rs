// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a source-restricted caller may learn from prevalence.
//!
//! The prevalence snapshot stores one record per artifact, added up over EVERY log source: host
//! count, event count, first and last seen. Handing that record to a caller who cannot read all
//! of those sources tells them about activity they are not allowed to see ("this hash ran on 40
//! hosts, first seen in March"), even when one of the sources is theirs.
//!
//! There is one rule, and every prevalence endpoint goes through [`ScopedPrevalence`] to apply it:
//!
//! 1. Every source that contributed to the record is allowed: the record is already "computed
//!    from allowed sources", so it is returned as it is.
//! 2. No contributing source is allowed: the artifact does not exist for this caller.
//! 3. Some are allowed, or the snapshot does not say which sources contributed: the record is
//!    computed again from the events this caller can read. When that scan hits its row limit the
//!    answer is a lower bound ([`ScopedLookup::Found`] with `complete: false`) or
//!    [`ScopedLookup::Unknown`]. The all-source record is never used as a stand-in.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use nano_spool::storage::live_store::{
    LiveStoreSnapshot, PrevalenceIndexedEntry, PrevalenceSnapshotIndex,
};
use nano_spool::storage::writer::{prevalence_observer_hash, PREVALENCE_OBSERVER_COLUMNS};
use nano_spool::types::{
    CmpOp, FilterExpr, PrevalenceEntityKind, PrevalenceRecord, PrevalenceSnapshot, RbacScope,
};
use nanosiem_core::auth::ScopeSet;
use serde_json::{Map, Value};

use super::adapter::prevalence_snapshot_direct_read_allowed;
use super::backend::NanoOcsfBackend;
use super::prevalence_cutover::columns_for_kind;
use super::prevalence_extract::{extract_row_prevalence_artifacts, OCSF_PROCESS_COLUMNS};
use crate::error::SearchError;

pub(crate) type ArtifactKey = (PrevalenceEntityKind, String);

/// Up to this many artifacts are looked up with a filter on their values, so the row limit is
/// spent on matching events only. Larger requests share one unfiltered scan.
const MAX_TARGETED_ARTIFACTS: usize = 64;
const DAY_MS: i64 = 86_400_000;

/// How much of an artifact's record comes from sources the caller can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceCoverage {
    All,
    /// Some sources are allowed, or the snapshot carries no attribution for this artifact.
    Partial,
    None,
}

pub(crate) fn source_coverage(entry: &PrevalenceIndexedEntry, rbac: &RbacScope) -> SourceCoverage {
    if entry.source_type_ids.is_empty() {
        SourceCoverage::Partial
    } else if entry.fully_allowed_by_rbac(rbac) {
        SourceCoverage::All
    } else if entry.allows_rbac(rbac) {
        SourceCoverage::Partial
    } else {
        SourceCoverage::None
    }
}

/// Prevalence computed from the events one caller can read.
#[derive(Debug, Default)]
pub(crate) struct ScopedPrevalenceScan {
    pub(crate) records: HashMap<ArtifactKey, PrevalenceRecord>,
    /// The scan did not see every readable event: counts are lower bounds, and an artifact that
    /// is missing is unknown rather than unseen.
    pub(crate) truncated: bool,
}

impl ScopedPrevalenceScan {
    /// Fold projected rows (see [`scan_columns`]) into per-artifact records, with the same
    /// observer ("host") rule the ingest-time prevalence builder uses.
    pub(crate) fn from_rows(rows: &[BTreeMap<String, Value>], truncated: bool) -> Self {
        struct Acc {
            hosts: HashSet<u64>,
            first_ms: i64,
            last_ms: i64,
            events: u64,
        }
        let mut accs: HashMap<ArtifactKey, Acc> = HashMap::new();
        let mut seen: BTreeSet<ArtifactKey> = BTreeSet::new();
        for row in rows {
            // The builder never counts nano's own findings (2004) or deviations (2099).
            if matches!(row.get("class_uid").and_then(json_i64), Some(2004 | 2099)) {
                continue;
            }
            let Some(ts) = row.get("event_time_ms").and_then(json_i64) else {
                continue;
            };
            seen.clear();
            extract_row_prevalence_artifacts(row, &mut seen);
            if seen.is_empty() {
                continue;
            }
            let root = observer_root(row);
            for key in std::mem::take(&mut seen) {
                let host = prevalence_observer_hash(key.0, &root, &key.1);
                let acc = accs.entry(key).or_insert_with(|| Acc {
                    hosts: HashSet::new(),
                    first_ms: ts,
                    last_ms: ts,
                    events: 0,
                });
                acc.hosts.extend(host);
                acc.first_ms = acc.first_ms.min(ts);
                acc.last_ms = acc.last_ms.max(ts);
                acc.events = acc.events.saturating_add(1);
            }
        }
        Self {
            records: accs
                .into_iter()
                .map(|(key, acc)| {
                    let record = PrevalenceRecord {
                        host_count: u32::try_from(acc.hosts.len()).unwrap_or(u32::MAX),
                        is_exact: !truncated,
                        first_seen_ms: acc.first_ms,
                        last_seen_ms: acc.last_ms,
                        event_count: acc.events,
                    };
                    (key, record)
                })
                .collect(),
            truncated,
        }
    }
}

fn json_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Rebuild the nested event object the observer rule reads from a flat projected row.
fn observer_root(row: &BTreeMap<String, Value>) -> Map<String, Value> {
    let mut root = Map::new();
    for &path in PREVALENCE_OBSERVER_COLUMNS {
        let Some(v) = row.get(path).filter(|v| !v.is_null()) else {
            continue;
        };
        let mut cur = &mut root;
        let mut parts = path.split('.').peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                cur.insert(part.to_string(), v.clone());
                break;
            }
            let next = cur
                .entry(part.to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            match next {
                Value::Object(m) => cur = m,
                _ => break,
            }
        }
    }
    root
}

/// Columns [`ScopedPrevalenceScan::from_rows`] needs, on top of the artifact columns.
pub(crate) fn scan_columns(artifact_columns: Vec<String>) -> Vec<String> {
    let mut cols: BTreeSet<String> = artifact_columns.into_iter().collect();
    cols.insert("event_time_ms".to_string());
    cols.extend(PREVALENCE_OBSERVER_COLUMNS.iter().map(|c| (*c).to_string()));
    cols.into_iter().collect()
}

/// A filter that keeps every event that can mention one of `wanted` (it may keep more: exact
/// matching happens in [`ScopedPrevalenceScan::from_rows`] after normalization).
pub(crate) fn wanted_filter(wanted: &BTreeSet<ArtifactKey>) -> FilterExpr {
    let mut terms = Vec::new();
    for (kind, value) in wanted {
        let mut needles = vec![value.as_str()];
        let cols = match (kind, value.split_once("->")) {
            (PrevalenceEntityKind::ParentChildProcess, Some((_, child))) => {
                needles = vec![child];
                OCSF_PROCESS_COLUMNS
            }
            (
                PrevalenceEntityKind::DestIp
                | PrevalenceEntityKind::SrcIp
                | PrevalenceEntityKind::WebSrcIp,
                _,
            ) => {
                // Events keep the address as it was sent, and IPv6 has many spellings
                // (`2001:0db8:0:0::1`): keep every IPv6 event. An IPv4 address can also arrive
                // mapped into IPv6 (`::ffff:102:304`).
                if value.contains(':') {
                    needles = vec![":"];
                } else {
                    needles.push("ffff:");
                }
                columns_for_kind(*kind)
            }
            _ => columns_for_kind(*kind),
        };
        for col in cols {
            terms.extend(needles.iter().map(|needle| FilterExpr::Compare {
                field: (*col).to_string(),
                op: CmpOp::ContainsIgnoreCase,
                value: (*needle).to_string(),
            }));
        }
    }
    FilterExpr::Or(terms)
}

/// Answer to "what may this caller know about this artifact".
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScopedLookup {
    Found {
        record: PrevalenceRecord,
        /// `false`: the counts are lower bounds, so the artifact must not be called rare.
        complete: bool,
    },
    NotSeen,
    /// The readable events could not all be scanned, so "not seen" cannot be claimed.
    Unknown,
}

/// Prevalence reads for one request, limited to what `scope` allows.
pub(crate) struct ScopedPrevalence<'a> {
    backend: &'a NanoOcsfBackend,
    snap: &'a LiveStoreSnapshot,
    prev: &'a PrevalenceSnapshot,
    index: Option<Arc<PrevalenceSnapshotIndex>>,
    rbac: &'a RbacScope,
    index_rbac: Option<RbacScope>,
    scope: &'a ScopeSet,
    tenant_id: &'a str,
    now_ms: i64,
    scan: ScopedPrevalenceScan,
}

impl<'a> ScopedPrevalence<'a> {
    pub(crate) fn new(
        backend: &'a NanoOcsfBackend,
        snap: &'a LiveStoreSnapshot,
        prev: &'a PrevalenceSnapshot,
        rbac: &'a RbacScope,
        scope: &'a ScopeSet,
        tenant_id: &'a str,
        now_ms: i64,
    ) -> Self {
        let restricted = !prevalence_snapshot_direct_read_allowed(scope);
        Self {
            backend,
            snap,
            prev,
            index: backend.effective_prevalence_index(snap),
            rbac,
            index_rbac: restricted.then(|| backend.prevalence_rbac_for_scope(scope, snap)),
            scope,
            tenant_id,
            now_ms,
            scan: ScopedPrevalenceScan::default(),
        }
    }

    pub(crate) fn index(&self) -> Option<&Arc<PrevalenceSnapshotIndex>> {
        self.index.as_ref()
    }

    /// `true` when any answer so far may be missing events the caller can read.
    pub(crate) fn truncated(&self) -> bool {
        self.scan.truncated
    }

    /// Coverage of one index entry for this caller (`All` for an unrestricted caller).
    pub(crate) fn coverage(&self, entry: &PrevalenceIndexedEntry) -> SourceCoverage {
        match self.index_rbac {
            Some(ref rbac) => source_coverage(entry, rbac),
            None => SourceCoverage::All,
        }
    }

    fn needs_scan(&self, kind: PrevalenceEntityKind, value: &str) -> bool {
        if self.index_rbac.is_none() || value.is_empty() {
            return false;
        }
        match self.index.as_ref().and_then(|i| i.lookup(self.tenant_id, kind, value)) {
            Some(entry) => self.coverage(entry) == SourceCoverage::Partial,
            // Not in memory. The disk tier carries no source attribution, so its record cannot
            // be used, and whether it HAS a record must not show either: always compute.
            None => {
                self.prev.active_disk_index().is_some()
                    || self.index.as_ref().is_none_or(|i| !i.has_source_attribution)
            }
        }
    }

    /// Compute the records [`Self::lookup`] will need. Call once, with every artifact.
    pub(crate) fn prepare(
        &mut self,
        artifacts: impl IntoIterator<Item = ArtifactKey>,
    ) -> Result<(), SearchError> {
        let wanted: BTreeSet<ArtifactKey> = artifacts
            .into_iter()
            .filter(|(kind, value)| self.needs_scan(*kind, value))
            .collect();
        if wanted.is_empty() {
            return Ok(());
        }
        let window_days = i64::from(self.prev.window_days.max(1));
        let start_ms = self.now_ms.saturating_sub(window_days.saturating_mul(DAY_MS));
        self.scan = self.backend.scan_scoped_prevalence(
            self.snap,
            self.rbac,
            self.scope,
            (wanted.len() <= MAX_TARGETED_ARTIFACTS).then_some(&wanted),
            start_ms,
            self.now_ms,
        )?;
        self.scan.records.retain(|key, _| wanted.contains(key));
        Ok(())
    }

    /// [`Self::prepare`] for every `selected` artifact of the index that is only partly visible.
    ///
    /// Walks the whole index, so it does nothing for a caller who may read every source: such a
    /// caller can use each index entry as it is.
    pub(crate) fn prepare_listing(
        &mut self,
        selected: impl Fn(&PrevalenceIndexedEntry) -> bool,
    ) -> Result<(), SearchError> {
        if self.index_rbac.is_none() {
            return Ok(());
        }
        let Some(index) = self.index.clone() else {
            return Ok(());
        };
        let partial: Vec<ArtifactKey> = index
            .entries
            .iter()
            .filter(|e| selected(e) && self.coverage(e) == SourceCoverage::Partial)
            .map(|e| (e.kind, e.value.to_string()))
            .collect();
        self.prepare(partial)
    }

    /// Records computed by [`Self::prepare`], for listings. Empty when the scan was cut short:
    /// a lower bound must not decide whether an artifact is listed as rare or new.
    pub(crate) fn computed_for_listing(&self) -> Vec<(PrevalenceEntityKind, String, PrevalenceRecord)> {
        if self.scan.truncated {
            return Vec::new();
        }
        self.scan
            .records
            .iter()
            .map(|((kind, value), rec)| (*kind, value.clone(), rec.clone()))
            .collect()
    }

    /// `value` must already be normalized for `kind`.
    pub(crate) fn lookup(
        &self,
        kind: PrevalenceEntityKind,
        value: &str,
        cutoff_ms: i64,
    ) -> ScopedLookup {
        if value.is_empty() {
            return ScopedLookup::NotSeen;
        }
        let complete = |record: PrevalenceRecord| {
            if record.last_seen_ms >= cutoff_ms {
                ScopedLookup::Found { record, complete: true }
            } else {
                ScopedLookup::NotSeen
            }
        };
        if self.index_rbac.is_none() {
            return self
                .prev
                .lookup_record_for_tenant(self.tenant_id, kind, value)
                .map_or(ScopedLookup::NotSeen, complete);
        }
        if !self.needs_scan(kind, value) {
            return self
                .index
                .as_ref()
                .and_then(|i| i.lookup(self.tenant_id, kind, value))
                .filter(|entry| self.coverage(entry) == SourceCoverage::All)
                .map_or(ScopedLookup::NotSeen, |entry| complete(entry.record.clone()));
        }
        match self.scan.records.get(&(kind, value.to_string())) {
            Some(record) if !self.scan.truncated => complete(record.clone()),
            Some(record) if record.last_seen_ms >= cutoff_ms => ScopedLookup::Found {
                record: record.clone(),
                complete: false,
            },
            None if !self.scan.truncated => ScopedLookup::NotSeen,
            _ => ScopedLookup::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(v: Value) -> BTreeMap<String, Value> {
        v.as_object().unwrap().clone().into_iter().collect()
    }

    #[test]
    fn rows_fold_into_distinct_hosts_events_and_times() {
        let rows = vec![
            row(json!({"event_time_ms": 20, "class_uid": 4003, "device.hostname": "A", "query.hostname": "x.example.com"})),
            row(json!({"event_time_ms": 10, "class_uid": 4003, "device.hostname": "a", "query.hostname": "x.example.com"})),
            row(json!({"event_time_ms": 30, "class_uid": 4003, "device.hostname": "b", "query.hostname": "x.example.com"})),
            // nano's own findings never count.
            row(json!({"event_time_ms": 40, "class_uid": 2004, "device.hostname": "c", "query.hostname": "x.example.com"})),
        ];
        let scan = ScopedPrevalenceScan::from_rows(&rows, false);
        let rec = &scan.records[&(PrevalenceEntityKind::Domain, "x.example.com".to_string())];
        assert_eq!(
            (rec.host_count, rec.event_count, rec.first_seen_ms, rec.last_seen_ms, rec.is_exact),
            (2, 3, 10, 30, true)
        );
        assert!(!ScopedPrevalenceScan::from_rows(&rows, true).records.is_empty());
    }

    #[test]
    fn coverage_needs_every_source_to_be_allowed() {
        let entry = |ids: Vec<u32>| PrevalenceIndexedEntry {
            tenant_id: Arc::from("default"),
            kind: PrevalenceEntityKind::Domain,
            value: Arc::from("x.example.com"),
            record: PrevalenceRecord {
                host_count: 9,
                is_exact: true,
                first_seen_ms: 1,
                last_seen_ms: 2,
                event_count: 90,
            },
            source_type_ids: ids,
        };
        let mut rbac = RbacScope::unrestricted();
        rbac.denied_source_type_ids = vec![7].into_iter().collect();
        assert_eq!(source_coverage(&entry(vec![1, 2]), &rbac), SourceCoverage::All);
        assert_eq!(source_coverage(&entry(vec![1, 7]), &rbac), SourceCoverage::Partial);
        assert_eq!(source_coverage(&entry(vec![7]), &rbac), SourceCoverage::None);
        assert_eq!(source_coverage(&entry(vec![]), &rbac), SourceCoverage::Partial);
        // An id that does not fit the segment id type cannot be checked: not "all".
        assert_eq!(source_coverage(&entry(vec![1, 70_000]), &rbac), SourceCoverage::Partial);
    }
}
