// SPDX-License-Identifier: AGPL-3.0-or-later

//! Incremental Bucketed Tuning Metrics Rollup (`v2.5.0-rc.8`).
//!
//! Replaces the legacy 7-day full-scan `dataset="signals"` (`limit: 50_000`) +
//! in-memory `HashSet<String>` aggregation in `start_nano_tuning_scheduler` with
//! a crash-safe, mathematically exact, `O(active rules)` rollup state machine:
//!
//! - **Incremental 5-minute aligned buckets** cover the 7-day rolling horizon
//!   (<= 2,016 sparse buckets per active rule, with interned `source_type` IDs
//!   so each non-empty bucket is ~48 bytes).
//! - **Idempotent delta replacement**: each steady-state 5-minute tick scans
//!   only `[bucket_floor(watermark - overlap), now]` via pushed-down
//!   `nano/spool` columnar aggregation, replacing buckets `>= scan_start_ms`
//!   without double-counting or missing boundary events.
//! - **Millisecond-exact rolling windows**: if a `1h`, `24h`, or `7d` cutoff
//!   strictly straddles a non-empty 5-minute bucket, `straddle_queries()` emits
//!   a tiny `< 5 min` exact sub-window query so `alert_count_1h`,
//!   `alert_count_24h`, `alert_count_7d`, `avg_severity`, and
//!   `SourceProvenance` are exact to the millisecond.
//! - **Exact distinct entity counts** (`unique_users`, `unique_hosts`,
//!   `unique_ips`) are computed by pushed-down spillable DuckDB `dc(...)`
//!   (zero Rust `HashSet<String>` materialization) and refreshed only for dirty
//!   rules (rate-bounded for pathological multi-million-finding noisy rules).
//! - **Crash-safe restart / watermark recovery**: compact versioned checkpoints
//!   are persisted via temp-file + `fsync` + atomic `rename`; missing, corrupt,
//!   stale (`>= 7d`), or clock-skewed checkpoints transparently fall back to a
//!   single pushed-down 7-day full bootstrap.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::path::Path;

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use nanosiem_core::auth::{is_unresolved_provenance, normalize_source_manifest, SourceProvenance};

/// Default bucket granularity (5 minutes = 300,000 ms).
pub const DEFAULT_BUCKET_MS: i64 = 5 * 60 * 1_000;
/// Default overlap behind the last watermark (90 minutes = 5,400,000 ms) so
/// real-time and scheduled findings delayed behind their original `event_time_ms`
/// are still captured into `alert_count_1h` (and `24h` / `7d`) on the next tick
/// without scanning the full 7-day window.
pub const DEFAULT_OVERLAP_MS: i64 = 90 * 60 * 1_000;
/// Rolling 1-hour window in milliseconds.
pub const WINDOW_1H_MS: i64 = 3_600 * 1_000;
/// Rolling 24-hour window in milliseconds.
pub const WINDOW_24H_MS: i64 = 24 * 3_600 * 1_000;
/// Rolling 7-day window in milliseconds.
pub const WINDOW_7D_MS: i64 = 7 * 24 * 3_600 * 1_000;
/// Default periodic full-7d reconciliation cadence (6 hours) to absorb 72-hour
/// late-arrival backcheck findings without scanning 7 days on every 5-min tick.
pub const DEFAULT_FULL_RECONCILE_INTERVAL_MS: i64 = 6 * 3_600 * 1_000;
/// Default minimum interval between pushed-down 7-day `dc(...)` distinct-entity
/// refreshes for normal-volume dirty rules (15 minutes), preventing every 5-min
/// tick from rescanning 7 days when many rules are active.
pub const DEFAULT_ENTITY_REFRESH_INTERVAL_MS: i64 = 15 * 60 * 1_000;
/// Default 7-day finding threshold above which a noisy rule's pushed-down 7-day
/// `dc(...)` distinct-entity refresh uses the longer high-volume cooldown.
pub const DEFAULT_HIGH_VOLUME_FINDING_THRESHOLD: u64 = 100_000;
/// Default minimum interval between pushed-down 7-day `dc(...)` refreshes for
/// high-volume rules (`> high_volume_finding_threshold` findings in 7d).
pub const DEFAULT_HIGH_VOLUME_ENTITY_REFRESH_INTERVAL_MS: i64 = 30 * 60 * 1_000;
/// Magic header bytes for the compact compressed binary checkpoint format.
pub const ROLLUP_CHECKPOINT_MAGIC: &[u8; 4] = b"NTRC";
/// Current serialized checkpoint format version (v2 = delta-encoded binary + gzip).
pub const ROLLUP_CHECKPOINT_VERSION: u32 = 2;
/// Hard ceiling on decompressed checkpoint bytes (protects against corrupt gzip bombs).
const MAX_CHECKPOINT_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
/// Defensive bounds on binary checkpoint table sizes.
const MAX_CHECKPOINT_SOURCE_TABLE: usize = u16::MAX as usize;
const MAX_CHECKPOINT_RULES: usize = 1_000_000;
const MAX_CHECKPOINT_BUCKETS_PER_RULE: usize = 10_000;

/// Configuration for [`TuningRollupState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuningRollupConfig {
    /// Aligned bucket width in milliseconds (must be > 0, default 5 minutes).
    pub bucket_ms: i64,
    /// Overlap scanned behind `watermark_ms` on incremental ticks (default 90 minutes).
    pub overlap_ms: i64,
    /// Interval between periodic full-7d pushed-down reconciliations (default 6 hours).
    /// Set to `0` to disable periodic full reconciliation (only bootstrap/clock-skew/stale triggers it).
    pub full_reconcile_interval_ms: i64,
    /// Minimum interval between distinct-entity refreshes for normal-volume dirty rules (default 15 minutes).
    pub entity_refresh_interval_ms: i64,
    /// 7-day finding threshold above which a rule's distinct-entity refresh uses the high-volume cooldown.
    pub high_volume_finding_threshold: u64,
    /// Minimum interval between distinct-entity refreshes for high-volume rules (default 30 minutes).
    pub high_volume_entity_refresh_interval_ms: i64,
}

impl Default for TuningRollupConfig {
    fn default() -> Self {
        Self {
            bucket_ms: DEFAULT_BUCKET_MS,
            overlap_ms: DEFAULT_OVERLAP_MS,
            full_reconcile_interval_ms: DEFAULT_FULL_RECONCILE_INTERVAL_MS,
            entity_refresh_interval_ms: DEFAULT_ENTITY_REFRESH_INTERVAL_MS,
            high_volume_finding_threshold: DEFAULT_HIGH_VOLUME_FINDING_THRESHOLD,
            high_volume_entity_refresh_interval_ms: DEFAULT_HIGH_VOLUME_ENTITY_REFRESH_INTERVAL_MS,
        }
    }
}

/// Floor a Unix-millisecond timestamp down to the start of its aligned `bucket_ms` slot.
#[inline]
pub fn bucket_floor_ms(ts_ms: i64, bucket_ms: i64) -> i64 {
    let step = bucket_ms.max(1);
    ts_ms.div_euclid(step).saturating_mul(step)
}

/// Parse an origin-source-types representation from `nano/spool` (`finding_info.data_sources`,
/// `unmapped.origin_source_types`, or `unmapped.origin_source_types_csv`) into normalized
/// lowercase source names plus an `is_unattributed` flag.
///
/// `is_unattributed` is `true` when the raw input is empty, parses to zero valid source names,
/// contains an empty element, or contains [`nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL`].
pub fn parse_origin_source_list(raw: &str) -> (BTreeSet<String>, bool) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (BTreeSet::new(), true);
    }

    let mut raw_items: Vec<String> = Vec::new();
    let mut saw_empty_item = false;

    if trimmed.starts_with('[') {
        match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(serde_json::Value::Array(arr)) => {
                if arr.is_empty() {
                    return (BTreeSet::new(), true);
                }
                for item in arr {
                    match item.as_str() {
                        Some(s) => {
                            let s = s.trim();
                            if s.is_empty() {
                                saw_empty_item = true;
                            } else {
                                raw_items.push(s.to_string());
                            }
                        }
                        None => {
                            saw_empty_item = true;
                        }
                    }
                }
            }
            _ => {
                // Malformed array literal — fail closed as unattributed.
                return (BTreeSet::new(), true);
            }
        }
    } else {
        for part in trimmed.split(',') {
            let p = part.trim();
            if p.is_empty() {
                saw_empty_item = true;
            } else {
                raw_items.push(p.to_string());
            }
        }
    }

    let normalized: Vec<String> = normalize_source_manifest(raw_items);
    let unresolved = is_unresolved_provenance(&normalized);
    let is_unattributed = normalized.is_empty() || saw_empty_item || unresolved;
    let set: BTreeSet<String> = normalized.into_iter().collect();
    (set, is_unattributed)
}

/// One pushed-down aggregated `(rule_id, bucket_start_ms)` delta returned by `nano/spool`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TuningSignalBucketRow {
    pub rule_id: Uuid,
    pub bucket_start_ms: i64,
    pub finding_count: u64,
    pub severity_sum: f64,
    pub severity_count: u64,
    pub source_types: BTreeSet<String>,
    pub unattributed_count: u64,
}

/// One pushed-down per-rule aggregate over an exact sub-bucket window `[start_ms, end_ms]`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct TuningSignalWindowTotals {
    pub rule_id: Uuid,
    pub finding_count: u64,
    pub severity_sum: f64,
    pub severity_count: u64,
    pub source_types: BTreeSet<String>,
    pub unattributed_count: u64,
}

/// Exact pushed-down distinct entity counts for one rule over the rolling window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TuningSignalDistinctEntities {
    pub rule_id: Uuid,
    pub unique_users: u64,
    pub unique_hosts: u64,
    pub unique_ips: u64,
}

/// Final per-rule metrics snapshot ready to persist into `detection_rule_metrics`.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleRollupMetrics {
    pub rule_id: Uuid,
    pub alert_count_1h: i64,
    pub alert_count_24h: i64,
    pub alert_count_7d: i64,
    pub unique_users: i64,
    pub unique_hosts: i64,
    pub unique_ips: i64,
    pub avg_severity: f64,
    pub provenance: SourceProvenance,
}

/// Plan describing which `nano/spool` time window the next rollup tick must scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickPlan {
    /// Full 7-day pushed-down bootstrap/reconciliation over `[start_ms, end_ms]`.
    FullBootstrap { start_ms: i64, end_ms: i64 },
    /// Incremental pushed-down delta scan over `[scan_start_ms, end_ms]` that
    /// idempotently replaces all buckets `>= scan_start_ms`.
    IncrementalDelta { scan_start_ms: i64, end_ms: i64 },
}

impl TickPlan {
    #[inline]
    pub fn start_ms(&self) -> i64 {
        match *self {
            Self::FullBootstrap { start_ms, .. } => start_ms,
            Self::IncrementalDelta { scan_start_ms, .. } => scan_start_ms,
        }
    }

    #[inline]
    pub fn end_ms(&self) -> i64 {
        match *self {
            Self::FullBootstrap { end_ms, .. } | Self::IncrementalDelta { end_ms, .. } => end_ms,
        }
    }

    #[inline]
    pub fn is_full_bootstrap(&self) -> bool {
        matches!(self, Self::FullBootstrap { .. })
    }
}

/// Exact `< bucket_ms` sub-window needed to resolve a non-empty bucket that
/// strictly straddles a `1h`, `24h`, or `7d` cutoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StraddleQuery {
    /// Aligned start of the straddling bucket in [`TuningRollupState`].
    pub bucket_start_ms: i64,
    /// Exact inclusive start of the sub-window (`cutoff_ms > bucket_start_ms`).
    pub start_ms: i64,
    /// Exact inclusive end of the sub-window (`min(bucket_start_ms + bucket_ms - 1, now_ms)`).
    pub end_ms: i64,
}

/// Summary of rule changes observed when applying a tick's pushed-down buckets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BucketApplyReport {
    /// Whether this apply performed a full bootstrap/reconciliation.
    pub was_full_bootstrap: bool,
    /// Rules whose buckets were added or modified in the scanned window.
    pub changed_rules: BTreeSet<Uuid>,
    /// Rules that had one or more non-empty buckets expire past the 7-day cutoff.
    pub expired_rules: BTreeSet<Uuid>,
    /// Rules whose 7-day finding count is now 0 (entity cache cleared immediately).
    pub emptied_rules: BTreeSet<Uuid>,
}

/// Which rules require a pushed-down spillable DuckDB `dc(...)` refresh on this tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityRefreshPlan {
    /// Cached distinct entity counts remain valid for every active rule (zero query).
    None,
    /// Refresh distinct entity counts for all rules in `[start_ms, end_ms]` (no rule filter).
    All { start_ms: i64, end_ms: i64 },
    /// Refresh distinct entity counts only for the specified dirty rules in `[start_ms, end_ms]`.
    Rules {
        start_ms: i64,
        end_ms: i64,
        rule_ids: Vec<Uuid>,
    },
}

/// Staged, non-mutating preview of a single rollup tick (`Carbon #3`).
///
/// Built by [`TuningRollupState::stage_tick`] using only the incoming delta rows
/// (zero clone of the 7-day bucket map!). Callers execute any required straddle
/// and distinct-entity queries while `TuningRollupState` remains completely
/// untouched, and commit atomically via [`TuningRollupState::commit_staged_tick`]
/// only after every fallible query succeeds.
#[derive(Debug, Clone)]
pub struct StagedRollupTick {
    plan: TickPlan,
    rows: Vec<TuningSignalBucketRow>,
    known_rule_ids: Option<HashSet<Uuid>>,
    straddle_queries: Vec<StraddleQuery>,
    entity_refresh: EntityRefreshPlan,
}

impl StagedRollupTick {
    pub fn plan(&self) -> TickPlan {
        self.plan
    }

    pub fn straddle_queries(&self) -> &[StraddleQuery] {
        &self.straddle_queries
    }

    pub fn entity_refresh(&self) -> &EntityRefreshPlan {
        &self.entity_refresh
    }
}

/// Exact per-rule sub-bucket totals keyed by `bucket_start_ms` for straddling boundaries.
#[derive(Debug, Clone, Default)]
pub struct StraddleOverrides {
    by_bucket: HashMap<i64, HashMap<Uuid, TuningSignalWindowTotals>>,
}

impl StraddleOverrides {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_bucket(&mut self, bucket_start_ms: i64, rows: Vec<TuningSignalWindowTotals>) {
        let map = rows
            .into_iter()
            .map(|row| (row.rule_id, row))
            .collect::<HashMap<_, _>>();
        self.by_bucket.insert(bucket_start_ms, map);
    }

    fn get(&self, bucket_start_ms: i64, rule_id: &Uuid) -> Option<&TuningSignalWindowTotals> {
        self.by_bucket
            .get(&bucket_start_ms)
            .and_then(|m| m.get(rule_id))
    }

    fn has_bucket(&self, bucket_start_ms: i64) -> bool {
        self.by_bucket.contains_key(&bucket_start_ms)
    }
}

/// Compact per-bucket additive state stored in RAM (`~48 bytes` per active bucket).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct CompactBucket {
    finding_count: u64,
    severity_sum: f64,
    severity_count: u64,
    unattributed_count: u64,
    /// Sorted unique interned IDs into `TuningRollupState::source_table`.
    source_ids: Vec<u16>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct CachedDistinctEntities {
    unique_users: u64,
    unique_hosts: u64,
    unique_ips: u64,
    refreshed_at_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct RuleBucketState {
    buckets: BTreeMap<i64, CompactBucket>,
    entities: Option<CachedDistinctEntities>,
    #[serde(default)]
    entities_dirty: bool,
}

/// Versioned, serializable snapshot of [`TuningRollupState`] for crash-safe
/// restart and watermark recovery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TuningRollupCheckpoint {
    pub version: u32,
    pub bucket_ms: i64,
    pub watermark_ms: i64,
    pub last_full_reconcile_ms: i64,
    pub source_table: Vec<String>,
    pub rules: Vec<RuleCheckpointEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleCheckpointEntry {
    pub rule_id: Uuid,
    pub buckets: Vec<(i64, CheckpointBucket)>,
    pub entities: Option<CheckpointEntities>,
    #[serde(default)]
    pub entities_dirty: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckpointBucket {
    pub finding_count: u64,
    pub severity_sum: f64,
    pub severity_count: u64,
    pub unattributed_count: u64,
    pub source_ids: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointEntities {
    pub unique_users: u64,
    pub unique_hosts: u64,
    pub unique_ips: u64,
    pub refreshed_at_ms: i64,
}

/// Errors encountered when loading or saving a [`TuningRollupCheckpoint`].
#[derive(Debug, thiserror::Error)]
pub enum RollupCheckpointError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Corrupt or invalid checkpoint encoding: {0}")]
    Corrupt(String),
    #[error("Incompatible checkpoint version {found} (expected {expected})")]
    VersionMismatch { found: u32, expected: u32 },
    #[error("Incompatible checkpoint bucket_ms {found} (expected {expected})")]
    BucketWidthMismatch { found: i64, expected: i64 },
    #[error("Checkpoint watermark {watermark_ms} is ahead of current time {now_ms}")]
    WatermarkInFuture { watermark_ms: i64, now_ms: i64 },
    #[error("Checkpoint watermark {watermark_ms} is stale (>= 7d behind {now_ms})")]
    WatermarkStale { watermark_ms: i64, now_ms: i64 },
    #[error("Checkpoint contains invalid interned source_type index {index}")]
    InvalidSourceIndex { index: u16 },
    #[error("Checkpoint contains non-finite severity_sum")]
    InvalidSeveritySum,
}

impl TuningRollupCheckpoint {
    /// Encode into the compact binary + gzip (`NTRC` v2) format.
    pub fn encode_bytes(&self) -> Result<Vec<u8>, RollupCheckpointError> {
        let bucket_ms = self.bucket_ms.max(1);
        let mut raw = Vec::with_capacity(4096);
        raw.extend_from_slice(&bucket_ms.to_le_bytes());
        raw.extend_from_slice(&self.watermark_ms.to_le_bytes());
        raw.extend_from_slice(&self.last_full_reconcile_ms.to_le_bytes());

        let source_count = u32::try_from(self.source_table.len())
            .map_err(|_| RollupCheckpointError::Corrupt("source_table overflow".to_string()))?;
        raw.extend_from_slice(&source_count.to_le_bytes());
        for s in &self.source_table {
            let bytes = s.as_bytes();
            let len = u16::try_from(bytes.len())
                .map_err(|_| RollupCheckpointError::Corrupt("source string too long".to_string()))?;
            raw.extend_from_slice(&len.to_le_bytes());
            raw.extend_from_slice(bytes);
        }

        let rules_count = u32::try_from(self.rules.len())
            .map_err(|_| RollupCheckpointError::Corrupt("rules count overflow".to_string()))?;
        raw.extend_from_slice(&rules_count.to_le_bytes());
        for rule in &self.rules {
            raw.extend_from_slice(rule.rule_id.as_bytes());
            let mut flags = 0u8;
            if rule.entities.is_some() {
                flags |= 0x01;
            }
            if rule.entities_dirty {
                flags |= 0x02;
            }
            raw.push(flags);
            if let Some(ent) = rule.entities {
                write_varint_u64(&mut raw, ent.unique_users);
                write_varint_u64(&mut raw, ent.unique_hosts);
                write_varint_u64(&mut raw, ent.unique_ips);
                raw.extend_from_slice(&ent.refreshed_at_ms.to_le_bytes());
            }
            let b_count = u32::try_from(rule.buckets.len())
                .map_err(|_| RollupCheckpointError::Corrupt("bucket count overflow".to_string()))?;
            raw.extend_from_slice(&b_count.to_le_bytes());
            let mut prev_idx: Option<i64> = None;
            for (b_start, b) in &rule.buckets {
                let cur_idx = b_start.div_euclid(bucket_ms);
                match prev_idx {
                    None => raw.extend_from_slice(&cur_idx.to_le_bytes()),
                    Some(prev) => {
                        let delta = cur_idx.checked_sub(prev).ok_or_else(|| {
                            RollupCheckpointError::Corrupt("bucket index overflow".to_string())
                        })?;
                        let delta_u64 = u64::try_from(delta).map_err(|_| {
                            RollupCheckpointError::Corrupt("unsorted bucket index".to_string())
                        })?;
                        write_varint_u64(&mut raw, delta_u64);
                    }
                }
                prev_idx = Some(cur_idx);
                write_varint_u64(&mut raw, b.finding_count);
                raw.extend_from_slice(&b.severity_sum.to_le_bytes());
                write_varint_u64(&mut raw, b.severity_count);
                write_varint_u64(&mut raw, b.unattributed_count);
                write_varint_u64(&mut raw, b.source_ids.len() as u64);
                for &sid in &b.source_ids {
                    write_varint_u64(&mut raw, u64::from(sid));
                }
            }
        }

        let mut out = Vec::with_capacity(8 + raw.len() / 4);
        out.extend_from_slice(ROLLUP_CHECKPOINT_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        let mut encoder = GzEncoder::new(out, Compression::fast());
        encoder.write_all(&raw)?;
        Ok(encoder.finish()?)
    }

    /// Decode from the compact binary + gzip (`NTRC` v2) format with strict size bounds.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, RollupCheckpointError> {
        if bytes.len() < 8 {
            return Err(RollupCheckpointError::Corrupt(
                "checkpoint file truncated (< 8 bytes)".to_string(),
            ));
        }
        if &bytes[0..4] != ROLLUP_CHECKPOINT_MAGIC {
            return Err(RollupCheckpointError::Corrupt(
                "unrecognized checkpoint magic header".to_string(),
            ));
        }
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != ROLLUP_CHECKPOINT_VERSION {
            return Err(RollupCheckpointError::VersionMismatch {
                found: version,
                expected: ROLLUP_CHECKPOINT_VERSION,
            });
        }

        let mut decoder = GzDecoder::new(&bytes[8..]).take(MAX_CHECKPOINT_DECOMPRESSED_BYTES + 1);
        let mut raw = Vec::new();
        decoder
            .read_to_end(&mut raw)
            .map_err(|e| RollupCheckpointError::Corrupt(format!("gzip decode failed: {e}")))?;
        if (raw.len() as u64) > MAX_CHECKPOINT_DECOMPRESSED_BYTES {
            return Err(RollupCheckpointError::Corrupt(
                "decompressed checkpoint exceeds safety bound".to_string(),
            ));
        }

        let mut cur = BinaryReader::new(&raw);
        let bucket_ms = cur.read_i64()?;
        if bucket_ms <= 0 {
            return Err(RollupCheckpointError::Corrupt(
                "checkpoint bucket_ms must be positive".to_string(),
            ));
        }
        let watermark_ms = cur.read_i64()?;
        let last_full_reconcile_ms = cur.read_i64()?;

        let source_count = cur.read_u32()? as usize;
        if source_count > MAX_CHECKPOINT_SOURCE_TABLE {
            return Err(RollupCheckpointError::Corrupt(
                "source_table exceeds bound".to_string(),
            ));
        }
        let mut source_table = Vec::with_capacity(source_count);
        for _ in 0..source_count {
            let slen = cur.read_u16()? as usize;
            let sbytes = cur.read_slice(slen)?;
            let s = std::str::from_utf8(sbytes)
                .map_err(|_| RollupCheckpointError::Corrupt("invalid UTF-8 in source_table".to_string()))?;
            source_table.push(s.to_string());
        }

        let rules_count = cur.read_u32()? as usize;
        if rules_count > MAX_CHECKPOINT_RULES {
            return Err(RollupCheckpointError::Corrupt(
                "rules count exceeds bound".to_string(),
            ));
        }
        let mut rules = Vec::with_capacity(rules_count);
        for _ in 0..rules_count {
            let id_slice = cur.read_slice(16)?;
            let mut id_bytes = [0u8; 16];
            id_bytes.copy_from_slice(id_slice);
            let rule_id = Uuid::from_bytes(id_bytes);
            let flags = cur.read_u8()?;
            let has_entities = (flags & 0x01) != 0;
            let entities_dirty = (flags & 0x02) != 0;
            let entities = if has_entities {
                let unique_users = cur.read_varint_u64()?;
                let unique_hosts = cur.read_varint_u64()?;
                let unique_ips = cur.read_varint_u64()?;
                let refreshed_at_ms = cur.read_i64()?;
                Some(CheckpointEntities {
                    unique_users,
                    unique_hosts,
                    unique_ips,
                    refreshed_at_ms,
                })
            } else {
                None
            };
            let bucket_count = cur.read_u32()? as usize;
            if bucket_count > MAX_CHECKPOINT_BUCKETS_PER_RULE {
                return Err(RollupCheckpointError::Corrupt(
                    "per-rule bucket count exceeds bound".to_string(),
                ));
            }
            let mut buckets = Vec::with_capacity(bucket_count);
            let mut prev_idx: Option<i64> = None;
            for _ in 0..bucket_count {
                let cur_idx = match prev_idx {
                    None => cur.read_i64()?,
                    Some(prev) => {
                        let delta = cur.read_varint_u64()?;
                        let delta_i64 = i64::try_from(delta).map_err(|_| {
                            RollupCheckpointError::Corrupt("bucket delta overflow".to_string())
                        })?;
                        prev.checked_add(delta_i64).ok_or_else(|| {
                            RollupCheckpointError::Corrupt("bucket index overflow".to_string())
                        })?
                    }
                };
                prev_idx = Some(cur_idx);
                let b_start = cur_idx.checked_mul(bucket_ms).ok_or_else(|| {
                    RollupCheckpointError::Corrupt("bucket timestamp overflow".to_string())
                })?;
                let finding_count = cur.read_varint_u64()?;
                let severity_sum = cur.read_f64()?;
                let severity_count = cur.read_varint_u64()?;
                let unattributed_count = cur.read_varint_u64()?;
                let sids_len = usize::try_from(cur.read_varint_u64()?).map_err(|_| {
                    RollupCheckpointError::Corrupt("source_ids length overflow".to_string())
                })?;
                if sids_len > source_table.len().max(1024) {
                    return Err(RollupCheckpointError::Corrupt(
                        "source_ids length exceeds source_table".to_string(),
                    ));
                }
                let mut source_ids = Vec::with_capacity(sids_len);
                for _ in 0..sids_len {
                    let sid_u64 = cur.read_varint_u64()?;
                    let sid = u16::try_from(sid_u64).map_err(|_| {
                        RollupCheckpointError::Corrupt("source_id exceeds u16".to_string())
                    })?;
                    source_ids.push(sid);
                }
                buckets.push((
                    b_start,
                    CheckpointBucket {
                        finding_count,
                        severity_sum,
                        severity_count,
                        unattributed_count,
                        source_ids,
                    },
                ));
            }
            rules.push(RuleCheckpointEntry {
                rule_id,
                buckets,
                entities,
                entities_dirty,
            });
        }
        if !cur.is_eof() {
            return Err(RollupCheckpointError::Corrupt(
                "trailing bytes after checkpoint payload".to_string(),
            ));
        }

        Ok(Self {
            version,
            bucket_ms,
            watermark_ms,
            last_full_reconcile_ms,
            source_table,
            rules,
        })
    }

    /// Persist this checkpoint atomically via temp file + `sync_all` + `rename`.
    /// Intended to be invoked on a blocking thread pool (`tokio::task::spawn_blocking`)
    /// from async callers so compression and fsync never block async worker threads.
    pub fn save_atomic(&self, path: &Path) -> Result<(), RollupCheckpointError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let encoded = self.encode_bytes()?;
        let tmp_name = format!(
            ".{}.tmp.{}.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("tuning_rollup_checkpoint"),
            std::process::id(),
            Uuid::now_v7()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut file = std::fs::File::create(&tmp_path)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
        }
        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(RollupCheckpointError::Io(err));
        }
        Ok(())
    }

    /// Read and decode a persisted checkpoint file from `path`.
    pub fn load_file(path: &Path) -> Result<Self, RollupCheckpointError> {
        let bytes = std::fs::read(path)?;
        Self::decode_bytes(&bytes)
    }
}

#[inline]
fn write_varint_u64(buf: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        buf.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}

struct BinaryReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinaryReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.data.len()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], RollupCheckpointError> {
        let end = self.pos.checked_add(len).ok_or_else(|| {
            RollupCheckpointError::Corrupt("unexpected EOF in checkpoint".to_string())
        })?;
        if end > self.data.len() {
            return Err(RollupCheckpointError::Corrupt(
                "unexpected EOF in checkpoint".to_string(),
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, RollupCheckpointError> {
        Ok(self.read_slice(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, RollupCheckpointError> {
        let b = self.read_slice(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, RollupCheckpointError> {
        let b = self.read_slice(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i64(&mut self) -> Result<i64, RollupCheckpointError> {
        let b = self.read_slice(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_f64(&mut self) -> Result<f64, RollupCheckpointError> {
        let b = self.read_slice(8)?;
        Ok(f64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_varint_u64(&mut self) -> Result<u64, RollupCheckpointError> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let byte = self.read_u8()?;
            let low = u64::from(byte & 0x7F);
            if shift == 63 && low > 1 {
                return Err(RollupCheckpointError::Corrupt(
                    "varint u64 overflow".to_string(),
                ));
            }
            out |= low << shift;
            if (byte & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(RollupCheckpointError::Corrupt(
            "unterminated varint".to_string(),
        ))
    }
}

/// Default retry backoff (1 hour) when a periodic 6-hour full reconciliation fails
/// (e.g. due to an older corrupt/unavailable segment outside the incremental delta window).
pub const DEFAULT_RECONCILE_RETRY_BACKOFF_MS: i64 = WINDOW_1H_MS;

/// In-memory rolling 7-day incremental tuning metrics rollup state.
#[derive(Debug, Clone)]
pub struct TuningRollupState {
    config: TuningRollupConfig,
    watermark_ms: Option<i64>,
    last_full_reconcile_ms: Option<i64>,
    reconcile_retry_after_ms: Option<i64>,
    source_table: Vec<String>,
    source_index: HashMap<String, u16>,
    rules: HashMap<Uuid, RuleBucketState>,
}

impl TuningRollupState {
    /// Create a fresh empty state (the first `plan_tick` will return [`TickPlan::FullBootstrap`]).
    pub fn new(config: TuningRollupConfig) -> Self {
        let mut cfg = config;
        if cfg.bucket_ms <= 0 {
            cfg.bucket_ms = DEFAULT_BUCKET_MS;
        } else if cfg.bucket_ms > WINDOW_1H_MS {
            cfg.bucket_ms = WINDOW_1H_MS;
        }
        if cfg.overlap_ms < 0 {
            cfg.overlap_ms = 0;
        }
        Self {
            config: cfg,
            watermark_ms: None,
            last_full_reconcile_ms: None,
            reconcile_retry_after_ms: None,
            source_table: Vec::new(),
            source_index: HashMap::new(),
            rules: HashMap::new(),
        }
    }

    pub fn config(&self) -> &TuningRollupConfig {
        &self.config
    }

    pub fn watermark_ms(&self) -> Option<i64> {
        self.watermark_ms
    }

    pub fn last_full_reconcile_ms(&self) -> Option<i64> {
        self.last_full_reconcile_ms
    }

    pub fn tracked_rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn total_bucket_count(&self) -> usize {
        self.rules.values().map(|r| r.buckets.len()).sum()
    }

    fn intern_source(&mut self, source: &str) -> Option<u16> {
        if let Some(&id) = self.source_index.get(source) {
            return Some(id);
        }
        let next = u16::try_from(self.source_table.len()).ok()?;
        self.source_table.push(source.to_string());
        self.source_index.insert(source.to_string(), next);
        Some(next)
    }

    fn intern_source_set(&mut self, sources: &BTreeSet<String>) -> (Vec<u16>, bool) {
        let mut ids = Vec::with_capacity(sources.len());
        let mut overflowed = false;
        for s in sources {
            match self.intern_source(s) {
                Some(id) => ids.push(id),
                None => overflowed = true,
            }
        }
        ids.sort_unstable();
        ids.dedup();
        (ids, overflowed)
    }

    /// Decide whether the tick at `now_ms` needs a full 7-day bootstrap/reconciliation
    /// or only an incremental delta scan since `watermark_ms`.
    pub fn plan_tick(&self, now_ms: i64) -> TickPlan {
        let cutoff_7d_ms = now_ms.saturating_sub(WINDOW_7D_MS);
        let Some(wm) = self.watermark_ms else {
            return TickPlan::FullBootstrap {
                start_ms: cutoff_7d_ms,
                end_ms: now_ms,
            };
        };

        // Clock jumped backwards or paused for >= 7 days -> clean full bootstrap.
        if now_ms < wm || now_ms.saturating_sub(wm) >= WINDOW_7D_MS {
            return TickPlan::FullBootstrap {
                start_ms: cutoff_7d_ms,
                end_ms: now_ms,
            };
        }

        // Periodic full reconciliation to capture 72h late-arrival backcheck findings.
        if self.config.full_reconcile_interval_ms > 0 {
            let last_reconcile = self.last_full_reconcile_ms.unwrap_or(wm);
            let retry_ready = self
                .reconcile_retry_after_ms
                .is_none_or(|retry_at| now_ms >= retry_at);
            if retry_ready
                && now_ms.saturating_sub(last_reconcile) >= self.config.full_reconcile_interval_ms
            {
                return TickPlan::FullBootstrap {
                    start_ms: cutoff_7d_ms,
                    end_ms: now_ms,
                };
            }
        }

        let scan_start_ms = bucket_floor_ms(
            wm.saturating_sub(self.config.overlap_ms),
            self.config.bucket_ms,
        )
        .max(cutoff_7d_ms);

        TickPlan::IncrementalDelta {
            scan_start_ms,
            end_ms: now_ms,
        }
    }

    /// Return a fallback [`TickPlan::IncrementalDelta`] when a periodic 6-hour full
    /// reconciliation fails transiently (e.g. a corrupt historical segment outside the
    /// recent incremental delta window).
    ///
    /// Returns `None` on initial cold bootstrap (`watermark_ms == None`), backwards clock
    /// skew, or stale `>= 7d` watermarks so cold/stale recovery always remains fail-closed.
    pub fn plan_incremental_fallback(&self, now_ms: i64) -> Option<TickPlan> {
        let wm = self.watermark_ms?;
        if now_ms < wm || now_ms.saturating_sub(wm) >= WINDOW_7D_MS {
            return None;
        }
        let cutoff_7d_ms = now_ms.saturating_sub(WINDOW_7D_MS);
        let scan_start_ms = bucket_floor_ms(
            wm.saturating_sub(self.config.overlap_ms),
            self.config.bucket_ms,
        )
        .max(cutoff_7d_ms);
        Some(TickPlan::IncrementalDelta {
            scan_start_ms,
            end_ms: now_ms,
        })
    }

    /// Defer the next periodic 6-hour full reconciliation retry by
    /// [`DEFAULT_RECONCILE_RETRY_BACKOFF_MS`] (`1h`) without modifying
    /// `last_full_reconcile_ms` or `watermark_ms`.
    pub fn defer_periodic_reconcile(&mut self, now_ms: i64) {
        self.reconcile_retry_after_ms =
            Some(now_ms.saturating_add(DEFAULT_RECONCILE_RETRY_BACKOFF_MS));
    }

    /// Apply pushed-down bucket rows for `plan` idempotently, prune expired buckets
    /// older than 7 days, and advance `watermark_ms`.
    pub fn apply_buckets(
        &mut self,
        plan: &TickPlan,
        rows: Vec<TuningSignalBucketRow>,
    ) -> BucketApplyReport {
        self.apply_buckets_with_known_rules(plan, rows, None)
    }

    /// Apply pushed-down bucket rows for `plan` idempotently while restricting tracked
    /// rules to `known_rule_ids` (when `Some`), evicting archived/deleted PG rules and
    /// rejecting any non-rule UUIDs (`Carbon #1`).
    ///
    /// During [`TickPlan::FullBootstrap`] (6-hour periodic reconciliation), preserves
    /// `CachedDistinctEntities` for rules whose reconstructed 7-day buckets are identical
    /// to their prior buckets (`Carbon #3`).
    pub fn apply_buckets_with_known_rules(
        &mut self,
        plan: &TickPlan,
        rows: Vec<TuningSignalBucketRow>,
        known_rule_ids: Option<&HashSet<Uuid>>,
    ) -> BucketApplyReport {
        let now_ms = plan.end_ms();
        let bucket_ms = self.config.bucket_ms;
        let min_retained_bucket_ms = bucket_floor_ms(now_ms.saturating_sub(WINDOW_7D_MS), bucket_ms);

        let mut report = BucketApplyReport {
            was_full_bootstrap: plan.is_full_bootstrap(),
            ..Default::default()
        };

        // Group incoming rows by (rule_id, aligned_bucket_start_ms) so even duplicate
        // rows for the same bucket fold cleanly before comparison/replacement.
        let mut incoming: HashMap<Uuid, BTreeMap<i64, TuningSignalBucketRow>> = HashMap::new();
        for row in rows {
            if row.finding_count == 0 {
                continue;
            }
            if let Some(allowed) = known_rule_ids {
                if !allowed.contains(&row.rule_id) {
                    continue;
                }
            }
            let b_start = bucket_floor_ms(row.bucket_start_ms, bucket_ms);
            if b_start < min_retained_bucket_ms || b_start > now_ms {
                continue;
            }
            let rule_map = incoming.entry(row.rule_id).or_default();
            rule_map
                .entry(b_start)
                .and_modify(|acc| {
                    acc.finding_count = acc.finding_count.saturating_add(row.finding_count);
                    if row.severity_sum.is_finite() {
                        acc.severity_sum += row.severity_sum;
                    }
                    acc.severity_count = acc.severity_count.saturating_add(row.severity_count);
                    acc.unattributed_count = acc
                        .unattributed_count
                        .saturating_add(row.unattributed_count);
                    acc.source_types.extend(row.source_types.iter().cloned());
                })
                .or_insert(TuningSignalBucketRow {
                    rule_id: row.rule_id,
                    bucket_start_ms: b_start,
                    finding_count: row.finding_count,
                    severity_sum: if row.severity_sum.is_finite() {
                        row.severity_sum
                    } else {
                        0.0
                    },
                    severity_count: row.severity_count,
                    source_types: row.source_types,
                    unattributed_count: row.unattributed_count,
                });
        }

        match *plan {
            TickPlan::FullBootstrap { .. } => {
                // Rebuild bucket history cleanly while preserving `CachedDistinctEntities`
                // for rules whose reconstructed 7-day buckets did not change (`Carbon #3`).
                let old_rules = std::mem::take(&mut self.rules);
                let old_source_table = std::mem::take(&mut self.source_table);
                self.source_index.clear();

                for (rule_id, buckets_map) in incoming {
                    let mut rule_state = RuleBucketState::default();
                    for (b_start, row) in buckets_map {
                        let (source_ids, overflowed) = self.intern_source_set(&row.source_types);
                        let unattributed = if overflowed {
                            row.unattributed_count.max(1)
                        } else {
                            row.unattributed_count
                        };
                        rule_state.buckets.insert(
                            b_start,
                            CompactBucket {
                                finding_count: row.finding_count,
                                severity_sum: row.severity_sum,
                                severity_count: row.severity_count,
                                unattributed_count: unattributed,
                                source_ids,
                            },
                        );
                    }
                    if !rule_state.buckets.is_empty() {
                        let unchanged_with_cache = old_rules.get(&rule_id).and_then(|old| {
                            if buckets_equal_canonical(
                                &old.buckets,
                                &old_source_table,
                                &rule_state.buckets,
                                &self.source_table,
                            ) {
                                Some((old.entities, old.entities_dirty))
                            } else {
                                None
                            }
                        });
                        if let Some((old_ent, old_dirty)) = unchanged_with_cache {
                            rule_state.entities = old_ent;
                            rule_state.entities_dirty = old_dirty || old_ent.is_none();
                        } else {
                            rule_state.entities = old_rules.get(&rule_id).and_then(|o| o.entities);
                            rule_state.entities_dirty = true;
                            report.changed_rules.insert(rule_id);
                        }
                        if rule_state.buckets.contains_key(&min_retained_bucket_ms)
                            && now_ms.saturating_sub(WINDOW_7D_MS) > min_retained_bucket_ms
                        {
                            rule_state.entities_dirty = true;
                        }
                        self.rules.insert(rule_id, rule_state);
                    }
                }
                for old_id in old_rules.keys() {
                    if !self.rules.contains_key(old_id) {
                        report.emptied_rules.insert(*old_id);
                    }
                }
                self.last_full_reconcile_ms = Some(now_ms);
                self.reconcile_retry_after_ms = None;
            }
            TickPlan::IncrementalDelta { scan_start_ms, .. } => {
                let replace_from = bucket_floor_ms(scan_start_ms, bucket_ms);

                // First pre-intern all incoming rows so we don't hold mutable borrows
                // into `self.rules` while mutating `self.source_table`.
                let mut incoming_compact: HashMap<Uuid, BTreeMap<i64, CompactBucket>> =
                    HashMap::with_capacity(incoming.len());
                for (rule_id, buckets_map) in incoming {
                    let mut cmap = BTreeMap::new();
                    for (b_start, row) in buckets_map {
                        if b_start < replace_from {
                            continue;
                        }
                        let (source_ids, overflowed) = self.intern_source_set(&row.source_types);
                        let unattributed = if overflowed {
                            row.unattributed_count.max(1)
                        } else {
                            row.unattributed_count
                        };
                        cmap.insert(
                            b_start,
                            CompactBucket {
                                finding_count: row.finding_count,
                                severity_sum: row.severity_sum,
                                severity_count: row.severity_count,
                                unattributed_count: unattributed,
                                source_ids,
                            },
                        );
                    }
                    if !cmap.is_empty() {
                        incoming_compact.insert(rule_id, cmap);
                    }
                }

                // 1. Update existing rules: evict archived/deleted rules, prune expired
                //    `< min_retained_bucket_ms`, and idempotently replace `>= replace_from`.
                let mut empty_rule_ids = Vec::new();
                for (&rule_id, rule_state) in &mut self.rules {
                    if let Some(allowed) = known_rule_ids {
                        if !allowed.contains(&rule_id) {
                            report.emptied_rules.insert(rule_id);
                            empty_rule_ids.push(rule_id);
                            continue;
                        }
                    }
                    let old_len = rule_state.buckets.len();
                    // Prune expired buckets strictly before `min_retained_bucket_ms`.
                    let mut kept = rule_state.buckets.split_off(&min_retained_bucket_ms);
                    let expired_any = kept.len() < old_len;
                    if expired_any {
                        report.expired_rules.insert(rule_id);
                        rule_state.entities_dirty = true;
                    }

                    // Extract the old tail `>= replace_from` and compare with incoming.
                    let old_tail = kept.split_off(&replace_from);
                    let new_tail = incoming_compact.remove(&rule_id).unwrap_or_default();
                    if old_tail != new_tail {
                        report.changed_rules.insert(rule_id);
                        rule_state.entities_dirty = true;
                    }
                    kept.extend(new_tail);
                    if kept.contains_key(&min_retained_bucket_ms)
                        && now_ms.saturating_sub(WINDOW_7D_MS) > min_retained_bucket_ms
                    {
                        // Findings inside the straddling 7d tail bucket may have aged out.
                        rule_state.entities_dirty = true;
                    }
                    rule_state.buckets = kept;

                    if rule_state.buckets.is_empty() {
                        rule_state.entities = None;
                        rule_state.entities_dirty = false;
                        report.emptied_rules.insert(rule_id);
                        empty_rule_ids.push(rule_id);
                    }
                }
                for rid in empty_rule_ids {
                    self.rules.remove(&rid);
                }

                // 2. Insert brand-new rules seen for the first time in this delta.
                for (rule_id, new_tail) in incoming_compact {
                    report.changed_rules.insert(rule_id);
                    self.rules.insert(
                        rule_id,
                        RuleBucketState {
                            buckets: new_tail,
                            entities: None,
                            entities_dirty: true,
                        },
                    );
                }
            }
        }

        self.watermark_ms = Some(now_ms);
        report
    }

    /// Stage a rollup tick WITHOUT mutating `self` (`Carbon #3`), computing the exact
    /// straddle sub-queries and distinct-entity refresh plan that will apply after `rows`
    /// are committed.
    ///
    /// If any downstream straddle or distinct-entity query fails, simply drop the returned
    /// [`StagedRollupTick`] and `self` remains completely unmutated.
    pub fn stage_tick(
        &self,
        plan: TickPlan,
        rows: Vec<TuningSignalBucketRow>,
        known_rule_ids: Option<HashSet<Uuid>>,
    ) -> StagedRollupTick {
        let now_ms = plan.end_ms();
        let bucket_ms = self.config.bucket_ms;
        let cutoff_7d_ms = now_ms.saturating_sub(WINDOW_7D_MS);
        let min_retained_bucket_ms = bucket_floor_ms(cutoff_7d_ms, bucket_ms);

        // Fold incoming delta rows by (rule_id, aligned_bucket_start_ms) for exact preview.
        let mut incoming: HashMap<Uuid, BTreeMap<i64, TuningSignalBucketRow>> = HashMap::new();
        for row in &rows {
            if row.finding_count == 0 {
                continue;
            }
            if let Some(ref allowed) = known_rule_ids {
                if !allowed.contains(&row.rule_id) {
                    continue;
                }
            }
            let b_start = bucket_floor_ms(row.bucket_start_ms, bucket_ms);
            if b_start < min_retained_bucket_ms || b_start > now_ms {
                continue;
            }
            if let TickPlan::IncrementalDelta { scan_start_ms, .. } = plan {
                if b_start < bucket_floor_ms(scan_start_ms, bucket_ms) {
                    continue;
                }
            }
            let rule_map = incoming.entry(row.rule_id).or_default();
            rule_map
                .entry(b_start)
                .and_modify(|acc| {
                    acc.finding_count = acc.finding_count.saturating_add(row.finding_count);
                    if row.severity_sum.is_finite() {
                        acc.severity_sum += row.severity_sum;
                    }
                    acc.severity_count = acc.severity_count.saturating_add(row.severity_count);
                    acc.unattributed_count = acc
                        .unattributed_count
                        .saturating_add(row.unattributed_count);
                    acc.source_types.extend(row.source_types.iter().cloned());
                })
                .or_insert_with(|| TuningSignalBucketRow {
                    rule_id: row.rule_id,
                    bucket_start_ms: b_start,
                    finding_count: row.finding_count,
                    severity_sum: if row.severity_sum.is_finite() {
                        row.severity_sum
                    } else {
                        0.0
                    },
                    severity_count: row.severity_count,
                    source_types: row.source_types.clone(),
                    unattributed_count: row.unattributed_count,
                });
        }

        let replace_from = match plan {
            TickPlan::FullBootstrap { .. } => i64::MIN,
            TickPlan::IncrementalDelta { scan_start_ms, .. } => {
                bucket_floor_ms(scan_start_ms, bucket_ms)
            }
        };

        // 1. Compute post-apply non-empty straddle queries without cloning `self.rules`.
        let post_has_bucket = |b_start: i64| -> bool {
            if b_start >= replace_from {
                incoming.values().any(|m| m.contains_key(&b_start))
            } else {
                self.rules.iter().any(|(rid, st)| {
                    known_rule_ids
                        .as_ref()
                        .is_none_or(|allowed| allowed.contains(rid))
                        && st.buckets.contains_key(&b_start)
                })
            }
        };
        let cutoffs = [
            now_ms.saturating_sub(WINDOW_1H_MS),
            now_ms.saturating_sub(WINDOW_24H_MS),
            cutoff_7d_ms,
        ];
        let mut seen_straddle = HashSet::new();
        let mut straddle_queries = Vec::new();
        for cutoff in cutoffs {
            let b_start = bucket_floor_ms(cutoff, bucket_ms);
            if cutoff > b_start && post_has_bucket(b_start) && seen_straddle.insert(b_start) {
                let end_ms = b_start
                    .saturating_add(bucket_ms)
                    .saturating_sub(1)
                    .min(now_ms);
                if cutoff <= end_ms {
                    straddle_queries.push(StraddleQuery {
                        bucket_start_ms: b_start,
                        start_ms: cutoff,
                        end_ms,
                    });
                }
            }
        }

        // 2. Compute post-apply EntityRefreshPlan without cloning `self.rules`.
        let mut candidate_ids: BTreeSet<Uuid> = incoming.keys().copied().collect();
        if !plan.is_full_bootstrap() {
            for &rid in self.rules.keys() {
                if known_rule_ids
                    .as_ref()
                    .is_none_or(|allowed| allowed.contains(&rid))
                {
                    candidate_ids.insert(rid);
                }
            }
        }

        let mut surviving_rules_count = 0usize;
        let mut to_refresh = Vec::new();
        for rule_id in candidate_ids {
            let old_state = self.rules.get(&rule_id);
            let inc_map = incoming.get(&rule_id);

            let (post_total_7d, will_be_dirty, cached_ent) = match plan {
                TickPlan::FullBootstrap { .. } => {
                    let Some(inc) = inc_map else {
                        continue;
                    };
                    let total: u64 = inc
                        .values()
                        .map(|b| b.finding_count)
                        .fold(0u64, u64::saturating_add);
                    if total == 0 {
                        continue;
                    }
                    let unchanged = old_state.is_some_and(|old| {
                        buckets_match_incoming(&old.buckets, &self.source_table, inc)
                    });
                    let ent = old_state.and_then(|o| o.entities);
                    let straddles_tail =
                        inc.contains_key(&min_retained_bucket_ms) && cutoff_7d_ms > min_retained_bucket_ms;
                    let dirty = if unchanged {
                        old_state.is_some_and(|o| o.entities_dirty) || ent.is_none() || straddles_tail
                    } else {
                        true
                    };
                    (total, dirty, ent)
                }
                TickPlan::IncrementalDelta { .. } => {
                    let prefix_count: u64 = old_state
                        .map(|o| {
                            if min_retained_bucket_ms < replace_from {
                                o.buckets
                                    .range(min_retained_bucket_ms..replace_from)
                                    .map(|(_, b)| b.finding_count)
                                    .fold(0u64, u64::saturating_add)
                            } else {
                                0
                            }
                        })
                        .unwrap_or(0);
                    let tail_count: u64 = inc_map
                        .map(|m| {
                            m.values()
                                .map(|b| b.finding_count)
                                .fold(0u64, u64::saturating_add)
                        })
                        .unwrap_or(0);
                    let total = prefix_count.saturating_add(tail_count);
                    if total == 0 {
                        continue;
                    }
                    let expired_any = old_state.is_some_and(|o| {
                        o.buckets.range(..min_retained_bucket_ms).next().is_some()
                    });
                    let tail_changed = match (old_state, inc_map) {
                        (None, Some(_)) => true,
                        (Some(o), Some(inc)) => {
                            let old_tail: BTreeMap<i64, CompactBucket> = o
                                .buckets
                                .range(replace_from.max(min_retained_bucket_ms)..)
                                .map(|(&k, v)| (k, v.clone()))
                                .collect();
                            !buckets_match_incoming(&old_tail, &self.source_table, inc)
                        }
                        (Some(o), None) => o
                            .buckets
                            .range(replace_from.max(min_retained_bucket_ms)..)
                            .next()
                            .is_some(),
                        (None, None) => false,
                    };
                    let has_tail_bucket = if min_retained_bucket_ms >= replace_from {
                        inc_map.is_some_and(|m| m.contains_key(&min_retained_bucket_ms))
                    } else {
                        old_state.is_some_and(|o| o.buckets.contains_key(&min_retained_bucket_ms))
                    };
                    let straddles_tail = has_tail_bucket && cutoff_7d_ms > min_retained_bucket_ms;
                    let ent = old_state.and_then(|o| o.entities);
                    let dirty = expired_any
                        || tail_changed
                        || straddles_tail
                        || old_state.is_some_and(|o| o.entities_dirty)
                        || ent.is_none();
                    (total, dirty, ent)
                }
            };

            surviving_rules_count += 1;
            if !will_be_dirty {
                continue;
            }
            let due = match cached_ent {
                None => true,
                Some(cached) => {
                    let cooldown = if post_total_7d > self.config.high_volume_finding_threshold {
                        self.config.high_volume_entity_refresh_interval_ms
                    } else {
                        self.config.entity_refresh_interval_ms
                    };
                    cooldown <= 0 || now_ms.saturating_sub(cached.refreshed_at_ms) >= cooldown
                }
            };
            if due {
                to_refresh.push(rule_id);
            }
        }

        let entity_refresh = if to_refresh.is_empty() {
            EntityRefreshPlan::None
        } else if to_refresh.len() == surviving_rules_count
            && known_rule_ids.is_none()
            && plan.is_full_bootstrap()
        {
            EntityRefreshPlan::All {
                start_ms: cutoff_7d_ms,
                end_ms: now_ms,
            }
        } else {
            EntityRefreshPlan::Rules {
                start_ms: cutoff_7d_ms,
                end_ms: now_ms,
                rule_ids: to_refresh,
            }
        };

        StagedRollupTick {
            plan,
            rows,
            known_rule_ids,
            straddle_queries,
            entity_refresh,
        }
    }

    /// Atomically commit a [`StagedRollupTick`] and its fetched distinct-entity counts
    /// after every fallible `nano/spool` query has succeeded (`Carbon #3`).
    pub fn commit_staged_tick(
        &mut self,
        staged: StagedRollupTick,
        entity_rows: Vec<TuningSignalDistinctEntities>,
    ) -> BucketApplyReport {
        let now_ms = staged.plan.end_ms();
        let report = self.apply_buckets_with_known_rules(
            &staged.plan,
            staged.rows,
            staged.known_rule_ids.as_ref(),
        );
        self.apply_distinct_entities(now_ms, &staged.entity_refresh, entity_rows);
        report
    }

    /// Commit bucket counts and advance the watermark from a [`StagedRollupTick`] while
    /// preserving previously cached distinct-entity counts when the 7-day `dc(...)`
    /// distinct-entity query fails transiently.
    ///
    /// Leaves `entities_dirty = true` on every rule scheduled for entity refresh (without
    /// advancing `refreshed_at_ms`), so the next tick retries the entity refresh cleanly
    /// while fresh `1h`/`24h`/`7d` alert counts continue publishing uninterrupted.
    pub fn commit_staged_tick_without_entities(
        &mut self,
        staged: StagedRollupTick,
    ) -> BucketApplyReport {
        let report = self.apply_buckets_with_known_rules(
            &staged.plan,
            staged.rows,
            staged.known_rule_ids.as_ref(),
        );
        match staged.entity_refresh {
            EntityRefreshPlan::None => {}
            EntityRefreshPlan::All { .. } => {
                for rule_state in self.rules.values_mut() {
                    rule_state.entities_dirty = true;
                }
            }
            EntityRefreshPlan::Rules { rule_ids, .. } => {
                for rid in rule_ids {
                    if let Some(rule_state) = self.rules.get_mut(&rid) {
                        rule_state.entities_dirty = true;
                    }
                }
            }
        }
        report
    }

    /// Return true if any tracked rule currently has a non-empty bucket at `bucket_start_ms`.
    pub fn has_non_empty_bucket(&self, bucket_start_ms: i64) -> bool {
        self.rules
            .values()
            .any(|r| r.buckets.contains_key(&bucket_start_ms))
    }

    /// Return the exact `< bucket_ms` sub-window queries needed so `1h`, `24h`, and `7d`
    /// counts, `avg_severity`, and `SourceProvenance` are mathematically exact to the
    /// millisecond even when `now_ms` is not aligned to `bucket_ms`.
    ///
    /// Returns an empty `Vec` whenever cutoffs are aligned or the straddling 5-minute
    /// buckets have zero findings across all rules.
    pub fn straddle_queries(&self, now_ms: i64) -> Vec<StraddleQuery> {
        let bucket_ms = self.config.bucket_ms;
        let cutoffs = [
            now_ms.saturating_sub(WINDOW_1H_MS),
            now_ms.saturating_sub(WINDOW_24H_MS),
            now_ms.saturating_sub(WINDOW_7D_MS),
        ];

        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for cutoff in cutoffs {
            let b_start = bucket_floor_ms(cutoff, bucket_ms);
            if cutoff > b_start && self.has_non_empty_bucket(b_start) && seen.insert(b_start) {
                let end_ms = b_start
                    .saturating_add(bucket_ms)
                    .saturating_sub(1)
                    .min(now_ms);
                if cutoff <= end_ms {
                    out.push(StraddleQuery {
                        bucket_start_ms: b_start,
                        start_ms: cutoff,
                        end_ms,
                    });
                }
            }
        }
        out
    }

    /// Decide which rules require a pushed-down spillable DuckDB `dc(...)` distinct-entity
    /// query on this tick.
    ///
    /// - On [`TickPlan::FullBootstrap`]: refreshes all rules in one pass (if any rules have data).
    /// - On incremental ticks:
    ///   - Quiet rules (neither changed nor expired, and already cached) are skipped completely.
    ///   - Dirty normal-volume rules (`<= high_volume_finding_threshold` in 7d) or rules with
    ///     no cached entity counts yet are refreshed immediately.
    ///   - Pathologically noisy rules (`> high_volume_finding_threshold` in 7d) are refreshed
    ///     at most once per `high_volume_entity_refresh_interval_ms` so steady-state 5-min
    ///     ticks never re-scan millions of historical rows unnecessarily.
    pub fn plan_entity_refresh(
        &self,
        now_ms: i64,
        apply: &BucketApplyReport,
    ) -> EntityRefreshPlan {
        if self.rules.is_empty() {
            return EntityRefreshPlan::None;
        }
        let start_ms = now_ms.saturating_sub(WINDOW_7D_MS);

        let mut dirty_candidates: BTreeSet<Uuid> = BTreeSet::new();
        dirty_candidates.extend(apply.changed_rules.iter().copied());
        dirty_candidates.extend(apply.expired_rules.iter().copied());
        // Include any tracked rule that has never had entities populated OR has a
        // deferred dirty entity refresh waiting on its cooldown.
        for (&rule_id, rule_state) in &self.rules {
            if rule_state.entities.is_none() || rule_state.entities_dirty {
                dirty_candidates.insert(rule_id);
            }
        }

        let mut to_refresh = Vec::new();
        for rule_id in dirty_candidates {
            let Some(rule_state) = self.rules.get(&rule_id) else {
                continue;
            };
            let total_7d: u64 = rule_state
                .buckets
                .values()
                .map(|b| b.finding_count)
                .fold(0u64, u64::saturating_add);
            if total_7d == 0 {
                continue;
            }
            let due = match rule_state.entities {
                None => true,
                Some(cached) => {
                    let cooldown = if total_7d > self.config.high_volume_finding_threshold {
                        self.config.high_volume_entity_refresh_interval_ms
                    } else {
                        self.config.entity_refresh_interval_ms
                    };
                    if cooldown <= 0 {
                        true
                    } else {
                        now_ms.saturating_sub(cached.refreshed_at_ms) >= cooldown
                    }
                }
            };
            if due {
                to_refresh.push(rule_id);
            }
        }

        if to_refresh.is_empty() {
            EntityRefreshPlan::None
        } else if to_refresh.len() == self.rules.len() {
            EntityRefreshPlan::All {
                start_ms,
                end_ms: now_ms,
            }
        } else {
            EntityRefreshPlan::Rules {
                start_ms,
                end_ms: now_ms,
                rule_ids: to_refresh,
            }
        }
    }

    /// Store exact pushed-down distinct-entity counts returned for `plan`.
    pub fn apply_distinct_entities(
        &mut self,
        now_ms: i64,
        plan: &EntityRefreshPlan,
        rows: Vec<TuningSignalDistinctEntities>,
    ) {
        let mut by_rule: HashMap<Uuid, TuningSignalDistinctEntities> =
            rows.into_iter().map(|r| (r.rule_id, r)).collect();

        match plan {
            EntityRefreshPlan::None => {}
            EntityRefreshPlan::All { .. } => {
                for (&rule_id, rule_state) in &mut self.rules {
                    let ent = by_rule.remove(&rule_id).unwrap_or(TuningSignalDistinctEntities {
                        rule_id,
                        unique_users: 0,
                        unique_hosts: 0,
                        unique_ips: 0,
                    });
                    rule_state.entities = Some(CachedDistinctEntities {
                        unique_users: ent.unique_users,
                        unique_hosts: ent.unique_hosts,
                        unique_ips: ent.unique_ips,
                        refreshed_at_ms: now_ms,
                    });
                    rule_state.entities_dirty = false;
                }
            }
            EntityRefreshPlan::Rules { rule_ids, .. } => {
                for &rule_id in rule_ids {
                    if let Some(rule_state) = self.rules.get_mut(&rule_id) {
                        let ent =
                            by_rule
                                .remove(&rule_id)
                                .unwrap_or(TuningSignalDistinctEntities {
                                    rule_id,
                                    unique_users: 0,
                                    unique_hosts: 0,
                                    unique_ips: 0,
                                });
                        rule_state.entities = Some(CachedDistinctEntities {
                            unique_users: ent.unique_users,
                            unique_hosts: ent.unique_hosts,
                            unique_ips: ent.unique_ips,
                            refreshed_at_ms: now_ms,
                        });
                        rule_state.entities_dirty = false;
                    }
                }
            }
        }
    }

    /// Compute the exact [`RuleRollupMetrics`] for `rule_id` at `now_ms`.
    pub fn compute_rule_metrics(
        &self,
        rule_id: Uuid,
        now_ms: i64,
        straddles: &StraddleOverrides,
    ) -> RuleRollupMetrics {
        let Some(rule_state) = self.rules.get(&rule_id) else {
            return RuleRollupMetrics {
                rule_id,
                alert_count_1h: 0,
                alert_count_24h: 0,
                alert_count_7d: 0,
                unique_users: 0,
                unique_hosts: 0,
                unique_ips: 0,
                avg_severity: 0.0,
                provenance: SourceProvenance::from_parts(std::iter::empty::<&str>(), false),
            };
        };

        let bucket_ms = self.config.bucket_ms;
        let cutoff_1h = now_ms.saturating_sub(WINDOW_1H_MS);
        let cutoff_24h = now_ms.saturating_sub(WINDOW_24H_MS);
        let cutoff_7d = now_ms.saturating_sub(WINDOW_7D_MS);

        let b_1h = bucket_floor_ms(cutoff_1h, bucket_ms);
        let b_24h = bucket_floor_ms(cutoff_24h, bucket_ms);
        let b_7d = bucket_floor_ms(cutoff_7d, bucket_ms);

        let straddle_1h = cutoff_1h > b_1h && straddles.has_bucket(b_1h);
        let straddle_24h = cutoff_24h > b_24h && straddles.has_bucket(b_24h);
        let straddle_7d = cutoff_7d > b_7d && straddles.has_bucket(b_7d);

        let mut c1h = 0u64;
        let mut c24h = 0u64;
        let mut c7d = 0u64;
        let mut sev_sum = 0.0f64;
        let mut sev_count = 0u64;
        let mut unattributed = 0u64;
        let mut source_types: BTreeSet<String> = BTreeSet::new();

        // Sum all strictly interior buckets for each window.
        let min_full_1h = if straddle_1h {
            b_1h.saturating_add(bucket_ms)
        } else {
            b_1h
        };
        let min_full_24h = if straddle_24h {
            b_24h.saturating_add(bucket_ms)
        } else {
            b_24h
        };
        let min_full_7d = if straddle_7d {
            b_7d.saturating_add(bucket_ms)
        } else {
            b_7d
        };

        if min_full_7d <= now_ms {
            for (&b_start, bucket) in rule_state.buckets.range(min_full_7d..=now_ms) {
                c7d = c7d.saturating_add(bucket.finding_count);
                sev_sum += bucket.severity_sum;
                sev_count = sev_count.saturating_add(bucket.severity_count);
                unattributed = unattributed.saturating_add(bucket.unattributed_count);
                for &sid in &bucket.source_ids {
                    if let Some(name) = self.source_table.get(sid as usize) {
                        source_types.insert(name.clone());
                    }
                }
                if b_start >= min_full_24h {
                    c24h = c24h.saturating_add(bucket.finding_count);
                }
                if b_start >= min_full_1h {
                    c1h = c1h.saturating_add(bucket.finding_count);
                }
            }
        }

        // Add exact sub-bucket contributions for any straddling boundary bucket.
        if straddle_1h {
            if let Some(ov) = straddles.get(b_1h, &rule_id) {
                c1h = c1h.saturating_add(ov.finding_count);
            }
        }
        if straddle_24h {
            if let Some(ov) = straddles.get(b_24h, &rule_id) {
                c24h = c24h.saturating_add(ov.finding_count);
            }
        }
        if straddle_7d {
            if let Some(ov) = straddles.get(b_7d, &rule_id) {
                c7d = c7d.saturating_add(ov.finding_count);
                sev_sum += ov.severity_sum;
                sev_count = sev_count.saturating_add(ov.severity_count);
                unattributed = unattributed.saturating_add(ov.unattributed_count);
                source_types.extend(ov.source_types.iter().cloned());
            }
        }

        // Clamp window monotonicity defensively (`c1h <= c24h <= c7d`).
        let c24h = c24h.min(c7d);
        let c1h = c1h.min(c24h);

        let avg_severity = if sev_count > 0 && sev_sum.is_finite() {
            sev_sum / (sev_count as f64)
        } else {
            0.0
        };

        let provenance =
            SourceProvenance::from_parts(source_types, c7d > 0 && unattributed == 0);

        let (unique_users, unique_hosts, unique_ips) = if c7d == 0 {
            (0, 0, 0)
        } else if let Some(ent) = rule_state.entities {
            (ent.unique_users, ent.unique_hosts, ent.unique_ips)
        } else {
            (0, 0, 0)
        };

        RuleRollupMetrics {
            rule_id,
            alert_count_1h: c1h.min(i64::MAX as u64) as i64,
            alert_count_24h: c24h.min(i64::MAX as u64) as i64,
            alert_count_7d: c7d.min(i64::MAX as u64) as i64,
            unique_users: unique_users.min(i64::MAX as u64) as i64,
            unique_hosts: unique_hosts.min(i64::MAX as u64) as i64,
            unique_ips: unique_ips.min(i64::MAX as u64) as i64,
            avg_severity,
            provenance,
        }
    }

    /// Snapshot this rollup state into a compact serializable checkpoint.
    /// Returns `None` if no tick has completed yet (`watermark_ms == None`).
    pub fn to_checkpoint(&self) -> Option<TuningRollupCheckpoint> {
        let watermark_ms = self.watermark_ms?;
        let last_full_reconcile_ms = self.last_full_reconcile_ms.unwrap_or(watermark_ms);
        let mut rules: Vec<RuleCheckpointEntry> = self
            .rules
            .iter()
            .map(|(&rule_id, st)| RuleCheckpointEntry {
                rule_id,
                buckets: st
                    .buckets
                    .iter()
                    .map(|(&b_start, b)| {
                        (
                            b_start,
                            CheckpointBucket {
                                finding_count: b.finding_count,
                                severity_sum: b.severity_sum,
                                severity_count: b.severity_count,
                                unattributed_count: b.unattributed_count,
                                source_ids: b.source_ids.clone(),
                            },
                        )
                    })
                    .collect(),
                entities: st.entities.map(|e| CheckpointEntities {
                    unique_users: e.unique_users,
                    unique_hosts: e.unique_hosts,
                    unique_ips: e.unique_ips,
                    refreshed_at_ms: e.refreshed_at_ms,
                }),
                entities_dirty: st.entities_dirty,
            })
            .collect();
        rules.sort_by_key(|r| r.rule_id);
        Some(TuningRollupCheckpoint {
            version: ROLLUP_CHECKPOINT_VERSION,
            bucket_ms: self.config.bucket_ms,
            watermark_ms,
            last_full_reconcile_ms,
            source_table: self.source_table.clone(),
            rules,
        })
    }

    /// Reconstruct a [`TuningRollupState`] from a validated [`TuningRollupCheckpoint`].
    pub fn from_checkpoint(
        checkpoint: TuningRollupCheckpoint,
        config: TuningRollupConfig,
        now_ms: i64,
    ) -> Result<Self, RollupCheckpointError> {
        let expected_bucket_ms = if config.bucket_ms <= 0 {
            DEFAULT_BUCKET_MS
        } else {
            config.bucket_ms.min(WINDOW_1H_MS)
        };
        if checkpoint.version != ROLLUP_CHECKPOINT_VERSION {
            return Err(RollupCheckpointError::VersionMismatch {
                found: checkpoint.version,
                expected: ROLLUP_CHECKPOINT_VERSION,
            });
        }
        if checkpoint.bucket_ms != expected_bucket_ms {
            return Err(RollupCheckpointError::BucketWidthMismatch {
                found: checkpoint.bucket_ms,
                expected: expected_bucket_ms,
            });
        }
        if checkpoint.watermark_ms > now_ms {
            return Err(RollupCheckpointError::WatermarkInFuture {
                watermark_ms: checkpoint.watermark_ms,
                now_ms,
            });
        }
        if now_ms.saturating_sub(checkpoint.watermark_ms) >= WINDOW_7D_MS {
            return Err(RollupCheckpointError::WatermarkStale {
                watermark_ms: checkpoint.watermark_ms,
                now_ms,
            });
        }

        let mut state = Self::new(config);
        let source_len = checkpoint.source_table.len();
        state.source_table = checkpoint.source_table;
        for (idx, name) in state.source_table.iter().enumerate() {
            if let Ok(id) = u16::try_from(idx) {
                state.source_index.insert(name.clone(), id);
            }
        }

        let min_retained_bucket_ms =
            bucket_floor_ms(now_ms.saturating_sub(WINDOW_7D_MS), state.config.bucket_ms);
        let cutoff_7d_ms = now_ms.saturating_sub(WINDOW_7D_MS);
        for entry in checkpoint.rules {
            let mut rule_state = RuleBucketState {
                buckets: BTreeMap::new(),
                entities: entry.entities.map(|e| CachedDistinctEntities {
                    unique_users: e.unique_users,
                    unique_hosts: e.unique_hosts,
                    unique_ips: e.unique_ips,
                    refreshed_at_ms: e.refreshed_at_ms.min(now_ms),
                }),
                entities_dirty: entry.entities_dirty,
            };
            let mut evicted_expired_bucket = false;
            for (b_start, b) in entry.buckets {
                if !b.severity_sum.is_finite() {
                    return Err(RollupCheckpointError::InvalidSeveritySum);
                }
                for &sid in &b.source_ids {
                    if (sid as usize) >= source_len {
                        return Err(RollupCheckpointError::InvalidSourceIndex { index: sid });
                    }
                }
                if b.finding_count == 0 {
                    continue;
                }
                if b_start < min_retained_bucket_ms {
                    evicted_expired_bucket = true;
                    continue;
                }
                let aligned = bucket_floor_ms(b_start, state.config.bucket_ms);
                rule_state.buckets.insert(
                    aligned,
                    CompactBucket {
                        finding_count: b.finding_count,
                        severity_sum: b.severity_sum,
                        severity_count: b.severity_count,
                        unattributed_count: b.unattributed_count,
                        source_ids: b.source_ids,
                    },
                );
            }
            if !rule_state.buckets.is_empty() {
                let straddles_7d_tail = rule_state.buckets.contains_key(&min_retained_bucket_ms)
                    && cutoff_7d_ms > min_retained_bucket_ms;
                if evicted_expired_bucket || straddles_7d_tail {
                    rule_state.entities_dirty = true;
                    // Force immediate post-restart refresh on the first tick after eviction
                    // while retaining the last-known entity counts if that query transiently fails.
                    if let Some(ref mut ent) = rule_state.entities {
                        let max_cd = state
                            .config
                            .entity_refresh_interval_ms
                            .max(state.config.high_volume_entity_refresh_interval_ms)
                            .max(0);
                        ent.refreshed_at_ms =
                            ent.refreshed_at_ms.min(now_ms.saturating_sub(max_cd));
                    }
                }
                state.rules.insert(entry.rule_id, rule_state);
            }
        }

        state.watermark_ms = Some(checkpoint.watermark_ms);
        state.last_full_reconcile_ms = Some(checkpoint.last_full_reconcile_ms.min(now_ms));
        Ok(state)
    }

    /// Persist the current checkpoint atomically (temp file + `sync_all` + `rename`).
    pub fn save_checkpoint_atomic(&self, path: &Path) -> Result<bool, RollupCheckpointError> {
        let Some(checkpoint) = self.to_checkpoint() else {
            return Ok(false);
        };
        checkpoint.save_atomic(path)?;
        Ok(true)
    }

    /// Load and validate a persisted checkpoint from `path`.
    pub fn load_checkpoint(
        path: &Path,
        config: TuningRollupConfig,
        now_ms: i64,
    ) -> Result<Self, RollupCheckpointError> {
        let checkpoint = TuningRollupCheckpoint::load_file(path)?;
        Self::from_checkpoint(checkpoint, config, now_ms)
    }
}

fn resolve_bucket_sources<'a>(ids: &[u16], table: &'a [String]) -> BTreeSet<&'a str> {
    ids.iter()
        .filter_map(|&sid| table.get(sid as usize).map(String::as_str))
        .collect()
}

fn buckets_equal_canonical(
    a: &BTreeMap<i64, CompactBucket>,
    a_table: &[String],
    b: &BTreeMap<i64, CompactBucket>,
    b_table: &[String],
) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for ((ka, va), (kb, vb)) in a.iter().zip(b.iter()) {
        if ka != kb
            || va.finding_count != vb.finding_count
            || va.severity_count != vb.severity_count
            || va.unattributed_count != vb.unattributed_count
            || va.severity_sum.to_bits() != vb.severity_sum.to_bits()
            || resolve_bucket_sources(&va.source_ids, a_table)
                != resolve_bucket_sources(&vb.source_ids, b_table)
        {
            return false;
        }
    }
    true
}

fn buckets_match_incoming(
    existing: &BTreeMap<i64, CompactBucket>,
    source_table: &[String],
    incoming: &BTreeMap<i64, TuningSignalBucketRow>,
) -> bool {
    if existing.len() != incoming.len() {
        return false;
    }
    for ((ka, va), (kb, vb)) in existing.iter().zip(incoming.iter()) {
        if ka != kb
            || va.finding_count != vb.finding_count
            || va.severity_count != vb.severity_count
            || va.unattributed_count != vb.unattributed_count
            || va.severity_sum.to_bits() != vb.severity_sum.to_bits()
        {
            return false;
        }
        let existing_sources = resolve_bucket_sources(&va.source_ids, source_table);
        if existing_sources.len() != vb.source_types.len()
            || !vb.source_types.iter().all(|s| existing_sources.contains(s.as_str()))
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL;

    fn mk_bucket(
        rule_id: Uuid,
        bucket_start_ms: i64,
        count: u64,
        sev_sum: f64,
        sev_count: u64,
        sources: &[&str],
        unattributed_count: u64,
    ) -> TuningSignalBucketRow {
        TuningSignalBucketRow {
            rule_id,
            bucket_start_ms,
            finding_count: count,
            severity_sum: sev_sum,
            severity_count: sev_count,
            source_types: sources.iter().map(|s| s.to_string()).collect(),
            unattributed_count,
        }
    }

    #[test]
    fn parse_origin_source_list_handles_json_arrays_csv_empty_and_unresolved() {
        let (set, unattr) = parse_origin_source_list(r#"["AWS_CloudTrail", "okta"]"#);
        assert!(!unattr);
        assert_eq!(
            set,
            BTreeSet::from(["aws_cloudtrail".to_string(), "okta".to_string()])
        );

        let (set, unattr) = parse_origin_source_list("windows_security, sysmon");
        assert!(!unattr);
        assert_eq!(
            set,
            BTreeSet::from(["sysmon".to_string(), "windows_security".to_string()])
        );

        let (set, unattr) = parse_origin_source_list("");
        assert!(unattr);
        assert!(set.is_empty());

        let (set, unattr) = parse_origin_source_list("[]");
        assert!(unattr);
        assert!(set.is_empty());

        let (set, unattr) =
            parse_origin_source_list(&format!(r#"["okta", "{UNRESOLVED_SOURCE_SENTINEL}"]"#));
        assert!(unattr, "unresolved sentinel must mark bucket unattributed");
        assert!(set.contains("okta"));
        assert!(set.contains(UNRESOLVED_SOURCE_SENTINEL));

        let (set, unattr) = parse_origin_source_list(r#"["okta", ""]"#);
        assert!(unattr, "empty element must fail closed");
        assert!(set.contains("okta"));
    }

    #[test]
    fn exact_1h_24h_7d_counts_and_straddle_override_resolution() {
        let mut state = TuningRollupState::new(TuningRollupConfig::default());
        let rule_id = Uuid::now_v7();
        // Aligned base at 12:00:00 UTC, tick at 12:03:00 (not aligned to 5m!).
        let aligned_base: i64 = 1_760_000_000_000 / DEFAULT_BUCKET_MS * DEFAULT_BUCKET_MS;
        let now_ms = aligned_base + 180_000; // +3m inside bucket [aligned_base, aligned_base + 5m)

        let plan = state.plan_tick(now_ms);
        assert!(plan.is_full_bootstrap());

        let b_1h = bucket_floor_ms(now_ms - WINDOW_1H_MS, DEFAULT_BUCKET_MS);
        let b_24h = bucket_floor_ms(now_ms - WINDOW_24H_MS, DEFAULT_BUCKET_MS);
        let b_7d = bucket_floor_ms(now_ms - WINDOW_7D_MS, DEFAULT_BUCKET_MS);

        let apply = state.apply_buckets(
            &plan,
            vec![
                // Strictly inside 1h
                mk_bucket(rule_id, aligned_base, 10, 40.0, 10, &["okta"], 0),
                // Straddling 1h boundary (say 4 inside 1h, 6 outside 1h -> 10 total in bucket)
                mk_bucket(rule_id, b_1h, 10, 30.0, 10, &["okta"], 0),
                // Strictly inside 24h (outside 1h)
                mk_bucket(rule_id, aligned_base - 2 * WINDOW_1H_MS, 25, 75.0, 25, &["okta"], 0),
                // Straddling 24h boundary (say 3 inside 24h, 7 outside -> 10 total)
                mk_bucket(rule_id, b_24h, 10, 20.0, 10, &["aws_cloudtrail"], 0),
                // Strictly inside 7d (outside 24h)
                mk_bucket(rule_id, aligned_base - 3 * WINDOW_24H_MS, 40, 80.0, 40, &["sysmon"], 0),
                // Straddling 7d boundary (say 2 inside 7d with sysmon, 8 expired outside with legacy)
                mk_bucket(rule_id, b_7d, 10, 50.0, 10, &["sysmon", "expired_src"], 0),
            ],
        );

        let straddles = state.straddle_queries(now_ms);
        assert_eq!(straddles.len(), 3, "all three straddling buckets are non-empty");

        let mut overrides = StraddleOverrides::new();
        overrides.insert_bucket(
            b_1h,
            vec![TuningSignalWindowTotals {
                rule_id,
                finding_count: 4,
                severity_sum: 12.0,
                severity_count: 4,
                source_types: BTreeSet::from(["okta".to_string()]),
                unattributed_count: 0,
            }],
        );
        overrides.insert_bucket(
            b_24h,
            vec![TuningSignalWindowTotals {
                rule_id,
                finding_count: 3,
                severity_sum: 6.0,
                severity_count: 3,
                source_types: BTreeSet::from(["aws_cloudtrail".to_string()]),
                unattributed_count: 0,
            }],
        );
        overrides.insert_bucket(
            b_7d,
            vec![TuningSignalWindowTotals {
                rule_id,
                finding_count: 2,
                severity_sum: 4.0,
                severity_count: 2,
                source_types: BTreeSet::from(["sysmon".to_string()]),
                unattributed_count: 0,
            }],
        );

        let ent_plan = state.plan_entity_refresh(now_ms, &apply);
        assert!(matches!(ent_plan, EntityRefreshPlan::All { .. }));
        state.apply_distinct_entities(
            now_ms,
            &ent_plan,
            vec![TuningSignalDistinctEntities {
                rule_id,
                unique_users: 12,
                unique_hosts: 7,
                unique_ips: 19,
            }],
        );

        let m = state.compute_rule_metrics(rule_id, now_ms, &overrides);
        // 1h: 10 (aligned_base) + 4 (straddle b_1h) = 14
        assert_eq!(m.alert_count_1h, 14);
        // 24h: 10 + 10 (full b_1h) + 25 (-2h) + 3 (straddle b_24h) = 48
        assert_eq!(m.alert_count_24h, 48);
        // 7d: 10 + 10 + 25 + 10 (full b_24h) + 40 (-3d) + 2 (straddle b_7d) = 97
        assert_eq!(m.alert_count_7d, 97);
        assert_eq!(m.unique_users, 12);
        assert_eq!(m.unique_hosts, 7);
        assert_eq!(m.unique_ips, 19);
        // avg_severity over 7d: (40 + 30 + 75 + 20 + 80 + 4) / 97 = 249 / 97
        assert!((m.avg_severity - (249.0 / 97.0)).abs() < 1e-9);
        // Provenance must exclude `expired_src` from the expired half of b_7d!
        assert!(m.provenance.is_complete());
        assert_eq!(
            m.provenance.source_types(),
            &["aws_cloudtrail", "okta", "sysmon"]
        );
    }

    #[test]
    fn incremental_ticks_replace_overlap_idempotently_and_expire_old_buckets() {
        let mut state = TuningRollupState::new(TuningRollupConfig::default());
        let rule_id = Uuid::now_v7();
        let t0: i64 = (1_760_000_000_000 / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;

        // Bootstrap at t0 with one bucket at t0 - 5m and one at t0 - 7d + 5m.
        let p0 = state.plan_tick(t0);
        assert!(p0.is_full_bootstrap());
        let a0 = state.apply_buckets(
            &p0,
            vec![
                mk_bucket(rule_id, t0 - DEFAULT_BUCKET_MS, 5, 20.0, 5, &["okta"], 0),
                mk_bucket(
                    rule_id,
                    t0 - WINDOW_7D_MS + DEFAULT_BUCKET_MS,
                    100,
                    300.0,
                    100,
                    &["aws_cloudtrail"],
                    0,
                ),
            ],
        );
        let ep0 = state.plan_entity_refresh(t0, &a0);
        state.apply_distinct_entities(
            t0,
            &ep0,
            vec![TuningSignalDistinctEntities {
                rule_id,
                unique_users: 4,
                unique_hosts: 2,
                unique_ips: 3,
            }],
        );
        assert_eq!(
            state
                .compute_rule_metrics(rule_id, t0, &StraddleOverrides::new())
                .alert_count_7d,
            105
        );

        // Tick 2 at t0 + 5m: incremental delta rescans `[t0 - 90m, t0 + 5m]` so late-arriving
        // findings delayed behind their original event_time_ms land in `alert_count_1h`!
        let t1 = t0 + DEFAULT_BUCKET_MS;
        let p1 = state.plan_tick(t1);
        assert_eq!(
            p1,
            TickPlan::IncrementalDelta {
                scan_start_ms: t0 - DEFAULT_OVERLAP_MS,
                end_ms: t1,
            }
        );
        let a1 = state.apply_buckets(
            &p1,
            vec![
                mk_bucket(rule_id, t0 - DEFAULT_BUCKET_MS, 7, 28.0, 7, &["okta"], 0),
                mk_bucket(rule_id, t0, 3, 15.0, 3, &["okta"], 0),
                // Late finding delayed 35m behind its event_time_ms!
                mk_bucket(rule_id, t0 - 35 * 60_000, 2, 10.0, 2, &["okta"], 0),
            ],
        );
        assert!(!a1.was_full_bootstrap);
        assert!(a1.changed_rules.contains(&rule_id));
        assert!(a1.expired_rules.is_empty());

        let m1 = state.compute_rule_metrics(rule_id, t1, &StraddleOverrides::new());
        // Must be 7 + 3 + 2 = 12 in 1h, and 100 + 12 = 112 in 7d (ZERO double-counting!).
        assert_eq!(m1.alert_count_1h, 12);
        assert_eq!(m1.alert_count_7d, 112);

        // Tick 3 at t0 + 10m: bucket `t0 - 7d + 5m` expires cleanly while the 90m overlap
        // retains the 3 recent buckets unchanged!
        let t2 = t0 + 2 * DEFAULT_BUCKET_MS;
        let p2 = state.plan_tick(t2);
        assert!(matches!(p2, TickPlan::IncrementalDelta { .. }));
        let a2 = state.apply_buckets(
            &p2,
            vec![
                mk_bucket(rule_id, t0 - 35 * 60_000, 2, 10.0, 2, &["okta"], 0),
                mk_bucket(rule_id, t0 - DEFAULT_BUCKET_MS, 7, 28.0, 7, &["okta"], 0),
                mk_bucket(rule_id, t0, 3, 15.0, 3, &["okta"], 0),
            ],
        );
        assert!(a2.expired_rules.contains(&rule_id));
        let m2 = state.compute_rule_metrics(rule_id, t2, &StraddleOverrides::new());
        assert_eq!(m2.alert_count_7d, 12);
        assert_eq!(m2.provenance.source_types(), &["okta"]);
    }

    #[test]
    fn entity_refresh_enforces_per_rule_normal_and_high_volume_cooldowns() {
        let cfg = TuningRollupConfig {
            entity_refresh_interval_ms: 15 * 60 * 1_000,
            high_volume_finding_threshold: 100_000,
            high_volume_entity_refresh_interval_ms: 30 * 60 * 1_000,
            ..Default::default()
        };
        let mut state = TuningRollupState::new(cfg);
        let noisy_rule = Uuid::now_v7();
        let normal_rule = Uuid::now_v7();
        let t0: i64 = (1_760_000_000_000 / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;

        let p0 = state.plan_tick(t0);
        let a0 = state.apply_buckets(
            &p0,
            vec![
                mk_bucket(noisy_rule, t0 - DEFAULT_BUCKET_MS, 250_000, 750_000.0, 250_000, &["dns"], 0),
                mk_bucket(normal_rule, t0 - DEFAULT_BUCKET_MS, 10, 40.0, 10, &["okta"], 0),
            ],
        );
        let ep0 = state.plan_entity_refresh(t0, &a0);
        assert!(matches!(ep0, EntityRefreshPlan::All { .. }));
        state.apply_distinct_entities(
            t0,
            &ep0,
            vec![
                TuningSignalDistinctEntities {
                    rule_id: noisy_rule,
                    unique_users: 500,
                    unique_hosts: 400,
                    unique_ips: 300,
                },
                TuningSignalDistinctEntities {
                    rule_id: normal_rule,
                    unique_users: 2,
                    unique_hosts: 2,
                    unique_ips: 2,
                },
            ],
        );

        // +5m: BOTH rules get new findings, but BOTH are inside their cooldown (15m / 30m) ->
        // ZERO 7-day entity rescan on this 5-minute tick!
        let t1 = t0 + DEFAULT_BUCKET_MS;
        let p1 = state.plan_tick(t1);
        let a1 = state.apply_buckets(
            &p1,
            vec![
                mk_bucket(noisy_rule, t0 - DEFAULT_BUCKET_MS, 250_000, 750_000.0, 250_000, &["dns"], 0),
                mk_bucket(noisy_rule, t0, 5_000, 15_000.0, 5_000, &["dns"], 0),
                mk_bucket(normal_rule, t0 - DEFAULT_BUCKET_MS, 10, 40.0, 10, &["okta"], 0),
                mk_bucket(normal_rule, t0, 1, 4.0, 1, &["okta"], 0),
            ],
        );
        assert_eq!(state.plan_entity_refresh(t1, &a1), EntityRefreshPlan::None);

        // +15m: Normal rule's 15m cooldown elapsed -> ONLY normal_rule refreshes (noisy stays throttled)!
        let t_15m = t0 + 15 * 60 * 1_000;
        let p_15m = state.plan_tick(t_15m);
        let a_15m = state.apply_buckets(
            &p_15m,
            vec![
                mk_bucket(noisy_rule, t0 - DEFAULT_BUCKET_MS, 250_000, 750_000.0, 250_000, &["dns"], 0),
                mk_bucket(noisy_rule, t0, 5_000, 15_000.0, 5_000, &["dns"], 0),
                mk_bucket(normal_rule, t0 - DEFAULT_BUCKET_MS, 10, 40.0, 10, &["okta"], 0),
                mk_bucket(normal_rule, t0, 1, 4.0, 1, &["okta"], 0),
            ],
        );
        let ep_15m = state.plan_entity_refresh(t_15m, &a_15m);
        assert_eq!(
            ep_15m,
            EntityRefreshPlan::Rules {
                start_ms: t_15m - WINDOW_7D_MS,
                end_ms: t_15m,
                rule_ids: vec![normal_rule],
            }
        );
        state.apply_distinct_entities(
            t_15m,
            &ep_15m,
            vec![TuningSignalDistinctEntities {
                rule_id: normal_rule,
                unique_users: 3,
                unique_hosts: 2,
                unique_ips: 2,
            }],
        );

        // +30m: Even with ZERO new findings since +15m, noisy_rule's deferred `entities_dirty`
        // flag triggers its refresh now that its 30m cooldown elapsed (normal_rule stays clean!).
        let t2 = t0 + 30 * 60 * 1_000;
        let p2 = state.plan_tick(t2);
        let a2 = state.apply_buckets(
            &p2,
            vec![
                mk_bucket(noisy_rule, t0 - DEFAULT_BUCKET_MS, 250_000, 750_000.0, 250_000, &["dns"], 0),
                mk_bucket(noisy_rule, t0, 5_000, 15_000.0, 5_000, &["dns"], 0),
                mk_bucket(normal_rule, t0 - DEFAULT_BUCKET_MS, 10, 40.0, 10, &["okta"], 0),
                mk_bucket(normal_rule, t0, 1, 4.0, 1, &["okta"], 0),
            ],
        );
        assert!(a2.changed_rules.is_empty());
        let ep2 = state.plan_entity_refresh(t2, &a2);
        assert_eq!(
            ep2,
            EntityRefreshPlan::Rules {
                start_ms: t2 - WINDOW_7D_MS,
                end_ms: t2,
                rule_ids: vec![noisy_rule],
            }
        );
    }

    #[test]
    fn checkpoint_roundtrip_restart_recovery_eviction_dirty_and_compact_size() {
        let dir = std::env::temp_dir().join(format!("nano_tuning_ckpt_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let ckpt_path = dir.join("tuning_rollup_checkpoint.zbin");

        let rule_id = Uuid::now_v7();
        let t0: i64 = (1_760_000_000_000 / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let mut state = TuningRollupState::new(TuningRollupConfig::default());
        let p0 = state.plan_tick(t0);
        let a0 = state.apply_buckets(
            &p0,
            vec![
                mk_bucket(rule_id, t0 - DEFAULT_BUCKET_MS, 42, 168.0, 42, &["okta"], 0),
                // Expiring bucket near 7d tail: will be evicted when restarted 15m later!
                mk_bucket(
                    rule_id,
                    t0 - WINDOW_7D_MS + DEFAULT_BUCKET_MS,
                    10,
                    30.0,
                    10,
                    &["aws_cloudtrail"],
                    0,
                ),
            ],
        );
        let ep0 = state.plan_entity_refresh(t0, &a0);
        state.apply_distinct_entities(
            t0,
            &ep0,
            vec![TuningSignalDistinctEntities {
                rule_id,
                unique_users: 9,
                unique_hosts: 4,
                unique_ips: 6,
            }],
        );
        assert!(state.save_checkpoint_atomic(&ckpt_path).unwrap());

        // Simulated restart 15 minutes later -> loads checkpoint, evicts expired 7d bucket,
        // marks rule dirty for immediate entity refresh (Finding #7), & schedules incremental delta!
        let t_restart = t0 + 15 * 60 * 1_000;
        let restored =
            TuningRollupState::load_checkpoint(&ckpt_path, TuningRollupConfig::default(), t_restart)
                .expect("valid checkpoint must restore cleanly");
        assert_eq!(restored.watermark_ms(), Some(t0));
        assert_eq!(
            restored.plan_tick(t_restart),
            TickPlan::IncrementalDelta {
                scan_start_ms: t0 - DEFAULT_OVERLAP_MS,
                end_ms: t_restart,
            }
        );
        let m = restored.compute_rule_metrics(rule_id, t_restart, &StraddleOverrides::new());
        assert_eq!(m.alert_count_1h, 42);
        assert_eq!(m.alert_count_7d, 42, "expired 7d bucket must be evicted on load");
        assert_eq!(m.unique_users, 9);
        // Even with zero new findings on post-restart tick, eviction on load forces entity refresh!
        assert!(
            matches!(
                restored.plan_entity_refresh(t_restart, &BucketApplyReport::default()),
                EntityRefreshPlan::All { .. } | EntityRefreshPlan::Rules { .. }
            ),
            "evicting expired buckets on checkpoint load must mark rule dirty for entity refresh"
        );

        // Stale checkpoint (>= 7d old) must be rejected so caller performs clean full bootstrap.
        let stale_err = TuningRollupState::load_checkpoint(
            &ckpt_path,
            TuningRollupConfig::default(),
            t0 + WINDOW_7D_MS,
        );
        assert!(matches!(stale_err, Err(RollupCheckpointError::WatermarkStale { .. })));

        // Clock skew backwards (watermark > now_ms) must be rejected.
        let skew_err = TuningRollupState::load_checkpoint(
            &ckpt_path,
            TuningRollupConfig::default(),
            t0 - 1_000,
        );
        assert!(matches!(
            skew_err,
            Err(RollupCheckpointError::WatermarkInFuture { .. })
        ));

        // Corrupt bytes (including legacy v1 JSON) must fail cleanly so caller falls back to full bootstrap.
        std::fs::write(&ckpt_path, b"{truncated-json").unwrap();
        let corrupt_err = TuningRollupState::load_checkpoint(
            &ckpt_path,
            TuningRollupConfig::default(),
            t_restart,
        );
        assert!(matches!(
            corrupt_err,
            Err(RollupCheckpointError::Corrupt(_))
        ));

        // Verify compact binary+gzip checkpoint size for 200 active rules x 2,016 buckets
        // (403,200 buckets -> must stay well under 2 MiB instead of ~47 MiB JSON!).
        let mut dense = TuningRollupState::new(TuningRollupConfig::default());
        let mut dense_rows = Vec::with_capacity(200 * 2_016);
        let dense_rules: Vec<Uuid> = (0..200).map(|_| Uuid::now_v7()).collect();
        for &rid in &dense_rules {
            for b in 0..2_016i64 {
                dense_rows.push(mk_bucket(
                    rid,
                    t0 - b * DEFAULT_BUCKET_MS,
                    (b as u64 % 17) + 1,
                    ((b as u64 % 17) + 1) as f64 * 3.0,
                    (b as u64 % 17) + 1,
                    &["okta", "aws_cloudtrail"],
                    0,
                ));
            }
        }
        let pd = dense.plan_tick(t0);
        dense.apply_buckets(&pd, dense_rows);
        let dense_path = dir.join("dense_200_rules.zbin");
        assert!(dense.save_checkpoint_atomic(&dense_path).unwrap());
        let file_bytes = std::fs::metadata(&dense_path).unwrap().len();
        assert!(
            file_bytes < 2 * 1024 * 1024,
            "200-rule x 2016-bucket compressed checkpoint should be < 2 MiB, got {file_bytes} bytes"
        );
        let restored_dense =
            TuningRollupState::load_checkpoint(&dense_path, TuningRollupConfig::default(), t0)
                .unwrap();
        assert_eq!(restored_dense.tracked_rule_count(), 200);
        assert_eq!(restored_dense.total_bucket_count(), 200 * 2_016);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn provenance_is_strictly_fail_closed_for_empty_and_mixed_unattributed_rules() {
        let mut state = TuningRollupState::new(TuningRollupConfig::default());
        let rule_empty = Uuid::now_v7();
        let rule_mixed = Uuid::now_v7();
        let rule_clean = Uuid::now_v7();
        let t0: i64 = (1_760_000_000_000 / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let p0 = state.plan_tick(t0);
        state.apply_buckets(
            &p0,
            vec![
                mk_bucket(rule_mixed, t0 - DEFAULT_BUCKET_MS, 5, 20.0, 5, &["okta"], 1),
                mk_bucket(rule_clean, t0 - DEFAULT_BUCKET_MS, 5, 20.0, 5, &["okta"], 0),
            ],
        );

        let m_empty = state.compute_rule_metrics(rule_empty, t0, &StraddleOverrides::new());
        assert_eq!(m_empty.alert_count_7d, 0);
        assert!(m_empty.provenance.source_types().is_empty());
        assert!(
            !m_empty.provenance.is_complete(),
            "empty manifest MUST have source_types_complete = false (PG CHECK constraint)"
        );

        let m_mixed = state.compute_rule_metrics(rule_mixed, t0, &StraddleOverrides::new());
        assert_eq!(m_mixed.provenance.source_types(), &["okta"]);
        assert!(
            !m_mixed.provenance.is_complete(),
            "any unattributed finding must mark provenance incomplete"
        );

        let m_clean = state.compute_rule_metrics(rule_clean, t0, &StraddleOverrides::new());
        assert_eq!(m_clean.provenance.source_types(), &["okta"]);
        assert!(m_clean.provenance.is_complete());
    }

    #[test]
    fn periodic_reconcile_and_clock_skew_trigger_full_bootstrap() {
        let mut state = TuningRollupState::new(TuningRollupConfig::default());
        let t0: i64 = (1_760_000_000_000 / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let p0 = state.plan_tick(t0);
        state.apply_buckets(&p0, Vec::new());

        // Normal +5m tick -> incremental
        assert!(matches!(
            state.plan_tick(t0 + DEFAULT_BUCKET_MS),
            TickPlan::IncrementalDelta { .. }
        ));
        // Clock skew backwards -> full bootstrap
        assert!(state.plan_tick(t0 - 1).is_full_bootstrap());
        // Periodic full reconcile after 6h -> full bootstrap
        assert!(state
            .plan_tick(t0 + DEFAULT_FULL_RECONCILE_INTERVAL_MS)
            .is_full_bootstrap());
    }

    #[test]
    fn staged_tick_is_atomic_preserves_entities_on_6h_reconcile_and_evicts_unknown_rules() {
        let mut state = TuningRollupState::new(TuningRollupConfig::default());
        let rule_keep = Uuid::now_v7();
        let rule_archive = Uuid::now_v7();
        let rule_phantom = Uuid::now_v7();
        let t0: i64 = (1_760_000_000_000 / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;

        let known_initial: HashSet<Uuid> = [rule_keep, rule_archive].into_iter().collect();
        let p0 = state.plan_tick(t0);
        let staged0 = state.stage_tick(
            p0,
            vec![
                mk_bucket(rule_keep, t0 - DEFAULT_BUCKET_MS, 250_000, 750_000.0, 250_000, &["dns"], 0),
                mk_bucket(rule_archive, t0 - DEFAULT_BUCKET_MS, 5, 20.0, 5, &["okta"], 0),
                mk_bucket(rule_phantom, t0 - DEFAULT_BUCKET_MS, 999, 999.0, 999, &["crowdstrike"], 0),
            ],
            Some(known_initial.clone()),
        );
        // Dropping a staged tick (simulating mid-tick query error) leaves state untouched!
        drop(staged0);
        assert_eq!(state.watermark_ms(), None);
        assert_eq!(state.tracked_rule_count(), 0);

        // Now stage and commit cleanly.
        let staged0 = state.stage_tick(
            p0,
            vec![
                mk_bucket(rule_keep, t0 - DEFAULT_BUCKET_MS, 250_000, 750_000.0, 250_000, &["dns"], 0),
                mk_bucket(rule_archive, t0 - DEFAULT_BUCKET_MS, 5, 20.0, 5, &["okta"], 0),
                mk_bucket(rule_phantom, t0 - DEFAULT_BUCKET_MS, 999, 999.0, 999, &["crowdstrike"], 0),
            ],
            Some(known_initial),
        );
        state.commit_staged_tick(
            staged0,
            vec![
                TuningSignalDistinctEntities {
                    rule_id: rule_keep,
                    unique_users: 420,
                    unique_hosts: 310,
                    unique_ips: 210,
                },
                TuningSignalDistinctEntities {
                    rule_id: rule_archive,
                    unique_users: 2,
                    unique_hosts: 1,
                    unique_ips: 1,
                },
            ],
        );
        assert_eq!(state.tracked_rule_count(), 2, "phantom UUID must be filtered out");

        // 6h periodic full reconcile: `rule_archive` was archived in PG; `rule_keep`'s
        // 7d buckets are UNCHANGED -> its CachedDistinctEntities MUST be preserved with ZERO refresh!
        let t_6h = t0 + DEFAULT_FULL_RECONCILE_INTERVAL_MS;
        let p_reconcile = state.plan_tick(t_6h);
        assert!(p_reconcile.is_full_bootstrap());
        let known_after_archive: HashSet<Uuid> = [rule_keep].into_iter().collect();
        let staged_reconcile = state.stage_tick(
            p_reconcile,
            vec![
                mk_bucket(rule_keep, t0 - DEFAULT_BUCKET_MS, 250_000, 750_000.0, 250_000, &["dns"], 0),
                mk_bucket(rule_archive, t0 - DEFAULT_BUCKET_MS, 5, 20.0, 5, &["okta"], 0),
            ],
            Some(known_after_archive),
        );
        assert_eq!(
            staged_reconcile.entity_refresh(),
            &EntityRefreshPlan::None,
            "6h reconcile must preserve valid CachedDistinctEntities for unchanged rules"
        );
        state.commit_staged_tick(staged_reconcile, Vec::new());
        assert_eq!(state.tracked_rule_count(), 1, "archived rule must be evicted");
        let m_keep = state.compute_rule_metrics(rule_keep, t_6h, &StraddleOverrides::new());
        assert_eq!(m_keep.unique_users, 420);
        assert_eq!(m_keep.unique_hosts, 310);
        assert_eq!(m_keep.unique_ips, 210);
    }
}
