// SPDX-License-Identifier: AGPL-3.0-or-later

//! Native OpenTelemetry (OTLP) Storage Engine (`OtelStore`) for `nanostore` (NAN-6022).
//!
//! Compact on-disk Zstd-compressed columnar/chunked segment storage under `<data_dir>/otel/`
//! (`spans/` and `metrics/`) with crash-safe atomic manifests (`temp -> sync_all -> rename ->
//! sync_dir`), lock-free `ArcSwap` reader snapshots, per-segment + per-chunk `BinaryFuse8`
//! (`FuseFilter`) `trace_id` filters for sub-millisecond trace waterfall lookups, and zero
//! ClickHouse / Tempo / Prometheus dependency.
//!
//! Zero `unsafe` blocks.

use crate::storage::filter::FuseFilter;
use crate::storage::live_store::{CompiledGdprRules, GdprErasureRule, GdprRecordOutcome};
use crate::storage::object_store::ObjectStore;
use crate::storage::{
    zstd_decode_stream_bounded, zstd_decompress_bounded, DEFAULT_ZSTD_LEVEL,
    MAX_DECOMPRESSED_CHUNK_BYTES,
};
use anyhow::{anyhow, bail, Context, Result};
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering as AtomicOrdering};
#[cfg(test)]
use std::sync::OnceLock;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, UNIX_EPOCH};
use xxhash_rust::xxh3::xxh3_64_with_seed;

/// Magic header for native OTel span segment files (`NANOOTSP`).
pub const OTEL_SPAN_SEG_MAGIC: [u8; 8] = *b"NANOOTSP";
/// Magic header for native OTel metric segment files (`NANOOTMT`).
pub const OTEL_METRIC_SEG_MAGIC: [u8; 8] = *b"NANOOTMT";
/// Legacy v1 binary format version (pre-tenant_id columns; supported on read).
const OTEL_SEG_FORMAT_VERSION_V1: u32 = 1;
/// Current binary format version for native OTel segment files (includes `tenant_id` column).
pub const OTEL_SEG_FORMAT_VERSION: u32 = 2;
/// Manifest schema version for `<data_dir>/otel/{spans,metrics}/manifest.json`.
pub const OTEL_MANIFEST_VERSION: u32 = 1;
/// Default tenant scope stamped when no `X-Tenant-Id` is provided.
pub const DEFAULT_OTEL_TENANT_ID: &str = "default";

/// Rows per span chunk inside an `.ospan` segment file (balances Zstd ratio vs point-lookup I/O).
pub const OTEL_SPAN_CHUNK_ROWS: usize = 2_048;
/// Points per metric chunk inside an `.ometric` segment file.
pub const OTEL_METRIC_CHUNK_ROWS: usize = 4_096;

/// Default span count threshold triggering a batched segment flush from in-memory buffer.
pub const DEFAULT_OTEL_FLUSH_SPANS_THRESHOLD: usize = 4_096;
/// Default metric point threshold triggering a batched segment flush from in-memory buffer.
pub const DEFAULT_OTEL_FLUSH_METRICS_THRESHOLD: usize = 8_192;
/// Hard in-memory buffer ceiling for spans before forcing immediate flush.
pub const DEFAULT_OTEL_MAX_BUFFERED_SPANS: usize = 65_536;
/// Hard in-memory buffer ceiling for metric points before forcing immediate flush.
pub const DEFAULT_OTEL_MAX_BUFFERED_METRICS: usize = 131_072;
/// Default periodic flush interval in seconds for buffered OTLP spans/metrics.
pub const DEFAULT_OTEL_FLUSH_INTERVAL_SECS: u64 = 5;
/// Default small-segment count threshold triggering OTel segment compaction.
pub const DEFAULT_OTEL_COMPACT_THRESHOLD: usize = 8;
/// Target max span rows per compacted `.ospan` segment.
pub const DEFAULT_OTEL_COMPACT_TARGET_SPAN_ROWS: usize = 65_536;
/// Target max metric points per compacted `.ometric` segment.
pub const DEFAULT_OTEL_COMPACT_TARGET_METRIC_ROWS: usize = 131_072;
/// Default dedicated OTel disk cap (`10 GiB`; `0` disables FIFO byte cap).
pub const DEFAULT_MAX_OTEL_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// Default local mirror cache byte cap for synced remote OTel segments (`1 GiB`; `0` = unlimited, D30-14).
pub const DEFAULT_OTEL_LOCAL_CACHE_MAX_BYTES: u64 = 1024 * 1024 * 1024;

/// Seed for `trace_id` `FuseFilter` hashes.
const OTEL_TRACE_FILTER_SEED: u64 = 0x4F54_454C_5452_4143; // "OTELTRAC"
/// Hard upper bound on a single decompressed segment header (`16 MiB`).
const MAX_OTEL_HEADER_BYTES: usize = 16 * 1024 * 1024;
/// Subdirectory under `<otel_dir>` holding the crash-safe OTel WAL (`otel_wal/otel.wal`, D4).
pub const OTEL_WAL_DIR_NAME: &str = "otel_wal";
/// Append-only CRC32C-framed OTel WAL filename (D4).
pub const OTEL_WAL_FILE_NAME: &str = "otel.wal";
/// 4-byte frame magic prefix (`OTWL`) for durable OTel WAL frames (D4).
pub const OTEL_WAL_MAGIC: [u8; 4] = *b"OTWL";
/// Hard upper bound on a single OTel WAL frame payload (`128 MiB`).
const MAX_OTEL_WAL_FRAME_BYTES: usize = 128 * 1024 * 1024;
/// Default hard byte cap on `otel_wal/otel.wal` before rejecting writes with backpressure
/// (`512 MiB`; `0` disables the cap, Astra P1-28).
pub const DEFAULT_MAX_OTEL_WAL_BYTES: u64 = 512 * 1024 * 1024;
/// Default streaming WAL replay memory/checkpoint chunk budget (`8 MiB`; Astra P1-28).
pub const DEFAULT_OTEL_WAL_REPLAY_CHUNK_BYTES: usize = 8 * 1024 * 1024;
/// Disjoint committed WAL sequence range threshold during clean streaming WAL replay that triggers
/// an atomic remaining-suffix WAL checkpoint before pruning retired prefix ranges (Astra P1-26).
const REPLAY_WAL_SUFFIX_CHECKPOINT_RANGES: usize = 8_192;
/// Bounded maximum purge retries when concurrent flushes or compactions race with GDPR erasure.
const OTEL_GDPR_MAX_PURGE_PASSES: usize = 6;

/// Sentinel stored as the FIRST entry of a capped segment / chunk name list (metric names,
/// services, hosts) marking the list INCOMPLETE (Mythos f039 / f013). Readers MUST treat an
/// overflowed list as "may contain any name" so pruning never yields a false negative.
pub(crate) const OTEL_NAME_LIST_OVERFLOW: &str = "\u{0}nano.name_list_overflow";
/// Per-segment cap on manifest / header name-list entries (incl. the overflow sentinel).
const MAX_OTEL_SEGMENT_NAME_LIST_ENTRIES: usize = 256;
/// Per-segment cap on manifest / header name-list bytes (sum of name lengths).
const MAX_OTEL_SEGMENT_NAME_LIST_BYTES: usize = 16 * 1024;
/// Per-chunk cap on header name-list entries (incl. the overflow sentinel).
const MAX_OTEL_CHUNK_NAME_LIST_ENTRIES: usize = 64;
/// Per-chunk cap on header name-list bytes.
const MAX_OTEL_CHUNK_NAME_LIST_BYTES: usize = 4 * 1024;
/// Max bytes kept for a span chunk's `min_service` / `max_service` range bounds.
const MAX_OTEL_CHUNK_SERVICE_BOUND_BYTES: usize = 1024;
/// Target upper bound on one chunk's uncompressed (bincode) size. Chunks are cut at
/// `OTEL_*_CHUNK_ROWS` rows OR this many bytes, whichever comes first, keeping every chunk well
/// under the reader's `MAX_DECOMPRESSED_CHUNK_BYTES` cap (Mythos f013).
const OTEL_CHUNK_RAW_BYTES_BUDGET: usize = 16 * 1024 * 1024;
/// A single row's JSON column (attributes / resource attributes / events) larger than this is
/// replaced by a truncation marker so one row can never produce an unreadable chunk (f013).
const MAX_OTEL_ROW_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Max bytes of any single plain string field of a stored span / metric row (names, ids,
/// status message, ...). OTLP already caps these at 4 KiB; Vector metric names / tags are not
/// capped upstream. With JSON columns clamped too, one row stays far below the chunk cap (f013).
const MAX_OTEL_ROW_STRING_BYTES: usize = 64 * 1024;
/// Max histogram `bucket_counts` / `explicit_bounds` entries kept per stored metric row.
const MAX_OTEL_ROW_VEC_LEN: usize = 65_536;
/// Attribute key recorded in place of an oversized per-row JSON column.
pub(crate) const OTEL_TRUNCATED_JSON_KEY: &str = "nano.truncated_bytes";
/// Default cap for `service_entities` (matches `SERVICE_ENTITY_CAP`).
pub const DEFAULT_SERVICE_ENTITY_CAP: usize = 100;
/// Hard cumulative heap-byte cap (`128 MiB`) enforced on `scan_spans_for_tenant`,
/// `scan_metrics_for_tenant`, and `get_trace_for_tenant` so wide attribute maps never OOM.
pub const DEFAULT_OTEL_SCAN_MAX_BYTES: usize = 128 * 1024 * 1024;
/// Maximum number of distinct tenant groups compacted in a single `compact_spans` /
/// `compact_metrics` tick so multi-tenant deployments never starve behind 1 tenant per cycle.
const DEFAULT_OTEL_COMPACT_MAX_GROUPS_PER_TICK: usize = 8;
/// Default max decoded header LRU entries for `OtelStore` spans/metrics.
const DEFAULT_OTEL_HEADER_LRU_MAX_ENTRIES: usize = 2_048;
/// Default reservoir sample size for streaming percentile queries (`16 KiB` per reservoir).
const DEFAULT_OTEL_RESERVOIR_CAP: usize = 2_048;
/// Bounded sliding timestamp window for online reset-aware counter rate/sum folding (`1 KiB`).
const ONLINE_COUNTER_WINDOW_CAP: usize = 64;
/// Cardinality caps for bounded OTel trace/service/RUM/infra/metric query accumulators.
const MAX_TRACE_LIST_MAP_ENTRIES: usize = 32_768;
const MAX_TRACE_LIST_KEEP_ENTRIES: usize = 8_192;
const MAX_SERVICES_OVERVIEW_ENTRIES: usize = 10_000;
const MAX_SPARKLINE_BUCKETS_PER_SERVICE: usize = 4_096;
const MAX_SERVICE_ENDPOINTS_MAP_ENTRIES: usize = 8_192;
const MAX_SERVICE_ENDPOINTS_KEEP_ENTRIES: usize = 2_048;
const MAX_INFRA_HOSTS_ENTRIES: usize = 20_000;
const MAX_RUM_PAGES_MAP_ENTRIES: usize = 4_096;
const MAX_RUM_PAGES_KEEP_ENTRIES: usize = 1_024;
const MAX_RUM_RECENT_ERRORS: usize = 20;
const MAX_METRIC_QUERY_GROUPS: usize = 50_000;
const MAX_METRIC_QUERY_SERIES: usize = 50_000;
const MAX_METRIC_BUCKETS_TOTAL: usize = 250_000;

/// Compile-time Castagnoli CRC32C lookup table (reflected polynomial `0x82F63B78`; D4).
const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Compute standard Castagnoli CRC32C checksum (D4).
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

static OTEL_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);
static OTEL_SEG_COUNTER: AtomicU64 = AtomicU64::new(1);

fn default_tenant_id() -> String {
    DEFAULT_OTEL_TENANT_ID.to_string()
}

/// Normalize a tenant identifier for OTel storage & filtering (trimmed ASCII lowercase; empty -> `"default"`).
pub fn normalize_otel_tenant(tenant_id: &str) -> String {
    let trimmed = tenant_id.trim();
    if trimmed.is_empty() {
        DEFAULT_OTEL_TENANT_ID.to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Configuration for [`OtelStore`] buffering, periodic flush, compaction, retention, and byte cap.
fn default_wal_enabled() -> bool {
    true
}

fn default_max_wal_bytes() -> u64 {
    DEFAULT_MAX_OTEL_WAL_BYTES
}

fn default_wal_replay_chunk_bytes() -> usize {
    DEFAULT_OTEL_WAL_REPLAY_CHUNK_BYTES
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelStoreConfig {
    pub flush_spans_threshold: usize,
    pub flush_metrics_threshold: usize,
    pub max_buffered_spans: usize,
    pub max_buffered_metrics: usize,
    pub flush_interval_secs: u64,
    pub compact_threshold: usize,
    pub compact_target_span_rows: usize,
    pub compact_target_metric_rows: usize,
    /// TTL retention in days (`0` = disabled; wired from `--retention-days` / `NANO_OCSF_RETENTION_DAYS`).
    pub retention_days: u32,
    /// Hard FIFO cap on total OTel segment bytes (`0` = disabled; wired from `--max-otel-bytes` / `NANO_OCSF_MAX_OTEL_BYTES`).
    pub max_otel_bytes: u64,
    /// Whether the durable OTel WAL and its exclusive `.wal.lock` are active (default `true`).
    #[serde(default = "default_wal_enabled")]
    pub wal_enabled: bool,
    /// Hard byte cap on `otel_wal/otel.wal` before rejecting new writes with backpressure
    /// (`0` = disabled; default `512 MiB`; wired from `NANO_OCSF_MAX_OTEL_WAL_BYTES`, Astra P1-28).
    #[serde(default = "default_max_wal_bytes")]
    pub max_wal_bytes: u64,
    /// Streaming WAL replay checkpoint chunk budget in bytes (default `8 MiB`; Astra P1-28).
    #[serde(default = "default_wal_replay_chunk_bytes")]
    pub wal_replay_chunk_bytes: usize,
}

impl Default for OtelStoreConfig {
    fn default() -> Self {
        Self {
            flush_spans_threshold: DEFAULT_OTEL_FLUSH_SPANS_THRESHOLD,
            flush_metrics_threshold: DEFAULT_OTEL_FLUSH_METRICS_THRESHOLD,
            max_buffered_spans: DEFAULT_OTEL_MAX_BUFFERED_SPANS,
            max_buffered_metrics: DEFAULT_OTEL_MAX_BUFFERED_METRICS,
            flush_interval_secs: DEFAULT_OTEL_FLUSH_INTERVAL_SECS,
            compact_threshold: DEFAULT_OTEL_COMPACT_THRESHOLD,
            compact_target_span_rows: DEFAULT_OTEL_COMPACT_TARGET_SPAN_ROWS,
            compact_target_metric_rows: DEFAULT_OTEL_COMPACT_TARGET_METRIC_ROWS,
            retention_days: 0,
            // D30-14: enforce 10 GiB default OTel disk cap so unconfigured nodes never fill PVCs.
            max_otel_bytes: DEFAULT_MAX_OTEL_BYTES,
            wal_enabled: true,
            max_wal_bytes: DEFAULT_MAX_OTEL_WAL_BYTES,
            wal_replay_chunk_bytes: DEFAULT_OTEL_WAL_REPLAY_CHUNK_BYTES,
        }
    }
}

impl OtelStoreConfig {
    /// Load OTel buffering, retention, and byte-cap overrides from environment variables.
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(raw) = std::env::var("NANO_OCSF_RETENTION_DAYS") {
            if let Ok(v) = raw.trim().parse::<u32>() {
                cfg.retention_days = v;
            }
        }
        if let Ok(raw) = std::env::var("NANO_OCSF_MAX_OTEL_BYTES") {
            if let Ok(v) = raw.trim().parse::<u64>() {
                cfg.max_otel_bytes = v;
            }
        }
        if let Ok(raw) = std::env::var("NANO_OCSF_OTEL_FLUSH_SECS") {
            if let Ok(v) = raw.trim().parse::<u64>() {
                cfg.flush_interval_secs = v.max(1);
            }
        }
        if let Ok(raw) = std::env::var("NANO_OCSF_OTEL_COMPACT_THRESHOLD") {
            if let Ok(v) = raw.trim().parse::<usize>() {
                cfg.compact_threshold = v.max(2);
            }
        }
        if let Ok(raw) = std::env::var("NANO_OCSF_MAX_OTEL_WAL_BYTES") {
            if let Ok(v) = raw.trim().parse::<u64>() {
                cfg.max_wal_bytes = v;
            }
        }
        if let Ok(raw) = std::env::var("NANO_OCSF_OTEL_WAL_REPLAY_CHUNK_BYTES") {
            if let Ok(v) = raw.trim().parse::<usize>() {
                cfg.wal_replay_chunk_bytes = v.max(4 * 1024);
            }
        }
        cfg
    }
}

/// Startup WAL recovery health and salvage diagnostics returned by
/// [`OtelStore::wal_recovery_health`] (Astra P0-11, P1-26, P1-28).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelWalRecoveryHealth {
    /// `true` iff boot replay finished without interior/complete frame corruption and no
    /// unresolved `otel.wal.corrupt.*` quarantine files remain.
    pub healthy: bool,
    pub valid_frames_replayed: usize,
    pub skipped_already_committed_frames: usize,
    pub spans_replayed: usize,
    pub metrics_replayed: usize,
    pub replay_checkpoints: usize,
    pub had_torn_tail: bool,
    pub corrupt_frames_detected: usize,
    pub quarantined_wal_path: Option<PathBuf>,
    pub error: Option<String>,
}

impl Default for OtelWalRecoveryHealth {
    fn default() -> Self {
        Self {
            healthy: true,
            valid_frames_replayed: 0,
            skipped_already_committed_frames: 0,
            spans_replayed: 0,
            metrics_replayed: 0,
            replay_checkpoints: 0,
            had_torn_tail: false,
            corrupt_frames_detected: 0,
            quarantined_wal_path: None,
            error: None,
        }
    }
}

/// Summary report returned by [`OtelStore::gdpr_erase_tenant`], [`OtelStore::purge_gdpr_erased`],
/// and [`gdpr_erase_remote_otel_objects`] (Astra P0-09 Part B).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelGdprPurgeReport {
    pub pending_spans_dropped: u64,
    pub pending_spans_redacted: u64,
    pub pending_metrics_dropped: u64,
    pub pending_metrics_redacted: u64,
    pub wal_rotated: bool,
    pub span_segments_scanned: usize,
    pub span_segments_rewritten: usize,
    pub span_segments_deleted: usize,
    pub span_segments_unchanged: usize,
    pub span_rows_scanned: u64,
    pub span_rows_dropped: u64,
    pub span_rows_redacted: u64,
    pub metric_segments_scanned: usize,
    pub metric_segments_rewritten: usize,
    pub metric_segments_deleted: usize,
    pub metric_segments_unchanged: usize,
    pub metric_rows_scanned: u64,
    pub metric_rows_dropped: u64,
    pub metric_rows_redacted: u64,
    /// Spans and metric points left in place because a match could be someone else (NAN-6332).
    /// One that is read again in a later pass counts again.
    #[serde(default)]
    pub rows_unclear: u64,
    pub local_files_deleted: usize,
    pub remote_objects_deleted: usize,
    pub verified_clean: bool,
    pub errors: Vec<String>,
}

/// Summary returned by [`OtelStore::flush`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelFlushReport {
    pub spans_flushed: usize,
    pub metrics_flushed: usize,
    pub span_segment_written: bool,
    pub metric_segment_written: bool,
}

/// Summary returned by [`OtelStore::compact_spans`], [`OtelStore::compact_metrics`], or
/// [`OtelStore::compact_if_needed`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelCompactionReport {
    pub span_segments_in: usize,
    pub span_segments_out: usize,
    pub span_rows_compacted: u64,
    pub metric_segments_in: usize,
    pub metric_segments_out: usize,
    pub metric_rows_compacted: u64,
}

/// Summary returned by [`OtelStore::evict_expired`] or [`OtelStore::evict_fifo_to_cap`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelEvictionReport {
    pub span_segments_evicted: usize,
    pub metric_segments_evicted: usize,
    pub bytes_freed: u64,
}

/// Default cap on remote OTel objects deleted per GC pass to keep latency & API cost bounded (D30-14).
pub const DEFAULT_REMOTE_OTEL_GC_MAX_DELETES: usize = 10_000;

/// Configuration for bounded remote OTel [`ObjectStore`] garbage collection (`W10-P1-8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteOtelGcConfig {
    /// ObjectStore prefix under which ingest nodes replicate OTel manifests & segments (default `"otel"`).
    pub prefix: String,
    /// Optional TTL retention in days for expired remote OTel segments (`0` = disabled; unreferenced
    /// orphans older than `grace_secs` are still reclaimed).
    pub retention_days: u32,
    /// Safety grace period in seconds before deleting an unreferenced or expired remote `.ospan`/`.ometric`
    /// blob (protects in-flight uploads and active readers).
    pub grace_secs: u64,
    /// Hard upper bound on remote objects deleted in a single GC cycle (`0` = unlimited).
    pub max_deletes_per_cycle: usize,
}

impl Default for RemoteOtelGcConfig {
    fn default() -> Self {
        Self {
            prefix: "otel".to_string(),
            retention_days: 0,
            grace_secs: 3_600,
            max_deletes_per_cycle: DEFAULT_REMOTE_OTEL_GC_MAX_DELETES,
        }
    }
}

/// One remote `.ospan`/`.ometric` blob selected for garbage collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteOtelGcCandidate {
    pub key: String,
    pub size: u64,
}

/// Dry-run / pre-delete plan returned by [`plan_remote_otel_gc`] so callers (such as
/// `DistributedCompactorGc`) can verify fencing epochs immediately before every `delete()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteOtelGcPlan {
    pub manifests_scanned: usize,
    pub unreadable_manifests: usize,
    pub blobs_scanned: usize,
    pub blobs_preserved_active: usize,
    pub blobs_preserved_fresh: usize,
    pub capped_by_budget: bool,
    pub candidates: Vec<RemoteOtelGcCandidate>,
}

/// Summary returned by [`gc_remote_otel_objects`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteOtelGcReport {
    pub manifests_scanned: usize,
    pub unreadable_manifests: usize,
    pub blobs_scanned: usize,
    pub blobs_deleted: usize,
    pub bytes_freed: u64,
    pub blobs_preserved_active: usize,
    pub blobs_preserved_fresh: usize,
    pub capped_by_budget: bool,
    pub deleted_keys: Vec<String>,
}

fn extract_remote_otel_node_from_key<'a>(clean_prefix: &str, key: &'a str) -> Option<&'a str> {
    let rest = key.strip_prefix(clean_prefix)?.strip_prefix('/')?;
    let after_kind = rest
        .strip_prefix("spans/")
        .or_else(|| rest.strip_prefix("metrics/"))?;
    let (node, file) = after_kind.split_once('/')?;
    if node.is_empty() || file.is_empty() || file.contains('/') {
        return None;
    }
    Some(node)
}

/// Inspect remote `<prefix>/{spans,metrics,manifests}` in [`ObjectStore`] and identify bounded
/// deletion candidates for expired or unreferenced `.ospan`/`.ometric` blobs (`W10-P1-8`).
///
/// Safety invariants:
/// 1. Lists `<prefix>/spans/` and `<prefix>/metrics/` **BEFORE** reading `<prefix>/manifests/`
///    so any newly uploaded segment committed before manifest read is guaranteed to be seen as
///    referenced, while any in-flight upload is younger than `grace_secs` and preserved fresh.
/// 2. **Fail-closed on manifest read/parse error**: if a node's manifest cannot be read or parsed
///    (e.g. transient ObjectStore error), ALL blobs under that node are preserved intact.
/// 3. Deletes ONLY `.ospan` / `.ometric` blobs whose `last_modified_ms <= now_ms - grace_secs`
///    and that are either unreferenced by any active manifest OR expired beyond
///    `retention_days + grace_secs`.
/// 4. Strictly bounded to `cfg.max_deletes_per_cycle` oldest-first candidates per pass.
pub fn plan_remote_otel_gc(
    store: &dyn ObjectStore,
    cfg: &RemoteOtelGcConfig,
    now_ms: i64,
) -> Result<RemoteOtelGcPlan> {
    const MS_PER_DAY: i64 = 86_400_000;

    let clean_prefix = normalize_otel_object_prefix(&cfg.prefix);
    let grace_ms = i64::try_from(cfg.grace_secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(1_000);
    let orphan_cutoff_ms = now_ms.saturating_sub(grace_ms);
    let retention_cutoff_ms = if cfg.retention_days > 0 {
        Some(
            now_ms
                .saturating_sub((cfg.retention_days as i64).saturating_mul(MS_PER_DAY))
                .saturating_sub(grace_ms),
        )
    } else {
        None
    };

    // Single bounded LIST under `<prefix>/` gathers blobs + manifest keys in 1 ObjectStore RPC,
    // and we fetch manifest payloads AFTER the LIST completes so newly committed segments are seen
    // as active while in-flight uploads remain protected by `grace_secs`.
    let root_prefix = format!("{clean_prefix}/");
    let spans_prefix = format!("{clean_prefix}/spans/");
    let metrics_prefix = format!("{clean_prefix}/metrics/");
    let manifests_prefix = format!("{clean_prefix}/manifests/");
    let listed = store
        .list_prefix(&root_prefix)
        .map_err(|e| anyhow!("list remote OTel objects under {root_prefix}: {e}"))?;

    let mut blobs = Vec::new();
    let mut manifest_objs = Vec::new();
    for obj in listed {
        if obj.key.starts_with(&manifests_prefix) && obj.key.ends_with(".json") {
            manifest_objs.push(obj);
        } else if (obj.key.starts_with(&spans_prefix) && obj.key.ends_with(".ospan"))
            || (obj.key.starts_with(&metrics_prefix) && obj.key.ends_with(".ometric"))
        {
            blobs.push(obj);
        }
    }

    let mut plan = RemoteOtelGcPlan {
        blobs_scanned: blobs.len(),
        ..RemoteOtelGcPlan::default()
    };
    if blobs.is_empty() {
        return Ok(plan);
    }

    let mut active_keys: HashSet<String> = HashSet::new();
    let mut protected_nodes: HashSet<String> = HashSet::new();
    for mobj in manifest_objs {
        if !mobj.key.ends_with(".json") {
            continue;
        }
        plan.manifests_scanned += 1;
        let fallback_node = mobj
            .key
            .rsplit('/')
            .next()
            .and_then(|s| s.strip_suffix(".json"))
            .unwrap_or("node-0");
        let safe_fallback = sanitize_otel_node_id(fallback_node);

        let bytes = match store.get_all(&mobj.key) {
            Ok(b) => b,
            Err(err) => {
                tracing::warn!(
                    key = %mobj.key,
                    error = %err,
                    "Failed reading remote OTel manifest during GC; preserving all blobs for node fail-closed"
                );
                protected_nodes.insert(safe_fallback);
                plan.unreadable_manifests += 1;
                continue;
            }
        };
        let manifest: RemoteOtelNodeManifest = match serde_json::from_slice(&bytes) {
            Ok(m) => m,
            Err(err) => {
                tracing::warn!(
                    key = %mobj.key,
                    error = %err,
                    "Failed parsing remote OTel manifest JSON during GC; preserving all blobs for node fail-closed"
                );
                protected_nodes.insert(safe_fallback);
                plan.unreadable_manifests += 1;
                continue;
            }
        };
        let safe_node = sanitize_otel_node_id(if manifest.node_id.trim().is_empty() {
            fallback_node
        } else {
            &manifest.node_id
        });

        for seg in &manifest.span_segments {
            if validate_safe_filename(&seg.file_name).is_err() {
                continue;
            }
            let seg_max_ms = seg.max_time_ns.div_euclid(1_000_000);
            let expired = retention_cutoff_ms.is_some_and(|rc| seg_max_ms < rc);
            if !expired {
                active_keys.insert(format!("{clean_prefix}/spans/{safe_node}/{}", seg.file_name));
            }
        }
        for seg in &manifest.metric_segments {
            if validate_safe_filename(&seg.file_name).is_err() {
                continue;
            }
            let expired = retention_cutoff_ms.is_some_and(|rc| seg.max_time_ms < rc);
            if !expired {
                active_keys.insert(format!(
                    "{clean_prefix}/metrics/{safe_node}/{}",
                    seg.file_name
                ));
            }
        }
        // Astra R2-08: preserve segments declared as in-flight uploads in the node manifest.
        for inflight_key in &manifest.inflight_upload_keys {
            active_keys.insert(inflight_key.clone());
        }
    }

    // Reclaim oldest orphans first when capped by `max_deletes_per_cycle`.
    blobs.sort_by(|a, b| {
        a.last_modified_ms
            .unwrap_or(i64::MAX)
            .cmp(&b.last_modified_ms.unwrap_or(i64::MAX))
            .then_with(|| a.key.cmp(&b.key))
    });

    for obj in blobs {
        if let Some(node) = extract_remote_otel_node_from_key(&clean_prefix, &obj.key) {
            if protected_nodes.contains(node) {
                plan.blobs_preserved_active += 1;
                continue;
            }
        }
        if active_keys.contains(&obj.key) {
            plan.blobs_preserved_active += 1;
            continue;
        }
        match obj.last_modified_ms {
            Some(lm) if lm <= orphan_cutoff_ms => {
                if cfg.max_deletes_per_cycle > 0
                    && plan.candidates.len() >= cfg.max_deletes_per_cycle
                {
                    plan.capped_by_budget = true;
                    break;
                }
                plan.candidates.push(RemoteOtelGcCandidate {
                    key: obj.key,
                    size: obj.size,
                });
            }
            _ => {
                // Fresh or timestamp-unknown object: preserve to keep in-flight uploads safe.
                plan.blobs_preserved_fresh += 1;
            }
        }
    }

    Ok(plan)
}

/// Garbage-collect expired and unreferenced remote `<prefix>/{spans,metrics}/**/*.{ospan,ometric}`
/// blobs from [`ObjectStore`] with bounded per-cycle deletion cap (`W10-P1-8`).
pub fn gc_remote_otel_objects(
    store: &dyn ObjectStore,
    cfg: &RemoteOtelGcConfig,
    now_ms: i64,
) -> Result<RemoteOtelGcReport> {
    let plan = plan_remote_otel_gc(store, cfg, now_ms)?;
    let mut report = RemoteOtelGcReport {
        manifests_scanned: plan.manifests_scanned,
        unreadable_manifests: plan.unreadable_manifests,
        blobs_scanned: plan.blobs_scanned,
        blobs_deleted: 0,
        bytes_freed: 0,
        blobs_preserved_active: plan.blobs_preserved_active,
        blobs_preserved_fresh: plan.blobs_preserved_fresh,
        capped_by_budget: plan.capped_by_budget,
        deleted_keys: Vec::new(),
    };
    for cand in plan.candidates {
        match store.delete(&cand.key) {
            Ok(()) => {
                report.blobs_deleted += 1;
                report.bytes_freed = report.bytes_freed.saturating_add(cand.size);
                report.deleted_keys.push(cand.key);
            }
            Err(err) => {
                tracing::warn!(
                    object_key = %cand.key,
                    error = %err,
                    "Failed deleting remote OTel orphan blob; will retry next cycle"
                );
            }
        }
    }
    Ok(report)
}

/// RAII temporary scratch directory for standalone remote OTel GDPR rewrites.
struct OtelScratchDir(PathBuf);

impl OtelScratchDir {
    fn create(tag: &str) -> Result<Self> {
        let uniq = OTEL_TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nano-otel-{tag}-{}-{uniq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)
            .with_context(|| format!("create OTel scratch dir {}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for OtelScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn otel_segment_matches_tenant(tenants: &[String], target_tenant: &str) -> bool {
    tenants.is_empty()
        || tenants
            .iter()
            .any(|t| normalize_otel_tenant(t) == target_tenant)
}

fn span_to_gdpr_probe(sp: &OtelSpanRecord, ingest_time_ms: i64) -> crate::types::OcsfRecord {
    let mut map = Map::new();
    map.insert("trace_id".into(), Value::String(sp.trace_id.clone()));
    map.insert("span_id".into(), Value::String(sp.span_id.clone()));
    map.insert(
        "parent_span_id".into(),
        Value::String(sp.parent_span_id.clone()),
    );
    map.insert("service_name".into(), Value::String(sp.service_name.clone()));
    map.insert("span_name".into(), Value::String(sp.span_name.clone()));
    map.insert("span_kind".into(), Value::String(sp.span_kind.clone()));
    map.insert("status_code".into(), Value::String(sp.status_code.clone()));
    map.insert(
        "status_message".into(),
        Value::String(sp.status_message.clone()),
    );
    if let Some(ref v) = sp.http_method {
        map.insert("http_method".into(), Value::String(v.clone()));
    }
    if let Some(ref v) = sp.http_route {
        map.insert("http_route".into(), Value::String(v.clone()));
    }
    if let Some(ref v) = sp.host_name {
        map.insert("host_name".into(), Value::String(v.clone()));
    }
    if let Some(ref v) = sp.peer_ip {
        map.insert("peer_ip".into(), Value::String(v.clone()));
    }
    if !sp.attributes.is_empty() {
        map.insert("attributes".into(), Value::Object(sp.attributes.clone()));
    }
    if !sp.resource_attributes.is_empty() {
        map.insert(
            "resource_attributes".into(),
            Value::Object(sp.resource_attributes.clone()),
        );
    }
    if !sp.events.is_empty() {
        map.insert("events".into(), Value::Array(sp.events.clone()));
    }
    crate::types::OcsfRecord {
        id: [0u8; 16],
        event_time_ms: ingest_time_ms,
        ingest_time_ms,
        class_uid: 0,
        ocsf_version: crate::types::OcsfVersion::V1_8,
        source_type_id: 0,
        source_type: String::new(),
        payload: Value::Object(map),
        wire_bytes: 0,
        matched_rule_ids: Vec::new(),
    }
}

fn apply_gdpr_to_span(
    compiled: &CompiledGdprRules,
    target_tenant: &str,
    sp: &mut OtelSpanRecord,
    fallback_ingest_ms: i64,
) -> GdprRecordOutcome {
    if normalize_otel_tenant(&sp.tenant_id) != target_tenant {
        return GdprRecordOutcome::Unchanged;
    }
    let ts_ms = sp
        .start_time_ns
        .div_euclid(1_000_000)
        .min(fallback_ingest_ms);
    let mut probe = span_to_gdpr_probe(sp, ts_ms);
    let outcome = compiled.apply_to_record(target_tenant, &mut probe);
    if outcome == GdprRecordOutcome::Redacted {
        if let Value::Object(mut map) = probe.payload {
            let take_str = |m: &mut Map<String, Value>, k: &str, dst: &mut String| {
                if let Some(Value::String(s)) = m.remove(k) {
                    *dst = s;
                }
            };
            let take_opt = |m: &mut Map<String, Value>, k: &str, dst: &mut Option<String>| {
                if dst.is_some() {
                    if let Some(Value::String(s)) = m.remove(k) {
                        *dst = Some(s);
                    }
                }
            };
            take_str(&mut map, "trace_id", &mut sp.trace_id);
            take_str(&mut map, "span_id", &mut sp.span_id);
            take_str(&mut map, "parent_span_id", &mut sp.parent_span_id);
            take_str(&mut map, "service_name", &mut sp.service_name);
            take_str(&mut map, "span_name", &mut sp.span_name);
            take_str(&mut map, "span_kind", &mut sp.span_kind);
            take_str(&mut map, "status_code", &mut sp.status_code);
            take_str(&mut map, "status_message", &mut sp.status_message);
            take_opt(&mut map, "http_method", &mut sp.http_method);
            take_opt(&mut map, "http_route", &mut sp.http_route);
            take_opt(&mut map, "host_name", &mut sp.host_name);
            take_opt(&mut map, "peer_ip", &mut sp.peer_ip);
            if let Some(Value::Object(attrs)) = map.remove("attributes") {
                sp.attributes = attrs;
            }
            if let Some(Value::Object(rattrs)) = map.remove("resource_attributes") {
                sp.resource_attributes = rattrs;
            }
            if let Some(Value::Array(events)) = map.remove("events") {
                sp.events = events;
            }
        }
    }
    outcome
}

fn span_matches_gdpr(
    compiled: &CompiledGdprRules,
    target_tenant: &str,
    sp: &OtelSpanRecord,
    fallback_ingest_ms: i64,
) -> bool {
    if normalize_otel_tenant(&sp.tenant_id) != target_tenant {
        return false;
    }
    let ts_ms = sp
        .start_time_ns
        .div_euclid(1_000_000)
        .min(fallback_ingest_ms);
    let probe = span_to_gdpr_probe(sp, ts_ms);
    compiled.record_matches(target_tenant, &probe)
}

fn metric_to_gdpr_probe(pt: &OtelMetricPoint, ingest_time_ms: i64) -> crate::types::OcsfRecord {
    let mut map = Map::new();
    map.insert("metric_name".into(), Value::String(pt.metric_name.clone()));
    map.insert("metric_type".into(), Value::String(pt.metric_type.clone()));
    map.insert("service_name".into(), Value::String(pt.service_name.clone()));
    if let Some(ref v) = pt.host_name {
        map.insert("host_name".into(), Value::String(v.clone()));
    }
    if !pt.unit.is_empty() {
        map.insert("unit".into(), Value::String(pt.unit.clone()));
    }
    if !pt.attributes.is_empty() {
        map.insert("attributes".into(), Value::Object(pt.attributes.clone()));
    }
    if !pt.resource_attributes.is_empty() {
        map.insert(
            "resource_attributes".into(),
            Value::Object(pt.resource_attributes.clone()),
        );
    }
    crate::types::OcsfRecord {
        id: [0u8; 16],
        event_time_ms: ingest_time_ms,
        ingest_time_ms,
        class_uid: 0,
        ocsf_version: crate::types::OcsfVersion::V1_8,
        source_type_id: 0,
        source_type: String::new(),
        payload: Value::Object(map),
        wire_bytes: 0,
        matched_rule_ids: Vec::new(),
    }
}

fn apply_gdpr_to_metric(
    compiled: &CompiledGdprRules,
    target_tenant: &str,
    pt: &mut OtelMetricPoint,
    fallback_ingest_ms: i64,
) -> GdprRecordOutcome {
    if normalize_otel_tenant(&pt.tenant_id) != target_tenant {
        return GdprRecordOutcome::Unchanged;
    }
    let ts_ms = pt.timestamp_ms.min(fallback_ingest_ms);
    let mut probe = metric_to_gdpr_probe(pt, ts_ms);
    let outcome = compiled.apply_to_record(target_tenant, &mut probe);
    if outcome == GdprRecordOutcome::Redacted {
        if let Value::Object(mut map) = probe.payload {
            let take_str = |m: &mut Map<String, Value>, k: &str, dst: &mut String| {
                if let Some(Value::String(s)) = m.remove(k) {
                    *dst = s;
                }
            };
            take_str(&mut map, "metric_name", &mut pt.metric_name);
            take_str(&mut map, "metric_type", &mut pt.metric_type);
            take_str(&mut map, "service_name", &mut pt.service_name);
            take_str(&mut map, "unit", &mut pt.unit);
            if pt.host_name.is_some() {
                if let Some(Value::String(s)) = map.remove("host_name") {
                    pt.host_name = Some(s);
                }
            }
            if let Some(Value::Object(attrs)) = map.remove("attributes") {
                pt.attributes = attrs;
            }
            if let Some(Value::Object(rattrs)) = map.remove("resource_attributes") {
                pt.resource_attributes = rattrs;
            }
        }
    }
    outcome
}

fn metric_matches_gdpr(
    compiled: &CompiledGdprRules,
    target_tenant: &str,
    pt: &OtelMetricPoint,
    fallback_ingest_ms: i64,
) -> bool {
    if normalize_otel_tenant(&pt.tenant_id) != target_tenant {
        return false;
    }
    let ts_ms = pt.timestamp_ms.min(fallback_ingest_ms);
    let probe = metric_to_gdpr_probe(pt, ts_ms);
    compiled.record_matches(target_tenant, &probe)
}

/// Physically erase/redact matching tenant spans & metrics across ALL replicated remote per-node
/// manifests and `.ospan`/`.ometric` objects in [`ObjectStore`] (Astra P0-09 Part B).
///
/// Rewrites matching segments, updates per-node manifests with CAS (`put_if_match`) while
/// persisting predecessor delete obligations (`pending_gdpr_remote_deletes`), deletes predecessor
/// objects, and verifies absence before setting `verified_clean = true`. Fails closed on any
/// read, rewrite, manifest update, or delete error.
pub fn gdpr_erase_remote_otel_objects(
    store: &dyn ObjectStore,
    prefix: &str,
    tenant_id: &str,
    rules: &[GdprErasureRule],
    key_dir: Option<&Path>,
) -> Result<OtelGdprPurgeReport> {
    let compiled = match key_dir {
        Some(dir) => CompiledGdprRules::compile_for_dir(rules, dir),
        None => CompiledGdprRules::compile(rules),
    };
    gdpr_erase_remote_otel_objects_compiled(store, prefix, tenant_id, &compiled)
}

/// Scrub an unlisted or in-flight remote `.ospan` segment object (Astra P0-09, R2-08).
///
/// When non-matching or redacted rows survive (`!kept.is_empty()`), this NEVER deletes the whole
/// object (which would destroy unrelated rows if a publisher is in-flight between segment PUT and
/// manifest PUT). Instead, it re-encodes ONLY the surviving scrubbed rows preserving the segment
/// ID and atomically replaces the object in place via conditional CAS (`put_if_match`).
/// Only when ZERO rows survive (`kept.is_empty()`) does it delete the object and verify `NotFound`.
///
/// Returns `true` if the remote object was rewritten or deleted.
#[allow(clippy::too_many_arguments)]
fn scrub_unlisted_remote_span_object(
    store: &dyn ObjectStore,
    scratch: &OtelScratchDir,
    scratch_store: &OtelStore,
    obj_key: &str,
    obj_etag: &str,
    obj_last_modified_ms: Option<i64>,
    target_tenant: &str,
    compiled: &CompiledGdprRules,
    orphan_idx: &mut u64,
    verified_clean_keys: &mut HashMap<String, String>,
    report: &mut OtelGdprPurgeReport,
) -> bool {
    let orig_etag = if !obj_etag.is_empty() {
        obj_etag.to_string()
    } else {
        match store.head(obj_key) {
            Ok(meta) => meta.etag,
            Err(crate::storage::StorageError::NotFound { .. }) => return false,
            Err(err) => {
                report.errors.push(format!(
                    "head unlisted remote OTel span {obj_key} before scrub: {err}"
                ));
                return false;
            }
        }
    };

    *orphan_idx = orphan_idx.saturating_add(1);
    let tmp_seg = scratch
        .path()
        .join("spans")
        .join(format!("orphan_{}.ospan", *orphan_idx));
    match store.download_to_path(obj_key, &tmp_seg) {
        Ok(_) => {}
        Err(crate::storage::StorageError::NotFound { .. }) => {
            let _ = fs::remove_file(&tmp_seg);
            return false;
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_seg);
            report.errors.push(format!(
                "download unlisted remote OTel span {obj_key}: {err}"
            ));
            return false;
        }
    }
    let (seg_id, tenants, rows) = match read_span_segment_rows_from_file_with_id(&tmp_seg) {
        Ok(r) => {
            let _ = fs::remove_file(&tmp_seg);
            r
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_seg);
            report.errors.push(format!(
                "read unlisted remote OTel span {obj_key}: {err}"
            ));
            return false;
        }
    };
    if !otel_segment_matches_tenant(&tenants, target_tenant) {
        verified_clean_keys.insert(obj_key.to_string(), orig_etag);
        return false;
    }
    report.span_segments_scanned += 1;
    let fallback_ms = obj_last_modified_ms.unwrap_or(i64::MAX);
    let mut kept = Vec::with_capacity(rows.len());
    let mut dropped = 0u64;
    let mut redacted = 0u64;
    for mut sp in rows {
        report.span_rows_scanned += 1;
        match apply_gdpr_to_span(compiled, target_tenant, &mut sp, fallback_ms) {
            GdprRecordOutcome::Drop => dropped += 1,
            GdprRecordOutcome::Redacted => {
                redacted += 1;
                kept.push(sp);
            }
            GdprRecordOutcome::Unchanged => kept.push(sp),
        }
    }
    if dropped == 0 && redacted == 0 {
        report.span_segments_unchanged += 1;
        verified_clean_keys.insert(obj_key.to_string(), orig_etag);
        return false;
    }

    if !kept.is_empty() {
        // Astra R2-08: preserve non-matching/redacted rows by rewriting the segment in place via
        // conditional CAS (`put_if_match`) so an in-flight publisher's unrelated rows are NEVER
        // destroyed!
        let fallback_id = obj_key
            .rsplit('/')
            .next()
            .and_then(|s| s.strip_suffix(".ospan"))
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let id_override = if !seg_id.is_empty() {
            Some(seg_id)
        } else {
            fallback_id
        };
        let nm = match scratch_store.write_span_segment_file_with_id(kept, id_override) {
            Ok(nm) => nm,
            Err(err) => {
                report.errors.push(format!(
                    "encode in-place rewritten unlisted remote OTel span {obj_key}: {err}"
                ));
                return false;
            }
        };
        let p = scratch_store.spans_dir.join(&nm.file_name);
        let clean_bytes = match fs::read(&p) {
            Ok(b) => {
                let _ = fs::remove_file(&p);
                b
            }
            Err(err) => {
                let _ = fs::remove_file(&p);
                report.errors.push(format!(
                    "read in-place rewritten unlisted remote OTel span {obj_key}: {err}"
                ));
                return false;
            }
        };
        match store.put_if_match(obj_key, &clean_bytes, Some(&orig_etag)) {
            Ok(new_meta) => {
                report.span_segments_rewritten += 1;
                report.span_rows_dropped += dropped;
                report.span_rows_redacted += redacted;
                verified_clean_keys.insert(obj_key.to_string(), new_meta.etag);
                return true;
            }
            Err(err) => {
                report.errors.push(format!(
                    "CAS rewrite unlisted remote OTel span {obj_key} in place failed: {err}"
                ));
                return false;
            }
        }
    }

    // Zero surviving rows in unlisted orphan: physically delete it and verify `NotFound`.
    match store.delete(obj_key) {
        Ok(()) => match store.head(obj_key) {
            Err(crate::storage::StorageError::NotFound { .. }) => {
                report.remote_objects_deleted += 1;
                report.span_segments_deleted += 1;
                report.span_rows_dropped += dropped;
                report.span_rows_redacted += redacted;
                true
            }
            Err(err) => {
                report.errors.push(format!(
                    "verify deletion of unlisted remote OTel span {obj_key} failed (non-NotFound HEAD error): {err}"
                ));
                false
            }
            Ok(_) => {
                report.errors.push(format!(
                    "unlisted remote OTel span {obj_key} still exists after delete"
                ));
                false
            }
        },
        Err(err) => {
            report.errors.push(format!(
                "delete unlisted remote OTel span {obj_key} failed: {err}"
            ));
            false
        }
    }
}

/// Scrub an unlisted or in-flight remote `.ometric` segment object (Astra P0-09, R2-08).
///
/// Mirrors [`scrub_unlisted_remote_span_object`]: rewrites in place via conditional CAS when
/// non-matching/redacted rows survive, and deletes + verifies `NotFound` only when zero rows remain.
#[allow(clippy::too_many_arguments)]
fn scrub_unlisted_remote_metric_object(
    store: &dyn ObjectStore,
    scratch: &OtelScratchDir,
    scratch_store: &OtelStore,
    obj_key: &str,
    obj_etag: &str,
    obj_last_modified_ms: Option<i64>,
    target_tenant: &str,
    compiled: &CompiledGdprRules,
    orphan_idx: &mut u64,
    verified_clean_keys: &mut HashMap<String, String>,
    report: &mut OtelGdprPurgeReport,
) -> bool {
    let orig_etag = if !obj_etag.is_empty() {
        obj_etag.to_string()
    } else {
        match store.head(obj_key) {
            Ok(meta) => meta.etag,
            Err(crate::storage::StorageError::NotFound { .. }) => return false,
            Err(err) => {
                report.errors.push(format!(
                    "head unlisted remote OTel metric {obj_key} before scrub: {err}"
                ));
                return false;
            }
        }
    };

    *orphan_idx = orphan_idx.saturating_add(1);
    let tmp_seg = scratch
        .path()
        .join("metrics")
        .join(format!("orphan_{}.ometric", *orphan_idx));
    match store.download_to_path(obj_key, &tmp_seg) {
        Ok(_) => {}
        Err(crate::storage::StorageError::NotFound { .. }) => {
            let _ = fs::remove_file(&tmp_seg);
            return false;
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_seg);
            report.errors.push(format!(
                "download unlisted remote OTel metric {obj_key}: {err}"
            ));
            return false;
        }
    }
    let (seg_id, tenants, rows) = match read_metric_segment_rows_from_file_with_id(&tmp_seg) {
        Ok(r) => {
            let _ = fs::remove_file(&tmp_seg);
            r
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_seg);
            report.errors.push(format!(
                "read unlisted remote OTel metric {obj_key}: {err}"
            ));
            return false;
        }
    };
    if !otel_segment_matches_tenant(&tenants, target_tenant) {
        verified_clean_keys.insert(obj_key.to_string(), orig_etag);
        return false;
    }
    report.metric_segments_scanned += 1;
    let fallback_ms = obj_last_modified_ms.unwrap_or(i64::MAX);
    let mut kept = Vec::with_capacity(rows.len());
    let mut dropped = 0u64;
    let mut redacted = 0u64;
    for mut pt in rows {
        report.metric_rows_scanned += 1;
        match apply_gdpr_to_metric(compiled, target_tenant, &mut pt, fallback_ms) {
            GdprRecordOutcome::Drop => dropped += 1,
            GdprRecordOutcome::Redacted => {
                redacted += 1;
                kept.push(pt);
            }
            GdprRecordOutcome::Unchanged => kept.push(pt),
        }
    }
    if dropped == 0 && redacted == 0 {
        report.metric_segments_unchanged += 1;
        verified_clean_keys.insert(obj_key.to_string(), orig_etag);
        return false;
    }

    if !kept.is_empty() {
        let fallback_id = obj_key
            .rsplit('/')
            .next()
            .and_then(|s| s.strip_suffix(".ometric"))
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let id_override = if !seg_id.is_empty() {
            Some(seg_id)
        } else {
            fallback_id
        };
        let nm = match scratch_store.write_metric_segment_file_with_id(kept, id_override) {
            Ok(nm) => nm,
            Err(err) => {
                report.errors.push(format!(
                    "encode in-place rewritten unlisted remote OTel metric {obj_key}: {err}"
                ));
                return false;
            }
        };
        let p = scratch_store.metrics_dir.join(&nm.file_name);
        let clean_bytes = match fs::read(&p) {
            Ok(b) => {
                let _ = fs::remove_file(&p);
                b
            }
            Err(err) => {
                let _ = fs::remove_file(&p);
                report.errors.push(format!(
                    "read in-place rewritten unlisted remote OTel metric {obj_key}: {err}"
                ));
                return false;
            }
        };
        match store.put_if_match(obj_key, &clean_bytes, Some(&orig_etag)) {
            Ok(new_meta) => {
                report.metric_segments_rewritten += 1;
                report.metric_rows_dropped += dropped;
                report.metric_rows_redacted += redacted;
                verified_clean_keys.insert(obj_key.to_string(), new_meta.etag);
                return true;
            }
            Err(err) => {
                report.errors.push(format!(
                    "CAS rewrite unlisted remote OTel metric {obj_key} in place failed: {err}"
                ));
                return false;
            }
        }
    }

    match store.delete(obj_key) {
        Ok(()) => match store.head(obj_key) {
            Err(crate::storage::StorageError::NotFound { .. }) => {
                report.remote_objects_deleted += 1;
                report.metric_segments_deleted += 1;
                report.metric_rows_dropped += dropped;
                report.metric_rows_redacted += redacted;
                true
            }
            Err(err) => {
                report.errors.push(format!(
                    "verify deletion of unlisted remote OTel metric {obj_key} failed (non-NotFound HEAD error): {err}"
                ));
                false
            }
            Ok(_) => {
                report.errors.push(format!(
                    "unlisted remote OTel metric {obj_key} still exists after delete"
                ));
                false
            }
        },
        Err(err) => {
            report.errors.push(format!(
                "delete unlisted remote OTel metric {obj_key} failed: {err}"
            ));
            false
        }
    }
}

pub(crate) fn gdpr_erase_remote_otel_objects_compiled(
    store: &dyn ObjectStore,
    prefix: &str,
    tenant_id: &str,
    compiled: &CompiledGdprRules,
) -> Result<OtelGdprPurgeReport> {
    let before = compiled.unclear_count();
    let mut report = erase_remote_otel_objects(store, prefix, tenant_id, compiled)?;
    report.rows_unclear = compiled.unclear_count() - before;
    Ok(report)
}

fn erase_remote_otel_objects(
    store: &dyn ObjectStore,
    prefix: &str,
    tenant_id: &str,
    compiled: &CompiledGdprRules,
) -> Result<OtelGdprPurgeReport> {
    const MAX_REMOTE_GDPR_PASSES: usize = 4;

    let mut report = OtelGdprPurgeReport::default();
    let target_tenant = normalize_otel_tenant(tenant_id);
    if compiled.keyed_without_key > 0 {
        report.errors.push(format!(
            "{} keyed GDPR rule(s) unavailable without receipt key; refusing to mark remote OTel erasure clean",
            compiled.keyed_without_key
        ));
        return Ok(report);
    }

    let clean_prefix = normalize_otel_object_prefix(prefix);
    let root_prefix = format!("{clean_prefix}/");
    let manifests_prefix = format!("{clean_prefix}/manifests/");
    let spans_prefix = format!("{clean_prefix}/spans/");
    let metrics_prefix = format!("{clean_prefix}/metrics/");

    let scratch = OtelScratchDir::create("remote-gdpr")?;
    let scratch_store = OtelStore::open_with_config(
        scratch.path(),
        OtelStoreConfig {
            wal_enabled: false,
            ..OtelStoreConfig::default()
        },
    )?;

    let mut verified_clean_keys: HashMap<String, String> = HashMap::new();
    let mut verified_manifest_handled: HashMap<String, Vec<String>> = HashMap::new();
    let mut orphan_idx = 0u64;

    for pass in 0..MAX_REMOTE_GDPR_PASSES {
        let all_objs = match store.list_prefix(&root_prefix) {
            Ok(objs) => objs,
            Err(crate::storage::StorageError::NotFound { .. }) => Vec::new(),
            Err(e) => {
                return Err(anyhow!(
                    "list remote OTel objects under {root_prefix}: {e}"
                ));
            }
        };

        let mut manifest_objs = Vec::new();
        let mut span_objs = Vec::new();
        let mut metric_objs = Vec::new();
        for obj in all_objs {
            if obj.key.starts_with(&manifests_prefix) && obj.key.ends_with(".json") {
                manifest_objs.push(obj);
            } else if obj.key.starts_with(&spans_prefix) && obj.key.ends_with(".ospan") {
                span_objs.push(obj);
            } else if obj.key.starts_with(&metrics_prefix) && obj.key.ends_with(".ometric") {
                metric_objs.push(obj);
            }
        }

        if pass == 0 && manifest_objs.is_empty() && span_objs.is_empty() && metric_objs.is_empty() {
            report.verified_clean = true;
            return Ok(report);
        }

        let mut handled_keys: HashSet<String> = HashSet::new();
        let mut protected_nodes: HashSet<String> = HashSet::new();
        let mut touched_unlisted_or_inflight = false;

        for mobj in manifest_objs {
            if !mobj.etag.is_empty()
                && verified_clean_keys
                    .get(&mobj.key)
                    .is_some_and(|e| e == &mobj.etag)
            {
                if let Some(prev_handled) = verified_manifest_handled.get(&mobj.key) {
                    handled_keys.extend(prev_handled.iter().cloned());
                }
                continue;
            }

            let fallback_node = mobj
                .key
                .rsplit('/')
                .next()
                .and_then(|s| s.strip_suffix(".json"))
                .unwrap_or("node-0");
            let safe_fallback = sanitize_otel_node_id(fallback_node);

            let raw_bytes = match store.get_all(&mobj.key) {
                Ok(b) => b,
                Err(err) => {
                    protected_nodes.insert(safe_fallback);
                    report
                        .errors
                        .push(format!("read remote OTel manifest {}: {err}", mobj.key));
                    continue;
                }
            };
            let mut manifest: RemoteOtelNodeManifest = match serde_json::from_slice(&raw_bytes) {
                Ok(m) => m,
                Err(err) => {
                    protected_nodes.insert(safe_fallback);
                    report
                        .errors
                        .push(format!("parse remote OTel manifest {}: {err}", mobj.key));
                    continue;
                }
            };
            let safe_node = sanitize_otel_node_id(if manifest.node_id.trim().is_empty() {
                fallback_node
            } else {
                &manifest.node_id
            });

            let errors_before_manifest = report.errors.len();
            let mut manifest_dirty = false;
            let mut manifest_active_keys: Vec<String> = Vec::new();
            let mut new_span_segments = Vec::with_capacity(manifest.span_segments.len());
            if compiled.has_tenant(&target_tenant) {
                for seg in manifest.span_segments.drain(..) {
                    if validate_safe_filename(&seg.file_name).is_ok() {
                        let k = format!("{clean_prefix}/spans/{safe_node}/{}", seg.file_name);
                        handled_keys.insert(k.clone());
                        manifest_active_keys.push(k);
                    }
                    if !otel_segment_matches_tenant(&seg.tenants, &target_tenant) {
                        new_span_segments.push(seg);
                        continue;
                    }
                    if let Err(err) = validate_safe_filename(&seg.file_name) {
                        report.errors.push(format!(
                            "unsafe remote OTel span segment filename {:?}: {err}",
                            seg.file_name
                        ));
                        new_span_segments.push(seg);
                        continue;
                    }
                    report.span_segments_scanned += 1;
                    let remote_key = format!("{clean_prefix}/spans/{safe_node}/{}", seg.file_name);
                    let tmp_seg = scratch.path().join("spans").join(&seg.file_name);
                    if let Err(err) = store.download_to_path(&remote_key, &tmp_seg) {
                        let _ = fs::remove_file(&tmp_seg);
                        report
                            .errors
                            .push(format!("download remote OTel span {remote_key}: {err}"));
                        new_span_segments.push(seg);
                        continue;
                    }
                    let rows = match read_span_segment_rows_for_compaction(&tmp_seg, &seg) {
                        Ok(r) => {
                            let _ = fs::remove_file(&tmp_seg);
                            r
                        }
                        Err(err) => {
                            let _ = fs::remove_file(&tmp_seg);
                            report
                                .errors
                                .push(format!("read remote OTel span {remote_key}: {err}"));
                            new_span_segments.push(seg);
                            continue;
                        }
                    };
                    let mut kept = Vec::with_capacity(rows.len());
                    let mut dropped = 0u64;
                    let mut redacted = 0u64;
                    for mut sp in rows {
                        report.span_rows_scanned += 1;
                        match apply_gdpr_to_span(
                            compiled,
                            &target_tenant,
                            &mut sp,
                            seg.created_at_ms,
                        ) {
                            GdprRecordOutcome::Drop => dropped += 1,
                            GdprRecordOutcome::Redacted => {
                                redacted += 1;
                                kept.push(sp);
                            }
                            GdprRecordOutcome::Unchanged => kept.push(sp),
                        }
                    }
                    if dropped == 0 && redacted == 0 {
                        report.span_segments_unchanged += 1;
                        new_span_segments.push(seg);
                        continue;
                    }
                    report.span_rows_dropped += dropped;
                    report.span_rows_redacted += redacted;
                    let mut uploaded_metas = Vec::new();
                    let mut upload_ok = true;
                    if !kept.is_empty() {
                        let mut by_tenant: BTreeMap<String, Vec<OtelSpanRecord>> = BTreeMap::new();
                        for sp in kept {
                            by_tenant.entry(sp.tenant_id.clone()).or_default().push(sp);
                        }
                        for (_, group) in by_tenant {
                            match scratch_store.write_span_segment_file(group) {
                                Ok(nm) => {
                                    let p = scratch_store.spans_dir.join(&nm.file_name);
                                    let bytes = match fs::read(&p) {
                                        Ok(b) => b,
                                        Err(err) => {
                                            let _ = fs::remove_file(&p);
                                            report.errors.push(format!(
                                                "read rewritten OTel span {}: {err}",
                                                nm.file_name
                                            ));
                                            upload_ok = false;
                                            break;
                                        }
                                    };
                                    let _ = fs::remove_file(&p);
                                    let new_key = format!(
                                        "{clean_prefix}/spans/{safe_node}/{}",
                                        nm.file_name
                                    );
                                    if let Err(err) = store.put(&new_key, &bytes) {
                                        report.errors.push(format!(
                                            "upload rewritten remote OTel span {new_key}: {err}"
                                        ));
                                        upload_ok = false;
                                        break;
                                    }
                                    handled_keys.insert(new_key.clone());
                                    manifest_active_keys.push(new_key);
                                    uploaded_metas.push(nm);
                                }
                                Err(err) => {
                                    report
                                        .errors
                                        .push(format!("encode rewritten remote OTel span: {err}"));
                                    upload_ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    if !upload_ok {
                        new_span_segments.push(seg);
                        continue;
                    }
                    if uploaded_metas.is_empty() {
                        report.span_segments_deleted += 1;
                    } else {
                        report.span_segments_rewritten += 1;
                        new_span_segments.extend(uploaded_metas);
                    }
                    if !manifest.pending_gdpr_remote_deletes.contains(&remote_key) {
                        manifest.pending_gdpr_remote_deletes.push(remote_key);
                    }
                    manifest.span_generation = manifest.span_generation.saturating_add(1);
                    manifest_dirty = true;
                }
                manifest.span_segments = new_span_segments;
            } else {
                for seg in &manifest.span_segments {
                    if validate_safe_filename(&seg.file_name).is_ok() {
                        let k = format!("{clean_prefix}/spans/{safe_node}/{}", seg.file_name);
                        handled_keys.insert(k.clone());
                        manifest_active_keys.push(k);
                    }
                }
            }

            let mut new_metric_segments = Vec::with_capacity(manifest.metric_segments.len());
            if compiled.has_tenant(&target_tenant) {
                for seg in manifest.metric_segments.drain(..) {
                    if validate_safe_filename(&seg.file_name).is_ok() {
                        let k = format!("{clean_prefix}/metrics/{safe_node}/{}", seg.file_name);
                        handled_keys.insert(k.clone());
                        manifest_active_keys.push(k);
                    }
                    if !otel_segment_matches_tenant(&seg.tenants, &target_tenant) {
                        new_metric_segments.push(seg);
                        continue;
                    }
                    if let Err(err) = validate_safe_filename(&seg.file_name) {
                        report.errors.push(format!(
                            "unsafe remote OTel metric segment filename {:?}: {err}",
                            seg.file_name
                        ));
                        new_metric_segments.push(seg);
                        continue;
                    }
                    report.metric_segments_scanned += 1;
                    let remote_key =
                        format!("{clean_prefix}/metrics/{safe_node}/{}", seg.file_name);
                    let tmp_seg = scratch.path().join("metrics").join(&seg.file_name);
                    if let Err(err) = store.download_to_path(&remote_key, &tmp_seg) {
                        let _ = fs::remove_file(&tmp_seg);
                        report
                            .errors
                            .push(format!("download remote OTel metric {remote_key}: {err}"));
                        new_metric_segments.push(seg);
                        continue;
                    }
                    let rows = match read_metric_segment_rows_for_compaction(&tmp_seg, &seg) {
                        Ok(r) => {
                            let _ = fs::remove_file(&tmp_seg);
                            r
                        }
                        Err(err) => {
                            let _ = fs::remove_file(&tmp_seg);
                            report
                                .errors
                                .push(format!("read remote OTel metric {remote_key}: {err}"));
                            new_metric_segments.push(seg);
                            continue;
                        }
                    };
                    let mut kept = Vec::with_capacity(rows.len());
                    let mut dropped = 0u64;
                    let mut redacted = 0u64;
                    for mut pt in rows {
                        report.metric_rows_scanned += 1;
                        match apply_gdpr_to_metric(
                            compiled,
                            &target_tenant,
                            &mut pt,
                            seg.created_at_ms,
                        ) {
                            GdprRecordOutcome::Drop => dropped += 1,
                            GdprRecordOutcome::Redacted => {
                                redacted += 1;
                                kept.push(pt);
                            }
                            GdprRecordOutcome::Unchanged => kept.push(pt),
                        }
                    }
                    if dropped == 0 && redacted == 0 {
                        report.metric_segments_unchanged += 1;
                        new_metric_segments.push(seg);
                        continue;
                    }
                    report.metric_rows_dropped += dropped;
                    report.metric_rows_redacted += redacted;
                    let mut uploaded_metas = Vec::new();
                    let mut upload_ok = true;
                    if !kept.is_empty() {
                        let mut by_tenant: BTreeMap<String, Vec<OtelMetricPoint>> = BTreeMap::new();
                        for pt in kept {
                            by_tenant.entry(pt.tenant_id.clone()).or_default().push(pt);
                        }
                        for (_, group) in by_tenant {
                            match scratch_store.write_metric_segment_file(group) {
                                Ok(nm) => {
                                    let p = scratch_store.metrics_dir.join(&nm.file_name);
                                    let bytes = match fs::read(&p) {
                                        Ok(b) => b,
                                        Err(err) => {
                                            let _ = fs::remove_file(&p);
                                            report.errors.push(format!(
                                                "read rewritten OTel metric {}: {err}",
                                                nm.file_name
                                            ));
                                            upload_ok = false;
                                            break;
                                        }
                                    };
                                    let _ = fs::remove_file(&p);
                                    let new_key = format!(
                                        "{clean_prefix}/metrics/{safe_node}/{}",
                                        nm.file_name
                                    );
                                    if let Err(err) = store.put(&new_key, &bytes) {
                                        report.errors.push(format!(
                                            "upload rewritten remote OTel metric {new_key}: {err}"
                                        ));
                                        upload_ok = false;
                                        break;
                                    }
                                    handled_keys.insert(new_key.clone());
                                    manifest_active_keys.push(new_key);
                                    uploaded_metas.push(nm);
                                }
                                Err(err) => {
                                    report.errors.push(format!(
                                        "encode rewritten remote OTel metric: {err}"
                                    ));
                                    upload_ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    if !upload_ok {
                        new_metric_segments.push(seg);
                        continue;
                    }
                    if uploaded_metas.is_empty() {
                        report.metric_segments_deleted += 1;
                    } else {
                        report.metric_segments_rewritten += 1;
                        new_metric_segments.extend(uploaded_metas);
                    }
                    if !manifest.pending_gdpr_remote_deletes.contains(&remote_key) {
                        manifest.pending_gdpr_remote_deletes.push(remote_key);
                    }
                    manifest.metric_generation = manifest.metric_generation.saturating_add(1);
                    manifest_dirty = true;
                }
                manifest.metric_segments = new_metric_segments;
            } else {
                for seg in &manifest.metric_segments {
                    if validate_safe_filename(&seg.file_name).is_ok() {
                        let k = format!("{clean_prefix}/metrics/{safe_node}/{}", seg.file_name);
                        handled_keys.insert(k.clone());
                        manifest_active_keys.push(k);
                    }
                }
            }

            // Astra R2-08: reconcile any declared `inflight_upload_keys` under the same manifest
            // CAS fence. Rewrite surviving rows in place (never blindly deleting unrelated rows!),
            // clear `inflight_upload_keys`, and bump `gdpr_erasure_epoch` so the paused publisher
            // hits a CAS conflict instead of committing a pre-erasure or dangling manifest!
            let mut absent_inflight_keys: Vec<String> = Vec::new();
            if compiled.has_tenant(&target_tenant) && !manifest.inflight_upload_keys.is_empty() {
                let old_inflight = std::mem::take(&mut manifest.inflight_upload_keys);
                for key in old_inflight {
                    handled_keys.insert(key.clone());
                    match store.head(&key) {
                        Ok(meta) => {
                            if key.ends_with(".ospan") {
                                scrub_unlisted_remote_span_object(
                                    store,
                                    &scratch,
                                    &scratch_store,
                                    &key,
                                    &meta.etag,
                                    meta.last_modified_ms,
                                    &target_tenant,
                                    compiled,
                                    &mut orphan_idx,
                                    &mut verified_clean_keys,
                                    &mut report,
                                );
                            } else if key.ends_with(".ometric") {
                                scrub_unlisted_remote_metric_object(
                                    store,
                                    &scratch,
                                    &scratch_store,
                                    &key,
                                    &meta.etag,
                                    meta.last_modified_ms,
                                    &target_tenant,
                                    compiled,
                                    &mut orphan_idx,
                                    &mut verified_clean_keys,
                                    &mut report,
                                );
                            }
                        }
                        Err(crate::storage::StorageError::NotFound { .. }) => {
                            absent_inflight_keys.push(key);
                        }
                        Err(err) => {
                            report.errors.push(format!(
                                "head declared in-flight remote OTel segment {key}: {err}"
                            ));
                        }
                    }
                }
                manifest_dirty = true;
                touched_unlisted_or_inflight = true;
            }

            // Persist updated remote manifest with strict CAS BEFORE deleting predecessor objects
            // so pending delete obligations survive crashes or transient DELETE failures.
            let mut current_etag = if !mobj.etag.is_empty() {
                mobj.etag.clone()
            } else {
                match store.head(&mobj.key) {
                    Ok(meta) => meta.etag,
                    Err(err) => {
                        report.errors.push(format!(
                            "head remote OTel manifest {} for CAS etag: {err}",
                            mobj.key
                        ));
                        continue;
                    }
                }
            };
            if manifest_dirty {
                manifest.gdpr_erasure_epoch = manifest.gdpr_erasure_epoch.saturating_add(1);
                manifest.updated_at_ms = Utc::now().timestamp_millis();
                let manifest_bytes = serde_json::to_vec(&manifest)
                    .context("serialize updated remote OTel manifest")?;
                match store.put_if_match(&mobj.key, &manifest_bytes, Some(&current_etag)) {
                    Ok(meta) => {
                        current_etag = meta.etag;
                    }
                    Err(err) => {
                        report.errors.push(format!(
                            "CAS update remote OTel manifest {} before predecessor delete: {err}",
                            mobj.key
                        ));
                        continue;
                    }
                }
            }

            // Astra R2-08: after bumping the manifest CAS fence, re-check any in-flight key that
            // was not yet uploaded before our CAS in case the publisher uploaded it right before
            // failing its final manifest CAS.
            for key in absent_inflight_keys {
                match store.head(&key) {
                    Ok(meta) => {
                        if key.ends_with(".ospan") {
                            scrub_unlisted_remote_span_object(
                                store,
                                &scratch,
                                &scratch_store,
                                &key,
                                &meta.etag,
                                meta.last_modified_ms,
                                &target_tenant,
                                compiled,
                                &mut orphan_idx,
                                &mut verified_clean_keys,
                                &mut report,
                            );
                        } else if key.ends_with(".ometric") {
                            scrub_unlisted_remote_metric_object(
                                store,
                                &scratch,
                                &scratch_store,
                                &key,
                                &meta.etag,
                                meta.last_modified_ms,
                                &target_tenant,
                                compiled,
                                &mut orphan_idx,
                                &mut verified_clean_keys,
                                &mut report,
                            );
                        }
                    }
                    Err(crate::storage::StorageError::NotFound { .. }) => {}
                    Err(err) => {
                        report.errors.push(format!(
                            "re-check in-flight remote OTel segment {key} after CAS fence: {err}"
                        ));
                    }
                }
            }

            // Drain all persisted predecessor delete obligations fail-closed.
            // Astra P0-09: ONLY `StorageError::NotFound` confirms physical absence; any other HEAD
            // error (timeout, 500, 403, network) MUST fail closed and preserve the delete obligation!
            if !manifest.pending_gdpr_remote_deletes.is_empty() {
                let mut still_pending = Vec::new();
                let mut drained_any = false;
                for key in manifest.pending_gdpr_remote_deletes.drain(..) {
                    handled_keys.insert(key.clone());
                    match store.delete(&key) {
                        Ok(()) => match store.head(&key) {
                            Err(crate::storage::StorageError::NotFound { .. }) => {
                                report.remote_objects_deleted += 1;
                                drained_any = true;
                            }
                            Err(err) => {
                                report.errors.push(format!(
                                    "verify deletion of remote OTel predecessor {key} failed (non-NotFound HEAD error): {err}"
                                ));
                                still_pending.push(key);
                            }
                            Ok(_) => {
                                report.errors.push(format!(
                                    "remote OTel predecessor {key} still exists after delete"
                                ));
                                still_pending.push(key);
                            }
                        },
                        Err(err) => {
                            report.errors.push(format!(
                                "delete remote OTel predecessor {key} failed: {err}"
                            ));
                            still_pending.push(key);
                        }
                    }
                }
                manifest.pending_gdpr_remote_deletes = still_pending;
                if drained_any {
                    manifest.updated_at_ms = Utc::now().timestamp_millis();
                    let manifest_bytes = serde_json::to_vec(&manifest)
                        .context("serialize remote OTel manifest after delete drain")?;
                    match store.put_if_match(&mobj.key, &manifest_bytes, Some(&current_etag)) {
                        Ok(meta) => {
                            current_etag = meta.etag;
                        }
                        Err(err) => {
                            report.errors.push(format!(
                                "CAS persist remote OTel manifest {} after delete drain: {err}",
                                mobj.key
                            ));
                        }
                    }
                }
            }

            if report.errors.len() == errors_before_manifest && !current_etag.is_empty() {
                verified_clean_keys.insert(mobj.key.clone(), current_etag);
                verified_manifest_handled.insert(mobj.key, manifest_active_keys);
            }
        }

        // Astra P0-09 + R2-08: Reconcile unlisted/orphaned remote `.ospan` and `.ometric` objects
        // (e.g. a segment PUT followed by a pause/crash before manifest PUT, or when no manifest
        // exists yet). Rewrites in place via CAS when unrelated/redacted rows survive so in-flight
        // uploads NEVER lose surviving rows, and deletes + verifies `NotFound` only when 0 rows survive!
        if compiled.has_tenant(&target_tenant) {
            for obj in span_objs {
                if handled_keys.contains(&obj.key) {
                    continue;
                }
                if !obj.etag.is_empty()
                    && verified_clean_keys
                        .get(&obj.key)
                        .is_some_and(|e| e == &obj.etag)
                {
                    continue;
                }
                if let Some(node) = extract_remote_otel_node_from_key(&clean_prefix, &obj.key) {
                    if protected_nodes.contains(node) {
                        continue;
                    }
                }
                if scrub_unlisted_remote_span_object(
                    store,
                    &scratch,
                    &scratch_store,
                    &obj.key,
                    &obj.etag,
                    obj.last_modified_ms,
                    &target_tenant,
                    compiled,
                    &mut orphan_idx,
                    &mut verified_clean_keys,
                    &mut report,
                ) {
                    touched_unlisted_or_inflight = true;
                }
            }

            for obj in metric_objs {
                if handled_keys.contains(&obj.key) {
                    continue;
                }
                if !obj.etag.is_empty()
                    && verified_clean_keys
                        .get(&obj.key)
                        .is_some_and(|e| e == &obj.etag)
                {
                    continue;
                }
                if let Some(node) = extract_remote_otel_node_from_key(&clean_prefix, &obj.key) {
                    if protected_nodes.contains(node) {
                        continue;
                    }
                }
                if scrub_unlisted_remote_metric_object(
                    store,
                    &scratch,
                    &scratch_store,
                    &obj.key,
                    &obj.etag,
                    obj.last_modified_ms,
                    &target_tenant,
                    compiled,
                    &mut orphan_idx,
                    &mut verified_clean_keys,
                    &mut report,
                ) {
                    touched_unlisted_or_inflight = true;
                }
            }
        }

        if !report.errors.is_empty() || !touched_unlisted_or_inflight {
            break;
        }
        if pass + 1 >= MAX_REMOTE_GDPR_PASSES {
            report.errors.push(format!(
                "remote OTel GDPR sweep still observed concurrent unlisted/in-flight mutations after {MAX_REMOTE_GDPR_PASSES} passes"
            ));
            break;
        }
    }

    report.verified_clean = report.errors.is_empty();
    Ok(report)
}

/// Combined summary returned by [`OtelStore::flush_and_maintain`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelMaintenanceReport {
    pub flush: OtelFlushReport,
    pub compaction: OtelCompactionReport,
    pub ttl_eviction: OtelEvictionReport,
    pub fifo_eviction: OtelEvictionReport,
}

// ============================================================================
// Public Canonical OTel Record Types
// ============================================================================

/// Canonical native OTel span stored in `<data_dir>/otel/spans/*.ospan`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelSpanRecord {
    pub trace_id: String,
    pub span_id: String,
    #[serde(default)]
    pub parent_span_id: String,
    pub service_name: String,
    pub span_name: String,
    #[serde(default)]
    pub span_kind: String,
    pub start_time_ns: i64,
    pub end_time_ns: i64,
    pub duration_ns: u64,
    #[serde(default)]
    pub status_code: String,
    #[serde(default)]
    pub status_message: String,
    #[serde(default)]
    pub http_method: Option<String>,
    #[serde(default)]
    pub http_status_code: Option<u16>,
    #[serde(default)]
    pub http_route: Option<String>,
    #[serde(default)]
    pub host_name: Option<String>,
    #[serde(default)]
    pub peer_ip: Option<String>,
    #[serde(default)]
    pub attributes: Map<String, Value>,
    #[serde(default)]
    pub resource_attributes: Map<String, Value>,
    /// Optional span events array preserved losslessly from OTLP.
    #[serde(default)]
    pub events: Vec<Value>,
    /// Server-assigned tenant scope (stamped from `X-Tenant-Id` at ingest; defaults to `"default"`).
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
}

impl OtelSpanRecord {
    /// Resolve an attribute value checking `attributes` first, then `resource_attributes`.
    pub fn attr_str(&self, key: &str) -> Option<String> {
        map_value_as_string(self.attributes.get(key))
            .or_else(|| map_value_as_string(self.resource_attributes.get(key)))
    }

    /// Resolve a span-only attribute as non-empty string.
    pub fn span_attr_str(&self, key: &str) -> Option<String> {
        map_value_as_string(self.attributes.get(key))
    }

    /// Resolve a resource-only attribute as non-empty string.
    pub fn resource_attr_str(&self, key: &str) -> Option<String> {
        map_value_as_string(self.resource_attributes.get(key))
    }

    /// Effective source IP entity overlay (`peer_ip` -> `client.address` -> `network.peer.address` -> `net.peer.ip`).
    pub fn resolved_src_ip(&self) -> String {
        self.peer_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .or_else(|| {
                ["client.address", "network.peer.address", "net.peer.ip", "http.client_ip"]
                    .iter()
                    .find_map(|k| self.span_attr_str(k))
                    .map(|s| s.to_ascii_lowercase())
            })
            .unwrap_or_default()
    }

    /// Effective destination IP/host entity overlay (`server.address` -> `net.peer.name`).
    pub fn resolved_dest_ip(&self) -> String {
        ["server.address", "net.host.ip"]
            .iter()
            .find_map(|k| self.span_attr_str(k))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default()
    }

    /// Effective user entity overlay (`enduser.id` -> `user.name`).
    pub fn resolved_user(&self) -> String {
        ["enduser.id", "user.name"]
            .iter()
            .find_map(|k| self.attr_str(k))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default()
    }

    /// Effective host entity overlay (`host_name` -> `resource_attributes["host.name"]` -> `attributes["host.name"]`).
    pub fn resolved_host(&self) -> String {
        self.host_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .or_else(|| {
                self.resource_attr_str("host.name")
                    .or_else(|| self.span_attr_str("host.name"))
                    .or_else(|| self.resource_attr_str("k8s.node.name"))
                    .map(|s| s.to_ascii_lowercase())
            })
            .unwrap_or_default()
    }

    /// True if this span carries OTLP ERROR status.
    #[inline]
    pub fn is_error(&self) -> bool {
        self.status_code.eq_ignore_ascii_case("ERROR")
    }
}

/// v2.7.6 and older logged NaN/Infinity as `null` in the WAL and then refused the frame at replay
/// (f169). Read `null` as the value the OTLP decoder stores for a non-finite number.
fn f64_or_null<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<f64, D::Error> {
    Ok(Option::<f64>::deserialize(d)?.unwrap_or(0.0))
}

/// [`f64_or_null`] for histogram bounds, where a non-finite bound is dropped: a trailing `+Inf`
/// bound is implied by OTLP's `bucket_counts.len() == explicit_bounds.len() + 1`.
fn finite_f64s<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<f64>, D::Error> {
    Ok(Vec::<Option<f64>>::deserialize(d)?.into_iter().flatten().collect())
}

/// Canonical native OTel metric data point stored in `<data_dir>/otel/metrics/*.ometric`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelMetricPoint {
    pub metric_name: String,
    /// `"gauge"` | `"sum"` | `"histogram"`
    pub metric_type: String,
    #[serde(default)]
    pub service_name: String,
    #[serde(default)]
    pub host_name: Option<String>,
    pub timestamp_ms: i64,
    #[serde(deserialize_with = "f64_or_null")]
    pub value_f64: f64,
    #[serde(default)]
    pub count: u64,
    #[serde(default, deserialize_with = "f64_or_null")]
    pub sum: f64,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub attributes: Map<String, Value>,
    #[serde(default)]
    pub resource_attributes: Map<String, Value>,
    /// OTLP aggregation temporality: `0` = UNSPECIFIED, `1` = DELTA, `2` = CUMULATIVE.
    #[serde(default)]
    pub aggregation_temporality: u8,
    /// Optional histogram bucket counts.
    #[serde(default)]
    pub bucket_counts: Vec<u64>,
    /// Optional histogram explicit bounds.
    #[serde(default, deserialize_with = "finite_f64s")]
    pub explicit_bounds: Vec<f64>,
    /// Server-assigned tenant scope (stamped from `X-Tenant-Id` at ingest; defaults to `"default"`).
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
}

impl OtelMetricPoint {
    /// Resolve a tag key over `attributes` first, then `resource_attributes`, with the
    /// `instance` -> `host.name` / `k8s.node.name` fallback matching NanoSIEM's ClickHouse query layer.
    pub fn resolve_tag(&self, key: &str) -> String {
        if let Some(v) = map_value_as_string(self.attributes.get(key)) {
            return v;
        }
        if let Some(v) = map_value_as_string(self.resource_attributes.get(key)) {
            return v;
        }
        if key == "service.name" && !self.service_name.is_empty() {
            return self.service_name.clone();
        }
        if key == "host.name" {
            if let Some(ref h) = self.host_name {
                if !h.is_empty() {
                    return h.clone();
                }
            }
        }
        if key == "instance" {
            if let Some(ref h) = self.host_name {
                if !h.is_empty() {
                    return h.clone();
                }
            }
            if let Some(h) = map_value_as_string(self.resource_attributes.get("host.name")) {
                return h;
            }
            if let Some(n) = map_value_as_string(self.resource_attributes.get("k8s.node.name")) {
                return n;
            }
        }
        String::new()
    }

    /// Resolve the host/pod identity for Infra Hosts inventory.
    ///
    /// Priority:
    /// 1. Explicit `resource_attributes["host.name"]` (nodes, VMs, and collectors that mint a
    ///    synthetic unique host key like `cluster/ns/pod`).
    /// 2. Kubernetes pod identity from `resource_attributes["k8s.pod.name"]` (qualified with
    ///    `nano.cluster` / `k8s.namespace.name` when present) so K8s pods without `host.name`
    ///    do NOT all collapse onto `k8s.node.name`.
    /// 3. Promoted `self.host_name`.
    /// 4. Fallback `resource_attributes["k8s.node.name"]`.
    pub fn resolved_host_name(&self) -> Option<String> {
        if let Some(h) = map_value_as_string(self.resource_attributes.get("host.name")) {
            return Some(h);
        }
        if let Some(pod) = map_value_as_string(self.resource_attributes.get("k8s.pod.name")) {
            let cluster = map_value_as_string(self.resource_attributes.get("nano.cluster"));
            let ns = map_value_as_string(self.resource_attributes.get("k8s.namespace.name"));
            return Some(match (cluster, ns) {
                (Some(c), Some(n)) => format!("{c}/{n}/{pod}"),
                (None, Some(n)) => format!("{n}/{pod}"),
                (Some(c), None) => format!("{c}/{pod}"),
                (None, None) => pod,
            });
        }
        self.host_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| map_value_as_string(self.resource_attributes.get("k8s.node.name")))
    }

    /// Resolve a resource attribute as non-empty string.
    pub fn resource_attr_str(&self, key: &str) -> Option<String> {
        map_value_as_string(self.resource_attributes.get(key))
    }

    /// Resolve a data-point attribute as non-empty string.
    pub fn attr_str(&self, key: &str) -> Option<String> {
        map_value_as_string(self.attributes.get(key))
    }

    /// Compute a stable per-series hash matching ClickHouse's `nano_sid` for per-series rate math.
    fn series_fingerprint(&self) -> u64 {
        let mut key = String::with_capacity(128);
        key.push_str(&self.metric_name);
        key.push('\x1f');
        key.push_str(&self.service_name);
        key.push('\x1f');
        let mut attrs: Vec<(&String, String)> = self
            .attributes
            .iter()
            .map(|(k, v)| (k, value_to_plain_string(v)))
            .collect();
        attrs.sort_by(|a, b| a.0.cmp(b.0));
        for (k, v) in attrs {
            key.push_str(k);
            key.push('=');
            key.push_str(&v);
            key.push('\x1e');
        }
        key.push('\x1f');
        let mut rattrs: Vec<(&String, String)> = self
            .resource_attributes
            .iter()
            .map(|(k, v)| (k, value_to_plain_string(v)))
            .collect();
        rattrs.sort_by(|a, b| a.0.cmp(b.0));
        for (k, v) in rattrs {
            key.push_str(k);
            key.push('=');
            key.push_str(&v);
            key.push('\x1e');
        }
        xxh3_64_with_seed(key.as_bytes(), 0x4D45_5452_4943_5349)
    }
}

// ============================================================================
// Query Request & Response Contracts
// ============================================================================

/// Metric aggregation modes supported natively by [`OtelStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtelMetricAgg {
    #[default]
    Avg,
    Sum,
    Min,
    Max,
    Count,
    Rate,
    P50,
    P95,
    P99,
}

impl OtelMetricAgg {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "avg" | "mean" => Some(Self::Avg),
            "sum" => Some(Self::Sum),
            "min" => Some(Self::Min),
            "max" => Some(Self::Max),
            "count" => Some(Self::Count),
            "rate" => Some(Self::Rate),
            "p50" | "median" => Some(Self::P50),
            "p95" => Some(Self::P95),
            "p99" => Some(Self::P99),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Avg => "avg",
            Self::Sum => "sum",
            Self::Min => "min",
            Self::Max => "max",
            Self::Count => "count",
            Self::Rate => "rate",
            Self::P50 => "p50",
            Self::P95 => "p95",
            Self::P99 => "p99",
        }
    }
}

/// Tag equality filter for metric series queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelTagFilter {
    pub key: String,
    pub value: String,
}

/// Query parameters for [`OtelStore::query_metric_series`] & [`OtelStore::evaluate_metric_scalar`].
#[derive(Debug, Clone)]
pub struct OtelMetricSeriesQuery {
    pub metric_name: String,
    pub service_name: Option<String>,
    pub start_ms: i64,
    pub end_ms: i64,
    pub step_secs: u64,
    pub agg: OtelMetricAgg,
    pub group_by: Option<String>,
    pub filters: Vec<OtelTagFilter>,
}

/// Single bucketed time-series data point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelTimePoint {
    pub timestamp_ms: i64,
    pub value: f64,
}

/// One labelled series returned by [`OtelStore::query_metric_series`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelMetricSeries {
    pub key: String,
    pub points: Vec<OtelTimePoint>,
}

/// Filters for [`OtelStore::list_traces`].
#[derive(Debug, Clone, Default)]
pub struct OtelTraceListQuery {
    pub start_ns: i64,
    pub end_ns: i64,
    pub service: Option<String>,
    pub errors_only: bool,
    pub min_duration_ns: Option<u64>,
    pub limit: Option<u32>,
    pub before_ns: Option<i64>,
}

/// Per-trace summary row returned by [`OtelStore::list_traces`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelTraceSummary {
    pub trace_id: String,
    pub root_service: String,
    pub root_name: String,
    pub span_count: u64,
    pub error_count: u64,
    pub duration_ns: u64,
    pub start_time_ns: i64,
}

/// Sort key for [`OtelStore::services_overview`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OtelServicesSort {
    #[default]
    Rate,
    P95,
    Name,
    ErrorRate,
}

/// Filters for [`OtelStore::services_overview`].
#[derive(Debug, Clone, Default)]
pub struct OtelServicesQuery {
    pub start_ns: i64,
    pub end_ns: i64,
    pub sparkline_step_secs: u64,
    pub q: Option<String>,
    pub health: Option<String>,
    pub sort: OtelServicesSort,
    pub offset: u32,
    pub limit: Option<u32>,
}

/// Per-service RED overview row returned by [`OtelStore::services_overview`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelServiceOverviewRow {
    pub service: String,
    pub request_count: i64,
    pub error_count: i64,
    pub rate_per_sec: f64,
    pub error_rate: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub health: &'static str,
    pub sparkline: Vec<OtelTimePoint>,
    /// Per-bucket error rate (0..1) aligned 1:1 with `sparkline`.
    #[serde(default)]
    pub error_sparkline: Vec<OtelTimePoint>,
    /// Per-bucket p95 latency (ms) aligned 1:1 with `sparkline`.
    #[serde(default)]
    pub p95_sparkline: Vec<OtelTimePoint>,
}

/// Streaming SLO attainment + telemetry coverage computed directly from [`OtelStore`]
/// spans and metrics for one service over `[start_ns, end_ns]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelSloEvaluation {
    /// Total spans matching `service` in `[start_ns, end_ns]`.
    pub total: u64,
    /// Good spans matching the SLI predicate in `[start_ns, end_ns]`.
    pub good: u64,
    /// Distinct minute/hour activity samples observed in `[start_ns - max_gap, end_ns]`.
    pub activity_samples: u64,
    /// Earliest observed activity timestamp (unix seconds) in `[start_ns - max_gap, end_ns]`, or 0.
    pub first_seen_unix: i64,
    /// Maximum gap in seconds between consecutive activity samples in `[start_ns - max_gap, end_ns]`.
    pub max_gap_secs: i64,
    /// True when any OTel spans or metrics were observed for `service` in the coverage window.
    pub has_otel_telemetry: bool,
}

/// Per-bucket latency percentiles for [`OtelServiceDetail`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelLatencyPoint {
    pub timestamp_ms: i64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
}

/// Per-endpoint breakdown row for [`OtelServiceDetail`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelServiceEndpointRow {
    pub span_name: String,
    pub request_count: i64,
    pub error_rate: f64,
    pub p95_ms: f64,
}

/// Click-through trace exemplar for [`OtelServiceDetail`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelServiceExemplar {
    pub trace_id: String,
    pub duration_ms: f64,
    pub error: bool,
    pub start_time_ns: i64,
    pub span_name: String,
}

/// Full service detail payload returned by [`OtelStore::service_detail`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelServiceDetail {
    pub service: String,
    pub rate: Vec<OtelTimePoint>,
    pub errors: Vec<OtelTimePoint>,
    pub latency: Vec<OtelLatencyPoint>,
    pub endpoints: Vec<OtelServiceEndpointRow>,
    pub exemplars: Vec<OtelServiceExemplar>,
}

/// Filters for [`OtelStore::infra_hosts`].
#[derive(Debug, Clone, Default)]
pub struct OtelInfraHostsQuery {
    pub start_ms: i64,
    pub end_ms: i64,
    pub q: Option<String>,
    pub group: Option<String>,
    pub env: Option<String>,
    pub status: Option<String>,
    pub offset: u32,
    pub limit: Option<u32>,
}

/// Per-host infrastructure inventory row returned by [`OtelStore::infra_hosts`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelInfraHostRow {
    pub host: String,
    pub group: Option<String>,
    pub cpu_pct: Option<f64>,
    pub mem_pct: Option<f64>,
    pub load: Option<f64>,
    pub net_bytes_per_sec: Option<f64>,
    pub kind: String,
    pub node_name: String,
    pub pod_name: String,
    pub namespace: String,
    pub workload: String,
    pub phase: String,
    pub cluster: String,
    pub region: String,
    pub instance_type: String,
    pub cpu_cores: Option<f64>,
    pub mem_bytes: Option<f64>,
    pub restarts: Option<f64>,
    pub status: &'static str,
}

/// Filters for [`OtelStore::rum_summary`].
#[derive(Debug, Clone, Default)]
pub struct OtelRumQuery {
    pub start_ms: i64,
    pub end_ms: i64,
    pub step_secs: u64,
    pub page: Option<String>,
    pub browser: Option<String>,
    pub env: Option<String>,
}

/// Per-page RUM breakdown row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelRumTopPage {
    pub page: String,
    pub views: i64,
    pub lcp_ms: Option<f64>,
}

/// Recent JS error sample for RUM summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelRumRecentError {
    pub message: String,
    pub page: String,
    pub timestamp_ns: i64,
    pub user: String,
    pub src_ip: String,
    pub session: String,
}

/// Complete RUM summary payload returned by [`OtelStore::rum_summary`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtelRumSummary {
    pub lcp_ms: Option<f64>,
    pub inp_ms: Option<f64>,
    pub cls: Option<f64>,
    pub page_views: i64,
    pub page_views_series: Vec<OtelTimePoint>,
    pub js_errors: i64,
    pub top_pages: Vec<OtelRumTopPage>,
    pub recent_errors: Vec<OtelRumRecentError>,
}

/// Metadata summary returned after appending a span segment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpanSegmentMeta {
    pub segment_id: String,
    pub file_name: String,
    pub row_count: u64,
    pub min_time_ns: i64,
    pub max_time_ns: i64,
    pub services: Vec<String>,
    #[serde(default)]
    pub tenants: Vec<String>,
    pub file_bytes: u64,
    pub created_at_ms: i64,
}

/// Metadata summary returned after appending a metric segment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricSegmentMeta {
    pub segment_id: String,
    pub file_name: String,
    pub row_count: u64,
    pub min_time_ms: i64,
    pub max_time_ms: i64,
    pub metric_names: Vec<String>,
    pub services: Vec<String>,
    #[serde(default)]
    pub tenants: Vec<String>,
    pub file_bytes: u64,
    pub created_at_ms: i64,
}

/// Summary stats for observability health / inspection.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OtelStoreStats {
    pub span_segments: usize,
    pub total_spans: u64,
    pub span_bytes: u64,
    pub metric_segments: usize,
    pub total_metric_points: u64,
    pub metric_bytes: u64,
}

// ============================================================================
// On-Disk Manifests & Columnar Chunk Binary Representations
// ============================================================================

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Insert `seqs` into a sorted, coalesced list of inclusive `[start, end]` WAL sequence ranges,
/// folding ONLY sequences `<= retired_seq_floor` (from durably retired WAL generations) or
/// contiguous prefixes starting at `committed_through + 1` into `committed_through` (Astra P1-26).
///
/// NEVER blindly trims live ranges (`> retired_seq_floor`) that could still exist in the active
/// `otel.wal` on disk!
fn insert_wal_seqs_with_floor(
    ranges: &mut Vec<[u64; 2]>,
    committed_through: &mut u64,
    last_wal_seq: &mut u64,
    seqs: &[u64],
    retired_seq_floor: u64,
) {
    if retired_seq_floor > *committed_through {
        *committed_through = retired_seq_floor;
        *last_wal_seq = (*last_wal_seq).max(retired_seq_floor);
    }
    for &s in seqs {
        if s == 0 {
            continue;
        }
        *last_wal_seq = (*last_wal_seq).max(s);
        if s > *committed_through {
            ranges.push([s, s]);
        }
    }
    if ranges.is_empty() {
        return;
    }
    ranges.sort_unstable_by_key(|r| (r[0], r[1]));
    let mut merged: Vec<[u64; 2]> = Vec::with_capacity(ranges.len());
    for mut r in ranges.drain(..) {
        if r[1] <= *committed_through {
            continue;
        }
        if r[0] <= *committed_through {
            r[0] = (*committed_through).saturating_add(1);
        }
        if let Some(last) = merged.last_mut() {
            if r[0] <= last[1].saturating_add(1) {
                last[1] = last[1].max(r[1]);
                continue;
            }
        }
        merged.push(r);
    }
    // Fold any contiguous prefix starting at `committed_through + 1` into `committed_through`.
    let mut prefix_drop = 0usize;
    for r in &merged {
        if r[0] <= (*committed_through).saturating_add(1) {
            *committed_through = (*committed_through).max(r[1]);
            prefix_drop += 1;
        } else {
            break;
        }
    }
    if prefix_drop > 0 {
        merged.drain(..prefix_drop);
    }
    *ranges = merged;
}

/// Remove the exact set of `retired_seqs` from sorted, disjoint `ranges` AFTER the WAL prefix
/// containing those exact frames has been durably removed from disk (Astra P1-26).
fn remove_retired_wal_seqs(ranges: &mut Vec<[u64; 2]>, retired_seqs: &[u64]) {
    if ranges.is_empty() || retired_seqs.is_empty() {
        return;
    }
    let mut sorted = retired_seqs.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out: Vec<[u64; 2]> = Vec::with_capacity(ranges.len());
    let mut idx = 0usize;
    for &[start, end] in ranges.iter() {
        while idx < sorted.len() && sorted[idx] < start {
            idx += 1;
        }
        let mut cur_opt = Some(start);
        while idx < sorted.len() && sorted[idx] <= end {
            let rem = sorted[idx];
            if let Some(cur) = cur_opt {
                if rem > cur {
                    out.push([cur, rem - 1]);
                }
            }
            cur_opt = rem.checked_add(1);
            idx += 1;
        }
        if let Some(cur) = cur_opt {
            if cur <= end {
                out.push([cur, end]);
            }
        }
    }
    *ranges = out;
}

/// O(log N) check whether WAL frame sequence `seq` is already committed in
/// `(committed_through, ranges)`.
fn wal_seq_committed_in(committed_through: u64, ranges: &[[u64; 2]], seq: u64) -> bool {
    if seq == 0 {
        return false;
    }
    if seq <= committed_through {
        return true;
    }
    if ranges.is_empty() {
        return false;
    }
    ranges
        .binary_search_by(|r| {
            if seq < r[0] {
                Ordering::Greater
            } else if seq > r[1] {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

/// Durable identity of a committed WAL frame combining sequence number, writer epoch, WAL
/// generation, and payload CRC32C so reused legacy `wal_writer_epoch == 0` sequences after an
/// N-1 rollback are NEVER falsely skipped (Astra R2-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
struct CommittedWalFrameId {
    seq: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    wal_writer_epoch: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    wal_gen: u64,
    crc32c: u32,
}

fn insert_wal_frame_crcs(
    existing: &mut Vec<CommittedWalFrameId>,
    new_frames: &[CommittedWalFrameId],
    prune_modern_below_floor: Option<u64>,
) {
    if let Some(floor) = prune_modern_below_floor {
        if floor > 0 {
            existing.retain(|f| f.wal_writer_epoch == 0 || f.seq > floor);
        }
    }
    if new_frames.is_empty() {
        return;
    }
    existing.extend_from_slice(new_frames);
    existing.sort_unstable();
    existing.dedup();
}

fn remove_retired_wal_frame_crcs(existing: &mut Vec<CommittedWalFrameId>, retired_seqs: &[u64]) {
    if existing.is_empty() || retired_seqs.is_empty() {
        return;
    }
    let retired: HashSet<u64> = retired_seqs.iter().copied().collect();
    existing.retain(|f| !retired.contains(&f.seq));
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SpanManifest {
    version: u32,
    generation: u64,
    segments: Vec<SpanSegmentMeta>,
    /// Monotonic high-water mark of committed span WAL sequence IDs (Astra P1-26).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    last_wal_seq: u64,
    /// Durable WAL generation associated with retired sequence compaction (Astra P1-26).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    wal_generation: u64,
    /// Monotonic writer epoch (`>= 1` for modern HEAD writers; `0` for legacy `rc.16`/`rc.17`
    /// writers without epoch support) preventing sequence-reuse skips after rollback (Astra R2-02).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    wal_writer_epoch: u64,
    /// Every span WAL seq `1..=committed_wal_seq_through` is durably committed and retired from
    /// active WAL files (Astra P1-26).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    committed_wal_seq_through: u64,
    /// Coalesced inclusive `[start, end]` ranges of span WAL frame seqs `> committed_wal_seq_through`
    /// durably committed into `segments` (Astra P1-26). Retained until durably retired from WAL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    committed_wal_seq_ranges: Vec<[u64; 2]>,
    /// Exact `(seq, wal_writer_epoch, payload_crc32c)` identities of committed frames from the
    /// active unrotated WAL / legacy replay; cleared once the WAL is durably rotated (Astra R2-02).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    committed_wal_frame_crcs: Vec<CommittedWalFrameId>,
    /// Monotonic GDPR erasure epoch incremented when local span segments are scrubbed (Astra P0-09).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    gdpr_erasure_epoch: u64,
    /// Predecessor local `.ospan` filenames removed by GDPR erasure awaiting verified unlink (Astra P0-09B).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_gdpr_local_deletes: Vec<String>,
    /// Predecessor remote `.ospan` filenames removed by GDPR erasure awaiting verified ObjectStore delete (Astra P0-09B).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_gdpr_remote_deletes: Vec<String>,
}

impl SpanManifest {
    fn max_wal_seq(&self) -> u64 {
        let from_ranges = self
            .committed_wal_seq_ranges
            .iter()
            .map(|r| r[1])
            .max()
            .unwrap_or(0);
        self.last_wal_seq
            .max(self.committed_wal_seq_through)
            .max(from_ranges)
    }
}

impl Default for SpanManifest {
    fn default() -> Self {
        Self {
            version: OTEL_MANIFEST_VERSION,
            generation: 0,
            segments: Vec::new(),
            last_wal_seq: 0,
            wal_generation: 0,
            wal_writer_epoch: 0,
            committed_wal_seq_through: 0,
            committed_wal_seq_ranges: Vec::new(),
            committed_wal_frame_crcs: Vec::new(),
            gdpr_erasure_epoch: 0,
            pending_gdpr_local_deletes: Vec::new(),
            pending_gdpr_remote_deletes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MetricManifest {
    version: u32,
    generation: u64,
    segments: Vec<MetricSegmentMeta>,
    /// Monotonic high-water mark of committed metric WAL sequence IDs (Astra P1-26).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    last_wal_seq: u64,
    /// Durable WAL generation associated with retired sequence compaction (Astra P1-26).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    wal_generation: u64,
    /// Monotonic writer epoch (`>= 1` for modern HEAD writers; `0` for legacy `rc.16`/`rc.17`
    /// writers without epoch support) preventing sequence-reuse skips after rollback (Astra R2-02).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    wal_writer_epoch: u64,
    /// Every metric WAL seq `1..=committed_wal_seq_through` is durably committed and retired from
    /// active WAL files (Astra P1-26).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    committed_wal_seq_through: u64,
    /// Coalesced inclusive `[start, end]` ranges of metric WAL frame seqs `> committed_wal_seq_through`
    /// durably committed into `segments` (Astra P1-26). Retained until durably retired from WAL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    committed_wal_seq_ranges: Vec<[u64; 2]>,
    /// Exact `(seq, wal_writer_epoch, payload_crc32c)` identities of committed frames from the
    /// active unrotated WAL / legacy replay; cleared once the WAL is durably rotated (Astra R2-02).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    committed_wal_frame_crcs: Vec<CommittedWalFrameId>,
    /// Monotonic GDPR erasure epoch incremented when local metric segments are scrubbed (Astra P0-09).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    gdpr_erasure_epoch: u64,
    /// Predecessor local `.ometric` filenames removed by GDPR erasure awaiting verified unlink (Astra P0-09B).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_gdpr_local_deletes: Vec<String>,
    /// Predecessor remote `.ometric` filenames removed by GDPR erasure awaiting verified ObjectStore delete (Astra P0-09B).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_gdpr_remote_deletes: Vec<String>,
}

impl MetricManifest {
    fn max_wal_seq(&self) -> u64 {
        let from_ranges = self
            .committed_wal_seq_ranges
            .iter()
            .map(|r| r[1])
            .max()
            .unwrap_or(0);
        self.last_wal_seq
            .max(self.committed_wal_seq_through)
            .max(from_ranges)
    }
}

impl Default for MetricManifest {
    fn default() -> Self {
        Self {
            version: OTEL_MANIFEST_VERSION,
            generation: 0,
            segments: Vec::new(),
            last_wal_seq: 0,
            wal_generation: 0,
            wal_writer_epoch: 0,
            committed_wal_seq_through: 0,
            committed_wal_seq_ranges: Vec::new(),
            committed_wal_frame_crcs: Vec::new(),
            gdpr_erasure_epoch: 0,
            pending_gdpr_local_deletes: Vec::new(),
            pending_gdpr_remote_deletes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct OtelSpanChunkMetaV1 {
    offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
    #[allow(dead_code)]
    row_count: u32,
    min_time_ns: i64,
    max_time_ns: i64,
    min_service: String,
    max_service: String,
    trace_id_filter_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
struct OtelSpanSegmentHeaderV1 {
    #[allow(dead_code)]
    segment_id: String,
    #[allow(dead_code)]
    row_count: u64,
    #[allow(dead_code)]
    min_time_ns: i64,
    #[allow(dead_code)]
    max_time_ns: i64,
    #[allow(dead_code)]
    services: Vec<String>,
    trace_id_filter_bytes: Vec<u8>,
    chunks: Vec<OtelSpanChunkMetaV1>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OtelSpanChunkMeta {
    offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
    row_count: u32,
    min_time_ns: i64,
    max_time_ns: i64,
    min_service: String,
    max_service: String,
    trace_id_filter_bytes: Vec<u8>,
    tenants: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OtelSpanSegmentHeader {
    segment_id: String,
    row_count: u64,
    min_time_ns: i64,
    max_time_ns: i64,
    services: Vec<String>,
    tenants: Vec<String>,
    trace_id_filter_bytes: Vec<u8>,
    chunks: Vec<OtelSpanChunkMeta>,
}

#[derive(Debug, Clone, Deserialize)]
struct OtelSpanChunkColumnsV1 {
    trace_id: Vec<String>,
    span_id: Vec<String>,
    parent_span_id: Vec<String>,
    service_name: Vec<String>,
    span_name: Vec<String>,
    span_kind: Vec<String>,
    start_time_ns: Vec<i64>,
    end_time_ns: Vec<i64>,
    duration_ns: Vec<u64>,
    status_code: Vec<String>,
    status_message: Vec<String>,
    http_method: Vec<Option<String>>,
    http_status_code: Vec<Option<u16>>,
    http_route: Vec<Option<String>>,
    host_name: Vec<Option<String>>,
    peer_ip: Vec<Option<String>>,
    attributes_json: Vec<String>,
    resource_attributes_json: Vec<String>,
    events_json: Vec<String>,
}

/// Columnar (SoA) chunk payload for spans — groups homogeneous columns together so Zstd achieves
/// high compression on repeated trace_ids, service names, span names, and JSON attribute keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct OtelSpanChunkColumns {
    trace_id: Vec<String>,
    span_id: Vec<String>,
    parent_span_id: Vec<String>,
    service_name: Vec<String>,
    span_name: Vec<String>,
    span_kind: Vec<String>,
    start_time_ns: Vec<i64>,
    end_time_ns: Vec<i64>,
    duration_ns: Vec<u64>,
    status_code: Vec<String>,
    status_message: Vec<String>,
    http_method: Vec<Option<String>>,
    http_status_code: Vec<Option<u16>>,
    http_route: Vec<Option<String>>,
    host_name: Vec<Option<String>>,
    peer_ip: Vec<Option<String>>,
    attributes_json: Vec<String>,
    resource_attributes_json: Vec<String>,
    events_json: Vec<String>,
    tenant_id: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct OtelMetricChunkMetaV1 {
    offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
    row_count: u32,
    min_time_ms: i64,
    max_time_ms: i64,
    metric_names: Vec<String>,
    services: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct OtelMetricSegmentHeaderV1 {
    #[allow(dead_code)]
    segment_id: String,
    #[allow(dead_code)]
    row_count: u64,
    #[allow(dead_code)]
    min_time_ms: i64,
    #[allow(dead_code)]
    max_time_ms: i64,
    #[allow(dead_code)]
    metric_names: Vec<String>,
    #[allow(dead_code)]
    services: Vec<String>,
    hosts: Vec<String>,
    chunks: Vec<OtelMetricChunkMetaV1>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OtelMetricChunkMeta {
    offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
    row_count: u32,
    min_time_ms: i64,
    max_time_ms: i64,
    metric_names: Vec<String>,
    services: Vec<String>,
    tenants: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OtelMetricSegmentHeader {
    segment_id: String,
    row_count: u64,
    min_time_ms: i64,
    max_time_ms: i64,
    metric_names: Vec<String>,
    services: Vec<String>,
    hosts: Vec<String>,
    tenants: Vec<String>,
    chunks: Vec<OtelMetricChunkMeta>,
}

#[derive(Debug, Clone, Deserialize)]
struct OtelMetricChunkColumnsV1 {
    metric_name: Vec<String>,
    metric_type: Vec<String>,
    service_name: Vec<String>,
    host_name: Vec<Option<String>>,
    timestamp_ms: Vec<i64>,
    value_f64: Vec<f64>,
    count: Vec<u64>,
    sum: Vec<f64>,
    unit: Vec<String>,
    attributes_json: Vec<String>,
    resource_attributes_json: Vec<String>,
    aggregation_temporality: Vec<u8>,
    bucket_counts: Vec<Vec<u64>>,
    explicit_bounds: Vec<Vec<f64>>,
}

/// Columnar (SoA) chunk payload for metric points sorted by `(metric_name, service_name, timestamp_ms)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct OtelMetricChunkColumns {
    metric_name: Vec<String>,
    metric_type: Vec<String>,
    service_name: Vec<String>,
    host_name: Vec<Option<String>>,
    timestamp_ms: Vec<i64>,
    value_f64: Vec<f64>,
    count: Vec<u64>,
    sum: Vec<f64>,
    unit: Vec<String>,
    attributes_json: Vec<String>,
    resource_attributes_json: Vec<String>,
    aggregation_temporality: Vec<u8>,
    bucket_counts: Vec<Vec<u64>>,
    explicit_bounds: Vec<Vec<f64>>,
    tenant_id: Vec<String>,
}

// ============================================================================
// Compact Snapshot Segment Refs, Byte-Bounded Header LRU & Lock-Free Snapshot
// ============================================================================

/// Lightweight manifest-level span segment reference stored in [`OtelStoreSnapshot`].
/// Heavy decoded headers (`FuseFilter`s + per-chunk metadata) live in `OtelHeaderLruCache`
/// instead of being permanently pinned in RAM for every segment on disk!
#[derive(Debug, Clone)]
struct SpanSegmentRef {
    path: PathBuf,
    meta: SpanSegmentMeta,
    tenants: Vec<String>,
}

/// Lightweight manifest-level metric segment reference stored in [`OtelStoreSnapshot`].
#[derive(Debug, Clone)]
struct MetricSegmentRef {
    path: PathBuf,
    meta: MetricSegmentMeta,
    tenants: Vec<String>,
    has_hosts: bool,
}

struct OpenSpanSegment {
    #[allow(dead_code)]
    path: PathBuf,
    #[allow(dead_code)]
    meta: SpanSegmentMeta,
    tenants: Vec<String>,
    trace_filter: FuseFilter,
    chunks: Vec<OpenSpanChunkMeta>,
    est_bytes: usize,
}

impl OpenSpanSegment {
    fn estimated_heap_bytes(&self) -> usize {
        self.est_bytes
    }
}

struct OpenSpanChunkMeta {
    offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
    min_time_ns: i64,
    max_time_ns: i64,
    min_service: String,
    max_service: String,
    tenants: Vec<String>,
    trace_filter: FuseFilter,
}

struct OpenMetricSegment {
    #[allow(dead_code)]
    path: PathBuf,
    #[allow(dead_code)]
    meta: MetricSegmentMeta,
    tenants: Vec<String>,
    hosts: BTreeSet<String>,
    chunks: Vec<OtelMetricChunkMeta>,
}

impl OpenMetricSegment {
    fn estimated_heap_bytes(&self) -> usize {
        let hosts_bytes: usize = self.hosts.iter().map(|h| h.len() + 32).sum();
        let chunks_bytes: usize = self
            .chunks
            .iter()
            .map(|c| {
                c.metric_names.iter().map(|s| s.len() + 24).sum::<usize>()
                    + c.services.iter().map(|s| s.len() + 24).sum::<usize>()
                    + c.tenants.iter().map(|s| s.len() + 24).sum::<usize>()
                    + 96
            })
            .sum();
        hosts_bytes
            .saturating_add(chunks_bytes)
            .saturating_add(self.tenants.iter().map(String::len).sum::<usize>())
            .saturating_add(512)
    }
}

struct HeaderLruEntry<T> {
    value: Arc<T>,
    est_bytes: usize,
    seq: u64,
}

struct HeaderLruState<T> {
    entries: HashMap<PathBuf, HeaderLruEntry<T>>,
    lru_order: BTreeMap<u64, PathBuf>,
    next_seq: u64,
    current_bytes: usize,
}

/// Byte- and entry-bounded LRU cache for decoded [`OpenSpanSegment`] / [`OpenMetricSegment`]
/// headers & `FuseFilter`s so `OtelStoreSnapshot` never pins unbounded RAM across thousands of
/// on-disk segments.
struct OtelHeaderLruCache<T> {
    max_entries: usize,
    max_bytes: usize,
    inner: Mutex<HeaderLruState<T>>,
}

impl<T> OtelHeaderLruCache<T> {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(16 * 1024),
            inner: Mutex::new(HeaderLruState {
                entries: HashMap::new(),
                lru_order: BTreeMap::new(),
                next_seq: 1,
                current_bytes: 0,
            }),
        }
    }

    fn auto_sized() -> Self {
        let mem = crate::sizing::effective_container_memory_bytes();
        let default_bytes = usize::try_from(mem / 64)
            .unwrap_or(64 * 1024 * 1024)
            .clamp(4 * 1024 * 1024, 64 * 1024 * 1024);
        let max_bytes = std::env::var("NANO_OTEL_HEADER_CACHE_MAX_BYTES")
            .ok()
            .filter(|s| !crate::sizing::is_auto_or_empty(s))
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(default_bytes);
        Self::new(DEFAULT_OTEL_HEADER_LRU_MAX_ENTRIES, max_bytes)
    }

    fn get(&self, path: &Path) -> Option<Arc<T>> {
        let mut g = self.inner.lock().ok()?;
        let old_seq = g.entries.get(path)?.seq;
        let new_seq = g.next_seq;
        g.next_seq = g.next_seq.saturating_add(1);
        g.lru_order.remove(&old_seq);
        let val = {
            let e = g.entries.get_mut(path)?;
            e.seq = new_seq;
            Arc::clone(&e.value)
        };
        g.lru_order.insert(new_seq, path.to_path_buf());
        Some(val)
    }

    fn insert(&self, path: PathBuf, value: Arc<T>, est_bytes: usize) {
        let mut evicted: Vec<Arc<T>> = Vec::new();
        if let Ok(mut g) = self.inner.lock() {
            if let Some(old) = g.entries.remove(&path) {
                g.lru_order.remove(&old.seq);
                g.current_bytes = g.current_bytes.saturating_sub(old.est_bytes);
                evicted.push(old.value);
            }
            let seq = g.next_seq;
            g.next_seq = g.next_seq.saturating_add(1);
            g.entries.insert(
                path.clone(),
                HeaderLruEntry {
                    value,
                    est_bytes,
                    seq,
                },
            );
            g.lru_order.insert(seq, path.clone());
            g.current_bytes = g.current_bytes.saturating_add(est_bytes);

            while g.entries.len() > self.max_entries
                || (g.current_bytes > self.max_bytes && g.entries.len() > 1)
            {
                let Some((oldest_seq, oldest_path)) = g.lru_order.pop_first() else {
                    break;
                };
                if oldest_path == path {
                    g.lru_order.insert(oldest_seq, oldest_path);
                    break;
                }
                if let Some(old) = g.entries.remove(&oldest_path) {
                    g.current_bytes = g.current_bytes.saturating_sub(old.est_bytes);
                    evicted.push(old.value);
                }
            }
        }
        drop(evicted);
    }

    fn remove(&self, path: &Path) {
        let evicted = self.inner.lock().ok().and_then(|mut g| {
            let old = g.entries.remove(path)?;
            g.lru_order.remove(&old.seq);
            g.current_bytes = g.current_bytes.saturating_sub(old.est_bytes);
            Some(old.value)
        });
        drop(evicted);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().map(|g| g.entries.len()).unwrap_or(0)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RemoteOtelNodeManifest {
    version: u32,
    node_id: String,
    updated_at_ms: i64,
    span_generation: u64,
    metric_generation: u64,
    #[serde(default)]
    span_segments: Vec<SpanSegmentMeta>,
    #[serde(default)]
    metric_segments: Vec<MetricSegmentMeta>,
    /// Monotonic GDPR erasure epoch incremented when remote or local GDPR erasure scrubs this
    /// node's manifest, preventing dormant nodes from overwriting scrubbed manifests (Astra P0-09).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    gdpr_erasure_epoch: u64,
    /// Predecessor remote segment object keys removed by GDPR erasure awaiting verified DELETE (Astra P0-09B).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_gdpr_remote_deletes: Vec<String>,
    /// Active in-flight remote segment keys currently being uploaded before final manifest
    /// publication, fencing concurrent `gdpr_erase_remote_otel_objects` sweeps (Astra R2-08).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    inflight_upload_keys: Vec<String>,
}

/// Content/identity fingerprint of a [`RemoteOtelNodeManifest`] commit (excluding `updated_at_ms`)
/// used to safely reconcile ambiguous `put_if_match` responses without ever adopting a foreign
/// writer's manifest (Astra R2-07).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RemoteManifestCommitIdentity {
    version: u32,
    node_id: String,
    span_generation: u64,
    metric_generation: u64,
    gdpr_erasure_epoch: u64,
    pending_gdpr_remote_deletes: Vec<String>,
    inflight_upload_keys: Vec<String>,
    span_segments: Vec<(String, String, u64, u64, i64, i64)>,
    metric_segments: Vec<(String, String, u64, u64, i64, i64)>,
}

impl RemoteOtelNodeManifest {
    fn commit_identity(&self) -> RemoteManifestCommitIdentity {
        RemoteManifestCommitIdentity {
            version: self.version,
            node_id: self.node_id.clone(),
            span_generation: self.span_generation,
            metric_generation: self.metric_generation,
            gdpr_erasure_epoch: self.gdpr_erasure_epoch,
            pending_gdpr_remote_deletes: self.pending_gdpr_remote_deletes.clone(),
            inflight_upload_keys: self.inflight_upload_keys.clone(),
            span_segments: self
                .span_segments
                .iter()
                .map(|s| {
                    (
                        s.segment_id.clone(),
                        s.file_name.clone(),
                        s.row_count,
                        s.file_bytes,
                        s.min_time_ns,
                        s.max_time_ns,
                    )
                })
                .collect(),
            metric_segments: self
                .metric_segments
                .iter()
                .map(|m| {
                    (
                        m.segment_id.clone(),
                        m.file_name.clone(),
                        m.row_count,
                        m.file_bytes,
                        m.min_time_ms,
                        m.max_time_ms,
                    )
                })
                .collect(),
        }
    }
}

/// Tracks the last conditional manifest PUT whose HTTP response was lost/ambiguous so a subsequent
/// retry (even after further local flushes) can recognize our own committed manifest and adopt its
/// ETag without stranding replication (Astra R2-07).
#[derive(Debug, Clone)]
struct PendingAmbiguousManifest {
    expected_prev_etag: Option<String>,
    identity: RemoteManifestCommitIdentity,
    gens: Option<(u64, u64)>,
    span_files: Vec<String>,
    metric_files: Vec<String>,
}

struct RemoteOtelReplication {
    store: Arc<dyn ObjectStore>,
    prefix: String,
    node_id: String,
    /// When `false` (`attach_remote_deleter_only`, Astra R2-06), ONLY draining persisted
    /// `pending_gdpr_remote_deletes` is permitted; all normal segment uploads and manifest
    /// publications are blocked until full attachment after `verified_clean == true`.
    remote_publish_enabled: bool,
    uploaded_span_files: HashSet<String>,
    uploaded_metric_files: HashSet<String>,
    last_manifest_generations: Option<(u64, u64)>,
    /// Last confirmed ETag of `<prefix>/manifests/<node_id>.json` for strict CAS publication
    /// (`put_if_match`), preventing blind overwrites of externally scrubbed remote manifests
    /// (Astra P0-09).
    last_remote_manifest_etag: Option<String>,
    /// Last manifest PUT whose completion was ambiguous (e.g. lost HTTP response after remote
    /// commit; Astra R2-07).
    pending_ambiguous_manifest: Option<PendingAmbiguousManifest>,
}

/// Compact per-remote-manifest sync state storing ONLY `(etag, synced_ids)` — never full
/// `RemoteOtelNodeManifest`s for segments skipped by `NANO_OTEL_LOCAL_CACHE_MAX_BYTES`.
#[derive(Debug, Clone, Default)]
struct RemoteManifestSyncState {
    etag: String,
    synced_span_ids: Vec<String>,
    synced_metric_ids: Vec<String>,
}

#[derive(Default)]
struct RemoteSyncCache {
    manifests: HashMap<String, RemoteManifestSyncState>,
    last_cap_bytes: Option<u64>,
    last_cache_dir: Option<PathBuf>,
}

#[derive(Default)]
struct OtelStoreSnapshot {
    span_generation: u64,
    span_manifest_stamp: Option<(u64, u64, u128)>,
    local_span_segments: Vec<Arc<SpanSegmentRef>>,
    remote_span_segments: Vec<Arc<SpanSegmentRef>>,
    span_segments: Vec<Arc<SpanSegmentRef>>,
    metric_generation: u64,
    metric_manifest_stamp: Option<(u64, u64, u128)>,
    local_metric_segments: Vec<Arc<MetricSegmentRef>>,
    remote_metric_segments: Vec<Arc<MetricSegmentRef>>,
    metric_segments: Vec<Arc<MetricSegmentRef>>,
}

#[derive(Clone)]
struct WalFrameBatch<T> {
    wal_seq: Option<u64>,
    wal_gen: u64,
    wal_writer_epoch: u64,
    wal_frame_crc: Option<u32>,
    rows: Vec<T>,
}

struct FlushingBatch<T> {
    flush_id: u64,
    committed_gen: Option<u64>,
    batches: Vec<WalFrameBatch<T>>,
    row_count: usize,
}

#[derive(Default)]
struct PendingOtelBuffers {
    span_batches: Vec<WalFrameBatch<OtelSpanRecord>>,
    span_count: usize,
    reserved_spans: usize,
    spans_since: Option<Instant>,
    flushing_spans: Vec<FlushingBatch<OtelSpanRecord>>,
    metric_batches: Vec<WalFrameBatch<OtelMetricPoint>>,
    metric_count: usize,
    reserved_metrics: usize,
    metrics_since: Option<Instant>,
    flushing_metrics: Vec<FlushingBatch<OtelMetricPoint>>,
}

impl PendingOtelBuffers {
    fn inflight_uncommitted_spans(&self) -> usize {
        self.flushing_spans
            .iter()
            .filter(|b| b.committed_gen.is_none())
            .map(|b| b.row_count)
            .sum()
    }

    fn inflight_uncommitted_metrics(&self) -> usize {
        self.flushing_metrics
            .iter()
            .filter(|b| b.committed_gen.is_none())
            .map(|b| b.row_count)
            .sum()
    }

    fn total_uncommitted_spans(&self) -> usize {
        self.span_count
            .saturating_add(self.reserved_spans)
            .saturating_add(self.inflight_uncommitted_spans())
    }

    fn total_uncommitted_metrics(&self) -> usize {
        self.metric_count
            .saturating_add(self.reserved_metrics)
            .saturating_add(self.inflight_uncommitted_metrics())
    }
}

/// RAII capacity reservation guard ensuring `reserved_spans` / `reserved_metrics` are released on
/// every early return or error path (Astra P0-02).
struct BufferReservationGuard<'a> {
    pending: &'a Mutex<PendingOtelBuffers>,
    count: usize,
    is_spans: bool,
    active: bool,
}

impl<'a> BufferReservationGuard<'a> {
    fn new(pending: &'a Mutex<PendingOtelBuffers>, count: usize, is_spans: bool) -> Self {
        Self {
            pending,
            count,
            is_spans,
            active: true,
        }
    }

    /// Consume the reservation while the caller already holds `pending` lock.
    fn consume_locked(mut self, guard: &mut PendingOtelBuffers) {
        if self.active {
            self.active = false;
            if self.is_spans {
                guard.reserved_spans = guard.reserved_spans.saturating_sub(self.count);
            } else {
                guard.reserved_metrics = guard.reserved_metrics.saturating_sub(self.count);
            }
        }
    }
}

impl Drop for BufferReservationGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if self.is_spans {
                g.reserved_spans = g.reserved_spans.saturating_sub(self.count);
            } else {
                g.reserved_metrics = g.reserved_metrics.saturating_sub(self.count);
            }
            self.active = false;
        }
    }
}

/// RAII rollback guard owning an entry in `flushing_spans` or `flushing_metrics` (Astra P1-18).
/// If dropped before being disarmed (error, early `?`, or panic), it atomically restores any
/// uncommitted batch back to the front of `pending` without dropping a single acknowledged row.
struct FlushingBatchGuard<'a> {
    pending: &'a Mutex<PendingOtelBuffers>,
    flush_id: u64,
    is_spans: bool,
    active: bool,
}

impl<'a> FlushingBatchGuard<'a> {
    fn new(pending: &'a Mutex<PendingOtelBuffers>, flush_id: u64, is_spans: bool) -> Self {
        Self {
            pending,
            flush_id,
            is_spans,
            active: true,
        }
    }

    fn flush_id(&self) -> u64 {
        self.flush_id
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for FlushingBatchGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_spans {
            if let Some(pos) = g
                .flushing_spans
                .iter()
                .position(|b| b.flush_id == self.flush_id)
            {
                let entry = g.flushing_spans.remove(pos);
                // Only restore if manifest commit did NOT complete.
                if entry.committed_gen.is_none() && entry.row_count > 0 {
                    if g.span_batches.is_empty() {
                        g.spans_since = Some(Instant::now());
                    }
                    let mut restored = entry.batches;
                    restored.append(&mut g.span_batches);
                    g.span_batches = restored;
                    g.span_count = g.span_count.saturating_add(entry.row_count);
                }
            }
        } else if let Some(pos) = g
            .flushing_metrics
            .iter()
            .position(|b| b.flush_id == self.flush_id)
        {
            let entry = g.flushing_metrics.remove(pos);
            if entry.committed_gen.is_none() && entry.row_count > 0 {
                if g.metric_batches.is_empty() {
                    g.metrics_since = Some(Instant::now());
                }
                let mut restored = entry.batches;
                restored.append(&mut g.metric_batches);
                g.metric_batches = restored;
                g.metric_count = g.metric_count.saturating_add(entry.row_count);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum OtelWalRecord {
    Spans {
        seq: u64,
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        wal_gen: u64,
        /// Monotonic writer epoch (`>= 1` on modern HEAD; `0` on legacy `rc.16`/`rc.17` frames;
        /// Astra R2-02).
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        wal_writer_epoch: u64,
        spans: Vec<OtelSpanRecord>,
    },
    Metrics {
        seq: u64,
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        wal_gen: u64,
        /// Monotonic writer epoch (`>= 1` on modern HEAD; `0` on legacy `rc.16`/`rc.17` frames;
        /// Astra R2-02).
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        wal_writer_epoch: u64,
        points: Vec<OtelMetricPoint>,
    },
}

fn encode_otel_wal_frame_with_crc(record: &OtelWalRecord) -> Result<(Vec<u8>, u32)> {
    let payload = serde_json::to_vec(record).context("serialize OTel WAL frame")?;
    if payload.len() > MAX_OTEL_WAL_FRAME_BYTES {
        bail!(
            "OTel WAL frame payload {} bytes exceeds cap {}",
            payload.len(),
            MAX_OTEL_WAL_FRAME_BYTES
        );
    }
    let crc = crc32c(&payload);
    let mut frame = Vec::with_capacity(12 + payload.len());
    frame.extend_from_slice(&OTEL_WAL_MAGIC);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&crc.to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok((frame, crc))
}

fn encode_otel_wal_frame(record: &OtelWalRecord) -> Result<Vec<u8>> {
    encode_otel_wal_frame_with_crc(record).map(|(frame, _)| frame)
}

/// Streaming search from `start_offset` for the next occurrence of [`OTEL_WAL_MAGIC`] using a
/// bounded 64 KiB read buffer (never loads the whole WAL into RAM; Astra P0-11, P1-28).
fn find_next_wal_magic(
    file: &mut File,
    file_len: u64,
    start_offset: u64,
) -> Result<Option<u64>> {
    if start_offset.saturating_add(4) > file_len {
        return Ok(None);
    }
    const SCAN_BUF: usize = 64 * 1024;
    let mut buf = [0u8; SCAN_BUF];
    let mut pos = start_offset;
    let mut carry = 0usize;
    file.seek(SeekFrom::Start(pos))?;
    while pos < file_len {
        let to_read = (SCAN_BUF - carry).min((file_len - pos) as usize);
        if to_read == 0 {
            break;
        }
        let n = file.read(&mut buf[carry..carry + to_read])?;
        if n == 0 {
            break;
        }
        let total = carry + n;
        let window_start = pos - carry as u64;
        if total >= 4 {
            for i in 0..=(total - 4) {
                if buf[i..i + 4] == OTEL_WAL_MAGIC {
                    return Ok(Some(window_start + i as u64));
                }
            }
            buf.copy_within(total - 3..total, 0);
            carry = 3;
        } else {
            carry = total;
        }
        pos += n as u64;
    }
    Ok(None)
}

/// Independently verify whether `offset` in `file` begins a complete, CRC32C-valid, JSON-valid
/// [`OtelWalRecord`] frame without allocating more than one frame's payload.
fn try_verify_wal_frame_at(file: &mut File, file_len: u64, offset: u64) -> Result<bool> {
    let remaining = file_len.saturating_sub(offset);
    if remaining < 12 {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut hdr = [0u8; 12];
    file.read_exact(&mut hdr)?;
    if hdr[0..4] != OTEL_WAL_MAGIC {
        return Ok(false);
    }
    let payload_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    let expected_crc = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    if payload_len > MAX_OTEL_WAL_FRAME_BYTES || remaining < 12u64.saturating_add(payload_len as u64)
    {
        return Ok(false);
    }
    let mut payload = vec![0u8; payload_len];
    file.read_exact(&mut payload)?;
    if crc32c(&payload) != expected_crc {
        return Ok(false);
    }
    Ok(serde_json::from_slice::<OtelWalRecord>(&payload).is_ok())
}

/// Scan forward from `start_offset` for the next independently verified WAL frame (Astra P0-11).
fn find_next_valid_wal_frame_offset(
    file: &mut File,
    file_len: u64,
    mut scan_from: u64,
) -> Result<Option<u64>> {
    while let Some(cand) = find_next_wal_magic(file, file_len, scan_from)? {
        if try_verify_wal_frame_at(file, file_len, cand)? {
            return Ok(Some(cand));
        }
        scan_from = cand.saturating_add(1);
    }
    Ok(None)
}

/// List any quarantined `otel.wal.corrupt.*` files in `wal_dir`, sorted oldest to newest.
fn list_quarantined_wal_files(wal_dir: &Path) -> Vec<PathBuf> {
    let prefix = format!("{OTEL_WAL_FILE_NAME}.corrupt.");
    let Ok(entries) = fs::read_dir(wal_dir) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|name| name.starts_with(&prefix))
        })
        .collect();
    found.sort();
    found
}

/// Atomically replace `wal_path` with its remaining un-replayed suffix `[start_offset .. EOF]`
/// using bounded 64 KiB streaming I/O (`temp -> sync_all -> rename -> sync_dir`; Astra P1-26).
fn rewrite_wal_suffix_atomically(wal_path: &Path, start_offset: u64) -> Result<u64> {
    let wal_dir = wal_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut src = File::open(wal_path)
        .with_context(|| format!("open OTel WAL {} for suffix checkpoint", wal_path.display()))?;
    src.seek(SeekFrom::Start(start_offset))?;

    let tmp_seq = OTEL_TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp_path = wal_dir.join(format!(
        ".{OTEL_WAL_FILE_NAME}.ckpt.{}.{tmp_seq}.tmp",
        std::process::id()
    ));
    let copy_res: Result<u64> = (|| {
        let mut dst = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .with_context(|| format!("create OTel WAL suffix temp {}", tmp_path.display()))?;
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])?;
            total = total.saturating_add(n as u64);
        }
        dst.sync_all()?;
        Ok(total)
    })();
    let new_len = match copy_res {
        Ok(len) => len,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };
    drop(src);
    if let Err(err) = fs::rename(&tmp_path, wal_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "atomically replace OTel WAL {} with remaining suffix",
                wal_path.display()
            )
        });
    }
    sync_dir(wal_dir)?;
    Ok(new_len)
}

/// Stream-read `wal_path` frame by frame using bounded RAM, distinguishing genuine torn tails from
/// corrupt interior/complete frames (Astra P0-11), skipping already-committed sequences (P1-26),
/// checkpointing decoded chunks directly through `on_spans` / `on_metrics` (P1-28), and durably
/// rewriting the remaining un-replayed WAL suffix before pruning retired prefix ranges (P1-26).
struct StreamingWalReplayResult {
    health: OtelWalRecoveryHealth,
    max_span_seq: u64,
    max_metric_seq: u64,
    max_wal_gen: u64,
    max_wal_writer_epoch: u64,
}

#[allow(clippy::too_many_arguments)]
fn stream_replay_otel_wal_file<FS, FM, FR, FDS, FDM>(
    wal_path: &Path,
    _manifest_span_wal_gen: u64,
    manifest_span_writer_epoch: u64,
    committed_span_through: &mut u64,
    committed_span_seqs: &mut Vec<[u64; 2]>,
    committed_span_frame_ids: &mut HashSet<CommittedWalFrameId>,
    _manifest_metric_wal_gen: u64,
    manifest_metric_writer_epoch: u64,
    committed_metric_through: &mut u64,
    committed_metric_seqs: &mut Vec<[u64; 2]>,
    committed_metric_frame_ids: &mut HashSet<CommittedWalFrameId>,
    span_chunk_rows: usize,
    metric_chunk_rows: usize,
    replay_chunk_bytes: usize,
    suffix_checkpoint_ranges: usize,
    mut dedup_ambiguous_spans: FDS,
    mut dedup_ambiguous_metrics: FDM,
    mut on_span_chunk: FS,
    mut on_metric_chunk: FM,
    mut on_suffix_retired: FR,
) -> Result<StreamingWalReplayResult>
where
    FDS: FnMut(Vec<OtelSpanRecord>) -> Result<Vec<OtelSpanRecord>>,
    FDM: FnMut(Vec<OtelMetricPoint>) -> Result<Vec<OtelMetricPoint>>,
    FS: FnMut(Vec<OtelSpanRecord>, &[u64], &[CommittedWalFrameId]) -> Result<()>,
    FM: FnMut(Vec<OtelMetricPoint>, &[u64], &[CommittedWalFrameId]) -> Result<()>,
    FR: FnMut(&[u64], &[u64]) -> Result<()>,
{
    let mut health = OtelWalRecoveryHealth::default();
    let mut max_span_seq = 0u64;
    let mut max_metric_seq = 0u64;
    let mut max_wal_gen = 0u64;
    let mut max_wal_writer_epoch = 0u64;
    if !wal_path.exists() {
        return Ok(StreamingWalReplayResult {
            health,
            max_span_seq,
            max_metric_seq,
            max_wal_gen,
            max_wal_writer_epoch,
        });
    }
    let file = File::open(wal_path)
        .with_context(|| format!("open OTel WAL {} for streaming replay", wal_path.display()))?;
    let mut file_len = file
        .metadata()
        .with_context(|| format!("stat OTel WAL {}", wal_path.display()))?
        .len();
    if file_len == 0 {
        return Ok(StreamingWalReplayResult {
            health,
            max_span_seq,
            max_metric_seq,
            max_wal_gen,
            max_wal_writer_epoch,
        });
    }

    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut offset = 0u64;
    let mut reader_pos = 0u64;
    let mut chunk_spans: Vec<OtelSpanRecord> = Vec::new();
    let mut chunk_span_seqs: Vec<u64> = Vec::new();
    let mut chunk_span_frame_ids: Vec<CommittedWalFrameId> = Vec::new();
    let mut chunk_span_bytes: usize = 0;
    let mut chunk_metrics: Vec<OtelMetricPoint> = Vec::new();
    let mut chunk_metric_seqs: Vec<u64> = Vec::new();
    let mut chunk_metric_frame_ids: Vec<CommittedWalFrameId> = Vec::new();
    let mut chunk_metric_bytes: usize = 0;
    let mut prefix_span_seqs: Vec<u64> = Vec::new();
    let mut prefix_metric_seqs: Vec<u64> = Vec::new();
    let mut dummy_last_span = 0u64;
    let mut dummy_last_metric = 0u64;
    let span_row_cap = span_chunk_rows.max(1);
    let metric_row_cap = metric_chunk_rows.max(1);
    let byte_cap = replay_chunk_bytes.max(1024);

    let record_corruption = |health: &mut OtelWalRecoveryHealth, msg: String| {
        health.corrupt_frames_detected += 1;
        health.healthy = false;
        if health.error.is_none() {
            health.error = Some(msg);
        }
    };

    while offset < file_len {
        let remaining = file_len - offset;
        if reader_pos != offset {
            reader.seek(SeekFrom::Start(offset))?;
            reader_pos = offset;
        }
        if remaining < 12 {
            let mut tail = [0u8; 12];
            let rem_usize = remaining as usize;
            reader.read_exact(&mut tail[..rem_usize])?;
            let magic_prefix_ok = tail[..rem_usize.min(4)] == OTEL_WAL_MAGIC[..rem_usize.min(4)]
                || tail[..rem_usize].iter().all(|&b| b == 0);
            if rem_usize >= 4 && !magic_prefix_ok {
                tracing::error!(
                    wal = %wal_path.display(),
                    offset,
                    trailing_bytes = remaining,
                    "Corrupt non-magic bytes at end of OTel WAL"
                );
                record_corruption(
                    &mut health,
                    format!(
                        "corrupt OTel WAL magic at offset {offset} ({remaining} trailing bytes)"
                    ),
                );
            } else {
                tracing::warn!(
                    wal = %wal_path.display(),
                    offset,
                    trailing_bytes = remaining,
                    "Torn trailing header in OTel WAL; stopping replay cleanly"
                );
                health.had_torn_tail = true;
            }
            break;
        }

        let mut hdr = [0u8; 12];
        reader.read_exact(&mut hdr)?;
        reader_pos += 12;

        if hdr[0..4] != OTEL_WAL_MAGIC {
            tracing::error!(
                wal = %wal_path.display(),
                offset,
                "Invalid magic in OTel WAL frame; quarantining WAL and scanning for valid suffix"
            );
            record_corruption(
                &mut health,
                format!("invalid OTel WAL frame magic at offset {offset}"),
            );
            let next_valid =
                find_next_valid_wal_frame_offset(reader.get_mut(), file_len, offset + 1)?;
            reader_pos = u64::MAX; // force re-seek after scanning underlying File
            match next_valid {
                Some(next_off) => {
                    offset = next_off;
                    continue;
                }
                None => break,
            }
        }

        let payload_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let expected_crc = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);

        if payload_len > MAX_OTEL_WAL_FRAME_BYTES {
            tracing::error!(
                wal = %wal_path.display(),
                offset,
                payload_len,
                "Corrupt oversized length in OTel WAL frame; quarantining WAL and scanning for valid suffix"
            );
            record_corruption(
                &mut health,
                format!(
                    "corrupt OTel WAL frame length {payload_len} at offset {offset} exceeds cap {MAX_OTEL_WAL_FRAME_BYTES}"
                ),
            );
            let next_valid =
                find_next_valid_wal_frame_offset(reader.get_mut(), file_len, offset + 4)?;
            reader_pos = u64::MAX;
            match next_valid {
                Some(next_off) => {
                    offset = next_off;
                    continue;
                }
                None => break,
            }
        }

        if remaining < 12u64.saturating_add(payload_len as u64) {
            // Distinguish genuine short trailing partial write at EOF from a corrupted interior
            // length field followed by valid suffix frames (Astra P0-11).
            let next_valid =
                find_next_valid_wal_frame_offset(reader.get_mut(), file_len, offset + 4)?;
            reader_pos = u64::MAX;
            if let Some(next_off) = next_valid {
                tracing::error!(
                    wal = %wal_path.display(),
                    offset,
                    payload_len,
                    remaining,
                    next_valid_offset = next_off,
                    "Corrupt truncated interior OTel WAL frame with valid suffix; quarantining WAL and salvaging suffix"
                );
                record_corruption(
                    &mut health,
                    format!(
                        "corrupt interior OTel WAL frame length {payload_len} at offset {offset} with valid suffix at {next_off}"
                    ),
                );
                offset = next_off;
                continue;
            }
            tracing::warn!(
                wal = %wal_path.display(),
                offset,
                payload_len,
                remaining,
                "Truncated trailing payload in OTel WAL; stopping replay cleanly"
            );
            health.had_torn_tail = true;
            break;
        }

        // Full frame bytes are present on disk: CRC or JSON mismatch here is ALWAYS frame
        // corruption (NOT a short partial write at EOF; Astra P0-11).
        let mut payload = vec![0u8; payload_len];
        reader.read_exact(&mut payload)?;
        reader_pos += payload_len as u64;

        let actual_crc = crc32c(&payload);
        if actual_crc != expected_crc {
            tracing::error!(
                wal = %wal_path.display(),
                offset,
                expected_crc,
                actual_crc,
                "CRC32C mismatch in complete OTel WAL frame; quarantining WAL and scanning for valid suffix"
            );
            record_corruption(
                &mut health,
                format!(
                    "CRC32C mismatch in OTel WAL frame at offset {offset} (expected {expected_crc:#010x}, got {actual_crc:#010x})"
                ),
            );
            let next_valid =
                find_next_valid_wal_frame_offset(reader.get_mut(), file_len, offset + 4)?;
            reader_pos = u64::MAX;
            match next_valid {
                Some(next_off) => {
                    offset = next_off;
                    continue;
                }
                None => break,
            }
        }

        match serde_json::from_slice::<OtelWalRecord>(&payload) {
            Ok(OtelWalRecord::Spans {
                seq,
                wal_gen,
                wal_writer_epoch,
                mut spans,
            }) => {
                max_span_seq = max_span_seq.max(seq);
                max_wal_gen = max_wal_gen.max(wal_gen);
                max_wal_writer_epoch = max_wal_writer_epoch.max(wal_writer_epoch);
                if seq > 0 {
                    prefix_span_seqs.push(seq);
                }
                let frame_id = CommittedWalFrameId {
                    seq,
                    wal_writer_epoch,
                    wal_gen,
                    crc32c: actual_crc,
                };
                let is_legacy_frame = wal_writer_epoch == 0;
                let seq_in_committed =
                    wal_seq_committed_in(*committed_span_through, committed_span_seqs, seq);
                let already_committed = if seq == 0 {
                    false
                } else if committed_span_frame_ids.contains(&frame_id) {
                    true
                } else if is_legacy_frame {
                    // Astra R2-02: NEVER skip a legacy `wal_writer_epoch == 0` (`rc.16`/`rc.17`
                    // or pre-epoch) frame by sequence alone; reconcile ambiguous sequence
                    // collisions below via row-level deduplication.
                    false
                } else {
                    let epoch_causal = wal_writer_epoch <= manifest_span_writer_epoch;
                    let has_conflicting_crc = committed_span_frame_ids.iter().any(|f| {
                        f.seq == seq
                            && f.wal_writer_epoch == wal_writer_epoch
                            && f.wal_gen == wal_gen
                            && f.crc32c != actual_crc
                    });
                    epoch_causal && !has_conflicting_crc && seq_in_committed
                };

                if already_committed {
                    health.skipped_already_committed_frames += 1;
                } else {
                    if is_legacy_frame && seq > 0 && seq_in_committed {
                        spans = dedup_ambiguous_spans(spans)?;
                    }
                    if spans.is_empty() {
                        health.skipped_already_committed_frames += 1;
                    } else {
                        health.valid_frames_replayed += 1;
                        health.spans_replayed += spans.len();
                        chunk_spans.extend(spans);
                        if seq > 0 {
                            chunk_span_seqs.push(seq);
                            chunk_span_frame_ids.push(frame_id);
                        }
                        chunk_span_bytes = chunk_span_bytes.saturating_add(payload_len);
                        if chunk_spans.len() >= span_row_cap || chunk_span_bytes >= byte_cap {
                            let flush_rows = std::mem::take(&mut chunk_spans);
                            let flush_seqs = std::mem::take(&mut chunk_span_seqs);
                            let flush_fids = std::mem::take(&mut chunk_span_frame_ids);
                            chunk_span_bytes = 0;
                            on_span_chunk(flush_rows, &flush_seqs, &flush_fids)?;
                            insert_wal_seqs_with_floor(
                                committed_span_seqs,
                                committed_span_through,
                                &mut dummy_last_span,
                                &flush_seqs,
                                0,
                            );
                            committed_span_frame_ids.extend(flush_fids);
                            health.replay_checkpoints += 1;
                        }
                    }
                }
            }
            Ok(OtelWalRecord::Metrics {
                seq,
                wal_gen,
                wal_writer_epoch,
                mut points,
            }) => {
                max_metric_seq = max_metric_seq.max(seq);
                max_wal_gen = max_wal_gen.max(wal_gen);
                max_wal_writer_epoch = max_wal_writer_epoch.max(wal_writer_epoch);
                if seq > 0 {
                    prefix_metric_seqs.push(seq);
                }
                let frame_id = CommittedWalFrameId {
                    seq,
                    wal_writer_epoch,
                    wal_gen,
                    crc32c: actual_crc,
                };
                let is_legacy_frame = wal_writer_epoch == 0;
                let seq_in_committed =
                    wal_seq_committed_in(*committed_metric_through, committed_metric_seqs, seq);
                let already_committed = if seq == 0 {
                    false
                } else if committed_metric_frame_ids.contains(&frame_id) {
                    true
                } else if is_legacy_frame {
                    // Astra R2-02: NEVER skip a legacy `wal_writer_epoch == 0` frame by sequence alone.
                    false
                } else {
                    let epoch_causal = wal_writer_epoch <= manifest_metric_writer_epoch;
                    let has_conflicting_crc = committed_metric_frame_ids.iter().any(|f| {
                        f.seq == seq
                            && f.wal_writer_epoch == wal_writer_epoch
                            && f.wal_gen == wal_gen
                            && f.crc32c != actual_crc
                    });
                    epoch_causal && !has_conflicting_crc && seq_in_committed
                };

                if already_committed {
                    health.skipped_already_committed_frames += 1;
                } else {
                    if is_legacy_frame && seq > 0 && seq_in_committed {
                        points = dedup_ambiguous_metrics(points)?;
                    }
                    if points.is_empty() {
                        health.skipped_already_committed_frames += 1;
                    } else {
                        health.valid_frames_replayed += 1;
                        health.metrics_replayed += points.len();
                        chunk_metrics.extend(points);
                        if seq > 0 {
                            chunk_metric_seqs.push(seq);
                            chunk_metric_frame_ids.push(frame_id);
                        }
                        chunk_metric_bytes = chunk_metric_bytes.saturating_add(payload_len);
                        if chunk_metrics.len() >= metric_row_cap || chunk_metric_bytes >= byte_cap {
                            let flush_rows = std::mem::take(&mut chunk_metrics);
                            let flush_seqs = std::mem::take(&mut chunk_metric_seqs);
                            let flush_fids = std::mem::take(&mut chunk_metric_frame_ids);
                            chunk_metric_bytes = 0;
                            on_metric_chunk(flush_rows, &flush_seqs, &flush_fids)?;
                            insert_wal_seqs_with_floor(
                                committed_metric_seqs,
                                committed_metric_through,
                                &mut dummy_last_metric,
                                &flush_seqs,
                                0,
                            );
                            committed_metric_frame_ids.extend(flush_fids);
                            health.replay_checkpoints += 1;
                        }
                    }
                }
            }
            Err(err) => {
                tracing::error!(
                    wal = %wal_path.display(),
                    offset,
                    error = %err,
                    "Corrupt JSON payload in complete OTel WAL frame; quarantining WAL and scanning for valid suffix"
                );
                record_corruption(
                    &mut health,
                    format!("corrupt JSON in OTel WAL frame at offset {offset}: {err}"),
                );
                let next_valid =
                    find_next_valid_wal_frame_offset(reader.get_mut(), file_len, offset + 4)?;
                reader_pos = u64::MAX;
                match next_valid {
                    Some(next_off) => {
                        offset = next_off;
                        continue;
                    }
                    None => break,
                }
            }
        }
        offset += 12 + payload_len as u64;

        // Astra P1-26: when disjoint committed sequence ranges grow large during a clean replay
        // (e.g. a legacy alternating span/metric WAL on a single counter), durably commit both
        // partial chunks first, atomically replace `otel.wal` with ONLY the remaining un-replayed
        // suffix `[offset .. file_len]`, and only THEN prune the retired prefix seqs from the
        // manifests so live frames on disk are NEVER forgotten.
        if health.corrupt_frames_detected == 0
            && suffix_checkpoint_ranges > 0
            && offset < file_len
            && (prefix_span_seqs.len() >= suffix_checkpoint_ranges
                || prefix_metric_seqs.len() >= suffix_checkpoint_ranges)
            && (committed_span_seqs.len() >= suffix_checkpoint_ranges
                || committed_metric_seqs.len() >= suffix_checkpoint_ranges)
        {
            if !chunk_spans.is_empty() {
                let flush_rows = std::mem::take(&mut chunk_spans);
                let flush_seqs = std::mem::take(&mut chunk_span_seqs);
                let flush_fids = std::mem::take(&mut chunk_span_frame_ids);
                chunk_span_bytes = 0;
                on_span_chunk(flush_rows, &flush_seqs, &flush_fids)?;
                insert_wal_seqs_with_floor(
                    committed_span_seqs,
                    committed_span_through,
                    &mut dummy_last_span,
                    &flush_seqs,
                    0,
                );
                committed_span_frame_ids.extend(flush_fids);
                health.replay_checkpoints += 1;
            }
            if !chunk_metrics.is_empty() {
                let flush_rows = std::mem::take(&mut chunk_metrics);
                let flush_seqs = std::mem::take(&mut chunk_metric_seqs);
                let flush_fids = std::mem::take(&mut chunk_metric_frame_ids);
                chunk_metric_bytes = 0;
                on_metric_chunk(flush_rows, &flush_seqs, &flush_fids)?;
                insert_wal_seqs_with_floor(
                    committed_metric_seqs,
                    committed_metric_through,
                    &mut dummy_last_metric,
                    &flush_seqs,
                    0,
                );
                committed_metric_frame_ids.extend(flush_fids);
                health.replay_checkpoints += 1;
            }
            let new_len = rewrite_wal_suffix_atomically(wal_path, offset)?;
            let next_file = File::open(wal_path).with_context(|| {
                format!(
                    "reopen checkpointed OTel WAL {} after suffix rewrite",
                    wal_path.display()
                )
            })?;
            reader = BufReader::with_capacity(64 * 1024, next_file);
            file_len = new_len;
            offset = 0;
            reader_pos = 0;
            on_suffix_retired(&prefix_span_seqs, &prefix_metric_seqs)?;
            remove_retired_wal_seqs(committed_span_seqs, &prefix_span_seqs);
            remove_retired_wal_seqs(committed_metric_seqs, &prefix_metric_seqs);
            let ret_sp: HashSet<u64> = prefix_span_seqs.iter().copied().collect();
            let ret_mt: HashSet<u64> = prefix_metric_seqs.iter().copied().collect();
            committed_span_frame_ids.retain(|f| !ret_sp.contains(&f.seq));
            committed_metric_frame_ids.retain(|f| !ret_mt.contains(&f.seq));
            prefix_span_seqs.clear();
            prefix_metric_seqs.clear();
            max_wal_gen = max_wal_gen.saturating_add(1);
        }
    }

    if !chunk_spans.is_empty() {
        let flush_rows = std::mem::take(&mut chunk_spans);
        let flush_seqs = std::mem::take(&mut chunk_span_seqs);
        let flush_fids = std::mem::take(&mut chunk_span_frame_ids);
        on_span_chunk(flush_rows, &flush_seqs, &flush_fids)?;
        insert_wal_seqs_with_floor(
            committed_span_seqs,
            committed_span_through,
            &mut dummy_last_span,
            &flush_seqs,
            0,
        );
        committed_span_frame_ids.extend(flush_fids);
        health.replay_checkpoints += 1;
    }
    if !chunk_metrics.is_empty() {
        let flush_rows = std::mem::take(&mut chunk_metrics);
        let flush_seqs = std::mem::take(&mut chunk_metric_seqs);
        let flush_fids = std::mem::take(&mut chunk_metric_frame_ids);
        on_metric_chunk(flush_rows, &flush_seqs, &flush_fids)?;
        insert_wal_seqs_with_floor(
            committed_metric_seqs,
            committed_metric_through,
            &mut dummy_last_metric,
            &flush_seqs,
            0,
        );
        committed_metric_frame_ids.extend(flush_fids);
        health.replay_checkpoints += 1;
    }

    Ok(StreamingWalReplayResult {
        health,
        max_span_seq,
        max_metric_seq,
        max_wal_gen,
        max_wal_writer_epoch,
    })
}

struct OtelWalState {
    wal_dir: PathBuf,
    wal_path: PathBuf,
    file: File,
    next_span_seq: u64,
    next_metric_seq: u64,
    /// Persistent monotonic WAL generation incremented on every durable rotation (Astra P1-26).
    durable_wal_generation: u64,
    /// Monotonic writer epoch (`>= 1` on modern HEAD; bumped on every `open_append`; Astra R2-02).
    wal_writer_epoch: u64,
    /// Span WAL seqs allocated by `take_span_seq` whose frames are encoding outside the `wal`
    /// lock and not yet appended to `pending` (bounds `min_live_span_seq` on rotation; P1-26).
    inflight_span_seqs: BTreeSet<u64>,
    /// Metric WAL seqs currently encoding outside the `wal` lock (Astra P1-26).
    inflight_metric_seqs: BTreeSet<u64>,
    max_wal_bytes: u64,
    /// Set if the WAL writer ever enters an uncertain state (e.g. failed rollback after partial
    /// write or post-rename descriptor/dir-sync failure; Astra P1-18). All writes are rejected.
    unhealthy_reason: Option<String>,
    /// Consecutive WAL rotation failures since last successful rotation (Astra NEW-P1-11).
    consecutive_rotation_failures: u32,
    /// Last rotation failure message while rotation debt remains unresolved (Astra NEW-P1-11).
    last_rotation_error: Option<String>,
    /// Round 3 #9 group commit: the current file (shared so `sync_data` runs outside the `wal`
    /// lock), bumped on every rotation, and the bytes appended to it.
    sync_handle: Arc<File>,
    generation: u64,
    written: Arc<AtomicU64>,
    #[cfg(test)]
    fail_next_rotation_clone: bool,
    #[cfg(test)]
    fail_next_rotation_post_rename: bool,
}

/// RAII guard tracking a WAL sequence allocated outside the `wal` lock until it is either
/// appended into `pending` under the `wal` lock or aborted on error/panic (Astra P1-26).
struct InflightWalSeqGuard<'a> {
    wal: &'a Mutex<Option<OtelWalState>>,
    seq: u64,
    is_spans: bool,
    active: bool,
}

impl<'a> InflightWalSeqGuard<'a> {
    fn new(wal: &'a Mutex<Option<OtelWalState>>, seq: u64, is_spans: bool) -> Self {
        Self {
            wal,
            seq,
            is_spans,
            active: true,
        }
    }

    fn clear_locked(&mut self, wal: &mut OtelWalState) {
        if self.active {
            self.active = false;
            if self.is_spans {
                wal.inflight_span_seqs.remove(&self.seq);
            } else {
                wal.inflight_metric_seqs.remove(&self.seq);
            }
        }
    }
}

impl Drop for InflightWalSeqGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            if let Ok(mut g) = self.wal.lock() {
                if let Some(wal) = g.as_mut() {
                    if self.is_spans {
                        wal.inflight_span_seqs.remove(&self.seq);
                    } else {
                        wal.inflight_metric_seqs.remove(&self.seq);
                    }
                }
            }
        }
    }
}

/// What a writer needs to make its frame durable after releasing the `wal` lock.
#[derive(Debug)]
struct WalSyncTicket {
    file: Arc<File>,
    generation: u64,
    end: u64,
    written: Arc<AtomicU64>,
}

/// `(generation, bytes)` of the WAL known to be on stable storage.
#[derive(Default)]
struct WalSynced {
    generation: u64,
    upto: u64,
}

impl OtelWalState {
    fn open_append(
        wal_dir: PathBuf,
        wal_path: PathBuf,
        start_span_seq: u64,
        start_metric_seq: u64,
        start_wal_gen: u64,
        start_wal_writer_epoch: u64,
        max_wal_bytes: u64,
    ) -> Result<Self> {
        let existed = wal_path.exists();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&wal_path)
            .with_context(|| format!("open OTel WAL {}", wal_path.display()))?;
        if !existed {
            sync_dir(&wal_dir)?;
        }
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let sync_handle = Arc::new(file.try_clone().context("clone OTel WAL handle")?);
        Ok(Self {
            wal_dir,
            wal_path,
            file,
            next_span_seq: start_span_seq,
            next_metric_seq: start_metric_seq,
            durable_wal_generation: start_wal_gen.max(1),
            wal_writer_epoch: start_wal_writer_epoch.max(1),
            inflight_span_seqs: BTreeSet::new(),
            inflight_metric_seqs: BTreeSet::new(),
            max_wal_bytes,
            unhealthy_reason: None,
            consecutive_rotation_failures: 0,
            last_rotation_error: None,
            sync_handle,
            generation: 0,
            written: Arc::new(AtomicU64::new(len)),
            #[cfg(test)]
            fail_next_rotation_clone: false,
            #[cfg(test)]
            fail_next_rotation_post_rename: false,
        })
    }

    fn ensure_healthy(&self) -> Result<()> {
        if let Some(ref reason) = self.unhealthy_reason {
            bail!("OTel WAL is unhealthy and refusing writes: {reason}");
        }
        Ok(())
    }

    fn current_bytes(&self) -> u64 {
        self.written.load(AtomicOrdering::Acquire)
    }

    fn would_exceed_cap(&self, frame_len: usize) -> bool {
        self.max_wal_bytes > 0
            && self
                .current_bytes()
                .saturating_add(frame_len as u64)
                > self.max_wal_bytes
    }

    fn take_span_seq(&mut self) -> u64 {
        self.next_span_seq = self.next_span_seq.saturating_add(1);
        self.next_span_seq
    }

    fn take_metric_seq(&mut self) -> u64 {
        self.next_metric_seq = self.next_metric_seq.saturating_add(1);
        self.next_metric_seq
    }

    /// Append an already-encoded frame without syncing; the caller syncs with the ticket after
    /// dropping the `wal` lock ([`OtelStore::wal_group_sync`]). Enforces WAL health (P1-18) and
    /// `max_wal_bytes` backpressure BEFORE writing a single byte (P1-28).
    fn append_frame(&mut self, frame: &[u8]) -> Result<WalSyncTicket> {
        self.ensure_healthy()?;
        let prev_len = self.written.load(AtomicOrdering::Acquire);
        if self.max_wal_bytes > 0
            && prev_len.saturating_add(frame.len() as u64) > self.max_wal_bytes
        {
            bail!(
                "OTel WAL byte cap exceeded (current={prev_len} bytes, incoming={} bytes, max={} bytes); rejecting write with backpressure",
                frame.len(),
                self.max_wal_bytes
            );
        }
        // Carbon-28 P0-2 + Astra P1-18: record pre-write offset and truncate back on partial write
        // failure; if rollback itself fails, mark the WAL unhealthy so future appends never follow
        // a torn interior frame.
        if let Err(err) = self.file.write_all(frame) {
            if let Err(trunc_err) = self.file.set_len(prev_len) {
                self.unhealthy_reason = Some(format!(
                    "partial OTel WAL write rollback failed ({trunc_err}) after write error ({err})"
                ));
            }
            return Err(err).with_context(|| {
                format!("write frame to OTel WAL {}", self.wal_path.display())
            });
        }
        let end = self.written.fetch_add(frame.len() as u64, AtomicOrdering::AcqRel)
            + frame.len() as u64;
        Ok(WalSyncTicket {
            file: Arc::clone(&self.sync_handle),
            generation: self.generation,
            end,
            written: Arc::clone(&self.written),
        })
    }

    /// Atomically rotate/truncate `otel.wal` via temp file + `sync_all` + pre-rename descriptor
    /// preparation + `rename` + infallible handle swap + `sync_dir` (D4, Astra P1-18, P1-26).
    ///
    /// Preserves each still-unflushed batch with its exact original `wal_seq` so concurrent
    /// manifest commits remain 100% idempotent across crashes.
    fn rotate_with_unflushed_batches(
        &mut self,
        unflushed_spans: &[(u64, &[OtelSpanRecord])],
        unflushed_metrics: &[(u64, &[OtelMetricPoint])],
    ) -> Result<()> {
        self.ensure_healthy()?;
        let tmp_seq = OTEL_TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let tmp_path = self
            .wal_dir
            .join(format!(".{OTEL_WAL_FILE_NAME}.{}.{tmp_seq}.tmp", std::process::id()));

        let next_durable_gen = self.durable_wal_generation.saturating_add(1).max(1);
        let writer_epoch = self.wal_writer_epoch.max(1);
        // Astra P1-18: open replacement in append mode AND clone its sync descriptor BEFORE
        // `fs::rename` so any descriptor/I/O error aborts cleanly while `self.file` still points
        // to the live untouched `otel.wal` inode.
        let prep_res: Result<(File, Arc<File>, u64)> = (|| {
            let mut tmp_file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .append(true)
                .open(&tmp_path)
                .with_context(|| format!("create temp OTel WAL {}", tmp_path.display()))?;
            let mut written_len = 0u64;
            for &(seq, batch) in unflushed_spans {
                if batch.is_empty() {
                    continue;
                }
                let frame = encode_otel_wal_frame(&OtelWalRecord::Spans {
                    seq,
                    wal_gen: next_durable_gen,
                    wal_writer_epoch: writer_epoch,
                    spans: batch.to_vec(),
                })?;
                tmp_file.write_all(&frame)?;
                written_len = written_len.saturating_add(frame.len() as u64);
            }
            for &(seq, batch) in unflushed_metrics {
                if batch.is_empty() {
                    continue;
                }
                let frame = encode_otel_wal_frame(&OtelWalRecord::Metrics {
                    seq,
                    wal_gen: next_durable_gen,
                    wal_writer_epoch: writer_epoch,
                    points: batch.to_vec(),
                })?;
                tmp_file.write_all(&frame)?;
                written_len = written_len.saturating_add(frame.len() as u64);
            }
            tmp_file.sync_all()?;
            #[cfg(test)]
            if self.fail_next_rotation_clone {
                self.fail_next_rotation_clone = false;
                bail!("injected OTel WAL pre-rename descriptor clone failure");
            }
            let next_sync_handle =
                Arc::new(tmp_file.try_clone().context("clone rotated OTel WAL handle")?);
            Ok((tmp_file, next_sync_handle, written_len))
        })();

        let (next_file, next_sync_handle, written_len) = match prep_res {
            Ok(v) => v,
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        };

        if let Err(err) = fs::rename(&tmp_path, &self.wal_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| {
                format!(
                    "atomically rotate OTel WAL {} -> {}",
                    tmp_path.display(),
                    self.wal_path.display()
                )
            });
        }

        // Fault-injection hook exercising fail-closed post-rename handover error (Astra P1-18).
        #[cfg(test)]
        if self.fail_next_rotation_post_rename {
            self.fail_next_rotation_post_rename = false;
            let msg = "injected post-rename OTel WAL descriptor handover failure".to_string();
            self.unhealthy_reason = Some(msg.clone());
            bail!("{msg}");
        }

        // Infallible swap immediately after rename: ZERO intervening fallible calls, so
        // `self.file` and `self.sync_handle` ALWAYS point to the live renamed inode!
        self.file = next_file;
        self.sync_handle = next_sync_handle;
        self.generation = self.generation.saturating_add(1);
        self.durable_wal_generation = next_durable_gen;
        self.wal_writer_epoch = writer_epoch;
        self.written = Arc::new(AtomicU64::new(written_len));
        // Astra P1-18: if directory fsync fails after the rename, rename durability across power
        // loss is uncertain — poison the WAL writer so no subsequent writes can acknowledge
        // against the unpersisted directory entry.
        if let Err(err) = sync_dir(&self.wal_dir) {
            let msg = format!(
                "OTel WAL directory fsync failed after atomic rename ({}): {err:#}; WAL rename durability is uncertain",
                self.wal_dir.display()
            );
            self.unhealthy_reason = Some(msg.clone());
            return Err(err).context(msg);
        }
        Ok(())
    }
}

fn tenant_group_key(tenants: &[String]) -> String {
    let mut t: Vec<&str> = tenants.iter().map(String::as_str).collect();
    t.sort_unstable();
    t.dedup();
    t.join("\u{1f}")
}

/// Up to `max_groups` tenant sets that two or more segments share, prioritized by highest segment
/// count first (tie-broken by first appearance in manifest order) so multi-tenant deployments
/// never starve behind 1 tenant per compaction cycle.
fn compaction_tenant_groups<'a>(
    segments: impl Iterator<Item = &'a [String]>,
    max_groups: usize,
) -> Vec<String> {
    let mut counts: HashMap<String, (usize, usize)> = HashMap::new();
    let mut seq = 0usize;
    for t in segments {
        let k = tenant_group_key(t);
        let entry = counts.entry(k).or_insert_with(|| {
            let s = seq;
            seq += 1;
            (0, s)
        });
        entry.0 += 1;
    }
    let mut eligible: Vec<(String, usize, usize)> = counts
        .into_iter()
        .filter(|(_, (cnt, _))| *cnt >= 2)
        .map(|(k, (cnt, first_seq))| (k, cnt, first_seq))
        .collect();
    eligible.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));
    eligible
        .into_iter()
        .take(max_groups.max(1))
        .map(|(k, _, _)| k)
        .collect()
}

#[cfg(test)]
struct FlushPauseHook {
    entered: Mutex<bool>,
    entered_cv: std::sync::Condvar,
    released: Mutex<bool>,
    released_cv: std::sync::Condvar,
}

#[cfg(test)]
impl FlushPauseHook {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: Mutex::new(false),
            entered_cv: std::sync::Condvar::new(),
            released: Mutex::new(false),
            released_cv: std::sync::Condvar::new(),
        })
    }

    fn pause_worker(&self) {
        {
            let mut e = self.entered.lock().unwrap_or_else(|e| e.into_inner());
            *e = true;
            self.entered_cv.notify_all();
        }
        let mut r = self.released.lock().unwrap_or_else(|e| e.into_inner());
        while !*r {
            r = self.released_cv.wait(r).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn wait_until_paused(&self) {
        let mut e = self.entered.lock().unwrap_or_else(|e| e.into_inner());
        while !*e {
            e = self.entered_cv.wait(e).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn resume(&self) {
        let mut r = self.released.lock().unwrap_or_else(|e| e.into_inner());
        *r = true;
        self.released_cv.notify_all();
    }
}

/// Native on-disk OpenTelemetry storage engine under `<otel_dir>/{spans,metrics}` with durable
/// CRC32C-framed WAL (`<otel_dir>/otel_wal/otel.wal`) in read-write mode.
pub struct OtelStore {
    root_dir: PathBuf,
    spans_dir: PathBuf,
    metrics_dir: PathBuf,
    remote_cache_dir: Option<PathBuf>,
    read_only: bool,
    config: OtelStoreConfig,
    retention_days_live: AtomicU32,
    write_lock: Mutex<()>,
    /// Carbon-28 P0-1: exclusive cross-process advisory lock on `<otel_dir>/otel_wal/.wal.lock`
    /// held for the lifetime of every RW `OtelStore` so a second process cannot replay/rotate an
    /// active writer's live `otel.wal`.
    _wal_lock: Option<File>,
    wal: Mutex<Option<OtelWalState>>,
    /// Group-commit leader lock (round 3 #9). Lock order is `wal` -> `wal_synced` (rotation);
    /// the sync path holds only `wal_synced`.
    wal_synced: Mutex<WalSynced>,
    /// Boot WAL recovery health & quarantine state (Astra P0-11, P1-26, P1-28).
    wal_recovery_health: Mutex<OtelWalRecoveryHealth>,
    /// Persistent monotonic WAL generation synced across rotations & manifests (Astra P1-26).
    wal_generation: AtomicU64,
    /// Monotonic WAL writer epoch synced across opens & manifests (Astra R2-02).
    wal_writer_epoch: AtomicU64,
    /// Highest span WAL seq strictly below every live/in-flight frame in active `otel.wal` (P1-26).
    retired_span_seq_floor: AtomicU64,
    /// Highest metric WAL seq strictly below every live/in-flight frame in active `otel.wal` (P1-26).
    retired_metric_seq_floor: AtomicU64,
    /// Set whenever a segment commit removes pending batches and WAL rotation fails; cleared ONLY
    /// when rotation succeeds for the latest debt epoch (Astra NEW-P1-11).
    rotation_pending: AtomicBool,
    /// Monotonic counter incremented when a commit retires pending batches before WAL rotation.
    rotation_debt_epoch: AtomicU64,
    /// Highest `rotation_debt_epoch` cleared by a successful durable WAL rotation.
    rotation_cleared_epoch: AtomicU64,
    /// Monotonic GDPR erasure generation checked under the manifest commit lock so paused flush
    /// workers holding pre-erasure batch copies can never commit erased rows (Astra P0-09).
    gdpr_erasure_generation: AtomicU64,
    /// Outermost reader/writer barrier: segment commits, compactions, evictions, and remote
    /// replication hold a shared read lock; physical GDPR erasure holds the exclusive write lock
    /// so zero in-flight writers can publish stale bytes during or after verification (Astra P0-09).
    gdpr_commit_gate: RwLock<()>,
    pending: Mutex<PendingOtelBuffers>,
    snapshot: ArcSwap<OtelStoreSnapshot>,
    span_header_lru: OtelHeaderLruCache<OpenSpanSegment>,
    metric_header_lru: OtelHeaderLruCache<OpenMetricSegment>,
    remote_replication: Mutex<Option<RemoteOtelReplication>>,
    remote_sync_cache: Mutex<RemoteSyncCache>,
    /// Segment ids whose payload failed to read during compaction (Mythos f013). They are
    /// excluded from future compaction rounds for this process lifetime (left in place for
    /// queries and TTL / FIFO eviction) so one unreadable segment can never wedge maintenance.
    compaction_quarantine: Mutex<HashSet<String>>,
    #[cfg(test)]
    fail_next_wal_sync: AtomicBool,
    #[cfg(test)]
    pause_before_span_commit: Mutex<Option<Arc<FlushPauseHook>>>,
    #[cfg(test)]
    pause_before_metric_commit: Mutex<Option<Arc<FlushPauseHook>>>,
    #[cfg(test)]
    pause_after_wal_seq_reserve: Mutex<Option<Arc<FlushPauseHook>>>,
    #[cfg(test)]
    pause_before_remote_segment_put: Mutex<Option<Arc<FlushPauseHook>>>,
    #[cfg(test)]
    pause_before_remote_manifest_put: Mutex<Option<Arc<FlushPauseHook>>>,
}

impl Drop for OtelStore {
    fn drop(&mut self) {
        if !self.read_only {
            let has_pending = self
                .pending
                .lock()
                .map(|g| g.span_count > 0 || g.metric_count > 0)
                .unwrap_or(false);
            if has_pending {
                if let Err(err) = self.flush() {
                    tracing::warn!(
                        root_dir = %self.root_dir.display(),
                        error = %err,
                        "Best-effort OtelStore flush on Drop failed"
                    );
                }
            }
        }
    }
}

impl std::fmt::Debug for OtelStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtelStore")
            .field("root_dir", &self.root_dir)
            .field("remote_cache_dir", &self.remote_cache_dir)
            .field("read_only", &self.read_only)
            .finish()
    }
}

enum FlushAppendOutcome<M> {
    Committed(Option<M>),
    AbortedStaleGdpr,
}

impl OtelStore {
    #[cfg(test)]
    fn maybe_pause_flush_worker(&self, is_spans: bool) {
        let hook = if is_spans {
            self.pause_before_span_commit
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
        } else {
            self.pause_before_metric_commit
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
        };
        if let Some(h) = hook {
            h.pause_worker();
        }
    }

    #[cfg(test)]
    fn maybe_pause_after_wal_seq_reserve(&self) {
        let hook = self
            .pause_after_wal_seq_reserve
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = hook {
            h.pause_worker();
        }
    }

    #[cfg(test)]
    fn maybe_pause_before_remote_segment_put(&self) {
        let hook = self
            .pause_before_remote_segment_put
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = hook {
            h.pause_worker();
        }
    }

    #[cfg(test)]
    fn maybe_pause_before_remote_manifest_put(&self) {
        let hook = self
            .pause_before_remote_manifest_put
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = hook {
            h.pause_worker();
        }
    }
}

fn metric_points_equal(a: &OtelMetricPoint, b: &OtelMetricPoint) -> bool {
    a.metric_name == b.metric_name
        && a.metric_type == b.metric_type
        && a.service_name == b.service_name
        && a.host_name == b.host_name
        && a.timestamp_ms == b.timestamp_ms
        && a.value_f64.to_bits() == b.value_f64.to_bits()
        && a.count == b.count
        && a.sum.to_bits() == b.sum.to_bits()
        && a.unit == b.unit
        && a.attributes == b.attributes
        && a.resource_attributes == b.resource_attributes
        && a.aggregation_temporality == b.aggregation_temporality
        && a.bucket_counts == b.bucket_counts
        && a.explicit_bounds.len() == b.explicit_bounds.len()
        && a.explicit_bounds
            .iter()
            .zip(b.explicit_bounds.iter())
            .all(|(x, y)| x.to_bits() == y.to_bits())
        && a.tenant_id == b.tenant_id
}

impl OtelStore {
    /// Open (or initialize) a writable native OTel store at `<otel_dir>` with default config.
    pub fn open(otel_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_config(otel_dir, OtelStoreConfig::default())
    }

    /// Open (or initialize) a writable native OTel store at `<otel_dir>` with explicit [`OtelStoreConfig`].
    pub fn open_with_config(otel_dir: impl AsRef<Path>, config: OtelStoreConfig) -> Result<Self> {
        Self::open_with_config_inner(
            otel_dir.as_ref(),
            config,
            REPLAY_WAL_SUFFIX_CHECKPOINT_RANGES,
            None,
        )
    }

    /// Open (or initialize) a writable native OTel store at `<otel_dir>` with explicit config and
    /// immediately apply all historical GDPR erasure rules to replayed WAL + local segments BEFORE
    /// returning so dormant volumes never expose or replicate erased data (Astra P0-09).
    pub fn open_with_config_and_gdpr(
        otel_dir: impl AsRef<Path>,
        config: OtelStoreConfig,
        boot_gdpr_rules: &[GdprErasureRule],
        key_dir: Option<&Path>,
    ) -> Result<Self> {
        Self::open_with_config_and_gdpr_with_remote(
            otel_dir,
            config,
            boot_gdpr_rules,
            key_dir,
            None,
        )
    }

    /// Open (or initialize) a writable native OTel store at `<otel_dir>` with explicit config,
    /// historical GDPR rules, and an optional remote [`ObjectStore`] target (Astra R2-06).
    ///
    /// When `remote` is `Some((obj_store, prefix, node_id))`, this attaches the remote store in
    /// **deletion-only mode** (`remote_publish_enabled = false`) BEFORE running boot GDPR scrub
    /// and verification so persisted `pending_gdpr_remote_deletes` from an earlier crash can be
    /// drained cleanly without ever uploading unverified local segments or manifests. Full remote
    /// replication publication (`remote_publish_enabled = true`) is enabled ONLY AFTER
    /// `verified_clean == true`!
    pub fn open_with_config_and_gdpr_with_remote(
        otel_dir: impl AsRef<Path>,
        config: OtelStoreConfig,
        boot_gdpr_rules: &[GdprErasureRule],
        key_dir: Option<&Path>,
        remote: Option<(Arc<dyn ObjectStore>, &str, &str)>,
    ) -> Result<Self> {
        let store = Self::open_with_config(otel_dir, config)?;
        if let Some((ref obj_store, prefix, node_id)) = remote {
            store.attach_remote_deleter_only(Arc::clone(obj_store), prefix, node_id);
        }
        let has_pending_deletes = store.has_pending_gdpr_deletes()?;
        if !boot_gdpr_rules.is_empty() || has_pending_deletes {
            let eff_key_dir = key_dir
                .map(Path::to_path_buf)
                .unwrap_or_else(|| store.gdpr_key_dir());
            let report =
                store.apply_gdpr_rules_before_remote_attach(boot_gdpr_rules, &eff_key_dir)?;
            if !report.verified_clean || !report.errors.is_empty() {
                bail!(
                    "boot-time native OTel GDPR scrub failed before remote attachment (verified_clean={}): {}",
                    report.verified_clean,
                    report.errors.join("; ")
                );
            }
        }
        if let Some((obj_store, prefix, node_id)) = remote {
            store.attach_object_store(obj_store, prefix, node_id);
        }
        Ok(store)
    }

    fn has_pending_gdpr_deletes(&self) -> Result<bool> {
        let sman: SpanManifest = read_manifest_or_default(&self.spans_dir.join("manifest.json"))?;
        if !sman.pending_gdpr_local_deletes.is_empty()
            || !sman.pending_gdpr_remote_deletes.is_empty()
        {
            return Ok(true);
        }
        let mman: MetricManifest =
            read_manifest_or_default(&self.metrics_dir.join("manifest.json"))?;
        Ok(!mman.pending_gdpr_local_deletes.is_empty()
            || !mman.pending_gdpr_remote_deletes.is_empty())
    }

    /// Reconcile an ambiguous legacy `wal_writer_epoch == 0` WAL span frame whose sequence overlaps
    /// a committed sequence range (e.g. rollback to `rc.16`/`rc.17` reusing `seq = 1`, or pre-R3
    /// crash before WAL rotation) by filtering out ONLY exact rows already present in committed
    /// local segments (Astra R2-02).
    fn dedup_ambiguous_spans_against_committed(
        &self,
        mut spans: Vec<OtelSpanRecord>,
    ) -> Result<Vec<OtelSpanRecord>> {
        if spans.is_empty() {
            return Ok(spans);
        }
        normalize_spans(&mut spans);
        let mut min_t = i64::MAX;
        let mut max_t = i64::MIN;
        let mut cand_tenants: HashSet<String> = HashSet::new();
        for sp in &spans {
            min_t = min_t.min(sp.start_time_ns);
            max_t = max_t.max(sp.end_time_ns.max(sp.start_time_ns));
            cand_tenants.insert(sp.tenant_id.clone());
        }
        let manifest: SpanManifest =
            read_manifest_or_default(&self.spans_dir.join("manifest.json"))?;
        let mut existing: HashMap<(String, String, String), Vec<OtelSpanRecord>> = HashMap::new();
        for seg in &manifest.segments {
            if seg.max_time_ns < min_t || seg.min_time_ns > max_t {
                continue;
            }
            if !seg.tenants.is_empty()
                && !seg
                    .tenants
                    .iter()
                    .any(|t| cand_tenants.contains(&normalize_otel_tenant(t)))
            {
                continue;
            }
            let seg_path = self.spans_dir.join(&seg.file_name);
            if !seg_path.is_file() {
                continue;
            }
            if let Ok(mut rows) = read_span_segment_rows_for_compaction(&seg_path, seg) {
                normalize_spans(&mut rows);
                for row in rows {
                    if row.start_time_ns > max_t || row.end_time_ns.max(row.start_time_ns) < min_t {
                        continue;
                    }
                    let key = (
                        row.tenant_id.clone(),
                        row.trace_id.clone(),
                        row.span_id.clone(),
                    );
                    existing.entry(key).or_default().push(row);
                }
            }
        }
        if existing.is_empty() {
            return Ok(spans);
        }
        let mut kept = Vec::with_capacity(spans.len());
        for sp in spans {
            let key = (
                sp.tenant_id.clone(),
                sp.trace_id.clone(),
                sp.span_id.clone(),
            );
            let is_dup = if let Some(list) = existing.get_mut(&key) {
                if let Some(pos) = list.iter().position(|e| e == &sp) {
                    list.swap_remove(pos);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if !is_dup {
                kept.push(sp);
            }
        }
        Ok(kept)
    }

    /// Reconcile an ambiguous legacy `wal_writer_epoch == 0` WAL metric frame whose sequence
    /// overlaps a committed sequence range by filtering out ONLY exact metric points already
    /// present in committed local segments (Astra R2-02).
    fn dedup_ambiguous_metrics_against_committed(
        &self,
        mut points: Vec<OtelMetricPoint>,
    ) -> Result<Vec<OtelMetricPoint>> {
        if points.is_empty() {
            return Ok(points);
        }
        normalize_metrics(&mut points);
        let mut min_t = i64::MAX;
        let mut max_t = i64::MIN;
        let mut cand_tenants: HashSet<String> = HashSet::new();
        for pt in &points {
            min_t = min_t.min(pt.timestamp_ms);
            max_t = max_t.max(pt.timestamp_ms);
            cand_tenants.insert(pt.tenant_id.clone());
        }
        let manifest: MetricManifest =
            read_manifest_or_default(&self.metrics_dir.join("manifest.json"))?;
        let mut existing: HashMap<(String, String, i64), Vec<OtelMetricPoint>> = HashMap::new();
        for seg in &manifest.segments {
            if seg.max_time_ms < min_t || seg.min_time_ms > max_t {
                continue;
            }
            if !seg.tenants.is_empty()
                && !seg
                    .tenants
                    .iter()
                    .any(|t| cand_tenants.contains(&normalize_otel_tenant(t)))
            {
                continue;
            }
            let seg_path = self.metrics_dir.join(&seg.file_name);
            if !seg_path.is_file() {
                continue;
            }
            if let Ok(mut rows) = read_metric_segment_rows_for_compaction(&seg_path, seg) {
                normalize_metrics(&mut rows);
                for row in rows {
                    if row.timestamp_ms < min_t || row.timestamp_ms > max_t {
                        continue;
                    }
                    let key = (
                        row.tenant_id.clone(),
                        row.metric_name.clone(),
                        row.timestamp_ms,
                    );
                    existing.entry(key).or_default().push(row);
                }
            }
        }
        if existing.is_empty() {
            return Ok(points);
        }
        let mut kept = Vec::with_capacity(points.len());
        for pt in points {
            let key = (
                pt.tenant_id.clone(),
                pt.metric_name.clone(),
                pt.timestamp_ms,
            );
            let is_dup = if let Some(list) = existing.get_mut(&key) {
                if let Some(pos) = list.iter().position(|e| metric_points_equal(e, &pt)) {
                    list.swap_remove(pos);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if !is_dup {
                kept.push(pt);
            }
        }
        Ok(kept)
    }

    fn open_with_config_inner(
        otel_dir: &Path,
        config: OtelStoreConfig,
        suffix_checkpoint_ranges: usize,
        abort_replay_after_chunks: Option<usize>,
    ) -> Result<Self> {
        let root_dir = otel_dir.to_path_buf();
        let spans_dir = root_dir.join("spans");
        let metrics_dir = root_dir.join("metrics");
        let wal_dir = root_dir.join(OTEL_WAL_DIR_NAME);
        let wal_path = wal_dir.join(OTEL_WAL_FILE_NAME);
        fs::create_dir_all(&spans_dir)
            .with_context(|| format!("create OTel spans dir {}", spans_dir.display()))?;
        fs::create_dir_all(&metrics_dir)
            .with_context(|| format!("create OTel metrics dir {}", metrics_dir.display()))?;
        fs::create_dir_all(&wal_dir)
            .with_context(|| format!("create OTel WAL dir {}", wal_dir.display()))?;

        // Carbon-28 P0-1: acquire an exclusive non-blocking cross-process advisory lock BEFORE
        // replaying or rotating `otel.wal` whenever WAL is enabled so a concurrent reader/second
        // writer can never unlink an active ingest process's live WAL inode.
        let wal_lock_file = if config.wal_enabled {
            let wal_lock_path = wal_dir.join(".wal.lock");
            let lock_file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&wal_lock_path)
                .with_context(|| format!("open OTel WAL lock {}", wal_lock_path.display()))?;
            lock_file.try_lock().map_err(|err| {
                anyhow!(
                    "OTel WAL at {} is already locked by another read-write process ({err}); open read-only with OtelStore::open_readonly",
                    wal_lock_path.display()
                )
            })?;
            Some(lock_file)
        } else {
            None
        };

        let initial_retention_days = config.retention_days;
        let wal_enabled = config.wal_enabled;
        let max_wal_bytes = config.max_wal_bytes;
        let span_chunk_rows = config.flush_spans_threshold.max(1);
        let metric_chunk_rows = config.flush_metrics_threshold.max(1);
        let replay_chunk_bytes = config.wal_replay_chunk_bytes.max(1024);

        let store = Self {
            root_dir,
            spans_dir,
            metrics_dir,
            remote_cache_dir: None,
            read_only: false,
            config,
            retention_days_live: AtomicU32::new(initial_retention_days),
            write_lock: Mutex::new(()),
            _wal_lock: wal_lock_file,
            wal: Mutex::new(None),
            wal_synced: Mutex::new(WalSynced::default()),
            wal_recovery_health: Mutex::new(OtelWalRecoveryHealth::default()),
            wal_generation: AtomicU64::new(0),
            wal_writer_epoch: AtomicU64::new(0),
            retired_span_seq_floor: AtomicU64::new(0),
            retired_metric_seq_floor: AtomicU64::new(0),
            rotation_pending: AtomicBool::new(false),
            rotation_debt_epoch: AtomicU64::new(0),
            rotation_cleared_epoch: AtomicU64::new(0),
            gdpr_erasure_generation: AtomicU64::new(0),
            gdpr_commit_gate: RwLock::new(()),
            pending: Mutex::new(PendingOtelBuffers::default()),
            snapshot: ArcSwap::from_pointee(OtelStoreSnapshot::default()),
            span_header_lru: OtelHeaderLruCache::auto_sized(),
            metric_header_lru: OtelHeaderLruCache::auto_sized(),
            remote_replication: Mutex::new(None),
            remote_sync_cache: Mutex::new(RemoteSyncCache::default()),
            compaction_quarantine: Mutex::new(HashSet::new()),
            #[cfg(test)]
            fail_next_wal_sync: AtomicBool::new(false),
            #[cfg(test)]
            pause_before_span_commit: Mutex::new(None),
            #[cfg(test)]
            pause_before_metric_commit: Mutex::new(None),
            #[cfg(test)]
            pause_after_wal_seq_reserve: Mutex::new(None),
            #[cfg(test)]
            pause_before_remote_segment_put: Mutex::new(None),
            #[cfg(test)]
            pause_before_remote_manifest_put: Mutex::new(None),
        };
        store.refresh_if_changed()?;

        if wal_enabled {
            let span_manifest: SpanManifest =
                read_manifest_or_default(&store.spans_dir.join("manifest.json"))?;
            let metric_manifest: MetricManifest =
                read_manifest_or_default(&store.metrics_dir.join("manifest.json"))?;
            let initial_wal_gen = span_manifest
                .wal_generation
                .max(metric_manifest.wal_generation);
            let initial_wal_writer_epoch = span_manifest
                .wal_writer_epoch
                .max(metric_manifest.wal_writer_epoch);
            store
                .wal_generation
                .store(initial_wal_gen, AtomicOrdering::Release);
            store
                .wal_writer_epoch
                .store(initial_wal_writer_epoch, AtomicOrdering::Release);
            store
                .retired_span_seq_floor
                .store(span_manifest.committed_wal_seq_through, AtomicOrdering::Release);
            store
                .retired_metric_seq_floor
                .store(metric_manifest.committed_wal_seq_through, AtomicOrdering::Release);

            let mut committed_span_through = span_manifest.committed_wal_seq_through;
            let mut committed_span_seqs = span_manifest.committed_wal_seq_ranges.clone();
            let mut committed_span_frame_ids: HashSet<CommittedWalFrameId> =
                span_manifest.committed_wal_frame_crcs.iter().copied().collect();
            let mut committed_metric_through = metric_manifest.committed_wal_seq_through;
            let mut committed_metric_seqs = metric_manifest.committed_wal_seq_ranges.clone();
            let mut committed_metric_frame_ids: HashSet<CommittedWalFrameId> =
                metric_manifest.committed_wal_frame_crcs.iter().copied().collect();
            let committed_chunks = std::sync::atomic::AtomicUsize::new(0);

            // Stream WAL replay in bounded chunks with durable idempotent checkpoints
            // (Astra P0-11, P1-26, P1-28, R2-02).
            let mut replay = stream_replay_otel_wal_file(
                &wal_path,
                span_manifest.wal_generation,
                span_manifest.wal_writer_epoch,
                &mut committed_span_through,
                &mut committed_span_seqs,
                &mut committed_span_frame_ids,
                metric_manifest.wal_generation,
                metric_manifest.wal_writer_epoch,
                &mut committed_metric_through,
                &mut committed_metric_seqs,
                &mut committed_metric_frame_ids,
                span_chunk_rows,
                metric_chunk_rows,
                replay_chunk_bytes,
                suffix_checkpoint_ranges,
                |spans| store.dedup_ambiguous_spans_against_committed(spans),
                |points| store.dedup_ambiguous_metrics_against_committed(points),
                |spans, seqs, frame_ids| {
                    store.append_spans_inner(spans, None, seqs, frame_ids, true, None)?;
                    let c = committed_chunks.fetch_add(1, AtomicOrdering::Relaxed) + 1;
                    if let Some(limit) = abort_replay_after_chunks {
                        if c >= limit {
                            bail!("injected replay abort after {c} chunks");
                        }
                    }
                    Ok(())
                },
                |points, seqs, frame_ids| {
                    store.append_metrics_inner(points, None, seqs, frame_ids, true, None)?;
                    let c = committed_chunks.fetch_add(1, AtomicOrdering::Relaxed) + 1;
                    if let Some(limit) = abort_replay_after_chunks {
                        if c >= limit {
                            bail!("injected replay abort after {c} chunks");
                        }
                    }
                    Ok(())
                },
                |retired_span_seqs, retired_metric_seqs| {
                    store.prune_retired_replay_seqs_from_manifests(
                        retired_span_seqs,
                        retired_metric_seqs,
                    )
                },
            )?;

            let post_span_manifest: SpanManifest =
                read_manifest_or_default(&store.spans_dir.join("manifest.json"))?;
            let post_metric_manifest: MetricManifest =
                read_manifest_or_default(&store.metrics_dir.join("manifest.json"))?;
            let start_span_seq = replay
                .max_span_seq
                .max(span_manifest.max_wal_seq())
                .max(post_span_manifest.max_wal_seq());
            let start_metric_seq = replay
                .max_metric_seq
                .max(metric_manifest.max_wal_seq())
                .max(post_metric_manifest.max_wal_seq());
            let start_wal_gen = initial_wal_gen
                .max(replay.max_wal_gen)
                .max(post_span_manifest.wal_generation)
                .max(post_metric_manifest.wal_generation)
                .max(1);
            // Astra R2-02: EVERY modern HEAD writer strictly advances `wal_writer_epoch >= 1`
            // above any previously seen manifest or WAL epoch so legacy `rc.16`/`rc.17`
            // (`wal_writer_epoch == 0`) frames can NEVER collide with HEAD's writer epoch!
            let start_wal_writer_epoch = initial_wal_writer_epoch
                .max(replay.max_wal_writer_epoch)
                .max(post_span_manifest.wal_writer_epoch)
                .max(post_metric_manifest.wal_writer_epoch)
                .saturating_add(1)
                .max(1);
            store
                .wal_generation
                .store(start_wal_gen, AtomicOrdering::Release);
            store
                .wal_writer_epoch
                .store(start_wal_writer_epoch, AtomicOrdering::Release);

            if replay.health.corrupt_frames_detected > 0 {
                // Astra P0-11: preserve the exact original corrupt WAL intact under quarantine
                // instead of destructively rotating over it, then open a fresh WAL file.
                let ts_ms = Utc::now().timestamp_millis();
                let uniq = OTEL_TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
                let quarantine_path = wal_dir.join(format!(
                    "{OTEL_WAL_FILE_NAME}.corrupt.{ts_ms}.{}.{uniq}",
                    std::process::id()
                ));
                if wal_path.exists() {
                    fs::rename(&wal_path, &quarantine_path).with_context(|| {
                        format!(
                            "quarantine corrupt OTel WAL {} -> {}",
                            wal_path.display(),
                            quarantine_path.display()
                        )
                    })?;
                    sync_dir(&wal_dir)?;
                    replay.health.quarantined_wal_path = Some(quarantine_path.clone());
                }
                tracing::error!(
                    wal = %wal_path.display(),
                    quarantined = %quarantine_path.display(),
                    corrupt_frames = replay.health.corrupt_frames_detected,
                    salvaged_frames = replay.health.valid_frames_replayed,
                    salvaged_spans = replay.health.spans_replayed,
                    salvaged_metrics = replay.health.metrics_replayed,
                    "Detected corrupt OTel WAL frames during startup replay; quarantined original WAL and salvaged verified frames"
                );
                let next_gen = start_wal_gen.saturating_add(1);
                let next_epoch = start_wal_writer_epoch.saturating_add(1);
                let wal_state = OtelWalState::open_append(
                    wal_dir,
                    wal_path,
                    start_span_seq,
                    start_metric_seq,
                    next_gen,
                    next_epoch,
                    max_wal_bytes,
                )?;
                *store.wal.lock().unwrap_or_else(|e| e.into_inner()) = Some(wal_state);
                store.wal_generation.store(next_gen, AtomicOrdering::Release);
                store
                    .wal_writer_epoch
                    .store(next_epoch, AtomicOrdering::Release);
                store
                    .retired_span_seq_floor
                    .fetch_max(start_span_seq, AtomicOrdering::AcqRel);
                store
                    .retired_metric_seq_floor
                    .fetch_max(start_metric_seq, AtomicOrdering::AcqRel);
                store.checkpoint_manifests_wal_retirement()?;
            } else {
                // Check for unresolved quarantined corrupt WALs from an earlier boot so recovery
                // health stays visibly degraded until an operator clears them.
                let existing_quarantined = list_quarantined_wal_files(&wal_dir);
                if let Some(latest_q) = existing_quarantined.last().cloned() {
                    replay.health.healthy = false;
                    replay.health.quarantined_wal_path = Some(latest_q.clone());
                    if replay.health.error.is_none() {
                        replay.health.error = Some(format!(
                            "unresolved quarantined corrupt OTel WAL present at {}",
                            latest_q.display()
                        ));
                    }
                }
                let wal_state = OtelWalState::open_append(
                    wal_dir,
                    wal_path.clone(),
                    start_span_seq,
                    start_metric_seq,
                    start_wal_gen,
                    start_wal_writer_epoch,
                    max_wal_bytes,
                )?;
                *store.wal.lock().unwrap_or_else(|e| e.into_inner()) = Some(wal_state);
                if replay.health.valid_frames_replayed > 0
                    || replay.health.skipped_already_committed_frames > 0
                    || replay.health.had_torn_tail
                {
                    store.rotate_wal_to_unflushed()?;
                    store.checkpoint_manifests_wal_retirement()?;
                    tracing::info!(
                        wal = %wal_path.display(),
                        replayed_frames = replay.health.valid_frames_replayed,
                        skipped_committed_frames = replay.health.skipped_already_committed_frames,
                        replayed_spans = replay.health.spans_replayed,
                        replayed_metrics = replay.health.metrics_replayed,
                        checkpoints = replay.health.replay_checkpoints,
                        had_torn_tail = replay.health.had_torn_tail,
                        "Replayed durable OTel WAL frames on startup"
                    );
                }
            }
            *store
                .wal_recovery_health
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = replay.health;
        }

        Ok(store)
    }

    /// Prune ONLY exact retired WAL sequence IDs from manifests AFTER an atomic replay suffix
    /// rewrite has durably removed those frames from `otel.wal` (Astra P1-26, R2-02).
    fn prune_retired_replay_seqs_from_manifests(
        &self,
        retired_span_seqs: &[u64],
        retired_metric_seqs: &[u64],
    ) -> Result<()> {
        let _gate = self.gdpr_commit_gate.read().unwrap_or_else(|e| e.into_inner());
        let _inproc = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let next_gen = self.wal_generation.fetch_add(1, AtomicOrdering::AcqRel) + 1;
        if !retired_span_seqs.is_empty() {
            let _flock = ManifestFileLock::acquire(&self.spans_dir)?;
            let manifest_path = self.spans_dir.join("manifest.json");
            let mut manifest: SpanManifest = read_manifest_or_default(&manifest_path)?;
            remove_retired_wal_seqs(&mut manifest.committed_wal_seq_ranges, retired_span_seqs);
            remove_retired_wal_frame_crcs(
                &mut manifest.committed_wal_frame_crcs,
                retired_span_seqs,
            );
            manifest.wal_generation = manifest.wal_generation.max(next_gen);
            manifest.generation = manifest.generation.saturating_add(1);
            atomic_write_bytes(&manifest_path, &serde_json::to_vec(&manifest)?)?;
        }
        if !retired_metric_seqs.is_empty() {
            let _flock = ManifestFileLock::acquire(&self.metrics_dir)?;
            let manifest_path = self.metrics_dir.join("manifest.json");
            let mut manifest: MetricManifest = read_manifest_or_default(&manifest_path)?;
            remove_retired_wal_seqs(&mut manifest.committed_wal_seq_ranges, retired_metric_seqs);
            remove_retired_wal_frame_crcs(
                &mut manifest.committed_wal_frame_crcs,
                retired_metric_seqs,
            );
            manifest.wal_generation = manifest.wal_generation.max(next_gen);
            manifest.generation = manifest.generation.saturating_add(1);
            atomic_write_bytes(&manifest_path, &serde_json::to_vec(&manifest)?)?;
        }
        Ok(())
    }

    /// Collapse retired committed WAL ranges into `committed_wal_seq_through` in both manifests
    /// AFTER `otel.wal` has been durably rotated/quarantined (Astra P1-26, R2-02).
    fn checkpoint_manifests_wal_retirement(&self) -> Result<()> {
        let wal_gen = self.wal_generation.load(AtomicOrdering::Acquire);
        let wal_writer_epoch = self.wal_writer_epoch.load(AtomicOrdering::Acquire);
        let span_floor = self.retired_span_seq_floor.load(AtomicOrdering::Acquire);
        let metric_floor = self.retired_metric_seq_floor.load(AtomicOrdering::Acquire);
        let _gate = self.gdpr_commit_gate.read().unwrap_or_else(|e| e.into_inner());
        let _inproc = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        {
            let _flock = ManifestFileLock::acquire(&self.spans_dir)?;
            let manifest_path = self.spans_dir.join("manifest.json");
            let mut manifest: SpanManifest = read_manifest_or_default(&manifest_path)?;
            if !manifest.committed_wal_seq_ranges.is_empty()
                || !manifest.committed_wal_frame_crcs.is_empty()
                || manifest.committed_wal_seq_through < span_floor
                || manifest.wal_generation < wal_gen
                || manifest.wal_writer_epoch < wal_writer_epoch
            {
                insert_wal_seqs_with_floor(
                    &mut manifest.committed_wal_seq_ranges,
                    &mut manifest.committed_wal_seq_through,
                    &mut manifest.last_wal_seq,
                    &[],
                    span_floor,
                );
                manifest.committed_wal_frame_crcs.clear();
                manifest.wal_generation = manifest.wal_generation.max(wal_gen);
                manifest.wal_writer_epoch = manifest.wal_writer_epoch.max(wal_writer_epoch);
                manifest.generation = manifest.generation.saturating_add(1);
                atomic_write_bytes(&manifest_path, &serde_json::to_vec(&manifest)?)?;
            }
        }
        {
            let _flock = ManifestFileLock::acquire(&self.metrics_dir)?;
            let manifest_path = self.metrics_dir.join("manifest.json");
            let mut manifest: MetricManifest = read_manifest_or_default(&manifest_path)?;
            if !manifest.committed_wal_seq_ranges.is_empty()
                || !manifest.committed_wal_frame_crcs.is_empty()
                || manifest.committed_wal_seq_through < metric_floor
                || manifest.wal_generation < wal_gen
                || manifest.wal_writer_epoch < wal_writer_epoch
            {
                insert_wal_seqs_with_floor(
                    &mut manifest.committed_wal_seq_ranges,
                    &mut manifest.committed_wal_seq_through,
                    &mut manifest.last_wal_seq,
                    &[],
                    metric_floor,
                );
                manifest.committed_wal_frame_crcs.clear();
                manifest.wal_generation = manifest.wal_generation.max(wal_gen);
                manifest.wal_writer_epoch = manifest.wal_writer_epoch.max(wal_writer_epoch);
                manifest.generation = manifest.generation.saturating_add(1);
                atomic_write_bytes(&manifest_path, &serde_json::to_vec(&manifest)?)?;
            }
        }
        self.refresh_if_changed()?;
        Ok(())
    }

    fn has_rotation_debt(&self) -> bool {
        self.rotation_pending.load(AtomicOrdering::Acquire)
            || self.rotation_debt_epoch.load(AtomicOrdering::Acquire)
                > self.rotation_cleared_epoch.load(AtomicOrdering::Acquire)
    }

    /// Returns `true` if a committed batch's WAL rotation has not yet succeeded and will be
    /// retried on the next flush, maintenance tick, or WAL byte-cap check (Astra NEW-P1-11).
    pub fn wal_rotation_pending(&self) -> bool {
        self.has_rotation_debt()
    }

    /// Boot WAL recovery health & salvage summary (Astra P0-11, P1-26, P1-28).
    pub fn wal_recovery_health(&self) -> OtelWalRecoveryHealth {
        self.wal_recovery_health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns `true` iff boot WAL recovery completed cleanly without interior corruption or
    /// unresolved quarantined corrupt WAL files (Astra P0-11).
    pub fn is_recovery_healthy(&self) -> bool {
        self.wal_recovery_health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .healthy
    }

    /// List any quarantined `otel.wal.corrupt.*` files currently preserved under `otel_wal/`.
    pub fn quarantined_wal_files(&self) -> Vec<PathBuf> {
        list_quarantined_wal_files(&self.root_dir.join(OTEL_WAL_DIR_NAME))
    }

    /// Returns `Some(reason)` if the live OTel WAL writer entered an unhealthy/uncertain state
    /// (Astra P1-18) OR has persistent unresolved WAL rotation debt (Astra NEW-P1-11).
    pub fn wal_health_error(&self) -> Option<String> {
        let wal_guard = self.wal.lock().unwrap_or_else(|e| e.into_inner());
        let wal = wal_guard.as_ref()?;
        if let Some(ref reason) = wal.unhealthy_reason {
            return Some(reason.clone());
        }
        if self.has_rotation_debt() && wal.consecutive_rotation_failures >= 2 {
            let detail = wal
                .last_rotation_error
                .as_deref()
                .unwrap_or("unknown rotation error");
            return Some(format!(
                "persistent OTel WAL rotation debt ({} consecutive failures): {detail}",
                wal.consecutive_rotation_failures
            ));
        }
        None
    }

    /// Returns `true` iff the live WAL writer (when enabled) is healthy and accepting writes.
    pub fn is_wal_healthy(&self) -> bool {
        self.wal_health_error().is_none()
    }

    /// Open (or initialize) a writable native OTel store under `<data_dir>/otel/`.
    pub fn open_under_data_dir(data_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open(data_dir.as_ref().join("otel"))
    }

    /// Open (or initialize) a writable native OTel store under `<data_dir>/otel/` with explicit config.
    pub fn open_under_data_dir_with_config(
        data_dir: impl AsRef<Path>,
        config: OtelStoreConfig,
    ) -> Result<Self> {
        Self::open_with_config(data_dir.as_ref().join("otel"), config)
    }

    /// Open (or initialize) a writable native OTel store under `<data_dir>/otel/` with explicit
    /// config and scrub replayed WAL + local segments against all historical `boot_gdpr_rules`
    /// BEFORE returning so dormant PVCs can never replicate erased data on attach (Astra P0-09).
    pub fn open_under_data_dir_with_config_and_gdpr(
        data_dir: impl AsRef<Path>,
        config: OtelStoreConfig,
        boot_gdpr_rules: &[GdprErasureRule],
        key_dir: Option<&Path>,
    ) -> Result<Self> {
        Self::open_under_data_dir_with_config_and_gdpr_with_remote(
            data_dir,
            config,
            boot_gdpr_rules,
            key_dir,
            None,
        )
    }

    /// Open (or initialize) a writable native OTel store under `<data_dir>/otel/` with explicit
    /// config, historical GDPR rules, and an optional remote [`ObjectStore`] target (Astra R2-06).
    ///
    /// Enables ONLY remote deletion draining (`attach_remote_deleter_only`,
    /// `remote_publish_enabled = false`) during boot GDPR scrub & verification so persisted
    /// `pending_gdpr_remote_deletes` from an earlier crash never wedge restart, and enables full
    /// remote replication publication ONLY after `verified_clean == true`.
    pub fn open_under_data_dir_with_config_and_gdpr_with_remote(
        data_dir: impl AsRef<Path>,
        config: OtelStoreConfig,
        boot_gdpr_rules: &[GdprErasureRule],
        key_dir: Option<&Path>,
        remote: Option<(Arc<dyn ObjectStore>, &str, &str)>,
    ) -> Result<Self> {
        let default_key_dir = data_dir.as_ref();
        Self::open_with_config_and_gdpr_with_remote(
            data_dir.as_ref().join("otel"),
            config,
            boot_gdpr_rules,
            Some(key_dir.unwrap_or(default_key_dir)),
            remote,
        )
    }

    /// Scrub replayed WAL, RAM buffers, and local segments against ALL historical GDPR erasure
    /// rules BEFORE attaching this store to remote [`ObjectStore`] replication (Astra P0-09).
    pub fn apply_gdpr_rules_before_remote_attach(
        &self,
        rules: &[GdprErasureRule],
        key_dir: &Path,
    ) -> Result<OtelGdprPurgeReport> {
        self.ensure_writable()?;
        let compiled = CompiledGdprRules::compile_for_dir(rules, key_dir);
        let mut tenants: BTreeSet<String> = BTreeSet::new();
        for r in rules {
            tenants.insert(normalize_otel_tenant(&r.tenant_id));
        }
        let tenant_list: Vec<String> = tenants.into_iter().collect();
        self.purge_gdpr_compiled(&compiled, &tenant_list)
    }

    /// Open a native OTel store strictly read-only at `<otel_dir>` (P0-7).
    ///
    /// NEVER calls `fs::create_dir_all`, NEVER creates `otel_wal/`, NEVER writes lock/manifest
    /// files, and gracefully handles a missing `<otel_dir>` or read-only (`:ro`) mount by
    /// returning an empty snapshot (which automatically refreshes once a writer creates segments later).
    pub fn open_readonly(otel_dir: impl AsRef<Path>) -> Result<Self> {
        let root_dir = otel_dir.as_ref().to_path_buf();
        let spans_dir = root_dir.join("spans");
        let metrics_dir = root_dir.join("metrics");
        let store = Self {
            root_dir,
            spans_dir,
            metrics_dir,
            remote_cache_dir: None,
            read_only: true,
            config: OtelStoreConfig::default(),
            retention_days_live: AtomicU32::new(0),
            write_lock: Mutex::new(()),
            _wal_lock: None,
            wal: Mutex::new(None),
            wal_synced: Mutex::new(WalSynced::default()),
            wal_recovery_health: Mutex::new(OtelWalRecoveryHealth::default()),
            wal_generation: AtomicU64::new(0),
            wal_writer_epoch: AtomicU64::new(0),
            retired_span_seq_floor: AtomicU64::new(0),
            retired_metric_seq_floor: AtomicU64::new(0),
            rotation_pending: AtomicBool::new(false),
            rotation_debt_epoch: AtomicU64::new(0),
            rotation_cleared_epoch: AtomicU64::new(0),
            gdpr_erasure_generation: AtomicU64::new(0),
            gdpr_commit_gate: RwLock::new(()),
            pending: Mutex::new(PendingOtelBuffers::default()),
            snapshot: ArcSwap::from_pointee(OtelStoreSnapshot::default()),
            span_header_lru: OtelHeaderLruCache::auto_sized(),
            metric_header_lru: OtelHeaderLruCache::auto_sized(),
            remote_replication: Mutex::new(None),
            remote_sync_cache: Mutex::new(RemoteSyncCache::default()),
            compaction_quarantine: Mutex::new(HashSet::new()),
            #[cfg(test)]
            fail_next_wal_sync: AtomicBool::new(false),
            #[cfg(test)]
            pause_before_span_commit: Mutex::new(None),
            #[cfg(test)]
            pause_before_metric_commit: Mutex::new(None),
            #[cfg(test)]
            pause_after_wal_seq_reserve: Mutex::new(None),
            #[cfg(test)]
            pause_before_remote_segment_put: Mutex::new(None),
            #[cfg(test)]
            pause_before_remote_manifest_put: Mutex::new(None),
        };
        let _ = store.refresh_if_changed();
        Ok(store)
    }

    /// Builder helper attaching a Multi-VM [`ObjectStore`] replication target (`NEW-P0-8`).
    ///
    /// Whenever segments are flushed or maintained, `.ospan`/`.ometric` files are uploaded to
    /// `<prefix>/spans/<node_id>/<file>` and `<prefix>/metrics/<node_id>/<file>`, and the per-node
    /// manifest `<prefix>/manifests/<node_id>.json` is atomically updated (zero write contention
    /// across ingest nodes!).
    pub fn with_object_store(
        self,
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<String>,
        node_id: impl Into<String>,
    ) -> Self {
        self.attach_object_store(store, prefix, node_id);
        self
    }

    /// Attach a remote [`ObjectStore`] in **deletion-only recovery mode**
    /// (`remote_publish_enabled = false`, Astra R2-06).
    ///
    /// Allows boot-time GDPR scrubbing to drain persisted `pending_gdpr_remote_deletes` against
    /// the remote store while strictly blocking all local segment uploads and manifest
    /// publications until full attachment via [`Self::attach_object_store`] after
    /// `verified_clean == true`.
    pub fn attach_remote_deleter_only(
        &self,
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<String>,
        node_id: impl Into<String>,
    ) {
        let clean_prefix = normalize_otel_object_prefix(&prefix.into());
        let clean_node = sanitize_otel_node_id(&node_id.into());
        let mut guard = self
            .remote_replication
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(RemoteOtelReplication {
            store,
            prefix: clean_prefix,
            node_id: clean_node,
            remote_publish_enabled: false,
            uploaded_span_files: HashSet::new(),
            uploaded_metric_files: HashSet::new(),
            last_manifest_generations: None,
            last_remote_manifest_etag: None,
            pending_ambiguous_manifest: None,
        });
    }

    /// Attach (or replace) a Multi-VM [`ObjectStore`] replication target on an existing
    /// `OtelStore` / `Arc<OtelStore>` with full publication enabled (`NEW-P0-8`, `W10-A1`, R2-06).
    pub fn attach_object_store(
        &self,
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<String>,
        node_id: impl Into<String>,
    ) {
        let clean_prefix = normalize_otel_object_prefix(&prefix.into());
        let clean_node = sanitize_otel_node_id(&node_id.into());
        let mut guard = self
            .remote_replication
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(RemoteOtelReplication {
            store,
            prefix: clean_prefix,
            node_id: clean_node,
            remote_publish_enabled: true,
            uploaded_span_files: HashSet::new(),
            uploaded_metric_files: HashSet::new(),
            last_manifest_generations: None,
            last_remote_manifest_etag: None,
            pending_ambiguous_manifest: None,
        });
    }

    /// Returns `true` iff a remote [`ObjectStore`] is attached with replication publication
    /// enabled (returns `false` when detached or in deletion-only recovery mode; Astra R2-06).
    pub fn is_remote_publish_enabled(&self) -> bool {
        self.remote_replication
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|r| r.remote_publish_enabled)
    }

    /// Configure a separate writable cache directory for replicated remote `.ospan`/`.ometric`
    /// segments synced from [`ObjectStore`], allowing [`Self::sync_from_object_store`] to write
    /// and read synced files cleanly even when `root_dir` (`<data_dir>/otel`) is mounted `:ro`
    /// (`W10-P1-8`).
    pub fn with_remote_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.remote_cache_dir = Some(dir.into());
        self
    }

    /// Optional writable cache directory override used for remote OTel segment sync.
    pub fn remote_cache_dir(&self) -> Option<&Path> {
        self.remote_cache_dir.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn with_header_cache_limits(
        mut self,
        max_entries: usize,
        max_bytes: usize,
    ) -> Self {
        self.span_header_lru = OtelHeaderLruCache::new(max_entries, max_bytes);
        self.metric_header_lru = OtelHeaderLruCache::new(max_entries, max_bytes);
        self
    }

    #[cfg(test)]
    pub(crate) fn span_header_cache_len(&self) -> usize {
        self.span_header_lru.len()
    }

    #[cfg(test)]
    pub(crate) fn metric_header_cache_len(&self) -> usize {
        self.metric_header_lru.len()
    }

    fn load_open_span_segment(&self, seg: &SpanSegmentRef) -> Result<Arc<OpenSpanSegment>> {
        if let Some(cached) = self.span_header_lru.get(&seg.path) {
            return Ok(cached);
        }
        let open = Arc::new(open_span_segment(seg.path.clone(), seg.meta.clone())?);
        let est = open.estimated_heap_bytes();
        self.span_header_lru
            .insert(seg.path.clone(), Arc::clone(&open), est);
        Ok(open)
    }

    fn load_open_metric_segment(&self, seg: &MetricSegmentRef) -> Result<Arc<OpenMetricSegment>> {
        if let Some(cached) = self.metric_header_lru.get(&seg.path) {
            return Ok(cached);
        }
        let open = Arc::new(open_metric_segment(seg.path.clone(), seg.meta.clone())?);
        let est = open.estimated_heap_bytes();
        self.metric_header_lru
            .insert(seg.path.clone(), Arc::clone(&open), est);
        Ok(open)
    }

    /// Sync replicated Multi-VM `.ospan` and `.ometric` segments from [`ObjectStore`] into this
    /// store's writable cache directory (using [`Self::remote_cache_dir`] if set, otherwise
    /// `self.root_dir`) via atomic temp+rename and register them in-memory (`NEW-P0-8`, `W10-B1`,
    /// `W10-P1-8`).
    ///
    /// Lists `<prefix>/manifests/*.json`, skips unchanged manifests via ETag cache, downloads any
    /// new segment files under `<cache_dir>/{spans,metrics}/remote/<node_id>/<file>`, and
    /// atomically publishes them so all `OtelStore` trace/metric/service/RUM queries see 100% of
    /// Multi-VM data. Works cleanly even when `root_dir` is mounted read-only (`:ro`) if
    /// `remote_cache_dir` points to a writable cache volume.
    pub fn sync_from_object_store(&self, store: &dyn ObjectStore, prefix: &str) -> Result<usize> {
        let cache_base = self.remote_cache_dir.as_deref().unwrap_or(&self.root_dir);
        self.sync_from_object_store_to_dir(store, prefix, cache_base)
    }

    /// Explicit cache-directory variant of [`Self::sync_from_object_store`] writing synced remote
    /// `.ospan`/`.ometric` files under `<cache_dir>/{spans,metrics}/remote/<node_id>/<file>`
    /// without ever mutating `self.root_dir` (`W10-P1-8`, `D30-14`).
    ///
    /// Honors `NANO_OTEL_LOCAL_CACHE_MAX_BYTES` (default `1 GiB`; `0` = unlimited) so read-only
    /// search/API pods with small PVCs never fill disk mirroring unbounded remote OTel history.
    pub fn sync_from_object_store_to_dir(
        &self,
        store: &dyn ObjectStore,
        prefix: &str,
        cache_dir: &Path,
    ) -> Result<usize> {
        let max_cache_bytes = std::env::var("NANO_OTEL_LOCAL_CACHE_MAX_BYTES")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_OTEL_LOCAL_CACHE_MAX_BYTES);
        self.sync_from_object_store_to_dir_with_cap(store, prefix, cache_dir, max_cache_bytes)
    }

    /// Bounded local-mirror variant of [`Self::sync_from_object_store_to_dir`] (`D30-14`):
    /// sorts remote span/metric segments newest-first and only downloads/retains segments fitting
    /// within `max_cache_bytes` (`0` = unlimited), evicting older cached blobs automatically.
    pub fn sync_from_object_store_to_dir_with_cap(
        &self,
        store: &dyn ObjectStore,
        prefix: &str,
        cache_dir: &Path,
        max_cache_bytes: u64,
    ) -> Result<usize> {
        let clean_prefix = normalize_otel_object_prefix(prefix);
        let manifests_prefix = format!("{clean_prefix}/manifests/");
        let spans_remote_root = cache_dir.join("spans").join("remote");
        let metrics_remote_root = cache_dir.join("metrics").join("remote");
        let mut cache = self
            .remote_sync_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let objs = store
            .list_prefix(&manifests_prefix)
            .map_err(|e| anyhow!("list remote OTel manifests under {manifests_prefix}: {e}"))?;
        let manifest_objs: Vec<_> = objs
            .into_iter()
            .filter(|o| o.key.ends_with(".json"))
            .collect();

        let cur = self.snapshot.load();
        let cur_remote_span_ids: HashSet<&str> = cur
            .remote_span_segments
            .iter()
            .map(|s| s.meta.segment_id.as_str())
            .collect();
        let cur_remote_metric_ids: HashSet<&str> = cur
            .remote_metric_segments
            .iter()
            .map(|s| s.meta.segment_id.as_str())
            .collect();

        // Fast path: if every manifest key & ETag is unchanged, none disappeared, and cap/dir
        // are unchanged with all tracked segments still present in snapshot, skip re-downloading
        // manifests entirely without retaining full `RemoteOtelNodeManifest`s in RAM.
        let all_unchanged = cache.last_cap_bytes == Some(max_cache_bytes)
            && cache.last_cache_dir.as_deref() == Some(cache_dir)
            && manifest_objs.len() == cache.manifests.len()
            && manifest_objs.iter().all(|obj| {
                !obj.etag.is_empty()
                    && cache.manifests.get(&obj.key).is_some_and(|st| {
                        st.etag == obj.etag
                            && st
                                .synced_span_ids
                                .iter()
                                .all(|id| cur_remote_span_ids.contains(id.as_str()))
                            && st
                                .synced_metric_ids
                                .iter()
                                .all(|id| cur_remote_metric_ids.contains(id.as_str()))
                    })
            });
        if all_unchanged {
            return Ok(0);
        }

        let mut active_keys: HashSet<String> = HashSet::with_capacity(manifest_objs.len());
        let mut active_etags: HashMap<String, String> = HashMap::with_capacity(manifest_objs.len());
        let mut active_manifests: Vec<(String, RemoteOtelNodeManifest)> = Vec::new();
        for obj in manifest_objs {
            active_keys.insert(obj.key.clone());
            let bytes = match store.get_all(&obj.key) {
                Ok(b) => b,
                Err(err) => {
                    tracing::warn!(
                        key = %obj.key,
                        error = %err,
                        "Skipping unreadable remote OTel manifest during sync"
                    );
                    continue;
                }
            };
            let parsed: RemoteOtelNodeManifest = match serde_json::from_slice(&bytes) {
                Ok(m) => m,
                Err(err) => {
                    tracing::warn!(
                        key = %obj.key,
                        error = %err,
                        "Skipping malformed remote OTel manifest JSON during sync"
                    );
                    continue;
                }
            };
            active_etags.insert(obj.key.clone(), obj.etag);
            active_manifests.push((obj.key, parsed));
        }

        let existing_spans: HashMap<&Path, &Arc<SpanSegmentRef>> = cur
            .remote_span_segments
            .iter()
            .map(|s| (s.path.as_path(), s))
            .collect();
        let existing_metrics: HashMap<&Path, &Arc<MetricSegmentRef>> = cur
            .remote_metric_segments
            .iter()
            .map(|s| (s.path.as_path(), s))
            .collect();

        enum RemoteCandidateKind {
            Span(SpanSegmentMeta),
            Metric(MetricSegmentMeta),
        }
        struct RemoteCandidate {
            manifest_key: String,
            safe_node: String,
            sort_time_ms: i64,
            created_at_ms: i64,
            file_bytes: u64,
            kind: RemoteCandidateKind,
        }

        let mut candidates: Vec<RemoteCandidate> = Vec::new();
        for (manifest_key, manifest) in active_manifests {
            let fallback_node = manifest_key
                .rsplit('/')
                .next()
                .and_then(|s| s.strip_suffix(".json"))
                .unwrap_or("node-0");
            let safe_node = sanitize_otel_node_id(if manifest.node_id.trim().is_empty() {
                fallback_node
            } else {
                &manifest.node_id
            });
            for seg_meta in manifest.span_segments {
                if let Err(err) = validate_safe_filename(&seg_meta.file_name) {
                    tracing::warn!(
                        node_id = %safe_node,
                        file_name = %seg_meta.file_name,
                        error = %err,
                        "Skipping unsafe remote OTel span filename"
                    );
                    continue;
                }
                candidates.push(RemoteCandidate {
                    manifest_key: manifest_key.clone(),
                    safe_node: safe_node.clone(),
                    sort_time_ms: seg_meta.max_time_ns.div_euclid(1_000_000),
                    created_at_ms: seg_meta.created_at_ms,
                    file_bytes: seg_meta.file_bytes,
                    kind: RemoteCandidateKind::Span(seg_meta),
                });
            }
            for seg_meta in manifest.metric_segments {
                if let Err(err) = validate_safe_filename(&seg_meta.file_name) {
                    tracing::warn!(
                        node_id = %safe_node,
                        file_name = %seg_meta.file_name,
                        error = %err,
                        "Skipping unsafe remote OTel metric filename"
                    );
                    continue;
                }
                candidates.push(RemoteCandidate {
                    manifest_key: manifest_key.clone(),
                    safe_node: safe_node.clone(),
                    sort_time_ms: seg_meta.max_time_ms,
                    created_at_ms: seg_meta.created_at_ms,
                    file_bytes: seg_meta.file_bytes,
                    kind: RemoteCandidateKind::Metric(seg_meta),
                });
            }
        }

        // D30-14: retain newest remote segments first up to `max_cache_bytes`.
        candidates.sort_by(|a, b| {
            b.sort_time_ms
                .cmp(&a.sort_time_ms)
                .then_with(|| b.created_at_ms.cmp(&a.created_at_ms))
        });

        let mut new_remote_spans: Vec<Arc<SpanSegmentRef>> = Vec::new();
        let mut new_remote_metrics: Vec<Arc<MetricSegmentRef>> = Vec::new();
        let mut active_span_paths: HashSet<PathBuf> = HashSet::new();
        let mut active_metric_paths: HashSet<PathBuf> = HashSet::new();
        let mut manifests_to_retry: HashSet<String> = HashSet::new();
        let mut synced_span_ids_by_manifest: HashMap<String, Vec<String>> = HashMap::new();
        let mut synced_metric_ids_by_manifest: HashMap<String, Vec<String>> = HashMap::new();
        let mut downloaded_count = 0usize;
        let mut kept_bytes: u64 = 0;
        let mut skipped_for_cap: usize = 0;

        for cand in candidates {
            match cand.kind {
                RemoteCandidateKind::Span(seg_meta) => {
                    let node_spans_dir = spans_remote_root.join(&cand.safe_node);
                    let local_path = node_spans_dir.join(&seg_meta.file_name);
                    let est_bytes = if cand.file_bytes > 0 {
                        cand.file_bytes
                    } else {
                        fs::metadata(&local_path).map(|m| m.len()).unwrap_or(0)
                    };
                    if max_cache_bytes > 0
                        && kept_bytes.saturating_add(est_bytes) > max_cache_bytes
                    {
                        skipped_for_cap += 1;
                        continue;
                    }
                    if let Some(prev) = existing_spans.get(local_path.as_path()) {
                        let actual = est_bytes.max(prev.meta.file_bytes);
                        kept_bytes = kept_bytes.saturating_add(actual);
                        active_span_paths.insert(local_path);
                        synced_span_ids_by_manifest
                            .entry(cand.manifest_key)
                            .or_default()
                            .push(prev.meta.segment_id.clone());
                        new_remote_spans.push(Arc::clone(prev));
                        continue;
                    }
                    let mut downloaded_len: Option<u64> = None;
                    if !local_path.is_file() {
                        fs::create_dir_all(&node_spans_dir).with_context(|| {
                            format!(
                                "create remote OTel span cache dir {}",
                                node_spans_dir.display()
                            )
                        })?;
                        let remote_key = format!(
                            "{clean_prefix}/spans/{}/{}",
                            cand.safe_node, seg_meta.file_name
                        );
                        let uniq = OTEL_TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
                        let tmp_path = node_spans_dir.join(format!(
                            ".{}.tmp.{}.{uniq}",
                            seg_meta.file_name,
                            std::process::id()
                        ));
                        let (blen, _) = match store.download_to_path(&remote_key, &tmp_path) {
                            Ok(r) => r,
                            Err(err) => {
                                let _ = fs::remove_file(&tmp_path);
                                tracing::warn!(
                                    key = %remote_key,
                                    error = %err,
                                    "Failed downloading remote OTel span segment"
                                );
                                manifests_to_retry.insert(cand.manifest_key);
                                continue;
                            }
                        };
                        if max_cache_bytes > 0
                            && kept_bytes.saturating_add(blen) > max_cache_bytes
                        {
                            let _ = fs::remove_file(&tmp_path);
                            skipped_for_cap += 1;
                            continue;
                        }
                        if let Err(err) = fs::rename(&tmp_path, &local_path) {
                            let _ = fs::remove_file(&tmp_path);
                            return Err(err).with_context(|| {
                                format!(
                                    "publish remote OTel span segment {} -> {}",
                                    tmp_path.display(),
                                    local_path.display()
                                )
                            });
                        }
                        sync_dir(&node_spans_dir)?;
                        downloaded_count += 1;
                        downloaded_len = Some(blen);
                    }
                    match open_span_segment(local_path.clone(), seg_meta) {
                        Ok(open) => {
                            let actual = downloaded_len
                                .or_else(|| fs::metadata(&local_path).ok().map(|m| m.len()))
                                .unwrap_or(est_bytes)
                                .max(open.meta.file_bytes);
                            let seg_ref = Arc::new(SpanSegmentRef {
                                path: local_path.clone(),
                                meta: open.meta.clone(),
                                tenants: open.tenants.clone(),
                            });
                            let est = open.estimated_heap_bytes();
                            self.span_header_lru
                                .insert(local_path.clone(), Arc::new(open), est);
                            kept_bytes = kept_bytes.saturating_add(actual);
                            active_span_paths.insert(local_path);
                            synced_span_ids_by_manifest
                                .entry(cand.manifest_key)
                                .or_default()
                                .push(seg_ref.meta.segment_id.clone());
                            new_remote_spans.push(seg_ref);
                        }
                        Err(err) => {
                            tracing::warn!(
                                path = %local_path.display(),
                                error = %err,
                                "Removing corrupt downloaded remote OTel span segment so next sync retries"
                            );
                            let _ = fs::remove_file(&local_path);
                            self.span_header_lru.remove(&local_path);
                            manifests_to_retry.insert(cand.manifest_key);
                        }
                    }
                }
                RemoteCandidateKind::Metric(seg_meta) => {
                    let node_metrics_dir = metrics_remote_root.join(&cand.safe_node);
                    let local_path = node_metrics_dir.join(&seg_meta.file_name);
                    let est_bytes = if cand.file_bytes > 0 {
                        cand.file_bytes
                    } else {
                        fs::metadata(&local_path).map(|m| m.len()).unwrap_or(0)
                    };
                    if max_cache_bytes > 0
                        && kept_bytes.saturating_add(est_bytes) > max_cache_bytes
                    {
                        skipped_for_cap += 1;
                        continue;
                    }
                    if let Some(prev) = existing_metrics.get(local_path.as_path()) {
                        let actual = est_bytes.max(prev.meta.file_bytes);
                        kept_bytes = kept_bytes.saturating_add(actual);
                        active_metric_paths.insert(local_path);
                        synced_metric_ids_by_manifest
                            .entry(cand.manifest_key)
                            .or_default()
                            .push(prev.meta.segment_id.clone());
                        new_remote_metrics.push(Arc::clone(prev));
                        continue;
                    }
                    let mut downloaded_len: Option<u64> = None;
                    if !local_path.is_file() {
                        fs::create_dir_all(&node_metrics_dir).with_context(|| {
                            format!(
                                "create remote OTel metric cache dir {}",
                                node_metrics_dir.display()
                            )
                        })?;
                        let remote_key = format!(
                            "{clean_prefix}/metrics/{}/{}",
                            cand.safe_node, seg_meta.file_name
                        );
                        let uniq = OTEL_TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
                        let tmp_path = node_metrics_dir.join(format!(
                            ".{}.tmp.{}.{uniq}",
                            seg_meta.file_name,
                            std::process::id()
                        ));
                        let (blen, _) = match store.download_to_path(&remote_key, &tmp_path) {
                            Ok(r) => r,
                            Err(err) => {
                                let _ = fs::remove_file(&tmp_path);
                                tracing::warn!(
                                    key = %remote_key,
                                    error = %err,
                                    "Failed downloading remote OTel metric segment"
                                );
                                manifests_to_retry.insert(cand.manifest_key);
                                continue;
                            }
                        };
                        if max_cache_bytes > 0
                            && kept_bytes.saturating_add(blen) > max_cache_bytes
                        {
                            let _ = fs::remove_file(&tmp_path);
                            skipped_for_cap += 1;
                            continue;
                        }
                        if let Err(err) = fs::rename(&tmp_path, &local_path) {
                            let _ = fs::remove_file(&tmp_path);
                            return Err(err).with_context(|| {
                                format!(
                                    "publish remote OTel metric segment {} -> {}",
                                    tmp_path.display(),
                                    local_path.display()
                                )
                            });
                        }
                        sync_dir(&node_metrics_dir)?;
                        downloaded_count += 1;
                        downloaded_len = Some(blen);
                    }
                    match open_metric_segment(local_path.clone(), seg_meta) {
                        Ok(open) => {
                            let actual = downloaded_len
                                .or_else(|| fs::metadata(&local_path).ok().map(|m| m.len()))
                                .unwrap_or(est_bytes)
                                .max(open.meta.file_bytes);
                            let seg_ref = Arc::new(MetricSegmentRef {
                                path: local_path.clone(),
                                meta: open.meta.clone(),
                                tenants: open.tenants.clone(),
                                has_hosts: !open.hosts.is_empty(),
                            });
                            let est = open.estimated_heap_bytes();
                            self.metric_header_lru
                                .insert(local_path.clone(), Arc::new(open), est);
                            kept_bytes = kept_bytes.saturating_add(actual);
                            active_metric_paths.insert(local_path);
                            synced_metric_ids_by_manifest
                                .entry(cand.manifest_key)
                                .or_default()
                                .push(seg_ref.meta.segment_id.clone());
                            new_remote_metrics.push(seg_ref);
                        }
                        Err(err) => {
                            tracing::warn!(
                                path = %local_path.display(),
                                error = %err,
                                "Removing corrupt downloaded remote OTel metric segment so next sync retries"
                            );
                            let _ = fs::remove_file(&local_path);
                            self.metric_header_lru.remove(&local_path);
                            manifests_to_retry.insert(cand.manifest_key);
                        }
                    }
                }
            }
        }
        if skipped_for_cap > 0 {
            tracing::debug!(
                skipped_segments = skipped_for_cap,
                kept_bytes,
                max_cache_bytes,
                "Capped local remote OTel mirror cache to NANO_OTEL_LOCAL_CACHE_MAX_BYTES"
            );
        }

        // Persist ONLY compact `(etag, synced_span_ids, synced_metric_ids)` per manifest.
        cache.manifests.clear();
        for (manifest_key, etag) in active_etags {
            if !active_keys.contains(&manifest_key) || manifests_to_retry.contains(&manifest_key) {
                continue;
            }
            cache.manifests.insert(
                manifest_key.clone(),
                RemoteManifestSyncState {
                    etag,
                    synced_span_ids: synced_span_ids_by_manifest
                        .remove(&manifest_key)
                        .unwrap_or_default(),
                    synced_metric_ids: synced_metric_ids_by_manifest
                        .remove(&manifest_key)
                        .unwrap_or_default(),
                },
            );
        }
        cache.last_cap_bytes = Some(max_cache_bytes);
        cache.last_cache_dir = Some(cache_dir.to_path_buf());

        self.snapshot.rcu(|current| {
            let merged_spans =
                merge_span_segments(&current.local_span_segments, &new_remote_spans);
            let merged_metrics =
                merge_metric_segments(&current.local_metric_segments, &new_remote_metrics);
            Arc::new(OtelStoreSnapshot {
                span_generation: current.span_generation,
                span_manifest_stamp: current.span_manifest_stamp,
                local_span_segments: current.local_span_segments.clone(),
                remote_span_segments: new_remote_spans.clone(),
                span_segments: merged_spans,
                metric_generation: current.metric_generation,
                metric_manifest_stamp: current.metric_manifest_stamp,
                local_metric_segments: current.local_metric_segments.clone(),
                remote_metric_segments: new_remote_metrics.clone(),
                metric_segments: merged_metrics,
            })
        });

        // Best-effort GC of evicted remote segment cache files no longer referenced or outside byte cap.
        for pruned in prune_stale_remote_cache(&spans_remote_root, &active_span_paths) {
            self.span_header_lru.remove(&pruned);
        }
        for pruned in prune_stale_remote_cache(&metrics_remote_root, &active_metric_paths) {
            self.metric_header_lru.remove(&pruned);
        }

        Ok(downloaded_count)
    }
}

/// Read `<prefix>/manifests/<node_id>.json` consistently (`HEAD -> GET -> HEAD`), verifying
/// that the parsed bytes belong to the exact returned ETag with zero TOCTOU (Astra R2-07).
fn try_read_consistent_remote_manifest(
    store: &dyn ObjectStore,
    manifest_key: &str,
) -> Result<Option<(crate::storage::object_store::ObjectMeta, RemoteOtelNodeManifest)>> {
    for _ in 0..2 {
        let meta1 = match store.head(manifest_key) {
            Ok(m) => m,
            Err(crate::storage::StorageError::NotFound { .. }) => return Ok(None),
            Err(err) => {
                return Err(anyhow!(
                    "head remote OTel manifest {manifest_key} for consistent read: {err}"
                ));
            }
        };
        let bytes = match store.get_all(manifest_key) {
            Ok(b) => b,
            Err(crate::storage::StorageError::NotFound { .. }) => return Ok(None),
            Err(err) => {
                return Err(anyhow!(
                    "read remote OTel manifest {manifest_key} for consistent read: {err}"
                ));
            }
        };
        let meta2 = match store.head(manifest_key) {
            Ok(m) => m,
            Err(crate::storage::StorageError::NotFound { .. }) => return Ok(None),
            Err(err) => {
                return Err(anyhow!(
                    "verify etag of remote OTel manifest {manifest_key} after read: {err}"
                ));
            }
        };
        if meta1.etag == meta2.etag && bytes.len() as u64 == meta1.size {
            let parsed: RemoteOtelNodeManifest = serde_json::from_slice(&bytes).with_context(
                || format!("parse remote OTel manifest {manifest_key} during consistent read"),
            )?;
            return Ok(Some((meta1, parsed)));
        }
    }
    bail!(
        "remote OTel manifest {manifest_key} changed concurrently while verifying consistent ETag"
    );
}

impl OtelStore {
    fn replicate_to_object_store_if_configured(&self) -> Result<usize> {
        let _gdpr_gate = self.gdpr_commit_gate.read().unwrap_or_else(|e| e.into_inner());
        self.replicate_to_object_store_locked()
    }

    /// Caller MUST hold `gdpr_commit_gate` (shared read or exclusive write).
    ///
    /// Uses strict conditional CAS (`put_if_match`), pre-upload manifest inspection (Astra P0-09),
    /// deletion-only recovery gating (`remote_publish_enabled`, Astra R2-06), ambiguous PUT
    /// identity reconciliation (Astra R2-07), and per-node upload-intent fencing (Astra R2-08).
    fn replicate_to_object_store_locked(&self) -> Result<usize> {
        let mut guard = self
            .remote_replication
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(repl) = guard.as_mut() else {
            return Ok(0);
        };
        // Astra R2-06: strictly block ALL local segment uploads and manifest publications while
        // attached in deletion-only recovery mode (`attach_remote_deleter_only`)!
        if !repl.remote_publish_enabled {
            return Ok(0);
        }

        let span_manifest: SpanManifest =
            read_manifest_or_default(&self.spans_dir.join("manifest.json"))?;
        let metric_manifest: MetricManifest =
            read_manifest_or_default(&self.metrics_dir.join("manifest.json"))?;

        let gens = (span_manifest.generation, metric_manifest.generation);
        let local_gdpr_epoch = span_manifest
            .gdpr_erasure_epoch
            .max(metric_manifest.gdpr_erasure_epoch);
        let all_spans_uploaded = span_manifest
            .segments
            .iter()
            .all(|s| repl.uploaded_span_files.contains(&s.file_name));
        let all_metrics_uploaded = metric_manifest
            .segments
            .iter()
            .all(|s| repl.uploaded_metric_files.contains(&s.file_name));
        if repl.last_remote_manifest_etag.is_some()
            && repl.pending_ambiguous_manifest.is_none()
            && repl.last_manifest_generations == Some(gens)
            && all_spans_uploaded
            && all_metrics_uploaded
        {
            return Ok(0);
        }

        for seg in &span_manifest.segments {
            validate_safe_filename(&seg.file_name)?;
        }
        for seg in &metric_manifest.segments {
            validate_safe_filename(&seg.file_name)?;
        }

        let active_span_files: HashSet<String> = span_manifest
            .segments
            .iter()
            .map(|s| s.file_name.clone())
            .collect();
        let active_metric_files: HashSet<String> = metric_manifest
            .segments
            .iter()
            .map(|s| s.file_name.clone())
            .collect();

        let mut pending_remote_keys: Vec<String> = Vec::new();
        for f in &span_manifest.pending_gdpr_remote_deletes {
            pending_remote_keys.push(format!("{}/spans/{}/{}", repl.prefix, repl.node_id, f));
        }
        for f in &metric_manifest.pending_gdpr_remote_deletes {
            pending_remote_keys.push(format!("{}/metrics/{}/{}", repl.prefix, repl.node_id, f));
        }
        let mut final_manifest = RemoteOtelNodeManifest {
            version: OTEL_MANIFEST_VERSION,
            node_id: repl.node_id.clone(),
            updated_at_ms: Utc::now().timestamp_millis(),
            span_generation: span_manifest.generation,
            metric_generation: metric_manifest.generation,
            span_segments: span_manifest.segments.clone(),
            metric_segments: metric_manifest.segments.clone(),
            gdpr_erasure_epoch: local_gdpr_epoch,
            pending_gdpr_remote_deletes: pending_remote_keys,
            inflight_upload_keys: Vec::new(),
        };
        let final_identity = final_manifest.commit_identity();
        let manifest_key = format!("{}/manifests/{}.json", repl.prefix, repl.node_id);

        // Pre-upload CAS, dormant-node, and R2-07 ambiguous-PUT reconciliation check BEFORE
        // uploading any local segment files!
        let mut cached_remote_manifest: Option<RemoteOtelNodeManifest> = None;
        let mut expected_etag: Option<String> = match repl.last_remote_manifest_etag.clone() {
            Some(expected) => match repl.store.head(&manifest_key) {
                Ok(meta) if meta.etag == expected => Some(expected),
                Ok(meta) => {
                    // Astra R2-07: ETag advanced since our cached ETag. Re-read the remote
                    // manifest and check whether it is our OWN identical commit (either the
                    // current target commit OR the previous ambiguous PUT whose response was
                    // lost before further local flushes). Adopt ONLY an exact identity match;
                    // continue rejecting any genuine foreign write!
                    let consistent =
                        try_read_consistent_remote_manifest(repl.store.as_ref(), &manifest_key)?;
                    if let Some((cur_meta, cur_manifest)) = consistent {
                        let cur_id = cur_manifest.commit_identity();
                        if cur_id == final_identity {
                            repl.last_remote_manifest_etag = Some(cur_meta.etag);
                            repl.last_manifest_generations = Some(gens);
                            repl.uploaded_span_files = active_span_files;
                            repl.uploaded_metric_files = active_metric_files;
                            repl.pending_ambiguous_manifest = None;
                            return Ok(0);
                        }
                        if let Some(ambig) = repl.pending_ambiguous_manifest.clone() {
                            if ambig.expected_prev_etag.as_deref() == Some(expected.as_str())
                                && cur_id == ambig.identity
                            {
                                repl.last_remote_manifest_etag = Some(cur_meta.etag.clone());
                                if let Some(ag) = ambig.gens {
                                    repl.last_manifest_generations = Some(ag);
                                }
                                if !ambig.span_files.is_empty() {
                                    repl.uploaded_span_files.extend(ambig.span_files);
                                }
                                if !ambig.metric_files.is_empty() {
                                    repl.uploaded_metric_files.extend(ambig.metric_files);
                                }
                                repl.pending_ambiguous_manifest = None;
                                cached_remote_manifest = Some(cur_manifest);
                                Some(cur_meta.etag)
                            } else {
                                bail!(
                                    "CAS conflict before OTel replication for {manifest_key}: remote manifest was modified externally (expected etag={expected:?}, actual={:?}); refusing to overwrite",
                                    cur_meta.etag
                                );
                            }
                        } else {
                            bail!(
                                "CAS conflict before OTel replication for {manifest_key}: remote manifest was modified externally (expected etag={expected:?}, actual={:?}); refusing to overwrite",
                                cur_meta.etag
                            );
                        }
                    } else {
                        bail!(
                            "CAS conflict before OTel replication for {manifest_key}: remote manifest was modified externally (expected etag={expected:?}, actual={:?}); refusing to overwrite",
                            meta.etag
                        );
                    }
                }
                Err(crate::storage::StorageError::NotFound { .. }) => {
                    bail!(
                        "remote OTel manifest {manifest_key} disappeared unexpectedly (expected etag={expected:?}); refusing blind recreate"
                    );
                }
                Err(err) => {
                    return Err(anyhow!(
                        "head remote OTel manifest {manifest_key} before replication: {err}"
                    ));
                }
            },
            None => match try_read_consistent_remote_manifest(repl.store.as_ref(), &manifest_key)?
            {
                None => None,
                Some((remote_meta, remote_manifest)) => {
                    let cur_id = remote_manifest.commit_identity();
                    let matched_ambig = repl
                        .pending_ambiguous_manifest
                        .as_ref()
                        .filter(|a| a.expected_prev_etag.is_none() && a.identity == cur_id)
                        .cloned();
                    if let Some(ambig) = matched_ambig {
                        if cur_id == final_identity {
                            repl.last_remote_manifest_etag = Some(remote_meta.etag);
                            repl.last_manifest_generations = Some(gens);
                            repl.uploaded_span_files = active_span_files;
                            repl.uploaded_metric_files = active_metric_files;
                            repl.pending_ambiguous_manifest = None;
                            return Ok(0);
                        }
                        repl.last_remote_manifest_etag = Some(remote_meta.etag.clone());
                        if let Some(ag) = ambig.gens {
                            repl.last_manifest_generations = Some(ag);
                        }
                        if !ambig.span_files.is_empty() {
                            repl.uploaded_span_files.extend(ambig.span_files);
                        }
                        if !ambig.metric_files.is_empty() {
                            repl.uploaded_metric_files.extend(ambig.metric_files);
                        }
                        repl.pending_ambiguous_manifest = None;
                        cached_remote_manifest = Some(remote_manifest);
                        Some(remote_meta.etag)
                    } else {
                        if remote_manifest.gdpr_erasure_epoch > local_gdpr_epoch {
                            bail!(
                                "refusing to overwrite remote OTel manifest {manifest_key} from dormant/stale local store: remote gdpr_erasure_epoch={} > local gdpr_erasure_epoch={}; apply historical GDPR rules before attaching",
                                remote_manifest.gdpr_erasure_epoch,
                                local_gdpr_epoch
                            );
                        }
                        if !remote_manifest.pending_gdpr_remote_deletes.is_empty() {
                            bail!(
                                "refusing to overwrite remote OTel manifest {manifest_key}: remote manifest still has {} pending GDPR predecessor delete(s)",
                                remote_manifest.pending_gdpr_remote_deletes.len()
                            );
                        }
                        if remote_manifest.span_generation > span_manifest.generation
                            || remote_manifest.metric_generation > metric_manifest.generation
                        {
                            bail!(
                                "refusing to overwrite newer remote OTel manifest {manifest_key} (remote gens=({}, {}), local gens=({}, {}))",
                                remote_manifest.span_generation,
                                remote_manifest.metric_generation,
                                span_manifest.generation,
                                metric_manifest.generation
                            );
                        }
                        cached_remote_manifest = Some(remote_manifest);
                        Some(remote_meta.etag)
                    }
                }
            },
        };

        let to_upload_spans: Vec<&SpanSegmentMeta> = span_manifest
            .segments
            .iter()
            .filter(|s| !repl.uploaded_span_files.contains(&s.file_name))
            .collect();
        let to_upload_metrics: Vec<&MetricSegmentMeta> = metric_manifest
            .segments
            .iter()
            .filter(|s| !repl.uploaded_metric_files.contains(&s.file_name))
            .collect();

        let mut to_upload_keys: Vec<String> =
            Vec::with_capacity(to_upload_spans.len() + to_upload_metrics.len());
        for seg in &to_upload_spans {
            to_upload_keys.push(format!("{}/spans/{}/{}", repl.prefix, repl.node_id, seg.file_name));
        }
        for seg in &to_upload_metrics {
            to_upload_keys.push(format!(
                "{}/metrics/{}/{}",
                repl.prefix, repl.node_id, seg.file_name
            ));
        }

        // Astra R2-08: register upload intent in `<prefix>/manifests/<node_id>.json` via CAS
        // BEFORE uploading any new segment objects so concurrent `gdpr_erase_remote_otel_objects`
        // sweeps serialize against this publisher via the per-node manifest CAS fence!
        if !to_upload_keys.is_empty() {
            let mut intent_manifest = match (&expected_etag, cached_remote_manifest.take()) {
                (_, Some(m)) => m,
                (Some(exp), None) => {
                    match try_read_consistent_remote_manifest(repl.store.as_ref(), &manifest_key)? {
                        Some((meta, m)) if meta.etag == *exp => m,
                        Some((meta, _)) => {
                            bail!(
                                "CAS conflict before OTel upload-intent registration for {manifest_key}: remote manifest changed (expected etag={exp:?}, actual={:?})",
                                meta.etag
                            );
                        }
                        None => {
                            bail!(
                                "remote OTel manifest {manifest_key} disappeared before upload-intent registration (expected etag={exp:?})"
                            );
                        }
                    }
                }
                (None, None) => RemoteOtelNodeManifest {
                    version: OTEL_MANIFEST_VERSION,
                    node_id: repl.node_id.clone(),
                    updated_at_ms: Utc::now().timestamp_millis(),
                    span_generation: 0,
                    metric_generation: 0,
                    span_segments: Vec::new(),
                    metric_segments: Vec::new(),
                    gdpr_erasure_epoch: local_gdpr_epoch,
                    pending_gdpr_remote_deletes: Vec::new(),
                    inflight_upload_keys: Vec::new(),
                },
            };
            intent_manifest.inflight_upload_keys = to_upload_keys.clone();
            intent_manifest.updated_at_ms = Utc::now().timestamp_millis();
            let intent_identity = intent_manifest.commit_identity();
            let intent_bytes = serde_json::to_vec(&intent_manifest)
                .context("serialize remote OTel upload-intent manifest")?;
            let intent_etag = match repl.store.put_if_match(
                &manifest_key,
                &intent_bytes,
                expected_etag.as_deref(),
            ) {
                Ok(meta) => meta.etag,
                Err(put_err) => {
                    // Astra R2-07: reconcile ambiguous upload-intent PUT before failing.
                    match try_read_consistent_remote_manifest(repl.store.as_ref(), &manifest_key) {
                        Ok(Some((cur_meta, cur_manifest)))
                            if cur_manifest.commit_identity() == intent_identity =>
                        {
                            cur_meta.etag
                        }
                        Ok(Some((cur_meta, _)))
                            if expected_etag.as_deref() != Some(cur_meta.etag.as_str()) =>
                        {
                            bail!(
                                "CAS conflict registering remote OTel upload intent for {manifest_key}: {put_err}"
                            );
                        }
                        Ok(_) => {
                            return Err(anyhow!(
                                "CAS upload remote OTel upload-intent manifest {manifest_key}: {put_err}"
                            ));
                        }
                        Err(_) => {
                            repl.pending_ambiguous_manifest = Some(PendingAmbiguousManifest {
                                expected_prev_etag: expected_etag.clone(),
                                identity: intent_identity,
                                gens: repl.last_manifest_generations,
                                span_files: Vec::new(),
                                metric_files: Vec::new(),
                            });
                            return Err(anyhow!(
                                "CAS upload remote OTel upload-intent manifest {manifest_key}: {put_err}"
                            ));
                        }
                    }
                }
            };
            repl.last_remote_manifest_etag = Some(intent_etag.clone());
            repl.pending_ambiguous_manifest = None;
            expected_etag = Some(intent_etag);
        }

        #[cfg(test)]
        self.maybe_pause_before_remote_segment_put();

        let mut uploaded = 0usize;
        let mut newly_uploaded: Vec<(String, String)> = Vec::new();
        for seg in &to_upload_spans {
            let local_path = self.spans_dir.join(&seg.file_name);
            let bytes = fs::read(&local_path).with_context(|| {
                format!(
                    "read local OTel span segment {} for ObjectStore replication",
                    local_path.display()
                )
            })?;
            let remote_key =
                format!("{}/spans/{}/{}", repl.prefix, repl.node_id, seg.file_name);
            let put_meta = repl
                .store
                .put(&remote_key, &bytes)
                .map_err(|e| anyhow!("upload OTel span segment {remote_key}: {e}"))?;
            newly_uploaded.push((remote_key, put_meta.etag));
            uploaded += 1;
        }
        for seg in &to_upload_metrics {
            let local_path = self.metrics_dir.join(&seg.file_name);
            let bytes = fs::read(&local_path).with_context(|| {
                format!(
                    "read local OTel metric segment {} for ObjectStore replication",
                    local_path.display()
                )
            })?;
            let remote_key =
                format!("{}/metrics/{}/{}", repl.prefix, repl.node_id, seg.file_name);
            let put_meta = repl
                .store
                .put(&remote_key, &bytes)
                .map_err(|e| anyhow!("upload OTel metric segment {remote_key}: {e}"))?;
            newly_uploaded.push((remote_key, put_meta.etag));
            uploaded += 1;
        }

        #[cfg(test)]
        self.maybe_pause_before_remote_manifest_put();

        final_manifest.updated_at_ms = Utc::now().timestamp_millis();
        let manifest_bytes = serde_json::to_vec(&final_manifest)
            .context("serialize remote OTel per-node manifest")?;
        let final_etag = match repl.store.put_if_match(
            &manifest_key,
            &manifest_bytes,
            expected_etag.as_deref(),
        ) {
            Ok(put_meta) => put_meta.etag,
            Err(put_err) => {
                let ambig = PendingAmbiguousManifest {
                    expected_prev_etag: expected_etag.clone(),
                    identity: final_identity.clone(),
                    gens: Some(gens),
                    span_files: active_span_files.iter().cloned().collect(),
                    metric_files: active_metric_files.iter().cloned().collect(),
                };
                match try_read_consistent_remote_manifest(repl.store.as_ref(), &manifest_key) {
                    Ok(Some((cur_meta, cur_manifest)))
                        if cur_manifest.commit_identity() == final_identity =>
                    {
                        // Astra R2-07: our conditional PUT succeeded on the remote store before
                        // the HTTP response was lost; adopt the confirmed ETag cleanly!
                        cur_meta.etag
                    }
                    Ok(Some((cur_meta, cur_manifest)))
                        if expected_etag.as_deref() != Some(cur_meta.etag.as_str()) =>
                    {
                        // Genuine foreign writer / concurrent GDPR sweep advanced the manifest!
                        // Astra R2-08: do NOT cache newly uploaded files in `uploaded_*_files`,
                        // and delete any raw un-scrubbed uncommitted segment we just uploaded
                        // that is not referenced by `cur_manifest`!
                        let remote_refs: HashSet<String> = cur_manifest
                            .span_segments
                            .iter()
                            .map(|s| format!("{}/spans/{}/{}", repl.prefix, repl.node_id, s.file_name))
                            .chain(cur_manifest.metric_segments.iter().map(|m| {
                                format!("{}/metrics/{}/{}", repl.prefix, repl.node_id, m.file_name)
                            }))
                            .collect();
                        for (remote_key, put_etag) in &newly_uploaded {
                            if remote_refs.contains(remote_key) {
                                continue;
                            }
                            if let Ok(head_meta) = repl.store.head(remote_key) {
                                if head_meta.etag == *put_etag {
                                    let _ = repl.store.delete(remote_key);
                                }
                            }
                        }
                        return Err(anyhow!(
                            "CAS upload remote OTel manifest {manifest_key} rejected (modified externally to etag={:?}): {put_err}",
                            cur_meta.etag
                        ));
                    }
                    Ok(_) => {
                        // Astra R2-07: Keep `pending_ambiguous_manifest` even if an immediate
                        // read-back still observes the old ETag, because our timed-out PUT can
                        // still commit moments later; retaining its identity lets the next retry
                        // adopt the late-landed ETag cleanly instead of stranding replication.
                        repl.pending_ambiguous_manifest = Some(ambig);
                        return Err(anyhow!(
                            "CAS upload remote OTel manifest {manifest_key}: {put_err}"
                        ));
                    }
                    Err(_) => {
                        // Read-back also failed (e.g. network blip): persist ambiguous commit
                        // identity so the NEXT retry (even after further local flushes) adopts
                        // the new ETag if our PUT actually landed!
                        repl.pending_ambiguous_manifest = Some(ambig);
                        return Err(anyhow!(
                            "CAS upload remote OTel manifest {manifest_key}: {put_err}"
                        ));
                    }
                }
            }
        };

        // Astra R2-08: ONLY update `uploaded_*_files`, `last_remote_manifest_etag`, and
        // `last_manifest_generations` AFTER final manifest publication is confirmed!
        repl.uploaded_span_files = active_span_files;
        repl.uploaded_metric_files = active_metric_files;
        repl.last_remote_manifest_etag = Some(final_etag);
        repl.last_manifest_generations = Some(gens);
        repl.pending_ambiguous_manifest = None;

        Ok(uploaded)
    }

    /// Open a native OTel store strictly read-only under `<data_dir>/otel/` (P0-7).
    ///
    /// Never creates directories and gracefully handles a missing `<data_dir>/otel/` directory.
    pub fn open_under_data_dir_readonly(data_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_readonly(data_dir.as_ref().join("otel"))
    }

    /// Root `<data_dir>/otel` directory path.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Whether this handle was opened in strict read-only mode.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Active buffering, compaction, retention, and size-cap configuration.
    pub fn config(&self) -> &OtelStoreConfig {
        &self.config
    }

    /// Return `(buffered_spans, buffered_metrics)` currently held in RAM (including in-flight
    /// flushing batches not yet reflected in the on-disk manifest snapshot).
    pub fn buffered_counts(&self) -> (usize, usize) {
        if self.read_only {
            return (0, 0);
        }
        let snap = self.snapshot.load();
        let g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let inflight_spans: usize = g
            .flushing_spans
            .iter()
            .filter(|b| b.committed_gen.is_none_or(|cg| snap.span_generation < cg))
            .map(|b| b.row_count)
            .sum();
        let inflight_metrics: usize = g
            .flushing_metrics
            .iter()
            .filter(|b| b.committed_gen.is_none_or(|cg| snap.metric_generation < cg))
            .map(|b| b.row_count)
            .sum();
        (g.span_count + inflight_spans, g.metric_count + inflight_metrics)
    }

    /// Summary statistics across on-disk segments plus any pending in-memory buffered records.
    pub fn stats(&self) -> OtelStoreStats {
        let _ = self.refresh_if_changed();
        let snap = self.snapshot.load();
        let (pending_spans, pending_metrics) = if self.read_only {
            (0u64, 0u64)
        } else {
            let g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let inflight_spans: usize = g
                .flushing_spans
                .iter()
                .filter(|b| b.committed_gen.is_none_or(|cg| snap.span_generation < cg))
                .map(|b| b.row_count)
                .sum();
            let inflight_metrics: usize = g
                .flushing_metrics
                .iter()
                .filter(|b| b.committed_gen.is_none_or(|cg| snap.metric_generation < cg))
                .map(|b| b.row_count)
                .sum();
            (
                (g.span_count + inflight_spans) as u64,
                (g.metric_count + inflight_metrics) as u64,
            )
        };
        OtelStoreStats {
            span_segments: snap.span_segments.len(),
            total_spans: snap
                .span_segments
                .iter()
                .map(|s| s.meta.row_count)
                .sum::<u64>()
                .saturating_add(pending_spans),
            span_bytes: snap.span_segments.iter().map(|s| s.meta.file_bytes).sum(),
            metric_segments: snap.metric_segments.len(),
            total_metric_points: snap
                .metric_segments
                .iter()
                .map(|s| s.meta.row_count)
                .sum::<u64>()
                .saturating_add(pending_metrics),
            metric_bytes: snap.metric_segments.iter().map(|s| s.meta.file_bytes).sum(),
        }
    }

    /// Incrementally refresh the lock-free snapshot whenever `spans/manifest.json` or
    /// `metrics/manifest.json` changed on disk, reusing already-opened segment headers and
    /// skipping corrupt `.ospan`/`.ometric` files with a warning instead of failing (P2-5).
    pub fn refresh_if_changed(&self) -> Result<()> {
        let span_manifest_path = self.spans_dir.join("manifest.json");
        let metric_manifest_path = self.metrics_dir.join("manifest.json");
        let span_stamp = file_stamp(&span_manifest_path);
        let metric_stamp = file_stamp(&metric_manifest_path);

        let cur = self.snapshot.load();
        if cur.span_manifest_stamp == span_stamp && cur.metric_manifest_stamp == metric_stamp {
            return Ok(());
        }

        let mut new_local_spans = cur.local_span_segments.clone();
        let mut new_span_gen = cur.span_generation;
        let mut removed_span_paths: Vec<PathBuf> = Vec::new();
        if cur.span_manifest_stamp != span_stamp {
            let manifest: SpanManifest = read_manifest_or_default(&span_manifest_path)?;
            let existing: HashMap<&str, &Arc<SpanSegmentRef>> = cur
                .local_span_segments
                .iter()
                .map(|s| (s.meta.segment_id.as_str(), s))
                .collect();
            let mut active_ids: HashSet<String> = HashSet::with_capacity(manifest.segments.len());
            let mut loaded = Vec::with_capacity(manifest.segments.len());
            for entry in manifest.segments {
                active_ids.insert(entry.segment_id.clone());
                if let Some(prev) = existing.get(entry.segment_id.as_str()) {
                    loaded.push(Arc::clone(prev));
                    continue;
                }
                if let Err(err) = validate_safe_filename(&entry.file_name) {
                    tracing::warn!(
                        file_name = %entry.file_name,
                        error = %err,
                        "Skipping unsafe OTel span segment filename in manifest"
                    );
                    continue;
                }
                let seg_path = self.spans_dir.join(&entry.file_name);
                if seg_path.is_file() {
                    match open_span_segment(seg_path.clone(), entry) {
                        Ok(open) => {
                            let seg_ref = Arc::new(SpanSegmentRef {
                                path: seg_path.clone(),
                                meta: open.meta.clone(),
                                tenants: open.tenants.clone(),
                            });
                            let est = open.estimated_heap_bytes();
                            self.span_header_lru.insert(seg_path, Arc::new(open), est);
                            loaded.push(seg_ref);
                        }
                        Err(err) => {
                            tracing::warn!(
                                path = %seg_path.display(),
                                error = %err,
                                "Skipping corrupt OTel span segment during refresh"
                            );
                        }
                    }
                }
            }
            for old in &cur.local_span_segments {
                if !active_ids.contains(&old.meta.segment_id) {
                    removed_span_paths.push(old.path.clone());
                }
            }
            new_span_gen = manifest.generation;
            new_local_spans = loaded;
        }

        let mut new_local_metrics = cur.local_metric_segments.clone();
        let mut new_metric_gen = cur.metric_generation;
        let mut removed_metric_paths: Vec<PathBuf> = Vec::new();
        if cur.metric_manifest_stamp != metric_stamp {
            let manifest: MetricManifest = read_manifest_or_default(&metric_manifest_path)?;
            let existing: HashMap<&str, &Arc<MetricSegmentRef>> = cur
                .local_metric_segments
                .iter()
                .map(|s| (s.meta.segment_id.as_str(), s))
                .collect();
            let mut active_ids: HashSet<String> = HashSet::with_capacity(manifest.segments.len());
            let mut loaded = Vec::with_capacity(manifest.segments.len());
            for entry in manifest.segments {
                active_ids.insert(entry.segment_id.clone());
                if let Some(prev) = existing.get(entry.segment_id.as_str()) {
                    loaded.push(Arc::clone(prev));
                    continue;
                }
                if let Err(err) = validate_safe_filename(&entry.file_name) {
                    tracing::warn!(
                        file_name = %entry.file_name,
                        error = %err,
                        "Skipping unsafe OTel metric segment filename in manifest"
                    );
                    continue;
                }
                let seg_path = self.metrics_dir.join(&entry.file_name);
                if seg_path.is_file() {
                    match open_metric_segment(seg_path.clone(), entry) {
                        Ok(open) => {
                            let seg_ref = Arc::new(MetricSegmentRef {
                                path: seg_path.clone(),
                                meta: open.meta.clone(),
                                tenants: open.tenants.clone(),
                                has_hosts: !open.hosts.is_empty(),
                            });
                            let est = open.estimated_heap_bytes();
                            self.metric_header_lru.insert(seg_path, Arc::new(open), est);
                            loaded.push(seg_ref);
                        }
                        Err(err) => {
                            tracing::warn!(
                                path = %seg_path.display(),
                                error = %err,
                                "Skipping corrupt OTel metric segment during refresh"
                            );
                        }
                    }
                }
            }
            for old in &cur.local_metric_segments {
                if !active_ids.contains(&old.meta.segment_id) {
                    removed_metric_paths.push(old.path.clone());
                }
            }
            new_metric_gen = manifest.generation;
            new_local_metrics = loaded;
        }

        let span_changed = cur.span_manifest_stamp != span_stamp;
        let metric_changed = cur.metric_manifest_stamp != metric_stamp;
        self.snapshot.rcu(|current| {
            // Carbon-28 P2-3: only overwrite span/metric generations when our reload is strictly
            // newer-or-equal than `current` so concurrent span+metric refreshes never regress.
            let (use_spans, use_span_gen, use_span_stamp) =
                if span_changed && new_span_gen >= current.span_generation {
                    (&new_local_spans, new_span_gen, span_stamp)
                } else {
                    (
                        &current.local_span_segments,
                        current.span_generation,
                        current.span_manifest_stamp,
                    )
                };
            let (use_metrics, use_metric_gen, use_metric_stamp) =
                if metric_changed && new_metric_gen >= current.metric_generation {
                    (&new_local_metrics, new_metric_gen, metric_stamp)
                } else {
                    (
                        &current.local_metric_segments,
                        current.metric_generation,
                        current.metric_manifest_stamp,
                    )
                };
            let merged_spans = merge_span_segments(use_spans, &current.remote_span_segments);
            let merged_metrics = merge_metric_segments(use_metrics, &current.remote_metric_segments);
            Arc::new(OtelStoreSnapshot {
                span_generation: use_span_gen,
                span_manifest_stamp: use_span_stamp,
                local_span_segments: use_spans.clone(),
                remote_span_segments: current.remote_span_segments.clone(),
                span_segments: merged_spans,
                metric_generation: use_metric_gen,
                metric_manifest_stamp: use_metric_stamp,
                local_metric_segments: use_metrics.clone(),
                remote_metric_segments: current.remote_metric_segments.clone(),
                metric_segments: merged_metrics,
            })
        });
        for p in removed_span_paths {
            self.span_header_lru.remove(&p);
        }
        for p in removed_metric_paths {
            self.metric_header_lru.remove(&p);
        }
        Ok(())
    }

    fn ensure_writable(&self) -> Result<()> {
        if self.read_only {
            bail!(
                "OtelStore at {} was opened read-only",
                self.root_dir.display()
            );
        }
        Ok(())
    }

    fn pending_spans_snapshot(
        &self,
        snap_gen: u64,
        tenant_filter: Option<&str>,
    ) -> Vec<OtelSpanRecord> {
        if self.read_only {
            return Vec::new();
        }
        let guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for entry in &guard.flushing_spans {
            if entry.committed_gen.is_some_and(|cg| snap_gen >= cg) {
                continue;
            }
            for batch in &entry.batches {
                for sp in &batch.rows {
                    if record_matches_tenant(&sp.tenant_id, tenant_filter) {
                        out.push(sp.clone());
                    }
                }
            }
        }
        for batch in &guard.span_batches {
            for sp in &batch.rows {
                if record_matches_tenant(&sp.tenant_id, tenant_filter) {
                    out.push(sp.clone());
                }
            }
        }
        out
    }

    fn pending_metrics_snapshot(
        &self,
        snap_gen: u64,
        tenant_filter: Option<&str>,
    ) -> Vec<OtelMetricPoint> {
        if self.read_only {
            return Vec::new();
        }
        let guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for entry in &guard.flushing_metrics {
            if entry.committed_gen.is_some_and(|cg| snap_gen >= cg) {
                continue;
            }
            for batch in &entry.batches {
                for pt in &batch.rows {
                    if record_matches_tenant(&pt.tenant_id, tenant_filter) {
                        out.push(pt.clone());
                    }
                }
            }
        }
        for batch in &guard.metric_batches {
            for pt in &batch.rows {
                if record_matches_tenant(&pt.tenant_id, tenant_filter) {
                    out.push(pt.clone());
                }
            }
        }
        out
    }

    // ========================================================================
    // Bounded Buffering, Batched Flushing, Compaction & Retention (P0-8, P2-5)
    // ========================================================================

    /// Path to the durable OTel WAL file (`<otel_dir>/otel_wal/otel.wal`; D4).
    pub fn wal_path(&self) -> PathBuf {
        self.root_dir.join(OTEL_WAL_DIR_NAME).join(OTEL_WAL_FILE_NAME)
    }

    /// Current on-disk size in bytes of `otel_wal/otel.wal` (0 when absent or truncated).
    pub fn wal_size_bytes(&self) -> u64 {
        fs::metadata(self.wal_path()).map(|m| m.len()).unwrap_or(0)
    }

    /// Atomically truncate/rotate `otel_wal/otel.wal` to retain ONLY still-unflushed spans and
    /// metric points after a segment flush + manifest commit (D4, Astra P1-18, P1-26, NEW-P1-11).
    ///
    /// Lock ordering: ALWAYS `gdpr_commit_gate` -> `wal` -> `pending` (never holds `write_lock` simultaneously).
    fn rotate_wal_to_unflushed(&self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        // Astra P0-09: serialize WAL temp-file creation & rotation against exclusive GDPR
        // scrub/cleanup/verification so `.otel.wal.*.tmp` is never observed or unlinked mid-rotate.
        let _gdpr_gate = self
            .gdpr_commit_gate
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let target_debt = self.rotation_debt_epoch.load(AtomicOrdering::Acquire);
        let mut wal_guard = self.wal.lock().unwrap_or_else(|e| e.into_inner());
        let Some(wal) = wal_guard.as_mut() else {
            self.rotation_cleared_epoch
                .fetch_max(target_debt, AtomicOrdering::AcqRel);
            if self.rotation_debt_epoch.load(AtomicOrdering::Acquire) <= target_debt {
                self.rotation_pending.store(false, AtomicOrdering::Release);
            }
            return Ok(());
        };
        if let Err(err) = wal.ensure_healthy() {
            wal.consecutive_rotation_failures = wal.consecutive_rotation_failures.saturating_add(1);
            wal.last_rotation_error = Some(format!("{err:#}"));
            return Err(err);
        }
        let (span_batches, metric_batches): (
            Vec<(u64, Vec<OtelSpanRecord>)>,
            Vec<(u64, Vec<OtelMetricPoint>)>,
        ) = {
            let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let mut spans = Vec::new();
            for entry in &mut pg.flushing_spans {
                if entry.committed_gen.is_some() {
                    continue;
                }
                for b in &mut entry.batches {
                    if b.rows.is_empty() {
                        continue;
                    }
                    let seq = match b.wal_seq {
                        Some(s) => s,
                        None => {
                            let s = wal.take_span_seq();
                            b.wal_seq = Some(s);
                            s
                        }
                    };
                    spans.push((seq, b.rows.clone()));
                }
            }
            for b in &mut pg.span_batches {
                if b.rows.is_empty() {
                    continue;
                }
                let seq = match b.wal_seq {
                    Some(s) => s,
                    None => {
                        let s = wal.take_span_seq();
                        b.wal_seq = Some(s);
                        s
                    }
                };
                spans.push((seq, b.rows.clone()));
            }

            let mut metrics = Vec::new();
            for entry in &mut pg.flushing_metrics {
                if entry.committed_gen.is_some() {
                    continue;
                }
                for b in &mut entry.batches {
                    if b.rows.is_empty() {
                        continue;
                    }
                    let seq = match b.wal_seq {
                        Some(s) => s,
                        None => {
                            let s = wal.take_metric_seq();
                            b.wal_seq = Some(s);
                            s
                        }
                    };
                    metrics.push((seq, b.rows.clone()));
                }
            }
            for b in &mut pg.metric_batches {
                if b.rows.is_empty() {
                    continue;
                }
                let seq = match b.wal_seq {
                    Some(s) => s,
                    None => {
                        let s = wal.take_metric_seq();
                        b.wal_seq = Some(s);
                        s
                    }
                };
                metrics.push((seq, b.rows.clone()));
            }
            (spans, metrics)
        };
        // Astra P1-26: compute minimum live/in-flight sequence for each signal BEFORE rotation
        // while holding `wal` lock so retired sequence compaction NEVER retires a still-live or
        // currently-encoding WAL frame.
        let min_live_span_seq = span_batches
            .iter()
            .map(|(seq, _)| *seq)
            .chain(wal.inflight_span_seqs.iter().copied())
            .min()
            .unwrap_or_else(|| wal.next_span_seq.saturating_add(1));
        let min_live_metric_seq = metric_batches
            .iter()
            .map(|(seq, _)| *seq)
            .chain(wal.inflight_metric_seqs.iter().copied())
            .min()
            .unwrap_or_else(|| wal.next_metric_seq.saturating_add(1));

        let span_refs: Vec<(u64, &[OtelSpanRecord])> = span_batches
            .iter()
            .map(|(seq, rows)| (*seq, rows.as_slice()))
            .collect();
        let metric_refs: Vec<(u64, &[OtelMetricPoint])> = metric_batches
            .iter()
            .map(|(seq, rows)| (*seq, rows.as_slice()))
            .collect();
        if let Err(err) = wal.rotate_with_unflushed_batches(&span_refs, &metric_refs) {
            wal.consecutive_rotation_failures = wal.consecutive_rotation_failures.saturating_add(1);
            wal.last_rotation_error = Some(format!("{err:#}"));
            return Err(err);
        }
        wal.consecutive_rotation_failures = 0;
        wal.last_rotation_error = None;
        let (generation, durable_gen, writer_epoch, upto) = (
            wal.generation,
            wal.durable_wal_generation,
            wal.wal_writer_epoch,
            wal.written.load(AtomicOrdering::Acquire),
        );
        self.wal_generation
            .fetch_max(durable_gen, AtomicOrdering::AcqRel);
        self.wal_writer_epoch
            .fetch_max(writer_epoch, AtomicOrdering::AcqRel);
        if min_live_span_seq > 1 {
            self.retired_span_seq_floor
                .fetch_max(min_live_span_seq - 1, AtomicOrdering::AcqRel);
        }
        if min_live_metric_seq > 1 {
            self.retired_metric_seq_floor
                .fetch_max(min_live_metric_seq - 1, AtomicOrdering::AcqRel);
        }
        self.rotation_cleared_epoch
            .fetch_max(target_debt, AtomicOrdering::AcqRel);
        if self.rotation_debt_epoch.load(AtomicOrdering::Acquire) <= target_debt {
            self.rotation_pending.store(false, AtomicOrdering::Release);
        }
        let mut synced = self.wal_synced.lock().unwrap_or_else(|e| e.into_inner());
        synced.generation = generation;
        synced.upto = upto;
        Ok(())
    }

    /// Make a frame durable (round 3 #9): one writer at a time runs `sync_data` on the shared
    /// handle, covering every byte appended so far, so waiters behind it usually find their own
    /// frame already synced. Runs without the `wal` lock, so other tenants' appends never wait
    /// for a sync.
    fn wal_group_sync(&self, ticket: WalSyncTicket) -> Result<()> {
        #[cfg(test)]
        if self.fail_next_wal_sync.swap(false, AtomicOrdering::AcqRel) {
            bail!("injected OTel WAL sync_data failure");
        }
        let mut synced = self.wal_synced.lock().unwrap_or_else(|e| e.into_inner());
        if synced.generation > ticket.generation
            || (synced.generation == ticket.generation && synced.upto >= ticket.end)
        {
            return Ok(());
        }
        let target = ticket.written.load(AtomicOrdering::Acquire).max(ticket.end);
        ticket.file.sync_data().context("sync OTel WAL")?;
        if synced.generation == ticket.generation {
            synced.upto = synced.upto.max(target);
        }
        Ok(())
    }

    fn ensure_wal_healthy(&self) -> Result<()> {
        let wal_guard = self.wal.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(wal) = wal_guard.as_ref() {
            wal.ensure_healthy()?;
        }
        Ok(())
    }

    fn flush_pending_spans_only(
        &self,
        propagate_rotation_err: bool,
        retry_empty_rotation: bool,
    ) -> Result<Option<SpanSegmentMeta>> {
        for _attempt in 0..2 {
            let job = {
                let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                if guard.span_batches.is_empty() {
                    None
                } else {
                    let captured_gdpr_gen =
                        self.gdpr_erasure_generation.load(AtomicOrdering::Acquire);
                    guard.spans_since = None;
                    let batches = std::mem::take(&mut guard.span_batches);
                    let row_count = std::mem::replace(&mut guard.span_count, 0);
                    let fid = OTEL_SEG_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
                    guard.flushing_spans.push(FlushingBatch {
                        flush_id: fid,
                        committed_gen: None,
                        batches: batches.clone(),
                        row_count,
                    });
                    Some((
                        FlushingBatchGuard::new(&self.pending, fid, true),
                        batches,
                        captured_gdpr_gen,
                    ))
                }
            };
            match job {
                Some((guard, batches, captured_gdpr_gen)) => {
                    match self.flush_span_batch_guarded(
                        guard,
                        batches,
                        captured_gdpr_gen,
                        propagate_rotation_err,
                    )? {
                        FlushAppendOutcome::Committed(meta) => return Ok(meta),
                        FlushAppendOutcome::AbortedStaleGdpr => continue,
                    }
                }
                None => {
                    if retry_empty_rotation && self.has_rotation_debt() {
                        if let Err(err) = self.rotate_wal_to_unflushed() {
                            tracing::warn!(
                                error = %err,
                                "Empty-queue OTel WAL rotation retry failed"
                            );
                            if propagate_rotation_err {
                                return Err(err);
                            }
                        }
                    }
                    return Ok(None);
                }
            }
        }
        Ok(None)
    }

    fn flush_pending_metrics_only(
        &self,
        propagate_rotation_err: bool,
        retry_empty_rotation: bool,
    ) -> Result<Option<MetricSegmentMeta>> {
        for _attempt in 0..2 {
            let job = {
                let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                if guard.metric_batches.is_empty() {
                    None
                } else {
                    let captured_gdpr_gen =
                        self.gdpr_erasure_generation.load(AtomicOrdering::Acquire);
                    guard.metrics_since = None;
                    let batches = std::mem::take(&mut guard.metric_batches);
                    let row_count = std::mem::replace(&mut guard.metric_count, 0);
                    let fid = OTEL_SEG_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
                    guard.flushing_metrics.push(FlushingBatch {
                        flush_id: fid,
                        committed_gen: None,
                        batches: batches.clone(),
                        row_count,
                    });
                    Some((
                        FlushingBatchGuard::new(&self.pending, fid, false),
                        batches,
                        captured_gdpr_gen,
                    ))
                }
            };
            match job {
                Some((guard, batches, captured_gdpr_gen)) => {
                    match self.flush_metric_batch_guarded(
                        guard,
                        batches,
                        captured_gdpr_gen,
                        propagate_rotation_err,
                    )? {
                        FlushAppendOutcome::Committed(meta) => return Ok(meta),
                        FlushAppendOutcome::AbortedStaleGdpr => continue,
                    }
                }
                None => {
                    if retry_empty_rotation && self.has_rotation_debt() {
                        if let Err(err) = self.rotate_wal_to_unflushed() {
                            tracing::warn!(
                                error = %err,
                                "Empty-queue OTel WAL rotation retry failed"
                            );
                            if propagate_rotation_err {
                                return Err(err);
                            }
                        }
                    }
                    return Ok(None);
                }
            }
        }
        Ok(None)
    }

    /// Durable alias for [`Self::buffer_spans`] (appends CRC32C-framed WAL + `sync_data()` before
    /// returning `Ok`; D4).
    pub fn ingest_spans(&self, spans: Vec<OtelSpanRecord>) -> Result<usize> {
        self.buffer_spans(spans)
    }

    /// Durable alias for [`Self::buffer_metrics`] (appends CRC32C-framed WAL + `sync_data()` before
    /// returning `Ok`; D4).
    pub fn ingest_metrics(&self, points: Vec<OtelMetricPoint>) -> Result<usize> {
        self.buffer_metrics(points)
    }

    /// Buffer incoming spans in bounded RAM with crash-safe WAL durability (`otel_wal/otel.wal` +
    /// `sync_data()`) before returning `Ok` (P0-8, D4, Astra P0-02, P1-18, P1-26, P1-28, NEW-P1-11).
    ///
    /// Enforces pre-admission RAM (`max_buffered_spans`) and WAL byte (`max_wal_bytes`)
    /// backpressure BEFORE appending to WAL or RAM so a flush failure can NEVER evict previously
    /// acknowledged spans or grow the WAL unboundedly.
    pub fn buffer_spans(&self, mut spans: Vec<OtelSpanRecord>) -> Result<usize> {
        self.ensure_writable()?;
        if spans.is_empty() {
            return Ok(0);
        }
        self.ensure_wal_healthy()?;
        let count = spans.len();
        normalize_spans(&mut spans);
        let max_cap = self.config.max_buffered_spans.max(1);

        // Astra P0-02: reserve buffer capacity atomically BEFORE WAL append. Never evict
        // previously acknowledged rows when the destination fails.
        let mut reservation = {
            let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pg.total_uncommitted_spans().saturating_add(count) <= max_cap {
                pg.reserved_spans = pg.reserved_spans.saturating_add(count);
                Some(BufferReservationGuard::new(&self.pending, count, true))
            } else {
                None
            }
        };
        if reservation.is_none() {
            // Destination may have recovered; attempt to flush pending spans to reclaim room
            // without admitting the new write yet.
            let flush_err = self.flush_pending_spans_only(false, true).err();
            let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let total = pg.total_uncommitted_spans();
            if total == 0 && count > max_cap {
                drop(pg);
                // Single batch exceeds `max_buffered_spans` while buffer is empty: commit directly
                // as a segment (never buffers over cap in RAM and never grows WAL on error).
                self.append_spans_inner(spans, None, &[], &[], false, None)?;
                return Ok(count);
            }
            if total.saturating_add(count) <= max_cap {
                pg.reserved_spans = pg.reserved_spans.saturating_add(count);
                reservation = Some(BufferReservationGuard::new(&self.pending, count, true));
            } else {
                drop(pg);
                match flush_err {
                    Some(err) => bail!(
                        "OtelStore span buffer full (buffered={total}, incoming={count}, max={max_cap}) and flush failed: {err:#}; rejecting write with backpressure to preserve acknowledged spans"
                    ),
                    None => bail!(
                        "OtelStore span buffer full (buffered={total}, incoming={count}, max={max_cap}); rejecting write with backpressure to preserve acknowledged spans"
                    ),
                }
            }
        }
        let mut reservation = reservation.expect("span reservation acquired");

        // Astra P0-09 + P1-26 + P1-28 + NEW-P1-11 + R2-02:
        // Hold `gdpr_commit_gate.read()` across the ENTIRE sequence reservation -> WAL frame
        // encoding -> WAL append -> pending buffer insert critical section so `gdpr_commit_gate.write()`
        // can NEVER slip between sequence reservation and append while private encoded copies are
        // un-scrubbable! On a WAL byte-cap flush retry, drop `wal_guard`, `inflight_seq_guard`,
        // `reservation`, AND `admission_gdpr_gate` BEFORE calling `self.flush()` (zero re-entrant
        // RwLock deadlock), then re-acquire cleanly.
        let mut retried_wal_flush = false;
        let ticket = loop {
            let admission_gdpr_gate = self
                .gdpr_commit_gate
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let (seq, wal_gen, wal_writer_epoch, mut inflight_seq_guard) = {
                let mut wal_guard = self.wal.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(wal) = wal_guard.as_mut() {
                    wal.ensure_healthy()?;
                    let s = wal.take_span_seq();
                    wal.inflight_span_seqs.insert(s);
                    let g = wal.durable_wal_generation;
                    let ep = wal.wal_writer_epoch;
                    (
                        Some(s),
                        g,
                        ep,
                        Some(InflightWalSeqGuard::new(&self.wal, s, true)),
                    )
                } else {
                    (None, 0, 0, None)
                }
            };
            let encoded = match seq {
                Some(seq) => Some(encode_otel_wal_frame_with_crc(&OtelWalRecord::Spans {
                    seq,
                    wal_gen,
                    wal_writer_epoch,
                    spans: spans.clone(),
                })?),
                None => None,
            };

            #[cfg(test)]
            self.maybe_pause_after_wal_seq_reserve();

            let mut wal_guard = self.wal.lock().unwrap_or_else(|e| e.into_inner());
            if let (Some(wal), Some((frame_bytes, frame_crc))) =
                (wal_guard.as_mut(), encoded.as_ref())
            {
                wal.ensure_healthy()?;
                if wal.would_exceed_cap(frame_bytes.len()) {
                    if !retried_wal_flush {
                        retried_wal_flush = true;
                        let pre_wal_cap_gdpr_gen =
                            self.gdpr_erasure_generation.load(AtomicOrdering::Acquire);
                        if let Some(ref mut sg) = inflight_seq_guard {
                            sg.clear_locked(wal);
                        }
                        drop(wal_guard);
                        drop(inflight_seq_guard);
                        drop(reservation);
                        drop(admission_gdpr_gate);
                        let _ = self.flush();
                        // P0-09: Reject stale pre-erasure spans if a GDPR erasure raced while we
                        // released `gdpr_commit_gate` for the WAL-cap flush!
                        if self.gdpr_erasure_generation.load(AtomicOrdering::Acquire)
                            != pre_wal_cap_gdpr_gen
                        {
                            bail!(
                                "OTel GDPR erasure completed during WAL-cap flush retry; rejecting stale span batch for caller retry"
                            );
                        }
                        // Re-acquire RAM reservation after flush/rotation attempt.
                        let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                        let total = pg.total_uncommitted_spans();
                        if total.saturating_add(count) > max_cap {
                            bail!(
                                "OtelStore span buffer full after WAL cap flush (buffered={total}, incoming={count}, max={max_cap}); rejecting write with backpressure"
                            );
                        }
                        pg.reserved_spans = pg.reserved_spans.saturating_add(count);
                        reservation = BufferReservationGuard::new(&self.pending, count, true);
                        continue;
                    }
                    // Reject BEFORE appending any bytes to WAL!
                    bail!(
                        "OTel WAL byte cap exceeded (current={} bytes, incoming={} bytes, max={} bytes); rejecting write with backpressure",
                        wal.current_bytes(),
                        frame_bytes.len(),
                        wal.max_wal_bytes
                    );
                }
                let t = wal.append_frame(frame_bytes)?;
                let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                reservation.consume_locked(&mut guard);
                if guard.span_batches.is_empty() {
                    guard.spans_since = Some(Instant::now());
                }
                guard.span_batches.push(WalFrameBatch {
                    wal_seq: seq,
                    wal_gen,
                    wal_writer_epoch,
                    wal_frame_crc: Some(*frame_crc),
                    rows: spans,
                });
                guard.span_count = guard.span_count.saturating_add(count);
                drop(guard);
                if let Some(ref mut sg) = inflight_seq_guard {
                    sg.clear_locked(wal);
                }
                drop(wal_guard);
                drop(inflight_seq_guard);
                drop(admission_gdpr_gate);
                break Some(t);
            } else {
                let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                reservation.consume_locked(&mut guard);
                if guard.span_batches.is_empty() {
                    guard.spans_since = Some(Instant::now());
                }
                guard.span_batches.push(WalFrameBatch {
                    wal_seq: None,
                    wal_gen: 0,
                    wal_writer_epoch: 0,
                    wal_frame_crc: None,
                    rows: spans,
                });
                guard.span_count = guard.span_count.saturating_add(count);
                drop(guard);
                drop(wal_guard);
                drop(inflight_seq_guard);
                drop(admission_gdpr_gate);
                break None;
            }
        };

        // Astra P1-18: sync the WAL BEFORE moving any batch into `flushing_spans` so a sync
        // error can NEVER strand earlier acknowledged rows in `flushing_spans`.
        if let Some(ticket) = ticket {
            self.wal_group_sync(ticket)?;
        }

        let to_flush: Option<(FlushingBatchGuard<'_>, Vec<WalFrameBatch<OtelSpanRecord>>, u64)> = {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let threshold = self
                .config
                .flush_spans_threshold
                .max(1)
                .min(max_cap);
            let age_exceeded = self.config.flush_interval_secs > 0
                && guard
                    .spans_since
                    .is_some_and(|t| t.elapsed().as_secs() >= self.config.flush_interval_secs);
            if guard.span_count >= threshold || (age_exceeded && guard.span_count > 0) {
                let captured_gdpr_gen = self.gdpr_erasure_generation.load(AtomicOrdering::Acquire);
                guard.spans_since = None;
                let batches = std::mem::take(&mut guard.span_batches);
                let row_count = std::mem::replace(&mut guard.span_count, 0);
                let fid = OTEL_SEG_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
                guard.flushing_spans.push(FlushingBatch {
                    flush_id: fid,
                    committed_gen: None,
                    batches: batches.clone(),
                    row_count,
                });
                Some((
                    FlushingBatchGuard::new(&self.pending, fid, true),
                    batches,
                    captured_gdpr_gen,
                ))
            } else {
                None
            }
        };

        if let Some((flush_guard, batches, captured_gdpr_gen)) = to_flush {
            self.flush_span_batch_guarded(flush_guard, batches, captured_gdpr_gen, false)?;
        }
        Ok(count)
    }

    /// Buffer incoming metric points in bounded RAM with crash-safe WAL durability
    /// (`otel_wal/otel.wal` + `sync_data()`) before returning `Ok` (P0-8, D4, Astra P0-02, P1-18, P1-26, P1-28, NEW-P1-11).
    ///
    /// Enforces pre-admission RAM (`max_buffered_metrics`) and WAL byte (`max_wal_bytes`)
    /// backpressure BEFORE appending to WAL or RAM so a flush failure can NEVER evict previously
    /// acknowledged points or grow the WAL unboundedly.
    pub fn buffer_metrics(&self, mut points: Vec<OtelMetricPoint>) -> Result<usize> {
        self.ensure_writable()?;
        if points.is_empty() {
            return Ok(0);
        }
        self.ensure_wal_healthy()?;
        let count = points.len();
        normalize_metrics(&mut points);
        let max_cap = self.config.max_buffered_metrics.max(1);

        // Astra P0-02: reserve buffer capacity atomically BEFORE WAL append.
        let mut reservation = {
            let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pg.total_uncommitted_metrics().saturating_add(count) <= max_cap {
                pg.reserved_metrics = pg.reserved_metrics.saturating_add(count);
                Some(BufferReservationGuard::new(&self.pending, count, false))
            } else {
                None
            }
        };
        if reservation.is_none() {
            let flush_err = self.flush_pending_metrics_only(false, true).err();
            let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let total = pg.total_uncommitted_metrics();
            if total == 0 && count > max_cap {
                drop(pg);
                self.append_metrics_inner(points, None, &[], &[], false, None)?;
                return Ok(count);
            }
            if total.saturating_add(count) <= max_cap {
                pg.reserved_metrics = pg.reserved_metrics.saturating_add(count);
                reservation = Some(BufferReservationGuard::new(&self.pending, count, false));
            } else {
                drop(pg);
                match flush_err {
                    Some(err) => bail!(
                        "OtelStore metric buffer full (buffered={total}, incoming={count}, max={max_cap}) and flush failed: {err:#}; rejecting write with backpressure to preserve acknowledged metrics"
                    ),
                    None => bail!(
                        "OtelStore metric buffer full (buffered={total}, incoming={count}, max={max_cap}); rejecting write with backpressure to preserve acknowledged metrics"
                    ),
                }
            }
        }
        let mut reservation = reservation.expect("metric reservation acquired");

        // Astra P0-09 + P1-26 + P1-28 + NEW-P1-11 + R2-02: hold `gdpr_commit_gate.read()` across
        // sequence reservation -> frame encoding -> WAL append -> pending insert, dropping it
        // cleanly before any WAL-cap `self.flush()` retry.
        let mut retried_wal_flush = false;
        let ticket = loop {
            let admission_gdpr_gate = self
                .gdpr_commit_gate
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let (seq, wal_gen, wal_writer_epoch, mut inflight_seq_guard) = {
                let mut wal_guard = self.wal.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(wal) = wal_guard.as_mut() {
                    wal.ensure_healthy()?;
                    let s = wal.take_metric_seq();
                    wal.inflight_metric_seqs.insert(s);
                    let g = wal.durable_wal_generation;
                    let ep = wal.wal_writer_epoch;
                    (
                        Some(s),
                        g,
                        ep,
                        Some(InflightWalSeqGuard::new(&self.wal, s, false)),
                    )
                } else {
                    (None, 0, 0, None)
                }
            };
            let encoded = match seq {
                Some(seq) => Some(encode_otel_wal_frame_with_crc(&OtelWalRecord::Metrics {
                    seq,
                    wal_gen,
                    wal_writer_epoch,
                    points: points.clone(),
                })?),
                None => None,
            };

            #[cfg(test)]
            self.maybe_pause_after_wal_seq_reserve();

            let mut wal_guard = self.wal.lock().unwrap_or_else(|e| e.into_inner());
            if let (Some(wal), Some((frame_bytes, frame_crc))) =
                (wal_guard.as_mut(), encoded.as_ref())
            {
                wal.ensure_healthy()?;
                if wal.would_exceed_cap(frame_bytes.len()) {
                    if !retried_wal_flush {
                        retried_wal_flush = true;
                        let pre_wal_cap_gdpr_gen =
                            self.gdpr_erasure_generation.load(AtomicOrdering::Acquire);
                        if let Some(ref mut sg) = inflight_seq_guard {
                            sg.clear_locked(wal);
                        }
                        drop(wal_guard);
                        drop(inflight_seq_guard);
                        drop(reservation);
                        drop(admission_gdpr_gate);
                        let _ = self.flush();
                        // P0-09: Reject stale pre-erasure metrics if a GDPR erasure raced while we
                        // released `gdpr_commit_gate` for the WAL-cap flush!
                        if self.gdpr_erasure_generation.load(AtomicOrdering::Acquire)
                            != pre_wal_cap_gdpr_gen
                        {
                            bail!(
                                "OTel GDPR erasure completed during WAL-cap flush retry; rejecting stale metric batch for caller retry"
                            );
                        }
                        let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                        let total = pg.total_uncommitted_metrics();
                        if total.saturating_add(count) > max_cap {
                            bail!(
                                "OtelStore metric buffer full after WAL cap flush (buffered={total}, incoming={count}, max={max_cap}); rejecting write with backpressure"
                            );
                        }
                        pg.reserved_metrics = pg.reserved_metrics.saturating_add(count);
                        reservation = BufferReservationGuard::new(&self.pending, count, false);
                        continue;
                    }
                    bail!(
                        "OTel WAL byte cap exceeded (current={} bytes, incoming={} bytes, max={} bytes); rejecting write with backpressure",
                        wal.current_bytes(),
                        frame_bytes.len(),
                        wal.max_wal_bytes
                    );
                }
                let t = wal.append_frame(frame_bytes)?;
                let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                reservation.consume_locked(&mut guard);
                if guard.metric_batches.is_empty() {
                    guard.metrics_since = Some(Instant::now());
                }
                guard.metric_batches.push(WalFrameBatch {
                    wal_seq: seq,
                    wal_gen,
                    wal_writer_epoch,
                    wal_frame_crc: Some(*frame_crc),
                    rows: points,
                });
                guard.metric_count = guard.metric_count.saturating_add(count);
                drop(guard);
                if let Some(ref mut sg) = inflight_seq_guard {
                    sg.clear_locked(wal);
                }
                drop(wal_guard);
                drop(inflight_seq_guard);
                drop(admission_gdpr_gate);
                break Some(t);
            } else {
                let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                reservation.consume_locked(&mut guard);
                if guard.metric_batches.is_empty() {
                    guard.metrics_since = Some(Instant::now());
                }
                guard.metric_batches.push(WalFrameBatch {
                    wal_seq: None,
                    wal_gen: 0,
                    wal_writer_epoch: 0,
                    wal_frame_crc: None,
                    rows: points,
                });
                guard.metric_count = guard.metric_count.saturating_add(count);
                drop(guard);
                drop(wal_guard);
                drop(inflight_seq_guard);
                drop(admission_gdpr_gate);
                break None;
            }
        };

        // Astra P1-18: sync the WAL BEFORE moving any batch into `flushing_metrics`.
        if let Some(ticket) = ticket {
            self.wal_group_sync(ticket)?;
        }

        let to_flush: Option<(FlushingBatchGuard<'_>, Vec<WalFrameBatch<OtelMetricPoint>>, u64)> = {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let threshold = self
                .config
                .flush_metrics_threshold
                .max(1)
                .min(max_cap);
            let age_exceeded = self.config.flush_interval_secs > 0
                && guard
                    .metrics_since
                    .is_some_and(|t| t.elapsed().as_secs() >= self.config.flush_interval_secs);
            if guard.metric_count >= threshold || (age_exceeded && guard.metric_count > 0) {
                let captured_gdpr_gen = self.gdpr_erasure_generation.load(AtomicOrdering::Acquire);
                guard.metrics_since = None;
                let batches = std::mem::take(&mut guard.metric_batches);
                let row_count = std::mem::replace(&mut guard.metric_count, 0);
                let fid = OTEL_SEG_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
                guard.flushing_metrics.push(FlushingBatch {
                    flush_id: fid,
                    committed_gen: None,
                    batches: batches.clone(),
                    row_count,
                });
                Some((
                    FlushingBatchGuard::new(&self.pending, fid, false),
                    batches,
                    captured_gdpr_gen,
                ))
            } else {
                None
            }
        };

        if let Some((flush_guard, batches, captured_gdpr_gen)) = to_flush {
            self.flush_metric_batch_guarded(flush_guard, batches, captured_gdpr_gen, false)?;
        }
        Ok(count)
    }

    /// Flush all buffered in-memory spans and metrics to disk as batched segments.
    /// Carbon-28 P0-2 + Astra P1-18 + NEW-P1-11: drain & flush spans and metrics independently,
    /// each owned by an RAII [`FlushingBatchGuard`], and retry pending WAL rotation debt even when
    /// both queues are empty so byte admission can never stay permanently wedged.
    pub fn flush(&self) -> Result<OtelFlushReport> {
        self.ensure_writable()?;
        let mut report = OtelFlushReport::default();
        let mut first_err: Option<anyhow::Error> = None;

        match self.flush_pending_spans_only(true, false) {
            Ok(meta) => {
                report.spans_flushed = meta.as_ref().map(|m| m.row_count as usize).unwrap_or(0);
                report.span_segment_written = meta.is_some();
            }
            Err(err) => {
                first_err = Some(err);
            }
        }

        match self.flush_pending_metrics_only(true, false) {
            Ok(meta) => {
                report.metrics_flushed = meta.as_ref().map(|m| m.row_count as usize).unwrap_or(0);
                report.metric_segment_written = meta.is_some();
            }
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }

        // Astra NEW-P1-11: if both queues were empty (so neither flush attempted rotation) but
        // rotation debt remains from an earlier failed rotation, retry rotation now!
        if first_err.is_none()
            && !report.span_segment_written
            && !report.metric_segment_written
            && self.has_rotation_debt()
        {
            if let Err(err) = self.rotate_wal_to_unflushed() {
                first_err = Some(err);
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(report)
    }

    fn flush_span_batch_guarded(
        &self,
        mut flush_guard: FlushingBatchGuard<'_>,
        batches: Vec<WalFrameBatch<OtelSpanRecord>>,
        captured_gdpr_gen: u64,
        propagate_rotation_err: bool,
    ) -> Result<FlushAppendOutcome<SpanSegmentMeta>> {
        let flush_id = flush_guard.flush_id();
        #[cfg(test)]
        self.maybe_pause_flush_worker(true);
        let meta = match self.append_span_batches_inner(
            batches,
            Some(flush_id),
            Some(captured_gdpr_gen),
        )? {
            FlushAppendOutcome::AbortedStaleGdpr => {
                // Drop `flush_guard` WITHOUT disarming so the ALREADY-SCRUBBED rows in
                // `flushing_spans` are atomically restored to `pending` (or dropped if all erased).
                drop(flush_guard);
                return Ok(FlushAppendOutcome::AbortedStaleGdpr);
            }
            FlushAppendOutcome::Committed(meta) => meta,
        };
        {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            guard.flushing_spans.retain(|b| b.flush_id != flush_id);
            flush_guard.disarm();
        }
        self.rotation_debt_epoch.fetch_add(1, AtomicOrdering::AcqRel);
        self.rotation_pending.store(true, AtomicOrdering::Release);
        if let Err(err) = self.rotate_wal_to_unflushed() {
            tracing::warn!(
                error = %err,
                "Failed to rotate OTel WAL after span segment commit"
            );
            if propagate_rotation_err {
                return Err(err);
            }
        }
        Ok(FlushAppendOutcome::Committed(meta))
    }

    fn flush_metric_batch_guarded(
        &self,
        mut flush_guard: FlushingBatchGuard<'_>,
        batches: Vec<WalFrameBatch<OtelMetricPoint>>,
        captured_gdpr_gen: u64,
        propagate_rotation_err: bool,
    ) -> Result<FlushAppendOutcome<MetricSegmentMeta>> {
        let flush_id = flush_guard.flush_id();
        #[cfg(test)]
        self.maybe_pause_flush_worker(false);
        let meta = match self.append_metric_batches_inner(
            batches,
            Some(flush_id),
            Some(captured_gdpr_gen),
        )? {
            FlushAppendOutcome::AbortedStaleGdpr => {
                drop(flush_guard);
                return Ok(FlushAppendOutcome::AbortedStaleGdpr);
            }
            FlushAppendOutcome::Committed(meta) => meta,
        };
        {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            guard.flushing_metrics.retain(|b| b.flush_id != flush_id);
            flush_guard.disarm();
        }
        self.rotation_debt_epoch.fetch_add(1, AtomicOrdering::AcqRel);
        self.rotation_pending.store(true, AtomicOrdering::Release);
        if let Err(err) = self.rotate_wal_to_unflushed() {
            tracing::warn!(
                error = %err,
                "Failed to rotate OTel WAL after metric segment commit"
            );
            if propagate_rotation_err {
                return Err(err);
            }
        }
        Ok(FlushAppendOutcome::Committed(meta))
    }

    /// Compact small span segments across up to [`DEFAULT_OTEL_COMPACT_MAX_GROUPS_PER_TICK`]
    /// tenant groups when at least `min_segments.max(2)` segments exist.
    pub fn compact_spans(&self, min_segments: usize) -> Result<OtelCompactionReport> {
        self.ensure_writable()?;
        let min_segs = min_segments.max(2);
        self.refresh_if_changed()?;

        let manifest_path = self.spans_dir.join("manifest.json");
        let initial_manifest: SpanManifest = read_manifest_or_default(&manifest_path)?;
        if initial_manifest.segments.len() < min_segs {
            return Ok(OtelCompactionReport::default());
        }

        let target_rows = self.config.compact_target_span_rows.max(OTEL_SPAN_CHUNK_ROWS) as u64;
        // Round 3 #9 & Carbon-28 P1-1: only consider under-sized segments (`row_count < target_rows`)
        // so full segments never double exponentially into OOM / >16 MiB headers, and compact up
        // to `K = 8` tenant groups per tick so multi-tenant deployments never starve.
        // Mythos f013: never re-select a segment whose payload already failed to read.
        let initial_quarantined = self
            .compaction_quarantine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let groups = compaction_tenant_groups(
            initial_manifest
                .segments
                .iter()
                .filter(|s| {
                    s.row_count < target_rows && !initial_quarantined.contains(&s.segment_id)
                })
                .map(|s| s.tenants.as_slice()),
            DEFAULT_OTEL_COMPACT_MAX_GROUPS_PER_TICK,
        );
        if groups.is_empty() {
            return Ok(OtelCompactionReport::default());
        }

        let mut total_report = OtelCompactionReport::default();
        for (group_idx, group_key) in groups.into_iter().enumerate() {
            let manifest: SpanManifest = if group_idx == 0 {
                initial_manifest.clone()
            } else {
                read_manifest_or_default(&manifest_path)?
            };
            let quarantined = self
                .compaction_quarantine
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();

            let mut candidates: Vec<SpanSegmentMeta> = Vec::new();
            let mut acc_rows = 0u64;
            for seg in &manifest.segments {
                if seg.row_count >= target_rows || quarantined.contains(&seg.segment_id) {
                    continue;
                }
                if tenant_group_key(&seg.tenants) != group_key {
                    continue;
                }
                if !candidates.is_empty()
                    && candidates.len() >= 2
                    && acc_rows.saturating_add(seg.row_count) > target_rows
                {
                    break;
                }
                candidates.push(seg.clone());
                acc_rows = acc_rows.saturating_add(seg.row_count);
                if candidates.len() >= min_segs && acc_rows >= target_rows {
                    break;
                }
            }
            if candidates.len() < 2 {
                continue;
            }

            let _gdpr_gate = self.gdpr_commit_gate.read().unwrap_or_else(|e| e.into_inner());
            let compact_gdpr_gen = self.gdpr_erasure_generation.load(AtomicOrdering::Acquire);
            let mut merged_spans = Vec::with_capacity(acc_rows.min(target_rows) as usize);
            // Mythos f013: an unreadable candidate (corrupt / over-cap chunk, bad header, unsafe
            // name) is quarantined and left in place — it is neither merged nor unlinked — and
            // compaction proceeds with the readable candidates instead of aborting every cycle.
            let mut readable = Vec::with_capacity(candidates.len());
            for meta in candidates {
                let seg_path = self.spans_dir.join(&meta.file_name);
                match read_span_segment_rows_for_compaction(&seg_path, &meta) {
                    Ok(rows) => {
                        merged_spans.extend(rows);
                        readable.push(meta);
                    }
                    Err(err) => {
                        tracing::warn!(
                            segment_id = %meta.segment_id,
                            path = %seg_path.display(),
                            error = %format!("{err:#}"),
                            "Quarantining unreadable OTel span segment from compaction (left in place for TTL/FIFO eviction)"
                        );
                        self.compaction_quarantine
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(meta.segment_id.clone());
                    }
                }
            }
            let candidates = readable;
            if candidates.len() < 2 {
                continue;
            }
            let acc_rows: u64 = candidates.iter().map(|c| c.row_count).sum();
            if acc_rows > 0 && merged_spans.is_empty() {
                bail!(
                    "span compaction read 0 rows from {} non-empty candidates; aborting",
                    candidates.len()
                );
            }

            let source_ids: HashSet<String> =
                candidates.iter().map(|c| c.segment_id.clone()).collect();
            let new_meta_opt = if merged_spans.is_empty() {
                None
            } else {
                Some(self.write_span_segment_file(merged_spans)?)
            };

            let mut files_to_unlink = Vec::new();
            let mut compacted_rows = 0u64;
            let mut committed = false;
            {
                let _inproc = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
                let _flock = ManifestFileLock::acquire(&self.spans_dir)?;
                let mut latest: SpanManifest = read_manifest_or_default(&manifest_path)?;
                let present_count = latest
                    .segments
                    .iter()
                    .filter(|s| source_ids.contains(&s.segment_id))
                    .count();
                if present_count == source_ids.len()
                    && self.gdpr_erasure_generation.load(AtomicOrdering::Acquire)
                        == compact_gdpr_gen
                {
                    let mut kept = Vec::with_capacity(latest.segments.len() - source_ids.len() + 1);
                    for seg in latest.segments.drain(..) {
                        if source_ids.contains(&seg.segment_id) {
                            files_to_unlink.push(self.spans_dir.join(&seg.file_name));
                        } else {
                            kept.push(seg);
                        }
                    }
                    if let Some(ref nm) = new_meta_opt {
                        compacted_rows = nm.row_count;
                        kept.push(nm.clone());
                    }
                    latest.segments = kept;
                    latest.generation = latest.generation.saturating_add(1);
                    let bytes = serde_json::to_vec(&latest)?;
                    atomic_write_bytes(&manifest_path, &bytes)?;
                    committed = true;
                }
            }

            if !committed {
                if let Some(ref nm) = new_meta_opt {
                    let _ = fs::remove_file(self.spans_dir.join(&nm.file_name));
                }
                continue;
            }

            for p in files_to_unlink {
                let _ = fs::remove_file(&p);
                self.span_header_lru.remove(&p);
            }
            total_report.span_segments_in += candidates.len();
            total_report.span_segments_out += usize::from(new_meta_opt.is_some());
            total_report.span_rows_compacted = total_report
                .span_rows_compacted
                .saturating_add(compacted_rows);
        }

        if total_report.span_segments_in > 0 {
            self.refresh_if_changed()?;
        }
        Ok(total_report)
    }

    /// Compact small metric segments across up to [`DEFAULT_OTEL_COMPACT_MAX_GROUPS_PER_TICK`]
    /// tenant groups when at least `min_segments.max(2)` segments exist.
    pub fn compact_metrics(&self, min_segments: usize) -> Result<OtelCompactionReport> {
        self.ensure_writable()?;
        let min_segs = min_segments.max(2);
        self.refresh_if_changed()?;

        let manifest_path = self.metrics_dir.join("manifest.json");
        let initial_manifest: MetricManifest = read_manifest_or_default(&manifest_path)?;
        if initial_manifest.segments.len() < min_segs {
            return Ok(OtelCompactionReport::default());
        }

        let target_rows = self
            .config
            .compact_target_metric_rows
            .max(OTEL_METRIC_CHUNK_ROWS) as u64;
        // Round 3 #9 & Carbon-28 P1-1: only consider under-sized segments (`row_count < target_rows`)
        // so full segments never double exponentially into OOM / >16 MiB headers, and compact up
        // to `K = 8` tenant groups per tick so multi-tenant deployments never starve.
        // Mythos f013: never re-select a segment whose payload already failed to read.
        let initial_quarantined = self
            .compaction_quarantine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let groups = compaction_tenant_groups(
            initial_manifest
                .segments
                .iter()
                .filter(|s| {
                    s.row_count < target_rows && !initial_quarantined.contains(&s.segment_id)
                })
                .map(|s| s.tenants.as_slice()),
            DEFAULT_OTEL_COMPACT_MAX_GROUPS_PER_TICK,
        );
        if groups.is_empty() {
            return Ok(OtelCompactionReport::default());
        }

        let mut total_report = OtelCompactionReport::default();
        for (group_idx, group_key) in groups.into_iter().enumerate() {
            let manifest: MetricManifest = if group_idx == 0 {
                initial_manifest.clone()
            } else {
                read_manifest_or_default(&manifest_path)?
            };
            let quarantined = self
                .compaction_quarantine
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();

            let mut candidates: Vec<MetricSegmentMeta> = Vec::new();
            let mut acc_rows = 0u64;
            for seg in &manifest.segments {
                if seg.row_count >= target_rows || quarantined.contains(&seg.segment_id) {
                    continue;
                }
                if tenant_group_key(&seg.tenants) != group_key {
                    continue;
                }
                if !candidates.is_empty()
                    && candidates.len() >= 2
                    && acc_rows.saturating_add(seg.row_count) > target_rows
                {
                    break;
                }
                candidates.push(seg.clone());
                acc_rows = acc_rows.saturating_add(seg.row_count);
                if candidates.len() >= min_segs && acc_rows >= target_rows {
                    break;
                }
            }
            if candidates.len() < 2 {
                continue;
            }

            let _gdpr_gate = self.gdpr_commit_gate.read().unwrap_or_else(|e| e.into_inner());
            let compact_gdpr_gen = self.gdpr_erasure_generation.load(AtomicOrdering::Acquire);
            let mut merged_points = Vec::with_capacity(acc_rows.min(target_rows) as usize);
            // Mythos f013: quarantine unreadable candidates instead of aborting every cycle.
            let mut readable = Vec::with_capacity(candidates.len());
            for meta in candidates {
                let seg_path = self.metrics_dir.join(&meta.file_name);
                match read_metric_segment_rows_for_compaction(&seg_path, &meta) {
                    Ok(rows) => {
                        merged_points.extend(rows);
                        readable.push(meta);
                    }
                    Err(err) => {
                        tracing::warn!(
                            segment_id = %meta.segment_id,
                            path = %seg_path.display(),
                            error = %format!("{err:#}"),
                            "Quarantining unreadable OTel metric segment from compaction (left in place for TTL/FIFO eviction)"
                        );
                        self.compaction_quarantine
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(meta.segment_id.clone());
                    }
                }
            }
            let candidates = readable;
            if candidates.len() < 2 {
                continue;
            }
            let acc_rows: u64 = candidates.iter().map(|c| c.row_count).sum();
            if acc_rows > 0 && merged_points.is_empty() {
                bail!(
                    "metric compaction read 0 rows from {} non-empty candidates; aborting",
                    candidates.len()
                );
            }

            let source_ids: HashSet<String> =
                candidates.iter().map(|c| c.segment_id.clone()).collect();
            let new_meta_opt = if merged_points.is_empty() {
                None
            } else {
                Some(self.write_metric_segment_file(merged_points)?)
            };

            let mut files_to_unlink = Vec::new();
            let mut compacted_rows = 0u64;
            let mut committed = false;
            {
                let _inproc = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
                let _flock = ManifestFileLock::acquire(&self.metrics_dir)?;
                let mut latest: MetricManifest = read_manifest_or_default(&manifest_path)?;
                let present_count = latest
                    .segments
                    .iter()
                    .filter(|s| source_ids.contains(&s.segment_id))
                    .count();
                if present_count == source_ids.len()
                    && self.gdpr_erasure_generation.load(AtomicOrdering::Acquire)
                        == compact_gdpr_gen
                {
                    let mut kept = Vec::with_capacity(latest.segments.len() - source_ids.len() + 1);
                    for seg in latest.segments.drain(..) {
                        if source_ids.contains(&seg.segment_id) {
                            files_to_unlink.push(self.metrics_dir.join(&seg.file_name));
                        } else {
                            kept.push(seg);
                        }
                    }
                    if let Some(ref nm) = new_meta_opt {
                        compacted_rows = nm.row_count;
                        kept.push(nm.clone());
                    }
                    latest.segments = kept;
                    latest.generation = latest.generation.saturating_add(1);
                    let bytes = serde_json::to_vec(&latest)?;
                    atomic_write_bytes(&manifest_path, &bytes)?;
                    committed = true;
                }
            }

            if !committed {
                if let Some(ref nm) = new_meta_opt {
                    let _ = fs::remove_file(self.metrics_dir.join(&nm.file_name));
                }
                continue;
            }

            for p in files_to_unlink {
                let _ = fs::remove_file(&p);
                self.metric_header_lru.remove(&p);
            }
            total_report.metric_segments_in += candidates.len();
            total_report.metric_segments_out += usize::from(new_meta_opt.is_some());
            total_report.metric_rows_compacted = total_report
                .metric_rows_compacted
                .saturating_add(compacted_rows);
        }

        if total_report.metric_segments_in > 0 {
            self.refresh_if_changed()?;
        }
        Ok(total_report)
    }

    /// Run span and metric compaction whenever segment counts meet `config.compact_threshold`.
    pub fn compact_if_needed(&self) -> Result<OtelCompactionReport> {
        self.ensure_writable()?;
        let threshold = self.config.compact_threshold.max(2);
        // Mythos f013: a span-side failure must not starve metric compaction (and vice versa).
        let s = self.compact_spans(threshold);
        let m = self.compact_metrics(threshold);
        let (s, m) = match (s, m) {
            (Ok(s), Ok(m)) => (s, m),
            (Err(e), _) | (_, Err(e)) => return Err(e),
        };
        Ok(OtelCompactionReport {
            span_segments_in: s.span_segments_in,
            span_segments_out: s.span_segments_out,
            span_rows_compacted: s.span_rows_compacted,
            metric_segments_in: m.metric_segments_in,
            metric_segments_out: m.metric_segments_out,
            metric_rows_compacted: m.metric_rows_compacted,
        })
    }

    /// Evict `.ospan` and `.ometric` segments whose `max_time` is strictly older than
    /// `now_ms - retention_days * 86_400_000` (P0-8 `--retention-days` TTL).
    pub fn evict_expired(&self, retention_days: u32, now_ms: i64) -> Result<OtelEvictionReport> {
        self.ensure_writable()?;
        if retention_days == 0 {
            return Ok(OtelEvictionReport::default());
        }
        let cutoff_ms = now_ms.saturating_sub((retention_days as i64).saturating_mul(86_400_000));
        let cutoff_ns = cutoff_ms.saturating_mul(1_000_000);
        let mut report = OtelEvictionReport::default();
        let mut unlink_paths = Vec::new();

        {
            let _gdpr_gate = self.gdpr_commit_gate.read().unwrap_or_else(|e| e.into_inner());
            let _inproc = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _span_lock = ManifestFileLock::acquire(&self.spans_dir)?;
            let span_manifest_path = self.spans_dir.join("manifest.json");
            let mut span_manifest: SpanManifest = read_manifest_or_default(&span_manifest_path)?;
            let mut kept_spans = Vec::with_capacity(span_manifest.segments.len());
            for seg in span_manifest.segments.drain(..) {
                if seg.max_time_ns < cutoff_ns {
                    report.span_segments_evicted += 1;
                    report.bytes_freed = report.bytes_freed.saturating_add(seg.file_bytes);
                    if validate_safe_filename(&seg.file_name).is_ok() {
                        unlink_paths.push(self.spans_dir.join(&seg.file_name));
                    }
                } else {
                    kept_spans.push(seg);
                }
            }
            if report.span_segments_evicted > 0 {
                span_manifest.segments = kept_spans;
                span_manifest.generation = span_manifest.generation.saturating_add(1);
                atomic_write_bytes(&span_manifest_path, &serde_json::to_vec(&span_manifest)?)?;
            }

            let _metric_lock = ManifestFileLock::acquire(&self.metrics_dir)?;
            let metric_manifest_path = self.metrics_dir.join("manifest.json");
            let mut metric_manifest: MetricManifest =
                read_manifest_or_default(&metric_manifest_path)?;
            let mut kept_metrics = Vec::with_capacity(metric_manifest.segments.len());
            for seg in metric_manifest.segments.drain(..) {
                if seg.max_time_ms < cutoff_ms {
                    report.metric_segments_evicted += 1;
                    report.bytes_freed = report.bytes_freed.saturating_add(seg.file_bytes);
                    if validate_safe_filename(&seg.file_name).is_ok() {
                        unlink_paths.push(self.metrics_dir.join(&seg.file_name));
                    }
                } else {
                    kept_metrics.push(seg);
                }
            }
            if report.metric_segments_evicted > 0 {
                metric_manifest.segments = kept_metrics;
                metric_manifest.generation = metric_manifest.generation.saturating_add(1);
                atomic_write_bytes(
                    &metric_manifest_path,
                    &serde_json::to_vec(&metric_manifest)?,
                )?;
            }
        }

        for p in unlink_paths {
            let _ = fs::remove_file(&p);
            self.span_header_lru.remove(&p);
            self.metric_header_lru.remove(&p);
        }
        if report.span_segments_evicted > 0 || report.metric_segments_evicted > 0 {
            self.refresh_if_changed()?;
        }
        Ok(report)
    }

    /// Oldest-segment eviction across both spans and metrics until total on-disk OTel bytes are
    /// `<= max_otel_bytes` (P0-8 dedicated `max_otel_bytes` cap), taken first from the tenant
    /// using the most bytes (round 3 #9).
    pub fn evict_fifo_to_cap(&self, max_otel_bytes: u64) -> Result<OtelEvictionReport> {
        self.ensure_writable()?;
        if max_otel_bytes == 0 {
            return Ok(OtelEvictionReport::default());
        }
        let mut report = OtelEvictionReport::default();
        let mut unlink_paths = Vec::new();

        {
            let _gdpr_gate = self.gdpr_commit_gate.read().unwrap_or_else(|e| e.into_inner());
            let _inproc = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _span_lock = ManifestFileLock::acquire(&self.spans_dir)?;
            let _metric_lock = ManifestFileLock::acquire(&self.metrics_dir)?;

            let span_manifest_path = self.spans_dir.join("manifest.json");
            let metric_manifest_path = self.metrics_dir.join("manifest.json");
            let mut span_manifest: SpanManifest = read_manifest_or_default(&span_manifest_path)?;
            let mut metric_manifest: MetricManifest =
                read_manifest_or_default(&metric_manifest_path)?;

            let mut total_bytes: u64 = span_manifest
                .segments
                .iter()
                .map(|s| s.file_bytes)
                .sum::<u64>()
                .saturating_add(
                    metric_manifest
                        .segments
                        .iter()
                        .map(|m| m.file_bytes)
                        .sum::<u64>(),
                );

            if total_bytes <= max_otel_bytes {
                return Ok(report);
            }

            #[derive(Clone)]
            enum SegRef {
                Span(String),
                Metric(String),
            }
            let mut ranked: Vec<(i64, i64, u64, SegRef, Vec<String>)> = Vec::with_capacity(
                span_manifest.segments.len() + metric_manifest.segments.len(),
            );
            for s in &span_manifest.segments {
                ranked.push((
                    s.max_time_ns / 1_000_000,
                    s.created_at_ms,
                    s.file_bytes,
                    SegRef::Span(s.segment_id.clone()),
                    s.tenants.clone(),
                ));
            }
            for m in &metric_manifest.segments {
                ranked.push((
                    m.max_time_ms,
                    m.created_at_ms,
                    m.file_bytes,
                    SegRef::Metric(m.segment_id.clone()),
                    m.tenants.clone(),
                ));
            }
            ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

            // Round 3 #9: the cap is shared fairly. Each segment's bytes are split across the
            // tenants it holds; eviction takes the oldest segment of the tenant using the most
            // bytes, so one tenant's flood evicts its own history before anyone else's.
            let tenant_keys = |t: &[String]| -> Vec<String> {
                if t.is_empty() { vec![String::new()] } else { t.to_vec() }
            };
            let mut usage: HashMap<String, u64> = HashMap::new();
            for (_, _, bytes, _, tenants) in &ranked {
                let keys = tenant_keys(tenants);
                let share = bytes / keys.len() as u64;
                for k in keys {
                    *usage.entry(k).or_default() += share;
                }
            }
            let mut taken = vec![false; ranked.len()];
            let mut order: Vec<usize> = Vec::new();
            while total_bytes > max_otel_bytes {
                let mut by_usage: Vec<(&String, &u64)> = usage.iter().collect();
                by_usage.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
                let pick = by_usage.iter().find_map(|(tenant, _)| {
                    ranked.iter().enumerate().position(|(i, r)| {
                        !taken[i] && tenant_keys(&r.4).iter().any(|k| k == *tenant)
                    })
                });
                let Some(i) = pick else { break };
                taken[i] = true;
                order.push(i);
                let keys = tenant_keys(&ranked[i].4);
                let share = ranked[i].2 / keys.len() as u64;
                for k in keys {
                    if let Some(u) = usage.get_mut(&k) {
                        *u = u.saturating_sub(share);
                    }
                }
                total_bytes = total_bytes.saturating_sub(ranked[i].2);
            }

            let mut evict_spans = HashSet::new();
            let mut evict_metrics = HashSet::new();
            for i in order {
                let (_, _, bytes, seg_ref, _) = ranked[i].clone();
                report.bytes_freed = report.bytes_freed.saturating_add(bytes);
                match seg_ref {
                    SegRef::Span(id) => {
                        evict_spans.insert(id);
                    }
                    SegRef::Metric(id) => {
                        evict_metrics.insert(id);
                    }
                }
            }

            if !evict_spans.is_empty() {
                let mut kept = Vec::with_capacity(span_manifest.segments.len());
                for seg in span_manifest.segments.drain(..) {
                    if evict_spans.contains(&seg.segment_id) {
                        report.span_segments_evicted += 1;
                        if validate_safe_filename(&seg.file_name).is_ok() {
                            unlink_paths.push(self.spans_dir.join(&seg.file_name));
                        }
                    } else {
                        kept.push(seg);
                    }
                }
                span_manifest.segments = kept;
                span_manifest.generation = span_manifest.generation.saturating_add(1);
                atomic_write_bytes(&span_manifest_path, &serde_json::to_vec(&span_manifest)?)?;
            }

            if !evict_metrics.is_empty() {
                let mut kept = Vec::with_capacity(metric_manifest.segments.len());
                for seg in metric_manifest.segments.drain(..) {
                    if evict_metrics.contains(&seg.segment_id) {
                        report.metric_segments_evicted += 1;
                        if validate_safe_filename(&seg.file_name).is_ok() {
                            unlink_paths.push(self.metrics_dir.join(&seg.file_name));
                        }
                    } else {
                        kept.push(seg);
                    }
                }
                metric_manifest.segments = kept;
                metric_manifest.generation = metric_manifest.generation.saturating_add(1);
                atomic_write_bytes(
                    &metric_manifest_path,
                    &serde_json::to_vec(&metric_manifest)?,
                )?;
            }
        }

        for p in unlink_paths {
            let _ = fs::remove_file(&p);
            self.span_header_lru.remove(&p);
            self.metric_header_lru.remove(&p);
        }
        if report.span_segments_evicted > 0 || report.metric_segments_evicted > 0 {
            self.refresh_if_changed()?;
        }
        Ok(report)
    }

    /// Update live OTel retention TTL in days (`0` = disabled) without restarting `nano-spool`.
    pub fn set_retention_days(&self, retention_days: u32) {
        self.retention_days_live
            .store(retention_days, AtomicOrdering::Release);
    }

    /// Return the currently active live OTel retention TTL in days (`0` = disabled).
    pub fn retention_days(&self) -> u32 {
        self.retention_days_live.load(AtomicOrdering::Acquire)
    }

    /// Run a full background maintenance cycle: flush buffered records, compact small segments,
    /// enforce `--retention-days` TTL eviction, enforce `max_otel_bytes` FIFO cap, and replicate
    /// active segments + per-node manifest to `ObjectStore` when configured (`NEW-P0-8`).
    pub fn flush_and_maintain(&self) -> Result<OtelMaintenanceReport> {
        self.ensure_writable()?;
        // Mythos f013: every phase is fault-isolated. A failed flush or compaction (e.g. an
        // unreadable sender-crafted segment) must never block TTL retention or the FIFO byte cap,
        // otherwise one bad segment halts store maintenance permanently and the disk fills.
        let flush = self.flush();
        let compaction = self.compact_if_needed().unwrap_or_else(|err| {
            tracing::warn!(error = %format!("{err:#}"), "OTel compaction failed; continuing with retention");
            OtelCompactionReport::default()
        });
        let now_ms = Utc::now().timestamp_millis();
        let ttl_eviction = self.evict_expired(self.retention_days(), now_ms);
        let fifo_eviction = self.evict_fifo_to_cap(self.config.max_otel_bytes);
        let flush = flush?;
        let ttl_eviction = ttl_eviction?;
        let fifo_eviction = fifo_eviction?;
        self.replicate_to_object_store_if_configured()?;
        Ok(OtelMaintenanceReport {
            flush,
            compaction,
            ttl_eviction,
            fifo_eviction,
        })
    }

    // ========================================================================
    // Physical Tenant-Scoped GDPR Right-to-Erasure (Astra P0-09 Part B)
    // ========================================================================

    fn gdpr_key_dir(&self) -> PathBuf {
        let key_name = crate::storage::live_store::GDPR_RECEIPT_KEY_FILE_NAME;
        if let Some(parent) = self.root_dir.parent() {
            if parent.join(key_name).is_file() {
                return parent.to_path_buf();
            }
        }
        if self.root_dir.join(key_name).is_file() {
            return self.root_dir.clone();
        }
        if self
            .root_dir
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n == "otel")
        {
            if let Some(parent) = self.root_dir.parent() {
                return parent.to_path_buf();
            }
        }
        self.root_dir.clone()
    }

    /// Physically erase or redact all native OTel spans & metrics matching `rules` for
    /// `tenant_id` across in-memory pending/flushing buffers, `otel_wal/otel.wal`, local
    /// `.ospan`/`.ometric` segments, and attached remote [`ObjectStore`] objects (Astra P0-09 Part B).
    ///
    /// Persists predecessor deletion obligations in local manifests before deleting files/objects
    /// and verifies zero surviving matching records before setting `report.verified_clean = true`.
    /// Fails closed (returns `verified_clean = false` with non-empty `errors`) on any delete or
    /// verification error.
    pub fn gdpr_erase_tenant(
        &self,
        tenant_id: &str,
        rules: &[GdprErasureRule],
    ) -> Result<OtelGdprPurgeReport> {
        let key_dir = self.gdpr_key_dir();
        self.gdpr_erase_tenant_with_key_dir(tenant_id, rules, &key_dir)
    }

    /// Variant of [`Self::gdpr_erase_tenant`] resolving keyed receipt hashes from an explicit
    /// `key_dir` (e.g. `<data_dir>` containing `gdpr_receipt.key`).
    pub fn gdpr_erase_tenant_with_key_dir(
        &self,
        tenant_id: &str,
        rules: &[GdprErasureRule],
        key_dir: &Path,
    ) -> Result<OtelGdprPurgeReport> {
        let compiled = CompiledGdprRules::compile_for_dir(rules, key_dir);
        self.gdpr_erase_tenant_compiled(tenant_id, &compiled)
    }

    /// Physically erase/redact matching spans & metrics for every distinct tenant named in `rules`.
    pub fn purge_gdpr_erased(&self, rules: &[GdprErasureRule]) -> Result<OtelGdprPurgeReport> {
        self.ensure_writable()?;
        let key_dir = self.gdpr_key_dir();
        let compiled = CompiledGdprRules::compile_for_dir(rules, &key_dir);
        let mut tenants: BTreeSet<String> = BTreeSet::new();
        for r in rules {
            tenants.insert(normalize_otel_tenant(&r.tenant_id));
        }
        let tenant_list: Vec<String> = tenants.into_iter().collect();
        self.purge_gdpr_compiled(&compiled, &tenant_list)
    }

    /// Crate-internal helper accepting already-compiled [`CompiledGdprRules`] across a list of
    /// tenants (for seamless integration with `LiveOcsfStore` / `MultiVmFlusher` erasure passes).
    pub(crate) fn purge_gdpr_compiled(
        &self,
        compiled: &CompiledGdprRules,
        tenants: &[String],
    ) -> Result<OtelGdprPurgeReport> {
        self.ensure_writable()?;
        if compiled.keyed_without_key > 0 {
            let mut report = OtelGdprPurgeReport::default();
            report.errors.push(format!(
                "{} keyed GDPR rule(s) unavailable without receipt key; refusing to mark OTel erasure clean",
                compiled.keyed_without_key
            ));
            return Ok(report);
        }
        let mut agg = OtelGdprPurgeReport {
            verified_clean: true,
            ..OtelGdprPurgeReport::default()
        };
        if tenants.is_empty() {
            // Still drain any pending predecessor deletes and leftover temp files from a prior
            // failed pass under the exclusive GDPR barrier (Astra P0-09, R2-06).
            let _gdpr_gate = self
                .gdpr_commit_gate
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let mut drain = OtelGdprPurgeReport::default();
            self.drain_gdpr_pending_deletes_locked(&mut drain);
            agg.local_files_deleted += drain.local_files_deleted;
            agg.remote_objects_deleted += drain.remote_objects_deleted;
            agg.errors.extend(drain.errors);
            let sman: SpanManifest =
                read_manifest_or_default(&self.spans_dir.join("manifest.json"))?;
            if !sman.pending_gdpr_local_deletes.is_empty()
                || !sman.pending_gdpr_remote_deletes.is_empty()
            {
                agg.errors.push(
                    "pending span GDPR predecessor deletions remain after drain".to_string(),
                );
            }
            let mman: MetricManifest =
                read_manifest_or_default(&self.metrics_dir.join("manifest.json"))?;
            if !mman.pending_gdpr_local_deletes.is_empty()
                || !mman.pending_gdpr_remote_deletes.is_empty()
            {
                agg.errors.push(
                    "pending metric GDPR predecessor deletions remain after drain".to_string(),
                );
            }
            for (label, dir) in [
                ("spans", self.spans_dir.as_path()),
                ("metrics", self.metrics_dir.as_path()),
                ("otel_wal", self.root_dir.join(OTEL_WAL_DIR_NAME).as_path()),
            ] {
                if let Some(tmp_name) = find_leftover_tmp_file_in_dir(dir)? {
                    agg.errors.push(format!(
                        "leftover temporary file {tmp_name} still present in OTel {label} directory"
                    ));
                }
            }
            agg.verified_clean = agg.errors.is_empty();
            return Ok(agg);
        }
        for tenant in tenants {
            let sub = self.gdpr_erase_tenant_compiled(tenant, compiled)?;
            agg.pending_spans_dropped += sub.pending_spans_dropped;
            agg.pending_spans_redacted += sub.pending_spans_redacted;
            agg.pending_metrics_dropped += sub.pending_metrics_dropped;
            agg.pending_metrics_redacted += sub.pending_metrics_redacted;
            agg.wal_rotated |= sub.wal_rotated;
            agg.span_segments_scanned += sub.span_segments_scanned;
            agg.span_segments_rewritten += sub.span_segments_rewritten;
            agg.span_segments_deleted += sub.span_segments_deleted;
            agg.span_segments_unchanged += sub.span_segments_unchanged;
            agg.span_rows_scanned += sub.span_rows_scanned;
            agg.span_rows_dropped += sub.span_rows_dropped;
            agg.span_rows_redacted += sub.span_rows_redacted;
            agg.metric_segments_scanned += sub.metric_segments_scanned;
            agg.metric_segments_rewritten += sub.metric_segments_rewritten;
            agg.metric_segments_deleted += sub.metric_segments_deleted;
            agg.metric_segments_unchanged += sub.metric_segments_unchanged;
            agg.metric_rows_scanned += sub.metric_rows_scanned;
            agg.metric_rows_dropped += sub.metric_rows_dropped;
            agg.metric_rows_redacted += sub.metric_rows_redacted;
            agg.rows_unclear += sub.rows_unclear;
            agg.local_files_deleted += sub.local_files_deleted;
            agg.remote_objects_deleted += sub.remote_objects_deleted;
            agg.verified_clean &= sub.verified_clean;
            agg.errors.extend(sub.errors);
        }
        if !agg.errors.is_empty() {
            agg.verified_clean = false;
        }
        Ok(agg)
    }

    /// Crate-internal entry point for tenant-scoped native OTel GDPR erasure taking an already
    /// compiled [`CompiledGdprRules`].
    pub(crate) fn gdpr_erase_tenant_compiled(
        &self,
        tenant_id: &str,
        compiled: &CompiledGdprRules,
    ) -> Result<OtelGdprPurgeReport> {
        let before = compiled.unclear_count();
        let mut report = self.erase_tenant_otel(tenant_id, compiled)?;
        report.rows_unclear = compiled.unclear_count() - before;
        if report.rows_unclear > 0 {
            tracing::warn!(
                rows = report.rows_unclear,
                "GDPR erasure left possible matches in OTel data because they could be another person; review them by hand"
            );
        }
        Ok(report)
    }

    fn erase_tenant_otel(
        &self,
        tenant_id: &str,
        compiled: &CompiledGdprRules,
    ) -> Result<OtelGdprPurgeReport> {
        self.ensure_writable()?;
        let mut report = OtelGdprPurgeReport::default();
        let target_tenant = normalize_otel_tenant(tenant_id);

        if compiled.keyed_without_key > 0 {
            report.errors.push(format!(
                "{} keyed GDPR rule(s) unavailable without receipt key; refusing to mark OTel erasure clean",
                compiled.keyed_without_key
            ));
            return Ok(report);
        }

        // Astra P0-09: acquire exclusive write barrier on `gdpr_commit_gate` (draining any active
        // segment writes, compactions, evictions, and remote replications) AND bump
        // `gdpr_erasure_generation` so NO paused flush worker holding a private pre-erasure batch
        // copy can commit or replicate erased rows during or after verification!
        let _gdpr_gate = self
            .gdpr_commit_gate
            .write()
            .unwrap_or_else(|e| e.into_inner());

        let has_rules = compiled.has_tenant(&target_tenant);
        let has_remote = self
            .remote_replication
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();

        for pass in 0..OTEL_GDPR_MAX_PURGE_PASSES {
            let mut need_retry = false;
            let now_ms = Utc::now().timestamp_millis();
            self.gdpr_erasure_generation
                .fetch_add(1, AtomicOrdering::AcqRel);

            // (a) Scrub in-memory pending & flushing spans/metrics + increment
            // `gdpr_erasure_generation` under `pending` lock + atomically rotate WAL so ZERO
            // bytes of the erased subject remain in RAM or `otel.wal` and every pre-scrub private
            // flush copy is permanently invalidated.
            if has_rules {
                self.scrub_pending_and_rotate_wal_for_gdpr(
                    &target_tenant,
                    compiled,
                    now_ms,
                    &mut report,
                );
            }

            // (b) Rewrite or delete matching local span and metric segments, recording predecessor
            // delete obligations in each manifest BEFORE unlinking/deleting predecessors.
            if has_rules {
                if self.gdpr_rewrite_span_segments(
                    &target_tenant,
                    compiled,
                    has_remote,
                    &mut report,
                )? {
                    need_retry = true;
                }
                if self.gdpr_rewrite_metric_segments(
                    &target_tenant,
                    compiled,
                    has_remote,
                    &mut report,
                )? {
                    need_retry = true;
                }
                self.refresh_if_changed()?;
            }

            // (c) Drain local & remote predecessor deletion obligations fail-closed.
            self.drain_gdpr_pending_deletes_locked(&mut report);

            if !report.errors.is_empty() {
                report.verified_clean = false;
                return Ok(report);
            }

            // (d) Verification pass: prove zero matches remain in RAM, WAL, or active segments
            // and zero predecessor delete obligations or leftover `.tmp` files remain pending
            // (runs even when `!has_rules` so pending deletes and `.tmp` files are always verified;
            // Astra P0-09, R2-06).
            let residual = self.verify_gdpr_tenant_clean(&target_tenant, compiled, now_ms)?;
            match residual {
                None if !need_retry => {
                    report.verified_clean = report.errors.is_empty();
                    return Ok(report);
                }
                Some(reason) => {
                    if pass + 1 >= OTEL_GDPR_MAX_PURGE_PASSES {
                        report.errors.push(format!(
                            "OTel GDPR verification still found residual data after {OTEL_GDPR_MAX_PURGE_PASSES} passes: {reason}"
                        ));
                        report.verified_clean = false;
                        return Ok(report);
                    }
                }
                None => {
                    if pass + 1 >= OTEL_GDPR_MAX_PURGE_PASSES {
                        report.errors.push(format!(
                            "OTel GDPR erasure exhausted {OTEL_GDPR_MAX_PURGE_PASSES} CAS passes"
                        ));
                        report.verified_clean = false;
                        return Ok(report);
                    }
                }
            }
        }

        report.verified_clean = false;
        Ok(report)
    }

    fn scrub_pending_and_rotate_wal_for_gdpr(
        &self,
        target_tenant: &str,
        compiled: &CompiledGdprRules,
        now_ms: i64,
        report: &mut OtelGdprPurgeReport,
    ) {
        let mut wal_guard = self.wal.lock().unwrap_or_else(|e| e.into_inner());
        let (span_batches_out, metric_batches_out): (
            Vec<(u64, Vec<OtelSpanRecord>)>,
            Vec<(u64, Vec<OtelMetricPoint>)>,
        ) = {
            let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());

            // Scrub pending span batches.
            let mut new_span_count = 0usize;
            for b in &mut pg.span_batches {
                let mut kept = Vec::with_capacity(b.rows.len());
                for mut sp in std::mem::take(&mut b.rows) {
                    match apply_gdpr_to_span(compiled, target_tenant, &mut sp, now_ms) {
                        GdprRecordOutcome::Drop => {
                            report.pending_spans_dropped += 1;
                        }
                        GdprRecordOutcome::Redacted => {
                            report.pending_spans_redacted += 1;
                            kept.push(sp);
                        }
                        GdprRecordOutcome::Unchanged => kept.push(sp),
                    }
                }
                new_span_count = new_span_count.saturating_add(kept.len());
                b.rows = kept;
            }
            pg.span_batches.retain(|b| !b.rows.is_empty());
            pg.span_count = new_span_count;
            if pg.span_count == 0 {
                pg.spans_since = None;
            }

            // Scrub in-flight flushing span batches.
            for entry in &mut pg.flushing_spans {
                let mut new_rc = 0usize;
                for b in &mut entry.batches {
                    let mut kept = Vec::with_capacity(b.rows.len());
                    for mut sp in std::mem::take(&mut b.rows) {
                        match apply_gdpr_to_span(compiled, target_tenant, &mut sp, now_ms) {
                            GdprRecordOutcome::Drop => {
                                report.pending_spans_dropped += 1;
                            }
                            GdprRecordOutcome::Redacted => {
                                report.pending_spans_redacted += 1;
                                kept.push(sp);
                            }
                            GdprRecordOutcome::Unchanged => kept.push(sp),
                        }
                    }
                    new_rc = new_rc.saturating_add(kept.len());
                    b.rows = kept;
                }
                entry.batches.retain(|b| !b.rows.is_empty());
                entry.row_count = new_rc;
            }

            // Scrub pending metric batches.
            let mut new_metric_count = 0usize;
            for b in &mut pg.metric_batches {
                let mut kept = Vec::with_capacity(b.rows.len());
                for mut pt in std::mem::take(&mut b.rows) {
                    match apply_gdpr_to_metric(compiled, target_tenant, &mut pt, now_ms) {
                        GdprRecordOutcome::Drop => {
                            report.pending_metrics_dropped += 1;
                        }
                        GdprRecordOutcome::Redacted => {
                            report.pending_metrics_redacted += 1;
                            kept.push(pt);
                        }
                        GdprRecordOutcome::Unchanged => kept.push(pt),
                    }
                }
                new_metric_count = new_metric_count.saturating_add(kept.len());
                b.rows = kept;
            }
            pg.metric_batches.retain(|b| !b.rows.is_empty());
            pg.metric_count = new_metric_count;
            if pg.metric_count == 0 {
                pg.metrics_since = None;
            }

            // Scrub in-flight flushing metric batches.
            for entry in &mut pg.flushing_metrics {
                let mut new_rc = 0usize;
                for b in &mut entry.batches {
                    let mut kept = Vec::with_capacity(b.rows.len());
                    for mut pt in std::mem::take(&mut b.rows) {
                        match apply_gdpr_to_metric(compiled, target_tenant, &mut pt, now_ms) {
                            GdprRecordOutcome::Drop => {
                                report.pending_metrics_dropped += 1;
                            }
                            GdprRecordOutcome::Redacted => {
                                report.pending_metrics_redacted += 1;
                                kept.push(pt);
                            }
                            GdprRecordOutcome::Unchanged => kept.push(pt),
                        }
                    }
                    new_rc = new_rc.saturating_add(kept.len());
                    b.rows = kept;
                }
                entry.batches.retain(|b| !b.rows.is_empty());
                entry.row_count = new_rc;
            }

            // Collect surviving scrubbed uncommitted batches to rewrite `otel.wal`.
            let mut spans = Vec::new();
            let mut metrics = Vec::new();
            if let Some(wal) = wal_guard.as_mut() {
                for entry in &mut pg.flushing_spans {
                    if entry.committed_gen.is_some() {
                        continue;
                    }
                    for b in &mut entry.batches {
                        if b.rows.is_empty() {
                            continue;
                        }
                        let seq = match b.wal_seq {
                            Some(s) => s,
                            None => {
                                let s = wal.take_span_seq();
                                b.wal_seq = Some(s);
                                s
                            }
                        };
                        spans.push((seq, b.rows.clone()));
                    }
                }
                for b in &mut pg.span_batches {
                    if b.rows.is_empty() {
                        continue;
                    }
                    let seq = match b.wal_seq {
                        Some(s) => s,
                        None => {
                            let s = wal.take_span_seq();
                            b.wal_seq = Some(s);
                            s
                        }
                    };
                    spans.push((seq, b.rows.clone()));
                }
                for entry in &mut pg.flushing_metrics {
                    if entry.committed_gen.is_some() {
                        continue;
                    }
                    for b in &mut entry.batches {
                        if b.rows.is_empty() {
                            continue;
                        }
                        let seq = match b.wal_seq {
                            Some(s) => s,
                            None => {
                                let s = wal.take_metric_seq();
                                b.wal_seq = Some(s);
                                s
                            }
                        };
                        metrics.push((seq, b.rows.clone()));
                    }
                }
                for b in &mut pg.metric_batches {
                    if b.rows.is_empty() {
                        continue;
                    }
                    let seq = match b.wal_seq {
                        Some(s) => s,
                        None => {
                            let s = wal.take_metric_seq();
                            b.wal_seq = Some(s);
                            s
                        }
                    };
                    metrics.push((seq, b.rows.clone()));
                }
            }
            // Astra P0-09: advance `gdpr_erasure_generation` WHILE HOLDING `pending` lock right
            // after scrubbing so EVERY flush worker that cloned a private batch BEFORE this lock
            // acquisition observes a stale generation and aborts commit!
            self.gdpr_erasure_generation
                .fetch_add(1, AtomicOrdering::AcqRel);
            (spans, metrics)
        };

        if let Some(wal) = wal_guard.as_mut() {
            let target_debt = self.rotation_debt_epoch.load(AtomicOrdering::Acquire);
            let min_live_span_seq = span_batches_out
                .iter()
                .map(|(seq, _)| *seq)
                .chain(wal.inflight_span_seqs.iter().copied())
                .min()
                .unwrap_or_else(|| wal.next_span_seq.saturating_add(1));
            let min_live_metric_seq = metric_batches_out
                .iter()
                .map(|(seq, _)| *seq)
                .chain(wal.inflight_metric_seqs.iter().copied())
                .min()
                .unwrap_or_else(|| wal.next_metric_seq.saturating_add(1));
            let span_refs: Vec<(u64, &[OtelSpanRecord])> = span_batches_out
                .iter()
                .map(|(seq, rows)| (*seq, rows.as_slice()))
                .collect();
            let metric_refs: Vec<(u64, &[OtelMetricPoint])> = metric_batches_out
                .iter()
                .map(|(seq, rows)| (*seq, rows.as_slice()))
                .collect();
            match wal.rotate_with_unflushed_batches(&span_refs, &metric_refs) {
                Ok(()) => {
                    wal.consecutive_rotation_failures = 0;
                    wal.last_rotation_error = None;
                    let (generation, durable_gen, writer_epoch, upto) = (
                        wal.generation,
                        wal.durable_wal_generation,
                        wal.wal_writer_epoch,
                        wal.written.load(AtomicOrdering::Acquire),
                    );
                    self.wal_generation
                        .fetch_max(durable_gen, AtomicOrdering::AcqRel);
                    self.wal_writer_epoch
                        .fetch_max(writer_epoch, AtomicOrdering::AcqRel);
                    if min_live_span_seq > 1 {
                        self.retired_span_seq_floor
                            .fetch_max(min_live_span_seq - 1, AtomicOrdering::AcqRel);
                    }
                    if min_live_metric_seq > 1 {
                        self.retired_metric_seq_floor
                            .fetch_max(min_live_metric_seq - 1, AtomicOrdering::AcqRel);
                    }
                    self.rotation_cleared_epoch
                        .fetch_max(target_debt, AtomicOrdering::AcqRel);
                    if self.rotation_debt_epoch.load(AtomicOrdering::Acquire) <= target_debt {
                        self.rotation_pending.store(false, AtomicOrdering::Release);
                    }
                    let mut synced = self.wal_synced.lock().unwrap_or_else(|e| e.into_inner());
                    synced.generation = generation;
                    synced.upto = upto;
                    report.wal_rotated = true;
                }
                Err(err) => {
                    wal.consecutive_rotation_failures =
                        wal.consecutive_rotation_failures.saturating_add(1);
                    wal.last_rotation_error = Some(format!("{err:#}"));
                    report.errors.push(format!(
                        "rotate OTel WAL during GDPR erasure failed: {err:#}"
                    ));
                }
            }
        }
    }

    /// Rewrite or remove matching local span segments; returns `Ok(true)` if a CAS race occurred
    /// and another pass is required.
    fn gdpr_rewrite_span_segments(
        &self,
        target_tenant: &str,
        compiled: &CompiledGdprRules,
        has_remote: bool,
        report: &mut OtelGdprPurgeReport,
    ) -> Result<bool> {
        let manifest_path = self.spans_dir.join("manifest.json");
        let manifest: SpanManifest = read_manifest_or_default(&manifest_path)?;
        let mut need_retry = false;

        for seg in manifest.segments {
            if !otel_segment_matches_tenant(&seg.tenants, target_tenant) {
                continue;
            }
            report.span_segments_scanned += 1;
            let seg_path = self.spans_dir.join(&seg.file_name);
            let rows = match read_span_segment_rows_for_compaction(&seg_path, &seg) {
                Ok(r) => r,
                Err(err) => {
                    report.errors.push(format!(
                        "read OTel span segment {} during GDPR erasure: {err:#}",
                        seg.file_name
                    ));
                    continue;
                }
            };
            let mut kept = Vec::with_capacity(rows.len());
            let mut dropped = 0u64;
            let mut redacted = 0u64;
            for mut sp in rows {
                report.span_rows_scanned += 1;
                match apply_gdpr_to_span(compiled, target_tenant, &mut sp, seg.created_at_ms) {
                    GdprRecordOutcome::Drop => dropped += 1,
                    GdprRecordOutcome::Redacted => {
                        redacted += 1;
                        kept.push(sp);
                    }
                    GdprRecordOutcome::Unchanged => kept.push(sp),
                }
            }
            if dropped == 0 && redacted == 0 {
                report.span_segments_unchanged += 1;
                continue;
            }

            let mut replacement_metas = Vec::new();
            if !kept.is_empty() {
                let mut by_tenant: BTreeMap<String, Vec<OtelSpanRecord>> = BTreeMap::new();
                for sp in kept {
                    by_tenant.entry(sp.tenant_id.clone()).or_default().push(sp);
                }
                for (_, group) in by_tenant {
                    replacement_metas.push(self.write_span_segment_file(group)?);
                }
            }

            let swapped = {
                let _inproc = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
                let _flock = ManifestFileLock::acquire(&self.spans_dir)?;
                let mut latest: SpanManifest = read_manifest_or_default(&manifest_path)?;
                if let Some(pos) = latest
                    .segments
                    .iter()
                    .position(|s| s.segment_id == seg.segment_id)
                {
                    latest.segments.remove(pos);
                    latest.segments.extend(replacement_metas.iter().cloned());
                    if !latest.pending_gdpr_local_deletes.contains(&seg.file_name) {
                        latest.pending_gdpr_local_deletes.push(seg.file_name.clone());
                    }
                    if has_remote && !latest.pending_gdpr_remote_deletes.contains(&seg.file_name) {
                        latest
                            .pending_gdpr_remote_deletes
                            .push(seg.file_name.clone());
                    }
                    latest.gdpr_erasure_epoch = latest.gdpr_erasure_epoch.saturating_add(1);
                    latest.generation = latest.generation.saturating_add(1);
                    atomic_write_bytes(&manifest_path, &serde_json::to_vec(&latest)?)?;
                    true
                } else {
                    false
                }
            };

            if swapped {
                report.span_rows_dropped += dropped;
                report.span_rows_redacted += redacted;
                if replacement_metas.is_empty() {
                    report.span_segments_deleted += 1;
                } else {
                    report.span_segments_rewritten += 1;
                }
            } else {
                for nm in replacement_metas {
                    let _ = fs::remove_file(self.spans_dir.join(&nm.file_name));
                }
                need_retry = true;
            }
        }

        // Astra P0-09: also scan any unlisted local `.ospan` orphan files left behind by a prior
        // crash between segment write and manifest rename so zero erased subject bytes survive on
        // local disk outside the manifest.
        let latest_manifest: SpanManifest = read_manifest_or_default(&manifest_path)?;
        let active_names: HashSet<&str> = latest_manifest
            .segments
            .iter()
            .map(|s| s.file_name.as_str())
            .chain(
                latest_manifest
                    .pending_gdpr_local_deletes
                    .iter()
                    .map(String::as_str),
            )
            .collect();
        match fs::read_dir(&self.spans_dir) {
            Ok(entries) => {
                let mut unlinked_any_orphan = false;
                for entry_res in entries {
                    let entry = match entry_res {
                        Ok(e) => e,
                        Err(err) => {
                            report.errors.push(format!(
                                "read directory entry in {} during GDPR erasure: {err}",
                                self.spans_dir.display()
                            ));
                            continue;
                        }
                    };
                    let p = entry.path();
                    if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("ospan") {
                        continue;
                    }
                    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if fname.starts_with('.') || active_names.contains(fname) {
                        continue;
                    }
                    match read_span_segment_rows_from_file(&p) {
                        Ok((tenants, rows)) => {
                            if !otel_segment_matches_tenant(&tenants, target_tenant) {
                                continue;
                            }
                            report.span_segments_scanned += 1;
                            let mut matched_any = false;
                            for mut sp in rows {
                                report.span_rows_scanned += 1;
                                match apply_gdpr_to_span(compiled, target_tenant, &mut sp, i64::MAX)
                                {
                                    GdprRecordOutcome::Drop => {
                                        report.span_rows_dropped += 1;
                                        matched_any = true;
                                    }
                                    GdprRecordOutcome::Redacted => {
                                        report.span_rows_redacted += 1;
                                        matched_any = true;
                                    }
                                    GdprRecordOutcome::Unchanged => {}
                                }
                            }
                            if matched_any {
                                self.span_header_lru.remove(&p);
                                match fs::remove_file(&p) {
                                    Ok(()) if !p.exists() => {
                                        report.local_files_deleted += 1;
                                        report.span_segments_deleted += 1;
                                        unlinked_any_orphan = true;
                                    }
                                    Ok(()) => report.errors.push(format!(
                                        "unlisted local OTel span orphan {} still exists after unlink",
                                        p.display()
                                    )),
                                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                                    Err(err) => report.errors.push(format!(
                                        "unlink unlisted local OTel span orphan {}: {err}",
                                        p.display()
                                    )),
                                }
                            } else {
                                report.span_segments_unchanged += 1;
                            }
                        }
                        Err(err) => {
                            report.errors.push(format!(
                                "read unlisted local OTel span orphan {} during GDPR erasure: {err:#}",
                                p.display()
                            ));
                        }
                    }
                }
                if unlinked_any_orphan {
                    if let Err(err) = sync_dir(&self.spans_dir) {
                        report.errors.push(format!(
                            "fsync {} after unlinking unlisted local OTel span orphans: {err:#}",
                            self.spans_dir.display()
                        ));
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                report.errors.push(format!(
                    "read OTel spans directory {} during GDPR orphan scan: {err}",
                    self.spans_dir.display()
                ));
            }
        }
        Ok(need_retry)
    }

    /// Rewrite or remove matching local metric segments; returns `Ok(true)` if a CAS race occurred.
    fn gdpr_rewrite_metric_segments(
        &self,
        target_tenant: &str,
        compiled: &CompiledGdprRules,
        has_remote: bool,
        report: &mut OtelGdprPurgeReport,
    ) -> Result<bool> {
        let manifest_path = self.metrics_dir.join("manifest.json");
        let manifest: MetricManifest = read_manifest_or_default(&manifest_path)?;
        let mut need_retry = false;

        for seg in manifest.segments {
            if !otel_segment_matches_tenant(&seg.tenants, target_tenant) {
                continue;
            }
            report.metric_segments_scanned += 1;
            let seg_path = self.metrics_dir.join(&seg.file_name);
            let rows = match read_metric_segment_rows_for_compaction(&seg_path, &seg) {
                Ok(r) => r,
                Err(err) => {
                    report.errors.push(format!(
                        "read OTel metric segment {} during GDPR erasure: {err:#}",
                        seg.file_name
                    ));
                    continue;
                }
            };
            let mut kept = Vec::with_capacity(rows.len());
            let mut dropped = 0u64;
            let mut redacted = 0u64;
            for mut pt in rows {
                report.metric_rows_scanned += 1;
                match apply_gdpr_to_metric(compiled, target_tenant, &mut pt, seg.created_at_ms) {
                    GdprRecordOutcome::Drop => dropped += 1,
                    GdprRecordOutcome::Redacted => {
                        redacted += 1;
                        kept.push(pt);
                    }
                    GdprRecordOutcome::Unchanged => kept.push(pt),
                }
            }
            if dropped == 0 && redacted == 0 {
                report.metric_segments_unchanged += 1;
                continue;
            }

            let mut replacement_metas = Vec::new();
            if !kept.is_empty() {
                let mut by_tenant: BTreeMap<String, Vec<OtelMetricPoint>> = BTreeMap::new();
                for pt in kept {
                    by_tenant.entry(pt.tenant_id.clone()).or_default().push(pt);
                }
                for (_, group) in by_tenant {
                    replacement_metas.push(self.write_metric_segment_file(group)?);
                }
            }

            let swapped = {
                let _inproc = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
                let _flock = ManifestFileLock::acquire(&self.metrics_dir)?;
                let mut latest: MetricManifest = read_manifest_or_default(&manifest_path)?;
                if let Some(pos) = latest
                    .segments
                    .iter()
                    .position(|s| s.segment_id == seg.segment_id)
                {
                    latest.segments.remove(pos);
                    latest.segments.extend(replacement_metas.iter().cloned());
                    if !latest.pending_gdpr_local_deletes.contains(&seg.file_name) {
                        latest.pending_gdpr_local_deletes.push(seg.file_name.clone());
                    }
                    if has_remote && !latest.pending_gdpr_remote_deletes.contains(&seg.file_name) {
                        latest
                            .pending_gdpr_remote_deletes
                            .push(seg.file_name.clone());
                    }
                    latest.gdpr_erasure_epoch = latest.gdpr_erasure_epoch.saturating_add(1);
                    latest.generation = latest.generation.saturating_add(1);
                    atomic_write_bytes(&manifest_path, &serde_json::to_vec(&latest)?)?;
                    true
                } else {
                    false
                }
            };

            if swapped {
                report.metric_rows_dropped += dropped;
                report.metric_rows_redacted += redacted;
                if replacement_metas.is_empty() {
                    report.metric_segments_deleted += 1;
                } else {
                    report.metric_segments_rewritten += 1;
                }
            } else {
                for nm in replacement_metas {
                    let _ = fs::remove_file(self.metrics_dir.join(&nm.file_name));
                }
                need_retry = true;
            }
        }

        // Astra P0-09: also scan any unlisted local `.ometric` orphan files left behind by a prior
        // crash between segment write and manifest rename.
        let latest_manifest: MetricManifest = read_manifest_or_default(&manifest_path)?;
        let active_names: HashSet<&str> = latest_manifest
            .segments
            .iter()
            .map(|s| s.file_name.as_str())
            .chain(
                latest_manifest
                    .pending_gdpr_local_deletes
                    .iter()
                    .map(String::as_str),
            )
            .collect();
        match fs::read_dir(&self.metrics_dir) {
            Ok(entries) => {
                let mut unlinked_any_orphan = false;
                for entry_res in entries {
                    let entry = match entry_res {
                        Ok(e) => e,
                        Err(err) => {
                            report.errors.push(format!(
                                "read directory entry in {} during GDPR erasure: {err}",
                                self.metrics_dir.display()
                            ));
                            continue;
                        }
                    };
                    let p = entry.path();
                    if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("ometric") {
                        continue;
                    }
                    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if fname.starts_with('.') || active_names.contains(fname) {
                        continue;
                    }
                    match read_metric_segment_rows_from_file(&p) {
                        Ok((tenants, rows)) => {
                            if !otel_segment_matches_tenant(&tenants, target_tenant) {
                                continue;
                            }
                            report.metric_segments_scanned += 1;
                            let mut matched_any = false;
                            for mut pt in rows {
                                report.metric_rows_scanned += 1;
                                match apply_gdpr_to_metric(
                                    compiled,
                                    target_tenant,
                                    &mut pt,
                                    i64::MAX,
                                ) {
                                    GdprRecordOutcome::Drop => {
                                        report.metric_rows_dropped += 1;
                                        matched_any = true;
                                    }
                                    GdprRecordOutcome::Redacted => {
                                        report.metric_rows_redacted += 1;
                                        matched_any = true;
                                    }
                                    GdprRecordOutcome::Unchanged => {}
                                }
                            }
                            if matched_any {
                                self.metric_header_lru.remove(&p);
                                match fs::remove_file(&p) {
                                    Ok(()) if !p.exists() => {
                                        report.local_files_deleted += 1;
                                        report.metric_segments_deleted += 1;
                                        unlinked_any_orphan = true;
                                    }
                                    Ok(()) => report.errors.push(format!(
                                        "unlisted local OTel metric orphan {} still exists after unlink",
                                        p.display()
                                    )),
                                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                                    Err(err) => report.errors.push(format!(
                                        "unlink unlisted local OTel metric orphan {}: {err}",
                                        p.display()
                                    )),
                                }
                            } else {
                                report.metric_segments_unchanged += 1;
                            }
                        }
                        Err(err) => {
                            report.errors.push(format!(
                                "read unlisted local OTel metric orphan {} during GDPR erasure: {err:#}",
                                p.display()
                            ));
                        }
                    }
                }
                if unlinked_any_orphan {
                    if let Err(err) = sync_dir(&self.metrics_dir) {
                        report.errors.push(format!(
                            "fsync {} after unlinking unlisted local OTel metric orphans: {err:#}",
                            self.metrics_dir.display()
                        ));
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                report.errors.push(format!(
                    "read OTel metrics directory {} during GDPR orphan scan: {err}",
                    self.metrics_dir.display()
                ));
            }
        }
        Ok(need_retry)
    }

    /// Drain persisted local & remote predecessor segment deletion obligations fail-closed.
    /// Caller MUST hold `gdpr_commit_gate.write()`.
    fn drain_gdpr_pending_deletes_locked(&self, report: &mut OtelGdprPurgeReport) {
        // 1. Drain local predecessor files for spans & metrics.
        let span_manifest_path = self.spans_dir.join("manifest.json");
        let metric_manifest_path = self.metrics_dir.join("manifest.json");

        {
            let _inproc = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(_flock) = ManifestFileLock::acquire(&self.spans_dir) {
                match read_manifest_or_default::<SpanManifest>(&span_manifest_path) {
                    Ok(mut manifest) if !manifest.pending_gdpr_local_deletes.is_empty() => {
                        let mut still_pending = Vec::new();
                        let mut changed = false;
                        for fname in manifest.pending_gdpr_local_deletes.drain(..) {
                            if let Err(err) = validate_safe_filename(&fname) {
                                report.errors.push(format!(
                                    "unsafe pending GDPR local span delete filename {fname:?}: {err}"
                                ));
                                still_pending.push(fname);
                                continue;
                            }
                            let p = self.spans_dir.join(&fname);
                            self.span_header_lru.remove(&p);
                            match fs::remove_file(&p) {
                                Ok(()) => {
                                    if p.exists() {
                                        report.errors.push(format!(
                                            "local OTel span predecessor {} still exists after unlink",
                                            p.display()
                                        ));
                                        still_pending.push(fname);
                                    } else {
                                        report.local_files_deleted += 1;
                                        changed = true;
                                    }
                                }
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                    changed = true;
                                }
                                Err(err) => {
                                    report.errors.push(format!(
                                        "unlink local OTel span predecessor {}: {err}",
                                        p.display()
                                    ));
                                    still_pending.push(fname);
                                }
                            }
                        }
                        manifest.pending_gdpr_local_deletes = still_pending;
                        if changed {
                            manifest.generation = manifest.generation.saturating_add(1);
                            if let Err(err) = serde_json::to_vec(&manifest)
                                .map_err(anyhow::Error::from)
                                .and_then(|b| atomic_write_bytes(&span_manifest_path, &b))
                            {
                                report.errors.push(format!(
                                    "persist span manifest after GDPR local unlink: {err:#}"
                                ));
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => report.errors.push(format!(
                        "read span manifest for GDPR local delete drain: {err:#}"
                    )),
                }
            } else {
                report
                    .errors
                    .push("acquire spans manifest lock for GDPR delete drain failed".to_string());
            }

            if let Ok(_flock) = ManifestFileLock::acquire(&self.metrics_dir) {
                match read_manifest_or_default::<MetricManifest>(&metric_manifest_path) {
                    Ok(mut manifest) if !manifest.pending_gdpr_local_deletes.is_empty() => {
                        let mut still_pending = Vec::new();
                        let mut changed = false;
                        for fname in manifest.pending_gdpr_local_deletes.drain(..) {
                            if let Err(err) = validate_safe_filename(&fname) {
                                report.errors.push(format!(
                                    "unsafe pending GDPR local metric delete filename {fname:?}: {err}"
                                ));
                                still_pending.push(fname);
                                continue;
                            }
                            let p = self.metrics_dir.join(&fname);
                            self.metric_header_lru.remove(&p);
                            match fs::remove_file(&p) {
                                Ok(()) => {
                                    if p.exists() {
                                        report.errors.push(format!(
                                            "local OTel metric predecessor {} still exists after unlink",
                                            p.display()
                                        ));
                                        still_pending.push(fname);
                                    } else {
                                        report.local_files_deleted += 1;
                                        changed = true;
                                    }
                                }
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                    changed = true;
                                }
                                Err(err) => {
                                    report.errors.push(format!(
                                        "unlink local OTel metric predecessor {}: {err}",
                                        p.display()
                                    ));
                                    still_pending.push(fname);
                                }
                            }
                        }
                        manifest.pending_gdpr_local_deletes = still_pending;
                        if changed {
                            manifest.generation = manifest.generation.saturating_add(1);
                            if let Err(err) = serde_json::to_vec(&manifest)
                                .map_err(anyhow::Error::from)
                                .and_then(|b| atomic_write_bytes(&metric_manifest_path, &b))
                            {
                                report.errors.push(format!(
                                    "persist metric manifest after GDPR local unlink: {err:#}"
                                ));
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => report.errors.push(format!(
                        "read metric manifest for GDPR local delete drain: {err:#}"
                    )),
                }
            } else {
                report
                    .errors
                    .push("acquire metrics manifest lock for GDPR delete drain failed".to_string());
            }
        }

        // 1b. Astra P0-09: clean up any leftover `.tmp` publication artifacts under `spans/`,
        // `metrics/`, and `otel_wal/` while holding the exclusive `gdpr_commit_gate.write()`
        // barrier (so zero live writers can hold an active temp file).
        cleanup_leftover_tmp_files_in_dir(&self.spans_dir, report);
        cleanup_leftover_tmp_files_in_dir(&self.metrics_dir, report);
        cleanup_leftover_tmp_files_in_dir(&self.root_dir.join(OTEL_WAL_DIR_NAME), report);

        // 2. If remote ObjectStore is attached (full replication OR deletion-only recovery mode;
        //    Astra R2-06), drain every predecessor remote delete obligation fail-closed.
        let remote_mode = self
            .remote_replication
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|r| r.remote_publish_enabled);
        let Some(publish_enabled) = remote_mode else {
            return;
        };

        let span_manifest = match read_manifest_or_default::<SpanManifest>(&span_manifest_path) {
            Ok(m) => m,
            Err(err) => {
                report.errors.push(format!(
                    "read span manifest for GDPR remote delete drain: {err:#}"
                ));
                return;
            }
        };
        let metric_manifest =
            match read_manifest_or_default::<MetricManifest>(&metric_manifest_path) {
                Ok(m) => m,
                Err(err) => {
                    report.errors.push(format!(
                        "read metric manifest for GDPR remote delete drain: {err:#}"
                    ));
                    return;
                }
            };
        let pending_remote_spans = span_manifest.pending_gdpr_remote_deletes;
        let pending_remote_metrics = metric_manifest.pending_gdpr_remote_deletes;
        let local_gdpr_epoch = span_manifest
            .gdpr_erasure_epoch
            .max(metric_manifest.gdpr_erasure_epoch);
        if pending_remote_spans.is_empty() && pending_remote_metrics.is_empty() {
            return;
        }

        if publish_enabled {
            if let Err(err) = self.replicate_to_object_store_locked() {
                report.errors.push(format!(
                    "replicate clean OTel manifest to ObjectStore before GDPR predecessor delete: {err:#}"
                ));
                return;
            }
        } else {
            // Astra R2-06 deletion-only mode: NEVER upload local segments or publish unverified
            // local manifests! Only prune the about-to-be-deleted predecessor references from an
            // existing remote manifest via CAS before deleting the predecessor objects.
            let guard = self
                .remote_replication
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(repl) = guard.as_ref() {
                let manifest_key = format!("{}/manifests/{}.json", repl.prefix, repl.node_id);
                match try_read_consistent_remote_manifest(repl.store.as_ref(), &manifest_key) {
                    Ok(None) => {}
                    Ok(Some((cur_meta, mut remote_manifest))) => {
                        let span_del_set: HashSet<&str> =
                            pending_remote_spans.iter().map(String::as_str).collect();
                        let metric_del_set: HashSet<&str> =
                            pending_remote_metrics.iter().map(String::as_str).collect();
                        let before_spans = remote_manifest.span_segments.len();
                        let before_metrics = remote_manifest.metric_segments.len();
                        remote_manifest
                            .span_segments
                            .retain(|s| !span_del_set.contains(s.file_name.as_str()));
                        remote_manifest
                            .metric_segments
                            .retain(|m| !metric_del_set.contains(m.file_name.as_str()));
                        let mut changed = remote_manifest.span_segments.len() != before_spans
                            || remote_manifest.metric_segments.len() != before_metrics;
                        for fname in &pending_remote_spans {
                            let rk = format!("{}/spans/{}/{}", repl.prefix, repl.node_id, fname);
                            if !remote_manifest.pending_gdpr_remote_deletes.contains(&rk) {
                                remote_manifest.pending_gdpr_remote_deletes.push(rk);
                                changed = true;
                            }
                        }
                        for fname in &pending_remote_metrics {
                            let rk = format!("{}/metrics/{}/{}", repl.prefix, repl.node_id, fname);
                            if !remote_manifest.pending_gdpr_remote_deletes.contains(&rk) {
                                remote_manifest.pending_gdpr_remote_deletes.push(rk);
                                changed = true;
                            }
                        }
                        if changed {
                            remote_manifest.gdpr_erasure_epoch =
                                remote_manifest.gdpr_erasure_epoch.max(local_gdpr_epoch);
                            remote_manifest.updated_at_ms = Utc::now().timestamp_millis();
                            match serde_json::to_vec(&remote_manifest) {
                                Ok(bytes) => {
                                    if let Err(err) = repl.store.put_if_match(
                                        &manifest_key,
                                        &bytes,
                                        Some(&cur_meta.etag),
                                    ) {
                                        report.errors.push(format!(
                                            "CAS prune remote OTel manifest {manifest_key} in deletion-only recovery mode: {err}"
                                        ));
                                        return;
                                    }
                                }
                                Err(err) => {
                                    report.errors.push(format!(
                                        "serialize pruned remote OTel manifest {manifest_key}: {err}"
                                    ));
                                    return;
                                }
                            }
                        }
                    }
                    Err(err) => {
                        report.errors.push(format!(
                            "read remote OTel manifest {manifest_key} in deletion-only recovery mode: {err:#}"
                        ));
                        return;
                    }
                }
            }
        }

        let mut deleted_span_files = HashSet::new();
        let mut deleted_metric_files = HashSet::new();
        {
            let mut guard = self
                .remote_replication
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(repl) = guard.as_mut() {
                // Astra P0-09: ONLY `StorageError::NotFound` confirms physical absence on HEAD.
                // Any transient/permission/network error MUST fail closed and keep the obligation!
                for fname in &pending_remote_spans {
                    let remote_key =
                        format!("{}/spans/{}/{}", repl.prefix, repl.node_id, fname);
                    match repl.store.delete(&remote_key) {
                        Ok(()) => match repl.store.head(&remote_key) {
                            Err(crate::storage::StorageError::NotFound { .. }) => {
                                repl.uploaded_span_files.remove(fname);
                                deleted_span_files.insert(fname.clone());
                                report.remote_objects_deleted += 1;
                            }
                            Err(err) => {
                                report.errors.push(format!(
                                    "verify deletion of remote OTel span predecessor {remote_key} failed (non-NotFound HEAD error): {err}"
                                ));
                            }
                            Ok(_) => {
                                report.errors.push(format!(
                                    "remote OTel span predecessor {remote_key} still exists after delete"
                                ));
                            }
                        },
                        Err(err) => {
                            report.errors.push(format!(
                                "delete remote OTel span predecessor {remote_key}: {err}"
                            ));
                        }
                    }
                }
                for fname in &pending_remote_metrics {
                    let remote_key =
                        format!("{}/metrics/{}/{}", repl.prefix, repl.node_id, fname);
                    match repl.store.delete(&remote_key) {
                        Ok(()) => match repl.store.head(&remote_key) {
                            Err(crate::storage::StorageError::NotFound { .. }) => {
                                repl.uploaded_metric_files.remove(fname);
                                deleted_metric_files.insert(fname.clone());
                                report.remote_objects_deleted += 1;
                            }
                            Err(err) => {
                                report.errors.push(format!(
                                    "verify deletion of remote OTel metric predecessor {remote_key} failed (non-NotFound HEAD error): {err}"
                                ));
                            }
                            Ok(_) => {
                                report.errors.push(format!(
                                    "remote OTel metric predecessor {remote_key} still exists after delete"
                                ));
                            }
                        },
                        Err(err) => {
                            report.errors.push(format!(
                                "delete remote OTel metric predecessor {remote_key}: {err}"
                            ));
                        }
                    }
                }
            }
        }

        if !deleted_span_files.is_empty() || !deleted_metric_files.is_empty() {
            // Astra R2-06 ordering: in deletion-only boot recovery (`!publish_enabled`), clear the
            // drained keys from the REMOTE manifest via CAS FIRST, and ONLY remove them from local
            // manifests after remote CAS succeeds! That way a crash between remote CAS and local
            // persistence still re-runs idempotently, whereas crashing before remote CAS can NEVER
            // clear local debt while leaving remote `pending_gdpr_remote_deletes` stranded!
            let mut remote_clear_ok = true;
            if !publish_enabled {
                let guard = self
                    .remote_replication
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(repl) = guard.as_ref() {
                    let manifest_key = format!("{}/manifests/{}.json", repl.prefix, repl.node_id);
                    let mut drained_remote_keys: HashSet<String> = HashSet::new();
                    for fname in &deleted_span_files {
                        drained_remote_keys
                            .insert(format!("{}/spans/{}/{}", repl.prefix, repl.node_id, fname));
                    }
                    for fname in &deleted_metric_files {
                        drained_remote_keys.insert(format!(
                            "{}/metrics/{}/{}",
                            repl.prefix, repl.node_id, fname
                        ));
                    }
                    match try_read_consistent_remote_manifest(repl.store.as_ref(), &manifest_key) {
                        Ok(None) => {}
                        Ok(Some((cur_meta, mut remote_manifest))) => {
                            let before = remote_manifest.pending_gdpr_remote_deletes.len();
                            remote_manifest
                                .pending_gdpr_remote_deletes
                                .retain(|k| !drained_remote_keys.contains(k));
                            if remote_manifest.pending_gdpr_remote_deletes.len() != before {
                                remote_manifest.updated_at_ms = Utc::now().timestamp_millis();
                                match serde_json::to_vec(&remote_manifest) {
                                    Ok(bytes) => {
                                        if let Err(err) = repl.store.put_if_match(
                                            &manifest_key,
                                            &bytes,
                                            Some(&cur_meta.etag),
                                        ) {
                                            remote_clear_ok = false;
                                            report.errors.push(format!(
                                                "CAS clear remote pending deletes on {manifest_key} in deletion-only recovery mode: {err}"
                                            ));
                                        }
                                    }
                                    Err(err) => {
                                        remote_clear_ok = false;
                                        report.errors.push(format!(
                                            "serialize remote OTel manifest {manifest_key} after deletion-only drain: {err}"
                                        ));
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            remote_clear_ok = false;
                            report.errors.push(format!(
                                "re-read remote OTel manifest {manifest_key} after deletion-only drain: {err:#}"
                            ));
                        }
                    }
                }
            }
            if remote_clear_ok {
                let _inproc = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
                if !deleted_span_files.is_empty() {
                    match ManifestFileLock::acquire(&self.spans_dir) {
                        Ok(_flock) => match read_manifest_or_default::<SpanManifest>(&span_manifest_path) {
                            Ok(mut manifest) => {
                                manifest
                                    .pending_gdpr_remote_deletes
                                    .retain(|f| !deleted_span_files.contains(f));
                                manifest.generation = manifest.generation.saturating_add(1);
                                if let Err(err) = serde_json::to_vec(&manifest)
                                    .map_err(anyhow::Error::from)
                                    .and_then(|b| atomic_write_bytes(&span_manifest_path, &b))
                                {
                                    report.errors.push(format!(
                                        "persist span manifest after GDPR remote delete: {err:#}"
                                    ));
                                }
                            }
                            Err(err) => report.errors.push(format!(
                                "read span manifest after GDPR remote delete: {err:#}"
                            )),
                        },
                        Err(err) => report.errors.push(format!(
                            "acquire spans manifest lock after GDPR remote delete: {err:#}"
                        )),
                    }
                }
                if !deleted_metric_files.is_empty() {
                    match ManifestFileLock::acquire(&self.metrics_dir) {
                        Ok(_flock) => {
                            match read_manifest_or_default::<MetricManifest>(&metric_manifest_path) {
                                Ok(mut manifest) => {
                                    manifest
                                        .pending_gdpr_remote_deletes
                                        .retain(|f| !deleted_metric_files.contains(f));
                                    manifest.generation = manifest.generation.saturating_add(1);
                                    if let Err(err) = serde_json::to_vec(&manifest)
                                        .map_err(anyhow::Error::from)
                                        .and_then(|b| atomic_write_bytes(&metric_manifest_path, &b))
                                    {
                                        report.errors.push(format!(
                                            "persist metric manifest after GDPR remote delete: {err:#}"
                                        ));
                                    }
                                }
                                Err(err) => report.errors.push(format!(
                                    "read metric manifest after GDPR remote delete: {err:#}"
                                )),
                            }
                        }
                        Err(err) => report.errors.push(format!(
                            "acquire metrics manifest lock after GDPR remote delete: {err:#}"
                        )),
                    }
                }
                drop(_inproc);
                if publish_enabled {
                    // Re-publish updated remote manifest with cleared `pending_gdpr_remote_deletes`.
                    if let Err(err) = self.replicate_to_object_store_locked() {
                        report.errors.push(format!(
                            "re-publish remote OTel manifest after GDPR delete drain: {err:#}"
                        ));
                    }
                }
            }
        }
    }

    /// Stream-verify that `otel.wal`, pending/flushing RAM, and active local segments contain ZERO
    /// records matching `compiled` for `target_tenant`, and that zero predecessor deletes or
    /// unresolved quarantined corrupt WAL files remain.
    fn verify_gdpr_tenant_clean(
        &self,
        target_tenant: &str,
        compiled: &CompiledGdprRules,
        now_ms: i64,
    ) -> Result<Option<String>> {
        let has_rules = compiled.has_tenant(target_tenant);

        // 0. Unresolved quarantined corrupt WAL files could still hold erased bytes on disk.
        if has_rules {
            let quarantined = self.quarantined_wal_files();
            if !quarantined.is_empty() {
                return Ok(Some(format!(
                    "{} unresolved quarantined corrupt OTel WAL file(s) remain on disk",
                    quarantined.len()
                )));
            }
        }

        // 1. Check pending & flushing RAM.
        if has_rules {
            let pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            for b in &pg.span_batches {
                for sp in &b.rows {
                    if span_matches_gdpr(compiled, target_tenant, sp, now_ms) {
                        return Ok(Some("matching span still present in pending RAM".into()));
                    }
                }
            }
            for entry in &pg.flushing_spans {
                for b in &entry.batches {
                    for sp in &b.rows {
                        if span_matches_gdpr(compiled, target_tenant, sp, now_ms) {
                            return Ok(Some("matching span still present in flushing RAM".into()));
                        }
                    }
                }
            }
            for b in &pg.metric_batches {
                for pt in &b.rows {
                    if metric_matches_gdpr(compiled, target_tenant, pt, now_ms) {
                        return Ok(Some("matching metric still present in pending RAM".into()));
                    }
                }
            }
            for entry in &pg.flushing_metrics {
                for b in &entry.batches {
                    for pt in &b.rows {
                        if metric_matches_gdpr(compiled, target_tenant, pt, now_ms) {
                            return Ok(Some(
                                "matching metric still present in flushing RAM".into(),
                            ));
                        }
                    }
                }
            }
        }

        // 2. Stream-verify active `otel.wal` on disk (bounded RAM — never `fs::read`).
        let wal_path = self.wal_path();
        if has_rules && self.config.wal_enabled && wal_path.is_file() {
            let file = File::open(&wal_path)?;
            let file_len = file.metadata()?.len();
            let mut reader = BufReader::with_capacity(64 * 1024, file);
            let mut offset = 0u64;
            while offset < file_len {
                let remaining = file_len - offset;
                if remaining < 12 {
                    return Ok(Some(format!(
                        "truncated OTel WAL tail ({remaining} bytes) during GDPR verification"
                    )));
                }
                let mut hdr = [0u8; 12];
                reader.read_exact(&mut hdr)?;
                if hdr[0..4] != OTEL_WAL_MAGIC {
                    return Ok(Some(format!(
                        "corrupt OTel WAL magic at offset {offset} during GDPR verification"
                    )));
                }
                let payload_len =
                    u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                let expected_crc = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                if payload_len > MAX_OTEL_WAL_FRAME_BYTES
                    || remaining < 12u64.saturating_add(payload_len as u64)
                {
                    return Ok(Some(format!(
                        "corrupt OTel WAL frame length {payload_len} at offset {offset} during GDPR verification"
                    )));
                }
                let mut payload = vec![0u8; payload_len];
                reader.read_exact(&mut payload)?;
                if crc32c(&payload) != expected_crc {
                    return Ok(Some(format!(
                        "CRC mismatch in OTel WAL frame at offset {offset} during GDPR verification"
                    )));
                }
                match serde_json::from_slice::<OtelWalRecord>(&payload) {
                    Ok(OtelWalRecord::Spans { spans, .. }) => {
                        for sp in &spans {
                            if span_matches_gdpr(compiled, target_tenant, sp, now_ms) {
                                return Ok(Some(
                                    "matching span still present in otel.wal".into(),
                                ));
                            }
                        }
                    }
                    Ok(OtelWalRecord::Metrics { points, .. }) => {
                        for pt in &points {
                            if metric_matches_gdpr(compiled, target_tenant, pt, now_ms) {
                                return Ok(Some(
                                    "matching metric still present in otel.wal".into(),
                                ));
                            }
                        }
                    }
                    Err(err) => {
                        return Ok(Some(format!(
                            "corrupt JSON in OTel WAL frame at offset {offset} during GDPR verification: {err}"
                        )));
                    }
                }
                offset += 12 + payload_len as u64;
            }
        }

        // 3. Verify active local span & metric segments + empty pending delete obligations.
        let span_manifest: SpanManifest =
            read_manifest_or_default(&self.spans_dir.join("manifest.json"))?;
        if !span_manifest.pending_gdpr_local_deletes.is_empty()
            || !span_manifest.pending_gdpr_remote_deletes.is_empty()
        {
            return Ok(Some(
                "pending span GDPR predecessor deletions remain".into(),
            ));
        }
        if has_rules {
            for seg in &span_manifest.segments {
                if !otel_segment_matches_tenant(&seg.tenants, target_tenant) {
                    continue;
                }
                let seg_path = self.spans_dir.join(&seg.file_name);
                let rows = read_span_segment_rows_for_compaction(&seg_path, seg)?;
                for sp in &rows {
                    if span_matches_gdpr(compiled, target_tenant, sp, seg.created_at_ms) {
                        return Ok(Some(format!(
                            "matching span still present in segment {}",
                            seg.file_name
                        )));
                    }
                }
            }
        }

        let metric_manifest: MetricManifest =
            read_manifest_or_default(&self.metrics_dir.join("manifest.json"))?;
        if !metric_manifest.pending_gdpr_local_deletes.is_empty()
            || !metric_manifest.pending_gdpr_remote_deletes.is_empty()
        {
            return Ok(Some(
                "pending metric GDPR predecessor deletions remain".into(),
            ));
        }
        if has_rules {
            for seg in &metric_manifest.segments {
                if !otel_segment_matches_tenant(&seg.tenants, target_tenant) {
                    continue;
                }
                let seg_path = self.metrics_dir.join(&seg.file_name);
                let rows = read_metric_segment_rows_for_compaction(&seg_path, seg)?;
                for pt in &rows {
                    if metric_matches_gdpr(compiled, target_tenant, pt, seg.created_at_ms) {
                        return Ok(Some(format!(
                            "matching metric still present in segment {}",
                            seg.file_name
                        )));
                    }
                }
            }
        }

        // 4. Verify zero leftover `.tmp` publication files AND zero unlisted local
        // `.ospan`/`.ometric` orphan files hold matching subject data (Astra P0-09).
        for (label, dir) in [
            ("spans", self.spans_dir.as_path()),
            ("metrics", self.metrics_dir.as_path()),
            ("otel_wal", self.root_dir.join(OTEL_WAL_DIR_NAME).as_path()),
        ] {
            if let Some(tmp_name) = find_leftover_tmp_file_in_dir(dir)? {
                return Ok(Some(format!(
                    "leftover temporary file {tmp_name} still present in OTel {label} directory"
                )));
            }
        }
        if !has_rules {
            return Ok(None);
        }
        let active_span_names: HashSet<&str> = span_manifest
            .segments
            .iter()
            .map(|s| s.file_name.as_str())
            .collect();
        match fs::read_dir(&self.spans_dir) {
            Ok(entries) => {
                for entry_res in entries {
                    let entry = match entry_res {
                        Ok(e) => e,
                        Err(err) => {
                            return Ok(Some(format!(
                                "read directory entry in {} during GDPR verification: {err}",
                                self.spans_dir.display()
                            )));
                        }
                    };
                    let p = entry.path();
                    if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("ospan") {
                        continue;
                    }
                    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if fname.starts_with('.') || active_span_names.contains(fname) {
                        continue;
                    }
                    let (tenants, rows) = match read_span_segment_rows_from_file(&p) {
                        Ok(r) => r,
                        Err(err) => {
                            return Ok(Some(format!(
                                "unreadable unlisted local OTel span orphan {fname}: {err:#}"
                            )));
                        }
                    };
                    if otel_segment_matches_tenant(&tenants, target_tenant) {
                        for sp in &rows {
                            if span_matches_gdpr(compiled, target_tenant, sp, i64::MAX) {
                                return Ok(Some(format!(
                                    "matching span still present in unlisted local orphan {fname}"
                                )));
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Ok(Some(format!(
                    "read OTel spans directory {} during GDPR verification: {err}",
                    self.spans_dir.display()
                )));
            }
        }
        let active_metric_names: HashSet<&str> = metric_manifest
            .segments
            .iter()
            .map(|s| s.file_name.as_str())
            .collect();
        match fs::read_dir(&self.metrics_dir) {
            Ok(entries) => {
                for entry_res in entries {
                    let entry = match entry_res {
                        Ok(e) => e,
                        Err(err) => {
                            return Ok(Some(format!(
                                "read directory entry in {} during GDPR verification: {err}",
                                self.metrics_dir.display()
                            )));
                        }
                    };
                    let p = entry.path();
                    if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("ometric") {
                        continue;
                    }
                    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if fname.starts_with('.') || active_metric_names.contains(fname) {
                        continue;
                    }
                    let (tenants, rows) = match read_metric_segment_rows_from_file(&p) {
                        Ok(r) => r,
                        Err(err) => {
                            return Ok(Some(format!(
                                "unreadable unlisted local OTel metric orphan {fname}: {err:#}"
                            )));
                        }
                    };
                    if otel_segment_matches_tenant(&tenants, target_tenant) {
                        for pt in &rows {
                            if metric_matches_gdpr(compiled, target_tenant, pt, i64::MAX) {
                                return Ok(Some(format!(
                                    "matching metric still present in unlisted local orphan {fname}"
                                )));
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Ok(Some(format!(
                    "read OTel metrics directory {} during GDPR verification: {err}",
                    self.metrics_dir.display()
                )));
            }
        }

        Ok(None)
    }

    // ========================================================================
    // Append Writers (Zstd Columnar Segments + Flocked Atomic Manifest Commit)
    // ========================================================================

    fn write_span_segment_file(&self, spans: Vec<OtelSpanRecord>) -> Result<SpanSegmentMeta> {
        self.write_span_segment_file_with_id(spans, None)
    }

    fn write_span_segment_file_with_id(
        &self,
        mut spans: Vec<OtelSpanRecord>,
        segment_id_override: Option<String>,
    ) -> Result<SpanSegmentMeta> {
        normalize_spans(&mut spans);
        spans.sort_by(|a, b| {
            a.service_name
                .cmp(&b.service_name)
                .then_with(|| a.start_time_ns.cmp(&b.start_time_ns))
                .then_with(|| a.span_id.cmp(&b.span_id))
        });

        let now_ms = Utc::now().timestamp_millis();
        let pid = std::process::id();
        let seq = OTEL_SEG_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let segment_id = match segment_id_override {
            Some(id) if !id.is_empty() && validate_safe_filename(&id).is_ok() => id,
            _ => format!("ospan_{now_ms}_{pid}_{seq:06}"),
        };
        let file_name = format!("{segment_id}.ospan");
        let target_path = self.spans_dir.join(&file_name);

        let mut min_time_ns = i64::MAX;
        let mut max_time_ns = i64::MIN;
        let mut services_set = BTreeSet::new();
        let mut tenants_set = BTreeSet::new();
        let mut seg_trace_hashes = Vec::with_capacity(spans.len());

        for sp in &spans {
            min_time_ns = min_time_ns.min(sp.start_time_ns);
            max_time_ns = max_time_ns.max(sp.end_time_ns.max(sp.start_time_ns));
            if !sp.service_name.is_empty() {
                services_set.insert(sp.service_name.clone());
            }
            tenants_set.insert(sp.tenant_id.clone());
            if !sp.trace_id.is_empty() {
                seg_trace_hashes.push(hash_trace_id(&sp.trace_id));
            }
        }
        // f039: bounded per-segment service list (manifest is rewritten on every flush).
        let services: Vec<String> = cap_name_list(
            services_set,
            MAX_OTEL_SEGMENT_NAME_LIST_ENTRIES,
            MAX_OTEL_SEGMENT_NAME_LIST_BYTES,
        );
        let tenants: Vec<String> = tenants_set.into_iter().collect();
        let seg_filter = FuseFilter::build(seg_trace_hashes);
        let seg_filter_bytes = seg_filter.to_bytes();

        // f013: serialize each row's JSON columns once (clamped per row) and cut chunks by
        // estimated bytes as well as rows, so no chunk exceeds the reader's decompression cap.
        let mut row_json: Vec<[String; 3]> = Vec::with_capacity(spans.len());
        let mut row_bytes: Vec<usize> = Vec::with_capacity(spans.len());
        for sp in &spans {
            let json = [
                bounded_row_json(&sp.attributes, sp.attributes.is_empty(), false)?,
                bounded_row_json(&sp.resource_attributes, sp.resource_attributes.is_empty(), false)?,
                bounded_row_json(&sp.events, sp.events.is_empty(), true)?,
            ];
            row_bytes.push(span_row_bytes(sp, &json));
            row_json.push(json);
        }

        let mut compressed_chunks: Vec<(OtelSpanChunkMeta, Vec<u8>)> = Vec::new();
        for range in byte_bounded_chunk_ranges(&row_bytes, OTEL_SPAN_CHUNK_ROWS) {
            let chunk_slice = &spans[range.clone()];
            let chunk_json = &mut row_json[range];
            let mut c_min = i64::MAX;
            let mut c_max = i64::MIN;
            let mut c_hashes = Vec::with_capacity(chunk_slice.len());
            let mut c_tenants = BTreeSet::new();
            let mut cols = OtelSpanChunkColumns {
                trace_id: Vec::with_capacity(chunk_slice.len()),
                span_id: Vec::with_capacity(chunk_slice.len()),
                parent_span_id: Vec::with_capacity(chunk_slice.len()),
                service_name: Vec::with_capacity(chunk_slice.len()),
                span_name: Vec::with_capacity(chunk_slice.len()),
                span_kind: Vec::with_capacity(chunk_slice.len()),
                start_time_ns: Vec::with_capacity(chunk_slice.len()),
                end_time_ns: Vec::with_capacity(chunk_slice.len()),
                duration_ns: Vec::with_capacity(chunk_slice.len()),
                status_code: Vec::with_capacity(chunk_slice.len()),
                status_message: Vec::with_capacity(chunk_slice.len()),
                http_method: Vec::with_capacity(chunk_slice.len()),
                http_status_code: Vec::with_capacity(chunk_slice.len()),
                http_route: Vec::with_capacity(chunk_slice.len()),
                host_name: Vec::with_capacity(chunk_slice.len()),
                peer_ip: Vec::with_capacity(chunk_slice.len()),
                attributes_json: Vec::with_capacity(chunk_slice.len()),
                resource_attributes_json: Vec::with_capacity(chunk_slice.len()),
                events_json: Vec::with_capacity(chunk_slice.len()),
                tenant_id: Vec::with_capacity(chunk_slice.len()),
            };
            for (sp, json) in chunk_slice.iter().zip(chunk_json.iter_mut()) {
                c_min = c_min.min(sp.start_time_ns);
                c_max = c_max.max(sp.end_time_ns.max(sp.start_time_ns));
                c_tenants.insert(sp.tenant_id.clone());
                if !sp.trace_id.is_empty() {
                    c_hashes.push(hash_trace_id(&sp.trace_id));
                }
                cols.trace_id.push(sp.trace_id.clone());
                cols.span_id.push(sp.span_id.clone());
                cols.parent_span_id.push(sp.parent_span_id.clone());
                cols.service_name.push(sp.service_name.clone());
                cols.span_name.push(sp.span_name.clone());
                cols.span_kind.push(sp.span_kind.clone());
                cols.start_time_ns.push(sp.start_time_ns);
                cols.end_time_ns.push(sp.end_time_ns);
                cols.duration_ns.push(sp.duration_ns);
                cols.status_code.push(sp.status_code.clone());
                cols.status_message.push(sp.status_message.clone());
                cols.http_method.push(sp.http_method.clone());
                cols.http_status_code.push(sp.http_status_code);
                cols.http_route.push(sp.http_route.clone());
                cols.host_name.push(sp.host_name.clone());
                cols.peer_ip.push(sp.peer_ip.clone());
                cols.attributes_json.push(std::mem::take(&mut json[0]));
                cols.resource_attributes_json
                    .push(std::mem::take(&mut json[1]));
                cols.events_json.push(std::mem::take(&mut json[2]));
                cols.tenant_id.push(sp.tenant_id.clone());
            }

            let raw = bincode::serialize(&cols).context("serialize OtelSpanChunkColumns")?;
            ensure_chunk_readable("span", raw.len())?;
            let compressed = zstd::bulk::compress(&raw, DEFAULT_ZSTD_LEVEL)
                .context("zstd compress span chunk")?;
            let chunk_filter = FuseFilter::build(c_hashes);
            let meta = OtelSpanChunkMeta {
                offset: 0,
                compressed_len: compressed.len() as u32,
                uncompressed_len: raw.len() as u32,
                row_count: chunk_slice.len() as u32,
                min_time_ns: c_min,
                max_time_ns: c_max,
                min_service: chunk_slice
                    .first()
                    .map(|s| clamp_chunk_min_service(&s.service_name))
                    .unwrap_or_default(),
                max_service: chunk_slice
                    .last()
                    .map(|s| clamp_chunk_max_service(&s.service_name))
                    .unwrap_or_default(),
                trace_id_filter_bytes: chunk_filter.to_bytes(),
                tenants: c_tenants.into_iter().collect(),
            };
            compressed_chunks.push((meta, compressed));
        }

        let mut rel_offset = 0u64;
        let mut header_chunks = Vec::with_capacity(compressed_chunks.len());
        for (meta, payload) in &mut compressed_chunks {
            meta.offset = rel_offset;
            rel_offset = rel_offset.saturating_add(payload.len() as u64);
            header_chunks.push(meta.clone());
        }

        let header = OtelSpanSegmentHeader {
            segment_id: segment_id.clone(),
            row_count: spans.len() as u64,
            min_time_ns,
            max_time_ns,
            services: services.clone(),
            tenants: tenants.clone(),
            trace_id_filter_bytes: seg_filter_bytes,
            chunks: header_chunks,
        };
        let header_raw = bincode::serialize(&header).context("serialize OtelSpanSegmentHeader")?;
        if header_raw.len() > MAX_OTEL_HEADER_BYTES {
            bail!(
                "OTel span segment header is {} bytes, over the reader cap {MAX_OTEL_HEADER_BYTES}",
                header_raw.len()
            );
        }
        let header_zstd = zstd::bulk::compress(&header_raw, DEFAULT_ZSTD_LEVEL)
            .context("zstd compress span header")?;

        let total_len = 8 + 4 + 4 + header_zstd.len() + rel_offset as usize;
        let mut file_bytes_buf = Vec::with_capacity(total_len);
        file_bytes_buf.extend_from_slice(&OTEL_SPAN_SEG_MAGIC);
        file_bytes_buf.extend_from_slice(&OTEL_SEG_FORMAT_VERSION.to_le_bytes());
        file_bytes_buf.extend_from_slice(&(header_zstd.len() as u32).to_le_bytes());
        file_bytes_buf.extend_from_slice(&header_zstd);
        for (_, payload) in &compressed_chunks {
            file_bytes_buf.extend_from_slice(payload);
        }

        atomic_write_bytes(&target_path, &file_bytes_buf)?;

        Ok(SpanSegmentMeta {
            segment_id,
            file_name,
            row_count: spans.len() as u64,
            min_time_ns,
            max_time_ns,
            services,
            tenants,
            file_bytes: file_bytes_buf.len() as u64,
            created_at_ms: now_ms,
        })
    }

    /// Persist a batch of spans as a new sorted, Zstd-compressed `.ospan` segment and commit
    /// atomically under cross-process advisory `flock` to `<data_dir>/otel/spans/manifest.json`.
    pub fn append_spans(&self, spans: Vec<OtelSpanRecord>) -> Result<Option<SpanSegmentMeta>> {
        match self.append_spans_inner(spans, None, &[], &[], false, None)? {
            FlushAppendOutcome::Committed(meta) => Ok(meta),
            FlushAppendOutcome::AbortedStaleGdpr => Ok(None),
        }
    }

    /// Idempotent batch-level span commit for WAL-backed flushes (Astra P0-09, P1-18, P1-26, R2-02):
    /// filters out any `WalFrameBatch` whose `wal_seq` is already committed in `spans/manifest.json`
    /// (for instance when a previous flush renamed `manifest.json` before `sync_dir` failed) and
    /// ensures `sync_dir(&self.spans_dir)` succeeds before acknowledging commit and retiring WAL.
    fn append_span_batches_inner(
        &self,
        mut batches: Vec<WalFrameBatch<OtelSpanRecord>>,
        flush_id: Option<u64>,
        expected_gdpr_gen: Option<u64>,
    ) -> Result<FlushAppendOutcome<SpanSegmentMeta>> {
        self.ensure_writable()?;
        if batches.iter().all(|b| b.rows.is_empty()) {
            return Ok(FlushAppendOutcome::Committed(None));
        }
        let had_wal_seqs = batches.iter().any(|b| b.wal_seq.is_some());
        if had_wal_seqs {
            let _gdpr_gate = self.gdpr_commit_gate.read().unwrap_or_else(|e| e.into_inner());
            if let Some(expected) = expected_gdpr_gen {
                if self.gdpr_erasure_generation.load(AtomicOrdering::Acquire) != expected {
                    return Ok(FlushAppendOutcome::AbortedStaleGdpr);
                }
            }
            let manifest_path = self.spans_dir.join("manifest.json");
            let pre_manifest: SpanManifest = read_manifest_or_default(&manifest_path)?;
            batches.retain(|b| {
                !b.rows.is_empty()
                    && b.wal_seq.is_none_or(|seq| {
                        !wal_seq_committed_in(
                            pre_manifest.committed_wal_seq_through,
                            &pre_manifest.committed_wal_seq_ranges,
                            seq,
                        )
                    })
            });
            if batches.is_empty() {
                // Every WAL batch was already written to `manifest.json` (e.g. prior flush
                // renamed `manifest.json` before `sync_dir` failed): durably sync `spans/` now
                // so the previously-renamed manifest is crash-safe before WAL retirement!
                let meta = {
                    let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let _flock = ManifestFileLock::acquire(&self.spans_dir)?;
                    if let Some(expected) = expected_gdpr_gen {
                        if self.gdpr_erasure_generation.load(AtomicOrdering::Acquire) != expected {
                            return Ok(FlushAppendOutcome::AbortedStaleGdpr);
                        }
                    }
                    sync_dir(&self.spans_dir)?;
                    let latest: SpanManifest = read_manifest_or_default(&manifest_path)?;
                    if let Some(fid) = flush_id {
                        let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) =
                            pg.flushing_spans.iter_mut().find(|b| b.flush_id == fid)
                        {
                            entry.committed_gen = Some(latest.generation);
                        }
                    }
                    latest.segments.last().cloned()
                };
                self.refresh_if_changed()?;
                if let Err(err) = self.replicate_to_object_store_locked() {
                    tracing::warn!(
                        error = %err,
                        "Immediate OTel segment ObjectStore replication failed; will retry on flush_and_maintain"
                    );
                }
                return Ok(FlushAppendOutcome::Committed(meta));
            }
        }
        let total_rows: usize = batches.iter().map(|b| b.rows.len()).sum();
        let mut spans = Vec::with_capacity(total_rows);
        let mut wal_seqs = Vec::with_capacity(batches.len());
        let mut wal_frame_ids = Vec::with_capacity(batches.len());
        for b in batches {
            if let Some(seq) = b.wal_seq {
                wal_seqs.push(seq);
                if let Some(crc) = b.wal_frame_crc {
                    wal_frame_ids.push(CommittedWalFrameId {
                        seq,
                        wal_writer_epoch: b.wal_writer_epoch,
                        wal_gen: b.wal_gen,
                        crc32c: crc,
                    });
                }
            }
            spans.extend(b.rows);
        }
        self.append_spans_inner(
            spans,
            flush_id,
            &wal_seqs,
            &wal_frame_ids,
            false,
            expected_gdpr_gen,
        )
    }

    fn append_spans_inner(
        &self,
        spans: Vec<OtelSpanRecord>,
        flush_id: Option<u64>,
        wal_seqs: &[u64],
        wal_frame_ids: &[CommittedWalFrameId],
        is_replay: bool,
        expected_gdpr_gen: Option<u64>,
    ) -> Result<FlushAppendOutcome<SpanSegmentMeta>> {
        self.ensure_writable()?;
        if spans.is_empty() {
            return Ok(FlushAppendOutcome::Committed(None));
        }
        // Astra P0-09: hold the shared read lock on `gdpr_commit_gate` across segment write,
        // manifest commit, and immediate replication, and re-check `gdpr_erasure_generation`
        // BEFORE writing any bytes AND under `write_lock` so a paused flush worker holding a
        // pre-erasure batch copy can NEVER write or commit erased rows.
        let _gdpr_gate = self.gdpr_commit_gate.read().unwrap_or_else(|e| e.into_inner());
        if let Some(expected) = expected_gdpr_gen {
            if self.gdpr_erasure_generation.load(AtomicOrdering::Acquire) != expected {
                return Ok(FlushAppendOutcome::AbortedStaleGdpr);
            }
        }
        // R3-a5-5: one segment per tenant. A mixed [A, B] segment was charged to its heaviest
        // tenant by the fair byte cap, so A's flood evicted B's trace with it.
        let mut by_tenant: BTreeMap<String, Vec<OtelSpanRecord>> = BTreeMap::new();
        for sp in spans {
            by_tenant.entry(sp.tenant_id.clone()).or_default().push(sp);
        }
        let mut metas = Vec::with_capacity(by_tenant.len());
        for (_, group) in by_tenant {
            metas.push(self.write_span_segment_file(group)?);
        }
        let meta = metas.last().cloned().expect("at least one tenant group");

        {
            let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _flock = ManifestFileLock::acquire(&self.spans_dir)?;
            if let Some(expected) = expected_gdpr_gen {
                if self.gdpr_erasure_generation.load(AtomicOrdering::Acquire) != expected {
                    for m in &metas {
                        let _ = fs::remove_file(self.spans_dir.join(&m.file_name));
                    }
                    return Ok(FlushAppendOutcome::AbortedStaleGdpr);
                }
            }
            let manifest_path = self.spans_dir.join("manifest.json");
            let mut manifest: SpanManifest = read_manifest_or_default(&manifest_path)?;
            let next_gen = manifest.generation.saturating_add(1);
            manifest.generation = next_gen;
            manifest.segments.extend(metas);
            let wal_gen = self.wal_generation.load(AtomicOrdering::Acquire);
            let retired_floor = self.retired_span_seq_floor.load(AtomicOrdering::Acquire);
            let batch_max_epoch = wal_frame_ids
                .iter()
                .map(|f| f.wal_writer_epoch)
                .max()
                .unwrap_or(0);
            manifest.wal_generation = manifest.wal_generation.max(wal_gen);
            if is_replay {
                manifest.wal_writer_epoch = manifest.wal_writer_epoch.max(batch_max_epoch);
            } else {
                let live_epoch = self.wal_writer_epoch.load(AtomicOrdering::Acquire);
                manifest.wal_writer_epoch = manifest
                    .wal_writer_epoch
                    .max(live_epoch)
                    .max(batch_max_epoch);
            }
            // Astra P1-26 + R2-02: record committed WAL sequence ranges AND exact
            // `(seq, wal_writer_epoch, crc32c)` frame identities atomically in the manifest.
            insert_wal_seqs_with_floor(
                &mut manifest.committed_wal_seq_ranges,
                &mut manifest.committed_wal_seq_through,
                &mut manifest.last_wal_seq,
                wal_seqs,
                retired_floor,
            );
            insert_wal_frame_crcs(
                &mut manifest.committed_wal_frame_crcs,
                wal_frame_ids,
                if is_replay { None } else { Some(retired_floor) },
            );
            let bytes = serde_json::to_vec(&manifest)?;
            atomic_write_bytes(&manifest_path, &bytes)?;
            // Mark `committed_gen` ONLY AFTER durable manifest rename + dir fsync succeeded.
            if let Some(fid) = flush_id {
                let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = pg.flushing_spans.iter_mut().find(|b| b.flush_id == fid) {
                    entry.committed_gen = Some(next_gen);
                }
            }
        }

        self.refresh_if_changed()?;
        if let Err(err) = self.replicate_to_object_store_locked() {
            tracing::warn!(
                error = %err,
                "Immediate OTel segment ObjectStore replication failed; will retry on flush_and_maintain"
            );
        }
        Ok(FlushAppendOutcome::Committed(Some(meta)))
    }

    fn write_metric_segment_file(&self, points: Vec<OtelMetricPoint>) -> Result<MetricSegmentMeta> {
        self.write_metric_segment_file_with_id(points, None)
    }

    fn write_metric_segment_file_with_id(
        &self,
        mut points: Vec<OtelMetricPoint>,
        segment_id_override: Option<String>,
    ) -> Result<MetricSegmentMeta> {
        normalize_metrics(&mut points);
        points.sort_by(|a, b| {
            a.metric_name
                .cmp(&b.metric_name)
                .then_with(|| a.service_name.cmp(&b.service_name))
                .then_with(|| a.timestamp_ms.cmp(&b.timestamp_ms))
        });

        let now_ms = Utc::now().timestamp_millis();
        let pid = std::process::id();
        let seq = OTEL_SEG_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let segment_id = match segment_id_override {
            Some(id) if !id.is_empty() && validate_safe_filename(&id).is_ok() => id,
            _ => format!("ometric_{now_ms}_{pid}_{seq:06}"),
        };
        let file_name = format!("{segment_id}.ometric");
        let target_path = self.metrics_dir.join(&file_name);

        let mut min_time_ms = i64::MAX;
        let mut max_time_ms = i64::MIN;
        let mut names_set = BTreeSet::new();
        let mut services_set = BTreeSet::new();
        let mut hosts_set = BTreeSet::new();
        let mut tenants_set = BTreeSet::new();

        for pt in &points {
            min_time_ms = min_time_ms.min(pt.timestamp_ms);
            max_time_ms = max_time_ms.max(pt.timestamp_ms);
            if !pt.metric_name.is_empty() {
                names_set.insert(pt.metric_name.clone());
            }
            if !pt.service_name.is_empty() {
                services_set.insert(pt.service_name.clone());
            }
            if let Some(h) = pt.resolved_host_name() {
                hosts_set.insert(h);
            }
            tenants_set.insert(pt.tenant_id.clone());
        }
        // f039: bounded per-segment name lists. `metric_names` / `services` land in the manifest,
        // which is rewritten on every flush; an overflowed list carries a sentinel that makes
        // pruning conservative (never a false negative).
        let metric_names: Vec<String> = cap_name_list(
            names_set,
            MAX_OTEL_SEGMENT_NAME_LIST_ENTRIES,
            MAX_OTEL_SEGMENT_NAME_LIST_BYTES,
        );
        let services: Vec<String> = cap_name_list(
            services_set,
            MAX_OTEL_SEGMENT_NAME_LIST_ENTRIES,
            MAX_OTEL_SEGMENT_NAME_LIST_BYTES,
        );
        let hosts: Vec<String> = cap_name_list(
            hosts_set,
            MAX_OTEL_SEGMENT_NAME_LIST_ENTRIES,
            MAX_OTEL_SEGMENT_NAME_LIST_BYTES,
        );
        let tenants: Vec<String> = tenants_set.into_iter().collect();

        // f013: per-row JSON once (clamped) + byte-bounded chunk cuts.
        let mut row_json: Vec<[String; 2]> = Vec::with_capacity(points.len());
        let mut row_bytes: Vec<usize> = Vec::with_capacity(points.len());
        for pt in &points {
            let json = [
                bounded_row_json(&pt.attributes, pt.attributes.is_empty(), false)?,
                bounded_row_json(&pt.resource_attributes, pt.resource_attributes.is_empty(), false)?,
            ];
            row_bytes.push(metric_row_bytes(pt, &json));
            row_json.push(json);
        }

        let mut compressed_chunks: Vec<(OtelMetricChunkMeta, Vec<u8>)> = Vec::new();
        for range in byte_bounded_chunk_ranges(&row_bytes, OTEL_METRIC_CHUNK_ROWS) {
            let chunk_slice = &points[range.clone()];
            let chunk_json = &mut row_json[range];
            let mut c_min = i64::MAX;
            let mut c_max = i64::MIN;
            let mut c_names = BTreeSet::new();
            let mut c_svcs = BTreeSet::new();
            let mut c_tenants = BTreeSet::new();
            let mut cols = OtelMetricChunkColumns {
                metric_name: Vec::with_capacity(chunk_slice.len()),
                metric_type: Vec::with_capacity(chunk_slice.len()),
                service_name: Vec::with_capacity(chunk_slice.len()),
                host_name: Vec::with_capacity(chunk_slice.len()),
                timestamp_ms: Vec::with_capacity(chunk_slice.len()),
                value_f64: Vec::with_capacity(chunk_slice.len()),
                count: Vec::with_capacity(chunk_slice.len()),
                sum: Vec::with_capacity(chunk_slice.len()),
                unit: Vec::with_capacity(chunk_slice.len()),
                attributes_json: Vec::with_capacity(chunk_slice.len()),
                resource_attributes_json: Vec::with_capacity(chunk_slice.len()),
                aggregation_temporality: Vec::with_capacity(chunk_slice.len()),
                bucket_counts: Vec::with_capacity(chunk_slice.len()),
                explicit_bounds: Vec::with_capacity(chunk_slice.len()),
                tenant_id: Vec::with_capacity(chunk_slice.len()),
            };
            for (pt, json) in chunk_slice.iter().zip(chunk_json.iter_mut()) {
                c_min = c_min.min(pt.timestamp_ms);
                c_max = c_max.max(pt.timestamp_ms);
                if !pt.metric_name.is_empty() {
                    c_names.insert(pt.metric_name.clone());
                }
                if !pt.service_name.is_empty() {
                    c_svcs.insert(pt.service_name.clone());
                }
                c_tenants.insert(pt.tenant_id.clone());
                cols.metric_name.push(pt.metric_name.clone());
                cols.metric_type.push(pt.metric_type.clone());
                cols.service_name.push(pt.service_name.clone());
                cols.host_name.push(pt.host_name.clone());
                cols.timestamp_ms.push(pt.timestamp_ms);
                cols.value_f64.push(pt.value_f64);
                cols.count.push(pt.count);
                cols.sum.push(pt.sum);
                cols.unit.push(pt.unit.clone());
                cols.attributes_json.push(std::mem::take(&mut json[0]));
                cols.resource_attributes_json
                    .push(std::mem::take(&mut json[1]));
                cols.aggregation_temporality
                    .push(pt.aggregation_temporality);
                cols.bucket_counts.push(pt.bucket_counts.clone());
                cols.explicit_bounds.push(pt.explicit_bounds.clone());
                cols.tenant_id.push(pt.tenant_id.clone());
            }

            let raw = bincode::serialize(&cols).context("serialize OtelMetricChunkColumns")?;
            ensure_chunk_readable("metric", raw.len())?;
            let compressed = zstd::bulk::compress(&raw, DEFAULT_ZSTD_LEVEL)
                .context("zstd compress metric chunk")?;
            let meta = OtelMetricChunkMeta {
                offset: 0,
                compressed_len: compressed.len() as u32,
                uncompressed_len: raw.len() as u32,
                row_count: chunk_slice.len() as u32,
                min_time_ms: c_min,
                max_time_ms: c_max,
                metric_names: cap_name_list(
                    c_names,
                    MAX_OTEL_CHUNK_NAME_LIST_ENTRIES,
                    MAX_OTEL_CHUNK_NAME_LIST_BYTES,
                ),
                services: cap_name_list(
                    c_svcs,
                    MAX_OTEL_CHUNK_NAME_LIST_ENTRIES,
                    MAX_OTEL_CHUNK_NAME_LIST_BYTES,
                ),
                tenants: c_tenants.into_iter().collect(),
            };
            compressed_chunks.push((meta, compressed));
        }

        let mut rel_offset = 0u64;
        let mut header_chunks = Vec::with_capacity(compressed_chunks.len());
        for (meta, payload) in &mut compressed_chunks {
            meta.offset = rel_offset;
            rel_offset = rel_offset.saturating_add(payload.len() as u64);
            header_chunks.push(meta.clone());
        }

        let mut header = OtelMetricSegmentHeader {
            segment_id: segment_id.clone(),
            row_count: points.len() as u64,
            min_time_ms,
            max_time_ms,
            metric_names: metric_names.clone(),
            services: services.clone(),
            hosts,
            tenants: tenants.clone(),
            chunks: header_chunks,
        };
        let mut header_raw =
            bincode::serialize(&header).context("serialize OtelMetricSegmentHeader")?;
        if header_raw.len() > MAX_OTEL_HEADER_BYTES / 2 {
            // f013: degrade per-chunk name lists to the overflow sentinel (pruning falls back to
            // the segment lists) before ever emitting a header the reader would reject.
            for c in &mut header.chunks {
                c.metric_names = vec![OTEL_NAME_LIST_OVERFLOW.to_string()];
                c.services = vec![OTEL_NAME_LIST_OVERFLOW.to_string()];
            }
            header_raw = bincode::serialize(&header).context("serialize OtelMetricSegmentHeader")?;
        }
        if header_raw.len() > MAX_OTEL_HEADER_BYTES {
            bail!(
                "OTel metric segment header is {} bytes, over the reader cap {MAX_OTEL_HEADER_BYTES}",
                header_raw.len()
            );
        }
        let header_zstd = zstd::bulk::compress(&header_raw, DEFAULT_ZSTD_LEVEL)
            .context("zstd compress metric header")?;

        let total_len = 8 + 4 + 4 + header_zstd.len() + rel_offset as usize;
        let mut file_bytes_buf = Vec::with_capacity(total_len);
        file_bytes_buf.extend_from_slice(&OTEL_METRIC_SEG_MAGIC);
        file_bytes_buf.extend_from_slice(&OTEL_SEG_FORMAT_VERSION.to_le_bytes());
        file_bytes_buf.extend_from_slice(&(header_zstd.len() as u32).to_le_bytes());
        file_bytes_buf.extend_from_slice(&header_zstd);
        for (_, payload) in &compressed_chunks {
            file_bytes_buf.extend_from_slice(payload);
        }

        atomic_write_bytes(&target_path, &file_bytes_buf)?;

        Ok(MetricSegmentMeta {
            segment_id,
            file_name,
            row_count: points.len() as u64,
            min_time_ms,
            max_time_ms,
            metric_names,
            services,
            tenants,
            file_bytes: file_bytes_buf.len() as u64,
            created_at_ms: now_ms,
        })
    }

    /// Persist a batch of metric data points as a new sorted, Zstd-compressed `.ometric` segment
    /// and commit atomically under cross-process advisory `flock` to `<data_dir>/otel/metrics/manifest.json`.
    pub fn append_metrics(&self, points: Vec<OtelMetricPoint>) -> Result<Option<MetricSegmentMeta>> {
        match self.append_metrics_inner(points, None, &[], &[], false, None)? {
            FlushAppendOutcome::Committed(meta) => Ok(meta),
            FlushAppendOutcome::AbortedStaleGdpr => Ok(None),
        }
    }

    /// Idempotent batch-level metric commit for WAL-backed flushes (Astra P0-09, P1-18, P1-26, R2-02):
    /// filters out any `WalFrameBatch` whose `wal_seq` is already committed in
    /// `metrics/manifest.json` and durably syncs `metrics/` before WAL retirement.
    fn append_metric_batches_inner(
        &self,
        mut batches: Vec<WalFrameBatch<OtelMetricPoint>>,
        flush_id: Option<u64>,
        expected_gdpr_gen: Option<u64>,
    ) -> Result<FlushAppendOutcome<MetricSegmentMeta>> {
        self.ensure_writable()?;
        if batches.iter().all(|b| b.rows.is_empty()) {
            return Ok(FlushAppendOutcome::Committed(None));
        }
        let had_wal_seqs = batches.iter().any(|b| b.wal_seq.is_some());
        if had_wal_seqs {
            let _gdpr_gate = self.gdpr_commit_gate.read().unwrap_or_else(|e| e.into_inner());
            if let Some(expected) = expected_gdpr_gen {
                if self.gdpr_erasure_generation.load(AtomicOrdering::Acquire) != expected {
                    return Ok(FlushAppendOutcome::AbortedStaleGdpr);
                }
            }
            let manifest_path = self.metrics_dir.join("manifest.json");
            let pre_manifest: MetricManifest = read_manifest_or_default(&manifest_path)?;
            batches.retain(|b| {
                !b.rows.is_empty()
                    && b.wal_seq.is_none_or(|seq| {
                        !wal_seq_committed_in(
                            pre_manifest.committed_wal_seq_through,
                            &pre_manifest.committed_wal_seq_ranges,
                            seq,
                        )
                    })
            });
            if batches.is_empty() {
                let meta = {
                    let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let _flock = ManifestFileLock::acquire(&self.metrics_dir)?;
                    if let Some(expected) = expected_gdpr_gen {
                        if self.gdpr_erasure_generation.load(AtomicOrdering::Acquire) != expected {
                            return Ok(FlushAppendOutcome::AbortedStaleGdpr);
                        }
                    }
                    sync_dir(&self.metrics_dir)?;
                    let latest: MetricManifest = read_manifest_or_default(&manifest_path)?;
                    if let Some(fid) = flush_id {
                        let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) =
                            pg.flushing_metrics.iter_mut().find(|b| b.flush_id == fid)
                        {
                            entry.committed_gen = Some(latest.generation);
                        }
                    }
                    latest.segments.last().cloned()
                };
                self.refresh_if_changed()?;
                if let Err(err) = self.replicate_to_object_store_locked() {
                    tracing::warn!(
                        error = %err,
                        "Immediate OTel segment ObjectStore replication failed; will retry on flush_and_maintain"
                    );
                }
                return Ok(FlushAppendOutcome::Committed(meta));
            }
        }
        let total_rows: usize = batches.iter().map(|b| b.rows.len()).sum();
        let mut points = Vec::with_capacity(total_rows);
        let mut wal_seqs = Vec::with_capacity(batches.len());
        let mut wal_frame_ids = Vec::with_capacity(batches.len());
        for b in batches {
            if let Some(seq) = b.wal_seq {
                wal_seqs.push(seq);
                if let Some(crc) = b.wal_frame_crc {
                    wal_frame_ids.push(CommittedWalFrameId {
                        seq,
                        wal_writer_epoch: b.wal_writer_epoch,
                        wal_gen: b.wal_gen,
                        crc32c: crc,
                    });
                }
            }
            points.extend(b.rows);
        }
        self.append_metrics_inner(
            points,
            flush_id,
            &wal_seqs,
            &wal_frame_ids,
            false,
            expected_gdpr_gen,
        )
    }

    fn append_metrics_inner(
        &self,
        points: Vec<OtelMetricPoint>,
        flush_id: Option<u64>,
        wal_seqs: &[u64],
        wal_frame_ids: &[CommittedWalFrameId],
        is_replay: bool,
        expected_gdpr_gen: Option<u64>,
    ) -> Result<FlushAppendOutcome<MetricSegmentMeta>> {
        self.ensure_writable()?;
        if points.is_empty() {
            return Ok(FlushAppendOutcome::Committed(None));
        }
        let _gdpr_gate = self.gdpr_commit_gate.read().unwrap_or_else(|e| e.into_inner());
        if let Some(expected) = expected_gdpr_gen {
            if self.gdpr_erasure_generation.load(AtomicOrdering::Acquire) != expected {
                return Ok(FlushAppendOutcome::AbortedStaleGdpr);
            }
        }
        // R3-a5-5: one segment per tenant, as for spans.
        let mut by_tenant: BTreeMap<String, Vec<OtelMetricPoint>> = BTreeMap::new();
        for pt in points {
            by_tenant.entry(pt.tenant_id.clone()).or_default().push(pt);
        }
        let mut metas = Vec::with_capacity(by_tenant.len());
        for (_, group) in by_tenant {
            metas.push(self.write_metric_segment_file(group)?);
        }
        let meta = metas.last().cloned().expect("at least one tenant group");

        {
            let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _flock = ManifestFileLock::acquire(&self.metrics_dir)?;
            if let Some(expected) = expected_gdpr_gen {
                if self.gdpr_erasure_generation.load(AtomicOrdering::Acquire) != expected {
                    for m in &metas {
                        let _ = fs::remove_file(self.metrics_dir.join(&m.file_name));
                    }
                    return Ok(FlushAppendOutcome::AbortedStaleGdpr);
                }
            }
            let manifest_path = self.metrics_dir.join("manifest.json");
            let mut manifest: MetricManifest = read_manifest_or_default(&manifest_path)?;
            let next_gen = manifest.generation.saturating_add(1);
            manifest.generation = next_gen;
            manifest.segments.extend(metas);
            let wal_gen = self.wal_generation.load(AtomicOrdering::Acquire);
            let retired_floor = self.retired_metric_seq_floor.load(AtomicOrdering::Acquire);
            let batch_max_epoch = wal_frame_ids
                .iter()
                .map(|f| f.wal_writer_epoch)
                .max()
                .unwrap_or(0);
            manifest.wal_generation = manifest.wal_generation.max(wal_gen);
            if is_replay {
                manifest.wal_writer_epoch = manifest.wal_writer_epoch.max(batch_max_epoch);
            } else {
                let live_epoch = self.wal_writer_epoch.load(AtomicOrdering::Acquire);
                manifest.wal_writer_epoch = manifest
                    .wal_writer_epoch
                    .max(live_epoch)
                    .max(batch_max_epoch);
            }
            // Astra P1-26 + R2-02: record committed WAL sequence ranges AND exact
            // `(seq, wal_writer_epoch, crc32c)` frame identities atomically in the manifest.
            insert_wal_seqs_with_floor(
                &mut manifest.committed_wal_seq_ranges,
                &mut manifest.committed_wal_seq_through,
                &mut manifest.last_wal_seq,
                wal_seqs,
                retired_floor,
            );
            insert_wal_frame_crcs(
                &mut manifest.committed_wal_frame_crcs,
                wal_frame_ids,
                if is_replay { None } else { Some(retired_floor) },
            );
            let bytes = serde_json::to_vec(&manifest)?;
            atomic_write_bytes(&manifest_path, &bytes)?;
            // Mark `committed_gen` ONLY AFTER durable manifest rename + dir fsync succeeded.
            if let Some(fid) = flush_id {
                let mut pg = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = pg.flushing_metrics.iter_mut().find(|b| b.flush_id == fid) {
                    entry.committed_gen = Some(next_gen);
                }
            }
        }

        self.refresh_if_changed()?;
        if let Err(err) = self.replicate_to_object_store_locked() {
            tracing::warn!(
                error = %err,
                "Immediate OTel segment ObjectStore replication failed; will retry on flush_and_maintain"
            );
        }
        Ok(FlushAppendOutcome::Committed(Some(meta)))
    }

    // ========================================================================
    // Query APIs — Traces & Services (Tenant-Scoped + Pending Buffer Aware)
    // ========================================================================

    /// Sub-ms trace waterfall lookup using segment + chunk `BinaryFuse8` filters.
    ///
    /// Returns `(spans_ordered_by_start_time_asc, truncated)` where `spans` is capped at `cap`
    /// (e.g. `100_000`) and `truncated` is `true` if more than `cap` spans existed.
    pub fn get_trace(&self, trace_id: &str, cap: usize) -> Result<(Vec<OtelSpanRecord>, bool)> {
        self.get_trace_for_tenant(None, trace_id, cap)
    }

    /// Tenant-scoped variant of [`Self::get_trace`]. When `tenant_id` is `Some`, strictly returns
    /// spans stamped with that tenant (P1-6). Enforces [`DEFAULT_OTEL_SCAN_MAX_BYTES`] (`128 MiB`)
    /// cumulative heap budget in addition to `cap`.
    pub fn get_trace_for_tenant(
        &self,
        tenant_id: Option<&str>,
        trace_id: &str,
        cap: usize,
    ) -> Result<(Vec<OtelSpanRecord>, bool)> {
        self.get_trace_for_tenant_with_byte_cap(
            tenant_id,
            trace_id,
            cap,
            DEFAULT_OTEL_SCAN_MAX_BYTES,
        )
    }

    pub(crate) fn get_trace_for_tenant_with_byte_cap(
        &self,
        tenant_id: Option<&str>,
        trace_id: &str,
        cap: usize,
        max_bytes: usize,
    ) -> Result<(Vec<OtelSpanRecord>, bool)> {
        self.refresh_if_changed()?;
        let target = trace_id.trim().to_ascii_lowercase();
        if target.is_empty() {
            return Ok((Vec::new(), false));
        }
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let target_hash = hash_trace_id(&target);
        let snap = self.snapshot.load();
        let pending = self.pending_spans_snapshot(snap.span_generation, tenant_filter);
        let cap = cap.max(1);
        let max_bytes = max_bytes.max(1);

        let mut matched: Vec<OtelSpanRecord> = Vec::new();
        let mut matched_bytes: usize = 0;
        let mut truncated = false;

        'seg_loop: for seg in &snap.span_segments {
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            let open_seg = match self.load_open_span_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment header during get_trace"
                    );
                    continue;
                }
            };
            if !open_seg.trace_filter.contains_hash(target_hash) {
                continue;
            }
            let matching_chunks: Vec<&OpenSpanChunkMeta> = open_seg
                .chunks
                .iter()
                .filter(|c| {
                    tenants_allow(&c.tenants, tenant_filter)
                        && c.trace_filter.contains_hash(target_hash)
                })
                .collect();
            if matching_chunks.is_empty() {
                continue;
            }
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_SPAN_SEG_MAGIC) {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment during get_trace"
                    );
                    continue;
                }
            };
            for cmeta in matching_chunks {
                let chunk_spans = match reader.read_span_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel span chunk during get_trace"
                        );
                        continue;
                    }
                };
                for sp in chunk_spans {
                    if sp.trace_id == target
                        && record_matches_tenant(&sp.tenant_id, tenant_filter)
                    {
                        let sp_bytes = estimate_span_heap_bytes(&sp);
                        if matched.len() >= cap
                            || (!matched.is_empty()
                                && matched_bytes.saturating_add(sp_bytes) > max_bytes)
                        {
                            truncated = true;
                            break 'seg_loop;
                        }
                        matched_bytes = matched_bytes.saturating_add(sp_bytes);
                        matched.push(sp);
                    }
                }
            }
        }

        if !truncated {
            for sp in pending {
                if sp.trace_id == target {
                    let sp_bytes = estimate_span_heap_bytes(&sp);
                    if matched.len() >= cap
                        || (!matched.is_empty()
                            && matched_bytes.saturating_add(sp_bytes) > max_bytes)
                    {
                        truncated = true;
                        break;
                    }
                    matched_bytes = matched_bytes.saturating_add(sp_bytes);
                    matched.push(sp);
                }
            }
        }

        matched.sort_by(|a, b| {
            a.start_time_ns
                .cmp(&b.start_time_ns)
                .then_with(|| a.span_id.cmp(&b.span_id))
        });
        Ok((matched, truncated))
    }

    /// List recent traces over `[query.start_ns, query.end_ns]`, most recent first.
    pub fn list_traces(&self, query: &OtelTraceListQuery) -> Result<Vec<OtelTraceSummary>> {
        self.list_traces_for_tenant(None, query)
    }

    /// Tenant-scoped variant of [`Self::list_traces`].
    pub fn list_traces_for_tenant(
        &self,
        tenant_id: Option<&str>,
        query: &OtelTraceListQuery,
    ) -> Result<Vec<OtelTraceSummary>> {
        self.list_traces_for_tenant_with_map_cap(
            tenant_id,
            query,
            MAX_TRACE_LIST_MAP_ENTRIES,
            MAX_TRACE_LIST_KEEP_ENTRIES,
        )
    }

    pub(crate) fn list_traces_for_tenant_with_map_cap(
        &self,
        tenant_id: Option<&str>,
        query: &OtelTraceListQuery,
        map_cap: usize,
        keep_cap: usize,
    ) -> Result<Vec<OtelTraceSummary>> {
        self.refresh_if_changed()?;
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let snap = self.snapshot.load();
        let pending = self.pending_spans_snapshot(snap.span_generation, tenant_filter);
        let limit = query.limit.unwrap_or(200).clamp(1, 1000) as usize;
        let map_cap = map_cap.max(limit * 2).max(16);
        let keep_cap = keep_cap.clamp(limit, map_cap);

        // Push `query.service` filter early so non-matching root spans never allocate `by_trace`
        // entries while still allowing child spans of matching multi-service traces to aggregate.
        let svc_filter = query
            .service
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        struct TraceAcc {
            root_parent_len: usize,
            root_start_ns: i64,
            root_service: String,
            root_name: String,
            root_duration_ns: u64,
            span_count: u64,
            error_count: u64,
            min_start_ns: i64,
        }

        let mut by_trace: HashMap<String, TraceAcc> = HashMap::new();
        let prune_by_trace = |map: &mut HashMap<String, TraceAcc>| {
            if let Some(svc) = svc_filter {
                map.retain(|_, acc| !(acc.root_parent_len == 0 && acc.root_service != svc));
            }
            if map.len() <= keep_cap {
                return;
            }
            let mut entries: Vec<(String, TraceAcc)> = map.drain().collect();
            entries.sort_by(|a, b| {
                let a_svc = svc_filter.is_none_or(|svc| a.1.root_service == svc);
                let b_svc = svc_filter.is_none_or(|svc| b.1.root_service == svc);
                let a_err = !query.errors_only || a.1.error_count > 0;
                let b_err = !query.errors_only || b.1.error_count > 0;
                b_svc
                    .cmp(&a_svc)
                    .then_with(|| b_err.cmp(&a_err))
                    .then_with(|| b.1.min_start_ns.cmp(&a.1.min_start_ns))
                    .then_with(|| a.0.cmp(&b.0))
            });
            entries.truncate(keep_cap);
            for (k, v) in entries {
                map.insert(k, v);
            }
        };

        let mut observe_span = |sp: OtelSpanRecord| {
            if sp.start_time_ns < query.start_ns || sp.start_time_ns > query.end_ns {
                return;
            }
            if sp.trace_id.is_empty() {
                return;
            }
            if !record_matches_tenant(&sp.tenant_id, tenant_filter) {
                return;
            }
            let parent_len = sp.parent_span_id.len();
            // Early service pushdown: a true root span (`parent_span_id.is_empty()`) from another
            // service disqualifies the trace immediately without allocating a `TraceAcc`.
            if let Some(svc) = svc_filter {
                if parent_len == 0 && sp.service_name != svc {
                    by_trace.remove(&sp.trace_id);
                    return;
                }
            }
            let is_err = u64::from(sp.is_error());
            match by_trace.get_mut(&sp.trace_id) {
                Some(acc) => {
                    acc.span_count += 1;
                    acc.error_count += is_err;
                    if sp.start_time_ns < acc.min_start_ns {
                        acc.min_start_ns = sp.start_time_ns;
                    }
                    if (parent_len, sp.start_time_ns) < (acc.root_parent_len, acc.root_start_ns) {
                        acc.root_parent_len = parent_len;
                        acc.root_start_ns = sp.start_time_ns;
                        acc.root_service = sp.service_name;
                        acc.root_name = sp.span_name;
                        acc.root_duration_ns = sp.duration_ns;
                    }
                }
                None => {
                    by_trace.insert(
                        sp.trace_id,
                        TraceAcc {
                            root_parent_len: parent_len,
                            root_start_ns: sp.start_time_ns,
                            root_service: sp.service_name,
                            root_name: sp.span_name,
                            root_duration_ns: sp.duration_ns,
                            span_count: 1,
                            error_count: is_err,
                            min_start_ns: sp.start_time_ns,
                        },
                    );
                    if by_trace.len() > map_cap {
                        prune_by_trace(&mut by_trace);
                    }
                }
            }
        };

        // Scan newest-first so periodic cardinality pruning favors the most recent traces.
        for sp in pending {
            observe_span(sp);
        }
        for seg in snap.span_segments.iter().rev() {
            if seg.meta.max_time_ns < query.start_ns || seg.meta.min_time_ns > query.end_ns {
                continue;
            }
            if query
                .before_ns
                .is_some_and(|before_ns| seg.meta.min_time_ns >= before_ns)
            {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            let open_seg = match self.load_open_span_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment header during list_traces"
                    );
                    continue;
                }
            };
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_SPAN_SEG_MAGIC) {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment during list_traces"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if cmeta.max_time_ns < query.start_ns || cmeta.min_time_ns > query.end_ns {
                    continue;
                }
                if query
                    .before_ns
                    .is_some_and(|before_ns| cmeta.min_time_ns >= before_ns)
                {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                let spans = match reader.read_span_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel span chunk during list_traces"
                        );
                        continue;
                    }
                };
                for sp in spans {
                    observe_span(sp);
                }
            }
        }

        let mut rows: Vec<OtelTraceSummary> = by_trace
            .into_iter()
            .filter_map(|(trace_id, acc)| {
                if let Some(svc) = svc_filter {
                    if acc.root_service != svc {
                        return None;
                    }
                }
                if query.errors_only && acc.error_count == 0 {
                    return None;
                }
                if let Some(min_dur) = query.min_duration_ns {
                    if acc.root_duration_ns < min_dur {
                        return None;
                    }
                }
                if let Some(before_ns) = query.before_ns {
                    if acc.min_start_ns >= before_ns {
                        return None;
                    }
                }
                Some(OtelTraceSummary {
                    trace_id,
                    root_service: acc.root_service,
                    root_name: acc.root_name,
                    span_count: acc.span_count,
                    error_count: acc.error_count,
                    duration_ns: acc.root_duration_ns,
                    start_time_ns: acc.min_start_ns,
                })
            })
            .collect();

        rows.sort_by(|a, b| {
            b.start_time_ns
                .cmp(&a.start_time_ns)
                .then_with(|| a.trace_id.cmp(&b.trace_id))
        });
        rows.truncate(limit);
        Ok(rows)
    }

    /// Compute per-service RED overview + sparklines over `[query.start_ns, query.end_ns]`.
    pub fn services_overview(
        &self,
        query: &OtelServicesQuery,
    ) -> Result<(Vec<OtelServiceOverviewRow>, usize)> {
        self.services_overview_for_tenant(None, query)
    }

    /// Tenant-scoped variant of [`Self::services_overview`].
    pub fn services_overview_for_tenant(
        &self,
        tenant_id: Option<&str>,
        query: &OtelServicesQuery,
    ) -> Result<(Vec<OtelServiceOverviewRow>, usize)> {
        self.refresh_if_changed()?;
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let snap = self.snapshot.load();
        let pending = self.pending_spans_snapshot(snap.span_generation, tenant_filter);
        let step_ms = (query.sparkline_step_secs.max(1) as i64).saturating_mul(1_000);
        let window_secs = (((query.end_ns - query.start_ns) / 1_000_000_000).max(1)) as f64;
        let q_lc = query
            .q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        struct SvcBucketAcc {
            count: i64,
            errors: i64,
            durations_ms: BoundedReservoir,
        }
        impl Default for SvcBucketAcc {
            fn default() -> Self {
                Self {
                    count: 0,
                    errors: 0,
                    durations_ms: BoundedReservoir::new(256),
                }
            }
        }

        struct SvcAcc {
            request_count: i64,
            error_count: i64,
            durations_ms: BoundedReservoir,
            buckets: BTreeMap<i64, SvcBucketAcc>,
        }
        impl Default for SvcAcc {
            fn default() -> Self {
                Self {
                    request_count: 0,
                    error_count: 0,
                    durations_ms: BoundedReservoir::new(DEFAULT_OTEL_RESERVOIR_CAP),
                    buckets: BTreeMap::new(),
                }
            }
        }

        let mut by_service: HashMap<String, SvcAcc> = HashMap::new();
        let mut observe_span = |sp: OtelSpanRecord| {
            if sp.start_time_ns < query.start_ns || sp.start_time_ns > query.end_ns {
                return;
            }
            if sp.service_name.is_empty() {
                return;
            }
            if !record_matches_tenant(&sp.tenant_id, tenant_filter) {
                return;
            }
            if let Some(ref q) = q_lc {
                if !sp.service_name.to_ascii_lowercase().contains(q.as_str()) {
                    return;
                }
            }
            if !by_service.contains_key(&sp.service_name)
                && by_service.len() >= MAX_SERVICES_OVERVIEW_ENTRIES
            {
                return;
            }
            let dur_ms = sp.duration_ns as f64 / 1_000_000.0;
            let is_err = sp.is_error();
            let ts_ms = sp.start_time_ns / 1_000_000;
            let acc = by_service.entry(sp.service_name).or_default();
            acc.request_count += 1;
            if is_err {
                acc.error_count += 1;
            }
            acc.durations_ms.push(dur_ms);
            let bucket = floor_bucket_ms(ts_ms, step_ms);
            if !acc.buckets.contains_key(&bucket)
                && acc.buckets.len() >= MAX_SPARKLINE_BUCKETS_PER_SERVICE
            {
                if acc.buckets.keys().next().is_some_and(|&oldest| bucket > oldest) {
                    acc.buckets.pop_first();
                } else {
                    return;
                }
            }
            let b = acc.buckets.entry(bucket).or_default();
            b.count += 1;
            if is_err {
                b.errors += 1;
            }
            b.durations_ms.push(dur_ms);
        };

        for seg in &snap.span_segments {
            if seg.meta.max_time_ns < query.start_ns || seg.meta.min_time_ns > query.end_ns {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            if let Some(ref q) = q_lc {
                if !name_list_any(&seg.meta.services, |s| {
                    s.to_ascii_lowercase().contains(q.as_str())
                })
                {
                    continue;
                }
            }
            let open_seg = match self.load_open_span_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment header during services_overview"
                    );
                    continue;
                }
            };
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_SPAN_SEG_MAGIC) {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment during services_overview"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if cmeta.max_time_ns < query.start_ns || cmeta.min_time_ns > query.end_ns {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                let spans = match reader.read_span_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel span chunk during services_overview"
                        );
                        continue;
                    }
                };
                for sp in spans {
                    observe_span(sp);
                }
            }
        }
        for sp in pending {
            observe_span(sp);
        }

        let mut rows: Vec<OtelServiceOverviewRow> = by_service
            .into_iter()
            .map(|(service, mut acc)| {
                let rate_per_sec = acc.request_count as f64 / window_secs;
                let error_rate = if acc.request_count > 0 {
                    acc.error_count as f64 / acc.request_count as f64
                } else {
                    0.0
                };
                let (p50_ms, p95_ms, p99_ms) = acc.durations_ms.quantiles_p50_p95_p99();
                let health = classify_service_health(error_rate, p95_ms);
                let mut sparkline = Vec::with_capacity(acc.buckets.len());
                let mut error_sparkline = Vec::with_capacity(acc.buckets.len());
                let mut p95_sparkline = Vec::with_capacity(acc.buckets.len());
                for (timestamp_ms, mut b) in acc.buckets {
                    let b_err_rate = if b.count > 0 {
                        b.errors as f64 / b.count as f64
                    } else {
                        0.0
                    };
                    let b_p95 = b.durations_ms.quantile(0.95).unwrap_or(0.0);
                    sparkline.push(OtelTimePoint {
                        timestamp_ms,
                        value: b.count as f64,
                    });
                    error_sparkline.push(OtelTimePoint {
                        timestamp_ms,
                        value: b_err_rate,
                    });
                    p95_sparkline.push(OtelTimePoint {
                        timestamp_ms,
                        value: b_p95,
                    });
                }
                OtelServiceOverviewRow {
                    service,
                    request_count: acc.request_count,
                    error_count: acc.error_count,
                    rate_per_sec,
                    error_rate,
                    p50_ms,
                    p95_ms,
                    p99_ms,
                    health,
                    sparkline,
                    error_sparkline,
                    p95_sparkline,
                }
            })
            .collect();

        if let Some(h) = query.health.as_deref().filter(|s| !s.is_empty()) {
            rows.retain(|r| r.health == h);
        }

        match query.sort {
            OtelServicesSort::Rate => rows.sort_by(|a, b| {
                b.request_count
                    .cmp(&a.request_count)
                    .then_with(|| a.service.cmp(&b.service))
            }),
            OtelServicesSort::P95 => rows.sort_by(|a, b| {
                b.p95_ms
                    .partial_cmp(&a.p95_ms)
                    .unwrap_or(Ordering::Equal)
                    .then_with(|| a.service.cmp(&b.service))
            }),
            OtelServicesSort::Name => rows.sort_by(|a, b| a.service.cmp(&b.service)),
            OtelServicesSort::ErrorRate => rows.sort_by(|a, b| {
                b.error_rate
                    .partial_cmp(&a.error_rate)
                    .unwrap_or(Ordering::Equal)
                    .then_with(|| b.request_count.cmp(&a.request_count))
            }),
        }

        let total = rows.len();
        let page: Vec<OtelServiceOverviewRow> = rows
            .into_iter()
            .skip(query.offset as usize)
            .take(query.limit.map(|l| l as usize).unwrap_or(1000))
            .collect();
        Ok((page, total))
    }

    /// Compute full service-detail drill-in (RED timeseries, endpoints breakdown, exemplars).
    pub fn service_detail(
        &self,
        service: &str,
        start_ns: i64,
        end_ns: i64,
        step_secs: u64,
        exemplar_limit: u32,
    ) -> Result<OtelServiceDetail> {
        self.service_detail_for_tenant(None, service, start_ns, end_ns, step_secs, exemplar_limit)
    }

    /// Tenant-scoped variant of [`Self::service_detail`].
    pub fn service_detail_for_tenant(
        &self,
        tenant_id: Option<&str>,
        service: &str,
        start_ns: i64,
        end_ns: i64,
        step_secs: u64,
        exemplar_limit: u32,
    ) -> Result<OtelServiceDetail> {
        self.refresh_if_changed()?;
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let snap = self.snapshot.load();
        let pending = self.pending_spans_snapshot(snap.span_generation, tenant_filter);
        let step_ms = (step_secs.max(1) as i64).saturating_mul(1_000);
        let ex_limit = exemplar_limit.clamp(1, 200) as usize;

        struct BucketAcc {
            rate: i64,
            errors: i64,
            durations_ms: BoundedReservoir,
        }
        impl Default for BucketAcc {
            fn default() -> Self {
                Self {
                    rate: 0,
                    errors: 0,
                    durations_ms: BoundedReservoir::new(DEFAULT_OTEL_RESERVOIR_CAP),
                }
            }
        }
        struct EndpointAcc {
            count: i64,
            errors: i64,
            durations_ms: BoundedReservoir,
        }
        impl Default for EndpointAcc {
            fn default() -> Self {
                Self {
                    count: 0,
                    errors: 0,
                    durations_ms: BoundedReservoir::new(512),
                }
            }
        }

        let mut red_buckets: BTreeMap<i64, BucketAcc> = BTreeMap::new();
        let mut endpoints_map: HashMap<String, EndpointAcc> = HashMap::new();
        let mut exemplars_by_trace: HashMap<String, OtelServiceExemplar> = HashMap::new();
        let exemplar_map_cap = (ex_limit * 16).max(4096);
        let exemplar_keep_cap = (ex_limit * 4).max(512);

        let mut observe_span = |sp: OtelSpanRecord| {
            if sp.service_name != service
                || sp.start_time_ns < start_ns
                || sp.start_time_ns > end_ns
                || !record_matches_tenant(&sp.tenant_id, tenant_filter)
            {
                return;
            }
            let dur_ms = sp.duration_ns as f64 / 1_000_000.0;
            let is_err = sp.is_error();
            let bucket = floor_bucket_ms(sp.start_time_ns / 1_000_000, step_ms);

            if red_buckets.contains_key(&bucket)
                || red_buckets.len() < MAX_SPARKLINE_BUCKETS_PER_SERVICE
                || red_buckets.keys().next().is_some_and(|&oldest| bucket > oldest)
            {
                if !red_buckets.contains_key(&bucket)
                    && red_buckets.len() >= MAX_SPARKLINE_BUCKETS_PER_SERVICE
                {
                    red_buckets.pop_first();
                }
                let b = red_buckets.entry(bucket).or_default();
                b.rate += 1;
                if is_err {
                    b.errors += 1;
                }
                b.durations_ms.push(dur_ms);
            }

            {
                let ep = endpoints_map.entry(sp.span_name.clone()).or_default();
                ep.count += 1;
                if is_err {
                    ep.errors += 1;
                }
                ep.durations_ms.push(dur_ms);
            }
            if endpoints_map.len() > MAX_SERVICE_ENDPOINTS_MAP_ENTRIES {
                let mut kept: Vec<(String, EndpointAcc)> = endpoints_map.drain().collect();
                kept.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
                kept.truncate(MAX_SERVICE_ENDPOINTS_KEEP_ENTRIES);
                for (k, v) in kept {
                    endpoints_map.insert(k, v);
                }
            }

            let candidate = OtelServiceExemplar {
                trace_id: sp.trace_id,
                duration_ms: dur_ms,
                error: is_err,
                start_time_ns: sp.start_time_ns,
                span_name: sp.span_name,
            };
            match exemplars_by_trace.entry(candidate.trace_id.clone()) {
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(candidate);
                }
                std::collections::hash_map::Entry::Occupied(mut o) => {
                    let cur = o.get();
                    let better = (candidate.error && !cur.error)
                        || (candidate.error == cur.error
                            && (candidate.duration_ms > cur.duration_ms
                                || (candidate.duration_ms == cur.duration_ms
                                    && candidate.start_time_ns > cur.start_time_ns)));
                    if better {
                        o.insert(candidate);
                    }
                }
            }
            if exemplars_by_trace.len() > exemplar_map_cap {
                let mut compacted: Vec<OtelServiceExemplar> =
                    exemplars_by_trace.drain().map(|(_, ex)| ex).collect();
                compacted.sort_by(|a, b| {
                    b.error
                        .cmp(&a.error)
                        .then_with(|| b.start_time_ns.cmp(&a.start_time_ns))
                        .then_with(|| {
                            b.duration_ms
                                .partial_cmp(&a.duration_ms)
                                .unwrap_or(Ordering::Equal)
                        })
                });
                compacted.truncate(exemplar_keep_cap);
                for ex in compacted {
                    exemplars_by_trace.insert(ex.trace_id.clone(), ex);
                }
            }
        };

        for seg in &snap.span_segments {
            if seg.meta.max_time_ns < start_ns || seg.meta.min_time_ns > end_ns {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            if !name_list_may_contain(&seg.meta.services, service) {
                continue;
            }
            let open_seg = match self.load_open_span_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment header during service_detail"
                    );
                    continue;
                }
            };
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_SPAN_SEG_MAGIC) {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment during service_detail"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if cmeta.max_time_ns < start_ns || cmeta.min_time_ns > end_ns {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                if service_outside_chunk_bounds(service, &cmeta.min_service, &cmeta.max_service) {
                    continue;
                }
                let spans = match reader.read_span_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel span chunk during service_detail"
                        );
                        continue;
                    }
                };
                for sp in spans {
                    observe_span(sp);
                }
            }
        }
        for sp in pending {
            observe_span(sp);
        }

        let mut rate = Vec::with_capacity(red_buckets.len());
        let mut errors = Vec::with_capacity(red_buckets.len());
        let mut latency = Vec::with_capacity(red_buckets.len());
        for (ts_ms, mut acc) in red_buckets {
            let (p50, p95, p99) = acc.durations_ms.quantiles_p50_p95_p99();
            rate.push(OtelTimePoint {
                timestamp_ms: ts_ms,
                value: acc.rate as f64,
            });
            errors.push(OtelTimePoint {
                timestamp_ms: ts_ms,
                value: acc.errors as f64,
            });
            latency.push(OtelLatencyPoint {
                timestamp_ms: ts_ms,
                p50,
                p95,
                p99,
            });
        }

        let mut endpoints: Vec<OtelServiceEndpointRow> = endpoints_map
            .into_iter()
            .map(|(span_name, mut acc)| {
                let error_rate = if acc.count > 0 {
                    acc.errors as f64 / acc.count as f64
                } else {
                    0.0
                };
                OtelServiceEndpointRow {
                    span_name,
                    request_count: acc.count,
                    error_rate,
                    p95_ms: acc.durations_ms.quantile(0.95).unwrap_or(0.0),
                }
            })
            .collect();
        endpoints.sort_by(|a, b| {
            b.request_count
                .cmp(&a.request_count)
                .then_with(|| a.span_name.cmp(&b.span_name))
        });
        endpoints.truncate(500);

        let mut exemplars: Vec<OtelServiceExemplar> = exemplars_by_trace.into_values().collect();
        exemplars.sort_by(|a, b| {
            b.error
                .cmp(&a.error)
                .then_with(|| b.start_time_ns.cmp(&a.start_time_ns))
                .then_with(|| {
                    b.duration_ms
                        .partial_cmp(&a.duration_ms)
                        .unwrap_or(Ordering::Equal)
                })
        });
        exemplars.truncate(ex_limit);

        Ok(OtelServiceDetail {
            service: service.to_string(),
            rate,
            errors,
            latency,
            endpoints,
            exemplars,
        })
    }

    /// Streaming SLO attainment + telemetry coverage over `[start_ns, end_ns]` directly against
    /// `OtelStore` spans (and metrics for activity coverage), with zero arbitrary row caps.
    pub fn evaluate_slo(
        &self,
        service: &str,
        is_latency: bool,
        latency_threshold_ns: Option<u64>,
        start_ns: i64,
        end_ns: i64,
        max_gap_secs: i64,
    ) -> Result<OtelSloEvaluation> {
        self.evaluate_slo_for_tenant(
            None,
            service,
            is_latency,
            latency_threshold_ns,
            start_ns,
            end_ns,
            max_gap_secs,
        )
    }

    /// Tenant-scoped streaming SLO attainment + telemetry coverage against `OtelStore` spans
    /// and metrics (`start_ns..=end_ns` for SLI counts, `start_ns - max_gap_secs..=end_ns` for
    /// coverage activity samples).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_slo_for_tenant(
        &self,
        tenant_id: Option<&str>,
        service: &str,
        is_latency: bool,
        latency_threshold_ns: Option<u64>,
        start_ns: i64,
        end_ns: i64,
        max_gap_secs: i64,
    ) -> Result<OtelSloEvaluation> {
        self.refresh_if_changed()?;
        let service = service.trim();
        if service.is_empty() {
            return Ok(OtelSloEvaluation {
                total: 0,
                good: 0,
                activity_samples: 0,
                first_seen_unix: 0,
                max_gap_secs: 0,
                has_otel_telemetry: false,
            });
        }
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let snap = self.snapshot.load();
        let pending_spans = self.pending_spans_snapshot(snap.span_generation, tenant_filter);
        let pending_metrics = self.pending_metrics_snapshot(snap.metric_generation, tenant_filter);

        let cov_start_ns = start_ns.saturating_sub(max_gap_secs.max(0).saturating_mul(1_000_000_000));
        let cov_start_ms = cov_start_ns / 1_000_000;
        let end_ms = end_ns / 1_000_000;

        let mut total: u64 = 0;
        let mut good: u64 = 0;
        let mut activity_secs: BTreeSet<i64> = BTreeSet::new();
        let mut has_otel_telemetry = false;

        let mut observe_span = |sp: OtelSpanRecord| {
            if sp.service_name != service
                || sp.start_time_ns < cov_start_ns
                || sp.start_time_ns > end_ns
                || !record_matches_tenant(&sp.tenant_id, tenant_filter)
            {
                return;
            }
            has_otel_telemetry = true;
            // Minute-aligned activity sample (matches ClickHouse `otel_service_red_1m.minute`).
            let minute_unix = sp.start_time_ns.div_euclid(1_000_000_000).div_euclid(60) * 60;
            activity_secs.insert(minute_unix);

            if sp.start_time_ns >= start_ns && sp.start_time_ns <= end_ns {
                total += 1;
                let is_good = if is_latency {
                    match latency_threshold_ns {
                        Some(thresh_ns) => sp.duration_ns <= thresh_ns,
                        None => !sp.is_error(),
                    }
                } else {
                    !sp.is_error()
                };
                if is_good {
                    good += 1;
                }
            }
        };

        for seg in &snap.span_segments {
            if seg.meta.max_time_ns < cov_start_ns || seg.meta.min_time_ns > end_ns {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            if !name_list_may_contain(&seg.meta.services, service) {
                continue;
            }
            let open_seg = match self.load_open_span_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment header during evaluate_slo"
                    );
                    continue;
                }
            };
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_SPAN_SEG_MAGIC) {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment during evaluate_slo"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if cmeta.max_time_ns < cov_start_ns || cmeta.min_time_ns > end_ns {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                if service_outside_chunk_bounds(service, &cmeta.min_service, &cmeta.max_service) {
                    continue;
                }
                let spans = match reader.read_span_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel span chunk during evaluate_slo"
                        );
                        continue;
                    }
                };
                for sp in spans {
                    observe_span(sp);
                }
            }
        }
        for sp in pending_spans {
            observe_span(sp);
        }

        // Metric export hours also attest to live telemetry coverage for `service`
        // (matching ClickHouse `slo_coverage_sql` union over `otel_metrics_1h`).
        let mut observe_metric = |pt: OtelMetricPoint| {
            if pt.service_name != service
                || pt.timestamp_ms < cov_start_ms
                || pt.timestamp_ms > end_ms
                || !record_matches_tenant(&pt.tenant_id, tenant_filter)
            {
                return;
            }
            has_otel_telemetry = true;
            let hour_unix = pt.timestamp_ms.div_euclid(1_000).div_euclid(3600) * 3600;
            activity_secs.insert(hour_unix);
        };

        for seg in &snap.metric_segments {
            if seg.meta.max_time_ms < cov_start_ms || seg.meta.min_time_ms > end_ms {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            if !name_list_may_contain(&seg.meta.services, service) {
                continue;
            }
            let open_seg = match self.load_open_metric_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel metric segment header during evaluate_slo"
                    );
                    continue;
                }
            };
            let mut reader =
                match OpenSegmentPayloadReader::open(&seg.path, &OTEL_METRIC_SEG_MAGIC) {
                    Ok(r) => r,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping unreadable OTel metric segment during evaluate_slo"
                        );
                        continue;
                    }
                };
            for cmeta in &open_seg.chunks {
                if cmeta.max_time_ms < cov_start_ms || cmeta.min_time_ms > end_ms {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                let pts = match reader.read_metric_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel metric chunk during evaluate_slo"
                        );
                        continue;
                    }
                };
                for pt in pts {
                    observe_metric(pt);
                }
            }
        }
        for pt in pending_metrics {
            observe_metric(pt);
        }

        let activity_samples = activity_secs.len() as u64;
        let first_seen_unix = activity_secs.iter().next().copied().unwrap_or(0);
        let mut observed_max_gap: i64 = 0;
        let mut prev: Option<i64> = None;
        for ts in activity_secs {
            if let Some(p) = prev {
                let gap = ts.saturating_sub(p);
                if gap > observed_max_gap {
                    observed_max_gap = gap;
                }
            }
            prev = Some(ts);
        }

        Ok(OtelSloEvaluation {
            total,
            good,
            activity_samples,
            first_seen_unix,
            max_gap_secs: observed_max_gap,
            has_otel_telemetry,
        })
    }

    /// Resolve distinct non-empty entities (`peer_ip`/`src_ip` + `host_name`/`host`) for `service`
    /// over `[start_ns, end_ns]`, capped at `cap` (drives Observability <-> Security convergence).
    pub fn service_entities(
        &self,
        service: &str,
        start_ns: i64,
        end_ns: i64,
        cap: usize,
    ) -> Result<Vec<String>> {
        self.service_entities_for_tenant(None, service, start_ns, end_ns, cap)
    }

    /// Tenant-scoped variant of [`Self::service_entities`].
    pub fn service_entities_for_tenant(
        &self,
        tenant_id: Option<&str>,
        service: &str,
        start_ns: i64,
        end_ns: i64,
        cap: usize,
    ) -> Result<Vec<String>> {
        self.refresh_if_changed()?;
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let snap = self.snapshot.load();
        let pending = self.pending_spans_snapshot(snap.span_generation, tenant_filter);
        let cap = cap.max(1);
        let mut entities = BTreeSet::new();

        for seg in &snap.span_segments {
            if seg.meta.max_time_ns < start_ns || seg.meta.min_time_ns > end_ns {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            if !name_list_may_contain(&seg.meta.services, service) {
                continue;
            }
            let open_seg = match self.load_open_span_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment header during service_entities"
                    );
                    continue;
                }
            };
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_SPAN_SEG_MAGIC) {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment during service_entities"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if cmeta.max_time_ns < start_ns || cmeta.min_time_ns > end_ns {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                if service_outside_chunk_bounds(service, &cmeta.min_service, &cmeta.max_service) {
                    continue;
                }
                let spans = match reader.read_span_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel span chunk during service_entities"
                        );
                        continue;
                    }
                };
                for sp in spans {
                    if sp.service_name != service
                        || sp.start_time_ns < start_ns
                        || sp.start_time_ns > end_ns
                        || !record_matches_tenant(&sp.tenant_id, tenant_filter)
                    {
                        continue;
                    }
                    let ip = sp.resolved_src_ip();
                    if !ip.is_empty() {
                        entities.insert(ip);
                    }
                    let host = sp.resolved_host();
                    if !host.is_empty() {
                        entities.insert(host);
                    }
                    if entities.len() >= cap {
                        return Ok(entities.into_iter().take(cap).collect());
                    }
                }
            }
        }
        for sp in pending {
            if sp.service_name != service
                || sp.start_time_ns < start_ns
                || sp.start_time_ns > end_ns
            {
                continue;
            }
            let ip = sp.resolved_src_ip();
            if !ip.is_empty() {
                entities.insert(ip);
            }
            let host = sp.resolved_host();
            if !host.is_empty() {
                entities.insert(host);
            }
            if entities.len() >= cap {
                break;
            }
        }

        Ok(entities.into_iter().take(cap).collect())
    }

    // ========================================================================
    // Query APIs — Infrastructure Hosts & RUM
    // ========================================================================

    /// Infrastructure hosts overview (latest host metrics per `host.name`) with O52 count companions
    /// and NAN-4028 node-exporter fallbacks.
    pub fn infra_hosts(
        &self,
        query: &OtelInfraHostsQuery,
    ) -> Result<(Vec<OtelInfraHostRow>, usize)> {
        self.infra_hosts_for_tenant(None, query)
    }

    /// Tenant-scoped variant of [`Self::infra_hosts`].
    pub fn infra_hosts_for_tenant(
        &self,
        tenant_id: Option<&str>,
        query: &OtelInfraHostsQuery,
    ) -> Result<(Vec<OtelInfraHostRow>, usize)> {
        self.refresh_if_changed()?;
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let snap = self.snapshot.load();
        let pending = self.pending_metrics_snapshot(snap.metric_generation, tenant_filter);

        const INFRA_METRICS: &[&str] = &[
            "system.cpu.utilization",
            "system.memory.utilization",
            "system.cpu.load_average.1m",
            "system.network.io",
            "system.cpu.usage",
            "system.cpu.logical.count",
            "system.memory.usage",
            "system.network.io.total",
            "k8s.pod.restarts",
            "nano.infra.health",
            "node_memory_MemAvailable_bytes",
            "node_memory_MemTotal_bytes",
            "node_load1",
            "node_network_receive_bytes_total",
            "node_network_transmit_bytes_total",
        ];

        let q_lc = query
            .q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let group_filter = query
            .group
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let env_filter = query.env.as_deref().map(str::trim).filter(|s| !s.is_empty());

        #[derive(Default)]
        struct Latest<T> {
            ts: i64,
            val: Option<T>,
            count: u64,
        }
        impl<T> Latest<T> {
            fn update(&mut self, ts: i64, val: T) {
                self.count += 1;
                if self.val.is_none() || ts >= self.ts {
                    self.ts = ts;
                    self.val = Some(val);
                }
            }
        }

        #[derive(Default)]
        struct HostAcc {
            host_group: Latest<String>,
            any_service: Option<String>,
            kind: Latest<String>,
            node_name: Latest<String>,
            pod_name: Latest<String>,
            namespace: Latest<String>,
            workload: Latest<String>,
            phase: Latest<String>,
            cluster: Latest<String>,
            region: Latest<String>,
            instance_type: Latest<String>,
            cpu_util: Latest<f64>,
            cpu_cores: Latest<f64>,
            cpu_count: Latest<f64>,
            mem_util: Latest<f64>,
            mem_bytes: Latest<f64>,
            node_mem_avail: Latest<f64>,
            node_mem_total: Latest<f64>,
            load_1m: Latest<f64>,
            node_load1: Latest<f64>,
            net_io: Latest<f64>,
            restarts: Latest<f64>,
            health: Latest<f64>,
            otel_net_rate: OnlineCounterSeriesAcc,
            node_net_rate: OnlineSummedTsCounterRateAcc,
        }

        let mut by_host: BTreeMap<String, HostAcc> = BTreeMap::new();
        let mut observe_pt = |pt: OtelMetricPoint| {
            if pt.timestamp_ms < query.start_ms || pt.timestamp_ms > query.end_ms {
                return;
            }
            if !record_matches_tenant(&pt.tenant_id, tenant_filter) {
                return;
            }
            if !INFRA_METRICS.contains(&pt.metric_name.as_str()) {
                return;
            }
            let Some(host) = pt.resolved_host_name() else {
                return;
            };
            if let Some(ref q) = q_lc {
                if !host.to_ascii_lowercase().contains(q.as_str()) {
                    return;
                }
            }
            if let Some(env) = env_filter {
                if pt.resource_attr_str("deployment.environment").as_deref() != Some(env) {
                    return;
                }
            }
            if !by_host.contains_key(&host) && by_host.len() >= MAX_INFRA_HOSTS_ENTRIES {
                return;
            }

            let ts = pt.timestamp_ms;
            let acc = by_host.entry(host).or_default();
            if acc.any_service.is_none() && !pt.service_name.is_empty() {
                acc.any_service = Some(pt.service_name.clone());
            }
            if let Some(v) = pt.resource_attr_str("host.group") {
                acc.host_group.update(ts, v);
            }
            if let Some(v) = pt.resource_attr_str("nano.infra.kind") {
                acc.kind.update(ts, v);
            }
            if let Some(v) = pt.resource_attr_str("k8s.node.name") {
                acc.node_name.update(ts, v);
            }
            if let Some(v) = pt.resource_attr_str("k8s.pod.name") {
                acc.pod_name.update(ts, v);
            }
            if let Some(v) = pt.resource_attr_str("k8s.namespace.name") {
                acc.namespace.update(ts, v);
            }
            if let Some(v) = pt.resource_attr_str("k8s.workload.name") {
                acc.workload.update(ts, v);
            }
            if let Some(v) = pt.resource_attr_str("k8s.pod.phase") {
                acc.phase.update(ts, v);
            }
            if let Some(v) = pt.resource_attr_str("nano.cluster") {
                acc.cluster.update(ts, v);
            }
            if let Some(v) = pt.resource_attr_str("cloud.region") {
                acc.region.update(ts, v);
            }
            if let Some(v) = pt.resource_attr_str("host.type") {
                acc.instance_type.update(ts, v);
            }

            match pt.metric_name.as_str() {
                "system.cpu.utilization" => acc.cpu_util.update(ts, pt.value_f64),
                "system.cpu.usage" => acc.cpu_cores.update(ts, pt.value_f64),
                "system.cpu.logical.count" => acc.cpu_count.update(ts, pt.value_f64),
                "system.memory.utilization" => acc.mem_util.update(ts, pt.value_f64),
                "system.memory.usage" => acc.mem_bytes.update(ts, pt.value_f64),
                "node_memory_MemAvailable_bytes" => acc.node_mem_avail.update(ts, pt.value_f64),
                "node_memory_MemTotal_bytes" => acc.node_mem_total.update(ts, pt.value_f64),
                "system.cpu.load_average.1m" => acc.load_1m.update(ts, pt.value_f64),
                "node_load1" => acc.node_load1.update(ts, pt.value_f64),
                "system.network.io" => acc.net_io.update(ts, pt.value_f64),
                "system.network.io.total" => acc.otel_net_rate.push(ts, pt.value_f64),
                "k8s.pod.restarts" => acc.restarts.update(ts, pt.value_f64),
                "nano.infra.health" => acc.health.update(ts, pt.value_f64),
                "node_network_receive_bytes_total" | "node_network_transmit_bytes_total" => {
                    if let Some(dev) = pt.attr_str("device") {
                        if !is_virtual_net_device(&dev) {
                            let is_tx = pt.metric_name == "node_network_transmit_bytes_total";
                            acc.node_net_rate.add_sample(is_tx, dev, ts, pt.value_f64);
                        }
                    }
                }
                _ => {}
            }
        };

        for seg in &snap.metric_segments {
            if seg.meta.max_time_ms < query.start_ms || seg.meta.min_time_ms > query.end_ms {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            if !seg.has_hosts {
                continue;
            }
            if !name_list_any(&seg.meta.metric_names, |m| INFRA_METRICS.contains(&m)) {
                continue;
            }
            let open_seg = match self.load_open_metric_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel metric segment header during infra_hosts"
                    );
                    continue;
                }
            };
            if open_seg.hosts.is_empty() {
                continue;
            }
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_METRIC_SEG_MAGIC)
            {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel metric segment during infra_hosts"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if cmeta.max_time_ms < query.start_ms || cmeta.min_time_ms > query.end_ms {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                if !name_list_any(&cmeta.metric_names, |m| INFRA_METRICS.contains(&m)) {
                    continue;
                }
                let pts = match reader.read_metric_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel metric chunk during infra_hosts"
                        );
                        continue;
                    }
                };
                for pt in pts {
                    observe_pt(pt);
                }
            }
        }
        for pt in pending {
            observe_pt(pt);
        }

        let mut rows: Vec<OtelInfraHostRow> = by_host
            .into_iter()
            .filter_map(|(host, acc)| {
                let effective_group = acc
                    .host_group
                    .val
                    .or(acc.any_service)
                    .filter(|s| !s.is_empty());
                if let Some(gf) = group_filter {
                    if effective_group.as_deref() != Some(gf) {
                        return None;
                    }
                }

                let cpu_pct = if acc.cpu_util.count > 0 {
                    acc.cpu_util.val.map(|v| v * 100.0)
                } else if let (Some(cores), Some(count)) = (acc.cpu_cores.val, acc.cpu_count.val) {
                    (count > 0.0).then_some(cores / count * 100.0)
                } else {
                    None
                };

                let mem_pct = if acc.mem_util.count > 0 {
                    acc.mem_util.val.map(|v| v * 100.0)
                } else if let (Some(avail), Some(total)) =
                    (acc.node_mem_avail.val, acc.node_mem_total.val)
                {
                    (total > 0.0).then_some((1.0 - avail / total) * 100.0)
                } else {
                    None
                };

                let load = if acc.load_1m.count > 0 {
                    acc.load_1m.val
                } else {
                    acc.node_load1.val
                };

                let net_bytes_per_sec = if !acc.otel_net_rate.is_empty() || acc.net_io.count > 0 {
                    acc.otel_net_rate.finish_rate_per_sec().or(acc.net_io.val)
                } else {
                    acc.node_net_rate.finish_rate_per_sec()
                };

                let util_status =
                    classify_host_status(cpu_pct.unwrap_or(0.0), mem_pct.unwrap_or(0.0));
                let status = if let Some(h) = acc.health.val {
                    if h >= 2.0 || util_status == "bad" {
                        "bad"
                    } else if h >= 1.0 || util_status == "warn" {
                        "warn"
                    } else {
                        "good"
                    }
                } else if cpu_pct.is_some() || mem_pct.is_some() {
                    util_status
                } else {
                    "unknown"
                };

                if let Some(st) = query.status.as_deref().filter(|s| !s.is_empty()) {
                    if status != st {
                        return None;
                    }
                }

                let resolved_kind = acc
                    .kind
                    .val
                    .filter(|k| !k.is_empty())
                    .unwrap_or_else(|| {
                        if acc.pod_name.val.as_deref().is_some_and(|p| !p.is_empty()) {
                            "pod".to_string()
                        } else {
                            String::new()
                        }
                    });

                Some(OtelInfraHostRow {
                    host,
                    group: effective_group,
                    cpu_pct,
                    mem_pct,
                    load,
                    net_bytes_per_sec,
                    kind: resolved_kind,
                    node_name: acc.node_name.val.unwrap_or_default(),
                    pod_name: acc.pod_name.val.unwrap_or_default(),
                    namespace: acc.namespace.val.unwrap_or_default(),
                    workload: acc.workload.val.unwrap_or_default(),
                    phase: acc.phase.val.unwrap_or_default(),
                    cluster: acc.cluster.val.unwrap_or_default(),
                    region: acc.region.val.unwrap_or_default(),
                    instance_type: acc.instance_type.val.unwrap_or_default(),
                    cpu_cores: acc.cpu_cores.val,
                    mem_bytes: acc.mem_bytes.val,
                    restarts: acc.restarts.val,
                    status,
                })
            })
            .collect();

        let total = rows.len();
        let page: Vec<OtelInfraHostRow> = rows
            .drain(..)
            .skip(query.offset as usize)
            .take(query.limit.map(|l| l as usize).unwrap_or(10_000))
            .collect();
        Ok((page, total))
    }

    /// Real User Monitoring (RUM) summary blending `web.vitals.*` metrics + pageview/error spans.
    pub fn rum_summary(&self, query: &OtelRumQuery) -> Result<OtelRumSummary> {
        self.rum_summary_for_tenant(None, query)
    }

    /// Tenant-scoped variant of [`Self::rum_summary`].
    pub fn rum_summary_for_tenant(
        &self,
        tenant_id: Option<&str>,
        query: &OtelRumQuery,
    ) -> Result<OtelRumSummary> {
        self.refresh_if_changed()?;
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let snap = self.snapshot.load();
        let pending_metrics = self.pending_metrics_snapshot(snap.metric_generation, tenant_filter);
        let pending_spans = self.pending_spans_snapshot(snap.span_generation, tenant_filter);
        let step_ms = (query.step_secs.max(1) as i64).saturating_mul(1_000);
        let env_filter = query.env.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let page_lc = query
            .page
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let browser_filter = query
            .browser
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // 1. Web vitals (p75) from metric segments + pending metrics (bounded reservoirs).
        let mut lcp_vals = BoundedReservoir::new(DEFAULT_OTEL_RESERVOIR_CAP);
        let mut inp_vals = BoundedReservoir::new(DEFAULT_OTEL_RESERVOIR_CAP);
        let mut cls_vals = BoundedReservoir::new(DEFAULT_OTEL_RESERVOIR_CAP);
        const VITALS: &[&str] = &["web.vitals.lcp", "web.vitals.inp", "web.vitals.cls"];

        let mut observe_vital = |pt: OtelMetricPoint| {
            if pt.timestamp_ms < query.start_ms || pt.timestamp_ms > query.end_ms {
                return;
            }
            if !record_matches_tenant(&pt.tenant_id, tenant_filter) {
                return;
            }
            if let Some(env) = env_filter {
                if pt.resource_attr_str("deployment.environment").as_deref() != Some(env) {
                    return;
                }
            }
            match pt.metric_name.as_str() {
                "web.vitals.lcp" => lcp_vals.push(pt.value_f64),
                "web.vitals.inp" => inp_vals.push(pt.value_f64),
                "web.vitals.cls" => cls_vals.push(pt.value_f64),
                _ => {}
            }
        };

        for seg in &snap.metric_segments {
            if seg.meta.max_time_ms < query.start_ms || seg.meta.min_time_ms > query.end_ms {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            if !name_list_any(&seg.meta.metric_names, |m| VITALS.contains(&m)) {
                continue;
            }
            let open_seg = match self.load_open_metric_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel metric segment header during rum_summary"
                    );
                    continue;
                }
            };
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_METRIC_SEG_MAGIC)
            {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel metric segment during rum_summary"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if cmeta.max_time_ms < query.start_ms || cmeta.min_time_ms > query.end_ms {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                if !name_list_any(&cmeta.metric_names, |m| VITALS.contains(&m)) {
                    continue;
                }
                let pts = match reader.read_metric_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel metric chunk during rum_summary"
                        );
                        continue;
                    }
                };
                for pt in pts {
                    observe_vital(pt);
                }
            }
        }
        for pt in pending_metrics {
            observe_vital(pt);
        }

        // 2. Pageviews, JS errors, top pages, and recent errors from span segments + pending spans.
        let start_ns = query.start_ms.saturating_mul(1_000_000);
        let end_ns = query.end_ms.saturating_mul(1_000_000);
        let mut bucket_views: BTreeMap<i64, i64> = BTreeMap::new();
        let mut total_views: i64 = 0;
        let mut total_js_errors: i64 = 0;
        let mut pages_map: HashMap<String, (i64, BoundedReservoir)> = HashMap::new();
        let mut recent_errors_heap: BinaryHeap<RumRecentErrorEntry> =
            BinaryHeap::with_capacity(MAX_RUM_RECENT_ERRORS + 1);

        let mut observe_span = |sp: OtelSpanRecord| {
            if sp.start_time_ns < start_ns || sp.start_time_ns > end_ns {
                return;
            }
            if !record_matches_tenant(&sp.tenant_id, tenant_filter) {
                return;
            }
            let page_url = sp.span_attr_str("page.url").unwrap_or_default();
            if let Some(ref p_sub) = page_lc {
                if !page_url.to_ascii_lowercase().contains(p_sub.as_str()) {
                    return;
                }
            }
            if let Some(br) = browser_filter {
                if sp.span_attr_str("browser.name").as_deref() != Some(br) {
                    return;
                }
            }
            if let Some(env) = env_filter {
                if sp.resource_attr_str("deployment.environment").as_deref() != Some(env) {
                    return;
                }
            }

            let is_pageview = !page_url.is_empty() || sp.span_name.starts_with("pageview");
            let is_js_error = sp.is_error() && sp.span_attr_str("exception.type").is_some();

            let ts_ms = sp.start_time_ns / 1_000_000;
            let bucket = floor_bucket_ms(ts_ms, step_ms);
            if is_pageview {
                total_views += 1;
                if bucket_views.contains_key(&bucket)
                    || bucket_views.len() < MAX_SPARKLINE_BUCKETS_PER_SERVICE
                {
                    *bucket_views.entry(bucket).or_insert(0) += 1;
                }
                if !page_url.is_empty() {
                    {
                        let entry = pages_map
                            .entry(page_url.clone())
                            .or_insert_with(|| (0, BoundedReservoir::new(512)));
                        entry.0 += 1;
                        if let Some(lcp_str) = sp.span_attr_str("web.vitals.lcp") {
                            if let Ok(v) = lcp_str.parse::<f64>() {
                                entry.1.push(v);
                            }
                        }
                    }
                    if pages_map.len() > MAX_RUM_PAGES_MAP_ENTRIES {
                        let mut kept: Vec<(String, (i64, BoundedReservoir))> =
                            pages_map.drain().collect();
                        kept.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then_with(|| a.0.cmp(&b.0)));
                        kept.truncate(MAX_RUM_PAGES_KEEP_ENTRIES);
                        for (k, v) in kept {
                            pages_map.insert(k, v);
                        }
                    }
                }
            }
            if is_js_error {
                total_js_errors += 1;
                if bucket_views.contains_key(&bucket)
                    || bucket_views.len() < MAX_SPARKLINE_BUCKETS_PER_SERVICE
                {
                    bucket_views.entry(bucket).or_insert(0);
                }
                let should_keep = recent_errors_heap.len() < MAX_RUM_RECENT_ERRORS
                    || recent_errors_heap
                        .peek()
                        .is_some_and(|oldest| sp.start_time_ns > oldest.0.timestamp_ns);
                if should_keep {
                    let msg = sp
                        .span_attr_str("exception.message")
                        .unwrap_or_else(|| sp.status_message.clone());
                    let entry = RumRecentErrorEntry(OtelRumRecentError {
                        message: msg,
                        page: page_url,
                        timestamp_ns: sp.start_time_ns,
                        user: sp.resolved_user(),
                        src_ip: sp.resolved_src_ip(),
                        session: sp.span_attr_str("session.id").unwrap_or_default(),
                    });
                    if recent_errors_heap.len() < MAX_RUM_RECENT_ERRORS {
                        recent_errors_heap.push(entry);
                    } else if recent_errors_heap.peek().is_some_and(|w| entry < *w) {
                        recent_errors_heap.pop();
                        recent_errors_heap.push(entry);
                    }
                }
            }
        };

        for seg in &snap.span_segments {
            if seg.meta.max_time_ns < start_ns || seg.meta.min_time_ns > end_ns {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            let open_seg = match self.load_open_span_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment header during rum_summary"
                    );
                    continue;
                }
            };
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_SPAN_SEG_MAGIC) {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment during rum_summary"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if cmeta.max_time_ns < start_ns || cmeta.min_time_ns > end_ns {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                let spans = match reader.read_span_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel span chunk during rum_summary"
                        );
                        continue;
                    }
                };
                for sp in spans {
                    observe_span(sp);
                }
            }
        }
        for sp in pending_spans {
            observe_span(sp);
        }

        let page_views_series: Vec<OtelTimePoint> = bucket_views
            .into_iter()
            .map(|(timestamp_ms, v)| OtelTimePoint {
                timestamp_ms,
                value: v as f64,
            })
            .collect();

        let mut top_pages: Vec<OtelRumTopPage> = pages_map
            .into_iter()
            .map(|(page, (views, mut lcps))| OtelRumTopPage {
                page,
                views,
                lcp_ms: lcps.quantile(0.75),
            })
            .collect();
        top_pages.sort_by(|a, b| b.views.cmp(&a.views).then_with(|| a.page.cmp(&b.page)));
        top_pages.truncate(10);

        let recent_errors: Vec<OtelRumRecentError> = recent_errors_heap
            .into_sorted_vec()
            .into_iter()
            .map(|e| e.0)
            .collect();

        Ok(OtelRumSummary {
            lcp_ms: lcp_vals.quantile(0.75),
            inp_ms: inp_vals.quantile(0.75),
            cls: cls_vals.quantile(0.75),
            page_views: total_views,
            page_views_series,
            js_errors: total_js_errors,
            top_pages,
            recent_errors,
        })
    }

    // ========================================================================
    // Query APIs — Metrics Time-Series, Monitor Scalar Eval, Catalog & Tags
    // ========================================================================

    /// Execute a bucketed metrics-v2 query (`avg|sum|min|max|count|rate|p50|p95|p99`, optional
    /// `service_name`, `group_by`, and exact tag `filters`).
    pub fn query_metric_series(
        &self,
        query: &OtelMetricSeriesQuery,
    ) -> Result<Vec<OtelMetricSeries>> {
        self.query_metric_series_for_tenant(None, query)
    }

    /// Tenant-scoped variant of [`Self::query_metric_series`] — streams chunks directly into
    /// bounded per-`(series, bucket)` accumulators without materializing a full-window
    /// `Vec<OtelMetricPoint>`.
    pub fn query_metric_series_for_tenant(
        &self,
        tenant_id: Option<&str>,
        query: &OtelMetricSeriesQuery,
    ) -> Result<Vec<OtelMetricSeries>> {
        let step = query.step_secs.max(1);
        let step_ms = (step as i64).saturating_mul(1_000);
        let group_key = query.group_by.as_deref().filter(|s| !s.is_empty());

        if query.agg == OtelMetricAgg::Rate {
            let mut bucket_sums: BTreeMap<(String, i64), f64> = BTreeMap::new();
            let mut cum_by_series: HashMap<(String, u64), OnlineBucketedRateSeriesAcc> =
                HashMap::new();
            let step_f = step as f64;

            self.for_each_matching_metric_point_for_tenant(tenant_id, query, true, |pt| {
                let g = match group_key {
                    Some(k) => pt.resolve_tag(k),
                    None => String::new(),
                };
                if pt.aggregation_temporality == 2 {
                    let skey = (g.clone(), pt.series_fingerprint());
                    if !cum_by_series.contains_key(&skey)
                        && cum_by_series.len() >= MAX_METRIC_QUERY_SERIES
                    {
                        return ControlFlow::Continue(());
                    }
                    let acc = cum_by_series.entry(skey).or_default();
                    acc.push(pt.timestamp_ms, pt.value_f64, |ts_ms, inc| {
                        let bucket = floor_bucket_ms(ts_ms, step_ms);
                        let bkey = (g.clone(), bucket);
                        if bucket_sums.contains_key(&bkey)
                            || bucket_sums.len() < MAX_METRIC_BUCKETS_TOTAL
                        {
                            *bucket_sums.entry(bkey).or_insert(0.0) += inc / step_f;
                        }
                    });
                } else {
                    let bucket = floor_bucket_ms(pt.timestamp_ms, step_ms);
                    let bkey = (g, bucket);
                    if bucket_sums.contains_key(&bkey)
                        || bucket_sums.len() < MAX_METRIC_BUCKETS_TOTAL
                    {
                        *bucket_sums.entry(bkey).or_insert(0.0) += pt.value_f64 / step_f;
                    }
                }
                ControlFlow::Continue(())
            })?;

            for ((g, _sid), acc) in cum_by_series {
                acc.finish(|ts_ms, inc| {
                    let bucket = floor_bucket_ms(ts_ms, step_ms);
                    let bkey = (g.clone(), bucket);
                    if bucket_sums.contains_key(&bkey)
                        || bucket_sums.len() < MAX_METRIC_BUCKETS_TOTAL
                    {
                        *bucket_sums.entry(bkey).or_insert(0.0) += inc / step_f;
                    }
                });
            }

            let mut out: BTreeMap<String, Vec<OtelTimePoint>> = BTreeMap::new();
            for ((g, ts_ms), value) in bucket_sums {
                out.entry(g).or_default().push(OtelTimePoint {
                    timestamp_ms: ts_ms,
                    value,
                });
            }
            return Ok(out
                .into_iter()
                .map(|(key, points)| OtelMetricSeries { key, points })
                .collect());
        }

        // Streaming per-(series_key, bucket_ms) accumulator fold.
        let mut grouped: BTreeMap<(String, i64), StreamingMetricAcc> = BTreeMap::new();
        let agg = query.agg;
        self.for_each_matching_metric_point_for_tenant(tenant_id, query, true, |pt| {
            let key = match group_key {
                Some(k) => pt.resolve_tag(k),
                None => String::new(),
            };
            let bucket = floor_bucket_ms(pt.timestamp_ms, step_ms);
            let bkey = (key, bucket);
            if !grouped.contains_key(&bkey) && grouped.len() >= MAX_METRIC_BUCKETS_TOTAL {
                return ControlFlow::Continue(());
            }
            grouped
                .entry(bkey)
                .or_insert_with(|| StreamingMetricAcc::new(agg, DEFAULT_OTEL_RESERVOIR_CAP))
                .observe(&pt);
            ControlFlow::Continue(())
        })?;

        let mut series_map: BTreeMap<String, Vec<OtelTimePoint>> = BTreeMap::new();
        for ((key, bucket), acc) in grouped {
            if let Some(val) = acc.finish() {
                series_map.entry(key).or_default().push(OtelTimePoint {
                    timestamp_ms: bucket,
                    value: val,
                });
            }
        }

        Ok(series_map
            .into_iter()
            .map(|(key, points)| OtelMetricSeries { key, points })
            .collect())
    }

    /// Evaluate a metric-monitor scalar per series over `[query.start_ms, query.end_ms]`.
    ///
    /// Preserves O13 (no-data returns `None`, NEVER fabricated `0.0`) and NAN-4031 (filtered
    /// counter `rate` fills `Some(0.0)` for active base series with zero filtered points).
    pub fn evaluate_metric_scalar(
        &self,
        query: &OtelMetricSeriesQuery,
    ) -> Result<Vec<(String, Option<f64>)>> {
        self.evaluate_metric_scalar_for_tenant(None, query)
    }

    /// Tenant-scoped single-pass streaming variant of [`Self::evaluate_metric_scalar`].
    pub fn evaluate_metric_scalar_for_tenant(
        &self,
        tenant_id: Option<&str>,
        query: &OtelMetricSeriesQuery,
    ) -> Result<Vec<(String, Option<f64>)>> {
        let group_key = query.group_by.as_deref().filter(|s| !s.is_empty());
        let need_base_series = query.agg == OtelMetricAgg::Rate && !query.filters.is_empty();
        let agg = query.agg;

        let mut grouped: BTreeMap<String, StreamingMetricAcc> = BTreeMap::new();
        let mut base_keys: BTreeSet<String> = BTreeSet::new();
        let mut filtered_keys: HashSet<String> = HashSet::new();

        self.for_each_matching_metric_point_for_tenant(
            tenant_id,
            query,
            !need_base_series,
            |pt| {
                let key = match group_key {
                    Some(k) => pt.resolve_tag(k),
                    None => String::new(),
                };
                if need_base_series {
                    if base_keys.len() < MAX_METRIC_QUERY_GROUPS {
                        base_keys.insert(key.clone());
                    }
                    if !query
                        .filters
                        .iter()
                        .all(|f| pt.resolve_tag(&f.key) == f.value)
                    {
                        return ControlFlow::Continue(());
                    }
                    if filtered_keys.len() < MAX_METRIC_QUERY_GROUPS {
                        filtered_keys.insert(key.clone());
                    }
                }
                if !grouped.contains_key(&key) && grouped.len() >= MAX_METRIC_QUERY_GROUPS {
                    return ControlFlow::Continue(());
                }
                grouped
                    .entry(key)
                    .or_insert_with(|| StreamingMetricAcc::new(agg, DEFAULT_OTEL_RESERVOIR_CAP))
                    .observe(&pt);
                ControlFlow::Continue(())
            },
        )?;

        let mut result: BTreeMap<String, Option<f64>> = BTreeMap::new();
        if grouped.is_empty() && group_key.is_none() {
            result.insert(String::new(), None);
        } else {
            for (k, acc) in grouped {
                result.insert(k, acc.finish());
            }
        }

        // NAN-4031: fill 0.0 for series present in unfiltered base metric with 0 filtered points.
        if need_base_series {
            for key in base_keys {
                if !filtered_keys.contains(&key) {
                    result.insert(key, Some(0.0));
                }
            }
        }

        Ok(result.into_iter().collect())
    }

    /// List distinct metric names reported in `[start_ms, end_ms]`, optionally scoped to
    /// `service_name`, sorted ascending and capped at `cap`. Returns `(names, partial)`.
    pub fn list_metric_catalog(
        &self,
        service_name: Option<&str>,
        start_ms: i64,
        end_ms: i64,
        cap: usize,
    ) -> Result<(Vec<String>, bool)> {
        self.list_metric_catalog_for_tenant(None, service_name, start_ms, end_ms, cap)
    }

    /// Tenant-scoped variant of [`Self::list_metric_catalog`].
    pub fn list_metric_catalog_for_tenant(
        &self,
        tenant_id: Option<&str>,
        service_name: Option<&str>,
        start_ms: i64,
        end_ms: i64,
        cap: usize,
    ) -> Result<(Vec<String>, bool)> {
        self.refresh_if_changed()?;
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let snap = self.snapshot.load();
        let pending = self.pending_metrics_snapshot(snap.metric_generation, tenant_filter);
        let svc = service_name.map(str::trim).filter(|s| !s.is_empty());
        let mut names = BTreeSet::new();
        let keep_limit = cap.saturating_add(1);
        let insert_bounded = |set: &mut BTreeSet<String>, name: String| {
            if set.len() < keep_limit {
                set.insert(name);
            } else if set.last().is_some_and(|max_n| name.as_str() < max_n.as_str()) {
                if set.insert(name) {
                    set.pop_last();
                }
            }
        };

        for seg in &snap.metric_segments {
            if seg.meta.max_time_ms < start_ms || seg.meta.min_time_ms > end_ms {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            if let Some(s) = svc {
                if !name_list_may_contain(&seg.meta.services, s) {
                    continue;
                }
            }

            // Fast header-only path when segment is fully inside `[start_ms, end_ms]` and
            // matches single-tenant + single-service (or unscoped).
            let seg_fully_inside = seg.meta.min_time_ms >= start_ms && seg.meta.max_time_ms <= end_ms;
            let service_matches_all = svc.is_none()
                || (seg.meta.services.len() == 1
                    && !name_list_overflowed(&seg.meta.services)
                    && svc == Some(seg.meta.services[0].as_str()));
            let tenant_matches_all = tenant_filter.is_none()
                || (seg.tenants.len() == 1 && tenant_filter == Some(seg.tenants[0].as_str()));
            // f039: an overflowed (capped) name list is not the full catalog -> read the chunks.
            if seg_fully_inside
                && service_matches_all
                && tenant_matches_all
                && !name_list_overflowed(&seg.meta.metric_names)
            {
                for m in &seg.meta.metric_names {
                    insert_bounded(&mut names, m.clone());
                }
                continue;
            }

            let open_seg = match self.load_open_metric_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel metric segment header during list_metric_catalog"
                    );
                    continue;
                }
            };
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_METRIC_SEG_MAGIC)
            {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel metric segment during list_metric_catalog"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if cmeta.max_time_ms < start_ms || cmeta.min_time_ms > end_ms {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                if let Some(s) = svc {
                    if !name_list_may_contain(&cmeta.services, s) {
                        continue;
                    }
                }
                let chunk_inside = cmeta.min_time_ms >= start_ms && cmeta.max_time_ms <= end_ms;
                let chunk_svc_all = svc.is_none()
                    || (cmeta.services.len() == 1
                        && !name_list_overflowed(&cmeta.services)
                        && svc == Some(cmeta.services[0].as_str()));
                let chunk_tenant_all = tenant_filter.is_none()
                    || (cmeta.tenants.len() == 1
                        && tenant_filter == Some(cmeta.tenants[0].as_str()));
                if chunk_inside
                    && chunk_svc_all
                    && chunk_tenant_all
                    && !name_list_overflowed(&cmeta.metric_names)
                {
                    for m in &cmeta.metric_names {
                        insert_bounded(&mut names, m.clone());
                    }
                    continue;
                }
                let pts = match reader.read_metric_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel metric chunk during list_metric_catalog"
                        );
                        continue;
                    }
                };
                for pt in pts {
                    if pt.timestamp_ms < start_ms || pt.timestamp_ms > end_ms {
                        continue;
                    }
                    if !record_matches_tenant(&pt.tenant_id, tenant_filter) {
                        continue;
                    }
                    if let Some(s) = svc {
                        if pt.service_name != s {
                            continue;
                        }
                    }
                    if !pt.metric_name.is_empty() {
                        insert_bounded(&mut names, pt.metric_name);
                    }
                }
            }
        }
        for pt in pending {
            if pt.timestamp_ms < start_ms || pt.timestamp_ms > end_ms {
                continue;
            }
            if let Some(s) = svc {
                if pt.service_name != s {
                    continue;
                }
            }
            if !pt.metric_name.is_empty() {
                insert_bounded(&mut names, pt.metric_name);
            }
        }

        let partial = names.len() > cap;
        let out: Vec<String> = names.into_iter().take(cap).collect();
        Ok((out, partial))
    }

    /// List distinct tag/attribute keys for `metric_name` in `[start_ms, end_ms]`.
    pub fn list_metric_tag_keys(
        &self,
        metric_name: &str,
        start_ms: i64,
        end_ms: i64,
        cap: usize,
    ) -> Result<Vec<String>> {
        self.list_metric_tag_keys_for_tenant(None, metric_name, start_ms, end_ms, cap)
    }

    /// Tenant-scoped streaming variant of [`Self::list_metric_tag_keys`].
    pub fn list_metric_tag_keys_for_tenant(
        &self,
        tenant_id: Option<&str>,
        metric_name: &str,
        start_ms: i64,
        end_ms: i64,
        cap: usize,
    ) -> Result<Vec<String>> {
        let q = OtelMetricSeriesQuery {
            metric_name: metric_name.to_string(),
            service_name: None,
            start_ms,
            end_ms,
            step_secs: 60,
            agg: OtelMetricAgg::Avg,
            group_by: None,
            filters: Vec::new(),
        };
        let cap = cap.max(1);
        let mut keys = BTreeSet::new();
        self.for_each_matching_metric_point_for_tenant(tenant_id, &q, false, |pt| {
            for k in pt.attributes.keys().chain(pt.resource_attributes.keys()) {
                if !is_valid_otel_tag_key(k) {
                    continue;
                }
                if keys.len() < cap {
                    keys.insert(k.clone());
                } else if keys.last().is_some_and(|max_k| k.as_str() < max_k.as_str()) {
                    if keys.insert(k.clone()) {
                        keys.pop_last();
                    }
                }
            }
            ControlFlow::Continue(())
        })?;
        Ok(keys.into_iter().collect())
    }

    /// List distinct non-empty values for tag `key` on `metric_name` in `[start_ms, end_ms]`.
    pub fn list_metric_tag_values(
        &self,
        metric_name: &str,
        key: &str,
        start_ms: i64,
        end_ms: i64,
        cap: usize,
    ) -> Result<Vec<String>> {
        self.list_metric_tag_values_for_tenant(None, metric_name, key, start_ms, end_ms, cap)
    }

    /// Tenant-scoped streaming variant of [`Self::list_metric_tag_values`].
    pub fn list_metric_tag_values_for_tenant(
        &self,
        tenant_id: Option<&str>,
        metric_name: &str,
        key: &str,
        start_ms: i64,
        end_ms: i64,
        cap: usize,
    ) -> Result<Vec<String>> {
        let q = OtelMetricSeriesQuery {
            metric_name: metric_name.to_string(),
            service_name: None,
            start_ms,
            end_ms,
            step_secs: 60,
            agg: OtelMetricAgg::Avg,
            group_by: None,
            filters: Vec::new(),
        };
        let cap = cap.max(1);
        let mut vals = BTreeSet::new();
        self.for_each_matching_metric_point_for_tenant(tenant_id, &q, false, |pt| {
            let v = pt.resolve_tag(key);
            if !v.is_empty() {
                if vals.len() < cap {
                    vals.insert(v);
                } else if vals.last().is_some_and(|max_v| v.as_str() < max_v.as_str()) {
                    if vals.insert(v) {
                        vals.pop_last();
                    }
                }
            }
            ControlFlow::Continue(())
        })?;
        Ok(vals.into_iter().collect())
    }

    // ========================================================================
    // Raw Scans for nPL `dataset=spans` & `dataset=metrics` (Bounded Top-K Heap, P1-6)
    // ========================================================================

    /// Scan span records overlapping `[start_ns, end_ns]`, newest-first, bounded by `limit`
    /// using an `O(limit)` bounded top-K `BinaryHeap` (P1-6) and [`DEFAULT_OTEL_SCAN_MAX_BYTES`]
    /// (`128 MiB`) cumulative byte cap.
    pub fn scan_spans(
        &self,
        start_ns: Option<i64>,
        end_ns: Option<i64>,
        limit: usize,
    ) -> Result<Vec<OtelSpanRecord>> {
        self.scan_spans_for_tenant(None, start_ns, end_ns, limit)
    }

    /// Tenant-scoped bounded top-K span scan (`O(limit)` rows AND `<= 128 MiB` heap; P1-6).
    pub fn scan_spans_for_tenant(
        &self,
        tenant_id: Option<&str>,
        start_ns: Option<i64>,
        end_ns: Option<i64>,
        limit: usize,
    ) -> Result<Vec<OtelSpanRecord>> {
        self.scan_spans_for_tenant_with_byte_cap(
            tenant_id,
            start_ns,
            end_ns,
            limit,
            DEFAULT_OTEL_SCAN_MAX_BYTES,
        )
    }

    pub(crate) fn scan_spans_for_tenant_with_byte_cap(
        &self,
        tenant_id: Option<&str>,
        start_ns: Option<i64>,
        end_ns: Option<i64>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Vec<OtelSpanRecord>> {
        self.refresh_if_changed()?;
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let snap = self.snapshot.load();
        let pending = self.pending_spans_snapshot(snap.span_generation, tenant_filter);
        let cap = limit.max(1);
        let max_bytes = max_bytes.max(1);
        let mut heap: BinaryHeap<TopSpanEntry> = BinaryHeap::with_capacity(cap.min(4096) + 1);
        let mut heap_bytes: usize = 0;

        #[inline]
        fn push_span(
            heap: &mut BinaryHeap<TopSpanEntry>,
            heap_bytes: &mut usize,
            cap: usize,
            max_bytes: usize,
            start_ns: Option<i64>,
            end_ns: Option<i64>,
            tenant_filter: Option<&str>,
            sp: OtelSpanRecord,
        ) {
            if start_ns.is_some_and(|s| sp.start_time_ns < s) {
                return;
            }
            if end_ns.is_some_and(|e| sp.start_time_ns > e) {
                return;
            }
            if !record_matches_tenant(&sp.tenant_id, tenant_filter) {
                return;
            }
            let est_bytes = estimate_span_heap_bytes(&sp);
            let entry = TopSpanEntry {
                span: sp,
                est_bytes,
            };
            if heap.len() < cap && heap_bytes.saturating_add(est_bytes) <= max_bytes {
                *heap_bytes = heap_bytes.saturating_add(est_bytes);
                heap.push(entry);
                return;
            }
            // If heap is empty and a single span exceeds max_bytes, keep at least 1 row only if
            // nothing else is retained? Skip oversized entry if we already have rows; if empty,
            // allow single newest span so callers never get empty results on a tiny budget.
            if heap.is_empty() {
                *heap_bytes = est_bytes;
                heap.push(entry);
                return;
            }
            if heap.peek().is_some_and(|worst| entry < *worst) {
                if est_bytes > max_bytes {
                    return;
                }
                while heap.len() >= cap || heap_bytes.saturating_add(est_bytes) > max_bytes {
                    let Some(worst) = heap.peek() else { break };
                    if !(entry < *worst) {
                        return;
                    }
                    if let Some(popped) = heap.pop() {
                        *heap_bytes = heap_bytes.saturating_sub(popped.est_bytes);
                    }
                }
                *heap_bytes = heap_bytes.saturating_add(est_bytes);
                heap.push(entry);
            }
        }

        // Consider newest pending spans first so heap cutoff prunes old segments early!
        for sp in pending {
            push_span(
                &mut heap,
                &mut heap_bytes,
                cap,
                max_bytes,
                start_ns,
                end_ns,
                tenant_filter,
                sp,
            );
        }

        for seg in snap.span_segments.iter().rev() {
            if start_ns.is_some_and(|s| seg.meta.max_time_ns < s) {
                continue;
            }
            if end_ns.is_some_and(|e| seg.meta.min_time_ns > e) {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            if (heap.len() >= cap || heap_bytes >= max_bytes)
                && heap
                    .peek()
                    .is_some_and(|w| seg.meta.max_time_ns < w.span.start_time_ns)
            {
                continue;
            }
            let open_seg = match self.load_open_span_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment header during scan_spans"
                    );
                    continue;
                }
            };
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_SPAN_SEG_MAGIC) {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel span segment during scan_spans"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if start_ns.is_some_and(|s| cmeta.max_time_ns < s) {
                    continue;
                }
                if end_ns.is_some_and(|e| cmeta.min_time_ns > e) {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                if (heap.len() >= cap || heap_bytes >= max_bytes)
                    && heap
                        .peek()
                        .is_some_and(|w| cmeta.max_time_ns < w.span.start_time_ns)
                {
                    continue;
                }
                let spans = match reader.read_span_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel span chunk during scan_spans"
                        );
                        continue;
                    }
                };
                for sp in spans {
                    push_span(
                        &mut heap,
                        &mut heap_bytes,
                        cap,
                        max_bytes,
                        start_ns,
                        end_ns,
                        tenant_filter,
                        sp,
                    );
                }
            }
        }

        Ok(heap.into_sorted_vec().into_iter().map(|e| e.span).collect())
    }

    /// Scan metric data points overlapping `[start_ms, end_ms]`, newest-first, bounded by `limit`
    /// using an `O(limit)` bounded top-K `BinaryHeap` (P1-6) and [`DEFAULT_OTEL_SCAN_MAX_BYTES`]
    /// (`128 MiB`) cumulative byte cap.
    pub fn scan_metrics(
        &self,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        limit: usize,
    ) -> Result<Vec<OtelMetricPoint>> {
        self.scan_metrics_for_tenant(None, start_ms, end_ms, limit)
    }

    /// Tenant-scoped bounded top-K metric scan (`O(limit)` rows AND `<= 128 MiB` heap; P1-6).
    pub fn scan_metrics_for_tenant(
        &self,
        tenant_id: Option<&str>,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        limit: usize,
    ) -> Result<Vec<OtelMetricPoint>> {
        self.scan_metrics_for_tenant_with_byte_cap(
            tenant_id,
            start_ms,
            end_ms,
            limit,
            DEFAULT_OTEL_SCAN_MAX_BYTES,
        )
    }

    pub(crate) fn scan_metrics_for_tenant_with_byte_cap(
        &self,
        tenant_id: Option<&str>,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Vec<OtelMetricPoint>> {
        self.refresh_if_changed()?;
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let snap = self.snapshot.load();
        let pending = self.pending_metrics_snapshot(snap.metric_generation, tenant_filter);
        let cap = limit.max(1);
        let max_bytes = max_bytes.max(1);
        let mut heap: BinaryHeap<TopMetricEntry> = BinaryHeap::with_capacity(cap.min(4096) + 1);
        let mut heap_bytes: usize = 0;

        #[inline]
        fn push_pt(
            heap: &mut BinaryHeap<TopMetricEntry>,
            heap_bytes: &mut usize,
            cap: usize,
            max_bytes: usize,
            start_ms: Option<i64>,
            end_ms: Option<i64>,
            tenant_filter: Option<&str>,
            pt: OtelMetricPoint,
        ) {
            if start_ms.is_some_and(|s| pt.timestamp_ms < s) {
                return;
            }
            if end_ms.is_some_and(|e| pt.timestamp_ms > e) {
                return;
            }
            if !record_matches_tenant(&pt.tenant_id, tenant_filter) {
                return;
            }
            let est_bytes = estimate_metric_heap_bytes(&pt);
            let entry = TopMetricEntry {
                point: pt,
                est_bytes,
            };
            if heap.len() < cap && heap_bytes.saturating_add(est_bytes) <= max_bytes {
                *heap_bytes = heap_bytes.saturating_add(est_bytes);
                heap.push(entry);
                return;
            }
            if heap.is_empty() {
                *heap_bytes = est_bytes;
                heap.push(entry);
                return;
            }
            if heap.peek().is_some_and(|worst| entry < *worst) {
                if est_bytes > max_bytes {
                    return;
                }
                while heap.len() >= cap || heap_bytes.saturating_add(est_bytes) > max_bytes {
                    let Some(worst) = heap.peek() else { break };
                    if !(entry < *worst) {
                        return;
                    }
                    if let Some(popped) = heap.pop() {
                        *heap_bytes = heap_bytes.saturating_sub(popped.est_bytes);
                    }
                }
                *heap_bytes = heap_bytes.saturating_add(est_bytes);
                heap.push(entry);
            }
        }

        for pt in pending {
            push_pt(
                &mut heap,
                &mut heap_bytes,
                cap,
                max_bytes,
                start_ms,
                end_ms,
                tenant_filter,
                pt,
            );
        }

        for seg in snap.metric_segments.iter().rev() {
            if start_ms.is_some_and(|s| seg.meta.max_time_ms < s) {
                continue;
            }
            if end_ms.is_some_and(|e| seg.meta.min_time_ms > e) {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            if (heap.len() >= cap || heap_bytes >= max_bytes)
                && heap
                    .peek()
                    .is_some_and(|w| seg.meta.max_time_ms < w.point.timestamp_ms)
            {
                continue;
            }
            let open_seg = match self.load_open_metric_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel metric segment header during scan_metrics"
                    );
                    continue;
                }
            };
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_METRIC_SEG_MAGIC)
            {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel metric segment during scan_metrics"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if start_ms.is_some_and(|s| cmeta.max_time_ms < s) {
                    continue;
                }
                if end_ms.is_some_and(|e| cmeta.min_time_ms > e) {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                if (heap.len() >= cap || heap_bytes >= max_bytes)
                    && heap
                        .peek()
                        .is_some_and(|w| cmeta.max_time_ms < w.point.timestamp_ms)
                {
                    continue;
                }
                let pts = match reader.read_metric_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel metric chunk during scan_metrics"
                        );
                        continue;
                    }
                };
                for pt in pts {
                    push_pt(
                        &mut heap,
                        &mut heap_bytes,
                        cap,
                        max_bytes,
                        start_ms,
                        end_ms,
                        tenant_filter,
                        pt,
                    );
                }
            }
        }

        Ok(heap
            .into_sorted_vec()
            .into_iter()
            .map(|e| e.point)
            .collect())
    }

    /// Stream matching metric points chunk-by-chunk directly into `on_point` without ever
    /// materializing a full-window `Vec<OtelMetricPoint>`.
    fn for_each_matching_metric_point_for_tenant<F>(
        &self,
        tenant_id: Option<&str>,
        query: &OtelMetricSeriesQuery,
        apply_tag_filters: bool,
        mut on_point: F,
    ) -> Result<()>
    where
        F: FnMut(OtelMetricPoint) -> ControlFlow<()>,
    {
        self.refresh_if_changed()?;
        let tenant_filter = normalize_tenant_filter(tenant_id);
        let snap = self.snapshot.load();
        let pending = self.pending_metrics_snapshot(snap.metric_generation, tenant_filter);
        let svc = query
            .service_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        for seg in &snap.metric_segments {
            if seg.meta.max_time_ms < query.start_ms || seg.meta.min_time_ms > query.end_ms {
                continue;
            }
            if !tenants_allow(&seg.tenants, tenant_filter) {
                continue;
            }
            if !sorted_name_list_may_contain(&seg.meta.metric_names, &query.metric_name) {
                continue;
            }
            if let Some(s) = svc {
                if !name_list_may_contain(&seg.meta.services, s) {
                    continue;
                }
            }

            let open_seg = match self.load_open_metric_segment(seg) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel metric segment header during metric query"
                    );
                    continue;
                }
            };
            let mut reader = match OpenSegmentPayloadReader::open(&seg.path, &OTEL_METRIC_SEG_MAGIC)
            {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %seg.path.display(),
                        error = %err,
                        "Skipping unreadable OTel metric segment during metric query"
                    );
                    continue;
                }
            };
            for cmeta in &open_seg.chunks {
                if cmeta.max_time_ms < query.start_ms || cmeta.min_time_ms > query.end_ms {
                    continue;
                }
                if !tenants_allow(&cmeta.tenants, tenant_filter) {
                    continue;
                }
                if !sorted_name_list_may_contain(&cmeta.metric_names, &query.metric_name) {
                    continue;
                }
                if let Some(s) = svc {
                    if !name_list_may_contain(&cmeta.services, s) {
                        continue;
                    }
                }
                let pts = match reader.read_metric_chunk(cmeta) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            path = %seg.path.display(),
                            error = %err,
                            "Skipping corrupt OTel metric chunk during metric query"
                        );
                        continue;
                    }
                };
                for pt in pts {
                    if pt.metric_name != query.metric_name {
                        continue;
                    }
                    if pt.timestamp_ms < query.start_ms || pt.timestamp_ms > query.end_ms {
                        continue;
                    }
                    if !record_matches_tenant(&pt.tenant_id, tenant_filter) {
                        continue;
                    }
                    if let Some(s) = svc {
                        if pt.service_name != s {
                            continue;
                        }
                    }
                    if apply_tag_filters
                        && !query
                            .filters
                            .iter()
                            .all(|f| pt.resolve_tag(&f.key) == f.value)
                    {
                        continue;
                    }
                    if on_point(pt).is_break() {
                        return Ok(());
                    }
                }
            }
        }
        for pt in pending {
            if pt.metric_name != query.metric_name {
                continue;
            }
            if pt.timestamp_ms < query.start_ms || pt.timestamp_ms > query.end_ms {
                continue;
            }
            if let Some(s) = svc {
                if pt.service_name != s {
                    continue;
                }
            }
            if apply_tag_filters
                && !query
                    .filters
                    .iter()
                    .all(|f| pt.resolve_tag(&f.key) == f.value)
            {
                continue;
            }
            if on_point(pt).is_break() {
                return Ok(());
            }
        }
        Ok(())
    }
}

// ============================================================================
// Bounded Top-K Heap Entries, Tenant Helpers & Cross-Process Advisory Flock
// ============================================================================

/// Wrapper for bounded top-K span scans (`BinaryHeap` keeps worst element at root for O(log K)
/// eviction and `into_sorted_vec()` emits exact `(start_time_ns DESC, span_id ASC)` order).
struct TopSpanEntry {
    span: OtelSpanRecord,
    est_bytes: usize,
}

impl PartialEq for TopSpanEntry {
    fn eq(&self, other: &Self) -> bool {
        self.span.start_time_ns == other.span.start_time_ns
            && self.span.span_id == other.span.span_id
    }
}

impl Eq for TopSpanEntry {}

impl PartialOrd for TopSpanEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TopSpanEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .span
            .start_time_ns
            .cmp(&self.span.start_time_ns)
            .then_with(|| self.span.span_id.cmp(&other.span.span_id))
    }
}

/// Wrapper for bounded top-K metric scans (`into_sorted_vec()` emits `(timestamp_ms DESC, metric_name ASC)`).
struct TopMetricEntry {
    point: OtelMetricPoint,
    est_bytes: usize,
}

impl PartialEq for TopMetricEntry {
    fn eq(&self, other: &Self) -> bool {
        self.point.timestamp_ms == other.point.timestamp_ms
            && self.point.metric_name == other.point.metric_name
    }
}

impl Eq for TopMetricEntry {}

impl PartialOrd for TopMetricEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TopMetricEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .point
            .timestamp_ms
            .cmp(&self.point.timestamp_ms)
            .then_with(|| self.point.metric_name.cmp(&other.point.metric_name))
    }
}

/// Wrapper for bounded top-20 RUM recent errors (`BinaryHeap` keeps oldest error at root for
/// O(1) rejection of older events; `into_sorted_vec()` emits newest-first `timestamp_ns DESC`).
struct RumRecentErrorEntry(OtelRumRecentError);

impl PartialEq for RumRecentErrorEntry {
    fn eq(&self, other: &Self) -> bool {
        self.0.timestamp_ns == other.0.timestamp_ns
            && self.0.message == other.0.message
            && self.0.page == other.0.page
    }
}

impl Eq for RumRecentErrorEntry {}

impl PartialOrd for RumRecentErrorEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RumRecentErrorEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .0
            .timestamp_ns
            .cmp(&self.0.timestamp_ns)
            .then_with(|| self.0.page.cmp(&other.0.page))
            .then_with(|| self.0.message.cmp(&other.0.message))
    }
}

fn estimate_json_value_heap_bytes(v: &Value, depth: u8) -> usize {
    if depth > 8 {
        return 32;
    }
    match v {
        Value::Null | Value::Bool(_) | Value::Number(_) => 16,
        Value::String(s) => 24usize.saturating_add(s.len()),
        Value::Array(arr) => arr.iter().fold(24usize, |acc, item| {
            acc.saturating_add(estimate_json_value_heap_bytes(item, depth + 1))
        }),
        Value::Object(map) => map.iter().fold(48usize, |acc, (k, val)| {
            acc.saturating_add(k.len())
                .saturating_add(32)
                .saturating_add(estimate_json_value_heap_bytes(val, depth + 1))
        }),
    }
}

fn estimate_json_map_heap_bytes(map: &Map<String, Value>) -> usize {
    map.iter().fold(0usize, |acc, (k, val)| {
        acc.saturating_add(k.len())
            .saturating_add(48)
            .saturating_add(estimate_json_value_heap_bytes(val, 0))
    })
}

fn estimate_span_heap_bytes(sp: &OtelSpanRecord) -> usize {
    let opt = |o: &Option<String>| o.as_ref().map_or(0, String::len);
    std::mem::size_of::<OtelSpanRecord>()
        .saturating_add(sp.trace_id.len())
        .saturating_add(sp.span_id.len())
        .saturating_add(sp.parent_span_id.len())
        .saturating_add(sp.service_name.len())
        .saturating_add(sp.span_name.len())
        .saturating_add(sp.span_kind.len())
        .saturating_add(sp.status_code.len())
        .saturating_add(sp.status_message.len())
        .saturating_add(opt(&sp.http_method))
        .saturating_add(opt(&sp.http_route))
        .saturating_add(opt(&sp.host_name))
        .saturating_add(opt(&sp.peer_ip))
        .saturating_add(sp.tenant_id.len())
        .saturating_add(estimate_json_map_heap_bytes(&sp.attributes))
        .saturating_add(estimate_json_map_heap_bytes(&sp.resource_attributes))
        .saturating_add(sp.events.iter().fold(0usize, |acc, ev| {
            acc.saturating_add(estimate_json_value_heap_bytes(ev, 0))
        }))
}

fn estimate_metric_heap_bytes(pt: &OtelMetricPoint) -> usize {
    std::mem::size_of::<OtelMetricPoint>()
        .saturating_add(pt.metric_name.len())
        .saturating_add(pt.metric_type.len())
        .saturating_add(pt.service_name.len())
        .saturating_add(pt.host_name.as_ref().map_or(0, String::len))
        .saturating_add(pt.unit.len())
        .saturating_add(pt.tenant_id.len())
        .saturating_add(pt.bucket_counts.len().saturating_mul(8))
        .saturating_add(pt.explicit_bounds.len().saturating_mul(8))
        .saturating_add(estimate_json_map_heap_bytes(&pt.attributes))
        .saturating_add(estimate_json_map_heap_bytes(&pt.resource_attributes))
}

/// Cross-process advisory exclusive `flock` guarding OTel manifest read-modify-write cycles (P2-5).
/// Zero `unsafe`: uses stabilized `std::fs::File::lock` / `File::unlock`.
struct ManifestFileLock {
    file: File,
}

impl ManifestFileLock {
    fn acquire(dir: &Path) -> Result<Self> {
        let lock_path = dir.join(".manifest.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("open OTel manifest lock {}", lock_path.display()))?;
        file.lock()
            .with_context(|| format!("acquire advisory flock on {}", lock_path.display()))?;
        Ok(Self { file })
    }
}

impl Drop for ManifestFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[inline]
fn normalize_tenant_filter(tenant_id: Option<&str>) -> Option<&str> {
    tenant_id.map(str::trim).filter(|s| !s.is_empty())
}

fn prune_stale_remote_cache(remote_root: &Path, active_paths: &HashSet<PathBuf>) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    let Ok(node_dirs) = fs::read_dir(remote_root) else {
        return removed;
    };
    for node_entry in node_dirs.flatten() {
        let node_dir = node_entry.path();
        if !node_dir.is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(&node_dir) else {
            continue;
        };
        for file_entry in files.flatten() {
            let p = file_entry.path();
            if p.is_file() && !active_paths.contains(&p) {
                if fs::remove_file(&p).is_ok() {
                    removed.push(p);
                }
            }
        }
    }
    removed
}

fn normalize_otel_object_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        "otel".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_otel_node_id(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        "node-0".to_string()
    } else if trimmed.len() > 128 {
        trimmed[..128].to_string()
    } else {
        trimmed.to_string()
    }
}

fn merge_span_segments(
    local: &[Arc<SpanSegmentRef>],
    remote: &[Arc<SpanSegmentRef>],
) -> Vec<Arc<SpanSegmentRef>> {
    if remote.is_empty() {
        return local.to_vec();
    }
    if local.is_empty() {
        return remote.to_vec();
    }
    let mut out = Vec::with_capacity(local.len() + remote.len());
    let mut seen_ids: HashSet<&str> = HashSet::with_capacity(local.len() + remote.len());
    for seg in local {
        seen_ids.insert(seg.meta.segment_id.as_str());
        out.push(Arc::clone(seg));
    }
    for seg in remote {
        if !seen_ids.contains(seg.meta.segment_id.as_str()) {
            out.push(Arc::clone(seg));
        }
    }
    out
}

fn merge_metric_segments(
    local: &[Arc<MetricSegmentRef>],
    remote: &[Arc<MetricSegmentRef>],
) -> Vec<Arc<MetricSegmentRef>> {
    if remote.is_empty() {
        return local.to_vec();
    }
    if local.is_empty() {
        return remote.to_vec();
    }
    let mut out = Vec::with_capacity(local.len() + remote.len());
    let mut seen_ids: HashSet<&str> = HashSet::with_capacity(local.len() + remote.len());
    for seg in local {
        seen_ids.insert(seg.meta.segment_id.as_str());
        out.push(Arc::clone(seg));
    }
    for seg in remote {
        if !seen_ids.contains(seg.meta.segment_id.as_str()) {
            out.push(Arc::clone(seg));
        }
    }
    out
}

#[inline]
fn tenants_allow(tenants: &[String], tenant_filter: Option<&str>) -> bool {
    match tenant_filter {
        None => true,
        Some(t) => tenants.is_empty() || tenants.iter().any(|x| x.eq_ignore_ascii_case(t)),
    }
}

#[inline]
fn record_matches_tenant(record_tenant: &str, tenant_filter: Option<&str>) -> bool {
    match tenant_filter {
        None => true,
        Some(t) => record_tenant.eq_ignore_ascii_case(t),
    }
}

fn normalize_spans(spans: &mut [OtelSpanRecord]) {
    for sp in spans {
        sp.trace_id = sp.trace_id.trim().to_ascii_lowercase();
        sp.span_id = sp.span_id.trim().to_ascii_lowercase();
        sp.parent_span_id = sp.parent_span_id.trim().to_ascii_lowercase();
        sp.tenant_id = normalize_otel_tenant(&sp.tenant_id);
        // Mythos f013: bound every plain string so a single row can never outgrow a chunk.
        for s in [
            &mut sp.trace_id,
            &mut sp.span_id,
            &mut sp.parent_span_id,
            &mut sp.service_name,
            &mut sp.span_name,
            &mut sp.span_kind,
            &mut sp.status_code,
            &mut sp.status_message,
            &mut sp.tenant_id,
        ] {
            clamp_row_string(s);
        }
        for s in [
            &mut sp.http_method,
            &mut sp.http_route,
            &mut sp.host_name,
            &mut sp.peer_ip,
        ]
        .into_iter()
        .flatten()
        {
            clamp_row_string(s);
        }
    }
}

fn normalize_metrics(points: &mut [OtelMetricPoint]) {
    for pt in points {
        pt.tenant_id = normalize_otel_tenant(&pt.tenant_id);
        // Mythos f013: Vector-sourced metric names / tags are not length-capped upstream.
        for s in [
            &mut pt.metric_name,
            &mut pt.metric_type,
            &mut pt.service_name,
            &mut pt.unit,
            &mut pt.tenant_id,
        ] {
            clamp_row_string(s);
        }
        if let Some(h) = pt.host_name.as_mut() {
            clamp_row_string(h);
        }
        // f169: the WAL is JSON, which has no NaN/Infinity. Same mapping as the OTLP decoder.
        for v in [&mut pt.value_f64, &mut pt.sum] {
            if !v.is_finite() {
                *v = 0.0;
            }
        }
        pt.explicit_bounds.retain(|b| b.is_finite());
        pt.bucket_counts.truncate(MAX_OTEL_ROW_VEC_LEN);
        pt.explicit_bounds.truncate(MAX_OTEL_ROW_VEC_LEN);
    }
}

/// Truncate a row's plain string field to [`MAX_OTEL_ROW_STRING_BYTES`] (UTF-8 safe).
fn clamp_row_string(s: &mut String) {
    if s.len() > MAX_OTEL_ROW_STRING_BYTES {
        let keep = truncate_utf8_prefix(s, MAX_OTEL_ROW_STRING_BYTES).len();
        s.truncate(keep);
    }
}

// ============================================================================
// Segment Reader Helpers (Supports V1 Legacy + V2 Tenant-Scoped Formats)
// ============================================================================

/// Bounded legacy-compatible bincode deserialization: uses fixint encoding + trailing bytes
/// (exact wire match with `bincode::serialize`), capped at `raw.len()` so forged length prefixes
/// inside corrupt headers/chunks can never trigger multi-GiB allocations (`#484 #5`).
fn bincode_deserialize_bounded<T: for<'de> Deserialize<'de>>(raw: &[u8]) -> Result<T> {
    use bincode::Options;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(raw.len() as u64)
        .deserialize(raw)
        .map_err(|e| anyhow!("{e}"))
}

#[derive(Debug)]
struct OpenSegmentPayloadReader {
    file: File,
    file_len: u64,
    version: u32,
    payload_base: u64,
}

impl OpenSegmentPayloadReader {
    fn open(path: &Path, expected_magic: &[u8; 8]) -> Result<Self> {
        let mut file =
            File::open(path).with_context(|| format!("open OTel segment {}", path.display()))?;
        let file_len = file
            .metadata()
            .with_context(|| format!("stat OTel segment {}", path.display()))?
            .len();
        if file_len < 16 {
            bail!(
                "OTel segment {} is truncated ({file_len} bytes < 16 byte header prefix)",
                path.display()
            );
        }
        let mut prefix = [0u8; 16];
        file.read_exact(&mut prefix)
            .with_context(|| format!("read prefix of {}", path.display()))?;
        if &prefix[0..8] != expected_magic {
            bail!("invalid OTel segment magic in {}", path.display());
        }
        let ver = u32::from_le_bytes([prefix[8], prefix[9], prefix[10], prefix[11]]);
        if ver != OTEL_SEG_FORMAT_VERSION && ver != OTEL_SEG_FORMAT_VERSION_V1 {
            bail!("unsupported OTel segment version {ver} in {}", path.display());
        }
        let header_len = u32::from_le_bytes([prefix[12], prefix[13], prefix[14], prefix[15]]);
        if (header_len as usize) > MAX_OTEL_HEADER_BYTES {
            bail!(
                "OTel segment header size {header_len} exceeds safety cap {MAX_OTEL_HEADER_BYTES}"
            );
        }
        let payload_base = 16u64
            .checked_add(header_len as u64)
            .ok_or_else(|| anyhow!("OTel segment header offset overflow in {}", path.display()))?;
        if payload_base > file_len {
            bail!(
                "OTel segment header end {payload_base} exceeds file length {file_len} in {}",
                path.display()
            );
        }
        Ok(Self {
            file,
            file_len,
            version: ver,
            payload_base,
        })
    }

    fn read_validated_compressed_chunk(
        &mut self,
        offset: u64,
        compressed_len: u32,
        uncompressed_len: u32,
    ) -> Result<Vec<u8>> {
        if (uncompressed_len as usize) > MAX_DECOMPRESSED_CHUNK_BYTES {
            bail!(
                "OTel chunk uncompressed_len {uncompressed_len} exceeds cap {MAX_DECOMPRESSED_CHUNK_BYTES}"
            );
        }
        let max_compressed = MAX_DECOMPRESSED_CHUNK_BYTES.saturating_add(64 * 1024);
        if (compressed_len as usize) > max_compressed {
            bail!(
                "OTel chunk compressed_len {compressed_len} exceeds cap {max_compressed}"
            );
        }
        let start = self
            .payload_base
            .checked_add(offset)
            .ok_or_else(|| anyhow!("OTel chunk start offset overflow"))?;
        let end = start
            .checked_add(compressed_len as u64)
            .ok_or_else(|| anyhow!("OTel chunk end offset overflow"))?;
        if end > self.file_len {
            bail!(
                "OTel chunk byte range [{start}..{end}) exceeds segment file length {}",
                self.file_len
            );
        }
        self.file.seek(SeekFrom::Start(start))?;
        let mut compressed = vec![0u8; compressed_len as usize];
        self.file.read_exact(&mut compressed)?;
        Ok(zstd_decompress_bounded(
            &compressed,
            uncompressed_len as usize,
        )?)
    }

    fn read_span_chunk(&mut self, meta: &OpenSpanChunkMeta) -> Result<Vec<OtelSpanRecord>> {
        let raw = self.read_validated_compressed_chunk(
            meta.offset,
            meta.compressed_len,
            meta.uncompressed_len,
        )?;
        if self.version == OTEL_SEG_FORMAT_VERSION_V1 {
            let cols: OtelSpanChunkColumnsV1 = bincode_deserialize_bounded(&raw)
                .context("deserialize OtelSpanChunkColumnsV1")?;
            let n = cols.trace_id.len();
            if cols.span_id.len() != n
                || cols.parent_span_id.len() != n
                || cols.service_name.len() != n
                || cols.span_name.len() != n
                || cols.span_kind.len() != n
                || cols.start_time_ns.len() != n
                || cols.end_time_ns.len() != n
                || cols.duration_ns.len() != n
                || cols.status_code.len() != n
                || cols.status_message.len() != n
                || cols.http_method.len() != n
                || cols.http_status_code.len() != n
                || cols.http_route.len() != n
                || cols.host_name.len() != n
                || cols.peer_ip.len() != n
                || cols.attributes_json.len() != n
                || cols.resource_attributes_json.len() != n
                || cols.events_json.len() != n
            {
                bail!("corrupt OtelSpanChunkColumnsV1: mismatched column lengths");
            }
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                out.push(OtelSpanRecord {
                    trace_id: cols.trace_id[i].clone(),
                    span_id: cols.span_id[i].clone(),
                    parent_span_id: cols.parent_span_id[i].clone(),
                    service_name: cols.service_name[i].clone(),
                    span_name: cols.span_name[i].clone(),
                    span_kind: cols.span_kind[i].clone(),
                    start_time_ns: cols.start_time_ns[i],
                    end_time_ns: cols.end_time_ns[i],
                    duration_ns: cols.duration_ns[i],
                    status_code: cols.status_code[i].clone(),
                    status_message: cols.status_message[i].clone(),
                    http_method: cols.http_method[i].clone(),
                    http_status_code: cols.http_status_code[i],
                    http_route: cols.http_route[i].clone(),
                    host_name: cols.host_name[i].clone(),
                    peer_ip: cols.peer_ip[i].clone(),
                    attributes: parse_json_map(&cols.attributes_json[i]),
                    resource_attributes: parse_json_map(&cols.resource_attributes_json[i]),
                    events: parse_json_vec(&cols.events_json[i]),
                    tenant_id: default_tenant_id(),
                });
            }
            return Ok(out);
        }

        let cols: OtelSpanChunkColumns =
            bincode_deserialize_bounded(&raw).context("deserialize OtelSpanChunkColumns")?;
        let n = cols.trace_id.len();
        if cols.span_id.len() != n
            || cols.parent_span_id.len() != n
            || cols.service_name.len() != n
            || cols.span_name.len() != n
            || cols.span_kind.len() != n
            || cols.start_time_ns.len() != n
            || cols.end_time_ns.len() != n
            || cols.duration_ns.len() != n
            || cols.status_code.len() != n
            || cols.status_message.len() != n
            || cols.http_method.len() != n
            || cols.http_status_code.len() != n
            || cols.http_route.len() != n
            || cols.host_name.len() != n
            || cols.peer_ip.len() != n
            || cols.attributes_json.len() != n
            || cols.resource_attributes_json.len() != n
            || cols.events_json.len() != n
            || cols.tenant_id.len() != n
        {
            bail!("corrupt OtelSpanChunkColumns: mismatched column lengths");
        }
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let attributes = parse_json_map(&cols.attributes_json[i]);
            let resource_attributes = parse_json_map(&cols.resource_attributes_json[i]);
            let events = parse_json_vec(&cols.events_json[i]);
            out.push(OtelSpanRecord {
                trace_id: cols.trace_id[i].clone(),
                span_id: cols.span_id[i].clone(),
                parent_span_id: cols.parent_span_id[i].clone(),
                service_name: cols.service_name[i].clone(),
                span_name: cols.span_name[i].clone(),
                span_kind: cols.span_kind[i].clone(),
                start_time_ns: cols.start_time_ns[i],
                end_time_ns: cols.end_time_ns[i],
                duration_ns: cols.duration_ns[i],
                status_code: cols.status_code[i].clone(),
                status_message: cols.status_message[i].clone(),
                http_method: cols.http_method[i].clone(),
                http_status_code: cols.http_status_code[i],
                http_route: cols.http_route[i].clone(),
                host_name: cols.host_name[i].clone(),
                peer_ip: cols.peer_ip[i].clone(),
                attributes,
                resource_attributes,
                events,
                tenant_id: normalize_otel_tenant(&cols.tenant_id[i]),
            });
        }
        Ok(out)
    }

    fn read_metric_chunk(&mut self, meta: &OtelMetricChunkMeta) -> Result<Vec<OtelMetricPoint>> {
        let raw = self.read_validated_compressed_chunk(
            meta.offset,
            meta.compressed_len,
            meta.uncompressed_len,
        )?;
        if self.version == OTEL_SEG_FORMAT_VERSION_V1 {
            let cols: OtelMetricChunkColumnsV1 = bincode_deserialize_bounded(&raw)
                .context("deserialize OtelMetricChunkColumnsV1")?;
            let n = cols.metric_name.len();
            if cols.metric_type.len() != n
                || cols.service_name.len() != n
                || cols.host_name.len() != n
                || cols.timestamp_ms.len() != n
                || cols.value_f64.len() != n
                || cols.count.len() != n
                || cols.sum.len() != n
                || cols.unit.len() != n
                || cols.attributes_json.len() != n
                || cols.resource_attributes_json.len() != n
                || cols.aggregation_temporality.len() != n
                || cols.bucket_counts.len() != n
                || cols.explicit_bounds.len() != n
            {
                bail!("corrupt OtelMetricChunkColumnsV1: mismatched column lengths");
            }
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                out.push(OtelMetricPoint {
                    metric_name: cols.metric_name[i].clone(),
                    metric_type: cols.metric_type[i].clone(),
                    service_name: cols.service_name[i].clone(),
                    host_name: cols.host_name[i].clone(),
                    timestamp_ms: cols.timestamp_ms[i],
                    value_f64: cols.value_f64[i],
                    count: cols.count[i],
                    sum: cols.sum[i],
                    unit: cols.unit[i].clone(),
                    attributes: parse_json_map(&cols.attributes_json[i]),
                    resource_attributes: parse_json_map(&cols.resource_attributes_json[i]),
                    aggregation_temporality: cols.aggregation_temporality[i],
                    bucket_counts: cols.bucket_counts[i].clone(),
                    explicit_bounds: cols.explicit_bounds[i].clone(),
                    tenant_id: default_tenant_id(),
                });
            }
            return Ok(out);
        }

        let cols: OtelMetricChunkColumns =
            bincode_deserialize_bounded(&raw).context("deserialize OtelMetricChunkColumns")?;
        let n = cols.metric_name.len();
        if cols.metric_type.len() != n
            || cols.service_name.len() != n
            || cols.host_name.len() != n
            || cols.timestamp_ms.len() != n
            || cols.value_f64.len() != n
            || cols.count.len() != n
            || cols.sum.len() != n
            || cols.unit.len() != n
            || cols.attributes_json.len() != n
            || cols.resource_attributes_json.len() != n
            || cols.aggregation_temporality.len() != n
            || cols.bucket_counts.len() != n
            || cols.explicit_bounds.len() != n
            || cols.tenant_id.len() != n
        {
            bail!("corrupt OtelMetricChunkColumns: mismatched column lengths");
        }
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            out.push(OtelMetricPoint {
                metric_name: cols.metric_name[i].clone(),
                metric_type: cols.metric_type[i].clone(),
                service_name: cols.service_name[i].clone(),
                host_name: cols.host_name[i].clone(),
                timestamp_ms: cols.timestamp_ms[i],
                value_f64: cols.value_f64[i],
                count: cols.count[i],
                sum: cols.sum[i],
                unit: cols.unit[i].clone(),
                attributes: parse_json_map(&cols.attributes_json[i]),
                resource_attributes: parse_json_map(&cols.resource_attributes_json[i]),
                aggregation_temporality: cols.aggregation_temporality[i],
                bucket_counts: cols.bucket_counts[i].clone(),
                explicit_bounds: cols.explicit_bounds[i].clone(),
                tenant_id: normalize_otel_tenant(&cols.tenant_id[i]),
            });
        }
        Ok(out)
    }
}

fn open_span_segment(path: PathBuf, mut meta: SpanSegmentMeta) -> Result<OpenSpanSegment> {
    let (ver, header_bytes) = read_header_bytes(&path, &OTEL_SPAN_SEG_MAGIC)?;
    if ver == OTEL_SEG_FORMAT_VERSION_V1 {
        let header: OtelSpanSegmentHeaderV1 = bincode_deserialize_bounded(&header_bytes)
            .context("deserialize OtelSpanSegmentHeaderV1")?;
        let mut est_bytes = header.trace_id_filter_bytes.len().saturating_add(512);
        let trace_filter = FuseFilter::from_bytes(&header.trace_id_filter_bytes)
            .map_err(|e| anyhow!("decode span segment trace_id filter: {e}"))?;
        let default_tenants = vec![default_tenant_id()];
        if meta.segment_id.is_empty() || meta.row_count != header.row_count {
            if meta.segment_id.is_empty() {
                meta.segment_id = header.segment_id;
            }
            meta.row_count = header.row_count;
            meta.min_time_ns = header.min_time_ns;
            meta.max_time_ns = header.max_time_ns;
            meta.services = header.services;
            meta.tenants = default_tenants.clone();
        }
        let mut chunks = Vec::with_capacity(header.chunks.len());
        for c in header.chunks {
            est_bytes = est_bytes
                .saturating_add(c.trace_id_filter_bytes.len())
                .saturating_add(c.min_service.len())
                .saturating_add(c.max_service.len())
                .saturating_add(160);
            let cf = FuseFilter::from_bytes(&c.trace_id_filter_bytes)
                .map_err(|e| anyhow!("decode span chunk trace_id filter: {e}"))?;
            chunks.push(OpenSpanChunkMeta {
                offset: c.offset,
                compressed_len: c.compressed_len,
                uncompressed_len: c.uncompressed_len,
                min_time_ns: c.min_time_ns,
                max_time_ns: c.max_time_ns,
                min_service: c.min_service,
                max_service: c.max_service,
                tenants: default_tenants.clone(),
                trace_filter: cf,
            });
        }
        return Ok(OpenSpanSegment {
            path,
            meta,
            tenants: default_tenants,
            trace_filter,
            chunks,
            est_bytes,
        });
    }

    let header: OtelSpanSegmentHeader = bincode_deserialize_bounded(&header_bytes)
        .context("deserialize OtelSpanSegmentHeader")?;
    if meta.segment_id.is_empty() || meta.row_count != header.row_count {
        if meta.segment_id.is_empty() {
            meta.segment_id = header.segment_id;
        }
        meta.row_count = header.row_count;
        meta.min_time_ns = header.min_time_ns;
        meta.max_time_ns = header.max_time_ns;
        meta.services = header.services;
        meta.tenants = header.tenants.clone();
    }
    let mut est_bytes = header
        .trace_id_filter_bytes
        .len()
        .saturating_add(header.tenants.iter().map(String::len).sum::<usize>())
        .saturating_add(512);
    let trace_filter = FuseFilter::from_bytes(&header.trace_id_filter_bytes)
        .map_err(|e| anyhow!("decode span segment trace_id filter: {e}"))?;
    let mut chunks = Vec::with_capacity(header.chunks.len());
    for c in header.chunks {
        est_bytes = est_bytes
            .saturating_add(c.trace_id_filter_bytes.len())
            .saturating_add(c.min_service.len())
            .saturating_add(c.max_service.len())
            .saturating_add(c.tenants.iter().map(String::len).sum::<usize>())
            .saturating_add(160);
        let cf = FuseFilter::from_bytes(&c.trace_id_filter_bytes)
            .map_err(|e| anyhow!("decode span chunk trace_id filter: {e}"))?;
        chunks.push(OpenSpanChunkMeta {
            offset: c.offset,
            compressed_len: c.compressed_len,
            uncompressed_len: c.uncompressed_len,
            min_time_ns: c.min_time_ns,
            max_time_ns: c.max_time_ns,
            min_service: c.min_service,
            max_service: c.max_service,
            tenants: c.tenants,
            trace_filter: cf,
        });
    }
    Ok(OpenSpanSegment {
        path,
        meta,
        tenants: header.tenants,
        trace_filter,
        chunks,
        est_bytes,
    })
}

fn open_metric_segment(path: PathBuf, mut meta: MetricSegmentMeta) -> Result<OpenMetricSegment> {
    let (ver, header_bytes) = read_header_bytes(&path, &OTEL_METRIC_SEG_MAGIC)?;
    if ver == OTEL_SEG_FORMAT_VERSION_V1 {
        let header: OtelMetricSegmentHeaderV1 = bincode_deserialize_bounded(&header_bytes)
            .context("deserialize OtelMetricSegmentHeaderV1")?;
        let default_tenants = vec![default_tenant_id()];
        if meta.segment_id.is_empty() || meta.row_count != header.row_count {
            if meta.segment_id.is_empty() {
                meta.segment_id = header.segment_id;
            }
            meta.row_count = header.row_count;
            meta.min_time_ms = header.min_time_ms;
            meta.max_time_ms = header.max_time_ms;
            meta.metric_names = header.metric_names;
            meta.services = header.services;
            meta.tenants = default_tenants.clone();
        }
        let chunks = header
            .chunks
            .into_iter()
            .map(|c| OtelMetricChunkMeta {
                offset: c.offset,
                compressed_len: c.compressed_len,
                uncompressed_len: c.uncompressed_len,
                row_count: c.row_count,
                min_time_ms: c.min_time_ms,
                max_time_ms: c.max_time_ms,
                metric_names: c.metric_names,
                services: c.services,
                tenants: default_tenants.clone(),
            })
            .collect();
        return Ok(OpenMetricSegment {
            path,
            meta,
            tenants: default_tenants,
            hosts: header.hosts.into_iter().collect(),
            chunks,
        });
    }

    let header: OtelMetricSegmentHeader = bincode_deserialize_bounded(&header_bytes)
        .context("deserialize OtelMetricSegmentHeader")?;
    if meta.segment_id.is_empty() || meta.row_count != header.row_count {
        if meta.segment_id.is_empty() {
            meta.segment_id = header.segment_id;
        }
        meta.row_count = header.row_count;
        meta.min_time_ms = header.min_time_ms;
        meta.max_time_ms = header.max_time_ms;
        meta.metric_names = header.metric_names;
        meta.services = header.services;
        meta.tenants = header.tenants.clone();
    }
    Ok(OpenMetricSegment {
        path,
        meta,
        tenants: header.tenants,
        hosts: header.hosts.into_iter().collect(),
        chunks: header.chunks,
    })
}

/// Read every row of a span segment for compaction (any failure => caller quarantines it).
fn read_span_segment_rows_for_compaction(
    seg_path: &Path,
    meta: &SpanSegmentMeta,
) -> Result<Vec<OtelSpanRecord>> {
    validate_safe_filename(&meta.file_name)
        .with_context(|| format!("unsafe span segment filename {}", meta.file_name))?;
    let open_seg = open_span_segment(seg_path.to_path_buf(), meta.clone())
        .with_context(|| format!("open span segment {}", seg_path.display()))?;
    let mut reader = OpenSegmentPayloadReader::open(seg_path, &OTEL_SPAN_SEG_MAGIC)?;
    let mut rows = Vec::with_capacity(meta.row_count.min(1 << 20) as usize);
    for cmeta in &open_seg.chunks {
        rows.extend(
            reader
                .read_span_chunk(cmeta)
                .with_context(|| format!("read span chunk in {}", seg_path.display()))?,
        );
    }
    Ok(rows)
}

/// Read every row of a metric segment for compaction (any failure => caller quarantines it).
fn read_metric_segment_rows_for_compaction(
    seg_path: &Path,
    meta: &MetricSegmentMeta,
) -> Result<Vec<OtelMetricPoint>> {
    validate_safe_filename(&meta.file_name)
        .with_context(|| format!("unsafe metric segment filename {}", meta.file_name))?;
    let open_seg = open_metric_segment(seg_path.to_path_buf(), meta.clone())
        .with_context(|| format!("open metric segment {}", seg_path.display()))?;
    let mut reader = OpenSegmentPayloadReader::open(seg_path, &OTEL_METRIC_SEG_MAGIC)?;
    let mut rows = Vec::with_capacity(meta.row_count.min(1 << 20) as usize);
    for cmeta in &open_seg.chunks {
        rows.extend(
            reader
                .read_metric_chunk(cmeta)
                .with_context(|| format!("read metric chunk in {}", seg_path.display()))?,
        );
    }
    Ok(rows)
}

/// Read `(segment_id, header_tenants, rows)` directly from a standalone `.ospan` file without
/// requiring a manifest entry (used to inspect and in-place rewrite unlisted/in-flight remote
/// segment blobs during GDPR erasure; Astra P0-09, R2-08).
fn read_span_segment_rows_from_file_with_id(
    seg_path: &Path,
) -> Result<(String, Vec<String>, Vec<OtelSpanRecord>)> {
    let fallback_name = seg_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("orphan.ospan")
        .to_string();
    let dummy_meta = SpanSegmentMeta {
        segment_id: String::new(),
        file_name: fallback_name.clone(),
        row_count: 0,
        min_time_ns: 0,
        max_time_ns: 0,
        services: Vec::new(),
        tenants: Vec::new(),
        file_bytes: 0,
        created_at_ms: 0,
    };
    let open_seg = open_span_segment(seg_path.to_path_buf(), dummy_meta)
        .with_context(|| format!("open standalone span segment {}", seg_path.display()))?;
    let mut reader = OpenSegmentPayloadReader::open(seg_path, &OTEL_SPAN_SEG_MAGIC)?;
    let mut rows = Vec::new();
    for cmeta in &open_seg.chunks {
        rows.extend(
            reader
                .read_span_chunk(cmeta)
                .with_context(|| format!("read standalone span chunk in {}", seg_path.display()))?,
        );
    }
    let seg_id = if open_seg.meta.segment_id.is_empty() {
        fallback_name
            .strip_suffix(".ospan")
            .unwrap_or(&fallback_name)
            .to_string()
    } else {
        open_seg.meta.segment_id
    };
    Ok((seg_id, open_seg.tenants, rows))
}

/// Read `(header_tenants, rows)` directly from a standalone `.ospan` file without requiring a
/// manifest entry (used to inspect unlisted/orphaned local segment blobs during GDPR erasure;
/// Astra P0-09).
fn read_span_segment_rows_from_file(seg_path: &Path) -> Result<(Vec<String>, Vec<OtelSpanRecord>)> {
    let (_, tenants, rows) = read_span_segment_rows_from_file_with_id(seg_path)?;
    Ok((tenants, rows))
}

/// Read `(segment_id, header_tenants, rows)` directly from a standalone `.ometric` file without
/// requiring a manifest entry (used to inspect and in-place rewrite unlisted/in-flight remote
/// segment blobs during GDPR erasure; Astra P0-09, R2-08).
fn read_metric_segment_rows_from_file_with_id(
    seg_path: &Path,
) -> Result<(String, Vec<String>, Vec<OtelMetricPoint>)> {
    let fallback_name = seg_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("orphan.ometric")
        .to_string();
    let dummy_meta = MetricSegmentMeta {
        segment_id: String::new(),
        file_name: fallback_name.clone(),
        row_count: 0,
        min_time_ms: 0,
        max_time_ms: 0,
        metric_names: Vec::new(),
        services: Vec::new(),
        tenants: Vec::new(),
        file_bytes: 0,
        created_at_ms: 0,
    };
    let open_seg = open_metric_segment(seg_path.to_path_buf(), dummy_meta)
        .with_context(|| format!("open standalone metric segment {}", seg_path.display()))?;
    let mut reader = OpenSegmentPayloadReader::open(seg_path, &OTEL_METRIC_SEG_MAGIC)?;
    let mut rows = Vec::new();
    for cmeta in &open_seg.chunks {
        rows.extend(
            reader.read_metric_chunk(cmeta).with_context(|| {
                format!("read standalone metric chunk in {}", seg_path.display())
            })?,
        );
    }
    let seg_id = if open_seg.meta.segment_id.is_empty() {
        fallback_name
            .strip_suffix(".ometric")
            .unwrap_or(&fallback_name)
            .to_string()
    } else {
        open_seg.meta.segment_id
    };
    Ok((seg_id, open_seg.tenants, rows))
}

/// Read `(header_tenants, rows)` directly from a standalone `.ometric` file without requiring a
/// manifest entry (used to inspect unlisted/orphaned local segment blobs during GDPR erasure;
/// Astra P0-09).
fn read_metric_segment_rows_from_file(
    seg_path: &Path,
) -> Result<(Vec<String>, Vec<OtelMetricPoint>)> {
    let (_, tenants, rows) = read_metric_segment_rows_from_file_with_id(seg_path)?;
    Ok((tenants, rows))
}

fn read_header_bytes(path: &Path, expected_magic: &[u8; 8]) -> Result<(u32, Vec<u8>)> {
    let mut file =
        File::open(path).with_context(|| format!("open OTel segment {}", path.display()))?;
    let file_len = file
        .metadata()
        .with_context(|| format!("stat OTel segment {}", path.display()))?
        .len();
    if file_len < 16 {
        bail!(
            "OTel segment {} is truncated ({file_len} bytes < 16 byte header prefix)",
            path.display()
        );
    }
    let mut prefix = [0u8; 16];
    file.read_exact(&mut prefix)?;
    if &prefix[0..8] != expected_magic {
        bail!("invalid OTel segment magic in {}", path.display());
    }
    let ver = u32::from_le_bytes([prefix[8], prefix[9], prefix[10], prefix[11]]);
    if ver != OTEL_SEG_FORMAT_VERSION && ver != OTEL_SEG_FORMAT_VERSION_V1 {
        bail!("unsupported OTel segment version {ver}");
    }
    let header_len = u32::from_le_bytes([prefix[12], prefix[13], prefix[14], prefix[15]]) as usize;
    if header_len > MAX_OTEL_HEADER_BYTES {
        bail!("OTel segment header size {header_len} exceeds safety cap");
    }
    let header_end = 16u64
        .checked_add(header_len as u64)
        .ok_or_else(|| anyhow!("OTel segment header length overflow"))?;
    if header_end > file_len {
        bail!(
            "OTel segment header end {header_end} exceeds file length {file_len} in {}",
            path.display()
        );
    }
    let mut compressed = vec![0u8; header_len];
    file.read_exact(&mut compressed)?;
    let decoded = zstd_decode_stream_bounded(&compressed, MAX_OTEL_HEADER_BYTES)?;
    Ok((ver, decoded))
}

// ============================================================================
// Bounded Name Lists & Byte-Bounded Chunking (Mythos f013 / f039)
// ============================================================================

/// Longest UTF-8 prefix of `s` that is at most `max_bytes` long.
fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Collapse a sorted name set into a bounded list (`max_entries` incl. sentinel, `max_bytes` of
/// names). When anything is dropped the list is prefixed with [`OTEL_NAME_LIST_OVERFLOW`] so
/// pruning treats it as "may contain any name". A sender name equal to the sentinel also marks
/// the list overflowed (conservative: costs pruning, never correctness).
fn cap_name_list(
    names: impl IntoIterator<Item = String>,
    max_entries: usize,
    max_bytes: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut bytes = 0usize;
    let mut overflow = false;
    for n in names {
        if n == OTEL_NAME_LIST_OVERFLOW {
            overflow = true;
            continue;
        }
        if overflow
            || out.len().saturating_add(1) >= max_entries
            || bytes.saturating_add(n.len()) > max_bytes
        {
            overflow = true;
            continue;
        }
        bytes += n.len();
        out.push(n);
    }
    if overflow {
        out.insert(0, OTEL_NAME_LIST_OVERFLOW.to_string());
    }
    out
}

/// `true` when a segment / chunk name list was capped at write time (incomplete).
#[inline]
fn name_list_overflowed(list: &[String]) -> bool {
    list.first().is_some_and(|n| n == OTEL_NAME_LIST_OVERFLOW)
}

/// Conservative membership: an overflowed list may contain any name.
#[inline]
fn name_list_may_contain(list: &[String], name: &str) -> bool {
    name_list_overflowed(list) || list.iter().any(|n| n == name)
}

/// [`name_list_may_contain`] for sorted lists (`metric_names`).
#[inline]
fn sorted_name_list_may_contain(list: &[String], name: &str) -> bool {
    name_list_overflowed(list) || list.binary_search_by(|n| n.as_str().cmp(name)).is_ok()
}

/// Conservative `any`: an overflowed list may contain a matching name.
#[inline]
fn name_list_any(list: &[String], pred: impl Fn(&str) -> bool) -> bool {
    name_list_overflowed(list) || list.iter().any(|n| pred(n))
}

/// Clamp a chunk's `min_service` bound: any prefix is `<=` the original, so pruning stays sound.
fn clamp_chunk_min_service(s: &str) -> String {
    truncate_utf8_prefix(s, MAX_OTEL_CHUNK_SERVICE_BOUND_BYTES).to_string()
}

/// Clamp a chunk's `max_service` bound: a truncated bound is suffixed with `char::MAX`, which
/// readers treat as "unbounded above" (see [`service_outside_chunk_bounds`]).
fn clamp_chunk_max_service(s: &str) -> String {
    if s.len() <= MAX_OTEL_CHUNK_SERVICE_BOUND_BYTES {
        return s.to_string();
    }
    let mut out = truncate_utf8_prefix(s, MAX_OTEL_CHUNK_SERVICE_BOUND_BYTES).to_string();
    out.push(char::MAX);
    out
}

/// `true` only when `service` provably sorts outside the chunk's `[min, max]` service range.
#[inline]
fn service_outside_chunk_bounds(service: &str, min: &str, max: &str) -> bool {
    service < min || (!max.ends_with(char::MAX) && service > max)
}

/// Serialize one row's JSON column, replacing a value over [`MAX_OTEL_ROW_JSON_BYTES`] with a
/// `{"nano.truncated_bytes": N}` marker (wrapped in an array for `events`) so a single row can
/// never push a chunk past the reader's decompression cap.
fn bounded_row_json<T: Serialize>(value: &T, is_empty: bool, as_array: bool) -> Result<String> {
    if is_empty {
        return Ok(String::new());
    }
    let json = serde_json::to_string(value)?;
    if json.len() <= MAX_OTEL_ROW_JSON_BYTES {
        return Ok(json);
    }
    let mut marker = Map::new();
    marker.insert(OTEL_TRUNCATED_JSON_KEY.to_string(), Value::from(json.len() as u64));
    let marker = if as_array {
        Value::Array(vec![Value::Object(marker)])
    } else {
        Value::Object(marker)
    };
    Ok(serde_json::to_string(&marker)?)
}

/// Approximate bincode size of a row: string payloads + 8-byte length prefixes + fixed fields.
const OTEL_ROW_FIXED_OVERHEAD_BYTES: usize = 256;

fn span_row_bytes(sp: &OtelSpanRecord, json: &[String; 3]) -> usize {
    let opt = |o: &Option<String>| o.as_ref().map_or(0, String::len);
    OTEL_ROW_FIXED_OVERHEAD_BYTES
        + sp.trace_id.len()
        + sp.span_id.len()
        + sp.parent_span_id.len()
        + sp.service_name.len()
        + sp.span_name.len()
        + sp.span_kind.len()
        + sp.status_code.len()
        + sp.status_message.len()
        + opt(&sp.http_method)
        + opt(&sp.http_route)
        + opt(&sp.host_name)
        + opt(&sp.peer_ip)
        + sp.tenant_id.len()
        + json.iter().map(String::len).sum::<usize>()
}

fn metric_row_bytes(pt: &OtelMetricPoint, json: &[String; 2]) -> usize {
    OTEL_ROW_FIXED_OVERHEAD_BYTES
        + pt.metric_name.len()
        + pt.metric_type.len()
        + pt.service_name.len()
        + pt.host_name.as_ref().map_or(0, String::len)
        + pt.unit.len()
        + pt.tenant_id.len()
        + pt.bucket_counts.len() * 8
        + pt.explicit_bounds.len() * 8
        + json.iter().map(String::len).sum::<usize>()
}

/// Split rows into chunk ranges of at most `max_rows` rows AND (unless a single row is larger)
/// at most [`OTEL_CHUNK_RAW_BYTES_BUDGET`] estimated uncompressed bytes.
fn byte_bounded_chunk_ranges(row_bytes: &[usize], max_rows: usize) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut acc = 0usize;
    for (i, &b) in row_bytes.iter().enumerate() {
        let rows = i - start;
        if rows > 0 && (rows >= max_rows || acc.saturating_add(b) > OTEL_CHUNK_RAW_BYTES_BUDGET) {
            out.push(start..i);
            start = i;
            acc = 0;
        }
        acc = acc.saturating_add(b);
    }
    if start < row_bytes.len() {
        out.push(start..row_bytes.len());
    }
    out
}

/// Refuse to emit a chunk the reader could never decompress (defense in depth after
/// byte-bounded chunking + per-row JSON clamping).
fn ensure_chunk_readable(kind: &str, raw_len: usize) -> Result<()> {
    if raw_len > MAX_DECOMPRESSED_CHUNK_BYTES {
        bail!(
            "OTel {kind} chunk is {raw_len} bytes uncompressed, over the reader cap \
             {MAX_DECOMPRESSED_CHUNK_BYTES}; refusing to write an unreadable segment"
        );
    }
    Ok(())
}

// ============================================================================
// Pure Math, Aggregation, Classification & I/O Helpers
// ============================================================================

#[inline]
fn hash_trace_id(trace_id_lc: &str) -> u64 {
    xxh3_64_with_seed(trace_id_lc.as_bytes(), OTEL_TRACE_FILTER_SEED)
}

/// Validate an OTLP metric tag/attribute key for `group_by` and filter pickers
/// (matches `nanosiem_core::query::valid_tag_key` so keys returned by `GET /api/search/metrics/tags`
/// are always accepted by `POST /api/search/metrics/timeseries` and `GET .../tags?key=...`).
pub fn is_valid_otel_tag_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 256
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':'))
}

#[inline]
fn floor_bucket_ms(ts_ms: i64, step_ms: i64) -> i64 {
    let step = step_ms.max(1);
    ts_ms - ts_ms.rem_euclid(step)
}

/// Linearly interpolated percentile over an already-sorted non-empty slice of finite floats.
pub fn percentile_sorted(sorted: &[f64], q: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    if sorted.len() == 1 {
        return Some(sorted[0]);
    }
    let idx = q.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    if lo == hi {
        Some(sorted[lo])
    } else {
        let frac = idx - lo as f64;
        Some(sorted[lo] * (1.0 - frac) + sorted[hi] * frac)
    }
}

/// Service-health classification matching NanoSIEM's ClickHouse `service_health` thresholds.
pub fn classify_service_health(error_rate: f64, p95_ms: f64) -> &'static str {
    if error_rate >= 0.05 || p95_ms >= 1000.0 {
        "bad"
    } else if error_rate >= 0.01 || p95_ms >= 600.0 {
        "warn"
    } else {
        "good"
    }
}

/// Host-status classification matching NanoSIEM's ClickHouse `host_status` thresholds.
pub fn classify_host_status(cpu_pct: f64, mem_pct: f64) -> &'static str {
    if cpu_pct >= 90.0 || mem_pct >= 90.0 {
        "bad"
    } else if cpu_pct >= 75.0 || mem_pct >= 75.0 {
        "warn"
    } else {
        "good"
    }
}

/// Format epoch nanoseconds as RFC3339 UTC string.
pub fn format_ns_rfc3339(ns: i64) -> String {
    DateTime::<Utc>::from_timestamp_nanos(ns).to_rfc3339()
}

/// Format epoch milliseconds as RFC3339 UTC string.
pub fn format_ms_rfc3339(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_default())
        .to_rfc3339()
}

/// Fixed-size deterministic Algorithm R reservoir sampler for streaming OTel quantiles
/// (`P50`/`P75`/`P95`/`P99`). Exact (0 error) whenever `seen <= cap`; fixed `O(cap)` memory
/// (e.g. `2_048 * 8B = 16 KiB`) for arbitrarily large windows.
#[derive(Clone)]
struct BoundedReservoir {
    samples: Vec<f64>,
    cap: usize,
    seen: u64,
    rng_state: u64,
}

impl BoundedReservoir {
    fn new(cap: usize) -> Self {
        Self {
            samples: Vec::new(),
            cap: cap.max(1),
            seen: 0,
            rng_state: 0x9E37_79B9_7F4A_7C15,
        }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn push(&mut self, val: f64) {
        if !val.is_finite() {
            return;
        }
        self.seen = self.seen.saturating_add(1);
        if self.samples.len() < self.cap {
            self.samples.push(val);
        } else {
            let r = self.next_u64() % self.seen;
            if (r as usize) < self.cap {
                self.samples[r as usize] = val;
            }
        }
    }

    fn sort_samples(&mut self) {
        self.samples
            .sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    }

    fn quantile(&mut self, q: f64) -> Option<f64> {
        if self.samples.is_empty() {
            return None;
        }
        self.sort_samples();
        percentile_sorted(&self.samples, q)
    }

    fn quantiles_p50_p95_p99(&mut self) -> (f64, f64, f64) {
        if self.samples.is_empty() {
            return (0.0, 0.0, 0.0);
        }
        self.sort_samples();
        (
            percentile_sorted(&self.samples, 0.50).unwrap_or(0.0),
            percentile_sorted(&self.samples, 0.95).unwrap_or(0.0),
            percentile_sorted(&self.samples, 0.99).unwrap_or(0.0),
        )
    }
}

/// Bounded O(1) sliding-window online accumulator for reset-aware cumulative counter deltas
/// and per-second rates (`<= 64` sorted `(ts_ms, value)` pairs = `1 KiB` per series).
#[derive(Default)]
struct OnlineCounterSeriesAcc {
    window: Vec<(i64, f64)>,
    first_ts: Option<i64>,
    last_ts: Option<i64>,
    flushed_delta: f64,
    last_flushed: Option<(i64, f64)>,
    delta_sum: f64,
    count: u64,
}

impl OnlineCounterSeriesAcc {
    fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn push(&mut self, ts_ms: i64, val: f64) {
        self.count = self.count.saturating_add(1);
        self.delta_sum += val;
        self.first_ts = Some(self.first_ts.map_or(ts_ms, |f| f.min(ts_ms)));
        self.last_ts = Some(self.last_ts.map_or(ts_ms, |l| l.max(ts_ms)));
        let pos = self.window.partition_point(|&(t, _)| t <= ts_ms);
        self.window.insert(pos, (ts_ms, val));
        if self.window.len() > ONLINE_COUNTER_WINDOW_CAP {
            let oldest = self.window.remove(0);
            if let Some((_, prev_val)) = self.last_flushed {
                let d = oldest.1 - prev_val;
                self.flushed_delta += if d >= 0.0 { d } else { oldest.1 };
            }
            self.last_flushed = Some(oldest);
        }
    }

    fn finish_cumulative_delta(&self) -> f64 {
        let mut total = self.flushed_delta;
        let mut prev = self.last_flushed.map(|(_, v)| v);
        for &(_, v) in &self.window {
            if let Some(pv) = prev {
                let d = v - pv;
                total += if d >= 0.0 { d } else { v };
            }
            prev = Some(v);
        }
        total
    }

    /// Reset-aware per-second rate (used by `infra_hosts` for `system.network.io.total`).
    fn finish_rate_per_sec(&self) -> Option<f64> {
        if self.count < 2 {
            return None;
        }
        let span_secs = (self.last_ts? - self.first_ts?) as f64 / 1_000.0;
        if span_secs <= 0.0 {
            return None;
        }
        Some(self.finish_cumulative_delta() / span_secs)
    }

    /// Per-series rate matching `evaluate_metric_scalar` semantics (`distinct_ts >= 2` and
    /// integer-second span clamped to `>= 1s`).
    fn finish_scalar_rate(&self, is_cumulative: bool) -> Option<f64> {
        let first = self.first_ts?;
        let last = self.last_ts?;
        if first == last {
            return None;
        }
        let span_secs = (((last - first) / 1_000).max(1)) as f64;
        let inc = if is_cumulative {
            self.finish_cumulative_delta()
        } else {
            self.delta_sum
        };
        Some(inc / span_secs)
    }
}

/// Bounded online accumulator for host-level network counters
/// (`node_network_{receive,transmit}_bytes_total` across non-virtual NICs).
///
/// Tracks each `(is_tx, device)` series independently in a bounded `OnlineCounterSeriesAcc`
/// (capped at 32 NICs/directions per host) and sums their per-second rates. Because metric
/// segments are sorted by `(metric_name, service_name, timestamp_ms)`, keeping rx/tx and
/// devices separate prevents long `receive` runs from evicting timestamps before `transmit`
/// arrives, and prevents a single NIC counter reset from distorting other NICs.
#[derive(Default)]
struct OnlineSummedTsCounterRateAcc {
    by_dev: HashMap<(bool, String), OnlineCounterSeriesAcc>,
}

impl OnlineSummedTsCounterRateAcc {
    const MAX_DEVICES_PER_HOST: usize = 32;

    fn add_sample(&mut self, is_tx: bool, device: String, ts_ms: i64, val: f64) {
        let key = (is_tx, device);
        if !self.by_dev.contains_key(&key) && self.by_dev.len() >= Self::MAX_DEVICES_PER_HOST {
            return;
        }
        self.by_dev.entry(key).or_default().push(ts_ms, val);
    }

    fn finish_rate_per_sec(&self) -> Option<f64> {
        let mut total_rate = 0.0f64;
        let mut any_valid = false;
        for acc in self.by_dev.values() {
            if let Some(r) = acc.finish_rate_per_sec() {
                total_rate += r;
                any_valid = true;
            }
        }
        any_valid.then_some(total_rate)
    }
}

/// Bounded sliding-window online accumulator for bucketed cumulative counter rates
/// (`query_metric_series_for_tenant` with `OtelMetricAgg::Rate`).
#[derive(Default)]
struct OnlineBucketedRateSeriesAcc {
    window: Vec<(i64, f64)>,
    prev_val: Option<f64>,
}

impl OnlineBucketedRateSeriesAcc {
    fn push(&mut self, ts_ms: i64, val: f64, mut emit: impl FnMut(i64, f64)) {
        let pos = self.window.partition_point(|&(t, _)| t <= ts_ms);
        self.window.insert(pos, (ts_ms, val));
        if self.window.len() > ONLINE_COUNTER_WINDOW_CAP {
            let oldest = self.window.remove(0);
            if let Some(prev) = self.prev_val {
                let inc = if oldest.1 >= prev {
                    oldest.1 - prev
                } else {
                    oldest.1
                };
                emit(oldest.0, inc);
            }
            self.prev_val = Some(oldest.1);
        }
    }

    fn finish(self, mut emit: impl FnMut(i64, f64)) {
        let mut prev = self.prev_val;
        for (ts_ms, val) in self.window {
            if let Some(pv) = prev {
                let inc = if val >= pv { val - pv } else { val };
                emit(ts_ms, inc);
            }
            prev = Some(val);
        }
    }
}

/// Streaming per-`(series, bucket)` or per-`series` metric accumulator with bounded RAM.
enum StreamingMetricAcc {
    Avg {
        sum: f64,
        count: u64,
    },
    Count(u64),
    Min(Option<f64>),
    Max(Option<f64>),
    Sum {
        delta_sum: f64,
        is_cumulative: bool,
        by_sid: HashMap<u64, OnlineCounterSeriesAcc>,
    },
    Quantile {
        q: f64,
        reservoir: BoundedReservoir,
    },
    Rate {
        is_cumulative: bool,
        by_sid: HashMap<u64, OnlineCounterSeriesAcc>,
    },
}

impl StreamingMetricAcc {
    fn new(agg: OtelMetricAgg, reservoir_cap: usize) -> Self {
        match agg {
            OtelMetricAgg::Avg => Self::Avg { sum: 0.0, count: 0 },
            OtelMetricAgg::Count => Self::Count(0),
            OtelMetricAgg::Min => Self::Min(None),
            OtelMetricAgg::Max => Self::Max(None),
            OtelMetricAgg::Sum => Self::Sum {
                delta_sum: 0.0,
                is_cumulative: false,
                by_sid: HashMap::new(),
            },
            OtelMetricAgg::P50 => Self::Quantile {
                q: 0.50,
                reservoir: BoundedReservoir::new(reservoir_cap),
            },
            OtelMetricAgg::P95 => Self::Quantile {
                q: 0.95,
                reservoir: BoundedReservoir::new(reservoir_cap),
            },
            OtelMetricAgg::P99 => Self::Quantile {
                q: 0.99,
                reservoir: BoundedReservoir::new(reservoir_cap),
            },
            OtelMetricAgg::Rate => Self::Rate {
                is_cumulative: false,
                by_sid: HashMap::new(),
            },
        }
    }

    fn observe(&mut self, pt: &OtelMetricPoint) {
        match self {
            Self::Avg { sum, count } => {
                *sum += pt.value_f64;
                *count = count.saturating_add(1);
            }
            Self::Count(c) => {
                *c = c.saturating_add(1);
            }
            Self::Min(acc) => {
                if pt.value_f64.is_finite() {
                    *acc = Some(acc.map_or(pt.value_f64, |a| a.min(pt.value_f64)));
                }
            }
            Self::Max(acc) => {
                if pt.value_f64.is_finite() {
                    *acc = Some(acc.map_or(pt.value_f64, |a| a.max(pt.value_f64)));
                }
            }
            Self::Sum {
                delta_sum,
                is_cumulative,
                by_sid,
            } => {
                *delta_sum += pt.value_f64;
                if pt.aggregation_temporality == 2 {
                    *is_cumulative = true;
                }
                if *is_cumulative {
                    let sid = pt.series_fingerprint();
                    if by_sid.contains_key(&sid) || by_sid.len() < MAX_METRIC_QUERY_SERIES {
                        by_sid.entry(sid).or_default().push(pt.timestamp_ms, pt.value_f64);
                    }
                }
            }
            Self::Quantile { reservoir, .. } => {
                reservoir.push(pt.value_f64);
            }
            Self::Rate {
                is_cumulative,
                by_sid,
            } => {
                if pt.aggregation_temporality == 2 {
                    *is_cumulative = true;
                }
                let sid = pt.series_fingerprint();
                if by_sid.contains_key(&sid) || by_sid.len() < MAX_METRIC_QUERY_SERIES {
                    by_sid.entry(sid).or_default().push(pt.timestamp_ms, pt.value_f64);
                }
            }
        }
    }

    fn finish(self) -> Option<f64> {
        match self {
            Self::Avg { sum, count } => (count > 0).then_some(sum / count as f64),
            Self::Count(c) => (c > 0).then_some(c as f64),
            Self::Min(v) | Self::Max(v) => v,
            Self::Sum {
                delta_sum,
                is_cumulative,
                by_sid,
            } => {
                if !is_cumulative {
                    Some(delta_sum)
                } else {
                    let total: f64 = by_sid.values().map(|s| s.finish_cumulative_delta()).sum();
                    Some(total)
                }
            }
            Self::Quantile { q, mut reservoir } => reservoir.quantile(q),
            Self::Rate {
                is_cumulative,
                by_sid,
            } => {
                let mut sum_rate = 0.0f64;
                let mut any_valid = false;
                for acc in by_sid.values() {
                    if let Some(r) = acc.finish_scalar_rate(is_cumulative) {
                        sum_rate += r;
                        any_valid = true;
                    }
                }
                any_valid.then_some(sum_rate)
            }
        }
    }
}

fn is_virtual_net_device(dev: &str) -> bool {
    dev.starts_with("lo")
        || dev.starts_with("veth")
        || dev.starts_with("cali")
        || dev.starts_with("cni")
        || dev.starts_with("docker")
        || dev.starts_with("flannel")
}

fn parse_json_map(s: &str) -> Map<String, Value> {
    if s.is_empty() {
        return Map::new();
    }
    match serde_json::from_str::<Value>(s) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

fn parse_json_vec(s: &str) -> Vec<Value> {
    if s.is_empty() {
        return Vec::new();
    }
    match serde_json::from_str::<Value>(s) {
        Ok(Value::Array(v)) => v,
        _ => Vec::new(),
    }
}

fn value_to_plain_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn map_value_as_string(v: Option<&Value>) -> Option<String> {
    let val = v?;
    let s = value_to_plain_string(val);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn validate_safe_filename(name: &str) -> Result<()> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        bail!("unsafe OTel manifest filename {name:?}");
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(()),
        _ => bail!("unsafe OTel manifest filename {name:?}"),
    }
}

fn file_stamp(path: &Path) -> Option<(u64, u64, u128)> {
    let meta = fs::metadata(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let ino = 0u64;
    Some((ino, meta.len(), mtime_ns))
}

fn read_manifest_or_default<T: Default + for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    if !path.is_file() {
        return Ok(T::default());
    }
    let bytes = fs::read(path).with_context(|| format!("read manifest {}", path.display()))?;
    if bytes.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(&bytes).with_context(|| format!("parse manifest {}", path.display()))
}

#[cfg(test)]
fn injected_sync_dir_failures() -> &'static Mutex<HashMap<PathBuf, (usize, usize)>> {
    static MAP: OnceLock<Mutex<HashMap<PathBuf, (usize, usize)>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
fn inject_sync_dir_failure_after(dir: &Path, skip: usize, count: usize) {
    let key = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut map = injected_sync_dir_failures()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if count == 0 {
        map.remove(&key);
    } else {
        map.insert(key, (skip, count));
    }
}

#[cfg(test)]
fn take_injected_sync_dir_failure(dir: &Path) -> bool {
    let key = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut map = injected_sync_dir_failures()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some((skip, remaining)) = map.get_mut(&key) {
        if *skip > 0 {
            *skip -= 1;
            return false;
        }
        if *remaining > 0 {
            *remaining -= 1;
            if *remaining == 0 {
                map.remove(&key);
            }
            return true;
        }
    }
    false
}

/// Fsync `dir` so newly created or atomically renamed directory entries are durable across power
/// loss. Propagates both directory open and `sync_all` errors (Astra P1-18).
fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(test)]
    if take_injected_sync_dir_failure(dir) {
        bail!("injected directory fsync failure for {}", dir.display());
    }
    #[cfg(unix)]
    {
        let f = File::open(dir)
            .with_context(|| format!("open directory {} for fsync", dir.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync directory {}", dir.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

fn atomic_write_bytes(target_path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let fname = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("otel");
    let pid = std::process::id();
    let uniq = OTEL_TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp_path = parent.join(format!(".{fname}.tmp.{pid}.{uniq}"));

    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    sync_dir(parent)?;
    Ok(())
}

/// Matches any temporary publication file produced by [`atomic_write_bytes`]
/// (`.{fname}.tmp.{pid}.{uniq}`), WAL rotation (`.otel.wal.{pid}.{seq}.tmp`),
/// WAL suffix checkpointing (`.otel.wal.ckpt.{pid}.{seq}.tmp`), or generic `*.tmp` files
/// (Astra P0-09). Never matches lockfiles (`.manifest.lock`, `.wal.lock`), manifests, or segments.
#[inline]
fn is_otel_temp_filename(fname: &str) -> bool {
    fname.ends_with(".tmp") || fname.contains(".tmp.")
}

/// Remove every leftover `.tmp` file under `dir` (including dotfiles) under the exclusive GDPR
/// commit barrier, verify unlink + directory fsync, and record any failure fail-closed on `report`
/// (Astra P0-09).
fn cleanup_leftover_tmp_files_in_dir(dir: &Path, report: &mut OtelGdprPurgeReport) {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            report.errors.push(format!(
                "read OTel directory {} for leftover temp cleanup: {err}",
                dir.display()
            ));
            return;
        }
    };
    let mut deleted_any = false;
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                report.errors.push(format!(
                    "read OTel directory entry in {} for leftover temp cleanup: {err}",
                    dir.display()
                ));
                continue;
            }
        };
        let ft = match entry.file_type() {
            Ok(t) => t,
            Err(err) => {
                report.errors.push(format!(
                    "stat OTel directory entry {} for leftover temp cleanup: {err}",
                    entry.path().display()
                ));
                continue;
            }
        };
        if !ft.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().into_owned();
        if !is_otel_temp_filename(&fname) {
            continue;
        }
        let p = entry.path();
        match fs::remove_file(&p) {
            Ok(()) => {
                if p.exists() {
                    report.errors.push(format!(
                        "leftover OTel temp file {} still exists after unlink",
                        p.display()
                    ));
                } else {
                    report.local_files_deleted += 1;
                    deleted_any = true;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                report.errors.push(format!(
                    "unlink leftover OTel temp file {}: {err}",
                    p.display()
                ));
            }
        }
    }
    if deleted_any {
        if let Err(err) = sync_dir(dir) {
            report.errors.push(format!(
                "fsync OTel directory {} after leftover temp cleanup: {err:#}",
                dir.display()
            ));
        }
    }
}

/// Inspect `dir` (including dotfiles) and return the first leftover `.tmp` file found, if any.
/// Propagates directory read errors fail-closed (Astra P0-09).
fn find_leftover_tmp_file_in_dir(dir: &Path) -> Result<Option<String>> {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(anyhow!(
                "read OTel directory {} for leftover temp verification: {err}",
                dir.display()
            ));
        }
    };
    for entry_res in entries {
        let entry = entry_res.with_context(|| {
            format!(
                "read OTel directory entry in {} for leftover temp verification",
                dir.display()
            )
        })?;
        let ft = entry.file_type().with_context(|| {
            format!(
                "stat OTel directory entry {} for leftover temp verification",
                entry.path().display()
            )
        })?;
        if !ft.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().into_owned();
        if is_otel_temp_filename(&fname) {
            return Ok(Some(fname));
        }
    }
    Ok(None)
}

/// Returns `true` if `entity` parses cleanly as an IPv4/IPv6 address.
#[inline]
pub fn is_ip_entity(entity: &str) -> bool {
    entity.trim().parse::<IpAddr>().is_ok()
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Instant;

    pub(super) fn mk_span(
        trace_id: &str,
        span_id: &str,
        parent: &str,
        service: &str,
        name: &str,
        start_ms: i64,
        dur_ms: u64,
        status: &str,
        attrs: Value,
        rattrs: Value,
    ) -> OtelSpanRecord {
        let start_ns = start_ms * 1_000_000;
        let dur_ns = dur_ms * 1_000_000;
        OtelSpanRecord {
            trace_id: trace_id.to_string(),
            span_id: span_id.to_string(),
            parent_span_id: parent.to_string(),
            service_name: service.to_string(),
            span_name: name.to_string(),
            span_kind: "SERVER".to_string(),
            start_time_ns: start_ns,
            end_time_ns: start_ns + dur_ns as i64,
            duration_ns: dur_ns,
            status_code: status.to_string(),
            status_message: if status == "ERROR" {
                "boom".to_string()
            } else {
                String::new()
            },
            http_method: Some("GET".to_string()),
            http_status_code: Some(if status == "ERROR" { 500 } else { 200 }),
            http_route: Some("/api/checkout".to_string()),
            host_name: Some(format!("{service}-host-1")),
            peer_ip: Some("10.42.0.9".to_string()),
            attributes: attrs.as_object().cloned().unwrap_or_default(),
            resource_attributes: rattrs.as_object().cloned().unwrap_or_default(),
            events: Vec::new(),
            tenant_id: default_tenant_id(),
        }
    }

    pub(super) fn mk_metric(
        name: &str,
        mtype: &str,
        service: &str,
        host: Option<&str>,
        ts_ms: i64,
        val: f64,
        temp: u8,
        attrs: Value,
        rattrs: Value,
    ) -> OtelMetricPoint {
        OtelMetricPoint {
            metric_name: name.to_string(),
            metric_type: mtype.to_string(),
            service_name: service.to_string(),
            host_name: host.map(str::to_string),
            timestamp_ms: ts_ms,
            value_f64: val,
            count: 1,
            sum: val,
            unit: String::new(),
            attributes: attrs.as_object().cloned().unwrap_or_default(),
            resource_attributes: rattrs.as_object().cloned().unwrap_or_default(),
            aggregation_temporality: temp,
            bucket_counts: Vec::new(),
            explicit_bounds: Vec::new(),
            tenant_id: default_tenant_id(),
        }
    }

    #[test]
    fn otel_store_span_sub_ms_trace_lookup_and_services_overview() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        let base_ms = 1_760_000_000_000i64;

        // Write 12 segments of background noise + 1 needle trace across 2 segments.
        for seg_idx in 0..12 {
            let mut batch = Vec::with_capacity(200);
            for i in 0..200 {
                let tid = format!("{seg_idx:08x}{i:024x}");
                let sid = format!("{i:016x}");
                batch.push(mk_span(
                    &tid,
                    &sid,
                    "",
                    if i % 2 == 0 { "checkout" } else { "payments" },
                    if i % 2 == 0 { "POST /pay" } else { "GET /status" },
                    base_ms + (seg_idx as i64) * 60_000 + (i as i64) * 100,
                    if i % 10 == 0 { 1200 } else { 40 },
                    if i % 10 == 0 { "ERROR" } else { "OK" },
                    json!({ "http.route": "/pay" }),
                    json!({ "host.name": "web-01" }),
                ));
            }
            store.append_spans(batch).unwrap();
        }

        let needle_tid = "deadbeef00112233445566778899aabb";
        store
            .append_spans(vec![
                mk_span(
                    needle_tid,
                    "0000000000000001",
                    "",
                    "api-gateway",
                    "GET /orders",
                    base_ms + 500,
                    250,
                    "OK",
                    json!({}),
                    json!({ "host.name": "gw-01" }),
                ),
                mk_span(
                    needle_tid,
                    "0000000000000002",
                    "0000000000000001",
                    "orders-svc",
                    "SELECT orders",
                    base_ms + 540,
                    120,
                    "ERROR",
                    json!({}),
                    json!({ "host.name": "db-01" }),
                ),
            ])
            .unwrap();

        // Sub-ms waterfall lookup (BinaryFuse8 prunes all 12 noise segments!).
        let t0 = Instant::now();
        let (spans, truncated) = store.get_trace(needle_tid, 100_000).unwrap();
        let elapsed_us = t0.elapsed().as_micros();
        assert!(!truncated);
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].span_id, "0000000000000001");
        assert_eq!(spans[1].span_id, "0000000000000002");
        assert!(
            elapsed_us < 25_000,
            "trace lookup should be sub-ms/fast, took {elapsed_us}us"
        );

        // Absent trace returns empty immediately via filter pruning.
        let (missing, _) = store.get_trace("ffffffffffffffffffffffffffffffff", 100).unwrap();
        assert!(missing.is_empty());

        // List traces with errors_only + root service filter.
        let traces = store
            .list_traces(&OtelTraceListQuery {
                start_ns: base_ms * 1_000_000,
                end_ns: (base_ms + 2_000_000) * 1_000_000,
                service: Some("api-gateway".to_string()),
                errors_only: true,
                min_duration_ns: Some(100_000_000),
                limit: Some(10),
                before_ns: None,
            })
            .unwrap();
        assert_eq!(traces.len(), 1);
        assert_eq!(traces[0].trace_id, needle_tid);
        assert_eq!(traces[0].span_count, 2);
        assert_eq!(traces[0].error_count, 1);

        // Services overview + detail + entities.
        let (svcs, total) = store
            .services_overview(&OtelServicesQuery {
                start_ns: base_ms * 1_000_000,
                end_ns: (base_ms + 2_000_000) * 1_000_000,
                sparkline_step_secs: 60,
                q: None,
                health: None,
                sort: OtelServicesSort::Rate,
                offset: 0,
                limit: Some(10),
            })
            .unwrap();
        assert_eq!(total, 4);
        assert_eq!(svcs.len(), 4);
        let checkout = svcs.iter().find(|s| s.service == "checkout").unwrap();
        assert_eq!(checkout.request_count, 1200);
        assert_eq!(checkout.health, "bad"); // 20% error rate on even indices divisible by 10!

        let detail = store
            .service_detail(
                "api-gateway",
                base_ms * 1_000_000,
                (base_ms + 2_000_000) * 1_000_000,
                60,
                10,
            )
            .unwrap();
        assert_eq!(detail.endpoints.len(), 1);
        assert_eq!(detail.exemplars.len(), 1);

        let entities = store
            .service_entities(
                "api-gateway",
                base_ms * 1_000_000,
                (base_ms + 2_000_000) * 1_000_000,
                100,
            )
            .unwrap();
        assert!(entities.contains(&"10.42.0.9".to_string()));
        assert!(entities.contains(&"api-gateway-host-1".to_string()));
    }

    #[test]
    fn otel_store_metrics_series_rate_reset_infra_and_rum() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        let base_ms = 1_760_000_000_000i64;

        let points = vec![
            // Cumulative counter with a reset: 100 -> 160 -> 20 -> 50 (increments = 60 + 20 + 30 = 110)
            mk_metric(
                "http.server.requests",
                "sum",
                "checkout",
                Some("node-a"),
                base_ms,
                100.0,
                2,
                json!({ "status": "200" }),
                json!({ "host.name": "node-a", "deployment.environment": "prod" }),
            ),
            mk_metric(
                "http.server.requests",
                "sum",
                "checkout",
                Some("node-a"),
                base_ms + 10_000,
                160.0,
                2,
                json!({ "status": "200" }),
                json!({ "host.name": "node-a", "deployment.environment": "prod" }),
            ),
            mk_metric(
                "http.server.requests",
                "sum",
                "checkout",
                Some("node-a"),
                base_ms + 20_000,
                20.0,
                2,
                json!({ "status": "200" }),
                json!({ "host.name": "node-a", "deployment.environment": "prod" }),
            ),
            mk_metric(
                "http.server.requests",
                "sum",
                "checkout",
                Some("node-a"),
                base_ms + 30_000,
                50.0,
                2,
                json!({ "status": "200" }),
                json!({ "host.name": "node-a", "deployment.environment": "prod" }),
            ),
            // Infra gauges
            mk_metric(
                "system.cpu.utilization",
                "gauge",
                "hostmetrics",
                Some("node-a"),
                base_ms + 5_000,
                0.82,
                0,
                json!({}),
                json!({ "host.name": "node-a", "host.group": "prod-web", "deployment.environment": "prod" }),
            ),
            mk_metric(
                "system.memory.utilization",
                "gauge",
                "hostmetrics",
                Some("node-a"),
                base_ms + 5_000,
                0.60,
                0,
                json!({}),
                json!({ "host.name": "node-a", "host.group": "prod-web", "deployment.environment": "prod" }),
            ),
            // Web vitals
            mk_metric(
                "web.vitals.lcp",
                "gauge",
                "web-spa",
                None,
                base_ms + 1_000,
                1200.0,
                0,
                json!({}),
                json!({ "deployment.environment": "prod" }),
            ),
            mk_metric(
                "web.vitals.lcp",
                "gauge",
                "web-spa",
                None,
                base_ms + 2_000,
                1600.0,
                0,
                json!({}),
                json!({ "deployment.environment": "prod" }),
            ),
        ];
        store.append_metrics(points).unwrap();

        // Add RUM spans.
        store
            .append_spans(vec![
                mk_span(
                    "11111111111111111111111111111111",
                    "0000000000000010",
                    "",
                    "web-spa",
                    "pageview /home",
                    base_ms + 1_000,
                    50,
                    "OK",
                    json!({ "page.url": "/home", "browser.name": "Chrome", "web.vitals.lcp": "1400" }),
                    json!({ "deployment.environment": "prod" }),
                ),
                mk_span(
                    "22222222222222222222222222222222",
                    "0000000000000011",
                    "",
                    "web-spa",
                    "js_error",
                    base_ms + 2_000,
                    10,
                    "ERROR",
                    json!({ "page.url": "/home", "browser.name": "Chrome", "exception.type": "TypeError", "exception.message": "Cannot read x", "session.id": "sess-9" }),
                    json!({ "deployment.environment": "prod" }),
                ),
            ])
            .unwrap();

        // Cumulative sum delta across reset = 110.0.
        let sum_series = store
            .query_metric_series(&OtelMetricSeriesQuery {
                metric_name: "http.server.requests".to_string(),
                service_name: Some("checkout".to_string()),
                start_ms: base_ms,
                end_ms: base_ms + 60_000,
                step_secs: 60,
                agg: OtelMetricAgg::Sum,
                group_by: Some("status".to_string()),
                filters: Vec::new(),
            })
            .unwrap();
        assert_eq!(sum_series.len(), 1);
        assert_eq!(sum_series[0].key, "200");
        assert!((sum_series[0].points[0].value - 110.0).abs() < 1e-6);

        // Filtered rate with absent label status=500 fills Some(0.0) (NAN-4031).
        let eval_500 = store
            .evaluate_metric_scalar(&OtelMetricSeriesQuery {
                metric_name: "http.server.requests".to_string(),
                service_name: Some("checkout".to_string()),
                start_ms: base_ms,
                end_ms: base_ms + 60_000,
                step_secs: 60,
                agg: OtelMetricAgg::Rate,
                group_by: None,
                filters: vec![OtelTagFilter {
                    key: "status".to_string(),
                    value: "500".to_string(),
                }],
            })
            .unwrap();
        assert_eq!(eval_500, vec![(String::new(), Some(0.0))]);

        // Metric catalog & tag enumeration.
        let (catalog, partial) = store
            .list_metric_catalog(None, base_ms - 1_000, base_ms + 60_000, 100)
            .unwrap();
        assert!(!partial);
        assert!(catalog.contains(&"http.server.requests".to_string()));
        assert!(catalog.contains(&"system.cpu.utilization".to_string()));

        let tag_keys = store
            .list_metric_tag_keys("http.server.requests", base_ms, base_ms + 60_000, 50)
            .unwrap();
        assert!(tag_keys.contains(&"status".to_string()));
        let tag_vals = store
            .list_metric_tag_values("http.server.requests", "status", base_ms, base_ms + 60_000, 50)
            .unwrap();
        assert_eq!(tag_vals, vec!["200".to_string()]);

        // Infra hosts inventory.
        let (hosts, total_hosts) = store
            .infra_hosts(&OtelInfraHostsQuery {
                start_ms: base_ms,
                end_ms: base_ms + 60_000,
                q: Some("node".to_string()),
                group: Some("prod-web".to_string()),
                env: Some("prod".to_string()),
                status: Some("warn".to_string()),
                offset: 0,
                limit: Some(50),
            })
            .unwrap();
        assert_eq!(total_hosts, 1);
        assert_eq!(hosts[0].host, "node-a");
        assert!((hosts[0].cpu_pct.unwrap() - 82.0).abs() < 1e-6);
        assert!(hosts[0].load.is_none()); // absent stays None!

        // RUM summary.
        let rum = store
            .rum_summary(&OtelRumQuery {
                start_ms: base_ms,
                end_ms: base_ms + 60_000,
                step_secs: 60,
                page: Some("home".to_string()),
                browser: Some("Chrome".to_string()),
                env: Some("prod".to_string()),
            })
            .unwrap();
        assert_eq!(rum.page_views, 2);
        assert_eq!(rum.js_errors, 1);
        assert!((rum.lcp_ms.unwrap() - 1500.0).abs() < 1e-6);
        assert!(rum.inp_ms.is_none());
        assert_eq!(rum.top_pages.len(), 1);
        assert_eq!(rum.recent_errors.len(), 1);
        assert_eq!(rum.recent_errors[0].session, "sess-9");
    }

    #[test]
    fn p0_7_open_readonly_handles_missing_and_readonly_dirs_without_creating() {
        let tmp = tempfile::tempdir().unwrap();
        let missing_otel = tmp.path().join("does_not_exist_yet");

        // 1. Missing directory: zero create_dir_all, empty snapshot, rejects writes.
        let ro = OtelStore::open_under_data_dir_readonly(&missing_otel).unwrap();
        assert!(ro.is_read_only());
        assert!(!missing_otel.exists(), "open_readonly must NEVER create directories");
        assert!(!missing_otel.join("otel").exists());
        assert_eq!(ro.stats().total_spans, 0);
        assert!(ro.scan_spans(None, None, 10).unwrap().is_empty());
        assert!(ro.scan_metrics(None, None, 10).unwrap().is_empty());
        assert!(ro.flush().is_err(), "read-only store must reject flush");
        assert!(
            ro.buffer_spans(vec![mk_span(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "1111111111111111",
                "",
                "svc",
                "op",
                1_760_000_000_000,
                10,
                "OK",
                json!({}),
                json!({}),
            )])
            .is_err(),
            "read-only store must reject writes"
        );

        // 2. Once a writer later populates the directory, the same read-only handle refreshes!
        let writer = OtelStore::open_under_data_dir(&missing_otel).unwrap();
        let mut sp = mk_span(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1111111111111111",
            "",
            "svc-a",
            "GET /ok",
            1_760_000_000_000,
            25,
            "OK",
            json!({}),
            json!({}),
        );
        sp.tenant_id = "tenant-alpha".to_string();
        writer.append_spans(vec![sp]).unwrap();

        let (spans, _) = ro
            .get_trace_for_tenant(Some("tenant-alpha"), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 10)
            .unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].service_name, "svc-a");

        // 3. Strictly chmod 0555 read-only directory on unix: open_readonly succeeds cleanly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ro_root = tmp.path().join("ro_mount");
            fs::create_dir_all(&ro_root).unwrap();
            let orig_perms = fs::metadata(&ro_root).unwrap().permissions();
            fs::set_permissions(&ro_root, fs::Permissions::from_mode(0o555)).unwrap();
            let res = OtelStore::open_under_data_dir_readonly(&ro_root);
            // Restore permissions before asserting so tempdir cleans up cleanly.
            fs::set_permissions(&ro_root, orig_perms).unwrap();
            let ro_store = res.expect("open_readonly must succeed on 0555 read-only mount");
            assert!(ro_store.scan_spans(None, None, 10).unwrap().is_empty());
        }
    }

    #[test]
    fn p0_8_buffering_compaction_ttl_and_fifo_byte_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = OtelStoreConfig {
            flush_spans_threshold: 100,
            flush_metrics_threshold: 100,
            flush_interval_secs: 60,
            compact_threshold: 4,
            retention_days: 7,
            max_otel_bytes: 0,
            ..OtelStoreConfig::default()
        };
        let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
        let now_ms = 1_760_000_000_000i64;

        // 1. Buffer 10 small POSTs -> 0 on-disk segment files yet, yet immediately readable!
        for i in 0..10 {
            let tid = format!("{i:032x}");
            let sid = format!("{i:016x}");
            store
                .buffer_spans(vec![mk_span(
                    &tid,
                    &sid,
                    "",
                    "svc-buf",
                    "op",
                    now_ms + i * 1_000,
                    15,
                    "OK",
                    json!({}),
                    json!({}),
                )])
                .unwrap();
        }
        assert_eq!(store.stats().span_segments, 0, "no 1-file-per-POST amplification");
        assert_eq!(store.stats().total_spans, 10);
        let (found, _) = store.get_trace(&format!("{:032x}", 5), 10).unwrap();
        assert_eq!(found.len(), 1, "buffered spans must be immediately readable");

        // Flush produces ONE batched segment file for all 10 buffered POSTs.
        let flush_rep = store.flush().unwrap();
        assert_eq!(flush_rep.spans_flushed, 10);
        assert!(flush_rep.span_segment_written);
        assert_eq!(store.stats().span_segments, 1);

        // 2. Write 3 more small segments -> compact 4 -> 1.
        for batch in 1..=3 {
            store
                .append_spans(vec![mk_span(
                    &format!("{:032x}", 100 + batch),
                    &format!("{:016x}", 100 + batch),
                    "",
                    "svc-buf",
                    "op",
                    now_ms + (batch as i64) * 10_000,
                    20,
                    "OK",
                    json!({}),
                    json!({}),
                )])
                .unwrap();
        }
        assert_eq!(store.stats().span_segments, 4);
        let comp = store.compact_if_needed().unwrap();
        assert_eq!(comp.span_segments_in, 4);
        assert_eq!(comp.span_segments_out, 1);
        assert_eq!(comp.span_rows_compacted, 13);
        assert_eq!(store.stats().span_segments, 1);
        assert_eq!(store.stats().total_spans, 13);

        // 3. TTL eviction removes segments older than retention_days while keeping recent ones.
        let old_ms = now_ms - 10 * 86_400_000;
        store
            .append_spans(vec![mk_span(
                "0000000000000000000000000000dead",
                "000000000000dead",
                "",
                "old-svc",
                "old",
                old_ms,
                5,
                "OK",
                json!({}),
                json!({}),
            )])
            .unwrap();
        store
            .append_metrics(vec![mk_metric(
                "old.metric",
                "gauge",
                "old-svc",
                Some("h1"),
                old_ms,
                1.0,
                0,
                json!({}),
                json!({}),
            )])
            .unwrap();
        assert_eq!(store.stats().span_segments, 2);
        assert_eq!(store.stats().metric_segments, 1);

        let ttl_rep = store.evict_expired(7, now_ms + 60_000).unwrap();
        assert_eq!(ttl_rep.span_segments_evicted, 1);
        assert_eq!(ttl_rep.metric_segments_evicted, 1);
        assert_eq!(store.stats().span_segments, 1);
        assert_eq!(store.stats().metric_segments, 0);

        // 4. FIFO byte-cap eviction removes oldest segments until <= max_otel_bytes.
        store
            .append_spans(vec![mk_span(
                "0000000000000000000000000000beef",
                "000000000000beef",
                "",
                "new-svc",
                "new",
                now_ms + 500_000,
                5,
                "OK",
                json!({}),
                json!({}),
            )])
            .unwrap();
        assert_eq!(store.stats().span_segments, 2);
        let newest_bytes = store.stats().span_bytes / 2 + 1;
        let fifo_rep = store.evict_fifo_to_cap(newest_bytes).unwrap();
        assert!(fifo_rep.span_segments_evicted >= 1);
        assert!(store.stats().span_bytes <= newest_bytes);
        // Newest span survives FIFO eviction.
        let (newest, _) = store
            .get_trace("0000000000000000000000000000beef", 10)
            .unwrap();
        assert_eq!(newest.len(), 1);
    }

    #[test]
    fn p1_6_bounded_topk_heap_and_strict_tenant_isolation() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        let base_ms = 1_760_000_000_000i64;

        // Write 3 segments of spans across tenant-a and tenant-b out of chronological order.
        let mut batch_a = Vec::new();
        let mut batch_b = Vec::new();
        for i in 0..50i64 {
            let mut sa = mk_span(
                &format!("aaaa{:028x}", i),
                &format!("aaaa{:012x}", i),
                "",
                "checkout",
                "op",
                base_ms + i * 1_000,
                10,
                "OK",
                json!({}),
                json!({}),
            );
            sa.tenant_id = "tenant-a".to_string();
            batch_a.push(sa);

            let mut sb = mk_span(
                &format!("bbbb{:028x}", i),
                &format!("bbbb{:012x}", i),
                "",
                "checkout",
                "op",
                base_ms + i * 1_000 + 500,
                10,
                "OK",
                json!({}),
                json!({}),
            );
            sb.tenant_id = "tenant-b".to_string();
            batch_b.push(sb);
        }
        store.append_spans(batch_a).unwrap();
        store.append_spans(batch_b).unwrap();

        // Top-5 newest spans for tenant-a ONLY (must exclude tenant-b even though tenant-b is +500ms newer!).
        let top_a = store
            .scan_spans_for_tenant(Some("tenant-a"), None, None, 5)
            .unwrap();
        assert_eq!(top_a.len(), 5);
        assert!(top_a.iter().all(|s| s.tenant_id == "tenant-a"));
        let times_a: Vec<i64> = top_a.iter().map(|s| s.start_time_ns).collect();
        let expected_a: Vec<i64> = (45..50).rev().map(|i| (base_ms + i * 1_000) * 1_000_000).collect();
        assert_eq!(times_a, expected_a);

        // get_trace_for_tenant enforces tenant isolation.
        let target_tid = format!("aaaa{:028x}", 49);
        assert_eq!(
            store
                .get_trace_for_tenant(Some("tenant-a"), &target_tid, 10)
                .unwrap()
                .0
                .len(),
            1
        );
        assert!(
            store
                .get_trace_for_tenant(Some("tenant-b"), &target_tid, 10)
                .unwrap()
                .0
                .is_empty(),
            "tenant-b must never read tenant-a traces"
        );

        // Metrics top-K + tenant isolation.
        let mut ma = mk_metric(
            "cpu.util",
            "gauge",
            "checkout",
            Some("h-a"),
            base_ms + 10_000,
            0.4,
            0,
            json!({}),
            json!({}),
        );
        ma.tenant_id = "tenant-a".to_string();
        let mut mb = mk_metric(
            "cpu.util",
            "gauge",
            "checkout",
            Some("h-b"),
            base_ms + 20_000,
            0.9,
            0,
            json!({}),
            json!({}),
        );
        mb.tenant_id = "tenant-b".to_string();
        store.append_metrics(vec![ma, mb]).unwrap();

        let top_m_a = store
            .scan_metrics_for_tenant(Some("tenant-a"), None, None, 5)
            .unwrap();
        assert_eq!(top_m_a.len(), 1);
        assert_eq!(top_m_a[0].tenant_id, "tenant-a");
        assert!((top_m_a[0].value_f64 - 0.4).abs() < 1e-6);

        let series_b = store
            .query_metric_series_for_tenant(
                Some("tenant-b"),
                &OtelMetricSeriesQuery {
                    metric_name: "cpu.util".to_string(),
                    service_name: None,
                    start_ms: base_ms,
                    end_ms: base_ms + 60_000,
                    step_secs: 60,
                    agg: OtelMetricAgg::Avg,
                    group_by: None,
                    filters: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(series_b.len(), 1);
        assert!((series_b[0].points[0].value - 0.9).abs() < 1e-6);
    }

    #[test]
    fn p2_5_skips_corrupt_segments_with_warning_and_flocks_concurrent_manifest_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let no_wal_cfg = OtelStoreConfig {
            wal_enabled: false,
            ..OtelStoreConfig::default()
        };
        let store = Arc::new(
            OtelStore::open_under_data_dir_with_config(tmp.path(), no_wal_cfg.clone()).unwrap(),
        );
        let base_ms = 1_760_000_000_000i64;

        // 1. Concurrent flocked writes across 4 threads using separate OtelStore handles -> zero lost segments!
        let mut handles = Vec::new();
        for t in 0..4usize {
            let dir = tmp.path().to_path_buf();
            let cfg_cl = no_wal_cfg.clone();
            handles.push(std::thread::spawn(move || {
                let s = OtelStore::open_under_data_dir_with_config(&dir, cfg_cl).unwrap();
                for i in 0..5usize {
                    let idx = t * 10 + i;
                    s.append_spans(vec![mk_span(
                        &format!("{idx:032x}"),
                        &format!("{idx:016x}"),
                        "",
                        "concurrent-svc",
                        "op",
                        base_ms + (idx as i64) * 100,
                        10,
                        "OK",
                        json!({}),
                        json!({}),
                    )])
                    .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        store.refresh_if_changed().unwrap();
        assert_eq!(
            store.stats().span_segments,
            20,
            "advisory flock must prevent lost manifest updates across concurrent writers"
        );

        // 2. Corrupt one .ospan file and one .ometric file; refresh_if_changed must skip them cleanly!
        let bad_span = store
            .append_spans(vec![mk_span(
                "ffffffff000000000000000000000001",
                "0000000000000bad",
                "",
                "bad-svc",
                "op",
                base_ms + 999_000,
                10,
                "OK",
                json!({}),
                json!({}),
            )])
            .unwrap()
            .unwrap();
        let bad_metric = store
            .append_metrics(vec![mk_metric(
                "bad.metric",
                "gauge",
                "bad-svc",
                None,
                base_ms + 999_000,
                1.0,
                0,
                json!({}),
                json!({}),
            )])
            .unwrap()
            .unwrap();
        store
            .append_metrics(vec![mk_metric(
                "good.metric",
                "gauge",
                "good-svc",
                None,
                base_ms + 999_500,
                42.0,
                0,
                json!({}),
                json!({}),
            )])
            .unwrap();

        fs::write(tmp.path().join("otel/spans").join(&bad_span.file_name), b"CORRUPT").unwrap();
        fs::write(
            tmp.path().join("otel/metrics").join(&bad_metric.file_name),
            b"CORRUPT",
        )
        .unwrap();

        // Reopen fresh reader: must NOT fail on corrupt files, and must still read healthy segments!
        let fresh = OtelStore::open_under_data_dir_readonly(tmp.path()).unwrap();
        assert_eq!(fresh.stats().span_segments, 20);
        assert_eq!(fresh.stats().metric_segments, 1);
        let good_metrics = fresh.scan_metrics(None, None, 10).unwrap();
        assert_eq!(good_metrics.len(), 1);
        assert_eq!(good_metrics[0].metric_name, "good.metric");
    }

    #[test]
    fn new_p0_8_multivm_object_store_replication_sync_and_bounded_flush_error_cap() {
        use crate::storage::object_store::InMemoryObjectStore;

        let obj_store = Arc::new(InMemoryObjectStore::new());
        let base_ms = 1_760_000_000_000i64;

        // 1. Two independent Multi-VM ingest nodes write spans & metrics and replicate to shared ObjectStore.
        let ingest1_dir = tempfile::tempdir().unwrap();
        let ingest2_dir = tempfile::tempdir().unwrap();
        let search_dir = tempfile::tempdir().unwrap();

        let ingest1 = OtelStore::open_under_data_dir(ingest1_dir.path())
            .unwrap()
            .with_object_store(Arc::clone(&obj_store) as Arc<dyn ObjectStore>, "otel", "ingest-node-1");
        let ingest2 = OtelStore::open_under_data_dir(ingest2_dir.path()).unwrap();
        ingest2.attach_object_store(
            Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
            "otel",
            "ingest-node-2",
        );

        let mut sp1 = mk_span(
            "aaaa1111222233334444555566667777",
            "1111111111111111",
            "",
            "checkout-svc",
            "POST /checkout",
            base_ms,
            25,
            "OK",
            json!({}),
            json!({}),
        );
        sp1.tenant_id = "tenant-a".to_string();
        let mut sp2 = mk_span(
            "bbbb1111222233334444555566667777",
            "2222222222222222",
            "",
            "billing-svc",
            "POST /charge",
            base_ms + 500,
            40,
            "ERROR",
            json!({}),
            json!({}),
        );
        sp2.tenant_id = "tenant-a".to_string();

        let mut m1 = mk_metric(
            "http.server.duration",
            "gauge",
            "checkout-svc",
            Some("host-1"),
            base_ms,
            12.5,
            0,
            json!({}),
            json!({}),
        );
        m1.tenant_id = "tenant-a".to_string();
        let mut m2 = mk_metric(
            "http.server.duration",
            "gauge",
            "billing-svc",
            Some("host-2"),
            base_ms + 1_000,
            37.5,
            0,
            json!({}),
            json!({}),
        );
        m2.tenant_id = "tenant-a".to_string();

        ingest1.buffer_spans(vec![sp1]).unwrap();
        ingest1.buffer_metrics(vec![m1]).unwrap();
        ingest1.flush_and_maintain().unwrap();

        ingest2.buffer_spans(vec![sp2]).unwrap();
        ingest2.buffer_metrics(vec![m2]).unwrap();
        ingest2.flush_and_maintain().unwrap();

        // Verify per-node manifests exist with zero write contention across nodes!
        let manifests = obj_store.list_prefix("otel/manifests/").unwrap();
        assert_eq!(manifests.len(), 2);

        // 2. Stateless read-only search node syncs from ObjectStore and queries 100% of traces + metrics + services!
        let search_otel = OtelStore::open_under_data_dir_readonly(search_dir.path()).unwrap();
        let synced = search_otel
            .sync_from_object_store(obj_store.as_ref(), "otel")
            .unwrap();
        assert_eq!(synced, 4, "expected 2 .ospan + 2 .ometric downloaded");

        // Second sync with unchanged manifests downloads 0 files (ETag cached!).
        let synced_again = search_otel
            .sync_from_object_store(obj_store.as_ref(), "otel")
            .unwrap();
        assert_eq!(synced_again, 0);

        let traces = search_otel
            .list_traces_for_tenant(
                Some("tenant-a"),
                &OtelTraceListQuery {
                    start_ns: (base_ms - 60_000) * 1_000_000,
                    end_ns: (base_ms + 60_000) * 1_000_000,
                    ..OtelTraceListQuery::default()
                },
            )
            .unwrap();
        assert_eq!(traces.len(), 2, "search node must see traces from BOTH ingest nodes");

        let (trace_detail, _truncated) = search_otel
            .get_trace_for_tenant(Some("tenant-a"), "aaaa1111222233334444555566667777", 100)
            .unwrap();
        assert_eq!(trace_detail.len(), 1);
        assert_eq!(trace_detail[0].service_name, "checkout-svc");

        let (services, _total_services) = search_otel
            .services_overview_for_tenant(
                Some("tenant-a"),
                &OtelServicesQuery {
                    start_ns: (base_ms - 60_000) * 1_000_000,
                    end_ns: (base_ms + 60_000) * 1_000_000,
                    sparkline_step_secs: 60,
                    ..OtelServicesQuery::default()
                },
            )
            .unwrap();
        assert_eq!(services.len(), 2);

        let metrics = search_otel
            .scan_metrics_for_tenant(Some("tenant-a"), None, None, 100)
            .unwrap();
        assert_eq!(metrics.len(), 2, "search node must see metrics from BOTH ingest nodes");

        // Tenant B sees 0 records!
        let traces_b = search_otel
            .list_traces_for_tenant(
                Some("tenant-b"),
                &OtelTraceListQuery {
                    start_ns: (base_ms - 60_000) * 1_000_000,
                    end_ns: (base_ms + 60_000) * 1_000_000,
                    ..OtelTraceListQuery::default()
                },
            )
            .unwrap();
        assert!(traces_b.is_empty());

        // 3. Bounded flush-error backpressure (NEW-P0-8 + Astra P0-02): acknowledge 1 row below
        //    threshold, break segment dirs, fail writes through overflow without EVER dropping
        //    acknowledged rows, verify RAM stays strictly <= max_buffered_*, recover destination,
        //    flush sibling signal, restart, and assert the first acknowledged row survives ONCE!
        let cap_dir = tempfile::tempdir().unwrap();
        let cap_cfg = OtelStoreConfig {
            flush_spans_threshold: 5,
            flush_metrics_threshold: 5,
            max_buffered_spans: 5,
            max_buffered_metrics: 5,
            flush_interval_secs: 3600,
            ..OtelStoreConfig::default()
        };
        let cap_store =
            OtelStore::open_under_data_dir_with_config(cap_dir.path(), cap_cfg.clone()).unwrap();

        let acked_span_tid = "00000000000000000000000000000a01";
        assert_eq!(
            cap_store
                .buffer_spans(vec![mk_span(
                    acked_span_tid,
                    "0000000000000a01",
                    "",
                    "cap-svc",
                    "acked-first-span",
                    base_ms,
                    1,
                    "OK",
                    json!({}),
                    json!({}),
                )])
                .unwrap(),
            1
        );
        assert_eq!(
            cap_store
                .buffer_metrics(vec![mk_metric(
                    "cap.acked.first",
                    "gauge",
                    "cap-svc",
                    None,
                    base_ms,
                    42.0,
                    0,
                    json!({}),
                    json!({}),
                )])
                .unwrap(),
            1
        );

        // Break spans_dir and metrics_dir so flushes fail cleanly
        fs::remove_dir_all(cap_dir.path().join("otel/spans")).unwrap();
        fs::write(cap_dir.path().join("otel/spans"), b"not-a-dir").unwrap();
        fs::remove_dir_all(cap_dir.path().join("otel/metrics")).unwrap();
        fs::write(cap_dir.path().join("otel/metrics"), b"not-a-dir").unwrap();

        // Fill up to cap (1 + 4 = 5): flush fails, all 5 remain buffered in RAM + WAL.
        let fill_spans: Vec<OtelSpanRecord> = (1..5)
            .map(|i| {
                mk_span(
                    &format!("{i:032x}"),
                    &format!("{i:016x}"),
                    "",
                    "cap-svc",
                    "op",
                    base_ms + i as i64 * 100,
                    1,
                    "OK",
                    json!({}),
                    json!({}),
                )
            })
            .collect();
        assert!(cap_store.buffer_spans(fill_spans).is_err());
        let (buf_spans, _) = cap_store.buffered_counts();
        assert_eq!(buf_spans, 5);

        // Overflow write (> max_buffered_spans) MUST be rejected with backpressure without
        // growing RAM or dropping the earlier acknowledged span!
        let overflow_spans: Vec<OtelSpanRecord> = (10..22)
            .map(|i| {
                mk_span(
                    &format!("{i:032x}"),
                    &format!("{i:016x}"),
                    "",
                    "cap-svc",
                    "overflow",
                    base_ms + i as i64 * 100,
                    1,
                    "OK",
                    json!({}),
                    json!({}),
                )
            })
            .collect();
        assert!(cap_store.buffer_spans(overflow_spans).is_err());
        let (buf_spans, _) = cap_store.buffered_counts();
        assert_eq!(
            buf_spans, 5,
            "failed span flush backpressure MUST stay strictly capped at max_buffered_spans"
        );

        let fill_metrics: Vec<OtelMetricPoint> = (1..5)
            .map(|i| {
                mk_metric(
                    "cap.metric",
                    "gauge",
                    "cap-svc",
                    None,
                    base_ms + i as i64 * 100,
                    i as f64,
                    0,
                    json!({}),
                    json!({}),
                )
            })
            .collect();
        assert!(cap_store.buffer_metrics(fill_metrics).is_err());
        let overflow_metrics: Vec<OtelMetricPoint> = (10..22)
            .map(|i| {
                mk_metric(
                    "cap.metric.overflow",
                    "gauge",
                    "cap-svc",
                    None,
                    base_ms + i as i64 * 100,
                    i as f64,
                    0,
                    json!({}),
                    json!({}),
                )
            })
            .collect();
        assert!(cap_store.buffer_metrics(overflow_metrics).is_err());
        let (_, buf_metrics) = cap_store.buffered_counts();
        assert_eq!(
            buf_metrics, 5,
            "failed metric flush backpressure MUST stay strictly capped at max_buffered_metrics"
        );

        // Recover metrics_dir ONLY (sibling signal) and flush metrics -> rotates shared WAL!
        fs::remove_file(cap_dir.path().join("otel/metrics")).unwrap();
        fs::create_dir_all(cap_dir.path().join("otel/metrics")).unwrap();
        // Flush returns Err for spans (still broken) while flushing metrics & rotating WAL!
        assert!(cap_store.flush().is_err());
        assert_eq!(cap_store.buffered_counts(), (5, 0));

        // Now recover spans_dir and simulate hard crash + restart: acked_span_tid MUST survive ONCE!
        fs::remove_file(cap_dir.path().join("otel/spans")).unwrap();
        fs::create_dir_all(cap_dir.path().join("otel/spans")).unwrap();
        let mut cap_store = cap_store;
        drop(cap_store._wal_lock.take());
        std::mem::forget(cap_store);

        let reopened =
            OtelStore::open_under_data_dir_with_config(cap_dir.path(), cap_cfg).unwrap();
        let (found_spans, _) = reopened.get_trace(acked_span_tid, 100).unwrap();
        assert_eq!(
            found_spans.len(),
            1,
            "first acknowledged span MUST survive overflow + sibling WAL rotation + restart exactly once"
        );
        assert_eq!(found_spans[0].span_name, "acked-first-span");
        let found_metrics = reopened.scan_metrics(None, None, 100).unwrap();
        let acked_metric_hits = found_metrics
            .iter()
            .filter(|m| m.metric_name == "cap.acked.first")
            .count();
        assert_eq!(
            acked_metric_hits, 1,
            "first acknowledged metric MUST survive exactly once"
        );
    }

    #[test]
    fn w10_p1_8_readonly_base_dir_syncs_into_writable_remote_cache_dir() {
        use crate::storage::object_store::InMemoryObjectStore;

        let obj_store = Arc::new(InMemoryObjectStore::new());
        let base_ms = 1_760_000_000_000i64;

        let ingest_dir = tempfile::tempdir().unwrap();
        let ro_data_dir = tempfile::tempdir().unwrap();
        let writable_cache_dir = tempfile::tempdir().unwrap();

        let ingest = OtelStore::open_under_data_dir(ingest_dir.path())
            .unwrap()
            .with_object_store(
                Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
                "otel",
                "ingest-ro-test",
            );

        let sp = mk_span(
            "cccc1111222233334444555566667777",
            "3333333333333333",
            "",
            "ro-cache-svc",
            "GET /items",
            base_ms,
            18,
            "OK",
            json!({}),
            json!({}),
        );
        let m = mk_metric(
            "http.requests",
            "sum",
            "ro-cache-svc",
            Some("host-ro"),
            base_ms,
            99.0,
            0,
            json!({}),
            json!({}),
        );
        ingest.buffer_spans(vec![sp]).unwrap();
        ingest.buffer_metrics(vec![m]).unwrap();
        ingest.flush_and_maintain().unwrap();

        // Make `ro_data_dir` strictly read-only (`0555` on Unix) so any write under `base_dir` fails!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(ro_data_dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        }

        let ro_otel = OtelStore::open_under_data_dir_readonly(ro_data_dir.path())
            .unwrap()
            .with_remote_cache_dir(writable_cache_dir.path());
        assert_eq!(ro_otel.remote_cache_dir(), Some(writable_cache_dir.path()));

        let downloaded = ro_otel
            .sync_from_object_store(obj_store.as_ref(), "otel")
            .expect("sync into writable remote_cache_dir must succeed even when base_dir is :ro");
        assert_eq!(downloaded, 2, "expected 1 .ospan + 1 .ometric downloaded");

        // Verify downloaded files live strictly under `writable_cache_dir`, NOT `ro_data_dir`!
        assert!(!ro_data_dir.path().join("otel").exists());
        assert!(writable_cache_dir.path().join("spans/remote/ingest-ro-test").is_dir());
        assert!(writable_cache_dir.path().join("metrics/remote/ingest-ro-test").is_dir());

        let (trace_spans, _) = ro_otel
            .get_trace("cccc1111222233334444555566667777", 100)
            .unwrap();
        assert_eq!(trace_spans.len(), 1);
        assert_eq!(trace_spans[0].service_name, "ro-cache-svc");

        let metrics = ro_otel.scan_metrics(None, None, 100).unwrap();
        assert_eq!(metrics.len(), 1);
        assert_eq!(metrics[0].metric_name, "http.requests");

        // Also test explicit `sync_from_object_store_to_dir` on a handle without `with_remote_cache_dir`!
        let alt_cache = tempfile::tempdir().unwrap();
        let ro_otel_2 = OtelStore::open_under_data_dir_readonly(ro_data_dir.path()).unwrap();
        let dl2 = ro_otel_2
            .sync_from_object_store_to_dir(obj_store.as_ref(), "otel", alt_cache.path())
            .unwrap();
        assert_eq!(dl2, 2);
        assert_eq!(ro_otel_2.scan_metrics(None, None, 100).unwrap().len(), 1);

        // Restore write bit so `TempDir` cleans up cleanly on Drop.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(ro_data_dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn w10_p1_8_remote_otel_orphan_and_expired_gc_with_bounded_budget_and_fail_closed() {
        use crate::storage::object_store::{InMemoryObjectStore, ObjectMeta};
        use crate::storage::Result as StorageResult;

        /// Wrapper allowing tests to assign deterministic `last_modified_ms` per key.
        struct AgedObjectStore {
            inner: InMemoryObjectStore,
            mtimes: Mutex<HashMap<String, i64>>,
        }
        impl AgedObjectStore {
            fn new() -> Self {
                Self {
                    inner: InMemoryObjectStore::new(),
                    mtimes: Mutex::new(HashMap::new()),
                }
            }
            fn put_at(&self, key: &str, data: &[u8], mtime_ms: i64) {
                self.inner.put(key, data).unwrap();
                self.mtimes.lock().unwrap().insert(key.to_string(), mtime_ms);
            }
        }
        impl ObjectStore for AgedObjectStore {
            fn head(&self, key: &str) -> StorageResult<ObjectMeta> {
                let mut m = self.inner.head(key)?;
                if let Some(&ts) = self.mtimes.lock().unwrap().get(key) {
                    m.last_modified_ms = Some(ts);
                }
                Ok(m)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> StorageResult<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> StorageResult<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> StorageResult<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> StorageResult<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> StorageResult<()> {
                self.mtimes.lock().unwrap().remove(key);
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> StorageResult<Vec<ObjectMeta>> {
                let mut list = self.inner.list_prefix(prefix)?;
                let mt = self.mtimes.lock().unwrap();
                for item in &mut list {
                    if let Some(&ts) = mt.get(&item.key) {
                        item.last_modified_ms = Some(ts);
                    }
                }
                Ok(list)
            }
        }

        const MS_DAY: i64 = 86_400_000;
        let now_ms = 1_766_500_000_000i64;
        let aged_mtime = now_ms - 10_000_000; // > grace (3600s)
        let fresh_mtime = now_ms - 60_000; // < grace (3600s)

        let store = AgedObjectStore::new();

        // Active manifest for `node-1` referencing 1 active span + 1 expired span (40d old > 30d retention + grace)
        let manifest_node1 = RemoteOtelNodeManifest {
            version: OTEL_MANIFEST_VERSION,
            node_id: "node-1".to_string(),
            updated_at_ms: now_ms,
            span_generation: 2,
            metric_generation: 1,
            span_segments: vec![
                SpanSegmentMeta {
                    segment_id: "sp-active".into(),
                    file_name: "active.ospan".into(),
                    row_count: 10,
                    file_bytes: 128,
                    min_time_ns: (now_ms - 3_600_000) * 1_000_000,
                    max_time_ns: now_ms * 1_000_000,
                    services: vec!["svc-a".into()],
                    tenants: vec!["default".into()],
                    created_at_ms: now_ms - 3_600_000,
                },
                SpanSegmentMeta {
                    segment_id: "sp-expired".into(),
                    file_name: "expired.ospan".into(),
                    row_count: 10,
                    file_bytes: 128,
                    min_time_ns: (now_ms - 45 * MS_DAY) * 1_000_000,
                    max_time_ns: (now_ms - 40 * MS_DAY) * 1_000_000,
                    services: vec!["svc-a".into()],
                    tenants: vec!["default".into()],
                    created_at_ms: now_ms - 40 * MS_DAY,
                },
            ],
            metric_segments: vec![MetricSegmentMeta {
                segment_id: "mt-active".into(),
                file_name: "active.ometric".into(),
                row_count: 10,
                file_bytes: 64,
                min_time_ms: now_ms - 3_600_000,
                max_time_ms: now_ms,
                metric_names: vec!["cpu".into()],
                services: vec!["svc-a".into()],
                tenants: vec!["default".into()],
                created_at_ms: now_ms - 3_600_000,
            }],
            gdpr_erasure_epoch: 0,
            pending_gdpr_remote_deletes: Vec::new(),
            inflight_upload_keys: Vec::new(),
        };
        store.put_at(
            "otel/manifests/node-1.json",
            &serde_json::to_vec(&manifest_node1).unwrap(),
            now_ms,
        );
        // Corrupt manifest for `node-corrupt` -> GC MUST fail-closed and preserve node-corrupt's blobs!
        store.put_at("otel/manifests/node-corrupt.json", b"{not valid json", aged_mtime);

        // Blobs:
        store.put_at("otel/spans/node-1/active.ospan", b"active-span", aged_mtime);
        store.put_at("otel/spans/node-1/expired.ospan", b"expired-span-data", aged_mtime);
        store.put_at("otel/spans/node-1/orphan_aged.ospan", b"orphan-span-aged", aged_mtime - 5000);
        store.put_at("otel/spans/node-1/orphan_fresh.ospan", b"orphan-span-fresh", fresh_mtime);
        store.put_at("otel/metrics/node-1/active.ometric", b"active-metric", aged_mtime);
        store.put_at("otel/metrics/node-1/orphan_aged.ometric", b"orphan-metric-aged", aged_mtime - 1000);
        store.put_at(
            "otel/spans/node-corrupt/keep_me.ospan",
            b"protected-by-corrupt-manifest",
            aged_mtime,
        );

        // Pass 1: Bounded cap of 2 deletions per cycle!
        let cfg_capped = RemoteOtelGcConfig {
            prefix: "otel".into(),
            retention_days: 30,
            grace_secs: 3_600,
            max_deletes_per_cycle: 2,
        };
        let rep1 = gc_remote_otel_objects(&store, &cfg_capped, now_ms).unwrap();
        assert_eq!(rep1.manifests_scanned, 2);
        assert_eq!(rep1.unreadable_manifests, 1);
        assert_eq!(rep1.blobs_deleted, 2);
        assert!(rep1.capped_by_budget, "expected budget cap on pass 1");
        assert!(rep1.bytes_freed > 0);

        // Pass 2: Reclaims the remaining 3rd eligible blob (expired.ospan) cleanly!
        let rep2 = gc_remote_otel_objects(&store, &cfg_capped, now_ms).unwrap();
        assert_eq!(rep2.blobs_deleted, 1);
        assert!(!rep2.capped_by_budget);
        assert_eq!(rep2.blobs_preserved_fresh, 1);

        // Active, fresh orphan, and fail-closed corrupt-manifest blobs MUST still exist!
        assert!(store.head("otel/spans/node-1/active.ospan").is_ok());
        assert!(store.head("otel/metrics/node-1/active.ometric").is_ok());
        assert!(store.head("otel/spans/node-1/orphan_fresh.ospan").is_ok());
        assert!(store.head("otel/spans/node-corrupt/keep_me.ospan").is_ok());

        // Aged orphans and expired blob MUST be deleted!
        assert!(store.head("otel/spans/node-1/orphan_aged.ospan").is_err());
        assert!(store.head("otel/metrics/node-1/orphan_aged.ometric").is_err());
        assert!(store.head("otel/spans/node-1/expired.ospan").is_err());
    }

    #[test]
    fn d4_otel_wal_crash_replay_torn_tail_tolerance_and_truncation() {
        // 1. Standard Castagnoli CRC32C check vector ("123456789" -> 0xE3069283).
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);

        let tmp = tempfile::tempdir().unwrap();
        let otel_dir = tmp.path().join("otel");

        // 2. Open read-only on non-existent dir: MUST NOT create `otel_wal/` or `otel.wal`.
        let ro_before = OtelStore::open_readonly(&otel_dir).unwrap();
        assert!(!otel_dir.join(OTEL_WAL_DIR_NAME).exists());
        drop(ro_before);

        // 3. Open read-write with high flush threshold so batches remain buffered in RAM + WAL.
        let cfg = OtelStoreConfig {
            flush_spans_threshold: 100,
            flush_metrics_threshold: 100,
            flush_interval_secs: 3600,
            ..OtelStoreConfig::default()
        };
        let store = OtelStore::open_with_config(&otel_dir, cfg.clone()).unwrap();
        let wal_path = store.wal_path();
        assert!(wal_path.exists());
        assert_eq!(store.wal_size_bytes(), 0);

        let now_ms = 1_768_000_000_000i64;
        let span1 = OtelSpanRecord {
            trace_id: "0102030405060708090a0b0c0d0e0f10".to_string(),
            span_id: "0102030405060708".to_string(),
            parent_span_id: String::new(),
            service_name: "checkout-api".to_string(),
            span_name: "POST /pay".to_string(),
            span_kind: "SERVER".to_string(),
            start_time_ns: now_ms * 1_000_000,
            end_time_ns: (now_ms + 42) * 1_000_000,
            duration_ns: 42_000_000,
            status_code: "OK".to_string(),
            status_message: String::new(),
            http_method: Some("POST".to_string()),
            http_status_code: Some(200),
            http_route: Some("/pay".to_string()),
            host_name: Some("web-01".to_string()),
            peer_ip: None,
            attributes: Map::new(),
            resource_attributes: Map::new(),
            events: Vec::new(),
            tenant_id: "tenant-wal".to_string(),
        };
        let metric1 = OtelMetricPoint {
            metric_name: "http.server.duration".to_string(),
            metric_type: "gauge".to_string(),
            service_name: "checkout-api".to_string(),
            host_name: Some("web-01".to_string()),
            timestamp_ms: now_ms,
            value_f64: 12.5,
            count: 1,
            sum: 12.5,
            unit: "ms".to_string(),
            attributes: Map::new(),
            resource_attributes: Map::new(),
            aggregation_temporality: 0,
            bucket_counts: Vec::new(),
            explicit_bounds: Vec::new(),
            tenant_id: "tenant-wal".to_string(),
        };

        assert_eq!(store.ingest_spans(vec![span1.clone()]).unwrap(), 1);
        assert_eq!(store.ingest_metrics(vec![metric1.clone()]).unwrap(), 1);
        assert!(store.wal_size_bytes() > 0, "WAL must contain synced frames");
        // Verify no segment files flushed yet (both sitting in pending + WAL).
        assert_eq!(store.stats().span_segments, 0);
        assert_eq!(store.stats().metric_segments, 0);

        // Carbon-28 P0-1: while the RW writer holds `.wal.lock`, a second RW opener must fail closed!
        assert!(
            OtelStore::open_with_config(&otel_dir, cfg.clone()).is_err(),
            "second concurrent RW OtelStore with WAL enabled must fail closed on .wal.lock"
        );
        // 4. Simulate hard SIGKILL crash (release OS FD lock like kernel SIGKILL, skip Drop flush!)
        //    AND append a torn trailing WAL frame!
        let mut store = store;
        drop(store._wal_lock.take());
        std::mem::forget(store);
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            // Write valid magic + len=999 + bad crc + only 5 truncated bytes!
            f.write_all(&OTEL_WAL_MAGIC).unwrap();
            f.write_all(&999u32.to_le_bytes()).unwrap();
            f.write_all(&0xDEAD_BEEFu32.to_le_bytes()).unwrap();
            f.write_all(b"half!").unwrap();
            f.sync_all().unwrap();
        }

        // 5. Reopen read-write: must tolerate torn tail, replay both span1 & metric1, and rotate WAL to 0!
        let recovered = OtelStore::open_with_config(&otel_dir, cfg.clone()).unwrap();
        assert_eq!(
            recovered.wal_size_bytes(),
            0,
            "WAL must be atomically truncated to 0 bytes after startup replay commit"
        );
        let (replayed_spans, _) = recovered
            .get_trace_for_tenant(Some("tenant-wal"), &span1.trace_id, 100)
            .unwrap();
        assert_eq!(replayed_spans.len(), 1);
        assert_eq!(replayed_spans[0].span_name, "POST /pay");

        let replayed_metrics = recovered
            .scan_metrics_for_tenant(
                Some("tenant-wal"),
                Some(now_ms - 10_000),
                Some(now_ms + 10_000),
                100,
            )
            .unwrap();
        assert_eq!(replayed_metrics.len(), 1);
        assert_eq!(replayed_metrics[0].metric_name, "http.server.duration");

        // 6. Partial flush preservation: buffer 1 metric + flush 2 spans (threshold=2) -> metric MUST stay in rotated WAL!
        drop(recovered);
        let partial_cfg = OtelStoreConfig {
            flush_spans_threshold: 2,
            flush_metrics_threshold: 100,
            flush_interval_secs: 3600,
            ..OtelStoreConfig::default()
        };
        let store2 = OtelStore::open_with_config(&otel_dir, partial_cfg.clone()).unwrap();
        let mut metric2 = metric1.clone();
        metric2.metric_name = "survived.partial.flush".to_string();
        metric2.timestamp_ms = now_ms + 1_000;
        store2.ingest_metrics(vec![metric2.clone()]).unwrap();
        let mut span2a = span1.clone();
        span2a.span_id = "1111111111111111".to_string();
        let mut span2b = span1.clone();
        span2b.span_id = "2222222222222222".to_string();
        // Hits flush_spans_threshold=2 -> flushes spans + rotates WAL while preserving metric2!
        store2.ingest_spans(vec![span2a, span2b]).unwrap();
        assert!(
            store2.wal_size_bytes() > 0,
            "rotated WAL must retain unflushed metric2"
        );
        let mut store2 = store2;
        drop(store2._wal_lock.take());
        std::mem::forget(store2);

        let recovered2 = OtelStore::open_with_config(&otel_dir, partial_cfg).unwrap();
        let all_metrics = recovered2
            .scan_metrics_for_tenant(
                Some("tenant-wal"),
                Some(now_ms - 10_000),
                Some(now_ms + 10_000),
                100,
            )
            .unwrap();
        assert!(
            all_metrics
                .iter()
                .any(|m| m.metric_name == "survived.partial.flush"),
            "unflushed metric must survive crash after span-only flush & WAL rotation"
        );
        assert_eq!(recovered2.wal_size_bytes(), 0);
    }

    #[test]
    fn d30_14_otel_local_mirror_byte_cap_defaults_and_compact_manifests() {
        use crate::storage::object_store::InMemoryObjectStore;

        // 1. Default caps are non-zero & scaled for Day-30 operation.
        assert_eq!(OtelStoreConfig::default().max_otel_bytes, DEFAULT_MAX_OTEL_BYTES);
        assert_eq!(DEFAULT_REMOTE_OTEL_GC_MAX_DELETES, 10_000);

        // 2. Write 3 distinct span segments (t0 < t1 < t2) & replicate to InMemoryObjectStore.
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let ingest_dir = tempfile::tempdir().unwrap();
        let cfg = OtelStoreConfig {
            compact_threshold: 100, // keep all 3 segments separate
            ..OtelStoreConfig::default()
        };
        let ingest = OtelStore::open_under_data_dir_with_config(ingest_dir.path(), cfg)
            .unwrap()
            .with_object_store(
                Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
                "otel",
                "ingest-d30-14",
            );

        let base_ms = 1_760_000_000_000i64;
        let mut seg_sizes = Vec::new();
        for idx in 0..3i64 {
            let mut batch = Vec::new();
            for j in 0..20i64 {
                let tid = format!("{:032x}", idx * 1000 + j + 1);
                let sid = format!("{:016x}", idx * 1000 + j + 1);
                batch.push(mk_span(
                    &tid,
                    &sid,
                    "",
                    &format!("svc-gen-{idx}"),
                    &format!("op-{j}-{}", "x".repeat(64)),
                    base_ms + idx * 60_000 + j * 10,
                    5,
                    "OK",
                    json!({ "batch": idx, "seq": j, "payload": format!("u-{idx}-{j}-{}", "z".repeat(48)) }),
                    json!({}),
                ));
            }
            let meta = ingest.append_spans(batch).unwrap().unwrap();
            seg_sizes.push(meta.file_bytes);
        }

        // Verify local manifest.json is compact (single-line, not pretty-printed).
        let manifest_raw =
            fs::read_to_string(ingest_dir.path().join("otel/spans/manifest.json")).unwrap();
        assert!(
            !manifest_raw.contains('\n'),
            "D30-14: OTel manifest.json must be compact JSON without pretty-print newlines"
        );

        // 3. Sync with a cap large enough for the 2 newest segments (seg 2 + seg 1) but < all 3!
        let cap = seg_sizes[2] + seg_sizes[1] + 1;
        assert!(cap < seg_sizes[0] + seg_sizes[1] + seg_sizes[2]);

        let reader_dir = tempfile::tempdir().unwrap();
        let cache_dir = tempfile::tempdir().unwrap();
        let reader = OtelStore::open_under_data_dir_readonly(reader_dir.path()).unwrap();

        // First sync uncapped to populate all 3 files locally on disk.
        let dl_all = reader
            .sync_from_object_store_to_dir_with_cap(obj_store.as_ref(), "otel", cache_dir.path(), 0)
            .unwrap();
        assert_eq!(dl_all, 3);
        assert_eq!(reader.snapshot.load().remote_span_segments.len(), 3);

        // Now re-sync with `cap`: oldest segment (idx=0) must be dropped from snapshot AND unlinked from disk!
        let _ = reader
            .sync_from_object_store_to_dir_with_cap(
                obj_store.as_ref(),
                "otel",
                cache_dir.path(),
                cap,
            )
            .unwrap();
        let snap = reader.snapshot.load();
        assert_eq!(
            snap.remote_span_segments.len(),
            2,
            "capped local OTel mirror must retain only the 2 newest segments fitting within cap"
        );
        let retained_services: HashSet<String> = snap
            .remote_span_segments
            .iter()
            .flat_map(|s| s.meta.services.iter().cloned())
            .collect();
        assert!(retained_services.contains("svc-gen-2"));
        assert!(retained_services.contains("svc-gen-1"));
        assert!(
            !retained_services.contains("svc-gen-0"),
            "oldest segment must be evicted first when over NANO_OTEL_LOCAL_CACHE_MAX_BYTES"
        );
        let disk_files: usize = fs::read_dir(cache_dir.path().join("spans/remote/ingest-d30-14"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("ospan"))
            .count();
        assert_eq!(
            disk_files, 2,
            "evicted remote OTel segment file must be unlinked from local mirror cache"
        );
    }
}

#[cfg(test)]
mod mythos_otel_hardening_tests {
    use super::*;
    use serde_json::json;

    const BASE_MS: i64 = 1_760_000_000_000;

    fn span(trace: &str, i: usize, service: &str, start_ms: i64, attrs: Map<String, Value>) -> OtelSpanRecord {
        OtelSpanRecord {
            trace_id: trace.to_string(),
            span_id: format!("{i:016x}"),
            parent_span_id: String::new(),
            service_name: service.to_string(),
            span_name: "op".to_string(),
            span_kind: "SERVER".to_string(),
            start_time_ns: start_ms * 1_000_000,
            end_time_ns: (start_ms + 5) * 1_000_000,
            duration_ns: 5_000_000,
            status_code: "OK".to_string(),
            status_message: String::new(),
            http_method: None,
            http_status_code: None,
            http_route: None,
            host_name: None,
            peer_ip: None,
            attributes: attrs,
            resource_attributes: Map::new(),
            events: Vec::new(),
            tenant_id: default_tenant_id(),
        }
    }

    fn point(name: &str, service: &str, ts_ms: i64, attrs: Map<String, Value>) -> OtelMetricPoint {
        OtelMetricPoint {
            metric_name: name.to_string(),
            metric_type: "gauge".to_string(),
            service_name: service.to_string(),
            host_name: None,
            timestamp_ms: ts_ms,
            value_f64: 1.0,
            count: 1,
            sum: 1.0,
            unit: String::new(),
            attributes: attrs,
            resource_attributes: Map::new(),
            aggregation_temporality: 0,
            bucket_counts: Vec::new(),
            explicit_bounds: Vec::new(),
            tenant_id: default_tenant_id(),
        }
    }

    fn blob_attrs(i: usize, bytes: usize) -> Map<String, Value> {
        let mut m = Map::new();
        // Highly compressible, like a sender repeating a giant attribute: tiny on the wire.
        m.insert("blob".into(), Value::String(format!("{i:06}{}", "x".repeat(bytes))));
        m
    }

    fn span_manifest(store: &OtelStore) -> SpanManifest {
        read_manifest_or_default(&store.spans_dir.join("manifest.json")).unwrap()
    }

    fn metric_manifest(store: &OtelStore) -> MetricManifest {
        read_manifest_or_default(&store.metrics_dir.join("manifest.json")).unwrap()
    }

    /// Truncate a segment file to its header so every chunk read fails (sender-crafted
    /// unreadable segment stand-in: same failure mode as an over-cap chunk).
    fn make_unreadable(path: &Path) {
        let bytes = fs::read(path).unwrap();
        let header_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        fs::write(path, &bytes[..16 + header_len]).unwrap();
    }

    #[test]
    fn mythos_f013_huge_attribute_spans_are_chunked_by_bytes_and_stay_readable() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        // 40 x ~2 MiB rows = ~80 MiB: one 2048-row chunk would exceed the 64 MiB reader cap.
        let trace = "ab".repeat(16);
        let spans: Vec<_> = (0..40)
            .map(|i| span(&trace, i, "svc", BASE_MS + i as i64, blob_attrs(i, 2 * 1024 * 1024)))
            .collect();
        let meta = store.append_spans(spans.clone()).unwrap().unwrap();

        let seg_path = store.spans_dir.join(&meta.file_name);
        let open = open_span_segment(seg_path.clone(), meta.clone()).unwrap();
        assert!(open.chunks.len() > 1, "rows must be split across byte-bounded chunks");
        assert!(open
            .chunks
            .iter()
            .all(|c| c.uncompressed_len as usize <= MAX_DECOMPRESSED_CHUNK_BYTES));

        let (got, truncated) = store.get_trace(&trace, 1_000).unwrap();
        assert!(!truncated);
        assert_eq!(got.len(), 40);
        for sp in &got {
            let i = usize::from_str_radix(&sp.span_id, 16).unwrap();
            assert_eq!(sp.attributes, spans[i].attributes, "lossless round trip");
        }
    }

    #[test]
    fn mythos_f013_huge_attribute_metrics_are_chunked_by_bytes_and_stay_readable() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        let pts: Vec<_> = (0..40)
            .map(|i| point("cpu", "svc", BASE_MS + i as i64, blob_attrs(i, 2 * 1024 * 1024)))
            .collect();
        let meta = store.append_metrics(pts).unwrap().unwrap();
        let open =
            open_metric_segment(store.metrics_dir.join(&meta.file_name), meta.clone()).unwrap();
        assert!(open.chunks.len() > 1);
        let rows = read_metric_segment_rows_for_compaction(
            &store.metrics_dir.join(&meta.file_name),
            &meta,
        )
        .unwrap();
        assert_eq!(rows.len(), 40);
        assert!(rows.iter().all(|p| p.attributes["blob"].as_str().unwrap().len() > 2 * 1024 * 1024));
    }

    #[test]
    fn mythos_f013_single_oversized_row_json_is_clamped_not_unreadable() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        let trace = "cd".repeat(16);
        let mut big = span(&trace, 1, "svc", BASE_MS, blob_attrs(1, MAX_OTEL_ROW_JSON_BYTES + 1));
        big.events = vec![json!({ "name": "e", "blob": "y".repeat(MAX_OTEL_ROW_JSON_BYTES + 1) })];
        let small = span(&trace, 2, "svc", BASE_MS + 1, blob_attrs(2, 16));
        store.append_spans(vec![big, small.clone()]).unwrap();

        let (got, _) = store.get_trace(&trace, 10).unwrap();
        assert_eq!(got.len(), 2);
        let big_back = got.iter().find(|s| s.span_id == format!("{:016x}", 1)).unwrap();
        assert!(big_back.attributes.contains_key(OTEL_TRUNCATED_JSON_KEY));
        assert_eq!(big_back.events.len(), 1);
        assert!(big_back.events[0].get(OTEL_TRUNCATED_JSON_KEY).is_some());
        let small_back = got.iter().find(|s| s.span_id == format!("{:016x}", 2)).unwrap();
        assert_eq!(small_back.attributes, small.attributes);
    }

    #[test]
    fn mythos_f013_oversized_vector_metric_strings_never_make_flush_fail() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        // Vector v2 metrics carry uncapped names / tags: 3 x 30 MiB strings in one row would
        // be a > 64 MiB chunk, i.e. a write that fails on every flush retry.
        let huge = "m".repeat(30 * 1024 * 1024);
        let mut pt = point(&huge, &huge, BASE_MS, Map::new());
        pt.host_name = Some(huge.clone());
        pt.bucket_counts = vec![1; 200_000];
        let meta = store.append_metrics(vec![pt]).unwrap().unwrap();
        let rows = read_metric_segment_rows_for_compaction(
            &store.metrics_dir.join(&meta.file_name),
            &meta,
        )
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].metric_name.len(), MAX_OTEL_ROW_STRING_BYTES);
        assert_eq!(rows[0].bucket_counts.len(), MAX_OTEL_ROW_VEC_LEN);
    }

    #[test]
    fn mythos_f013_unreadable_segment_is_quarantined_and_compaction_continues() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        let mut metas = Vec::new();
        for s in 0..3 {
            let trace = format!("{s:032x}");
            let spans = (0..4).map(|i| span(&trace, i, "svc", BASE_MS + i as i64, Map::new())).collect();
            metas.push(store.append_spans(spans).unwrap().unwrap());
        }
        make_unreadable(&store.spans_dir.join(&metas[0].file_name));

        // Before the fix this returned Err on every cycle (and blocked retention forever).
        let report = store.compact_spans(2).unwrap();
        assert_eq!(report.span_segments_in, 2, "the two readable segments still compact");
        assert!(store
            .compaction_quarantine
            .lock()
            .unwrap()
            .contains(&metas[0].segment_id));
        // The unreadable segment is left in place (never unlinked as a merged source).
        let manifest = span_manifest(&store);
        assert!(manifest.segments.iter().any(|s| s.segment_id == metas[0].segment_id));
        assert!(store.spans_dir.join(&metas[0].file_name).exists());
        // Healthy data survived compaction.
        let (got, _) = store.get_trace(&format!("{:032x}", 2), 10).unwrap();
        assert_eq!(got.len(), 4);
        // Next cycles do not re-select the quarantined segment and do not error.
        store.compact_spans(2).unwrap();
        store.compact_if_needed().unwrap();
    }

    #[test]
    fn mythos_f013_unreadable_segment_never_blocks_retention_or_fifo() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = OtelStoreConfig {
            compact_threshold: 2,
            retention_days: 7,
            max_otel_bytes: 0,
            ..OtelStoreConfig::default()
        };
        let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
        let old_ms = Utc::now().timestamp_millis() - 30 * 86_400_000;
        let mut metas = Vec::new();
        for s in 0..2 {
            let trace = format!("{s:032x}");
            let spans = (0..4).map(|i| span(&trace, i, "svc", old_ms + i as i64, Map::new())).collect();
            metas.push(store.append_spans(spans).unwrap().unwrap());
            let pts = (0..4).map(|i| point("cpu", "svc", old_ms + i as i64, Map::new())).collect();
            store.append_metrics(pts).unwrap();
        }
        make_unreadable(&store.spans_dir.join(&metas[0].file_name));
        let mmeta = metric_manifest(&store).segments[0].clone();
        make_unreadable(&store.metrics_dir.join(&mmeta.file_name));

        let report = store.flush_and_maintain().expect("maintenance must not halt");
        assert_eq!(report.ttl_eviction.span_segments_evicted, 2);
        assert_eq!(report.ttl_eviction.metric_segments_evicted, 2);
        assert!(span_manifest(&store).segments.is_empty());
        assert!(metric_manifest(&store).segments.is_empty());
    }

    #[test]
    fn mythos_f039_manifest_name_lists_bounded_without_false_negatives() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        let pad = "n".repeat(100);
        let names: Vec<String> = (0..2_000).map(|i| format!("metric_{pad}_{i:05}")).collect();
        let pts: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, n)| point(n, &format!("svc_{pad}_{i:05}"), BASE_MS + i as i64, Map::new()))
            .collect();
        store.append_metrics(pts).unwrap();

        let manifest_bytes = fs::metadata(store.metrics_dir.join("manifest.json")).unwrap().len();
        // Uncapped this was ~2 x 2000 x 112 B = ~450 KB rewritten on EVERY flush.
        assert!(manifest_bytes < 64 * 1024, "manifest is {manifest_bytes} bytes");
        let seg = metric_manifest(&store).segments[0].clone();
        assert!(seg.metric_names.len() <= MAX_OTEL_SEGMENT_NAME_LIST_ENTRIES);
        assert!(name_list_overflowed(&seg.metric_names));
        assert!(name_list_overflowed(&seg.services));

        // A name dropped from the capped list is still found (no false negative).
        let last = names.last().unwrap().clone();
        assert!(!seg.metric_names.contains(&last));
        let series = store
            .query_metric_series(&OtelMetricSeriesQuery {
                metric_name: last.clone(),
                service_name: Some(format!("svc_{pad}_{:05}", 1_999)),
                start_ms: BASE_MS - 1,
                end_ms: BASE_MS + 10_000,
                step_secs: 60,
                agg: OtelMetricAgg::Avg,
                group_by: None,
                filters: Vec::new(),
            })
            .unwrap();
        assert_eq!(series.len(), 1);
        assert_eq!(series[0].points.len(), 1);

        // The catalog stays complete and never leaks the sentinel.
        let (catalog, _) = store
            .list_metric_catalog(None, BASE_MS - 1, BASE_MS + 10_000, 10_000)
            .unwrap();
        assert_eq!(catalog.len(), 2_000);
        assert!(!catalog.iter().any(|n| n == OTEL_NAME_LIST_OVERFLOW));
    }

    #[test]
    fn mythos_f039_span_service_list_bounded_without_false_negatives() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        let long = "s".repeat(3_000);
        let spans: Vec<_> = (0..600)
            .map(|i| span(&format!("{i:032x}"), i, &format!("{long}{i:04}"), BASE_MS + i as i64, Map::new()))
            .collect();
        let meta = store.append_spans(spans).unwrap().unwrap();
        assert!(meta.services.len() <= MAX_OTEL_SEGMENT_NAME_LIST_ENTRIES);
        assert!(name_list_overflowed(&meta.services));
        let total: usize = meta.services.iter().map(String::len).sum();
        assert!(total <= MAX_OTEL_SEGMENT_NAME_LIST_BYTES + OTEL_NAME_LIST_OVERFLOW.len());

        // Service filtering + clamped chunk min/max bounds never hide the last service.
        let target = format!("{long}{:04}", 599);
        let detail = store
            .service_detail(&target, (BASE_MS - 1) * 1_000_000, (BASE_MS + 10_000) * 1_000_000, 60, 10)
            .unwrap();
        let total_rate: f64 = detail.rate.iter().map(|p| p.value).sum();
        assert!(total_rate > 0.0, "service dropped from the capped list must still be found");
    }

    #[test]
    fn mythos_f039_name_list_helpers_are_conservative() {
        let set: BTreeSet<String> = (0..10).map(|i| format!("n{i}")).collect();
        let full = cap_name_list(set.clone(), 64, 1024);
        assert!(!name_list_overflowed(&full));
        assert!(sorted_name_list_may_contain(&full, "n3"));
        assert!(!sorted_name_list_may_contain(&full, "zz"));

        let capped = cap_name_list(set, 4, 1024);
        assert!(name_list_overflowed(&capped));
        assert_eq!(capped.len(), 4);
        assert!(name_list_may_contain(&capped, "n9"));
        assert!(sorted_name_list_may_contain(&capped, "anything"));
        assert!(name_list_any(&capped, |_| false));

        // A sender name equal to the sentinel only makes the list conservative.
        let hostile = cap_name_list([OTEL_NAME_LIST_OVERFLOW.to_string(), "a".into()], 64, 1024);
        assert!(name_list_overflowed(&hostile));

        let long = format!("{}{}", "a".repeat(MAX_OTEL_CHUNK_SERVICE_BOUND_BYTES), "zzz");
        let min = clamp_chunk_min_service(&long);
        let max = clamp_chunk_max_service(&long);
        assert!(min.as_str() <= long.as_str());
        assert!(!service_outside_chunk_bounds(&long, &min, &max));
        assert!(service_outside_chunk_bounds("0", &min, &max));
    }

    #[test]
    fn rc16_evaluate_slo_for_tenant_availability_latency_and_coverage() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();

        let hour_ns = 3_600 * 1_000_000_000i64;
        let window_start_ns = BASE_MS * 1_000_000;
        let window_end_ns = window_start_ns + 12 * hour_ns;

        let mut spans = Vec::new();
        // Activity sample 1h BEFORE window_start proves full-window coverage.
        let mut pre = span("00000000000000000000000000000001", 0, "checkout", BASE_MS - 3_600_000, Map::new());
        pre.tenant_id = "tenant-a".into();
        pre.duration_ns = 50_000_000; // 50ms
        spans.push(pre);

        // 10 spans spaced every 1h inside [window_start, window_end]:
        // 8 OK fast (50ms), 1 OK slow (800ms), 1 ERROR fast (100ms).
        for i in 0..10usize {
            let mut sp = span(
                &format!("{:032x}", i + 10),
                i,
                "checkout",
                BASE_MS + (i as i64 + 1) * 3_600_000,
                Map::new(),
            );
            sp.tenant_id = "tenant-a".into();
            sp.duration_ns = if i == 8 { 800_000_000 } else if i == 9 { 100_000_000 } else { 50_000_000 };
            if i == 9 {
                sp.status_code = "ERROR".into();
            }
            spans.push(sp);
        }
        // Tenant B span with errors must not leak into Tenant A.
        let mut other = span("ffffffffffffffffffffffffffffffff", 99, "checkout", BASE_MS + 3_600_000, Map::new());
        other.tenant_id = "tenant-b".into();
        other.status_code = "ERROR".into();
        spans.push(other);

        store.append_spans(spans).unwrap();

        let avail = store
            .evaluate_slo_for_tenant(
                Some("tenant-a"),
                "checkout",
                false,
                None,
                window_start_ns,
                window_end_ns,
                6 * 3600,
            )
            .unwrap();
        assert!(avail.has_otel_telemetry);
        assert_eq!(avail.total, 10);
        assert_eq!(avail.good, 9);
        assert!(avail.first_seen_unix <= window_start_ns / 1_000_000_000);
        assert!(avail.max_gap_secs <= 6 * 3600);

        let lat = store
            .evaluate_slo_for_tenant(
                Some("tenant-a"),
                "checkout",
                true,
                Some(200_000_000), // 200ms threshold -> only 800ms span fails
                window_start_ns,
                window_end_ns,
                6 * 3600,
            )
            .unwrap();
        assert_eq!(lat.total, 10);
        assert_eq!(lat.good, 9);
    }

    #[test]
    fn rc16_service_detail_dedups_exemplars_by_trace_id_and_overview_emits_distinct_sparklines() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();

        let t1_ms = BASE_MS;
        let t2_ms = BASE_MS + 60_000;
        let mut s1 = span("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1, "orders", t1_ms, Map::new());
        s1.duration_ns = 10_000_000; // 10ms OK
        let mut s2 = span("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 2, "orders", t1_ms + 100, Map::new());
        s2.duration_ns = 450_000_000; // 450ms ERROR — same trace_id, should win exemplar slot
        s2.status_code = "ERROR".into();
        let mut s3 = span("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 3, "orders", t2_ms, Map::new());
        s3.duration_ns = 20_000_000; // 20ms OK in bucket 2
        let mut s4 = span("cccccccccccccccccccccccccccccccc", 4, "orders", t2_ms + 50, Map::new());
        s4.duration_ns = 30_000_000; // 30ms OK in bucket 2

        store.append_spans(vec![s1, s2, s3, s4]).unwrap();

        let detail = store
            .service_detail(
                "orders",
                (BASE_MS - 1_000) * 1_000_000,
                (t2_ms + 60_000) * 1_000_000,
                60,
                20,
            )
            .unwrap();
        let trace_ids: Vec<&str> = detail.exemplars.iter().map(|e| e.trace_id.as_str()).collect();
        let unique: HashSet<&str> = trace_ids.iter().copied().collect();
        assert_eq!(trace_ids.len(), unique.len(), "exemplars must be deduplicated by trace_id");
        assert_eq!(detail.exemplars.len(), 3);
        let winner = detail
            .exemplars
            .iter()
            .find(|e| e.trace_id == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap();
        assert!(winner.error, "errored span should win exemplar dedup for trace");
        assert!((winner.duration_ms - 450.0).abs() < 0.01);

        let (rows, total) = store
            .services_overview(&OtelServicesQuery {
                start_ns: (BASE_MS - 1_000) * 1_000_000,
                end_ns: (t2_ms + 60_000) * 1_000_000,
                sparkline_step_secs: 60,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 1);
        let row = &rows[0];
        assert_eq!(row.sparkline.len(), 2);
        assert_eq!(row.error_sparkline.len(), 2);
        assert_eq!(row.p95_sparkline.len(), 2);
        // Bucket 1: 2 requests, 1 error (50% error_rate), high p95 (~428ms).
        // Bucket 2: 2 requests, 0 errors (0% error_rate), low p95 (~29.5ms).
        assert!((row.error_sparkline[0].value - 0.5).abs() < 1e-6);
        assert!((row.error_sparkline[1].value - 0.0).abs() < 1e-6);
        assert!(row.p95_sparkline[0].value > 400.0);
        assert!(row.p95_sparkline[1].value < 35.0);
    }

    #[test]
    fn rc16_tag_keys_filtered_and_k8s_pods_without_host_name_stay_distinct() {
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();

        let mut attrs = Map::new();
        attrs.insert("http.method".into(), json!("GET"));
        attrs.insert("bad key with space".into(), json!("x"));
        attrs.insert("a' OR '1'='1".into(), json!("y"));
        attrs.insert("semi;colon".into(), json!("z"));

        let mk_pod_metric = |pod: &str, cpu: f64| {
            let mut rattrs = Map::new();
            rattrs.insert("k8s.node.name".into(), json!("node-shared-1"));
            rattrs.insert("k8s.namespace.name".into(), json!("prod"));
            rattrs.insert("k8s.pod.name".into(), json!(pod));
            OtelMetricPoint {
                metric_name: "system.cpu.usage".into(),
                metric_type: "gauge".into(),
                service_name: "kubelet".into(),
                host_name: Some("node-shared-1".into()),
                timestamp_ms: BASE_MS,
                value_f64: cpu,
                count: 1,
                sum: cpu,
                unit: "1".into(),
                attributes: attrs.clone(),
                resource_attributes: rattrs,
                aggregation_temporality: 2,
                bucket_counts: Vec::new(),
                explicit_bounds: Vec::new(),
                tenant_id: "default".into(),
            }
        };

        store
            .append_metrics(vec![
                mk_pod_metric("checkout-pod-1", 0.25),
                mk_pod_metric("checkout-pod-2", 0.75),
            ])
            .unwrap();

        let keys = store
            .list_metric_tag_keys("system.cpu.usage", BASE_MS - 1_000, BASE_MS + 1_000, 100)
            .unwrap();
        assert!(keys.contains(&"http.method".to_string()));
        assert!(keys.contains(&"k8s.pod.name".to_string()));
        assert!(!keys.iter().any(|k| k.contains(' ') || k.contains('\'') || k.contains(';')));

        let (hosts, total) = store
            .infra_hosts(&OtelInfraHostsQuery {
                start_ms: BASE_MS - 1_000,
                end_ms: BASE_MS + 1_000,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 2, "two K8s pods without host.name must not collapse onto k8s.node.name");
        assert!(hosts.iter().all(|h| h.kind == "pod"));
        assert!(hosts.iter().any(|h| h.pod_name == "checkout-pod-1" && h.host == "prod/checkout-pod-1"));
        assert!(hosts.iter().any(|h| h.pod_name == "checkout-pod-2" && h.host == "prod/checkout-pod-2"));
    }

    #[test]
    fn cf2_corrupt_ospan_and_ometric_compressed_len_u32_max_rejected_before_alloc() {
        use super::tests::{mk_metric, mk_span};
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        let base_ms = 1_760_100_000_000i64;

        let span_meta = store
            .append_spans(vec![mk_span(
                "00112233445566778899aabbccddeeff",
                "1111111111111111",
                "",
                "checkout",
                "GET /ok",
                base_ms,
                10,
                "OK",
                json!({}),
                json!({}),
            )])
            .unwrap()
            .unwrap();
        let metric_meta = store
            .append_metrics(vec![mk_metric(
                "http.req",
                "gauge",
                "checkout",
                Some("host-1"),
                base_ms,
                1.0,
                0,
                json!({}),
                json!({}),
            )])
            .unwrap()
            .unwrap();

        // 1. Corrupt chunk meta with compressed_len = u32::MAX must fail BEFORE allocating 4 GiB.
        let span_path = tmp.path().join("otel/spans").join(&span_meta.file_name);
        let mut sreader = OpenSegmentPayloadReader::open(&span_path, &OTEL_SPAN_SEG_MAGIC).unwrap();
        let open_span = open_span_segment(span_path.clone(), span_meta.clone()).unwrap();
        let mut forged_span_chunk = OpenSpanChunkMeta {
            offset: open_span.chunks[0].offset,
            compressed_len: u32::MAX,
            uncompressed_len: 128,
            min_time_ns: open_span.chunks[0].min_time_ns,
            max_time_ns: open_span.chunks[0].max_time_ns,
            min_service: open_span.chunks[0].min_service.clone(),
            max_service: open_span.chunks[0].max_service.clone(),
            tenants: open_span.chunks[0].tenants.clone(),
            trace_filter: FuseFilter::build(Vec::new()),
        };
        let err = sreader.read_span_chunk(&forged_span_chunk).unwrap_err();
        assert!(
            err.to_string().contains("exceeds"),
            "expected pre-alloc cap/range rejection, got: {err}"
        );
        // Also test uncompressed_len > MAX_DECOMPRESSED_CHUNK_BYTES before alloc.
        forged_span_chunk.compressed_len = 16;
        forged_span_chunk.uncompressed_len = u32::MAX;
        let err_u = sreader.read_span_chunk(&forged_span_chunk).unwrap_err();
        assert!(err_u.to_string().contains("uncompressed_len"));
        // Also test EOF bounds check with small compressed_len past file_len.
        forged_span_chunk.uncompressed_len = 128;
        forged_span_chunk.offset = 1_000_000;
        let err_eof = sreader.read_span_chunk(&forged_span_chunk).unwrap_err();
        assert!(err_eof.to_string().contains("exceeds segment file length"));

        // 2. Corrupt metric chunk with compressed_len = u32::MAX rejected before alloc.
        let metric_path = tmp.path().join("otel/metrics").join(&metric_meta.file_name);
        let mut mreader =
            OpenSegmentPayloadReader::open(&metric_path, &OTEL_METRIC_SEG_MAGIC).unwrap();
        let open_metric = open_metric_segment(metric_path.clone(), metric_meta.clone()).unwrap();
        let mut forged_metric_chunk = open_metric.chunks[0].clone();
        forged_metric_chunk.compressed_len = u32::MAX;
        let merr = mreader.read_metric_chunk(&forged_metric_chunk).unwrap_err();
        assert!(merr.to_string().contains("exceeds"));

        // 3. Corrupt header_len > file_len rejected BEFORE allocating header buffer!
        let bad_hdr_path = tmp.path().join("corrupt_hdr.ospan");
        let mut bad_hdr = Vec::new();
        bad_hdr.extend_from_slice(&OTEL_SPAN_SEG_MAGIC);
        bad_hdr.extend_from_slice(&OTEL_SEG_FORMAT_VERSION.to_le_bytes());
        bad_hdr.extend_from_slice(&(10 * 1024 * 1024u32).to_le_bytes()); // 10 MiB claimed in 20-byte file
        bad_hdr.extend_from_slice(b"tiny");
        fs::write(&bad_hdr_path, &bad_hdr).unwrap();
        let hdr_err = read_header_bytes(&bad_hdr_path, &OTEL_SPAN_SEG_MAGIC).unwrap_err();
        assert!(hdr_err.to_string().contains("exceeds file length"));
        let open_err =
            OpenSegmentPayloadReader::open(&bad_hdr_path, &OTEL_SPAN_SEG_MAGIC).unwrap_err();
        assert!(open_err.to_string().contains("exceeds file length"));

        // 4. Forged bincode Vec length prefix inside a tiny decompressed buffer rejected by with_limit!
        let forged_bincode = u64::MAX.to_le_bytes();
        assert!(bincode_deserialize_bounded::<OtelSpanChunkColumns>(&forged_bincode).is_err());
    }

    #[test]
    fn cf2_streaming_metric_queries_parity_all_aggs_and_bounded_tags() {
        use super::tests::mk_metric;
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        let base_ms = 1_760_200_020_000i64; // aligned cleanly to 60s
        assert_eq!(base_ms % 60_000, 0);

        // Flush segment 1 + keep segment 2 in pending buffer to exercise streaming across both.
        let mut seg1_pts = Vec::new();
        for i in 0..10i64 {
            seg1_pts.push(mk_metric(
                "svc.latency",
                "gauge",
                "checkout",
                Some("h1"),
                base_ms + i * 1_000,
                (i + 1) as f64 * 10.0, // 10..=100
                0,
                json!({
                    "region": if i % 2 == 0 { "us-east" } else { "eu-west" },
                    format!("k_{:02}", 20 - i): format!("v_{:02}", 20 - i),
                }),
                json!({ "env": "prod" }),
            ));
        }
        store.append_metrics(seg1_pts).unwrap();

        // Cumulative counter with reset across 2 series (s1 resets: 100 -> 160 -> 20 -> 50 => delta = 60 + 20 + 30 = 110).
        // Plus filtered series where `service = payments` has 0 `status=500` points (NAN-4031 -> Some(0.0)).
        let mut counter_pts = Vec::new();
        for (idx, val) in [(0i64, 100.0), (10_000, 160.0), (20_000, 20.0), (30_000, 50.0)] {
            counter_pts.push(mk_metric(
                "http.requests.total",
                "sum",
                "checkout",
                Some("h1"),
                base_ms + idx,
                val,
                2, // cumulative
                json!({ "status": "500" }),
                json!({}),
            ));
        }
        for (idx, val) in [(0i64, 10.0), (10_000, 20.0), (20_000, 30.0)] {
            counter_pts.push(mk_metric(
                "http.requests.total",
                "sum",
                "payments",
                Some("h2"),
                base_ms + idx,
                val,
                2,
                json!({ "status": "200" }),
                json!({}),
            ));
        }
        store.buffer_metrics(counter_pts).unwrap();

        let mk_q = |metric: &str, agg: OtelMetricAgg, group_by: Option<&str>| OtelMetricSeriesQuery {
            metric_name: metric.into(),
            service_name: None,
            start_ms: base_ms,
            end_ms: base_ms + 59_000,
            step_secs: 60,
            agg,
            group_by: group_by.map(str::to_string),
            filters: Vec::new(),
        };

        // Avg, Min, Max, Count, P50, P95, P99 on 10,20,...,100
        let avg_s = store
            .query_metric_series(&mk_q("svc.latency", OtelMetricAgg::Avg, None))
            .unwrap();
        assert!((avg_s[0].points[0].value - 55.0).abs() < 1e-6);
        let min_s = store
            .query_metric_series(&mk_q("svc.latency", OtelMetricAgg::Min, None))
            .unwrap();
        assert!((min_s[0].points[0].value - 10.0).abs() < 1e-6);
        let max_s = store
            .query_metric_series(&mk_q("svc.latency", OtelMetricAgg::Max, None))
            .unwrap();
        assert!((max_s[0].points[0].value - 100.0).abs() < 1e-6);
        let cnt_s = store
            .query_metric_series(&mk_q("svc.latency", OtelMetricAgg::Count, None))
            .unwrap();
        assert!((cnt_s[0].points[0].value - 10.0).abs() < 1e-6);
        let p50_s = store
            .query_metric_series(&mk_q("svc.latency", OtelMetricAgg::P50, None))
            .unwrap();
        assert!((p50_s[0].points[0].value - 55.0).abs() < 1e-6);
        let p95_s = store
            .query_metric_series(&mk_q("svc.latency", OtelMetricAgg::P95, None))
            .unwrap();
        assert!((p95_s[0].points[0].value - 95.5).abs() < 1e-6);

        // Cumulative Sum with reset: checkout delta = 60 + 20 + 30 = 110; payments delta = 10 + 10 = 20.
        let sum_s = store
            .query_metric_series(&mk_q("http.requests.total", OtelMetricAgg::Sum, Some("service.name")))
            .unwrap();
        let sum_map: HashMap<String, f64> = sum_s
            .into_iter()
            .map(|s| (s.key, s.points[0].value))
            .collect();
        assert!((sum_map["checkout"] - 110.0).abs() < 1e-6);
        assert!((sum_map["payments"] - 20.0).abs() < 1e-6);

        // Bucketed Rate (step=60s): checkout = 110 / 60.0
        let rate_s = store
            .query_metric_series(&mk_q("http.requests.total", OtelMetricAgg::Rate, Some("service.name")))
            .unwrap();
        let rate_map: HashMap<String, f64> = rate_s
            .into_iter()
            .map(|s| (s.key, s.points[0].value))
            .collect();
        assert!((rate_map["checkout"] - 110.0 / 60.0).abs() < 1e-6);

        // Single-pass scalar Rate with filter status=500 (NAN-4031):
        // checkout = 110 / 30s, payments has 0 filtered points -> filled Some(0.0)!
        let mut filtered_q = mk_q("http.requests.total", OtelMetricAgg::Rate, Some("service.name"));
        filtered_q.filters.push(OtelTagFilter {
            key: "status".into(),
            value: "500".into(),
        });
        let scalar: HashMap<String, Option<f64>> = store
            .evaluate_metric_scalar(&filtered_q)
            .unwrap()
            .into_iter()
            .collect();
        assert!((scalar["checkout"].unwrap() - 110.0 / 30.0).abs() < 1e-6);
        assert_eq!(scalar["payments"], Some(0.0));

        // O13: absent metric returns None (never fabricated 0.0).
        let empty = store
            .evaluate_metric_scalar(&mk_q("no.such.metric", OtelMetricAgg::Avg, None))
            .unwrap();
        assert_eq!(empty, vec![(String::new(), None)]);

        // Bounded tag keys & values return exact lexicographically smallest `cap` items!
        let top3_keys = store
            .list_metric_tag_keys("svc.latency", base_ms, base_ms + 59_000, 3)
            .unwrap();
        assert_eq!(top3_keys, vec!["env", "k_11", "k_12"]);
        let top1_region = store
            .list_metric_tag_values("svc.latency", "region", base_ms, base_ms + 59_000, 1)
            .unwrap();
        assert_eq!(top1_region, vec!["eu-west"]);
    }

    #[test]
    fn cf2_bounded_otel_traces_services_rum_infra_and_reservoir_accuracy() {
        use super::tests::{mk_metric, mk_span};
        // 1. BoundedReservoir accuracy over 20,000 samples (bounded to 2,048 samples).
        let mut res = BoundedReservoir::new(DEFAULT_OTEL_RESERVOIR_CAP);
        for i in 0..20_000u32 {
            res.push(i as f64);
        }
        assert_eq!(res.samples.len(), DEFAULT_OTEL_RESERVOIR_CAP);
        let (p50, p95, p99) = res.quantiles_p50_p95_p99();
        assert!((p50 - 10_000.0).abs() < 600.0, "p50 drifted: {p50}");
        assert!((p95 - 19_000.0).abs() < 400.0, "p95 drifted: {p95}");
        assert!((p99 - 19_800.0).abs() < 250.0, "p99 drifted: {p99}");

        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path()).unwrap();
        let base_ms = 1_760_300_000_000i64;

        // 2. list_traces early service pushdown + cardinality cap + multi-service trace fidelity.
        let mut spans = Vec::new();
        for i in 0..120i64 {
            spans.push(mk_span(
                &format!("noise{i:027x}"),
                &format!("ns{i:014x}"),
                "",
                "noise-svc",
                "GET /noise",
                base_ms + i * 100,
                10,
                "OK",
                json!({}),
                json!({}),
            ));
        }
        // Multi-service target trace: root on `target-svc`, child error on `downstream-svc`.
        let multi_tid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        spans.push(mk_span(
            multi_tid,
            "1111111111111111",
            "",
            "target-svc",
            "POST /order",
            base_ms + 50_000,
            120,
            "OK",
            json!({}),
            json!({}),
        ));
        spans.push(mk_span(
            multi_tid,
            "2222222222222222",
            "1111111111111111",
            "downstream-svc",
            "SQL INSERT",
            base_ms + 50_010,
            80,
            "ERROR",
            json!({}),
            json!({}),
        ));
        // 40 RUM JS error spans for top-20 BinaryHeap verification.
        for i in 0..40i64 {
            spans.push(mk_span(
                &format!("rum{i:029x}"),
                &format!("rs{i:014x}"),
                "",
                "frontend-web",
                "pageview /checkout",
                base_ms + i * 1_000,
                25,
                "ERROR",
                json!({
                    "page.url": "/checkout",
                    "exception.type": "TypeError",
                    "exception.message": format!("err-{i:02}"),
                }),
                json!({}),
            ));
        }
        store.append_spans(spans).unwrap();

        let listed = store
            .list_traces_for_tenant_with_map_cap(
                None,
                &OtelTraceListQuery {
                    start_ns: base_ms * 1_000_000,
                    end_ns: (base_ms + 100_000) * 1_000_000,
                    service: Some("target-svc".into()),
                    errors_only: true,
                    min_duration_ns: None,
                    limit: Some(10),
                    before_ns: None,
                },
                24,
                12,
            )
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].trace_id, multi_tid);
        assert_eq!(listed[0].span_count, 2);
        assert_eq!(listed[0].error_count, 1);

        // 3. RUM top-20 BinaryHeap keeps exact 20 newest errors in DESC order.
        let rum = store
            .rum_summary(&OtelRumQuery {
                start_ms: base_ms,
                end_ms: base_ms + 100_000,
                step_secs: 60,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(rum.js_errors, 40);
        assert_eq!(rum.recent_errors.len(), 20);
        assert_eq!(rum.recent_errors[0].message, "err-39");
        assert_eq!(rum.recent_errors[19].message, "err-20");

        // 4. Infra hosts online network counter folding across >64 samples (exceeding ONLINE_COUNTER_WINDOW_CAP).
        let mut net_pts = Vec::new();
        for i in 0..80i64 {
            // 100 B/s steady rate on host-otel, with a reset at i = 40 (val drops from 4000 to 100, then +100/s).
            let val = if i < 40 {
                (i as f64) * 100.0
            } else {
                ((i - 39) as f64) * 100.0
            };
            net_pts.push(mk_metric(
                "system.network.io.total",
                "sum",
                "agent",
                Some("host-otel"),
                base_ms + i * 1_000,
                val,
                2,
                json!({}),
                json!({}),
            ));
            // Node exporter: eth0 (+50 B/s) + eth1 (+50 B/s) + ignored lo (+9999 B/s) = 100 B/s total!
            net_pts.push(mk_metric(
                "node_network_receive_bytes_total",
                "sum",
                "node-exporter",
                Some("host-node"),
                base_ms + i * 1_000,
                (i as f64) * 50.0,
                2,
                json!({ "device": "eth0" }),
                json!({}),
            ));
            net_pts.push(mk_metric(
                "node_network_transmit_bytes_total",
                "sum",
                "node-exporter",
                Some("host-node"),
                base_ms + i * 1_000,
                (i as f64) * 50.0,
                2,
                json!({ "device": "eth1" }),
                json!({}),
            ));
            net_pts.push(mk_metric(
                "node_network_receive_bytes_total",
                "sum",
                "node-exporter",
                Some("host-node"),
                base_ms + i * 1_000,
                (i as f64) * 9_999.0,
                2,
                json!({ "device": "lo" }),
                json!({}),
            ));
        }
        store.append_metrics(net_pts).unwrap();
        let (hosts, total) = store
            .infra_hosts(&OtelInfraHostsQuery {
                start_ms: base_ms,
                end_ms: base_ms + 100_000,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 2);
        let h_otel = hosts.iter().find(|h| h.host == "host-otel").unwrap();
        let h_node = hosts.iter().find(|h| h.host == "host-node").unwrap();
        // Total delta over 79s = 39*100 + 100 (reset) + 39*100 = 7900 => 100.0 B/s!
        assert!(
            (h_otel.net_bytes_per_sec.unwrap() - 100.0).abs() < 1e-3,
            "got {:?}",
            h_otel.net_bytes_per_sec
        );
        assert!(
            (h_node.net_bytes_per_sec.unwrap() - 100.0).abs() < 1e-3,
            "got {:?}",
            h_node.net_bytes_per_sec
        );
    }

    #[test]
    fn cf2_header_lru_eviction_multitenant_compaction_and_scan_byte_cap() {
        use super::tests::{mk_metric, mk_span};
        let tmp = tempfile::tempdir().unwrap();
        let store = OtelStore::open_under_data_dir(tmp.path())
            .unwrap()
            .with_header_cache_limits(2, 64 * 1024);
        let base_ms = 1_760_400_000_000i64;

        // 1. Write 2 small segments for EACH of 4 tenants (8 span segments + 8 metric segments total).
        for round in 0..2i64 {
            for t in ["t1", "t2", "t3", "t4"] {
                let mut sp = mk_span(
                    &format!("{t:0>16}{round:016x}"),
                    &format!("{t:0>8}{round:08x}"),
                    "",
                    "svc",
                    "GET /x",
                    base_ms + round * 1_000,
                    15,
                    "OK",
                    json!({}),
                    json!({}),
                );
                sp.tenant_id = t.to_string();
                store.append_spans(vec![sp]).unwrap();

                let mut pt = mk_metric(
                    "m.val",
                    "gauge",
                    "svc",
                    Some("h1"),
                    base_ms + round * 1_000,
                    (round + 1) as f64,
                    0,
                    json!({}),
                    json!({}),
                );
                pt.tenant_id = t.to_string();
                store.append_metrics(vec![pt]).unwrap();
            }
        }

        // Header LRU MUST remain strictly capped at <= 2 entries even with 8 segments on disk!
        assert!(
            store.span_header_cache_len() <= 2,
            "span header cache len={}",
            store.span_header_cache_len()
        );
        assert!(
            store.metric_header_cache_len() <= 2,
            "metric header cache len={}",
            store.metric_header_cache_len()
        );
        // Yet scanning ALL 8 segments transparently reloads evicted headers and returns all 8 rows.
        assert_eq!(store.scan_spans(None, None, 100).unwrap().len(), 8);
        assert_eq!(store.scan_metrics(None, None, 100).unwrap().len(), 8);
        assert!(store.span_header_cache_len() <= 2);
        assert!(store.metric_header_cache_len() <= 2);

        // 2. Single compaction tick compacts ALL 4 tenant groups (up to K=8), NOT just 1!
        let srep = store.compact_spans(2).unwrap();
        assert_eq!(srep.span_segments_in, 8);
        assert_eq!(srep.span_segments_out, 4);
        assert_eq!(store.stats().span_segments, 4);

        let mrep = store.compact_metrics(2).unwrap();
        assert_eq!(mrep.metric_segments_in, 8);
        assert_eq!(mrep.metric_segments_out, 4);
        assert_eq!(store.stats().metric_segments, 4);

        // 3. Cumulative heap byte cap on scan_spans_for_tenant & get_trace_for_tenant!
        let wide_val = "X".repeat(8 * 1024);
        let shared_tid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut wide_spans = Vec::new();
        for i in 0..16i64 {
            let mut sp = mk_span(
                shared_tid,
                &format!("wide{i:012x}"),
                "",
                "wide-svc",
                "POST /wide",
                base_ms + 100_000 + i * 1_000,
                10,
                "OK",
                json!({ "blob": wide_val }),
                json!({}),
            );
            sp.tenant_id = "wide-t".into();
            wide_spans.push(sp);
        }
        store.append_spans(wide_spans).unwrap();

        // 24 KiB byte cap with 8+ KiB spans -> returns at most 2 newest spans (far fewer than 16).
        let capped_scan = store
            .scan_spans_for_tenant_with_byte_cap(Some("wide-t"), None, None, 100, 24 * 1024)
            .unwrap();
        assert!(
            !capped_scan.is_empty() && capped_scan.len() <= 3,
            "expected byte-capped span scan, got {} spans",
            capped_scan.len()
        );
        assert_eq!(
            capped_scan[0].start_time_ns,
            (base_ms + 115_000) * 1_000_000,
            "byte-capped scan must retain the newest spans"
        );

        let (capped_trace, truncated) = store
            .get_trace_for_tenant_with_byte_cap(Some("wide-t"), shared_tid, 100, 24 * 1024)
            .unwrap();
        assert!(truncated, "byte cap must flag trace waterfall as truncated");
        assert!(capped_trace.len() <= 3);
    }
}

#[cfg(test)]
mod astra_otel_durability_tests {
    use super::tests::{mk_metric, mk_span};
    use super::*;
    use crate::storage::live_store::{gdpr_subject_hash, GdprErasureMode};
    use crate::storage::object_store::{InMemoryObjectStore, ObjectMeta};
    use crate::storage::Result as StorageResult;
    use serde_json::json;

    const BASE_MS: i64 = 1_765_000_000_000;

    fn crash_store(mut store: OtelStore) {
        drop(store._wal_lock.take());
        std::mem::forget(store);
    }

    fn mk_tenant_span(tenant: &str, tid: &str, sid: &str, name: &str, ts_ms: i64) -> OtelSpanRecord {
        let mut sp = mk_span(
            tid,
            sid,
            "",
            "astra-svc",
            name,
            ts_ms,
            10,
            "OK",
            json!({}),
            json!({}),
        );
        sp.tenant_id = tenant.to_string();
        sp
    }

    fn mk_tenant_metric(tenant: &str, name: &str, ts_ms: i64, val: f64) -> OtelMetricPoint {
        let mut pt = mk_metric(
            name,
            "gauge",
            "astra-svc",
            Some("astra-host"),
            ts_ms,
            val,
            0,
            json!({}),
            json!({}),
        );
        pt.tenant_id = tenant.to_string();
        pt
    }

    #[test]
    fn astra_p0_02_flush_error_never_evicts_acknowledged_rows_through_overflow_and_sibling_rotation()
    {
        // Symmetric verification for BOTH signals:
        // (1) Span acked below threshold -> break spans -> overflow spans -> recover -> flush sibling metrics -> crash -> restart -> span survives ONCE.
        // (2) Metric acked below threshold -> break metrics -> overflow metrics -> recover -> flush sibling spans -> crash -> restart -> metric survives ONCE.
        for break_spans_first in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = OtelStoreConfig {
                flush_spans_threshold: 4,
                flush_metrics_threshold: 2,
                max_buffered_spans: 5,
                max_buffered_metrics: 5,
                flush_interval_secs: 3600,
                ..OtelStoreConfig::default()
            };
            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();

            let first_tid = "0000000000000000000000000000f001";
            if break_spans_first {
                assert_eq!(
                    store
                        .buffer_spans(vec![mk_tenant_span(
                            "t1",
                            first_tid,
                            "000000000000f001",
                            "first-acked-span",
                            BASE_MS,
                        )])
                        .unwrap(),
                    1
                );
                let wal_before_break = store.wal_size_bytes();
                assert!(wal_before_break > 0);

                // Break spans_dir.
                fs::remove_dir_all(tmp.path().join("otel/spans")).unwrap();
                fs::write(tmp.path().join("otel/spans"), b"broken").unwrap();

                // Push 4 more spans -> reaches cap 5 and fails flush.
                let batch_fill: Vec<_> = (1..5u64)
                    .map(|i| {
                        mk_tenant_span(
                            "t1",
                            &format!("{i:032x}"),
                            &format!("{i:016x}"),
                            "fill",
                            BASE_MS + i as i64 * 10,
                        )
                    })
                    .collect();
                assert!(store.buffer_spans(batch_fill).is_err());
                let wal_at_cap = store.wal_size_bytes();

                // Push 10 overflow requests: MUST reject with backpressure, NEVER grow WAL or RAM,
                // and NEVER drop `first_tid`.
                for round in 0..10u64 {
                    let overflow: Vec<_> = (0..4u64)
                        .map(|j| {
                            let id = 100 + round * 10 + j;
                            mk_tenant_span(
                                "t1",
                                &format!("{id:032x}"),
                                &format!("{id:016x}"),
                                "overflow",
                                BASE_MS + id as i64 * 10,
                            )
                        })
                        .collect();
                    let err = store.buffer_spans(overflow).unwrap_err();
                    assert!(
                        err.to_string().contains("backpressure"),
                        "expected explicit backpressure error, got: {err}"
                    );
                    assert_eq!(store.buffered_counts().0, 5);
                    assert_eq!(
                        store.wal_size_bytes(),
                        wal_at_cap,
                        "rejected overflow writes MUST NOT append to WAL"
                    );
                }

                // Recover spans_dir, then flush SIBLING signal (metrics) to trigger shared WAL rotation!
                fs::remove_file(tmp.path().join("otel/spans")).unwrap();
                fs::create_dir_all(tmp.path().join("otel/spans")).unwrap();
                assert_eq!(
                    store
                        .buffer_metrics(vec![
                            mk_tenant_metric("t1", "sibling.m1", BASE_MS, 1.0),
                            mk_tenant_metric("t1", "sibling.m2", BASE_MS + 10, 2.0),
                        ])
                        .unwrap(),
                    2
                );
                assert_eq!(store.buffered_counts().1, 0, "sibling metrics flushed");
                assert!(
                    store.wal_size_bytes() > 0,
                    "rotated WAL must retain still-unflushed acknowledged spans"
                );

                crash_store(store);
                let reopened =
                    OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
                let (spans, _) = reopened.get_trace_for_tenant(Some("t1"), first_tid, 100).unwrap();
                assert_eq!(
                    spans.len(),
                    1,
                    "first acknowledged span must survive exactly once after overflow + sibling rotation + crash"
                );
                assert_eq!(spans[0].span_name, "first-acked-span");
                assert_eq!(
                    reopened.scan_metrics_for_tenant(Some("t1"), None, None, 100).unwrap().len(),
                    2
                );
            } else {
                // Mirror test for metrics!
                assert_eq!(
                    store
                        .buffer_metrics(vec![mk_tenant_metric(
                            "t1",
                            "first.acked.metric",
                            BASE_MS,
                            99.5,
                        )])
                        .unwrap(),
                    1
                );
                fs::remove_dir_all(tmp.path().join("otel/metrics")).unwrap();
                fs::write(tmp.path().join("otel/metrics"), b"broken").unwrap();

                let fill: Vec<_> = (1..5u64)
                    .map(|i| mk_tenant_metric("t1", "fill.m", BASE_MS + i as i64 * 10, i as f64))
                    .collect();
                assert!(store.buffer_metrics(fill).is_err());
                let wal_at_cap = store.wal_size_bytes();

                for round in 0..5u64 {
                    let overflow: Vec<_> = (0..4u64)
                        .map(|j| {
                            mk_tenant_metric(
                                "t1",
                                "overflow.m",
                                BASE_MS + (100 + round * 10 + j) as i64,
                                j as f64,
                            )
                        })
                        .collect();
                    assert!(store.buffer_metrics(overflow).is_err());
                    assert_eq!(store.buffered_counts().1, 5);
                    assert_eq!(store.wal_size_bytes(), wal_at_cap);
                }

                // Recover metrics_dir, flush sibling spans (threshold=4) to rotate shared WAL.
                fs::remove_file(tmp.path().join("otel/metrics")).unwrap();
                fs::create_dir_all(tmp.path().join("otel/metrics")).unwrap();
                let sibling_spans: Vec<_> = (0..4u64)
                    .map(|i| {
                        mk_tenant_span(
                            "t1",
                            &format!("{:032x}", 500 + i),
                            &format!("{:016x}", 500 + i),
                            "sibling-span",
                            BASE_MS + i as i64 * 10,
                        )
                    })
                    .collect();
                assert_eq!(store.buffer_spans(sibling_spans).unwrap(), 4);
                assert_eq!(store.buffered_counts().0, 0);

                crash_store(store);
                let reopened =
                    OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
                let all_metrics = reopened
                    .scan_metrics_for_tenant(Some("t1"), None, None, 100)
                    .unwrap();
                let first_hits = all_metrics
                    .iter()
                    .filter(|m| m.metric_name == "first.acked.metric")
                    .count();
                assert_eq!(
                    first_hits, 1,
                    "first acknowledged metric must survive exactly once after overflow + sibling rotation + crash"
                );
            }
        }
    }

    #[test]
    fn astra_p0_11_corrupt_interior_and_first_wal_frames_quarantine_and_salvage_valid_suffix() {
        let cfg = OtelStoreConfig {
            flush_spans_threshold: 100,
            flush_metrics_threshold: 100,
            flush_interval_secs: 3600,
            ..OtelStoreConfig::default()
        };

        let tid_a = "aaaa0000000000000000000000000001";
        let tid_c = "cccc0000000000000000000000000003";
        let frame_span_a = encode_otel_wal_frame(&OtelWalRecord::Spans {
            seq: 1,
            wal_gen: 0,
            wal_writer_epoch: 0,
            spans: vec![mk_tenant_span("t1", tid_a, "0000000000000001", "span-a", BASE_MS)],
        })
        .unwrap();
        let frame_span_b = encode_otel_wal_frame(&OtelWalRecord::Spans {
            seq: 2,
            wal_gen: 0,
            wal_writer_epoch: 0,
            spans: vec![mk_tenant_span(
                "t1",
                "bbbb0000000000000000000000000002",
                "0000000000000002",
                "span-b-corrupt",
                BASE_MS + 10,
            )],
        })
        .unwrap();
        let frame_metric_c = encode_otel_wal_frame(&OtelWalRecord::Metrics {
            seq: 1,
            wal_gen: 0,
            wal_writer_epoch: 0,
            points: vec![mk_tenant_metric("t1", "suffix.metric.c", BASE_MS + 20, 77.0)],
        })
        .unwrap();
        let frame_span_c = encode_otel_wal_frame(&OtelWalRecord::Spans {
            seq: 3,
            wal_gen: 0,
            wal_writer_epoch: 0,
            spans: vec![mk_tenant_span("t1", tid_c, "0000000000000003", "suffix-span-c", BASE_MS + 30)],
        })
        .unwrap();

        // Case 1: Corrupt FIRST frame (bad magic) followed by valid span + valid metric suffix.
        {
            let tmp = tempfile::tempdir().unwrap();
            let wal_dir = tmp.path().join("otel").join(OTEL_WAL_DIR_NAME);
            fs::create_dir_all(&wal_dir).unwrap();
            let mut raw = frame_span_b.clone();
            raw[0..4].copy_from_slice(b"BAD!");
            raw.extend_from_slice(&frame_span_c);
            raw.extend_from_slice(&frame_metric_c);
            fs::write(wal_dir.join(OTEL_WAL_FILE_NAME), &raw).unwrap();

            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            assert!(!store.is_recovery_healthy(), "corrupt first frame MUST fail recovery health");
            let health = store.wal_recovery_health();
            assert_eq!(health.corrupt_frames_detected, 1);
            let qpath = health.quarantined_wal_path.expect("original WAL must be quarantined");
            assert_eq!(fs::read(&qpath).unwrap(), raw, "quarantined WAL must preserve exact original bytes");
            assert_eq!(store.get_trace_for_tenant(Some("t1"), tid_c, 10).unwrap().0.len(), 1);
            assert_eq!(store.scan_metrics_for_tenant(Some("t1"), None, None, 10).unwrap().len(), 1);
            drop(store);

            // Second open: salvaged data survives without duplication and unresolved quarantine stays unhealthy.
            let reopened = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            assert!(!reopened.is_recovery_healthy());
            assert_eq!(reopened.get_trace_for_tenant(Some("t1"), tid_c, 10).unwrap().0.len(), 1);
            assert_eq!(reopened.scan_metrics_for_tenant(Some("t1"), None, None, 10).unwrap().len(), 1);
        }

        // Case 2: Valid span A, corrupt MIDDLE frame B (CRC mismatch), valid metric C.
        {
            let tmp = tempfile::tempdir().unwrap();
            let wal_dir = tmp.path().join("otel").join(OTEL_WAL_DIR_NAME);
            fs::create_dir_all(&wal_dir).unwrap();
            let mut bad_b = frame_span_b.clone();
            let last = bad_b.len() - 1;
            bad_b[last] ^= 0xFF; // flip payload bit -> CRC32C mismatch!
            let mut raw = Vec::new();
            raw.extend_from_slice(&frame_span_a);
            raw.extend_from_slice(&bad_b);
            raw.extend_from_slice(&frame_metric_c);
            fs::write(wal_dir.join(OTEL_WAL_FILE_NAME), &raw).unwrap();

            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            assert!(!store.is_recovery_healthy());
            let health = store.wal_recovery_health();
            assert_eq!(health.corrupt_frames_detected, 1);
            assert_eq!(
                fs::read(health.quarantined_wal_path.unwrap()).unwrap(),
                raw
            );
            assert_eq!(store.get_trace_for_tenant(Some("t1"), tid_a, 10).unwrap().0.len(), 1);
            let metrics = store.scan_metrics_for_tenant(Some("t1"), None, None, 10).unwrap();
            assert_eq!(metrics.len(), 1);
            assert_eq!(metrics[0].metric_name, "suffix.metric.c");
        }

        // Case 3: Valid metric A, corrupt MIDDLE frame B (valid CRC32C over invalid JSON!), valid span C.
        {
            let tmp = tempfile::tempdir().unwrap();
            let wal_dir = tmp.path().join("otel").join(OTEL_WAL_DIR_NAME);
            fs::create_dir_all(&wal_dir).unwrap();
            let bad_json = b"{not-valid-otel-wal-json";
            let mut bad_json_frame = Vec::new();
            bad_json_frame.extend_from_slice(&OTEL_WAL_MAGIC);
            bad_json_frame.extend_from_slice(&(bad_json.len() as u32).to_le_bytes());
            bad_json_frame.extend_from_slice(&crc32c(bad_json).to_le_bytes());
            bad_json_frame.extend_from_slice(bad_json);

            let mut raw = Vec::new();
            raw.extend_from_slice(&frame_metric_c);
            raw.extend_from_slice(&bad_json_frame);
            raw.extend_from_slice(&frame_span_c);
            fs::write(wal_dir.join(OTEL_WAL_FILE_NAME), &raw).unwrap();

            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            assert!(!store.is_recovery_healthy());
            assert_eq!(store.wal_recovery_health().corrupt_frames_detected, 1);
            assert!(store.wal_recovery_health().quarantined_wal_path.is_some());
            assert_eq!(store.scan_metrics_for_tenant(Some("t1"), None, None, 10).unwrap().len(), 1);
            assert_eq!(store.get_trace_for_tenant(Some("t1"), tid_c, 10).unwrap().0.len(), 1);
        }

        // Case 4: Corrupt interior truncated length claiming 50,000 bytes followed by valid suffix C.
        {
            let tmp = tempfile::tempdir().unwrap();
            let wal_dir = tmp.path().join("otel").join(OTEL_WAL_DIR_NAME);
            fs::create_dir_all(&wal_dir).unwrap();
            let mut raw = Vec::new();
            raw.extend_from_slice(&frame_span_a);
            raw.extend_from_slice(&OTEL_WAL_MAGIC);
            raw.extend_from_slice(&50_000u32.to_le_bytes());
            raw.extend_from_slice(&0x1234_5678u32.to_le_bytes());
            raw.extend_from_slice(b"partial-middle");
            raw.extend_from_slice(&frame_metric_c);
            fs::write(wal_dir.join(OTEL_WAL_FILE_NAME), &raw).unwrap();

            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            assert!(!store.is_recovery_healthy());
            assert_eq!(store.wal_recovery_health().corrupt_frames_detected, 1);
            assert_eq!(store.get_trace_for_tenant(Some("t1"), tid_a, 10).unwrap().0.len(), 1);
            assert_eq!(store.scan_metrics_for_tenant(Some("t1"), None, None, 10).unwrap().len(), 1);
        }

        // Case 5: Complete corrupt final frame (full length present, bad CRC) -> quarantined, NOT torn tail.
        {
            let tmp = tempfile::tempdir().unwrap();
            let wal_dir = tmp.path().join("otel").join(OTEL_WAL_DIR_NAME);
            fs::create_dir_all(&wal_dir).unwrap();
            let mut bad_last = frame_span_b.clone();
            bad_last[15] ^= 0x55;
            let mut raw = Vec::new();
            raw.extend_from_slice(&frame_span_a);
            raw.extend_from_slice(&bad_last);
            fs::write(wal_dir.join(OTEL_WAL_FILE_NAME), &raw).unwrap();

            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            assert!(!store.is_recovery_healthy());
            assert_eq!(store.wal_recovery_health().corrupt_frames_detected, 1);
            assert!(!store.wal_recovery_health().had_torn_tail);
            assert_eq!(store.get_trace_for_tenant(Some("t1"), tid_a, 10).unwrap().0.len(), 1);
        }

        // Case 6: Genuine short trailing partial write at EOF -> healthy recovery, zero quarantine files.
        {
            let tmp = tempfile::tempdir().unwrap();
            let wal_dir = tmp.path().join("otel").join(OTEL_WAL_DIR_NAME);
            fs::create_dir_all(&wal_dir).unwrap();
            let mut raw = Vec::new();
            raw.extend_from_slice(&frame_span_a);
            raw.extend_from_slice(&OTEL_WAL_MAGIC);
            raw.extend_from_slice(&999u32.to_le_bytes());
            raw.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
            raw.extend_from_slice(b"short");
            fs::write(wal_dir.join(OTEL_WAL_FILE_NAME), &raw).unwrap();

            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
            assert!(store.is_recovery_healthy(), "genuine torn tail must recover cleanly");
            assert!(store.wal_recovery_health().had_torn_tail);
            assert_eq!(store.wal_recovery_health().corrupt_frames_detected, 0);
            assert!(store.quarantined_wal_files().is_empty());
            assert_eq!(store.wal_size_bytes(), 0);
            assert_eq!(store.get_trace_for_tenant(Some("t1"), tid_a, 10).unwrap().0.len(), 1);
        }
    }

    #[test]
    fn astra_p0_09b_native_otel_physical_gdpr_erasure_ram_wal_segments_remote_and_fail_closed() {
        /// ObjectStore wrapper allowing tests to fail `delete()` on demand (fail-closed check).
        struct FlakyDeleteObjectStore {
            inner: InMemoryObjectStore,
            fail_deletes: AtomicBool,
        }
        impl FlakyDeleteObjectStore {
            fn new() -> Self {
                Self {
                    inner: InMemoryObjectStore::new(),
                    fail_deletes: AtomicBool::new(false),
                }
            }
        }
        impl ObjectStore for FlakyDeleteObjectStore {
            fn head(&self, key: &str) -> StorageResult<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> StorageResult<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> StorageResult<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> StorageResult<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> StorageResult<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> StorageResult<()> {
                if self.fail_deletes.load(AtomicOrdering::Acquire) {
                    return Err(crate::storage::StorageError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected ObjectStore delete failure",
                    )));
                }
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> StorageResult<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let pii = "astra-gdpr-subject-9981@example.com";
        let pii_hash = gdpr_subject_hash(pii);

        let assert_no_persisted_bytes_for_tenant_a = |otel_dir: &Path| {
            // 1. WAL bytes on disk must NOT contain the PII marker.
            let wal_bytes = fs::read(otel_dir.join(OTEL_WAL_DIR_NAME).join(OTEL_WAL_FILE_NAME))
                .unwrap_or_default();
            assert!(
                !String::from_utf8_lossy(&wal_bytes).contains(pii),
                "erased PII marker leaked in otel.wal!"
            );
            // 2. Manifests on disk must NOT contain the PII marker.
            for mpath in [
                otel_dir.join("spans/manifest.json"),
                otel_dir.join("metrics/manifest.json"),
            ] {
                if mpath.is_file() {
                    let s = fs::read_to_string(&mpath).unwrap();
                    assert!(
                        !s.contains(pii),
                        "erased PII marker leaked in {}",
                        mpath.display()
                    );
                }
            }
            // 3. Every local .ospan file on disk belonging to tenant-a must have ZERO PII bytes after decompression!
            let sman: SpanManifest =
                read_manifest_or_default(&otel_dir.join("spans/manifest.json")).unwrap();
            let active_span_files: HashSet<String> =
                sman.segments.iter().map(|s| s.file_name.clone()).collect();
            for entry in fs::read_dir(otel_dir.join("spans")).unwrap() {
                let p = entry.unwrap().path();
                if p.extension().and_then(|s| s.to_str()) == Some("ospan") {
                    let fname = p.file_name().unwrap().to_string_lossy().to_string();
                    assert!(
                        active_span_files.contains(&fname),
                        "stale predecessor .ospan file {fname} left behind on disk!"
                    );
                }
            }
            for seg in &sman.segments {
                if seg.tenants.iter().any(|t| t == "tenant-a") || seg.tenants.is_empty() {
                    let rows =
                        read_span_segment_rows_for_compaction(&otel_dir.join("spans").join(&seg.file_name), seg)
                            .unwrap();
                    for sp in rows {
                        if sp.tenant_id == "tenant-a" {
                            let serialized = serde_json::to_string(&sp).unwrap();
                            assert!(
                                !serialized.contains(pii),
                                "erased PII marker survived in span segment {}: {serialized}",
                                seg.file_name
                            );
                        }
                    }
                }
            }
            // 4. Every local .ometric file on disk belonging to tenant-a must have ZERO PII bytes!
            let mman: MetricManifest =
                read_manifest_or_default(&otel_dir.join("metrics/manifest.json")).unwrap();
            let active_metric_files: HashSet<String> =
                mman.segments.iter().map(|s| s.file_name.clone()).collect();
            for entry in fs::read_dir(otel_dir.join("metrics")).unwrap() {
                let p = entry.unwrap().path();
                if p.extension().and_then(|s| s.to_str()) == Some("ometric") {
                    let fname = p.file_name().unwrap().to_string_lossy().to_string();
                    assert!(
                        active_metric_files.contains(&fname),
                        "stale predecessor .ometric file {fname} left behind on disk!"
                    );
                }
            }
            for seg in &mman.segments {
                if seg.tenants.iter().any(|t| t == "tenant-a") || seg.tenants.is_empty() {
                    let rows = read_metric_segment_rows_for_compaction(
                        &otel_dir.join("metrics").join(&seg.file_name),
                        seg,
                    )
                    .unwrap();
                    for pt in rows {
                        if pt.tenant_id == "tenant-a" {
                            let serialized = serde_json::to_string(&pt).unwrap();
                            assert!(
                                !serialized.contains(pii),
                                "erased PII marker survived in metric segment {}: {serialized}",
                                seg.file_name
                            );
                        }
                    }
                }
            }
        };

        // Test BOTH DropMatchingRows (with fail-closed remote delete error + retry!) AND RedactFields (with hash-only rule).
        for mode in [GdprErasureMode::DropMatchingRows, GdprErasureMode::RedactFields] {
            let tmp = tempfile::tempdir().unwrap();
            let obj_store = Arc::new(FlakyDeleteObjectStore::new());
            let cfg = OtelStoreConfig {
                flush_spans_threshold: 100,
                flush_metrics_threshold: 100,
                flush_interval_secs: 3600,
                ..OtelStoreConfig::default()
            };
            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone())
                .unwrap()
                .with_object_store(
                    Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
                    "otel",
                    "ingest-gdpr-1",
                );

            // 1. Flushed span + metric segments containing PII + clean rows for tenant-a, AND same PII for tenant-b.
            let mut sp_flushed_pii = mk_tenant_span(
                "tenant-a",
                "11110000000000000000000000000001",
                "0000000000000001",
                &format!("GET /users/{pii}"),
                BASE_MS,
            );
            sp_flushed_pii
                .attributes
                .insert("enduser.id".into(), json!(pii));
            sp_flushed_pii
                .resource_attributes
                .insert("owner.email".into(), json!(pii));
            sp_flushed_pii
                .events
                .push(json!({"name": "audit", "note": format!("actor={pii}")}));
            let sp_flushed_keep = mk_tenant_span(
                "tenant-a",
                "11110000000000000000000000000002",
                "0000000000000002",
                "GET /health",
                BASE_MS + 10,
            );
            let mut sp_other_tenant = mk_tenant_span(
                "tenant-b",
                "22220000000000000000000000000001",
                "0000000000000003",
                "GET /other",
                BASE_MS + 20,
            );
            sp_other_tenant
                .attributes
                .insert("enduser.id".into(), json!(pii));

            let mut m_flushed_pii =
                mk_tenant_metric("tenant-a", "user.logins", BASE_MS, 1.0);
            m_flushed_pii
                .attributes
                .insert("user.email".into(), json!(pii));
            let m_flushed_keep =
                mk_tenant_metric("tenant-a", "system.uptime", BASE_MS + 10, 42.0);
            let mut m_other_tenant =
                mk_tenant_metric("tenant-b", "user.logins", BASE_MS + 20, 5.0);
            m_other_tenant
                .attributes
                .insert("user.email".into(), json!(pii));

            store
                .buffer_spans(vec![sp_flushed_pii, sp_flushed_keep, sp_other_tenant])
                .unwrap();
            store
                .buffer_metrics(vec![m_flushed_pii, m_flushed_keep, m_other_tenant])
                .unwrap();
            store.flush_and_maintain().unwrap();

            // Record remote predecessor keys before erasure.
            let pre_remote_spans: Vec<String> = obj_store
                .list_prefix("otel/spans/ingest-gdpr-1/")
                .unwrap()
                .into_iter()
                .map(|o| o.key)
                .collect();
            let pre_remote_metrics: Vec<String> = obj_store
                .list_prefix("otel/metrics/ingest-gdpr-1/")
                .unwrap()
                .into_iter()
                .map(|o| o.key)
                .collect();
            assert!(!pre_remote_spans.is_empty());
            assert!(!pre_remote_metrics.is_empty());

            // 2. Unflushed pending RAM + otel.wal span & metric containing PII + clean row!
            let mut sp_pending_pii = mk_tenant_span(
                "tenant-a",
                "33330000000000000000000000000001",
                "0000000000000004",
                "POST /profile",
                BASE_MS + 100,
            );
            sp_pending_pii
                .attributes
                .insert("enduser.id".into(), json!(pii));
            let sp_pending_keep = mk_tenant_span(
                "tenant-a",
                "33330000000000000000000000000002",
                "0000000000000005",
                "GET /ping",
                BASE_MS + 110,
            );
            let mut m_pending_pii =
                mk_tenant_metric("tenant-a", "session.active", BASE_MS + 100, 1.0);
            m_pending_pii
                .resource_attributes
                .insert("owner".into(), json!(pii));
            store
                .buffer_spans(vec![sp_pending_pii, sp_pending_keep])
                .unwrap();
            store.buffer_metrics(vec![m_pending_pii]).unwrap();
            assert!(store.wal_size_bytes() > 0);

            let rule = GdprErasureRule {
                rule_id: "rule-otel-1".into(),
                tenant_id: "tenant-a".into(),
                subject_values: if mode == GdprErasureMode::DropMatchingRows {
                    vec![pii.to_string()]
                } else {
                    Vec::new() // Exercise hash-only erasure rule too!
                },
                subject_hashes: vec![pii_hash.clone()],
                subject_lengths: vec![pii.len()],
                created_at_ms: BASE_MS + 10_000,
                mode,
                subject_hash_alg: None,
            };

            // 3. Inject remote delete failure on Pass 1 -> MUST fail closed (`verified_clean == false`).
            obj_store.fail_deletes.store(true, AtomicOrdering::Release);
            let fail_rep = store
                .gdpr_erase_tenant("tenant-a", std::slice::from_ref(&rule))
                .unwrap();
            assert!(
                !fail_rep.verified_clean,
                "GDPR erasure MUST fail closed when predecessor remote object deletion fails"
            );
            assert!(!fail_rep.errors.is_empty());

            // 4. Heal ObjectStore delete and retry -> MUST drain persisted predecessor obligations
            //    and return `verified_clean == true`!
            obj_store.fail_deletes.store(false, AtomicOrdering::Release);
            let ok_rep = store
                .gdpr_erase_tenant("tenant-a", std::slice::from_ref(&rule))
                .unwrap();
            assert!(
                ok_rep.verified_clean,
                "expected clean GDPR erasure on retry, errors={:?}",
                ok_rep.errors
            );
            assert!(ok_rep.errors.is_empty());
            assert!(ok_rep.remote_objects_deleted >= 2);

            // Restart store to prove zero resurrection from WAL or segments!
            drop(store);
            let reopened =
                OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
            assert_no_persisted_bytes_for_tenant_a(&tmp.path().join("otel"));

            let ta_spans = reopened
                .scan_spans_for_tenant(Some("tenant-a"), None, None, 100)
                .unwrap();
            let ta_metrics = reopened
                .scan_metrics_for_tenant(Some("tenant-a"), None, None, 100)
                .unwrap();
            match mode {
                GdprErasureMode::DropMatchingRows => {
                    assert_eq!(ta_spans.len(), 2, "only the 2 clean tenant-a spans survive");
                    assert_eq!(ta_metrics.len(), 1, "only the 1 clean tenant-a metric survives");
                }
                GdprErasureMode::RedactFields => {
                    assert_eq!(ta_spans.len(), 4, "all 4 tenant-a spans survive with PII redacted");
                    assert_eq!(ta_metrics.len(), 3, "all 3 tenant-a metrics survive with PII redacted");
                    assert!(ta_spans
                        .iter()
                        .all(|s| !serde_json::to_string(s).unwrap().contains(pii)));
                    assert!(ta_metrics
                        .iter()
                        .all(|m| !serde_json::to_string(m).unwrap().contains(pii)));
                }
            }

            // Tenant B with the SAME PII marker MUST be 100% untouched!
            let tb_spans = reopened
                .scan_spans_for_tenant(Some("tenant-b"), None, None, 100)
                .unwrap();
            assert_eq!(tb_spans.len(), 1);
            assert_eq!(tb_spans[0].span_attr_str("enduser.id").as_deref(), Some(pii));
            let tb_metrics = reopened
                .scan_metrics_for_tenant(Some("tenant-b"), None, None, 100)
                .unwrap();
            assert_eq!(tb_metrics.len(), 1);
            assert_eq!(tb_metrics[0].attr_str("user.email").as_deref(), Some(pii));

            // Predecessor tenant-a remote objects MUST be deleted from ObjectStore!
            let remaining_remote_keys: HashSet<String> = obj_store
                .list_prefix("otel/")
                .unwrap()
                .into_iter()
                .map(|o| o.key)
                .collect();
            for old_key in pre_remote_spans.iter().chain(pre_remote_metrics.iter()) {
                // Only tenant-a's predecessor segments were replaced; tenant-b's stayed intact.
                if !remaining_remote_keys.contains(old_key) {
                    assert!(obj_store.head(old_key).is_err());
                }
            }
            // Verify every surviving remote manifest + remote segment for tenant-a has zero PII!
            let remote_check =
                gdpr_erase_remote_otel_objects(obj_store.as_ref(), "otel", "tenant-a", &[rule], None)
                    .unwrap();
            assert!(remote_check.verified_clean);
            assert_eq!(remote_check.span_rows_dropped, 0);
            assert_eq!(remote_check.span_rows_redacted, 0);
            assert_eq!(remote_check.metric_rows_dropped, 0);
            assert_eq!(remote_check.metric_rows_redacted, 0);
        }
    }

    #[test]
    fn astra_p1_18_wal_sync_failure_and_rotation_handover_safety() {
        // Case A: Group sync failure must NEVER strand earlier acknowledged rows in `flushing_*`.
        {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = OtelStoreConfig {
                flush_spans_threshold: 2,
                flush_metrics_threshold: 2,
                max_buffered_spans: 10,
                max_buffered_metrics: 10,
                flush_interval_secs: 3600,
                ..OtelStoreConfig::default()
            };
            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();

            let acked_tid = "00000000000000000000000000001801";
            assert_eq!(
                store
                    .buffer_spans(vec![mk_tenant_span(
                        "t1",
                        acked_tid,
                        "0000000000001801",
                        "acked-before-sync-err",
                        BASE_MS,
                    )])
                    .unwrap(),
                1
            );
            assert_eq!(
                store
                    .buffer_metrics(vec![mk_tenant_metric(
                        "t1",
                        "acked.metric.before.sync.err",
                        BASE_MS,
                        11.0,
                    )])
                    .unwrap(),
                1
            );

            // Inject sync failure on the threshold-crossing span write.
            store.fail_next_wal_sync.store(true, AtomicOrdering::Release);
            let err = store
                .buffer_spans(vec![mk_tenant_span(
                    "t1",
                    "00000000000000000000000000001802",
                    "0000000000001802",
                    "threshold-span",
                    BASE_MS + 10,
                )])
                .unwrap_err();
            assert!(err.to_string().contains("sync_data failure"));
            {
                let pg = store.pending.lock().unwrap();
                assert!(
                    pg.flushing_spans.is_empty(),
                    "sync error MUST NOT strand batches in flushing_spans"
                );
            }

            // Inject sync failure on the threshold-crossing metric write.
            store.fail_next_wal_sync.store(true, AtomicOrdering::Release);
            assert!(store
                .buffer_metrics(vec![mk_tenant_metric(
                    "t1",
                    "threshold.metric",
                    BASE_MS + 10,
                    22.0,
                )])
                .is_err());
            {
                let pg = store.pending.lock().unwrap();
                assert!(
                    pg.flushing_metrics.is_empty(),
                    "sync error MUST NOT strand batches in flushing_metrics"
                );
            }

            // Ordinary maintenance (`flush`) drains pending vectors and persists earlier acked rows!
            let rep = store.flush().unwrap();
            assert!(rep.span_segment_written);
            assert!(rep.metric_segment_written);
            assert_eq!(store.buffered_counts(), (0, 0));

            drop(store);
            let reopened = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
            assert_eq!(
                reopened.get_trace_for_tenant(Some("t1"), acked_tid, 10).unwrap().0.len(),
                1
            );
            assert!(reopened
                .scan_metrics_for_tenant(Some("t1"), None, None, 10)
                .unwrap()
                .iter()
                .any(|m| m.metric_name == "acked.metric.before.sync.err"));
        }

        // Case B: Pre-rename descriptor clone failure leaves live WAL untouched & usable!
        {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = OtelStoreConfig {
                flush_spans_threshold: 2,
                flush_metrics_threshold: 100,
                flush_interval_secs: 3600,
                ..OtelStoreConfig::default()
            };
            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            store.wal.lock().unwrap().as_mut().unwrap().fail_next_rotation_clone = true;

            // Flush triggers rotation -> clone fails BEFORE rename!
            store
                .buffer_spans(vec![
                    mk_tenant_span("t1", "11111111111111111111111111110001", "0000000000000001", "s1", BASE_MS),
                    mk_tenant_span("t1", "11111111111111111111111111110002", "0000000000000002", "s2", BASE_MS + 1),
                ])
                .unwrap();
            assert!(store.is_wal_healthy(), "pre-rename clone failure left live WAL intact");

            // Subsequent sub-threshold write still appends to the LIVE `otel.wal` inode and survives crash!
            let survivor_tid = "22222222222222222222222222220003";
            store
                .buffer_spans(vec![mk_tenant_span(
                    "t1",
                    survivor_tid,
                    "0000000000000003",
                    "after-pre-rename-clone-fail",
                    BASE_MS + 50,
                )])
                .unwrap();
            crash_store(store);

            let reopened = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
            assert_eq!(
                reopened.get_trace_for_tenant(Some("t1"), survivor_tid, 10).unwrap().0.len(),
                1,
                "write after pre-rename clone failure MUST land on live WAL inode and survive crash"
            );
        }

        // Case C: Post-rename handover failure marks WAL unhealthy and REJECTS subsequent writes
        // instead of silently acknowledging against an unlinked inode!
        {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = OtelStoreConfig {
                flush_spans_threshold: 2,
                flush_metrics_threshold: 100,
                flush_interval_secs: 3600,
                ..OtelStoreConfig::default()
            };
            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
            store.wal.lock().unwrap().as_mut().unwrap().fail_next_rotation_post_rename = true;

            store
                .buffer_spans(vec![
                    mk_tenant_span("t1", "33333333333333333333333333330001", "0000000000000001", "s1", BASE_MS),
                    mk_tenant_span("t1", "33333333333333333333333333330002", "0000000000000002", "s2", BASE_MS + 1),
                ])
                .unwrap();
            assert!(!store.is_wal_healthy(), "post-rename handover error MUST mark WAL unhealthy");
            assert!(store.wal_health_error().is_some());

            // Subsequent sub-threshold span & metric writes MUST be rejected!
            let sp_err = store
                .buffer_spans(vec![mk_tenant_span(
                    "t1",
                    "44444444444444444444444444440001",
                    "0000000000000009",
                    "must-be-rejected",
                    BASE_MS + 99,
                )])
                .unwrap_err();
            assert!(
                sp_err.to_string().contains("unhealthy"),
                "expected unhealthy WAL rejection, got: {sp_err}"
            );
            let m_err = store
                .buffer_metrics(vec![mk_tenant_metric("t1", "must.reject", BASE_MS + 99, 1.0)])
                .unwrap_err();
            assert!(
                m_err.to_string().contains("unhealthy"),
                "expected unhealthy WAL rejection, got: {m_err}"
            );
        }
    }

    #[test]
    fn astra_p1_26_post_commit_pre_rotation_crash_replays_zero_duplicates_across_restarts() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = OtelStoreConfig {
            flush_spans_threshold: 100,
            flush_metrics_threshold: 100,
            flush_interval_secs: 3600,
            compact_threshold: 2,
            ..OtelStoreConfig::default()
        };
        let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
        let wal_path = store.wal_path();

        let tid1 = "55550000000000000000000000000001";
        store
            .ingest_spans(vec![mk_tenant_span(
                "t-dup",
                tid1,
                "0000000000000001",
                "once-span",
                BASE_MS,
            )])
            .unwrap();
        store
            .ingest_metrics(vec![mk_tenant_metric(
                "t-dup",
                "once.metric",
                BASE_MS,
                123.5,
            )])
            .unwrap();

        // Snapshot pre-rotation WAL bytes BEFORE flush commits manifest & rotates WAL.
        let pre_rotation_wal = fs::read(&wal_path).unwrap();
        assert!(!pre_rotation_wal.is_empty());

        store.flush().unwrap();
        // Add a second small batch and compact to prove WAL receipts survive compaction too!
        let tid2 = "55550000000000000000000000000002";
        store
            .ingest_spans(vec![mk_tenant_span(
                "t-dup",
                tid2,
                "0000000000000002",
                "second-span",
                BASE_MS + 100,
            )])
            .unwrap();
        store
            .ingest_metrics(vec![mk_tenant_metric(
                "t-dup",
                "second.metric",
                BASE_MS + 100,
                456.0,
            )])
            .unwrap();
        store.flush().unwrap();
        let crep = store.compact_if_needed().unwrap();
        assert_eq!(crep.span_segments_in, 2);
        assert_eq!(crep.metric_segments_in, 2);

        drop(store);

        // Simulate crash AFTER manifest commit + compaction, BEFORE WAL rotation: put saved
        // pre-rotation WAL back on disk alongside post-commit manifests!
        fs::write(&wal_path, &pre_rotation_wal).unwrap();

        // Open #1: skips already-committed WAL seqs -> ZERO duplicates!
        let open1 = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
        assert!(open1.is_recovery_healthy());
        assert_eq!(open1.wal_recovery_health().skipped_already_committed_frames, 2);
        assert_eq!(open1.wal_recovery_health().valid_frames_replayed, 0);
        assert_eq!(open1.wal_size_bytes(), 0);
        assert_eq!(open1.scan_spans_for_tenant(Some("t-dup"), None, None, 100).unwrap().len(), 2);
        assert_eq!(open1.scan_metrics_for_tenant(Some("t-dup"), None, None, 100).unwrap().len(), 2);

        // Ingest one fresh post-restart metric & span, crash BEFORE flush, verify monotonic seqs
        // NEVER collide with old committed seqs!
        let tid3 = "55550000000000000000000000000003";
        open1
            .ingest_spans(vec![mk_tenant_span(
                "t-dup",
                tid3,
                "0000000000000003",
                "third-span",
                BASE_MS + 200,
            )])
            .unwrap();
        open1
            .ingest_metrics(vec![mk_tenant_metric(
                "t-dup",
                "third.metric",
                BASE_MS + 200,
                789.0,
            )])
            .unwrap();
        crash_store(open1);

        // Open #2: replays ONLY the brand-new 3rd span & metric (exact total = 3 each)!
        let open2 = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
        assert!(open2.is_recovery_healthy());
        assert_eq!(open2.wal_recovery_health().valid_frames_replayed, 2);
        assert_eq!(open2.scan_spans_for_tenant(Some("t-dup"), None, None, 100).unwrap().len(), 3);
        assert_eq!(open2.scan_metrics_for_tenant(Some("t-dup"), None, None, 100).unwrap().len(), 3);
        drop(open2);

        // Open #3 with pre-rotation WAL re-injected again -> STILL exact 3 copies (zero dupes)!
        fs::write(&wal_path, &pre_rotation_wal).unwrap();
        let open3 = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
        assert_eq!(open3.scan_spans_for_tenant(Some("t-dup"), None, None, 100).unwrap().len(), 3);
        assert_eq!(open3.scan_metrics_for_tenant(Some("t-dup"), None, None, 100).unwrap().len(), 3);
    }

    #[test]
    fn astra_p1_28_wal_byte_cap_backpressure_and_streaming_bounded_replay() {
        // Part 1: OTel WAL byte cap rejects writes with backpressure BEFORE appending when
        // segment destination is broken, keeping WAL size strictly <= max_wal_bytes even while
        // decoded row counts remain far below max_buffered_*.
        {
            let tmp = tempfile::tempdir().unwrap();
            let wal_cap = 2_048u64;
            let cfg = OtelStoreConfig {
                flush_spans_threshold: 10_000,
                flush_metrics_threshold: 10_000,
                max_buffered_spans: 10_000,
                max_buffered_metrics: 10_000,
                flush_interval_secs: 3600,
                max_wal_bytes: wal_cap,
                ..OtelStoreConfig::default()
            };
            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();

            // Break spans_dir & metrics_dir so WAL cap fallback flush cannot reclaim WAL.
            fs::remove_dir_all(tmp.path().join("otel/spans")).unwrap();
            fs::write(tmp.path().join("otel/spans"), b"broken").unwrap();
            fs::remove_dir_all(tmp.path().join("otel/metrics")).unwrap();
            fs::write(tmp.path().join("otel/metrics"), b"broken").unwrap();

            let mut admitted = 0usize;
            let mut rejected = 0usize;
            for i in 0..40u64 {
                let res = store.buffer_spans(vec![mk_tenant_span(
                    "t-cap",
                    &format!("{i:032x}"),
                    &format!("{i:016x}"),
                    "wal-cap-span",
                    BASE_MS + i as i64 * 10,
                )]);
                match res {
                    Ok(n) => admitted += n,
                    Err(err) => {
                        assert!(
                            err.to_string().contains("WAL byte cap exceeded"),
                            "expected WAL byte cap error, got: {err}"
                        );
                        rejected += 1;
                    }
                }
                assert!(
                    store.wal_size_bytes() <= wal_cap,
                    "WAL bytes {} exceeded cap {wal_cap}!",
                    store.wal_size_bytes()
                );
            }
            assert!(admitted > 0, "at least one small frame must fit inside 2 KiB WAL cap");
            assert!(rejected > 0, "subsequent frames must be rejected once WAL hits cap");

            // Metrics also observe the shared WAL cap and refuse to grow WAL past `wal_cap`.
            let mut metric_rejected = 0usize;
            for j in 0..10u64 {
                match store.buffer_metrics(vec![mk_tenant_metric(
                    "t-cap",
                    "wal.cap.metric",
                    BASE_MS + j as i64 * 10,
                    j as f64,
                )]) {
                    Ok(_) => {}
                    Err(m_err) => {
                        assert!(
                            m_err.to_string().contains("WAL byte cap exceeded"),
                            "expected WAL byte cap error, got: {m_err}"
                        );
                        metric_rejected += 1;
                    }
                }
                assert!(
                    store.wal_size_bytes() <= wal_cap,
                    "WAL bytes {} exceeded cap {wal_cap}!",
                    store.wal_size_bytes()
                );
            }
            assert!(
                metric_rejected > 0,
                "metric writes must be rejected once shared WAL hits byte cap"
            );
        }

        // Part 2: Streaming bounded WAL replay with tiny memory/checkpoint budget + idempotent
        // mid-replay resume across many small frames!
        {
            let tmp = tempfile::tempdir().unwrap();
            let write_cfg = OtelStoreConfig {
                flush_spans_threshold: 10_000,
                flush_metrics_threshold: 10_000,
                max_buffered_spans: 10_000,
                max_buffered_metrics: 10_000,
                flush_interval_secs: 3600,
                max_wal_bytes: 16 * 1024 * 1024,
                ..OtelStoreConfig::default()
            };
            let store =
                OtelStore::open_under_data_dir_with_config(tmp.path(), write_cfg).unwrap();
            let wal_path = store.wal_path();

            // Write 60 small span frames + 60 small metric frames (120 WAL frames total).
            for i in 0..60u64 {
                store
                    .buffer_spans(vec![mk_tenant_span(
                        "t-stream",
                        &format!("{:032x}", i + 1),
                        &format!("{:016x}", i + 1),
                        "stream-span",
                        BASE_MS + i as i64 * 10,
                    )])
                    .unwrap();
                store
                    .buffer_metrics(vec![mk_tenant_metric(
                        "t-stream",
                        "stream.metric",
                        BASE_MS + i as i64 * 10,
                        i as f64,
                    )])
                    .unwrap();
            }
            let full_wal_bytes = fs::read(&wal_path).unwrap();
            assert!(full_wal_bytes.len() > 20 * 1024);
            crash_store(store);

            // Reopen with a tiny 4 KiB replay chunk budget & small row threshold -> must stream
            // and checkpoint incrementally in many bounded chunks!
            let replay_cfg = OtelStoreConfig {
                flush_spans_threshold: 15,
                flush_metrics_threshold: 15,
                max_buffered_spans: 100,
                max_buffered_metrics: 100,
                wal_replay_chunk_bytes: 4 * 1024,
                flush_interval_secs: 3600,
                ..OtelStoreConfig::default()
            };
            let recovered =
                OtelStore::open_under_data_dir_with_config(tmp.path(), replay_cfg.clone()).unwrap();
            let health = recovered.wal_recovery_health();
            assert!(health.healthy);
            assert_eq!(health.valid_frames_replayed, 120);
            assert_eq!(health.spans_replayed, 60);
            assert_eq!(health.metrics_replayed, 60);
            assert!(
                health.replay_checkpoints >= 8,
                "expected bounded streaming checkpoints >= 8, got {}",
                health.replay_checkpoints
            );
            assert_eq!(recovered.wal_size_bytes(), 0);
            assert_eq!(
                recovered.scan_spans_for_tenant(Some("t-stream"), None, None, 200).unwrap().len(),
                60
            );
            assert_eq!(
                recovered.scan_metrics_for_tenant(Some("t-stream"), None, None, 200).unwrap().len(),
                60
            );
            drop(recovered);

            // Re-inject the full pre-rotation WAL after all checkpoints committed -> idempotent skip!
            fs::write(&wal_path, &full_wal_bytes).unwrap();
            let resumed =
                OtelStore::open_under_data_dir_with_config(tmp.path(), replay_cfg).unwrap();
            let health2 = resumed.wal_recovery_health();
            assert!(health2.healthy);
            assert_eq!(health2.skipped_already_committed_frames, 120);
            assert_eq!(health2.valid_frames_replayed, 0);
            assert_eq!(
                resumed.scan_spans_for_tenant(Some("t-stream"), None, None, 200).unwrap().len(),
                60
            );
            assert_eq!(
                resumed.scan_metrics_for_tenant(Some("t-stream"), None, None, 200).unwrap().len(),
                60
            );
        }
    }

    #[test]
    fn astra_r2_p0_09_online_paused_flush_worker_cannot_publish_erased_data() {
        let pii = "r2-online-race-subject@example.com";
        let pii_hash = gdpr_subject_hash(pii);
        let tmp = tempfile::tempdir().unwrap();
        let obj_store = Arc::new(InMemoryObjectStore::new());
        let cfg = OtelStoreConfig {
            flush_spans_threshold: 100,
            flush_metrics_threshold: 100,
            flush_interval_secs: 3600,
            ..OtelStoreConfig::default()
        };
        let store = Arc::new(
            OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone())
                .unwrap()
                .with_object_store(
                    Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
                    "otel",
                    "online-race-node",
                ),
        );

        let mut sp_pii = mk_tenant_span(
            "tenant-a",
            "aaaa1111000000000000000000000001",
            "0000000000000001",
            "GET /profile",
            BASE_MS,
        );
        sp_pii.attributes.insert("enduser.id".into(), json!(pii));
        let sp_clean = mk_tenant_span(
            "tenant-a",
            "aaaa1111000000000000000000000002",
            "0000000000000002",
            "GET /health",
            BASE_MS + 10,
        );
        let mut sp_other = mk_tenant_span(
            "tenant-b",
            "bbbb1111000000000000000000000001",
            "0000000000000003",
            "GET /other",
            BASE_MS + 20,
        );
        sp_other.attributes.insert("enduser.id".into(), json!(pii));

        let mut mt_pii = mk_tenant_metric("tenant-a", "user.pii.metric", BASE_MS, 1.0);
        mt_pii.attributes.insert("user.email".into(), json!(pii));
        let mt_clean = mk_tenant_metric("tenant-a", "sys.clean.metric", BASE_MS + 10, 2.0);
        let mut mt_other = mk_tenant_metric("tenant-b", "user.pii.metric", BASE_MS + 20, 3.0);
        mt_other.attributes.insert("user.email".into(), json!(pii));

        store.buffer_spans(vec![sp_pii, sp_clean, sp_other]).unwrap();
        store
            .buffer_metrics(vec![mt_pii, mt_clean, mt_other])
            .unwrap();

        let rule = GdprErasureRule {
            rule_id: "r2-online-race-rule".into(),
            tenant_id: "tenant-a".into(),
            subject_values: vec![pii.to_string()],
            subject_hashes: vec![pii_hash],
            subject_lengths: vec![pii.len()],
            created_at_ms: BASE_MS + 10_000,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };

        // 1. Arm pause hooks right before span & metric commit AFTER the worker clones its private
        //    pre-erasure batch copy, and launch a flush worker thread!
        let span_pause = FlushPauseHook::new();
        let metric_pause = FlushPauseHook::new();
        *store.pause_before_span_commit.lock().unwrap() = Some(Arc::clone(&span_pause));
        *store.pause_before_metric_commit.lock().unwrap() = Some(Arc::clone(&metric_pause));

        let worker_store = Arc::clone(&store);
        let span_worker = std::thread::spawn(move || worker_store.flush_pending_spans_only(true, false));
        let worker_store2 = Arc::clone(&store);
        let metric_worker =
            std::thread::spawn(move || worker_store2.flush_pending_metrics_only(true, false));

        // Wait until BOTH workers have cloned their private pre-erasure batches and paused.
        span_pause.wait_until_paused();
        metric_pause.wait_until_paused();

        // 2. Run GDPR erasure while both flush workers are paused with private pre-erasure copies!
        let report = store
            .gdpr_erase_tenant("tenant-a", std::slice::from_ref(&rule))
            .unwrap();
        assert!(
            report.verified_clean,
            "GDPR erasure should verify clean while paused workers are fenced; errors={:?}",
            report.errors
        );
        assert!(report.errors.is_empty());

        // 3. Resume BOTH paused flush workers holding stale pre-erasure private copies!
        span_pause.resume();
        metric_pause.resume();
        span_worker.join().unwrap().unwrap();
        metric_worker.join().unwrap().unwrap();
        store.flush_and_maintain().unwrap();

        // 4. Verify ZERO erased tenant-a rows were committed to RAM, WAL, local segments, OR remote!
        let ta_spans = store
            .scan_spans_for_tenant(Some("tenant-a"), None, None, 100)
            .unwrap();
        assert_eq!(ta_spans.len(), 1, "only the clean tenant-a span must survive");
        assert_eq!(ta_spans[0].span_name, "GET /health");
        assert!(!serde_json::to_string(&ta_spans).unwrap().contains(pii));

        let ta_metrics = store
            .scan_metrics_for_tenant(Some("tenant-a"), None, None, 100)
            .unwrap();
        assert_eq!(ta_metrics.len(), 1, "only the clean tenant-a metric must survive");
        assert_eq!(ta_metrics[0].metric_name, "sys.clean.metric");
        assert!(!serde_json::to_string(&ta_metrics).unwrap().contains(pii));

        // Tenant-b's matching rows MUST remain completely untouched!
        assert_eq!(
            store
                .scan_spans_for_tenant(Some("tenant-b"), None, None, 100)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .scan_metrics_for_tenant(Some("tenant-b"), None, None, 100)
                .unwrap()
                .len(),
            1
        );

        // Remote ObjectStore MUST contain zero erased tenant-a rows!
        let remote_check =
            gdpr_erase_remote_otel_objects(obj_store.as_ref(), "otel", "tenant-a", &[rule], None)
                .unwrap();
        assert!(remote_check.verified_clean);
        assert_eq!(remote_check.span_rows_dropped, 0);
        assert_eq!(remote_check.metric_rows_dropped, 0);

        // Reopen twice -> zero resurrection!
        drop(store);
        for _ in 0..2 {
            let reopened =
                OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            let s = reopened
                .scan_spans_for_tenant(Some("tenant-a"), None, None, 100)
                .unwrap();
            let m = reopened
                .scan_metrics_for_tenant(Some("tenant-a"), None, None, 100)
                .unwrap();
            assert_eq!(s.len(), 1);
            assert_eq!(m.len(), 1);
            assert!(!serde_json::to_string(&s).unwrap().contains(pii));
            assert!(!serde_json::to_string(&m).unwrap().contains(pii));
        }
    }

    #[test]
    fn astra_r2_p0_09_remote_unlisted_orphan_head_error_cas_and_dormant_boot_scrub() {
        /// ObjectStore wrapper allowing targeted `head()` non-NotFound errors (503 / timeout).
        struct FlakyHeadObjectStore {
            inner: InMemoryObjectStore,
            fail_segment_heads: AtomicBool,
        }
        impl FlakyHeadObjectStore {
            fn new() -> Self {
                Self {
                    inner: InMemoryObjectStore::new(),
                    fail_segment_heads: AtomicBool::new(false),
                }
            }
        }
        impl ObjectStore for FlakyHeadObjectStore {
            fn head(&self, key: &str) -> StorageResult<ObjectMeta> {
                if self.fail_segment_heads.load(AtomicOrdering::Acquire)
                    && (key.ends_with(".ospan") || key.ends_with(".ometric"))
                {
                    return Err(crate::storage::StorageError::ObjectStore {
                        backend: "s3",
                        detail: "HTTP 503 Service Unavailable (injected HEAD error)".into(),
                    });
                }
                self.inner.head(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> StorageResult<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> StorageResult<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> StorageResult<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> StorageResult<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> StorageResult<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> StorageResult<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        fn copy_dir_recursive(src: &Path, dst: &Path) {
            fs::create_dir_all(dst).unwrap();
            for entry in fs::read_dir(src).unwrap() {
                let entry = entry.unwrap();
                let sp = entry.path();
                let dp = dst.join(entry.file_name());
                if sp.is_dir() {
                    copy_dir_recursive(&sp, &dp);
                } else if sp.file_name().and_then(|s| s.to_str()) != Some(".wal.lock") {
                    fs::copy(&sp, &dp).unwrap();
                }
            }
        }

        let pii = "r2-remote-dormant-subject@example.com";
        let pii_hash = gdpr_subject_hash(pii);
        let rule = GdprErasureRule {
            rule_id: "r2-remote-rule".into(),
            tenant_id: "tenant-a".into(),
            subject_values: vec![pii.to_string()],
            subject_hashes: vec![pii_hash],
            subject_lengths: vec![pii.len()],
            created_at_ms: BASE_MS + 10_000,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };

        // --- Subtest A: Unlisted remote segments with NO manifest at all! ---
        {
            let tmp = tempfile::tempdir().unwrap();
            let scratch = OtelStore::open_under_data_dir(tmp.path()).unwrap();
            let mut sp = mk_tenant_span(
                "tenant-a",
                "cccc0000000000000000000000000001",
                "0000000000000001",
                "orphan-span",
                BASE_MS,
            );
            sp.attributes.insert("enduser.id".into(), json!(pii));
            let sp_meta = scratch.write_span_segment_file(vec![sp]).unwrap();
            let sp_bytes = fs::read(scratch.spans_dir.join(&sp_meta.file_name)).unwrap();

            let mut mt = mk_tenant_metric("tenant-a", "orphan.metric", BASE_MS, 9.0);
            mt.attributes.insert("user.email".into(), json!(pii));
            let mt_meta = scratch.write_metric_segment_file(vec![mt]).unwrap();
            let mt_bytes = fs::read(scratch.metrics_dir.join(&mt_meta.file_name)).unwrap();

            let obj_store = Arc::new(FlakyHeadObjectStore::new());
            let orphan_sp_key = format!("otel/spans/crashed-node/{}", sp_meta.file_name);
            let orphan_mt_key = format!("otel/metrics/crashed-node/{}", mt_meta.file_name);
            obj_store.put(&orphan_sp_key, &sp_bytes).unwrap();
            obj_store.put(&orphan_mt_key, &mt_bytes).unwrap();
            // Zero manifests exist under `otel/manifests/`!
            assert!(obj_store.list_prefix("otel/manifests/").unwrap().is_empty());

            // Inject non-NotFound HEAD error first -> MUST fail closed (`verified_clean == false`)!
            obj_store
                .fail_segment_heads
                .store(true, AtomicOrdering::Release);
            let err_rep = gdpr_erase_remote_otel_objects(
                obj_store.as_ref(),
                "otel",
                "tenant-a",
                std::slice::from_ref(&rule),
                None,
            )
            .unwrap();
            assert!(
                !err_rep.verified_clean,
                "non-NotFound HEAD error on unlisted orphan MUST fail closed"
            );
            assert!(!err_rep.errors.is_empty());

            // Re-upload orphans (since delete ran before HEAD failed) and heal HEAD -> MUST scan,
            // delete, verify NotFound, and return `verified_clean == true`!
            obj_store.put(&orphan_sp_key, &sp_bytes).unwrap();
            obj_store.put(&orphan_mt_key, &mt_bytes).unwrap();
            obj_store
                .fail_segment_heads
                .store(false, AtomicOrdering::Release);
            let ok_rep = gdpr_erase_remote_otel_objects(
                obj_store.as_ref(),
                "otel",
                "tenant-a",
                std::slice::from_ref(&rule),
                None,
            )
            .unwrap();
            assert!(
                ok_rep.verified_clean,
                "unlisted remote orphans must be erased even with zero manifests; errors={:?}",
                ok_rep.errors
            );
            assert_eq!(ok_rep.span_segments_scanned, 1);
            assert_eq!(ok_rep.metric_segments_scanned, 1);
            assert_eq!(ok_rep.remote_objects_deleted, 2);
            assert!(matches!(
                obj_store.head(&orphan_sp_key),
                Err(crate::storage::StorageError::NotFound { .. })
            ));
            assert!(matches!(
                obj_store.head(&orphan_mt_key),
                Err(crate::storage::StorageError::NotFound { .. })
            ));
        }

        // --- Subtest B: Non-NotFound HEAD error fails closed in BOTH local+remote delete loops ---
        {
            let tmp = tempfile::tempdir().unwrap();
            let obj_store = Arc::new(FlakyHeadObjectStore::new());
            let store = OtelStore::open_under_data_dir(tmp.path())
                .unwrap()
                .with_object_store(
                    Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
                    "otel",
                    "head-fail-node",
                );
            let mut sp = mk_tenant_span(
                "tenant-a",
                "dddd0000000000000000000000000001",
                "0000000000000001",
                "head-err-span",
                BASE_MS,
            );
            sp.attributes.insert("enduser.id".into(), json!(pii));
            store.buffer_spans(vec![sp]).unwrap();
            store.flush_and_maintain().unwrap();

            // Arm 503 HEAD error on remote segments -> `gdpr_erase_tenant` MUST fail closed and
            // preserve `pending_gdpr_remote_deletes`!
            obj_store
                .fail_segment_heads
                .store(true, AtomicOrdering::Release);
            let fail_rep = store
                .gdpr_erase_tenant("tenant-a", std::slice::from_ref(&rule))
                .unwrap();
            assert!(
                !fail_rep.verified_clean,
                "non-NotFound HEAD error in local drain_gdpr_pending_deletes MUST fail closed"
            );
            assert!(
                fail_rep
                    .errors
                    .iter()
                    .any(|e| e.contains("non-NotFound HEAD error")),
                "expected non-NotFound HEAD diagnostic, got {:?}",
                fail_rep.errors
            );
            let sman: SpanManifest =
                read_manifest_or_default(&tmp.path().join("otel/spans/manifest.json")).unwrap();
            assert!(
                !sman.pending_gdpr_remote_deletes.is_empty(),
                "delete obligation must remain persisted after non-NotFound HEAD error"
            );

            // Heal HEAD -> retry succeeds cleanly and clears obligations!
            obj_store
                .fail_segment_heads
                .store(false, AtomicOrdering::Release);
            let ok_rep = store
                .gdpr_erase_tenant("tenant-a", std::slice::from_ref(&rule))
                .unwrap();
            assert!(ok_rep.verified_clean, "errors={:?}", ok_rep.errors);
            let sman2: SpanManifest =
                read_manifest_or_default(&tmp.path().join("otel/spans/manifest.json")).unwrap();
            assert!(sman2.pending_gdpr_remote_deletes.is_empty());
        }

        // --- Subtest C: Dormant PVC CAS protection + boot GDPR scrub before remote attach ---
        {
            let tmp_orig = tempfile::tempdir().unwrap();
            let tmp_stale = tempfile::tempdir().unwrap();
            let tmp_scrubbed = tempfile::tempdir().unwrap();
            let obj_store = Arc::new(InMemoryObjectStore::new());
            let cfg = OtelStoreConfig {
                flush_spans_threshold: 100,
                flush_metrics_threshold: 100,
                flush_interval_secs: 3600,
                ..OtelStoreConfig::default()
            };

            let store = OtelStore::open_under_data_dir_with_config(tmp_orig.path(), cfg.clone())
                .unwrap()
                .with_object_store(
                    Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
                    "otel",
                    "dormant-node-1",
                );
            let mut sp_pii = mk_tenant_span(
                "tenant-a",
                "eeee0000000000000000000000000001",
                "0000000000000001",
                "dormant-pii-span",
                BASE_MS,
            );
            sp_pii.attributes.insert("enduser.id".into(), json!(pii));
            let sp_clean = mk_tenant_span(
                "tenant-a",
                "eeee0000000000000000000000000002",
                "0000000000000002",
                "dormant-clean-span",
                BASE_MS + 10,
            );
            store.buffer_spans(vec![sp_pii, sp_clean]).unwrap();
            store.flush_and_maintain().unwrap();
            // Also plant an unlisted local crash-orphan `.ospan` containing PII on disk!
            let mut sp_local_orphan = mk_tenant_span(
                "tenant-a",
                "eeee0000000000000000000000000099",
                "0000000000000099",
                "local-crash-orphan",
                BASE_MS + 15,
            );
            sp_local_orphan
                .attributes
                .insert("enduser.id".into(), json!(pii));
            let orphan_local_meta = store.write_span_segment_file(vec![sp_local_orphan]).unwrap();
            let orphan_local_name = orphan_local_meta.file_name;
            drop(store);

            // Clone the dormant PVC snapshot twice before remote GDPR runs.
            copy_dir_recursive(tmp_orig.path(), tmp_stale.path());
            copy_dir_recursive(tmp_orig.path(), tmp_scrubbed.path());

            // While node is dormant, remote GDPR erases PII from ObjectStore!
            let remote_gdpr = gdpr_erase_remote_otel_objects(
                obj_store.as_ref(),
                "otel",
                "tenant-a",
                std::slice::from_ref(&rule),
                None,
            )
            .unwrap();
            assert!(remote_gdpr.verified_clean, "errors={:?}", remote_gdpr.errors);
            assert_eq!(remote_gdpr.span_rows_dropped, 1);

            // 1. Stale dormant node WITHOUT boot scrub tries to attach & replicate -> MUST BE
            //    REJECTED by CAS / gdpr_erasure_epoch guard BEFORE overwriting remote manifest or
            //    re-uploading erased segments!
            let stale = OtelStore::open_under_data_dir_with_config(tmp_stale.path(), cfg.clone())
                .unwrap()
                .with_object_store(
                    Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
                    "otel",
                    "dormant-node-1",
                );
            let repl_err = stale.flush_and_maintain().unwrap_err();
            assert!(
                repl_err.to_string().contains("gdpr_erasure_epoch")
                    || repl_err.to_string().contains("refusing to overwrite"),
                "stale dormant node MUST be blocked from overwriting scrubbed remote manifest, got: {repl_err:#}"
            );
            drop(stale);

            // Verify remote ObjectStore is STILL 100% clean after stale node attempt!
            let verify_after_stale = gdpr_erase_remote_otel_objects(
                obj_store.as_ref(),
                "otel",
                "tenant-a",
                std::slice::from_ref(&rule),
                None,
            )
            .unwrap();
            assert!(verify_after_stale.verified_clean);
            assert_eq!(verify_after_stale.span_rows_dropped, 0);

            // 2. Properly scrubbed dormant node uses `open_under_data_dir_with_config_and_gdpr`
            //    BEFORE attaching to remote ObjectStore!
            let scrubbed = OtelStore::open_under_data_dir_with_config_and_gdpr(
                tmp_scrubbed.path(),
                cfg,
                std::slice::from_ref(&rule),
                None,
            )
            .unwrap();
            assert!(
                !tmp_scrubbed
                    .path()
                    .join("otel/spans")
                    .join(&orphan_local_name)
                    .exists(),
                "boot GDPR scrub MUST also delete unlisted local crash-orphan .ospan files!"
            );
            assert_eq!(
                scrubbed
                    .scan_spans_for_tenant(Some("tenant-a"), None, None, 100)
                    .unwrap()
                    .len(),
                1
            );

            // Now attach remote ObjectStore, ingest a brand-new post-recovery span, and replicate!
            scrubbed.attach_object_store(
                Arc::clone(&obj_store) as Arc<dyn ObjectStore>,
                "otel",
                "dormant-node-1",
            );
            let sp_new = mk_tenant_span(
                "tenant-a",
                "eeee0000000000000000000000000003",
                "0000000000000003",
                "post-recovery-span",
                BASE_MS + 20_000,
            );
            scrubbed.buffer_spans(vec![sp_new]).unwrap();
            scrubbed.flush_and_maintain().unwrap();

            // Verify remote ObjectStore has ZERO erased PII across BOTH active manifest segments
            // and any unlisted objects, and the active remote manifest contains EXACTLY the 2
            // expected clean spans (`dormant-clean-span` + `post-recovery-span`)!
            let verify_final = gdpr_erase_remote_otel_objects(
                obj_store.as_ref(),
                "otel",
                "tenant-a",
                std::slice::from_ref(&rule),
                None,
            )
            .unwrap();
            assert!(verify_final.verified_clean);
            assert_eq!(verify_final.span_rows_dropped, 0);
            assert_eq!(verify_final.span_rows_redacted, 0);
            assert!(verify_final.span_rows_scanned >= 2);
            let final_manifest_bytes = obj_store
                .get_all("otel/manifests/dormant-node-1.json")
                .unwrap();
            let final_manifest: RemoteOtelNodeManifest =
                serde_json::from_slice(&final_manifest_bytes).unwrap();
            assert_eq!(
                final_manifest
                    .span_segments
                    .iter()
                    .map(|s| s.row_count)
                    .sum::<u64>(),
                2,
                "active remote manifest must reference exactly 2 spans (clean + post-recovery)"
            );
            let local_spans = scrubbed
                .scan_spans_for_tenant(Some("tenant-a"), None, None, 100)
                .unwrap();
            let mut names: Vec<String> = local_spans.into_iter().map(|s| s.span_name).collect();
            names.sort();
            assert_eq!(names, vec!["dormant-clean-span", "post-recovery-span"]);
        }
    }

    #[test]
    fn astra_r2_p1_18_directory_fsync_propagation_and_rotation_poisoning() {
        // Case A: Manifest publication directory fsync failure MUST fail flush visibly and MUST
        // NOT retire `otel.wal`!
        {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = OtelStoreConfig {
                flush_spans_threshold: 100,
                flush_metrics_threshold: 100,
                flush_interval_secs: 3600,
                ..OtelStoreConfig::default()
            };
            let store =
                OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            let tid = "18180000000000000000000000000001";
            store
                .buffer_spans(vec![mk_tenant_span(
                    "t-dir",
                    tid,
                    "0000000000000001",
                    "manifest-dir-sync-fail",
                    BASE_MS,
                )])
                .unwrap();
            let wal_bytes_before = store.wal_size_bytes();
            assert!(wal_bytes_before > 0);

            // Skip 1st `sync_dir` on `spans/` (for `.ospan` segment file), fail 2nd `sync_dir`
            // (for `spans/manifest.json` publication!).
            inject_sync_dir_failure_after(&store.spans_dir, 1, 1);
            let err = store.flush().unwrap_err();
            assert!(
                err.to_string().contains("directory fsync failure"),
                "manifest directory fsync error MUST propagate visibly, got: {err:#}"
            );
            assert_eq!(
                store.wal_size_bytes(),
                wal_bytes_before,
                "WAL MUST NOT be retired when manifest directory fsync fails!"
            );

            // Subsequent flush (after directory fsync recovers) succeeds and persists data cleanly.
            store.flush().unwrap();
            assert_eq!(store.wal_size_bytes(), 0);
            drop(store);
            let reopened = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
            assert_eq!(
                reopened
                    .get_trace_for_tenant(Some("t-dir"), tid, 10)
                    .unwrap()
                    .0
                    .len(),
                1
            );
        }

        // Case B: Post-rename WAL rotation directory fsync failure MUST fail rotation visibly AND
        // poison `unhealthy_reason` so subsequent writes are rejected instead of acknowledging
        // against an unpersisted rename!
        {
            let tmp = tempfile::tempdir().unwrap();
            let cfg = OtelStoreConfig {
                flush_spans_threshold: 100,
                flush_metrics_threshold: 100,
                flush_interval_secs: 3600,
                ..OtelStoreConfig::default()
            };
            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
            let wal_dir = tmp.path().join("otel").join(OTEL_WAL_DIR_NAME);
            store
                .buffer_spans(vec![mk_tenant_span(
                    "t-dir",
                    "18180000000000000000000000000002",
                    "0000000000000002",
                    "wal-dir-sync-fail",
                    BASE_MS,
                )])
                .unwrap();

            inject_sync_dir_failure_after(&wal_dir, 0, 1);
            let err = store.flush().unwrap_err();
            assert!(
                err.to_string().contains("directory fsync failed"),
                "WAL rotation directory fsync error MUST propagate visibly, got: {err:#}"
            );
            assert!(
                !store.is_wal_healthy(),
                "post-rename WAL directory fsync failure MUST mark WAL unhealthy"
            );
            assert!(store
                .wal_health_error()
                .as_deref()
                .is_some_and(|s| s.contains("directory fsync failed")));

            // Subsequent writes MUST be rejected!
            let sp_err = store
                .buffer_spans(vec![mk_tenant_span(
                    "t-dir",
                    "18180000000000000000000000000003",
                    "0000000000000003",
                    "must-reject-after-dir-sync-fail",
                    BASE_MS + 10,
                )])
                .unwrap_err();
            assert!(sp_err.to_string().contains("unhealthy"));
            let mt_err = store
                .buffer_metrics(vec![mk_tenant_metric(
                    "t-dir",
                    "must.reject.dir.sync",
                    BASE_MS + 10,
                    1.0,
                )])
                .unwrap_err();
            assert!(mt_err.to_string().contains("unhealthy"));
        }
    }

    #[test]
    fn astra_r2_p1_26_legacy_alternating_over_32768_interrupted_replay_zero_duplicates() {
        // Construct a legacy pre-upgrade alternating WAL on ONE global counter with >32,768 span
        // frames (odd seqs: 1, 3, 5, ..., 66999) and >32,768 metric frames (even seqs: 2, 4, 6,
        // ..., 67000) so EVERY signal has 33,500 disjoint committed sequence ranges!
        const PER_SIGNAL: usize = 33_500;

        fn write_legacy_alternating_wal(wal_path: &Path) {
            fs::create_dir_all(wal_path.parent().unwrap()).unwrap();
            let file = File::create(wal_path).unwrap();
            let mut w = std::io::BufWriter::with_capacity(256 * 1024, file);
            for i in 0..PER_SIGNAL {
                let span_seq = (i as u64) * 2 + 1;
                let metric_seq = (i as u64) * 2 + 2;
                let sp = OtelSpanRecord {
                    trace_id: format!("{:032x}", i + 1),
                    span_id: format!("{:016x}", i + 1),
                    parent_span_id: String::new(),
                    service_name: "svc".to_string(),
                    span_name: "op".to_string(),
                    span_kind: "SERVER".to_string(),
                    start_time_ns: (BASE_MS + i as i64) * 1_000_000,
                    end_time_ns: (BASE_MS + i as i64 + 1) * 1_000_000,
                    duration_ns: 1_000_000,
                    status_code: "OK".to_string(),
                    status_message: String::new(),
                    http_method: None,
                    http_status_code: None,
                    http_route: None,
                    host_name: None,
                    peer_ip: None,
                    attributes: Map::new(),
                    resource_attributes: Map::new(),
                    events: Vec::new(),
                    tenant_id: "t-alt".to_string(),
                };
                let sp_frame = encode_otel_wal_frame(&OtelWalRecord::Spans {
                    seq: span_seq,
                    wal_gen: 0,
                    wal_writer_epoch: 0,
                    spans: vec![sp],
                })
                .unwrap();
                w.write_all(&sp_frame).unwrap();

                let pt = OtelMetricPoint {
                    metric_name: "alt.m".to_string(),
                    metric_type: "gauge".to_string(),
                    service_name: "svc".to_string(),
                    host_name: None,
                    timestamp_ms: BASE_MS + i as i64,
                    value_f64: i as f64,
                    count: 1,
                    sum: i as f64,
                    unit: String::new(),
                    attributes: Map::new(),
                    resource_attributes: Map::new(),
                    aggregation_temporality: 0,
                    bucket_counts: Vec::new(),
                    explicit_bounds: Vec::new(),
                    tenant_id: "t-alt".to_string(),
                };
                let mt_frame = encode_otel_wal_frame(&OtelWalRecord::Metrics {
                    seq: metric_seq,
                    wal_gen: 0,
                    wal_writer_epoch: 0,
                    points: vec![pt],
                })
                .unwrap();
                w.write_all(&mt_frame).unwrap();
            }
            w.flush().unwrap();
        }

        let assert_exact_one_copy_per_id = |store: &OtelStore| {
            let spans = store
                .scan_spans_for_tenant(Some("t-alt"), None, None, PER_SIGNAL + 100)
                .unwrap();
            assert_eq!(spans.len(), PER_SIGNAL, "exact span count mismatch");
            let mut seen_spans = vec![0u32; PER_SIGNAL];
            for sp in spans {
                let id = usize::from_str_radix(&sp.span_id, 16).unwrap() - 1;
                seen_spans[id] += 1;
            }
            assert!(
                seen_spans.iter().all(|&c| c == 1),
                "every span ID must appear EXACTLY ONCE (zero duplicates, zero losses)"
            );

            let metrics = store
                .scan_metrics_for_tenant(Some("t-alt"), None, None, PER_SIGNAL + 100)
                .unwrap();
            assert_eq!(metrics.len(), PER_SIGNAL, "exact metric count mismatch");
            let mut seen_metrics = vec![0u32; PER_SIGNAL];
            for pt in metrics {
                let id = (pt.timestamp_ms - BASE_MS) as usize;
                seen_metrics[id] += 1;
            }
            assert!(
                seen_metrics.iter().all(|&c| c == 1),
                "every metric ID must appear EXACTLY ONCE (zero duplicates, zero losses)"
            );
        };

        let replay_cfg = OtelStoreConfig {
            flush_spans_threshold: 3_000,
            flush_metrics_threshold: 3_000,
            max_buffered_spans: 65_536,
            max_buffered_metrics: 65_536,
            wal_replay_chunk_bytes: 2 * 1024 * 1024,
            flush_interval_secs: 3600,
            ..OtelStoreConfig::default()
        };

        // Case A: Interrupt replay AFTER >32,768 disjoint ranges per signal with suffix checkpointing
        // disabled (`usize::MAX`) -> proves `committed_wal_seq_ranges` NEVER drops live ranges at 32,768!
        {
            let tmp = tempfile::tempdir().unwrap();
            let otel_dir = tmp.path().join("otel");
            let wal_path = otel_dir.join(OTEL_WAL_DIR_NAME).join(OTEL_WAL_FILE_NAME);
            write_legacy_alternating_wal(&wal_path);

            // 33,500 rows / 3,000 per chunk = 11 full chunks per signal (22 chunks = 33,000 of each > 32,768!).
            // Abort right after chunk 22 BEFORE EOF and BEFORE WAL rotation!
            let abort_err = OtelStore::open_with_config_inner(
                &otel_dir,
                replay_cfg.clone(),
                usize::MAX,
                Some(22),
            )
            .unwrap_err();
            assert!(abort_err.to_string().contains("injected replay abort"));

            let sman: SpanManifest =
                read_manifest_or_default(&otel_dir.join("spans/manifest.json")).unwrap();
            let mman: MetricManifest =
                read_manifest_or_default(&otel_dir.join("metrics/manifest.json")).unwrap();
            assert!(
                sman.committed_wal_seq_ranges.len() >= 32_999,
                "live span ranges must NOT be trimmed at 32,768 (got {})",
                sman.committed_wal_seq_ranges.len()
            );
            assert!(
                mman.committed_wal_seq_ranges.len() >= 33_000,
                "live metric ranges must NOT be trimmed at 32,768 (got {})",
                mman.committed_wal_seq_ranges.len()
            );

            // Reopen #1 completes replay, rotates WAL, and collapses retired ranges via wal_generation!
            let open1 =
                OtelStore::open_under_data_dir_with_config(tmp.path(), replay_cfg.clone()).unwrap();
            assert!(open1.is_recovery_healthy());
            assert_eq!(open1.wal_size_bytes(), 0);
            assert_exact_one_copy_per_id(&open1);
            let post_sman: SpanManifest =
                read_manifest_or_default(&otel_dir.join("spans/manifest.json")).unwrap();
            assert!(post_sman.committed_wal_seq_ranges.is_empty());
            assert!(post_sman.wal_generation >= 1);
            assert!(post_sman.committed_wal_seq_through >= (PER_SIGNAL as u64) * 2 - 1);
            drop(open1);

            // Reopen #2 confirms exact 1 copy per ID across second restart!
            let open2 =
                OtelStore::open_under_data_dir_with_config(tmp.path(), replay_cfg.clone()).unwrap();
            assert_exact_one_copy_per_id(&open2);
        }

        // Case B: Production streaming suffix checkpointing enabled (`REPLAY_WAL_SUFFIX_CHECKPOINT_RANGES`),
        // interrupted mid-replay after >32,768 frames per signal -> reopen twice -> exact 1 copy per ID!
        {
            let tmp = tempfile::tempdir().unwrap();
            let otel_dir = tmp.path().join("otel");
            let wal_path = otel_dir.join(OTEL_WAL_DIR_NAME).join(OTEL_WAL_FILE_NAME);
            write_legacy_alternating_wal(&wal_path);
            let orig_wal_len = fs::metadata(&wal_path).unwrap().len();

            // Interrupt after 20 chunks (well past the 8,192-range suffix checkpoint threshold).
            let abort_err = OtelStore::open_with_config_inner(
                &otel_dir,
                replay_cfg.clone(),
                REPLAY_WAL_SUFFIX_CHECKPOINT_RANGES,
                Some(20),
            )
            .unwrap_err();
            assert!(abort_err.to_string().contains("injected replay abort"));

            let shrunk_wal_len = fs::metadata(&wal_path).unwrap().len();
            assert!(
                shrunk_wal_len < orig_wal_len,
                "durable suffix checkpoint must shrink otel.wal ({shrunk_wal_len} < {orig_wal_len})"
            );

            // Reopen #1 finishes remaining suffix cleanly.
            let open1 =
                OtelStore::open_under_data_dir_with_config(tmp.path(), replay_cfg.clone()).unwrap();
            assert!(open1.is_recovery_healthy());
            assert_eq!(open1.wal_size_bytes(), 0);
            assert_exact_one_copy_per_id(&open1);
            drop(open1);

            // Reopen #2 confirms exact 1 copy per ID!
            let open2 =
                OtelStore::open_under_data_dir_with_config(tmp.path(), replay_cfg).unwrap();
            assert_exact_one_copy_per_id(&open2);
        }
    }

    #[test]
    fn astra_r2_new_p1_11_empty_queue_rotation_debt_recovery_and_health() {
        let tmp = tempfile::tempdir().unwrap();
        let sample_span = mk_tenant_span(
            "t-debt",
            "11110000000000000000000000000001",
            "0000000000000001",
            "normal-size-span-request",
            BASE_MS,
        );
        let one_span_frame_len = encode_otel_wal_frame(&OtelWalRecord::Spans {
            seq: 1,
            wal_gen: 1,
            wal_writer_epoch: 1,
            spans: vec![sample_span],
        })
        .unwrap()
        .len() as u64;

        // WAL cap fits 2 normal requests, NOT 3 (so after 2 requests < 1 request remains!).
        let wal_cap = one_span_frame_len * 2 + one_span_frame_len / 2;
        let cfg = OtelStoreConfig {
            flush_spans_threshold: 100,
            flush_metrics_threshold: 100,
            max_buffered_spans: 100,
            max_buffered_metrics: 100,
            flush_interval_secs: 3600,
            max_wal_bytes: wal_cap,
            ..OtelStoreConfig::default()
        };
        let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();

        // 1. Fill WAL with 2 normal-size span requests so < 1 normal request fits in remaining cap.
        for i in 1..=2u64 {
            store
                .buffer_spans(vec![mk_tenant_span(
                    "t-debt",
                    &format!("1111000000000000000000000000000{i}"),
                    &format!("000000000000000{i}"),
                    "normal-size-span-request",
                    BASE_MS + i as i64 * 10,
                )])
                .unwrap();
        }
        assert!(
            wal_cap - store.wal_size_bytes() < one_span_frame_len,
            "WAL must have less than 1 normal request of headroom"
        );

        // 2. Inject one-shot pre-rename rotation failure and commit the pending batches (emptying
        //    both queues while leaving WAL at cap with unresolved rotation debt!).
        store
            .wal
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .fail_next_rotation_clone = true;
        let flush_err = store.flush().unwrap_err();
        assert!(flush_err.to_string().contains("pre-rename descriptor clone"));
        assert_eq!(store.buffered_counts(), (0, 0), "queues are now empty");
        assert!(
            store.wal_rotation_pending(),
            "unresolved rotation debt MUST be tracked independently of empty queues"
        );

        // 3. Inject a 2nd consecutive pre-rename failure -> next normal-size request retries
        //    empty-queue rotation, fails a 2nd time -> persistent debt MUST surface in health!
        store
            .wal
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .fail_next_rotation_clone = true;
        let cap_err = store
            .buffer_spans(vec![mk_tenant_span(
                "t-debt",
                "11110000000000000000000000000003",
                "0000000000000003",
                "normal-size-span-request",
                BASE_MS + 30,
            )])
            .unwrap_err();
        assert!(cap_err.to_string().contains("WAL byte cap exceeded"));
        assert!(!store.is_wal_healthy());
        assert!(store
            .wal_health_error()
            .as_deref()
            .is_some_and(|e| e.contains("persistent OTel WAL rotation debt")));

        // 4. Storage recovers (`fail_next_rotation_clone` is now false). Next EQUAL-SIZE normal
        //    request MUST trigger empty-queue rotation recovery and SUCCEED WITHOUT RESTART!
        assert_eq!(
            store
                .buffer_spans(vec![mk_tenant_span(
                    "t-debt",
                    "11110000000000000000000000000003",
                    "0000000000000003",
                    "normal-size-span-request",
                    BASE_MS + 30,
                )])
                .unwrap(),
            1
        );
        assert!(
            !store.wal_rotation_pending(),
            "rotation debt must clear once empty-queue rotation succeeds"
        );
        assert!(
            store.is_wal_healthy(),
            "WAL health must recover automatically once rotation debt clears"
        );

        // 5. Exercise the exact same recovery path for `buffer_metrics` too!
        store.flush().unwrap();
        assert_eq!(store.wal_size_bytes(), 0);
        // Fill WAL with metrics until < 1 normal metric frame remains, fail rotation once, recover.
        let mut admitted_metrics = 0u64;
        for j in 1..=20u64 {
            let pt = mk_tenant_metric(
                "t-debt",
                "normal.size.metric.request.payload",
                BASE_MS + 100 + j as i64 * 10,
                j as f64,
            );
            let est_len = encode_otel_wal_frame(&OtelWalRecord::Metrics {
                seq: j,
                wal_gen: 1,
                wal_writer_epoch: 1,
                points: vec![pt.clone()],
            })
            .unwrap()
            .len() as u64;
            if store.wal_size_bytes() + est_len > wal_cap {
                break;
            }
            store.buffer_metrics(vec![pt]).unwrap();
            admitted_metrics += 1;
        }
        assert!(admitted_metrics >= 1);
        store
            .wal
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .fail_next_rotation_clone = true;
        assert!(store.flush().is_err());
        assert_eq!(store.buffered_counts(), (0, 0));
        assert!(store.wal_rotation_pending());

        // Storage recovered -> next normal metric request triggers empty-queue rotation and succeeds!
        assert_eq!(
            store
                .buffer_metrics(vec![mk_tenant_metric(
                    "t-debt",
                    "normal.size.metric.request.payload",
                    BASE_MS + 500,
                    999.0,
                )])
                .unwrap(),
            1
        );
        assert!(!store.wal_rotation_pending());
        assert!(store.is_wal_healthy());

        // Reopen cleanly and verify every acknowledged span & metric survived with zero duplicates.
        drop(store);
        let reopened = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
        assert_eq!(
            reopened
                .scan_spans_for_tenant(Some("t-debt"), None, None, 100)
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            reopened
                .scan_metrics_for_tenant(Some("t-debt"), None, None, 100)
                .unwrap()
                .len(),
            (admitted_metrics + 1) as usize
        );
    }

    #[test]
    fn astra_r3_r2_02_rollback_and_return_to_head_reused_wal_seq_1_spans_and_metrics() {
        // Helper producing an exact wire-format `v2.6.0-rc.16`/`rc.17` WAL frame (NO `wal_gen`
        // and NO `wal_writer_epoch` JSON fields) wrapped in the 12-byte OTEL_WAL_MAGIC + len + CRC32C header.
        fn encode_raw_legacy_wal_payload(payload: &[u8]) -> Vec<u8> {
            let crc = crc32c(payload);
            let mut out = Vec::with_capacity(12 + payload.len());
            out.extend_from_slice(&OTEL_WAL_MAGIC);
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(payload);
            out
        }

        let cfg = OtelStoreConfig {
            flush_spans_threshold: 100,
            flush_metrics_threshold: 100,
            flush_interval_secs: 3600,
            ..OtelStoreConfig::default()
        };

        // --- Subtest A: HEAD flush -> empty rotated WAL -> rollback to rc.16/rc.17 writing seq=1 & seq=2 -> return to HEAD ---
        {
            let tmp = tempfile::tempdir().unwrap();
            let span_a = mk_tenant_span(
                "t-r2-02",
                "11110000000000000000000000000001",
                "0000000000000001",
                "head-span-a",
                BASE_MS,
            );
            let metric_a = mk_tenant_metric("t-r2-02", "head.metric.a", BASE_MS, 10.0);

            {
                let store =
                    OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
                store.buffer_spans(vec![span_a.clone()]).unwrap();
                store.buffer_metrics(vec![metric_a.clone()]).unwrap();
                store.flush().unwrap();
                assert_eq!(store.wal_size_bytes(), 0, "WAL should be empty after flush");
            }

            let sman: SpanManifest =
                read_manifest_or_default(&tmp.path().join("otel/spans/manifest.json")).unwrap();
            let mman: MetricManifest =
                read_manifest_or_default(&tmp.path().join("otel/metrics/manifest.json")).unwrap();
            assert!(
                sman.committed_wal_seq_through >= 1 && sman.wal_writer_epoch >= 1,
                "HEAD manifest must record committed_wal_seq_through>=1 and wal_writer_epoch>=1: {sman:?}"
            );
            assert!(
                mman.committed_wal_seq_through >= 1 && mman.wal_writer_epoch >= 1,
                "HEAD metric manifest must record committed_wal_seq_through>=1 and wal_writer_epoch>=1: {mman:?}"
            );

            // Simulate rollback to legacy rc.16/rc.17: opens the empty WAL, starts at seq=1,
            // writes acknowledged frames without `wal_gen`/`wal_writer_epoch`, and crashes
            // without touching manifests!
            let span_b = mk_tenant_span(
                "t-r2-02",
                "22220000000000000000000000000002",
                "0000000000000002",
                "legacy-reused-seq1-span-b",
                BASE_MS + 100,
            );
            let span_c = mk_tenant_span(
                "t-r2-02",
                "33330000000000000000000000000003",
                "0000000000000003",
                "legacy-seq2-span-c",
                BASE_MS + 200,
            );
            let metric_b = mk_tenant_metric("t-r2-02", "legacy.reused.seq1.metric.b", BASE_MS + 100, 20.0);
            let metric_c = mk_tenant_metric("t-r2-02", "legacy.seq2.metric.c", BASE_MS + 200, 30.0);

            let legacy_sp1 = serde_json::to_vec(&json!({ "Spans": { "seq": 1, "spans": [span_b] } })).unwrap();
            let legacy_mt1 = serde_json::to_vec(&json!({ "Metrics": { "seq": 1, "points": [metric_b] } })).unwrap();
            let legacy_sp2 = serde_json::to_vec(&json!({ "Spans": { "seq": 2, "spans": [span_c] } })).unwrap();
            let legacy_mt2 = serde_json::to_vec(&json!({ "Metrics": { "seq": 2, "points": [metric_c] } })).unwrap();

            let wal_path = tmp
                .path()
                .join("otel")
                .join(OTEL_WAL_DIR_NAME)
                .join(OTEL_WAL_FILE_NAME);
            let mut raw_wal = Vec::new();
            raw_wal.extend_from_slice(&encode_raw_legacy_wal_payload(&legacy_sp1));
            raw_wal.extend_from_slice(&encode_raw_legacy_wal_payload(&legacy_mt1));
            raw_wal.extend_from_slice(&encode_raw_legacy_wal_payload(&legacy_sp2));
            raw_wal.extend_from_slice(&encode_raw_legacy_wal_payload(&legacy_mt2));
            fs::write(&wal_path, &raw_wal).unwrap();

            // Return to HEAD: MUST replay BOTH reused seq=1 frames AND seq=2 frames!
            let reopened =
                OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            assert!(reopened.is_recovery_healthy());
            let spans = reopened
                .scan_spans_for_tenant(Some("t-r2-02"), None, None, 100)
                .unwrap();
            let mut span_names: Vec<String> = spans.into_iter().map(|s| s.span_name).collect();
            span_names.sort();
            assert_eq!(
                span_names,
                vec![
                    "head-span-a",
                    "legacy-reused-seq1-span-b",
                    "legacy-seq2-span-c",
                ],
                "reused legacy WAL seq=1 span MUST NOT be silently skipped on return to HEAD"
            );

            let metrics = reopened
                .scan_metrics_for_tenant(Some("t-r2-02"), None, None, 100)
                .unwrap();
            let mut metric_names: Vec<String> = metrics.into_iter().map(|m| m.metric_name).collect();
            metric_names.sort();
            assert_eq!(
                metric_names,
                vec![
                    "head.metric.a",
                    "legacy.reused.seq1.metric.b",
                    "legacy.seq2.metric.c",
                ],
                "reused legacy WAL seq=1 metric MUST NOT be silently skipped on return to HEAD"
            );
            drop(reopened);

            // Second reopen confirms zero duplicates AND exact 3 spans / 3 metrics.
            let reopened2 =
                OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            assert_eq!(
                reopened2
                    .scan_spans_for_tenant(Some("t-r2-02"), None, None, 100)
                    .unwrap()
                    .len(),
                3
            );
            assert_eq!(
                reopened2
                    .scan_metrics_for_tenant(Some("t-r2-02"), None, None, 100)
                    .unwrap()
                    .len(),
                3
            );
            drop(reopened2);

            // --- Subtest B: Duplicate legacy seq=1 frame alongside genuinely new legacy seq=1 frame ---
            // Re-injecting an ALREADY committed span/metric at legacy seq=1 MUST deduplicate the
            // duplicate while STILL preserving a distinct new legacy seq=1 span & metric!
            let span_d = mk_tenant_span(
                "t-r2-02",
                "44440000000000000000000000000004",
                "0000000000000004",
                "legacy-post-checkpoint-seq1-span-d",
                BASE_MS + 300,
            );
            let metric_d = mk_tenant_metric(
                "t-r2-02",
                "legacy.post.checkpoint.seq1.metric.d",
                BASE_MS + 300,
                40.0,
            );
            let mut wal2 = Vec::new();
            wal2.extend_from_slice(&encode_raw_legacy_wal_payload(
                &serde_json::to_vec(&json!({ "Spans": { "seq": 1, "spans": [span_a] } })).unwrap(),
            ));
            wal2.extend_from_slice(&encode_raw_legacy_wal_payload(
                &serde_json::to_vec(&json!({ "Metrics": { "seq": 1, "points": [metric_a] } }))
                    .unwrap(),
            ));
            wal2.extend_from_slice(&encode_raw_legacy_wal_payload(
                &serde_json::to_vec(&json!({ "Spans": { "seq": 1, "spans": [span_d] } })).unwrap(),
            ));
            wal2.extend_from_slice(&encode_raw_legacy_wal_payload(
                &serde_json::to_vec(&json!({ "Metrics": { "seq": 1, "points": [metric_d] } }))
                    .unwrap(),
            ));
            fs::write(&wal_path, &wal2).unwrap();

            let reopened3 =
                OtelStore::open_under_data_dir_with_config(tmp.path(), cfg).unwrap();
            let spans3 = reopened3
                .scan_spans_for_tenant(Some("t-r2-02"), None, None, 100)
                .unwrap();
            assert_eq!(
                spans3.len(),
                4,
                "duplicate legacy seq=1 span must be deduped while new legacy seq=1 span survives"
            );
            assert!(spans3
                .iter()
                .any(|s| s.span_name == "legacy-post-checkpoint-seq1-span-d"));
            let metrics3 = reopened3
                .scan_metrics_for_tenant(Some("t-r2-02"), None, None, 100)
                .unwrap();
            assert_eq!(
                metrics3.len(),
                4,
                "duplicate legacy seq=1 metric must be deduped while new legacy seq=1 metric survives"
            );
            assert!(metrics3
                .iter()
                .any(|m| m.metric_name == "legacy.post.checkpoint.seq1.metric.d"));
        }
    }

    #[test]
    fn astra_r3_r2_06_restart_with_persisted_pending_gdpr_remote_deletes_drains_before_publish() {
        struct DeleteFaultRecorderStore {
            inner: InMemoryObjectStore,
            fail_deletes: AtomicBool,
            recorded_puts: Mutex<Vec<String>>,
        }
        impl DeleteFaultRecorderStore {
            fn new() -> Self {
                Self {
                    inner: InMemoryObjectStore::new(),
                    fail_deletes: AtomicBool::new(false),
                    recorded_puts: Mutex::new(Vec::new()),
                }
            }
            fn take_recorded_puts(&self) -> Vec<String> {
                std::mem::take(&mut *self.recorded_puts.lock().unwrap())
            }
        }
        impl ObjectStore for DeleteFaultRecorderStore {
            fn head(&self, key: &str) -> StorageResult<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> StorageResult<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> StorageResult<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> StorageResult<ObjectMeta> {
                self.recorded_puts.lock().unwrap().push(key.to_string());
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> StorageResult<ObjectMeta> {
                self.recorded_puts.lock().unwrap().push(key.to_string());
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> StorageResult<()> {
                if self.fail_deletes.load(AtomicOrdering::Acquire) {
                    return Err(crate::storage::StorageError::ObjectStore {
                        backend: "s3",
                        detail: "HTTP 503 injected remote delete failure".into(),
                    });
                }
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> StorageResult<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let pii = "r2-06-restart-pending-delete@example.com";
        let rule = GdprErasureRule {
            rule_id: "r2-06-rule".into(),
            tenant_id: "tenant-a".into(),
            subject_values: vec![pii.to_string()],
            subject_hashes: vec![gdpr_subject_hash(pii)],
            subject_lengths: vec![pii.len()],
            created_at_ms: BASE_MS + 10_000,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };
        let cfg = OtelStoreConfig {
            flush_spans_threshold: 100,
            flush_metrics_threshold: 100,
            flush_interval_secs: 3600,
            ..OtelStoreConfig::default()
        };
        let tmp = tempfile::tempdir().unwrap();
        let remote = Arc::new(DeleteFaultRecorderStore::new());

        // 1. Replicate PII + clean span and metric segments to remote ObjectStore.
        let (orig_span_key, orig_metric_key) = {
            let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone())
                .unwrap()
                .with_object_store(
                    Arc::clone(&remote) as Arc<dyn ObjectStore>,
                    "otel",
                    "node-r2-06",
                );
            let mut sp_pii = mk_tenant_span(
                "tenant-a",
                "aa060000000000000000000000000001",
                "0000000000000001",
                "pii-span",
                BASE_MS,
            );
            sp_pii.attributes.insert("enduser.id".into(), json!(pii));
            let sp_clean = mk_tenant_span(
                "tenant-a",
                "aa060000000000000000000000000002",
                "0000000000000002",
                "clean-span",
                BASE_MS + 10,
            );
            let mut mt_pii = mk_tenant_metric("tenant-a", "pii.metric", BASE_MS, 1.0);
            mt_pii.attributes.insert("user.email".into(), json!(pii));
            let mt_clean = mk_tenant_metric("tenant-a", "clean.metric", BASE_MS + 10, 2.0);
            store.buffer_spans(vec![sp_pii, sp_clean]).unwrap();
            store.buffer_metrics(vec![mt_pii, mt_clean]).unwrap();
            store.flush_and_maintain().unwrap();

            let sman: SpanManifest =
                read_manifest_or_default(&tmp.path().join("otel/spans/manifest.json")).unwrap();
            let mman: MetricManifest =
                read_manifest_or_default(&tmp.path().join("otel/metrics/manifest.json")).unwrap();
            let sp_key = format!("otel/spans/node-r2-06/{}", sman.segments[0].file_name);
            let mt_key = format!("otel/metrics/node-r2-06/{}", mman.segments[0].file_name);
            assert!(remote.head(&sp_key).is_ok());
            assert!(remote.head(&mt_key).is_ok());

            // 2. Fail remote DELETE during GDPR erasure -> persists `pending_gdpr_remote_deletes`
            //    in local manifests and crashes (drop store).
            remote.fail_deletes.store(true, AtomicOrdering::Release);
            let rep = store
                .gdpr_erase_tenant("tenant-a", std::slice::from_ref(&rule))
                .unwrap();
            assert!(!rep.verified_clean);
            (sp_key, mt_key)
        };

        let sman_crash: SpanManifest =
            read_manifest_or_default(&tmp.path().join("otel/spans/manifest.json")).unwrap();
        let mman_crash: MetricManifest =
            read_manifest_or_default(&tmp.path().join("otel/metrics/manifest.json")).unwrap();
        assert!(!sman_crash.pending_gdpr_remote_deletes.is_empty());
        assert!(!mman_crash.pending_gdpr_remote_deletes.is_empty());

        // 3. Detached restart (no remote) MUST still fail closed (cannot drain remote deletes).
        assert!(OtelStore::open_under_data_dir_with_config_and_gdpr(
            tmp.path(),
            cfg.clone(),
            std::slice::from_ref(&rule),
            None,
        )
        .is_err());

        // 4. Restart with remote while remote DELETE STILL fails -> MUST fail closed AND upload
        //    ZERO local `.ospan`/`.ometric` segments during deletion-only recovery!
        remote.take_recorded_puts();
        let still_err = OtelStore::open_under_data_dir_with_config_and_gdpr_with_remote(
            tmp.path(),
            cfg.clone(),
            std::slice::from_ref(&rule),
            None,
            Some((Arc::clone(&remote) as Arc<dyn ObjectStore>, "otel", "node-r2-06")),
        );
        assert!(still_err.is_err());
        let puts_during_failed_boot = remote.take_recorded_puts();
        assert!(
            !puts_during_failed_boot
                .iter()
                .any(|k| k.ends_with(".ospan") || k.ends_with(".ometric")),
            "deletion-only recovery MUST NOT upload local segments on failed boot: {puts_during_failed_boot:?}"
        );

        // 5. Heal remote DELETE -> restart via `open_under_data_dir_with_config_and_gdpr_with_remote`:
        //    MUST drain persisted `pending_gdpr_remote_deletes` WITHOUT uploading segments during
        //    boot scrub, verify clean, and enable full publication ONLY AFTER `verified_clean == true`!
        remote.fail_deletes.store(false, AtomicOrdering::Release);
        remote.take_recorded_puts();
        let recovered = OtelStore::open_under_data_dir_with_config_and_gdpr_with_remote(
            tmp.path(),
            cfg.clone(),
            std::slice::from_ref(&rule),
            None,
            Some((Arc::clone(&remote) as Arc<dyn ObjectStore>, "otel", "node-r2-06")),
        )
        .unwrap();
        let puts_during_boot = remote.take_recorded_puts();
        assert!(
            !puts_during_boot
                .iter()
                .any(|k| k.ends_with(".ospan") || k.ends_with(".ometric")),
            "deletion-only recovery MUST NOT upload local segments before verified_clean: {puts_during_boot:?}"
        );
        assert!(
            recovered.is_remote_publish_enabled(),
            "remote publication must be enabled after verified_clean boot recovery"
        );
        assert!(matches!(
            remote.head(&orig_span_key),
            Err(crate::storage::StorageError::NotFound { .. })
        ));
        assert!(matches!(
            remote.head(&orig_metric_key),
            Err(crate::storage::StorageError::NotFound { .. })
        ));
        let sman_clean: SpanManifest =
            read_manifest_or_default(&tmp.path().join("otel/spans/manifest.json")).unwrap();
        let mman_clean: MetricManifest =
            read_manifest_or_default(&tmp.path().join("otel/metrics/manifest.json")).unwrap();
        assert!(sman_clean.pending_gdpr_remote_deletes.is_empty());
        assert!(mman_clean.pending_gdpr_remote_deletes.is_empty());

        // Subsequent flush_and_maintain publishes clean segments cleanly and preserves unrelated rows!
        recovered.flush_and_maintain().unwrap();
        let reader_tmp = tempfile::tempdir().unwrap();
        let reader = OtelStore::open_readonly(reader_tmp.path().join("otel"))
            .unwrap()
            .with_remote_cache_dir(reader_tmp.path().join("cache"));
        reader.sync_from_object_store(remote.as_ref(), "otel").unwrap();
        let synced_spans = reader
            .scan_spans_for_tenant(Some("tenant-a"), None, None, 100)
            .unwrap();
        let synced_metrics = reader
            .scan_metrics_for_tenant(Some("tenant-a"), None, None, 100)
            .unwrap();
        assert_eq!(synced_spans.len(), 1);
        assert_eq!(synced_spans[0].span_name, "clean-span");
        assert_eq!(synced_metrics.len(), 1);
        assert_eq!(synced_metrics[0].metric_name, "clean.metric");
        drop(recovered);

        // 6. Also verify empty `boot_gdpr_rules` still drains persisted `pending_gdpr_remote_deletes`!
        let tmp2 = tempfile::tempdir().unwrap();
        let remote2 = Arc::new(DeleteFaultRecorderStore::new());
        {
            let s2 = OtelStore::open_under_data_dir_with_config(tmp2.path(), cfg.clone())
                .unwrap()
                .with_object_store(
                    Arc::clone(&remote2) as Arc<dyn ObjectStore>,
                    "otel",
                    "node-r2-06-empty-rules",
                );
            let mut sp = mk_tenant_span(
                "tenant-a",
                "aa060000000000000000000000000009",
                "0000000000000009",
                "pii-only",
                BASE_MS,
            );
            sp.attributes.insert("enduser.id".into(), json!(pii));
            s2.buffer_spans(vec![sp]).unwrap();
            s2.flush_and_maintain().unwrap();
            remote2.fail_deletes.store(true, AtomicOrdering::Release);
            assert!(
                !s2.gdpr_erase_tenant("tenant-a", std::slice::from_ref(&rule))
                    .unwrap()
                    .verified_clean
            );
        }
        remote2.fail_deletes.store(false, AtomicOrdering::Release);
        let recovered2 = OtelStore::open_under_data_dir_with_config_and_gdpr_with_remote(
            tmp2.path(),
            cfg,
            &[],
            None,
            Some((
                Arc::clone(&remote2) as Arc<dyn ObjectStore>,
                "otel",
                "node-r2-06-empty-rules",
            )),
        )
        .unwrap();
        assert!(recovered2.is_remote_publish_enabled());
        let sman2: SpanManifest =
            read_manifest_or_default(&tmp2.path().join("otel/spans/manifest.json")).unwrap();
        assert!(sman2.pending_gdpr_remote_deletes.is_empty());
    }

    #[test]
    fn astra_r3_r2_07_ambiguous_manifest_put_recovers_without_restart_and_rejects_foreign_write() {
        struct AmbiguousManifestPutStore {
            inner: InMemoryObjectStore,
            lose_next_final_manifest_put: AtomicBool,
            lost_puts_injected: AtomicU64,
        }
        impl AmbiguousManifestPutStore {
            fn new() -> Self {
                Self {
                    inner: InMemoryObjectStore::new(),
                    lose_next_final_manifest_put: AtomicBool::new(false),
                    lost_puts_injected: AtomicU64::new(0),
                }
            }
        }
        impl ObjectStore for AmbiguousManifestPutStore {
            fn head(&self, key: &str) -> StorageResult<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> StorageResult<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> StorageResult<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> StorageResult<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> StorageResult<ObjectMeta> {
                // Only inject lost response on FINAL manifest commits (empty `inflight_upload_keys`)
                // so we deterministically exercise final manifest PUT ambiguity!
                let is_final_manifest = key.contains("/manifests/")
                    && serde_json::from_slice::<RemoteOtelNodeManifest>(data)
                        .map(|m| m.inflight_upload_keys.is_empty())
                        .unwrap_or(false);
                let meta = self.inner.put_if_match(key, data, expected_etag)?;
                if is_final_manifest
                    && self
                        .lose_next_final_manifest_put
                        .swap(false, AtomicOrdering::AcqRel)
                {
                    self.lost_puts_injected.fetch_add(1, AtomicOrdering::AcqRel);
                    return Err(crate::storage::StorageError::ObjectStore {
                        backend: "s3",
                        detail: "TCP connection reset after remote manifest commit (E1 -> E2)".into(),
                    });
                }
                Ok(meta)
            }
            fn delete(&self, key: &str) -> StorageResult<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> StorageResult<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let remote = Arc::new(AmbiguousManifestPutStore::new());
        let cfg = OtelStoreConfig {
            flush_spans_threshold: 100,
            flush_metrics_threshold: 100,
            flush_interval_secs: 3600,
            ..OtelStoreConfig::default()
        };
        let store = OtelStore::open_under_data_dir_with_config(tmp.path(), cfg)
            .unwrap()
            .with_object_store(
                Arc::clone(&remote) as Arc<dyn ObjectStore>,
                "otel",
                "node-r2-07",
            );

        // 1. Baseline flush publishes E1.
        store
            .buffer_spans(vec![mk_tenant_span(
                "t-r2-07",
                "aa070000000000000000000000000001",
                "0000000000000001",
                "span-1",
                BASE_MS,
            )])
            .unwrap();
        store.flush_and_maintain().unwrap();
        let etag1 = remote.head("otel/manifests/node-r2-07.json").unwrap().etag;

        // 2. Case A: Lost HTTP response on E1 -> E2 while read-back succeeds immediately!
        store
            .buffer_spans(vec![mk_tenant_span(
                "t-r2-07",
                "aa070000000000000000000000000002",
                "0000000000000002",
                "span-2",
                BASE_MS + 10,
            )])
            .unwrap();
        remote
            .lose_next_final_manifest_put
            .store(true, AtomicOrdering::Release);
        store.flush_and_maintain().unwrap();
        assert_eq!(remote.lost_puts_injected.load(AtomicOrdering::Acquire), 1);
        let etag2 = remote.head("otel/manifests/node-r2-07.json").unwrap().etag;
        assert_ne!(etag1, etag2);

        // Next flush MUST continue advancing E2 -> E3 without restart!
        store
            .buffer_spans(vec![mk_tenant_span(
                "t-r2-07",
                "aa070000000000000000000000000003",
                "0000000000000003",
                "span-3",
                BASE_MS + 20,
            )])
            .unwrap();
        store.flush_and_maintain().unwrap();
        let etag3 = remote.head("otel/manifests/node-r2-07.json").unwrap().etag;
        assert_ne!(etag2, etag3);

        // 3. Case B: Lost HTTP response AND read-back ALSO fails during network outage, followed
        //    by another local flush advancing local `span_generation` BEFORE network heals!
        let tmp_b = tempfile::tempdir().unwrap();
        struct OutageAfterCommitStore {
            inner: InMemoryObjectStore,
            arm_outage_on_next_final_put: AtomicBool,
            outage_active: AtomicBool,
        }
        impl ObjectStore for OutageAfterCommitStore {
            fn head(&self, key: &str) -> StorageResult<ObjectMeta> {
                if self.outage_active.load(AtomicOrdering::Acquire) && key.contains("/manifests/") {
                    return Err(crate::storage::StorageError::ObjectStore {
                        backend: "s3",
                        detail: "network down during read-back".into(),
                    });
                }
                self.inner.head(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> StorageResult<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> StorageResult<Vec<u8>> {
                if self.outage_active.load(AtomicOrdering::Acquire) && key.contains("/manifests/") {
                    return Err(crate::storage::StorageError::ObjectStore {
                        backend: "s3",
                        detail: "network down during read-back".into(),
                    });
                }
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> StorageResult<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> StorageResult<ObjectMeta> {
                let is_final = key.contains("/manifests/")
                    && serde_json::from_slice::<RemoteOtelNodeManifest>(data)
                        .map(|m| m.inflight_upload_keys.is_empty())
                        .unwrap_or(false);
                let meta = self.inner.put_if_match(key, data, expected_etag)?;
                if is_final
                    && self
                        .arm_outage_on_next_final_put
                        .swap(false, AtomicOrdering::AcqRel)
                {
                    self.outage_active.store(true, AtomicOrdering::Release);
                    return Err(crate::storage::StorageError::ObjectStore {
                        backend: "s3",
                        detail: "connection dropped right after commit + network outage began".into(),
                    });
                }
                Ok(meta)
            }
            fn delete(&self, key: &str) -> StorageResult<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> StorageResult<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let remote_b = Arc::new(OutageAfterCommitStore {
            inner: InMemoryObjectStore::new(),
            arm_outage_on_next_final_put: AtomicBool::new(false),
            outage_active: AtomicBool::new(false),
        });
        let store_b = OtelStore::open_under_data_dir_with_config(
            tmp_b.path(),
            OtelStoreConfig {
                flush_spans_threshold: 100,
                flush_metrics_threshold: 100,
                flush_interval_secs: 3600,
                ..OtelStoreConfig::default()
            },
        )
        .unwrap()
        .with_object_store(
            Arc::clone(&remote_b) as Arc<dyn ObjectStore>,
            "otel",
            "node-r2-07-b",
        );

        store_b
            .buffer_spans(vec![mk_tenant_span(
                "t-r2-07b",
                "bb070000000000000000000000000001",
                "0000000000000001",
                "b-span-1",
                BASE_MS,
            )])
            .unwrap();
        store_b.flush_and_maintain().unwrap();

        // Commit #2 succeeds remotely, drops response, AND starts outage so read-back ALSO fails!
        store_b
            .buffer_spans(vec![mk_tenant_span(
                "t-r2-07b",
                "bb070000000000000000000000000002",
                "0000000000000002",
                "b-span-2",
                BASE_MS + 10,
            )])
            .unwrap();
        remote_b
            .arm_outage_on_next_final_put
            .store(true, AtomicOrdering::Release);
        assert!(
            store_b.flush_and_maintain().is_err(),
            "flush_and_maintain must report error during outage"
        );
        // Advance local manifest with Commit #3 while outage is STILL active!
        store_b
            .buffer_spans(vec![mk_tenant_span(
                "t-r2-07b",
                "bb070000000000000000000000000003",
                "0000000000000003",
                "b-span-3",
                BASE_MS + 20,
            )])
            .unwrap();
        store_b.flush().unwrap();

        // Network heals -> WITHOUT RESTART, `flush_and_maintain()` MUST adopt E2 from
        // `pending_ambiguous_manifest` and publish Commit #3 cleanly!
        remote_b.outage_active.store(false, AtomicOrdering::Release);
        store_b.flush_and_maintain().unwrap();

        let reader_tmp = tempfile::tempdir().unwrap();
        let reader = OtelStore::open_readonly(reader_tmp.path().join("otel"))
            .unwrap()
            .with_remote_cache_dir(reader_tmp.path().join("cache"));
        reader
            .sync_from_object_store(remote_b.as_ref(), "otel")
            .unwrap();
        assert_eq!(
            reader
                .scan_spans_for_tenant(Some("t-r2-07b"), None, None, 100)
                .unwrap()
                .len(),
            3,
            "all 3 spans must replicate cleanly after ambiguous PUT + outage recovery without restart"
        );

        // 4. Case C: Genuine foreign writer modifies remote manifest -> MUST still REJECT with CAS conflict!
        let mkey = "otel/manifests/node-r2-07-b.json";
        let cur_meta = remote_b.head(mkey).unwrap();
        let mut foreign_manifest: RemoteOtelNodeManifest =
            serde_json::from_slice(&remote_b.get_all(mkey).unwrap()).unwrap();
        foreign_manifest.gdpr_erasure_epoch += 1;
        foreign_manifest.span_segments.clear();
        let foreign_etag = remote_b
            .put_if_match(
                mkey,
                &serde_json::to_vec(&foreign_manifest).unwrap(),
                Some(&cur_meta.etag),
            )
            .unwrap()
            .etag;

        store_b
            .buffer_spans(vec![mk_tenant_span(
                "t-r2-07b",
                "bb070000000000000000000000000004",
                "0000000000000004",
                "b-span-4",
                BASE_MS + 30,
            )])
            .unwrap();
        let cas_err = store_b.flush_and_maintain().unwrap_err();
        assert!(
            cas_err.to_string().contains("CAS conflict"),
            "genuine foreign manifest modification MUST still fail with CAS conflict, got: {cas_err:#}"
        );
        assert_eq!(
            remote_b.head(mkey).unwrap().etag,
            foreign_etag,
            "foreign manifest must remain untouched"
        );
    }

    #[test]
    fn astra_r3_r2_08_unlisted_and_inflight_remote_segment_preserves_unrelated_rows() {
        let pii = "r2-08-inflight-pii@example.com";
        let rule = GdprErasureRule {
            rule_id: "r2-08-rule".into(),
            tenant_id: "tenant-a".into(),
            subject_values: vec![pii.to_string()],
            subject_hashes: vec![gdpr_subject_hash(pii)],
            subject_lengths: vec![pii.len()],
            created_at_ms: BASE_MS + 10_000,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };

        // --- Subtest A: Unlisted remote segment containing [1 matching PII + 1 unrelated clean] ---
        // Simulates a publisher paused between object PUT and manifest PUT!
        {
            let tmp = tempfile::tempdir().unwrap();
            let scratch = OtelStore::open_under_data_dir(tmp.path()).unwrap();

            let mut sp_pii = mk_tenant_span(
                "tenant-a",
                "cc080000000000000000000000000001",
                "0000000000000001",
                "inflight-pii-span",
                BASE_MS,
            );
            sp_pii.attributes.insert("enduser.id".into(), json!(pii));
            let sp_clean = mk_tenant_span(
                "tenant-a",
                "cc080000000000000000000000000002",
                "0000000000000002",
                "inflight-unrelated-clean-span",
                BASE_MS + 10,
            );
            let sp_meta = scratch
                .write_span_segment_file(vec![sp_pii, sp_clean])
                .unwrap();
            let sp_bytes = fs::read(scratch.spans_dir.join(&sp_meta.file_name)).unwrap();

            let mut mt_pii = mk_tenant_metric("tenant-a", "inflight.pii.metric", BASE_MS, 1.0);
            mt_pii.attributes.insert("user.email".into(), json!(pii));
            let mt_clean =
                mk_tenant_metric("tenant-a", "inflight.unrelated.clean.metric", BASE_MS + 10, 42.0);
            let mt_meta = scratch
                .write_metric_segment_file(vec![mt_pii, mt_clean])
                .unwrap();
            let mt_bytes = fs::read(scratch.metrics_dir.join(&mt_meta.file_name)).unwrap();

            let remote = Arc::new(InMemoryObjectStore::new());
            let sp_key = format!("otel/spans/node-b/{}", sp_meta.file_name);
            let mt_key = format!("otel/metrics/node-b/{}", mt_meta.file_name);
            remote.put(&sp_key, &sp_bytes).unwrap();
            remote.put(&mt_key, &mt_bytes).unwrap();

            // Node A runs remote GDPR erasure while Node B is paused before manifest PUT!
            let rep = gdpr_erase_remote_otel_objects(
                remote.as_ref(),
                "otel",
                "tenant-a",
                std::slice::from_ref(&rule),
                None,
            )
            .unwrap();
            assert!(rep.verified_clean, "errors={:?}", rep.errors);
            assert_eq!(rep.span_segments_rewritten, 1);
            assert_eq!(rep.metric_segments_rewritten, 1);
            assert_eq!(
                rep.remote_objects_deleted, 0,
                "mixed unlisted remote segments MUST be rewritten in place, NOT deleted"
            );
            assert!(remote.head(&sp_key).is_ok(), "span object must still exist");
            assert!(remote.head(&mt_key).is_ok(), "metric object must still exist");

            // Node B now resumes and publishes its manifest referencing the uploaded filenames!
            let node_b_manifest = RemoteOtelNodeManifest {
                version: OTEL_MANIFEST_VERSION,
                node_id: "node-b".into(),
                updated_at_ms: BASE_MS + 100,
                span_generation: 1,
                metric_generation: 1,
                span_segments: vec![sp_meta],
                metric_segments: vec![mt_meta],
                gdpr_erasure_epoch: 0,
                pending_gdpr_remote_deletes: Vec::new(),
                inflight_upload_keys: Vec::new(),
            };
            remote
                .put(
                    "otel/manifests/node-b.json",
                    &serde_json::to_vec(&node_b_manifest).unwrap(),
                )
                .unwrap();

            // Reader syncs Node B's manifest -> unrelated clean rows MUST survive intact with ZERO PII!
            let reader_tmp = tempfile::tempdir().unwrap();
            let reader = OtelStore::open_readonly(reader_tmp.path().join("otel"))
                .unwrap()
                .with_remote_cache_dir(reader_tmp.path().join("cache"));
            reader.sync_from_object_store(remote.as_ref(), "otel").unwrap();
            let spans = reader
                .scan_spans_for_tenant(Some("tenant-a"), None, None, 100)
                .unwrap();
            assert_eq!(spans.len(), 1);
            assert_eq!(spans[0].span_name, "inflight-unrelated-clean-span");
            assert!(!serde_json::to_string(&spans).unwrap().contains(pii));

            let metrics = reader
                .scan_metrics_for_tenant(Some("tenant-a"), None, None, 100)
                .unwrap();
            assert_eq!(metrics.len(), 1);
            assert_eq!(metrics[0].metric_name, "inflight.unrelated.clean.metric");
            assert!(!serde_json::to_string(&metrics).unwrap().contains(pii));
        }

        // --- Subtest B: Modern HEAD publisher paused at BOTH upload-intent windows ---
        // B1: Paused AFTER segment PUT, BEFORE final manifest PUT -> sweep rewrites in place,
        //     fences publisher via manifest CAS, and publisher does NOT delete the clean rewrite!
        {
            let tmp = tempfile::tempdir().unwrap();
            let remote = Arc::new(InMemoryObjectStore::new());
            let store = Arc::new(
                OtelStore::open_under_data_dir_with_config(
                    tmp.path(),
                    OtelStoreConfig {
                        flush_spans_threshold: 100,
                        flush_metrics_threshold: 100,
                        flush_interval_secs: 3600,
                        ..OtelStoreConfig::default()
                    },
                )
                .unwrap()
                .with_object_store(
                    Arc::clone(&remote) as Arc<dyn ObjectStore>,
                    "otel",
                    "node-b-modern-1",
                ),
            );
            let mut sp_pii = mk_tenant_span(
                "tenant-a",
                "dd080000000000000000000000000001",
                "0000000000000001",
                "modern-pii",
                BASE_MS,
            );
            sp_pii.attributes.insert("enduser.id".into(), json!(pii));
            let sp_clean = mk_tenant_span(
                "tenant-a",
                "dd080000000000000000000000000002",
                "0000000000000002",
                "modern-clean",
                BASE_MS + 10,
            );
            store.buffer_spans(vec![sp_pii, sp_clean]).unwrap();

            let pause = FlushPauseHook::new();
            *store.pause_before_remote_manifest_put.lock().unwrap() = Some(Arc::clone(&pause));
            let worker_store = Arc::clone(&store);
            let pub_thread = std::thread::spawn(move || worker_store.flush_and_maintain());
            pause.wait_until_paused();

            // Sweep runs while publisher holds upload-intent manifest & has uploaded the raw segment!
            let rep = gdpr_erase_remote_otel_objects(
                remote.as_ref(),
                "otel",
                "tenant-a",
                std::slice::from_ref(&rule),
                None,
            )
            .unwrap();
            assert!(rep.verified_clean, "errors={:?}", rep.errors);
            assert_eq!(rep.span_segments_rewritten, 1);

            pause.resume();
            let pub_res = pub_thread.join().unwrap();
            assert!(
                pub_res.is_err(),
                "publisher final manifest CAS must be fenced after concurrent GDPR sweep"
            );

            // Re-verify: remote segment STILL exists (clean rewrite preserved!) and has ZERO PII!
            let span_objs = remote.list_prefix("otel/spans/node-b-modern-1/").unwrap();
            assert_eq!(span_objs.len(), 1);
            let check_tmp = tempfile::tempdir().unwrap();
            let dl_path = check_tmp.path().join("check.ospan");
            remote.download_to_path(&span_objs[0].key, &dl_path).unwrap();
            let (_, rows) = read_span_segment_rows_from_file(&dl_path).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].span_name, "modern-clean");
        }

        // B2: Paused AFTER upload-intent CAS, BEFORE segment PUT -> sweep fences manifest CAS;
        //     when publisher resumes and uploads raw segment, final manifest CAS fails and
        //     publisher IMMEDIATELY deletes its uncommitted raw upload -> ZERO PII leak!
        {
            let tmp = tempfile::tempdir().unwrap();
            let remote = Arc::new(InMemoryObjectStore::new());
            let store = Arc::new(
                OtelStore::open_under_data_dir_with_config(
                    tmp.path(),
                    OtelStoreConfig {
                        flush_spans_threshold: 100,
                        flush_metrics_threshold: 100,
                        flush_interval_secs: 3600,
                        ..OtelStoreConfig::default()
                    },
                )
                .unwrap()
                .with_object_store(
                    Arc::clone(&remote) as Arc<dyn ObjectStore>,
                    "otel",
                    "node-b-modern-2",
                ),
            );
            let mut sp_pii = mk_tenant_span(
                "tenant-a",
                "ee080000000000000000000000000001",
                "0000000000000001",
                "pre-put-pii",
                BASE_MS,
            );
            sp_pii.attributes.insert("enduser.id".into(), json!(pii));
            store.buffer_spans(vec![sp_pii]).unwrap();

            let pause = FlushPauseHook::new();
            *store.pause_before_remote_segment_put.lock().unwrap() = Some(Arc::clone(&pause));
            let worker_store = Arc::clone(&store);
            let pub_thread = std::thread::spawn(move || worker_store.flush_and_maintain());
            pause.wait_until_paused();

            let rep = gdpr_erase_remote_otel_objects(
                remote.as_ref(),
                "otel",
                "tenant-a",
                std::slice::from_ref(&rule),
                None,
            )
            .unwrap();
            assert!(rep.verified_clean, "errors={:?}", rep.errors);

            pause.resume();
            let pub_res = pub_thread.join().unwrap();
            assert!(
                pub_res.is_err(),
                "publisher must be rejected by manifest CAS after GDPR cleared upload intent"
            );
            assert!(
                remote
                    .list_prefix("otel/spans/node-b-modern-2/")
                    .unwrap()
                    .is_empty(),
                "publisher MUST delete its uncommitted raw PII upload on foreign CAS rejection"
            );
        }
    }

    #[test]
    fn astra_r3_p0_09_admission_fence_and_leftover_tmp_file_inventory() {
        let pii = "r3-p0-09-fence-and-tmp@example.com";
        let rule = GdprErasureRule {
            rule_id: "r3-p0-09-rule".into(),
            tenant_id: "tenant-a".into(),
            subject_values: vec![pii.to_string()],
            subject_hashes: vec![gdpr_subject_hash(pii)],
            subject_lengths: vec![pii.len()],
            created_at_ms: BASE_MS + 10_000,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };
        let cfg = OtelStoreConfig {
            flush_spans_threshold: 100,
            flush_metrics_threshold: 100,
            flush_interval_secs: 3600,
            ..OtelStoreConfig::default()
        };

        // --- Subtest A: Admission fence (`gdpr_commit_gate.read()` held across reserve -> WAL append -> pending) ---
        for test_spans in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let store = Arc::new(
                OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap(),
            );
            let pause = FlushPauseHook::new();
            *store.pause_after_wal_seq_reserve.lock().unwrap() = Some(Arc::clone(&pause));

            let ingest_store = Arc::clone(&store);
            let ingest_thread = std::thread::spawn(move || {
                if test_spans {
                    let mut sp = mk_tenant_span(
                        "tenant-a",
                        "ff090000000000000000000000000001",
                        "0000000000000001",
                        "fenced-pii-span",
                        BASE_MS,
                    );
                    sp.attributes.insert("enduser.id".into(), json!(pii));
                    ingest_store.buffer_spans(vec![sp])
                } else {
                    let mut mt =
                        mk_tenant_metric("tenant-a", "fenced.pii.metric", BASE_MS, 7.0);
                    mt.attributes.insert("user.email".into(), json!(pii));
                    ingest_store.buffer_metrics(vec![mt])
                }
            });

            // Wait until writer has reserved WAL seq and paused BEFORE WAL append / pending insert!
            pause.wait_until_paused();

            let gdpr_done = Arc::new(AtomicBool::new(false));
            let gdpr_done_bg = Arc::clone(&gdpr_done);
            let gdpr_store = Arc::clone(&store);
            let rule_bg = rule.clone();
            let gdpr_thread = std::thread::spawn(move || {
                let rep = gdpr_store
                    .gdpr_erase_tenant("tenant-a", std::slice::from_ref(&rule_bg))
                    .unwrap();
                gdpr_done_bg.store(true, AtomicOrdering::Release);
                rep
            });

            // GDPR MUST block behind the in-flight writer holding `gdpr_commit_gate.read()`!
            std::thread::sleep(std::time::Duration::from_millis(60));
            assert!(
                !gdpr_done.load(AtomicOrdering::Acquire),
                "gdpr_erase_tenant MUST block while writer holds admission fence (test_spans={test_spans})"
            );

            // Resume writer -> completes WAL append + pending insert + drops fence -> GDPR runs and scrubs it!
            pause.resume();
            assert_eq!(ingest_thread.join().unwrap().unwrap(), 1);
            let rep = gdpr_thread.join().unwrap();
            assert!(
                rep.verified_clean,
                "GDPR must scrub the newly-admitted row and verify clean; errors={:?}",
                rep.errors
            );
            if test_spans {
                assert_eq!(rep.pending_spans_dropped, 1);
            } else {
                assert_eq!(rep.pending_metrics_dropped, 1);
            }

            // Flush + reopen -> ZERO PII anywhere!
            store.flush().unwrap();
            assert!(store
                .scan_spans_for_tenant(Some("tenant-a"), None, None, 100)
                .unwrap()
                .is_empty());
            assert!(store
                .scan_metrics_for_tenant(Some("tenant-a"), None, None, 100)
                .unwrap()
                .is_empty());
            drop(store);

            let reopened =
                OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            assert!(reopened
                .scan_spans_for_tenant(Some("tenant-a"), None, None, 100)
                .unwrap()
                .is_empty());
            assert!(reopened
                .scan_metrics_for_tenant(Some("tenant-a"), None, None, 100)
                .unwrap()
                .is_empty());
        }

        // --- Subtest B: Leftover `.tmp` file inventory, fail-closed verification, and cleanup ---
        {
            let tmp = tempfile::tempdir().unwrap();
            let store =
                OtelStore::open_under_data_dir_with_config(tmp.path(), cfg.clone()).unwrap();
            store
                .buffer_spans(vec![mk_tenant_span(
                    "tenant-a",
                    "ff090000000000000000000000000009",
                    "0000000000000009",
                    "clean-span",
                    BASE_MS,
                )])
                .unwrap();
            store.flush().unwrap();

            // Plant leftover `.tmp` artifacts matching `atomic_write_bytes` (`.{name}.tmp.{pid}.{uniq}`),
            // WAL rotation (`.otel.wal.{pid}.{seq}.tmp`), and generic `*.tmp` across all 3 dirs!
            let tmp_files = vec![
                store.spans_dir.join(".ospan_crash.ospan.tmp.99999.1"),
                store.spans_dir.join("manifest.json.tmp"),
                store.metrics_dir.join(".ometric_crash.ometric.tmp.99999.2"),
                store
                    .root_dir
                    .join(OTEL_WAL_DIR_NAME)
                    .join(".otel.wal.99999.3.tmp"),
            ];
            for p in &tmp_files {
                fs::write(p, format!("raw-crash-leftover-containing-{pii}").as_bytes()).unwrap();
            }

            // Direct verification MUST fail closed on leftover `.tmp` files (both with rules AND without rules)!
            let compiled = CompiledGdprRules::compile_for_dir(std::slice::from_ref(&rule), tmp.path());
            let reason = store
                .verify_gdpr_tenant_clean("tenant-a", &compiled, BASE_MS + 20_000)
                .unwrap();
            assert!(
                reason
                    .as_deref()
                    .is_some_and(|r| r.contains("leftover temporary file")),
                "verify_gdpr_tenant_clean MUST fail closed on leftover .tmp files, got {reason:?}"
            );
            let empty_compiled = CompiledGdprRules::compile_for_dir(&[], tmp.path());
            let reason_no_rules = store
                .verify_gdpr_tenant_clean("tenant-a", &empty_compiled, BASE_MS + 20_000)
                .unwrap();
            assert!(
                reason_no_rules
                    .as_deref()
                    .is_some_and(|r| r.contains("leftover temporary file")),
                "verify_gdpr_tenant_clean MUST fail closed on leftover .tmp even without tenant rules, got {reason_no_rules:?}"
            );

            // Running GDPR erasure MUST unlink ALL leftover `.tmp` files and verify clean!
            let rep = store
                .gdpr_erase_tenant("tenant-a", std::slice::from_ref(&rule))
                .unwrap();
            assert!(rep.verified_clean, "errors={:?}", rep.errors);
            assert!(
                rep.local_files_deleted >= tmp_files.len(),
                "expected at least {} deleted .tmp files, got {}",
                tmp_files.len(),
                rep.local_files_deleted
            );
            for p in &tmp_files {
                assert!(!p.exists(), "leftover temp file {} must be deleted", p.display());
            }
            // Valid manifest and clean span remain intact!
            assert_eq!(
                store
                    .scan_spans_for_tenant(Some("tenant-a"), None, None, 100)
                    .unwrap()
                    .len(),
                1
            );
        }
    }

    /// f169: a histogram whose last bound is `+Inf` (Prometheus style, from Vector native metrics)
    /// is accepted, so the WAL frame it is logged in must replay. Frames that v2.7.6 wrote hold
    /// `null` in that place.
    #[test]
    fn f169_non_finite_metric_values_replay_after_a_crash() {
        let point = |name: &str| OtelMetricPoint {
            metric_name: name.to_string(),
            metric_type: "histogram".to_string(),
            service_name: "svc".to_string(),
            host_name: None,
            timestamp_ms: BASE_MS,
            value_f64: f64::NAN,
            count: 3,
            sum: f64::INFINITY,
            unit: String::new(),
            attributes: Map::new(),
            resource_attributes: Map::new(),
            aggregation_temporality: 2,
            bucket_counts: vec![1, 1, 1],
            explicit_bounds: vec![0.5, 1.0, f64::INFINITY],
            tenant_id: "default".to_string(),
        };
        let legacy = serde_json::to_string(&point("legacy")).unwrap();
        assert!(legacy.contains("null"), "{legacy}");
        let read: OtelMetricPoint = serde_json::from_str(&legacy).unwrap();
        assert_eq!((read.value_f64, read.sum), (0.0, 0.0));
        assert_eq!(read.explicit_bounds, [0.5, 1.0]);

        let tmp = tempfile::tempdir().unwrap();
        let cfg = OtelStoreConfig {
            flush_metrics_threshold: 100,
            flush_interval_secs: 3600,
            ..OtelStoreConfig::default()
        };
        let store = OtelStore::open_with_config(tmp.path(), cfg.clone()).unwrap();
        assert_eq!(store.ingest_metrics(vec![point("inf"), point("inf2")]).unwrap(), 2);
        crash_store(store);
        let store = OtelStore::open_with_config(tmp.path(), cfg).unwrap();
        store.flush().unwrap();
        assert_eq!(store.stats().total_metric_points, 2, "acknowledged metrics were lost at replay");
    }
}
