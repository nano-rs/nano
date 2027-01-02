// SPDX-License-Identifier: AGPL-3.0-or-later

//! NanoStore Multi-VM & Single-VM Mirrored In-Memory Hot Tail (Phase 2 — Sub-Second Freshness,
//! `NAN-6224`).
//!
//! Reduces end-to-end search freshness across ALL OCSF classes from `~3-15s` down to sub-second
//! (`~500ms-1s`, tunable down to `250ms`) WITHOUT shrinking object-store flush intervals,
//! amplifying cloud PUTs, or introducing Kafka/NATS/Valkey stream duplication:
//!
//! 1. **Ingest-side bounded [`HotTailRing`]**:
//!    - After WAL fsync, newly buffered rows are frozen on a periodic tick (`NANO_HOT_TAIL_CHUNK_MS`,
//!      default `1000ms`) or row threshold (`NANO_HOT_TAIL_CHUNK_MAX_ROWS`, default `8,192`) into
//!      valid immutable `.seg` chunks tagged with the bucket's stable **`flush_id`**
//!      (`"{node_id}:{ulid}"`) — never `segment_id`, which retries remint and L1->L2 compaction
//!      replaces.
//!    - Strictly capped by `NANO_HOT_TAIL_MAX_BYTES` (cgroup-scaled via `nano-budget`, `64 MiB` on
//!      small nodes up to `256 MiB` on large ingest nodes) and `NANO_HOT_TAIL_MAX_CHUNKS`.
//!    - Committed flushes stay in the ring for `NANO_HOT_TAIL_GRACE_SECS` (`60s`), evicting
//!      committed chunks first before ever touching uncommitted chunks, and tracking recently
//!      evicted committed `flush_id`s so search can detect stale catalog views.
//!    - GDPR erasure immediately purges matching tenant chunks and increments `gdpr_epoch`,
//!      waking all search long-pollers instantly.
//!    - Served over compact binary framing (`NHT1` = magic + header JSON + raw `.seg` bytes +
//!      CRC32; zero base64 inflation) strictly behind `NANO_INTERNAL_CONTROL_TOKEN`.
//!
//! 2. **Search-side bounded [`HotTailMirror`]**:
//!    - Supports BOTH zero-hop in-process direct [`HotTailRing`] attachment (Single-VM / embedded /
//!      Cloudflare Containers fast path) AND dynamic Multi-VM discovery via PostgreSQL
//!      `nanostore_ingest_nodes` (HPA-safe, with `NANO_OCSF_INGEST_URLS` fallback for Compose /
//!      Single-VM sidecar / enclave loopback).
//!    - Mounts validated `.seg` bytes zero-copy via [`MemoryByteReader::from_arc`] ->
//!      [`SegmentReader::open_header`] -> [`LiveSegment::resident`].
//!    - **Exact-once `stats count` deduplication**: query pins the catalog view FIRST (carrying
//!      active AND recently-compacted `committed_flush_ids`), drops any hot-tail chunk whose
//!      `flush_id` is already committed, forces ONE catalog refresh if ingest evicted a committed
//!      `flush_id` or reset `epoch_id` (crash/WAL replay), and surfaces a visible
//!      `PARTIAL_RESULTS_DEGRADED` warning whenever an active ingest peer is unreachable, lagging,
//!      overflowed, or still inconsistent after refresh.
//!    - **Fail-closed default (`NANO_HOT_TAIL_ENABLED=false`)**: zero background tasks, zero RAM,
//!      zero HTTP traffic when disabled.

use crate::storage::catalog::{sanitize_key_component, ActiveIngestNode};
use crate::storage::live_store::LiveSegment;
use crate::storage::multivm::NANO_INTERNAL_TOKEN_HEADER;
use crate::storage::reader::{MemoryByteReader, SegmentReader};
use crate::storage::writer::{SegmentWriter, WriterConfig};
use crate::storage::{hex_encode, sha256, SEGMENT_MAGIC};
use crate::types::{OcsfRecord, OcsfVersion};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};

// =============================================================================
// Constants & Configuration
// =============================================================================

pub const HOT_TAIL_ENABLED_ENV: &str = "NANO_HOT_TAIL_ENABLED";
pub const HOT_TAIL_CHUNK_MS_ENV: &str = "NANO_HOT_TAIL_CHUNK_MS";
pub const HOT_TAIL_CHUNK_MAX_ROWS_ENV: &str = "NANO_HOT_TAIL_CHUNK_MAX_ROWS";
pub const HOT_TAIL_MAX_BYTES_ENV: &str = "NANO_HOT_TAIL_MAX_BYTES";
pub const HOT_TAIL_SEARCH_MAX_BYTES_ENV: &str = "NANO_HOT_TAIL_SEARCH_MAX_BYTES";
pub const HOT_TAIL_GRACE_SECS_ENV: &str = "NANO_HOT_TAIL_GRACE_SECS";
pub const HOT_TAIL_MAX_CHUNKS_ENV: &str = "NANO_HOT_TAIL_MAX_CHUNKS";
pub const HOT_TAIL_NODE_TTL_SECS_ENV: &str = "NANO_HOT_TAIL_NODE_TTL_SECS";

/// Default hot-tail chunk freeze cadence (`1000ms` — pragmatic Phase 2 sweet spot).
pub const DEFAULT_HOT_TAIL_CHUNK_MS: u64 = 1_000;
/// Minimum permitted chunk window (`250ms` for Phase 3 tuning).
pub const MIN_HOT_TAIL_CHUNK_MS: u64 = 250;
/// Maximum permitted chunk window (`10_000ms`).
pub const MAX_HOT_TAIL_CHUNK_MS: u64 = 10_000;

/// Default row threshold triggering an immediate hot-tail chunk freeze (`8,192` rows).
pub const DEFAULT_HOT_TAIL_CHUNK_MAX_ROWS: usize = 8_192;
/// Default committed chunk grace window (`60s`).
pub const DEFAULT_HOT_TAIL_GRACE_SECS: u64 = 60;
/// Default maximum chunks held in one ingest node's hot-tail ring (`4,096`).
pub const DEFAULT_HOT_TAIL_MAX_CHUNKS: usize = 4_096;
/// Default active ingest node heartbeat TTL (`35s`, matching `nanostore_ingest_nodes` lease).
pub const DEFAULT_HOT_TAIL_NODE_TTL_SECS: u64 = 35;

/// Binary framing magic for `GET /internal/hot-tail/chunks` (`Nano Hot Tail v1`).
pub const HOT_TAIL_FRAME_MAGIC: [u8; 4] = *b"NHT1";
/// Content-Type returned by `GET /internal/hot-tail/chunks`.
pub const HOT_TAIL_WIRE_CONTENT_TYPE: &str = "application/vnd.nano.hottail.v1";

/// Maximum server-side long-poll hold duration (`5,000ms`).
pub const MAX_HOT_TAIL_WAIT_MS: u64 = 5_000;
/// Hard cap on aggregate chunk `.seg` bytes returned in a single poll response (`16 MiB`).
pub const MAX_HOT_TAIL_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on JSON metadata header bytes in a single binary `NHT1` frame (`2 MiB`).
pub const MAX_HOT_TAIL_HEADER_JSON_BYTES: usize = 2 * 1024 * 1024;
/// Hard cap on chunks returned in a single poll response (`64`).
pub const MAX_HOT_TAIL_CHUNKS_PER_POLL: usize = 64;

/// History window (5 minutes) for tracking recently evicted committed `flush_id`s on ingest
/// (strictly shorter than `COMMITTED_FLUSH_RETENTION_MS = 15m` in PG catalog so a forced catalog
/// refresh is guaranteed to see every recently evicted committed flush!).
const EVICTED_COMMITTED_HISTORY_MS: i64 = 5 * 60 * 1_000;
const COMMITTED_FLUSH_RING_TTL_MS: i64 = 15 * 60 * 1_000;
const EVICTED_UNCOMMITTED_TTL_MS: i64 = 15 * 60 * 1_000;
const PURGED_FLUSH_TTL_MS: i64 = 15 * 60 * 1_000;
const MAX_EVICTED_COMMITTED_TRACKED: usize = 16_384;
const MAX_COMMITTED_FLUSHES_TRACKED: usize = 16_384;
const MAX_EVICTED_UNCOMMITTED_TRACKED: usize = 4_096;
const MAX_PURGED_FLUSH_TRACKED: usize = 16_384;
/// Hard per-frame wire caps keeping `HotTailPollHeader` JSON comfortably under `256 KiB` even at
/// sustained high flush rates (Fable P1-1 — never approaches `MAX_HOT_TAIL_HEADER_JSON_BYTES`).
const MAX_WIRE_COMMITTED_FLUSH_IDS: usize = 2_048;
const MAX_WIRE_EVICTED_COMMITTED_IDS: usize = 2_048;
const MAX_WIRE_EVICTED_UNCOMMITTED_IDS: usize = 1_024;
const MAX_MIRROR_OVERFLOW_FLUSHES: usize = 4_096;
const MAX_GDPR_PURGE_HISTORY: usize = 1_024;
const DEFAULT_POLL_WAIT_MS: u64 = 2_000;
const DEFAULT_DISCOVERY_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_POLL_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_POLL_REQUEST_TIMEOUT: Duration = Duration::from_secs(7);
const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: u32 = 3;
const DEFAULT_CIRCUIT_COOLDOWN: Duration = Duration::from_secs(10);
const CHUNK_META_OVERHEAD_BYTES: usize = 512;

fn now_unix_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn parse_bool_default_false(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn parse_bytes_auto_or_override(
    raw: Option<&str>,
    auto_bytes: usize,
    min_bytes: usize,
    max_bytes: usize,
) -> usize {
    if let Some(s) = raw {
        if !nano_budget::is_auto_or_empty(s) {
            if let Some(parsed) = nano_budget::parse_human_memory_bytes(s) {
                if parsed > 0 {
                    return parsed.clamp(min_bytes, max_bytes);
                }
            }
            if let Ok(parsed) = s.trim().parse::<usize>() {
                if parsed > 0 {
                    return parsed.clamp(min_bytes, max_bytes);
                }
            }
        }
    }
    auto_bytes.clamp(min_bytes, max_bytes)
}

/// Runtime configuration for the mirrored in-memory hot tail (`NAN-6224`).
///
/// Defaults to **disabled** (`enabled = false`) with zero overhead until explicitly opted in via
/// `NANO_HOT_TAIL_ENABLED=true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotTailConfig {
    pub enabled: bool,
    pub chunk_interval_ms: u64,
    pub chunk_max_rows: usize,
    pub max_ring_bytes: usize,
    pub max_chunks: usize,
    pub grace_secs: u64,
    pub search_max_bytes: usize,
    pub node_heartbeat_ttl_secs: u64,
}

impl Default for HotTailConfig {
    fn default() -> Self {
        let budget = nano_budget::RuntimeResourceBudget::detect();
        Self {
            enabled: false,
            chunk_interval_ms: DEFAULT_HOT_TAIL_CHUNK_MS,
            chunk_max_rows: DEFAULT_HOT_TAIL_CHUNK_MAX_ROWS,
            max_ring_bytes: budget.hot_tail_ingest_max_bytes(),
            max_chunks: DEFAULT_HOT_TAIL_MAX_CHUNKS,
            grace_secs: DEFAULT_HOT_TAIL_GRACE_SECS,
            search_max_bytes: budget.hot_tail_search_max_bytes(),
            node_heartbeat_ttl_secs: DEFAULT_HOT_TAIL_NODE_TTL_SECS,
        }
    }
}

impl HotTailConfig {
    /// Load configuration from process environment variables (`NANO_HOT_TAIL_*`), scaling default
    /// ring/mirror byte budgets dynamically from cgroup RAM via `nano-budget`.
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: FnMut(&str) -> Option<String>,
    {
        let budget = nano_budget::RuntimeResourceBudget::detect();
        Self::from_budget_and_lookup(budget, lookup)
    }

    /// Load configuration using an explicit [`nano_budget::RuntimeResourceBudget`] (used by
    /// `sizing.rs` whole-process memory budgeting across synthetic container profiles, Fable P2-2).
    pub fn from_budget_and_lookup<F>(
        budget: &nano_budget::RuntimeResourceBudget,
        mut lookup: F,
    ) -> Self
    where
        F: FnMut(&str) -> Option<String>,
    {
        let enabled = parse_bool_default_false(lookup(HOT_TAIL_ENABLED_ENV).as_deref());
        let chunk_interval_ms = lookup(HOT_TAIL_CHUNK_MS_ENV)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HOT_TAIL_CHUNK_MS)
            .clamp(MIN_HOT_TAIL_CHUNK_MS, MAX_HOT_TAIL_CHUNK_MS);
        let chunk_max_rows = lookup(HOT_TAIL_CHUNK_MAX_ROWS_ENV)
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_HOT_TAIL_CHUNK_MAX_ROWS)
            .clamp(256, 65_536);
        let max_ring_bytes = parse_bytes_auto_or_override(
            lookup(HOT_TAIL_MAX_BYTES_ENV).as_deref(),
            budget.hot_tail_ingest_max_bytes(),
            1024 * 1024,
            2 * 1024 * 1024 * 1024,
        );
        let search_max_bytes = parse_bytes_auto_or_override(
            lookup(HOT_TAIL_SEARCH_MAX_BYTES_ENV).as_deref(),
            budget.hot_tail_search_max_bytes(),
            1024 * 1024,
            4 * 1024 * 1024 * 1024,
        );
        let grace_secs = lookup(HOT_TAIL_GRACE_SECS_ENV)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HOT_TAIL_GRACE_SECS)
            .clamp(5, 600);
        let max_chunks = lookup(HOT_TAIL_MAX_CHUNKS_ENV)
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_HOT_TAIL_MAX_CHUNKS)
            .clamp(64, 65_536);
        let node_heartbeat_ttl_secs = lookup(HOT_TAIL_NODE_TTL_SECS_ENV)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HOT_TAIL_NODE_TTL_SECS)
            .clamp(10, 300);

        Self {
            enabled,
            chunk_interval_ms,
            chunk_max_rows,
            max_ring_bytes,
            max_chunks,
            grace_secs,
            search_max_bytes,
            node_heartbeat_ttl_secs,
        }
    }

    /// Enabled configuration builder for tests (with customizable tight bounds).
    pub fn enabled_for_test() -> Self {
        Self {
            enabled: true,
            chunk_interval_ms: 250,
            chunk_max_rows: 8_192,
            max_ring_bytes: 32 * 1024 * 1024,
            max_chunks: 1_024,
            grace_secs: 60,
            search_max_bytes: 64 * 1024 * 1024,
            node_heartbeat_ttl_secs: 35,
        }
    }
}

/// Fast env check (`NANO_HOT_TAIL_ENABLED=true`, default `false`).
pub fn configured_hot_tail_enabled() -> bool {
    parse_bool_default_false(std::env::var(HOT_TAIL_ENABLED_ENV).ok().as_deref())
}

// =============================================================================
// Wire Protocol & Compact Binary Framing (`NHT1`)
// =============================================================================

/// Metadata describing one immutable `.seg` hot-tail chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotTailChunkMeta {
    pub seq: u64,
    pub flush_id: String,
    pub node_id: String,
    pub class_uid: u32,
    pub ocsf_version: OcsfVersion,
    pub tenant_ids: Vec<String>,
    #[serde(default)]
    pub source_type_ids: Vec<u16>,
    #[serde(default)]
    pub source_type_names: BTreeMap<u16, String>,
    pub source_types: Vec<String>,
    pub min_event_time_ms: i64,
    pub max_event_time_ms: i64,
    pub row_count: u64,
    #[serde(default)]
    pub raw_wire_bytes: u64,
    pub seg_bytes_len: u64,
    pub seg_sha256: String,
    pub emitted_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_at_ms: Option<i64>,
}

/// Immutable in-memory `.seg` hot-tail chunk shared zero-copy via `Arc<Vec<u8>>`.
#[derive(Debug, Clone)]
pub struct HotTailChunk {
    pub meta: HotTailChunkMeta,
    pub seg_bytes: Arc<Vec<u8>>,
}

impl HotTailChunk {
    #[inline]
    pub fn accounted_bytes(&self) -> usize {
        self.seg_bytes.len().saturating_add(CHUNK_META_OVERHEAD_BYTES)
    }
}

/// JSON metadata header transmitted at the front of every `NHT1` binary poll frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotTailPollHeader {
    pub node_id: String,
    pub epoch_id: String,
    pub gdpr_epoch: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gdpr_purged_tenants: Vec<(u64, String)>,
    pub latest_seq: u64,
    pub evicted_through_seq: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub committed_flush_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evicted_committed_flush_ids: Vec<(String, i64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evicted_uncommitted_flush_ids: Vec<String>,
    #[serde(default)]
    pub chunks: Vec<HotTailChunkMeta>,
}

/// Decoded long-poll batch returned by [`HotTailRing::poll_since`] and decoded from `NHT1` frames.
#[derive(Debug, Clone)]
pub struct HotTailPollBatch {
    pub header: HotTailPollHeader,
    pub chunks: Vec<HotTailChunk>,
}

/// Zero-hop in-process snapshot returned by [`HotTailRing::snapshot_uncommitted`] without HTTP
/// frame chunk/byte clamps (`NAN-6224`, Fable P0-3).
#[derive(Debug, Clone)]
pub struct HotTailDirectSnapshot {
    pub epoch_id: String,
    pub gdpr_epoch: u64,
    pub uncommitted_chunks: Vec<HotTailChunk>,
    pub dedup_dropped_chunks: usize,
    pub evicted_committed_flush_ids: Vec<(String, i64)>,
    pub evicted_uncommitted_flush_ids: Vec<String>,
}

/// Encode a [`HotTailPollBatch`] into the compact `NHT1` binary wire format (zero base64!).
///
/// Layout:
/// `[4B magic "NHT1"][4B header_json_len u32 LE][header_json][ (4B seg_len u32 LE, seg_bytes)* ][4B crc32 u32 LE]`
pub fn encode_hot_tail_poll_frame(batch: &HotTailPollBatch) -> Result<Vec<u8>> {
    if batch.header.chunks.len() != batch.chunks.len() {
        bail!(
            "hot-tail frame chunk count mismatch: header={} payloads={}",
            batch.header.chunks.len(),
            batch.chunks.len()
        );
    }
    let header_json = serde_json::to_vec(&batch.header).context("serialize hot-tail poll header")?;
    if header_json.len() > MAX_HOT_TAIL_HEADER_JSON_BYTES {
        bail!(
            "hot-tail poll header exceeds cap ({} > {})",
            header_json.len(),
            MAX_HOT_TAIL_HEADER_JSON_BYTES
        );
    }
    let mut payload_bytes_total: usize = 0;
    for (meta, chunk) in batch.header.chunks.iter().zip(batch.chunks.iter()) {
        if chunk.seg_bytes.len() as u64 != meta.seg_bytes_len {
            bail!(
                "hot-tail chunk seq={} length mismatch (meta={} actual={})",
                meta.seq,
                meta.seg_bytes_len,
                chunk.seg_bytes.len()
            );
        }
        payload_bytes_total = payload_bytes_total.saturating_add(4 + chunk.seg_bytes.len());
    }
    let total_len = 4 + 4 + header_json.len() + payload_bytes_total + 4;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&HOT_TAIL_FRAME_MAGIC);
    out.extend_from_slice(&(header_json.len() as u32).to_le_bytes());
    out.extend_from_slice(&header_json);
    for chunk in &batch.chunks {
        let len_u32 = u32::try_from(chunk.seg_bytes.len())
            .map_err(|_| anyhow!("hot-tail chunk exceeds u32 length"))?;
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&chunk.seg_bytes);
    }
    let crc = crc32fast::hash(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Hard cap on total encoded `NHT1` binary poll frame bytes (header + `.seg` payloads + framing).
pub const MAX_HOT_TAIL_FRAME_BYTES: usize =
    MAX_HOT_TAIL_RESPONSE_BYTES + MAX_HOT_TAIL_HEADER_JSON_BYTES + 64 * 1024;

/// Decode and integrity-verify an `NHT1` binary poll frame (CRC32 + magic + per-chunk SHA-256 +
/// `.seg` header magic).
pub fn decode_hot_tail_poll_frame(frame: &[u8]) -> Result<HotTailPollBatch> {
    if frame.len() < 12 {
        bail!("hot-tail frame truncated ({} bytes)", frame.len());
    }
    if frame.len() > MAX_HOT_TAIL_FRAME_BYTES {
        bail!(
            "hot-tail frame exceeds hard cap ({} > {})",
            frame.len(),
            MAX_HOT_TAIL_FRAME_BYTES
        );
    }
    if frame[0..4] != HOT_TAIL_FRAME_MAGIC {
        bail!("invalid hot-tail frame magic");
    }
    let body_end = frame.len() - 4;
    let expected_crc = u32::from_le_bytes(frame[body_end..].try_into().unwrap());
    let actual_crc = crc32fast::hash(&frame[..body_end]);
    if actual_crc != expected_crc {
        bail!("hot-tail frame CRC32 mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})");
    }
    let header_len = u32::from_le_bytes(frame[4..8].try_into().unwrap()) as usize;
    if header_len > MAX_HOT_TAIL_HEADER_JSON_BYTES {
        bail!("hot-tail frame header exceeds cap ({header_len} bytes)");
    }
    let header_end = 8usize
        .checked_add(header_len)
        .filter(|&end| end <= body_end)
        .ok_or_else(|| anyhow!("hot-tail frame header truncated"))?;
    let header: HotTailPollHeader = serde_json::from_slice(&frame[8..header_end])
        .context("deserialize hot-tail poll header")?;
    if header.chunks.len() > MAX_HOT_TAIL_CHUNKS_PER_POLL * 4 {
        bail!(
            "hot-tail frame chunk count exceeds cap ({})",
            header.chunks.len()
        );
    }
    let mut cursor = header_end;
    let mut chunks = Vec::with_capacity(header.chunks.len());
    for meta in &header.chunks {
        let len_end = cursor
            .checked_add(4)
            .filter(|&e| e <= body_end)
            .ok_or_else(|| anyhow!("hot-tail frame truncated reading chunk length"))?;
        let seg_len = u32::from_le_bytes(frame[cursor..len_end].try_into().unwrap()) as usize;
        cursor = len_end;
        if seg_len as u64 != meta.seg_bytes_len {
            bail!(
                "hot-tail chunk seq={} byte length mismatch (meta={} wire={seg_len})",
                meta.seq,
                meta.seg_bytes_len
            );
        }
        let seg_end = cursor
            .checked_add(seg_len)
            .filter(|&e| e <= body_end)
            .ok_or_else(|| anyhow!("hot-tail frame truncated reading chunk payload"))?;
        let slice = &frame[cursor..seg_end];
        cursor = seg_end;
        if slice.len() < SEGMENT_MAGIC.len() || slice[..SEGMENT_MAGIC.len()] != SEGMENT_MAGIC {
            bail!("hot-tail chunk seq={} missing OCSFSEG1 magic", meta.seq);
        }
        let digest = hex_encode(&sha256(slice));
        if !digest.eq_ignore_ascii_case(&meta.seg_sha256) {
            bail!(
                "hot-tail chunk seq={} SHA-256 mismatch (expected {}, got {digest})",
                meta.seq,
                meta.seg_sha256
            );
        }
        chunks.push(HotTailChunk {
            meta: meta.clone(),
            seg_bytes: Arc::new(slice.to_vec()),
        });
    }
    if cursor != body_end {
        bail!(
            "hot-tail frame has {} unexpected trailing byte(s)",
            body_end - cursor
        );
    }
    Ok(HotTailPollBatch { header, chunks })
}

// =============================================================================
// Ingest-Side Bounded Hot-Tail Ring (`HotTailRing`)
// =============================================================================

struct HotTailRingInner {
    gdpr_epoch: u64,
    gdpr_purged_tenants: VecDeque<(u64, String)>,
    next_seq: u64,
    evicted_through_seq: u64,
    chunks: VecDeque<HotTailChunk>,
    current_bytes: usize,
    uncommitted_bytes: usize,
    uncommitted_chunks: usize,
    committed_flushes: HashMap<String, i64>,
    committed_flushes_order: VecDeque<(String, i64)>,
    evicted_committed_flushes: VecDeque<(String, i64)>,
    evicted_committed_set: HashSet<String>,
    evicted_uncommitted_flushes: VecDeque<(String, i64)>,
    evicted_uncommitted_set: HashSet<String>,
    purged_flush_ids: VecDeque<(String, i64)>,
    purged_flush_set: HashSet<String>,
}

/// Strictly bounded in-memory hot-tail `.seg` chunk ring hosted on each ingest node (`NAN-6224`).
pub struct HotTailRing {
    node_id: String,
    epoch_id: String,
    cfg: HotTailConfig,
    seg_id_counter: AtomicU64,
    inner: Mutex<HotTailRingInner>,
    notify: Notify,
    // Bounded-cardinality Prometheus metrics
    chunks_emitted_total: AtomicU64,
    chunks_evicted_total: AtomicU64,
    uncommitted_evictions_total: AtomicU64,
    gdpr_purges_total: AtomicU64,
    current_chunks_gauge: AtomicUsize,
    current_bytes_gauge: AtomicUsize,
    uncommitted_bytes_gauge: AtomicUsize,
    uncommitted_chunks_gauge: AtomicUsize,
}

impl std::fmt::Debug for HotTailRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HotTailRing")
            .field("node_id", &self.node_id)
            .field("epoch_id", &self.epoch_id)
            .field("chunks", &self.current_chunks_gauge.load(Ordering::Relaxed))
            .field(
                "uncommitted_chunks",
                &self.uncommitted_chunks_gauge.load(Ordering::Relaxed),
            )
            .field("max_chunks", &self.cfg.max_chunks)
            .field("bytes", &self.current_bytes_gauge.load(Ordering::Relaxed))
            .field(
                "uncommitted_bytes",
                &self.uncommitted_bytes_gauge.load(Ordering::Relaxed),
            )
            .field("max_bytes", &self.cfg.max_ring_bytes)
            .finish()
    }
}

impl HotTailRing {
    pub fn new(node_id: impl Into<String>, cfg: HotTailConfig) -> Self {
        Self::with_epoch(node_id, uuid::Uuid::new_v4().to_string(), cfg)
    }

    pub fn with_epoch(
        node_id: impl Into<String>,
        epoch_id: impl Into<String>,
        cfg: HotTailConfig,
    ) -> Self {
        Self {
            node_id: sanitize_key_component(&node_id.into(), "node-0"),
            epoch_id: epoch_id.into(),
            cfg,
            seg_id_counter: AtomicU64::new(1),
            inner: Mutex::new(HotTailRingInner {
                gdpr_epoch: 0,
                gdpr_purged_tenants: VecDeque::new(),
                next_seq: 1,
                evicted_through_seq: 0,
                chunks: VecDeque::new(),
                current_bytes: 0,
                uncommitted_bytes: 0,
                uncommitted_chunks: 0,
                committed_flushes: HashMap::new(),
                committed_flushes_order: VecDeque::new(),
                evicted_committed_flushes: VecDeque::new(),
                evicted_committed_set: HashSet::new(),
                evicted_uncommitted_flushes: VecDeque::new(),
                evicted_uncommitted_set: HashSet::new(),
                purged_flush_ids: VecDeque::new(),
                purged_flush_set: HashSet::new(),
            }),
            notify: Notify::new(),
            chunks_emitted_total: AtomicU64::new(0),
            chunks_evicted_total: AtomicU64::new(0),
            uncommitted_evictions_total: AtomicU64::new(0),
            gdpr_purges_total: AtomicU64::new(0),
            current_chunks_gauge: AtomicUsize::new(0),
            current_bytes_gauge: AtomicUsize::new(0),
            uncommitted_bytes_gauge: AtomicUsize::new(0),
            uncommitted_chunks_gauge: AtomicUsize::new(0),
        }
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn epoch_id(&self) -> &str {
        &self.epoch_id
    }

    pub fn config(&self) -> &HotTailConfig {
        &self.cfg
    }

    pub fn gdpr_epoch(&self) -> u64 {
        self.inner
            .lock()
            .map(|g| g.gdpr_epoch)
            .unwrap_or(0)
    }

    pub fn latest_seq(&self) -> u64 {
        self.inner
            .lock()
            .map(|g| g.next_seq.saturating_sub(1))
            .unwrap_or(0)
    }

    pub fn evicted_through_seq(&self) -> u64 {
        self.inner
            .lock()
            .map(|g| g.evicted_through_seq)
            .unwrap_or(0)
    }

    pub fn current_bytes(&self) -> usize {
        self.current_bytes_gauge.load(Ordering::Relaxed)
    }

    /// Current bytes held by **uncommitted** chunks in this ring (O(1) lock-free load).
    /// Used by `AdaptiveFlushTuner` (`NAN-6247`) to tighten flush cadence before uncommitted
    /// chunks can overflow `max_ring_bytes` (committed grace chunks are always evicted first).
    pub fn uncommitted_bytes(&self) -> usize {
        self.uncommitted_bytes_gauge.load(Ordering::Relaxed)
    }

    /// Current count of **uncommitted** chunks in this ring (O(1) lock-free load).
    /// Used jointly with [`Self::uncommitted_bytes`] by `AdaptiveFlushTuner` (`NAN-6247`, Fable P2-1)
    /// so high-cardinality low-byte ingest cannot hit `max_chunks` without tightening flush cadence.
    pub fn uncommitted_chunks(&self) -> usize {
        self.uncommitted_chunks_gauge.load(Ordering::Relaxed)
    }

    /// Sync lock-free ring occupancy gauges from the mutex-protected state so every mutation site
    /// keeps `chunks`, `current_bytes`, `uncommitted_bytes`, and `uncommitted_chunks` strictly in lockstep.
    #[inline]
    fn sync_gauges_locked(&self, guard: &HotTailRingInner) {
        self.current_chunks_gauge
            .store(guard.chunks.len(), Ordering::Relaxed);
        self.current_bytes_gauge
            .store(guard.current_bytes, Ordering::Relaxed);
        self.uncommitted_bytes_gauge
            .store(guard.uncommitted_bytes, Ordering::Relaxed);
        self.uncommitted_chunks_gauge
            .store(guard.uncommitted_chunks, Ordering::Relaxed);
    }

    /// Configured ring memory ceiling (`max_ring_bytes`).
    pub fn max_ring_bytes(&self) -> usize {
        self.cfg.max_ring_bytes
    }

    /// Configured ring chunk ceiling (`max_chunks`).
    pub fn max_chunks(&self) -> usize {
        self.cfg.max_chunks
    }

    pub fn current_chunks(&self) -> usize {
        self.current_chunks_gauge.load(Ordering::Relaxed)
    }

    /// Encode `records` into an immutable `.seg` chunk (outside the ring lock) and append it to
    /// the bounded hot-tail ring tagged with `flush_id`.
    ///
    /// Returns `Ok(Some(seq))` on success, or `Ok(None)` if `records` is empty or the single
    /// encoded chunk exceeded `max_ring_bytes` / `MAX_HOT_TAIL_RESPONSE_BYTES` (in which case
    /// `flush_id` is recorded in `evicted_uncommitted_flushes` so search surfaces a degraded
    /// warning until the flush commits).
    pub fn append_records_chunk(
        &self,
        flush_id: &str,
        tenant_id: &str,
        class_uid: u32,
        ocsf_version: OcsfVersion,
        records: Vec<OcsfRecord>,
    ) -> Result<Option<u64>> {
        self.append_records_chunk_fenced(flush_id, tenant_id, class_uid, ocsf_version, records, None)
    }

    /// GDPR-fenced variant of [`Self::append_records_chunk`] (`NAN-6224`, Fable P0-1 / P1-5):
    ///
    /// - Validates every record's `class_uid` and `_nano_tenant_id` against `(class_uid, tenant_id)`
    ///   BEFORE stripping internal metadata (fail-closed cross-tenant / cross-class isolation).
    /// - Rejects insertion (`Ok(None)`) under the ring mutex if `expected_gdpr_epoch` no longer
    ///   matches `ring.gdpr_epoch()` OR if `flush_id` was purged by GDPR while encoding ran outside
    ///   the lock, preventing zombie PII resurrection and permanent uncommitted retention!
    pub fn append_records_chunk_fenced(
        &self,
        flush_id: &str,
        tenant_id: &str,
        class_uid: u32,
        ocsf_version: OcsfVersion,
        mut records: Vec<OcsfRecord>,
        expected_gdpr_epoch: Option<u64>,
    ) -> Result<Option<u64>> {
        if records.is_empty() {
            return Ok(None);
        }
        let norm_tenant = {
            let t = tenant_id.trim();
            if t.is_empty() {
                "default".to_string()
            } else {
                t.to_string()
            }
        };
        // Fable P1-5: Fail closed if any record violates tenant or class_uid homogeneity BEFORE
        // stripping internal tenant metadata!
        for rec in &records {
            if rec.class_uid != class_uid {
                bail!(
                    "hot-tail chunk class_uid mismatch: expected {class_uid}, got {} for record {}",
                    rec.class_uid,
                    uuid::Uuid::from_bytes(rec.id)
                );
            }
            if rec.has_internal_tenant_id() {
                let rec_tenant = rec.authoritative_tenant_id();
                if !rec_tenant.eq_ignore_ascii_case(&norm_tenant) {
                    bail!(
                        "hot-tail chunk tenant mismatch: expected {:?}, got {:?} for record {}",
                        norm_tenant,
                        rec_tenant,
                        uuid::Uuid::from_bytes(rec.id)
                    );
                }
            }
            if let Some(top_tenant) = rec
                .payload
                .get("_nano_tenant_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !top_tenant.eq_ignore_ascii_case(&norm_tenant) {
                    bail!(
                        "hot-tail chunk top-level tenant mismatch: expected {:?}, got {:?} for record {}",
                        norm_tenant,
                        top_tenant,
                        uuid::Uuid::from_bytes(rec.id)
                    );
                }
            }
        }
        for rec in &mut records {
            rec.strip_internal_tenant_id();
            if let Some(root) = rec.payload.as_object_mut() {
                root.remove("_nano_tenant_id");
            }
        }
        records.sort_by(|a, b| {
            a.event_time_ms
                .cmp(&b.event_time_ms)
                .then_with(|| a.id.cmp(&b.id))
        });

        let emitted_at_ms = now_unix_ms();
        let min_event_time_ms = records
            .iter()
            .map(|r| r.event_time_ms)
            .min()
            .unwrap_or(emitted_at_ms);
        let max_event_time_ms = records
            .iter()
            .map(|r| r.event_time_ms)
            .max()
            .unwrap_or(emitted_at_ms);
        let row_count = records.len() as u64;
        let raw_wire_bytes: u64 = records.iter().map(|r| r.wire_bytes as u64).sum();

        let mut st_ids_set: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
        let mut st_names: BTreeMap<u16, String> = BTreeMap::new();
        let mut st_types_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for rec in &records {
            st_ids_set.insert(rec.source_type_id);
            if !rec.source_type.trim().is_empty() {
                st_names
                    .entry(rec.source_type_id)
                    .or_insert_with(|| rec.source_type.clone());
                st_types_set.insert(rec.source_type.clone());
            }
        }

        let local_id = self.seg_id_counter.fetch_add(1, Ordering::Relaxed);
        let epoch_short: String = self
            .epoch_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(8)
            .collect();
        let segment_id = format!("hottail_{}_{}_{}", self.node_id, epoch_short, local_id);

        let mut wcfg = WriterConfig {
            segment_id: segment_id.clone(),
            tenant_id: norm_tenant.clone(),
            logical_path: Some(format!("hottail/{segment_id}.seg")),
            ..Default::default()
        }
        .with_fast_l1(true);
        wcfg.zstd_level = 1;

        let (seg_bytes_vec, _seg_meta, _) =
            SegmentWriter::write_shared_to_vec(&records, wcfg, None)
                .context("encode in-memory hot-tail .seg chunk")?;
        let seg_sha256 = hex_encode(&sha256(&seg_bytes_vec));
        let seg_bytes_len = seg_bytes_vec.len() as u64;
        let seg_bytes = Arc::new(seg_bytes_vec);

        let meta = HotTailChunkMeta {
            seq: 0, // assigned strictly monotonically under ring lock below
            flush_id: flush_id.to_string(),
            node_id: self.node_id.clone(),
            class_uid,
            ocsf_version,
            tenant_ids: vec![norm_tenant],
            source_type_ids: st_ids_set.into_iter().collect(),
            source_type_names: st_names,
            source_types: st_types_set.into_iter().collect(),
            min_event_time_ms,
            max_event_time_ms,
            row_count,
            raw_wire_bytes,
            seg_bytes_len,
            seg_sha256,
            emitted_at_ms,
            committed_at_ms: None,
        };

        Ok(self.append_encoded_chunk(meta, seg_bytes, expected_gdpr_epoch))
    }

    fn append_encoded_chunk(
        &self,
        mut meta: HotTailChunkMeta,
        seg_bytes: Arc<Vec<u8>>,
        expected_gdpr_epoch: Option<u64>,
    ) -> Option<u64> {
        let now_ms = now_unix_ms();
        let incoming_bytes = seg_bytes.len().saturating_add(CHUNK_META_OVERHEAD_BYTES);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.evict_expired_locked(&mut guard, now_ms);

        // Fable P0-1: Reject stale in-flight encode if GDPR erasure ran while `.seg` encoded
        // outside the ring mutex OR if `flush_id` was explicitly purged — zero zombie PII!
        if expected_gdpr_epoch.is_some_and(|exp| guard.gdpr_epoch != exp)
            || guard.purged_flush_set.contains(&meta.flush_id)
        {
            self.sync_gauges_locked(&guard);
            return None;
        }

        // If the flush already committed while this chunk was encoding, stamp committed_at_ms
        // right away (and still preserve monotonic seq ordering).
        if let Some(&committed_at) = guard.committed_flushes.get(&meta.flush_id) {
            meta.committed_at_ms = Some(committed_at);
        }

        // Fable P1-1: Reject any single chunk exceeding EITHER `max_ring_bytes` OR the HTTP poll
        // frame cap (`MAX_HOT_TAIL_RESPONSE_BYTES`) so an oversized chunk can NEVER become a
        // head-of-line poison pill deadlocking remote pollers!
        if incoming_bytes > self.cfg.max_ring_bytes || seg_bytes.len() > MAX_HOT_TAIL_RESPONSE_BYTES
        {
            tracing::warn!(
                node_id = %self.node_id,
                flush_id = %meta.flush_id,
                seg_bytes = seg_bytes.len(),
                max_ring_bytes = self.cfg.max_ring_bytes,
                max_frame_bytes = MAX_HOT_TAIL_RESPONSE_BYTES,
                "rejecting oversized hot-tail chunk; recording flush overflow so search surfaces degraded warning until committed"
            );
            if meta.committed_at_ms.is_none() {
                Self::record_evicted_uncommitted_locked(&mut guard, meta.flush_id.clone(), now_ms);
                self.uncommitted_evictions_total
                    .fetch_add(1, Ordering::Relaxed);
            } else if let Some(ts) = meta.committed_at_ms {
                Self::record_evicted_committed_locked(&mut guard, meta.flush_id.clone(), ts, now_ms);
            }
            self.sync_gauges_locked(&guard);
            self.notify.notify_waiters();
            return None;
        }

        // Enforce strict ring memory & chunk caps: ALWAYS evict oldest committed chunks FIRST
        // before ever evicting an uncommitted chunk!
        while (guard.current_bytes.saturating_add(incoming_bytes) > self.cfg.max_ring_bytes
            || guard.chunks.len() >= self.cfg.max_chunks)
            && !guard.chunks.is_empty()
        {
            let evict_idx = guard
                .chunks
                .iter()
                .position(|c| c.meta.committed_at_ms.is_some())
                .unwrap_or(0);
            if let Some(evicted) = guard.chunks.remove(evict_idx) {
                self.account_evicted_chunk_locked(&mut guard, evicted, now_ms);
            }
        }

        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        meta.seq = seq;
        let is_uncommitted = meta.committed_at_ms.is_none();
        let chunk = HotTailChunk { meta, seg_bytes };
        let accounted = chunk.accounted_bytes();
        guard.current_bytes = guard.current_bytes.saturating_add(accounted);
        if is_uncommitted {
            guard.uncommitted_bytes = guard.uncommitted_bytes.saturating_add(accounted);
            guard.uncommitted_chunks = guard.uncommitted_chunks.saturating_add(1);
        }
        guard.chunks.push_back(chunk);
        self.chunks_emitted_total.fetch_add(1, Ordering::Relaxed);
        self.sync_gauges_locked(&guard);
        drop(guard);
        self.notify.notify_waiters();
        Some(seq)
    }

    /// Mark `flush_id` as durably committed to object storage + PostgreSQL catalog.
    /// Chunks remain in the ring for `grace_secs` so search pods polling slightly behind never
    /// observe a gap before their catalog snapshot refreshes.
    pub fn mark_flush_committed(&self, flush_id: &str, committed_at_ms: i64) {
        self.mark_flushes_committed(&[flush_id.to_string()], committed_at_ms);
    }

    /// Mark one or more coalesced `flush_id`s committed atomically.
    pub fn mark_flushes_committed(&self, flush_ids: &[String], committed_at_ms: i64) {
        let valid: Vec<&str> = flush_ids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if valid.is_empty() {
            return;
        }
        let now_ms = now_unix_ms();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for &fid in &valid {
            Self::record_committed_flush_locked(&mut guard, fid.to_string(), committed_at_ms, now_ms);
            if Self::remove_evicted_uncommitted_locked(&mut guard, fid) {
                Self::record_evicted_committed_locked(
                    &mut guard,
                    fid.to_string(),
                    committed_at_ms,
                    now_ms,
                );
            }
        }
        let fid_set: HashSet<&str> = valid.into_iter().collect();
        let mut newly_committed_bytes = 0usize;
        let mut newly_committed_chunks = 0usize;
        for chunk in guard.chunks.iter_mut() {
            if fid_set.contains(chunk.meta.flush_id.as_str())
                && chunk.meta.committed_at_ms.is_none()
            {
                chunk.meta.committed_at_ms = Some(committed_at_ms);
                newly_committed_bytes =
                    newly_committed_bytes.saturating_add(chunk.accounted_bytes());
                newly_committed_chunks = newly_committed_chunks.saturating_add(1);
            }
        }
        guard.uncommitted_bytes = guard
            .uncommitted_bytes
            .saturating_sub(newly_committed_bytes);
        guard.uncommitted_chunks = guard
            .uncommitted_chunks
            .saturating_sub(newly_committed_chunks);
        self.evict_expired_locked(&mut guard, now_ms);
        self.sync_gauges_locked(&guard);
        drop(guard);
        self.notify.notify_waiters();
    }

    /// Immediately purge ALL in-memory hot-tail chunks belonging to `tenant_id` on GDPR erasure,
    /// increment `gdpr_epoch`, and wake every waiting search long-poller immediately!
    pub fn purge_tenant_for_gdpr(&self, tenant_id: &str) -> usize {
        let norm_tenant = {
            let t = tenant_id.trim();
            if t.is_empty() {
                "default".to_ascii_lowercase()
            } else {
                t.to_ascii_lowercase()
            }
        };
        let now_ms = now_unix_ms();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.gdpr_epoch = guard.gdpr_epoch.saturating_add(1);
        let ep = guard.gdpr_epoch;
        guard
            .gdpr_purged_tenants
            .push_back((ep, norm_tenant.clone()));
        while guard.gdpr_purged_tenants.len() > MAX_GDPR_PURGE_HISTORY {
            guard.gdpr_purged_tenants.pop_front();
        }
        let before = guard.chunks.len();
        let mut kept = VecDeque::with_capacity(before);
        let mut kept_bytes = 0usize;
        let mut kept_uncommitted_bytes = 0usize;
        let mut kept_uncommitted_chunks = 0usize;
        let mut removed = 0usize;
        let mut purged_fids = Vec::new();
        while let Some(chunk) = guard.chunks.pop_front() {
            let matches_tenant = chunk
                .meta
                .tenant_ids
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&norm_tenant))
                || (norm_tenant == "default" && chunk.meta.tenant_ids.is_empty());
            if matches_tenant {
                removed += 1;
                purged_fids.push(chunk.meta.flush_id);
            } else {
                let accounted = chunk.accounted_bytes();
                kept_bytes = kept_bytes.saturating_add(accounted);
                if chunk.meta.committed_at_ms.is_none() {
                    kept_uncommitted_bytes = kept_uncommitted_bytes.saturating_add(accounted);
                    kept_uncommitted_chunks = kept_uncommitted_chunks.saturating_add(1);
                }
                kept.push_back(chunk);
            }
        }
        guard.chunks = kept;
        guard.current_bytes = kept_bytes;
        guard.uncommitted_bytes = kept_uncommitted_bytes;
        guard.uncommitted_chunks = kept_uncommitted_chunks;
        for fid in purged_fids {
            Self::remove_evicted_uncommitted_locked(&mut guard, &fid);
            Self::record_purged_flush_locked(&mut guard, fid, now_ms);
        }
        Self::recompute_evicted_through_seq_locked(&mut guard);
        self.gdpr_purges_total.fetch_add(1, Ordering::Relaxed);
        self.sync_gauges_locked(&guard);
        drop(guard);
        self.notify.notify_waiters();
        removed
    }

    /// Purge all chunks belonging to a dropped/fully-erased `flush_id` and record it in the
    /// bounded `purged_flush_ids` fence so any in-flight encode for the same `flush_id` is
    /// rejected under lock (Fable P0-1).
    pub fn purge_flush_id(&self, flush_id: &str) -> usize {
        let fid = flush_id.trim();
        if fid.is_empty() {
            return 0;
        }
        let now_ms = now_unix_ms();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::record_purged_flush_locked(&mut guard, fid.to_string(), now_ms);
        Self::remove_evicted_uncommitted_locked(&mut guard, fid);
        let mut kept = VecDeque::with_capacity(guard.chunks.len());
        let mut kept_bytes = 0usize;
        let mut kept_uncommitted_bytes = 0usize;
        let mut kept_uncommitted_chunks = 0usize;
        let mut removed = 0usize;
        while let Some(chunk) = guard.chunks.pop_front() {
            if chunk.meta.flush_id == fid {
                removed += 1;
            } else {
                let accounted = chunk.accounted_bytes();
                kept_bytes = kept_bytes.saturating_add(accounted);
                if chunk.meta.committed_at_ms.is_none() {
                    kept_uncommitted_bytes = kept_uncommitted_bytes.saturating_add(accounted);
                    kept_uncommitted_chunks = kept_uncommitted_chunks.saturating_add(1);
                }
                kept.push_back(chunk);
            }
        }
        guard.chunks = kept;
        guard.current_bytes = kept_bytes;
        guard.uncommitted_bytes = kept_uncommitted_bytes;
        guard.uncommitted_chunks = kept_uncommitted_chunks;
        Self::recompute_evicted_through_seq_locked(&mut guard);
        self.sync_gauges_locked(&guard);
        drop(guard);
        if removed > 0 {
            self.notify.notify_waiters();
        }
        removed
    }

    /// Trigger explicit grace-expiry eviction (useful for deterministic chaos tests!).
    pub fn evict_expired_at(&self, now_ms: i64) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.chunks.len();
        self.evict_expired_locked(&mut guard, now_ms);
        let evicted = before.saturating_sub(guard.chunks.len());
        self.sync_gauges_locked(&guard);
        drop(guard);
        if evicted > 0 {
            self.notify.notify_waiters();
        }
        evicted
    }

    /// Recompute `evicted_through_seq` strictly as the contiguous evicted prefix (Fable P0-2):
    /// `chunks.front().seq - 1` when any chunk remains in the ring, or `next_seq - 1` when empty.
    /// Out-of-order committed evictions behind an older uncommitted chunk NEVER advance
    /// `evicted_through_seq` past the surviving uncommitted chunk!
    #[inline]
    fn recompute_evicted_through_seq_locked(guard: &mut HotTailRingInner) {
        let contiguous_prefix = guard
            .chunks
            .front()
            .map(|c| c.meta.seq.saturating_sub(1))
            .unwrap_or_else(|| guard.next_seq.saturating_sub(1));
        guard.evicted_through_seq = guard.evicted_through_seq.max(contiguous_prefix);
    }

    fn record_committed_flush_locked(
        guard: &mut HotTailRingInner,
        flush_id: String,
        committed_at_ms: i64,
        now_ms: i64,
    ) {
        let is_new = !guard.committed_flushes.contains_key(&flush_id);
        guard
            .committed_flushes
            .insert(flush_id.clone(), committed_at_ms);
        if is_new {
            guard
                .committed_flushes_order
                .push_back((flush_id, committed_at_ms));
        }
        Self::prune_committed_flushes_locked(guard, now_ms);
    }

    fn prune_committed_flushes_locked(guard: &mut HotTailRingInner, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(COMMITTED_FLUSH_RING_TTL_MS);
        while guard.committed_flushes_order.len() > MAX_COMMITTED_FLUSHES_TRACKED
            || guard
                .committed_flushes_order
                .front()
                .is_some_and(|(_, ts)| *ts < cutoff)
        {
            if let Some((old_fid, old_ts)) = guard.committed_flushes_order.pop_front() {
                if guard.committed_flushes.get(&old_fid).copied() == Some(old_ts) {
                    guard.committed_flushes.remove(&old_fid);
                }
            }
        }
        if guard.committed_flushes.len() > MAX_COMMITTED_FLUSHES_TRACKED {
            guard.committed_flushes.retain(|_, ts| *ts >= cutoff);
        }
    }

    fn record_evicted_uncommitted_locked(
        guard: &mut HotTailRingInner,
        flush_id: String,
        now_ms: i64,
    ) {
        if guard.evicted_uncommitted_set.insert(flush_id.clone()) {
            guard
                .evicted_uncommitted_flushes
                .push_back((flush_id, now_ms));
        }
        Self::prune_evicted_uncommitted_locked(guard, now_ms);
    }

    fn remove_evicted_uncommitted_locked(guard: &mut HotTailRingInner, flush_id: &str) -> bool {
        if guard.evicted_uncommitted_set.remove(flush_id) {
            guard
                .evicted_uncommitted_flushes
                .retain(|(fid, _)| fid != flush_id);
            true
        } else {
            false
        }
    }

    fn prune_evicted_uncommitted_locked(guard: &mut HotTailRingInner, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(EVICTED_UNCOMMITTED_TTL_MS);
        while guard.evicted_uncommitted_flushes.len() > MAX_EVICTED_UNCOMMITTED_TRACKED
            || guard
                .evicted_uncommitted_flushes
                .front()
                .is_some_and(|(_, ts)| *ts < cutoff)
        {
            if let Some((old_fid, _)) = guard.evicted_uncommitted_flushes.pop_front() {
                guard.evicted_uncommitted_set.remove(&old_fid);
            }
        }
    }

    fn record_purged_flush_locked(guard: &mut HotTailRingInner, flush_id: String, now_ms: i64) {
        if guard.purged_flush_set.insert(flush_id.clone()) {
            guard.purged_flush_ids.push_back((flush_id, now_ms));
        }
        Self::prune_purged_flushes_locked(guard, now_ms);
    }

    fn prune_purged_flushes_locked(guard: &mut HotTailRingInner, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(PURGED_FLUSH_TTL_MS);
        while guard.purged_flush_ids.len() > MAX_PURGED_FLUSH_TRACKED
            || guard
                .purged_flush_ids
                .front()
                .is_some_and(|(_, ts)| *ts < cutoff)
        {
            if let Some((old_fid, _)) = guard.purged_flush_ids.pop_front() {
                guard.purged_flush_set.remove(&old_fid);
            }
        }
    }

    fn record_evicted_committed_locked(
        guard: &mut HotTailRingInner,
        flush_id: String,
        committed_at_ms: i64,
        now_ms: i64,
    ) {
        if guard.evicted_committed_set.insert(flush_id.clone()) {
            guard
                .evicted_committed_flushes
                .push_back((flush_id, committed_at_ms));
        }
        let hist_cutoff = now_ms.saturating_sub(EVICTED_COMMITTED_HISTORY_MS);
        while guard.evicted_committed_flushes.len() > MAX_EVICTED_COMMITTED_TRACKED
            || guard
                .evicted_committed_flushes
                .front()
                .is_some_and(|(_, ts)| *ts < hist_cutoff)
        {
            if let Some((old_fid, _)) = guard.evicted_committed_flushes.pop_front() {
                guard.evicted_committed_set.remove(&old_fid);
            }
        }
    }

    fn account_evicted_chunk_locked(
        &self,
        guard: &mut HotTailRingInner,
        evicted: HotTailChunk,
        now_ms: i64,
    ) {
        let accounted = evicted.accounted_bytes();
        guard.current_bytes = guard.current_bytes.saturating_sub(accounted);
        if evicted.meta.committed_at_ms.is_none() {
            guard.uncommitted_bytes = guard.uncommitted_bytes.saturating_sub(accounted);
            guard.uncommitted_chunks = guard.uncommitted_chunks.saturating_sub(1);
        }
        Self::recompute_evicted_through_seq_locked(guard);
        self.chunks_evicted_total.fetch_add(1, Ordering::Relaxed);
        if let Some(committed_at) = evicted.meta.committed_at_ms {
            Self::record_evicted_committed_locked(
                guard,
                evicted.meta.flush_id,
                committed_at,
                now_ms,
            );
        } else {
            Self::record_evicted_uncommitted_locked(guard, evicted.meta.flush_id, now_ms);
            self.uncommitted_evictions_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn evict_expired_locked(&self, guard: &mut HotTailRingInner, now_ms: i64) {
        let grace_ms = i64::try_from(self.cfg.grace_secs.saturating_mul(1_000)).unwrap_or(60_000);
        let mut idx = 0usize;
        while idx < guard.chunks.len() {
            let expired = guard.chunks[idx]
                .meta
                .committed_at_ms
                .is_some_and(|c_at| now_ms.saturating_sub(c_at) >= grace_ms);
            if expired {
                if let Some(evicted) = guard.chunks.remove(idx) {
                    self.account_evicted_chunk_locked(guard, evicted, now_ms);
                }
            } else {
                idx += 1;
            }
        }
        Self::prune_committed_flushes_locked(guard, now_ms);
        Self::prune_evicted_uncommitted_locked(guard, now_ms);
        Self::prune_purged_flushes_locked(guard, now_ms);
        let hist_cutoff = now_ms.saturating_sub(EVICTED_COMMITTED_HISTORY_MS);
        while let Some((_, ts)) = guard.evicted_committed_flushes.front() {
            if *ts >= hist_cutoff {
                break;
            }
            if let Some((old_fid, _)) = guard.evicted_committed_flushes.pop_front() {
                guard.evicted_committed_set.remove(&old_fid);
            }
        }
    }

    /// Zero-hop in-process snapshot for colocated Single-VM / Cloudflare Containers search
    /// (`NAN-6224`, Fable P0-3).
    ///
    /// Skips chunks whose `flush_id` is already in `committed_flush_ids` in-place and returns ALL
    /// surviving uncommitted chunks with NO HTTP 64-chunk / 16 MiB frame clamp!
    pub fn snapshot_uncommitted(
        &self,
        committed_flush_ids: &HashSet<String>,
    ) -> HotTailDirectSnapshot {
        let now_ms = now_unix_ms();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.evict_expired_locked(&mut guard, now_ms);
        self.sync_gauges_locked(&guard);

        let mut uncommitted_chunks = Vec::new();
        let mut dedup_dropped_chunks = 0usize;
        for chunk in &guard.chunks {
            if committed_flush_ids.contains(&chunk.meta.flush_id) {
                dedup_dropped_chunks += 1;
                continue;
            }
            uncommitted_chunks.push(chunk.clone());
        }
        let evicted_committed_flush_ids =
            guard.evicted_committed_flushes.iter().cloned().collect();
        let evicted_uncommitted_flush_ids = guard
            .evicted_uncommitted_flushes
            .iter()
            .map(|(fid, _)| fid.clone())
            .collect();

        HotTailDirectSnapshot {
            epoch_id: self.epoch_id.clone(),
            gdpr_epoch: guard.gdpr_epoch,
            uncommitted_chunks,
            dedup_dropped_chunks,
            evicted_committed_flush_ids,
            evicted_uncommitted_flush_ids,
        }
    }

    /// Snapshot all chunks with `seq > since_seq` bounded by `max_response_bytes` and `max_chunks`.
    pub fn poll_since(
        &self,
        since_seq: u64,
        max_response_bytes: usize,
        max_chunks: usize,
    ) -> HotTailPollBatch {
        let now_ms = now_unix_ms();
        let cap_bytes = max_response_bytes.clamp(64 * 1024, MAX_HOT_TAIL_RESPONSE_BYTES);
        let cap_chunks = max_chunks.clamp(1, MAX_HOT_TAIL_CHUNKS_PER_POLL);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.evict_expired_locked(&mut guard, now_ms);
        Self::recompute_evicted_through_seq_locked(&mut guard);
        self.sync_gauges_locked(&guard);

        let mut chunks_out = Vec::new();
        let mut metas_out = Vec::new();
        let mut total_bytes = 0usize;
        for chunk in &guard.chunks {
            if chunk.meta.seq <= since_seq {
                continue;
            }
            let sz = chunk.seg_bytes.len();
            if !chunks_out.is_empty()
                && (chunks_out.len() >= cap_chunks || total_bytes.saturating_add(sz) > cap_bytes)
            {
                break;
            }
            total_bytes = total_bytes.saturating_add(sz);
            metas_out.push(chunk.meta.clone());
            chunks_out.push(chunk.clone());
        }

        // Fable P1-1: Transmit ONLY ring-resident committed flush IDs plus newest grace-window
        // commits, strictly capped so header JSON stays well below 256 KiB at any flush rate!
        let grace_window_ms =
            i64::try_from(self.cfg.grace_secs.saturating_mul(2_000)).unwrap_or(120_000);
        let recent_commit_cutoff = now_ms.saturating_sub(grace_window_ms);
        let mut committed_flush_ids: Vec<String> = Vec::new();
        let mut committed_seen: HashSet<&str> = HashSet::new();
        for chunk in &guard.chunks {
            if chunk.meta.committed_at_ms.is_some()
                && committed_seen.insert(chunk.meta.flush_id.as_str())
            {
                committed_flush_ids.push(chunk.meta.flush_id.clone());
                if committed_flush_ids.len() >= MAX_WIRE_COMMITTED_FLUSH_IDS {
                    break;
                }
            }
        }
        if committed_flush_ids.len() < MAX_WIRE_COMMITTED_FLUSH_IDS {
            for (fid, ts) in guard.committed_flushes_order.iter().rev() {
                if *ts < recent_commit_cutoff {
                    break;
                }
                if committed_seen.insert(fid.as_str()) {
                    committed_flush_ids.push(fid.clone());
                    if committed_flush_ids.len() >= MAX_WIRE_COMMITTED_FLUSH_IDS {
                        break;
                    }
                }
            }
        }
        let evicted_comm_skip = guard
            .evicted_committed_flushes
            .len()
            .saturating_sub(MAX_WIRE_EVICTED_COMMITTED_IDS);
        let evicted_committed_flush_ids: Vec<(String, i64)> = guard
            .evicted_committed_flushes
            .iter()
            .skip(evicted_comm_skip)
            .cloned()
            .collect();
        let evicted_uncomm_skip = guard
            .evicted_uncommitted_flushes
            .len()
            .saturating_sub(MAX_WIRE_EVICTED_UNCOMMITTED_IDS);
        let evicted_uncommitted_flush_ids: Vec<String> = guard
            .evicted_uncommitted_flushes
            .iter()
            .skip(evicted_uncomm_skip)
            .map(|(fid, _)| fid.clone())
            .collect();
        let gdpr_purged_tenants: Vec<(u64, String)> =
            guard.gdpr_purged_tenants.iter().cloned().collect();

        HotTailPollBatch {
            header: HotTailPollHeader {
                node_id: self.node_id.clone(),
                epoch_id: self.epoch_id.clone(),
                gdpr_epoch: guard.gdpr_epoch,
                gdpr_purged_tenants,
                latest_seq: guard.next_seq.saturating_sub(1),
                evicted_through_seq: guard.evicted_through_seq,
                committed_flush_ids,
                evicted_committed_flush_ids,
                evicted_uncommitted_flush_ids,
                chunks: metas_out,
            },
            chunks: chunks_out,
        }
    }

    /// Long-poll waiting up to `min(wait_ms, 5000)` for new chunks, epoch mismatch, GDPR purge,
    /// or eviction beyond `since_seq`.
    pub async fn wait_for_poll(
        &self,
        since_seq: u64,
        known_epoch: Option<&str>,
        known_gdpr_epoch: Option<u64>,
        wait_ms: u64,
    ) -> HotTailPollBatch {
        let clamped_wait = wait_ms.min(MAX_HOT_TAIL_WAIT_MS);
        let has_immediate_update = || -> bool {
            if let Some(ep) = known_epoch {
                if !ep.is_empty() && ep != self.epoch_id {
                    return true;
                }
            }
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let latest = guard.next_seq.saturating_sub(1);
            if latest > since_seq || guard.evicted_through_seq > since_seq {
                return true;
            }
            if let Some(g) = known_gdpr_epoch {
                if guard.gdpr_epoch > g {
                    return true;
                }
            }
            false
        };

        if clamped_wait > 0 {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register waiter before re-checking condition (zero missed wakeups!).
            notified.as_mut().enable();
            if !has_immediate_update() {
                let _ =
                    tokio::time::timeout(Duration::from_millis(clamped_wait), notified).await;
            }
        }

        let effective_since = if known_epoch
            .is_some_and(|ep| !ep.is_empty() && ep != self.epoch_id)
        {
            0
        } else {
            since_seq
        };
        self.poll_since(
            effective_since,
            MAX_HOT_TAIL_RESPONSE_BYTES,
            MAX_HOT_TAIL_CHUNKS_PER_POLL,
        )
    }

    /// Render bounded-cardinality Prometheus metrics for ingest `/metrics`.
    pub fn render_prometheus_metrics(&self) -> String {
        use std::fmt::Write as FmtWrite;
        let mut out = String::with_capacity(512);
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_ring_chunks Current in-memory hot-tail chunks buffered on this ingest node."
        );
        let _ = writeln!(out, "# TYPE nanostore_hot_tail_ring_chunks gauge");
        let _ = writeln!(
            out,
            "nanostore_hot_tail_ring_chunks {}",
            self.current_chunks_gauge.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_ring_bytes Current in-memory hot-tail ring bytes on this ingest node."
        );
        let _ = writeln!(out, "# TYPE nanostore_hot_tail_ring_bytes gauge");
        let _ = writeln!(
            out,
            "nanostore_hot_tail_ring_bytes {}",
            self.current_bytes_gauge.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_chunks_emitted_total Total hot-tail .seg chunks emitted after WAL fsync."
        );
        let _ = writeln!(out, "# TYPE nanostore_hot_tail_chunks_emitted_total counter");
        let _ = writeln!(
            out,
            "nanostore_hot_tail_chunks_emitted_total {}",
            self.chunks_emitted_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_chunks_evicted_total Total hot-tail chunks evicted from the ring."
        );
        let _ = writeln!(out, "# TYPE nanostore_hot_tail_chunks_evicted_total counter");
        let _ = writeln!(
            out,
            "nanostore_hot_tail_chunks_evicted_total {}",
            self.chunks_evicted_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_uncommitted_evictions_total Total uncommitted hot-tail chunks evicted due to ring memory cap."
        );
        let _ = writeln!(
            out,
            "# TYPE nanostore_hot_tail_uncommitted_evictions_total counter"
        );
        let _ = writeln!(
            out,
            "nanostore_hot_tail_uncommitted_evictions_total {}",
            self.uncommitted_evictions_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_gdpr_purges_total Total GDPR hot-tail ring purges."
        );
        let _ = writeln!(out, "# TYPE nanostore_hot_tail_gdpr_purges_total counter");
        let _ = writeln!(
            out,
            "nanostore_hot_tail_gdpr_purges_total {}",
            self.gdpr_purges_total.load(Ordering::Relaxed)
        );
        out
    }
}

// =============================================================================
// Search-Side Bounded Hot-Tail Mirror (`HotTailMirror`)
// =============================================================================

#[derive(Clone)]
struct MirroredChunkEntry {
    meta: HotTailChunkMeta,
    live_segment: Arc<LiveSegment>,
    accounted_bytes: usize,
    /// True once ingest reported this chunk's `flush_id` as committed (eligible for priority
    /// eviction under mirror RAM pressure, while STILL retained for dedup until catalog confirms).
    ingest_reported_committed: bool,
    /// Timestamp when the search pod's catalog mirror first confirmed this chunk's `flush_id`.
    /// Retained for a short 10s grace window after catalog confirmation so concurrent queries
    /// holding a just-pinned pre-refresh catalog view can NEVER observe a dropped chunk!
    catalog_confirmed_at_ms: Option<i64>,
}

struct MirroredNodeState {
    node_id: String,
    base_url: String,
    epoch_id: Option<String>,
    gdpr_epoch: u64,
    last_seq: u64,
    evicted_through_seq: u64,
    chunks: VecDeque<MirroredChunkEntry>,
    evicted_committed_flushes: Vec<(String, i64)>,
    evicted_uncommitted_flushes: HashSet<String>,
    /// Set when `epoch_id` changed (ingest crash/restart + WAL replay); cleared once the catalog
    /// snapshot timestamp advances past this instant.
    epoch_reset_sync_at_ms: Option<i64>,
    /// Bounded map (`flush_id -> recorded_at_ms`) of uncommitted chunks dropped by mirror RAM cap;
    /// entries expire after `EVICTED_UNCOMMITTED_TTL_MS` or once catalog confirms commit (Fable R2-P2-1).
    mirror_overflow_flushes: HashMap<String, i64>,
    consecutive_failures: u32,
    last_error: Option<String>,
    last_success_at: Option<Instant>,
    discovered_at: Instant,
    active: bool,
}

impl MirroredNodeState {
    fn new(node_id: String, base_url: String) -> Self {
        Self {
            node_id,
            base_url,
            epoch_id: None,
            gdpr_epoch: 0,
            last_seq: 0,
            evicted_through_seq: 0,
            chunks: VecDeque::new(),
            evicted_committed_flushes: Vec::new(),
            evicted_uncommitted_flushes: HashSet::new(),
            epoch_reset_sync_at_ms: None,
            mirror_overflow_flushes: HashMap::new(),
            consecutive_failures: 0,
            last_error: None,
            last_success_at: None,
            discovered_at: Instant::now(),
            active: true,
        }
    }
}

/// Direct zero-hop in-process ring attachment state (Single-VM / embedded / test fast path).
struct DirectRingState {
    ring: Arc<HotTailRing>,
    last_epoch_id: String,
    last_gdpr_epoch: u64,
    epoch_reset_sync_at_ms: Option<i64>,
    opened_cache: HashMap<u64, Arc<LiveSegment>>,
}

struct HotTailMirrorInner {
    nodes: BTreeMap<String, MirroredNodeState>,
    direct_rings: BTreeMap<String, DirectRingState>,
    total_mirrored_bytes: usize,
    total_mirrored_chunks: usize,
    /// Optional forced degraded reasons injected/recorded when discovery itself fails.
    discovery_error: Option<String>,
}

/// Query-time snapshot returned by [`HotTailMirror::snapshot_for_query`].
#[derive(Clone, Default)]
pub struct HotTailQuerySnapshot {
    /// Validated, resident in-memory `Arc<LiveSegment>`s backed by `MemoryByteReader` whose
    /// `flush_id` is NOT yet committed in the pinned catalog snapshot.
    pub segments: Vec<Arc<LiveSegment>>,
    /// Number of hot-tail chunks dropped because their `flush_id` is already in catalog.
    pub dedup_dropped_chunks: usize,
    /// True when an active ingest node reports a recently evicted committed `flush_id` missing
    /// from the pinned catalog OR an ingest `epoch_id` reset happened after `catalog_synced_at_ms`.
    /// Callers MUST force ONE catalog refresh and re-call `snapshot_for_query`.
    pub needs_catalog_refresh: bool,
    /// Visible partial/degraded warning messages (unreachable active ingest peer, ring/mirror
    /// overflow, or unresolved stale watermark after catalog refresh).
    pub degraded_reasons: Vec<String>,
}

/// Callback fetching currently active ingest nodes (typically from `nanostore_ingest_nodes`).
pub type ActiveNodesFetcher =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<ActiveIngestNode>>> + Send>> + Send + Sync>;

/// Callback triggered when an ingest node changes `epoch_id` (crash/WAL replay) or reports an
/// eviction ahead of the search mirror so the background catalog refresher wakes immediately.
pub type CatalogSyncWakeCallback = Arc<dyn Fn() + Send + Sync>;

/// Search-side bounded in-memory hot-tail mirror (`NAN-6224`).
///
/// Works identically across AWS EKS, GCP GKE, Azure AKS, on-prem RustFS, Single-VM Docker Compose,
/// and Cloudflare Containers enclaves via dynamic `nanostore_ingest_nodes` discovery, static
/// `NANO_OCSF_INGEST_URLS` fallback, or zero-hop direct `Arc<HotTailRing>` attachment.
pub struct HotTailMirror {
    cfg: HotTailConfig,
    inner: Mutex<HotTailMirrorInner>,
    stop_tx: Mutex<Option<watch::Sender<bool>>>,
    stopped: AtomicBool,
    /// Monotonic local GDPR purge generation bumped inside `inner` lock on every
    /// `purge_all_for_gdpr()` / `purge_tenant_for_gdpr()` call so in-flight HTTP poll responses
    /// captured before the purge are discarded cleanly instead of resurrecting erased PII (Fable P0-1).
    local_gdpr_gen: AtomicU64,
    /// Wakes all per-node long-poll workers immediately when `purge_all_for_gdpr()` resets node
    /// watermarks to `0`, cancelling in-flight 2s long-poll waits so surviving uncommitted chunks
    /// re-sync in `<5ms` (Fable R2-P1-2).
    repoll_notify: Notify,
    // Bounded-cardinality Prometheus metrics
    dedup_dropped_chunks_total: AtomicU64,
    stale_catalog_refreshes_total: AtomicU64,
    gdpr_purges_total: AtomicU64,
    mirror_chunks_gauge: AtomicUsize,
    mirror_bytes_gauge: AtomicUsize,
    active_nodes_gauge: AtomicUsize,
    degraded_nodes_gauge: AtomicUsize,
}

impl std::fmt::Debug for HotTailMirror {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HotTailMirror")
            .field("chunks", &self.mirror_chunks_gauge.load(Ordering::Relaxed))
            .field("bytes", &self.mirror_bytes_gauge.load(Ordering::Relaxed))
            .field("max_bytes", &self.cfg.search_max_bytes)
            .field("active_nodes", &self.active_nodes_gauge.load(Ordering::Relaxed))
            .finish()
    }
}

/// Strictly parse and normalize an ingest base URL via `reqwest::Url` (Fable P1-2):
/// - Accepts ONLY `http://` or `https://` with non-empty host.
/// - Rejects userinfo (`user:pass@`), query strings, fragments, and arbitrary paths outside
///   `"" | "/" | "/ingest" | "/health"`.
/// - Returns canonical `"{scheme}://{host}[:{port}]"`.
pub fn normalize_ingest_base_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    let host = parsed.host_str()?;
    if host.is_empty() {
        return None;
    }
    let path = parsed.path().trim_end_matches('/');
    if !matches!(path, "" | "/ingest" | "/health") {
        return None;
    }
    let mut canonical = String::new();
    canonical.push_str(parsed.scheme());
    canonical.push_str("://");
    canonical.push_str(host);
    if let Some(port) = parsed.port() {
        use std::fmt::Write as _;
        let _ = write!(canonical, ":{port}");
    }
    Some(canonical)
}

/// Resolve static fallback ingest base URLs from `NANO_OCSF_INGEST_URLS` / `NANO_OCSF_INGEST_URL`.
pub fn resolve_static_ingest_base_urls_from_env() -> Vec<String> {
    resolve_static_ingest_base_urls_from_lookup(|k| std::env::var(k).ok())
}

pub fn resolve_static_ingest_base_urls_from_lookup<F>(mut lookup: F) -> Vec<String>
where
    F: FnMut(&str) -> Option<String>,
{
    let mut urls = Vec::new();
    if let Some(raw_list) = lookup("NANO_OCSF_INGEST_URLS") {
        for part in raw_list.split(|c: char| c == ',' || c.is_whitespace()) {
            if let Some(base) = normalize_ingest_base_url(part) {
                if !urls.iter().any(|u| u == &base) {
                    urls.push(base);
                }
            }
        }
    }
    if let Some(single) = lookup("NANO_OCSF_INGEST_URL") {
        if let Some(base) = normalize_ingest_base_url(&single) {
            if !urls.iter().any(|u| u == &base) {
                urls.push(base);
            }
        }
    }
    urls
}

/// Open a hot-tail `.seg` chunk via `MemoryByteReader` AND cross-check its verified `.seg` footer
/// `tenant_id` and `class_uid` against the wire header metadata (Fable P1-5).
///
/// Returns `(live_segment, canonical_footer_tenant_id)`.
fn open_chunk_as_live_segment(chunk: &HotTailChunk) -> Result<(Arc<LiveSegment>, String)> {
    let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::from_arc(Arc::clone(
        &chunk.seg_bytes,
    ))))
    .with_context(|| {
        format!(
            "open hot-tail .seg chunk seq={} flush_id={}",
            chunk.meta.seq, chunk.meta.flush_id
        )
    })?;
    let live_seg = LiveSegment::resident(Arc::new(reader));
    let footer_meta = live_seg.meta();
    if footer_meta.class_uid != chunk.meta.class_uid {
        bail!(
            "hot-tail chunk seq={} footer class_uid={} mismatches header class_uid={}",
            chunk.meta.seq,
            footer_meta.class_uid,
            chunk.meta.class_uid
        );
    }
    let footer_tenant = {
        let t = footer_meta.tenant_id.trim();
        if t.is_empty() {
            "default".to_string()
        } else {
            t.to_string()
        }
    };
    let header_matches = if chunk.meta.tenant_ids.is_empty() {
        footer_tenant.eq_ignore_ascii_case("default")
    } else {
        chunk.meta.tenant_ids.len() == 1
            && chunk.meta.tenant_ids[0].eq_ignore_ascii_case(&footer_tenant)
    };
    if !header_matches {
        bail!(
            "hot-tail chunk seq={} footer tenant_id={:?} mismatches header tenant_ids={:?}",
            chunk.meta.seq,
            footer_tenant,
            chunk.meta.tenant_ids
        );
    }
    Ok((live_seg, footer_tenant))
}

impl HotTailMirror {
    pub fn new(cfg: HotTailConfig) -> Self {
        Self {
            cfg,
            inner: Mutex::new(HotTailMirrorInner {
                nodes: BTreeMap::new(),
                direct_rings: BTreeMap::new(),
                total_mirrored_bytes: 0,
                total_mirrored_chunks: 0,
                discovery_error: None,
            }),
            stop_tx: Mutex::new(None),
            stopped: AtomicBool::new(false),
            local_gdpr_gen: AtomicU64::new(0),
            repoll_notify: Notify::new(),
            dedup_dropped_chunks_total: AtomicU64::new(0),
            stale_catalog_refreshes_total: AtomicU64::new(0),
            gdpr_purges_total: AtomicU64::new(0),
            mirror_chunks_gauge: AtomicUsize::new(0),
            mirror_bytes_gauge: AtomicUsize::new(0),
            active_nodes_gauge: AtomicUsize::new(0),
            degraded_nodes_gauge: AtomicUsize::new(0),
        }
    }

    pub fn config(&self) -> &HotTailConfig {
        &self.cfg
    }

    /// Monotonic local GDPR purge generation captured before HTTP polls so in-flight responses
    /// decoded across a local GDPR purge are rejected cleanly (Fable P0-1).
    pub fn local_gdpr_gen(&self) -> u64 {
        self.local_gdpr_gen.load(Ordering::Acquire)
    }

    /// Zero-hop in-process fast path: attach a colocated [`HotTailRing`] directly without any HTTP
    /// serialization or loopback socket hop (Single-VM / embedded / Cloudflare Containers / tests).
    pub fn attach_in_process_ring(&self, ring: Arc<HotTailRing>) {
        let node_id = ring.node_id().to_string();
        let epoch_id = ring.epoch_id().to_string();
        let gdpr_epoch = ring.gdpr_epoch();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let epoch_reset = guard
            .direct_rings
            .get(&node_id)
            .is_some_and(|prev| prev.last_epoch_id != epoch_id);
        guard.direct_rings.insert(
            node_id,
            DirectRingState {
                ring,
                last_epoch_id: epoch_id,
                last_gdpr_epoch: gdpr_epoch,
                epoch_reset_sync_at_ms: epoch_reset.then(now_unix_ms),
                opened_cache: HashMap::new(),
            },
        );
        self.active_nodes_gauge.store(
            guard
                .nodes
                .values()
                .filter(|n| n.active)
                .count()
                .saturating_add(guard.direct_rings.len()),
            Ordering::Relaxed,
        );
    }

    /// Detach an in-process [`HotTailRing`] by `node_id`.
    pub fn detach_in_process_ring(&self, node_id: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.direct_rings.remove(node_id);
        self.active_nodes_gauge.store(
            guard
                .nodes
                .values()
                .filter(|n| n.active)
                .count()
                .saturating_add(guard.direct_rings.len()),
            Ordering::Relaxed,
        );
    }

    /// Record a stale-catalog refresh triggered by [`HotTailQuerySnapshot::needs_catalog_refresh`].
    pub fn record_stale_catalog_refresh(&self) {
        self.stale_catalog_refreshes_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Immediately purge ALL mirrored chunks across every ingest node (called on PostgreSQL
    /// `LISTEN/NOTIFY` `:gdpr` erasure signal and on `PgListener` reconnect).
    ///
    /// Resets per-node watermarks (`last_seq = 0`, `evicted_through_seq = 0`), clears overflow
    /// state, arms `epoch_reset_sync_at_ms`, and wakes all per-node pollers via `repoll_notify`
    /// so surviving tenants' uncommitted hot-tail chunks re-sync in `<5ms` while GDPR-erased
    /// tenants stay absent (Fable R2-P1-2).
    pub fn purge_all_for_gdpr(&self) -> usize {
        let now_ms = now_unix_ms();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Bump `local_gdpr_gen` strictly under `inner` lock so concurrent `apply_poll_batch_fenced`
        // calls cannot race pre-purge HTTP responses into the mirror (Fable P0-1).
        self.local_gdpr_gen.fetch_add(1, Ordering::AcqRel);
        let mut removed = 0usize;
        for node in guard.nodes.values_mut() {
            removed += node.chunks.len();
            node.chunks.clear();
            node.last_seq = 0;
            node.evicted_through_seq = 0;
            node.mirror_overflow_flushes.clear();
            node.epoch_reset_sync_at_ms = Some(now_ms);
        }
        for direct in guard.direct_rings.values_mut() {
            direct.opened_cache.clear();
        }
        guard.total_mirrored_bytes = 0;
        guard.total_mirrored_chunks = 0;
        self.gdpr_purges_total.fetch_add(1, Ordering::Relaxed);
        self.mirror_chunks_gauge.store(0, Ordering::Relaxed);
        self.mirror_bytes_gauge.store(0, Ordering::Relaxed);
        drop(guard);
        self.repoll_notify.notify_waiters();
        removed
    }

    /// Immediately purge mirrored chunks belonging to `tenant_id` across every ingest node.
    pub fn purge_tenant_for_gdpr(&self, tenant_id: &str) -> usize {
        let norm_tenant = {
            let t = tenant_id.trim();
            if t.is_empty() {
                "default".to_ascii_lowercase()
            } else {
                t.to_ascii_lowercase()
            }
        };
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.local_gdpr_gen.fetch_add(1, Ordering::AcqRel);
        let mut removed = 0usize;
        let mut total_bytes = 0usize;
        let mut total_chunks = 0usize;
        for node in guard.nodes.values_mut() {
            let mut kept = VecDeque::with_capacity(node.chunks.len());
            while let Some(entry) = node.chunks.pop_front() {
                let matches = entry
                    .meta
                    .tenant_ids
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case(&norm_tenant))
                    || (norm_tenant == "default" && entry.meta.tenant_ids.is_empty());
                if matches {
                    removed += 1;
                } else {
                    total_bytes = total_bytes.saturating_add(entry.accounted_bytes);
                    total_chunks += 1;
                    kept.push_back(entry);
                }
            }
            node.chunks = kept;
        }
        for direct in guard.direct_rings.values_mut() {
            direct.opened_cache.clear();
        }
        guard.total_mirrored_bytes = total_bytes;
        guard.total_mirrored_chunks = total_chunks;
        self.gdpr_purges_total.fetch_add(1, Ordering::Relaxed);
        self.mirror_chunks_gauge
            .store(total_chunks, Ordering::Relaxed);
        self.mirror_bytes_gauge
            .store(total_bytes, Ordering::Relaxed);
        removed
    }

    /// Mark mirrored chunks whose `flush_id` is now confirmed in the catalog snapshot, and reclaim
    /// chunks that have been catalog-confirmed for at least `10s` (guaranteeing any concurrent
    /// query holding a just-pinned pre-refresh catalog snapshot never observes a dropped chunk!).
    pub fn prune_committed_flushes(&self, committed_flush_ids: &HashSet<String>) -> usize {
        if committed_flush_ids.is_empty() {
            return 0;
        }
        const MIRROR_CATALOG_CONFIRMED_GRACE_MS: i64 = 10_000;
        let now_ms = now_unix_ms();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut pruned = 0usize;
        let mut total_bytes = 0usize;
        let mut total_chunks = 0usize;
        for node in guard.nodes.values_mut() {
            let mut kept = VecDeque::with_capacity(node.chunks.len());
            while let Some(mut entry) = node.chunks.pop_front() {
                if committed_flush_ids.contains(&entry.meta.flush_id) {
                    entry.ingest_reported_committed = true;
                    let confirmed_at = *entry.catalog_confirmed_at_ms.get_or_insert(now_ms);
                    if now_ms.saturating_sub(confirmed_at) >= MIRROR_CATALOG_CONFIRMED_GRACE_MS {
                        pruned += 1;
                        Self::record_node_evicted_committed(
                            node,
                            entry.meta.flush_id,
                            confirmed_at,
                            now_ms,
                        );
                        continue;
                    }
                }
                total_bytes = total_bytes.saturating_add(entry.accounted_bytes);
                total_chunks += 1;
                kept.push_back(entry);
            }
            node.chunks = kept;
            let overflow_cutoff = now_ms.saturating_sub(EVICTED_UNCOMMITTED_TTL_MS);
            node.mirror_overflow_flushes
                .retain(|fid, ts| !committed_flush_ids.contains(fid) && *ts >= overflow_cutoff);
        }
        guard.total_mirrored_bytes = total_bytes;
        guard.total_mirrored_chunks = total_chunks;
        self.mirror_chunks_gauge
            .store(total_chunks, Ordering::Relaxed);
        self.mirror_bytes_gauge
            .store(total_bytes, Ordering::Relaxed);
        pruned
    }

    /// Apply one decoded [`HotTailPollBatch`] received from `node_id` (also callable directly in
    /// unit & chaos tests).
    ///
    /// Returns `(epoch_changed_or_repoll, needs_catalog_wake)`.
    pub fn apply_poll_batch(
        &self,
        node_id: &str,
        base_url: &str,
        batch: HotTailPollBatch,
    ) -> (bool, bool) {
        self.apply_poll_batch_fenced(node_id, base_url, batch, None)
    }

    /// GDPR-fenced variant of [`Self::apply_poll_batch`] (`NAN-6224`, Fable P0-1 / P0-2 / P1-5 / P2-2):
    ///
    /// - Verifies `.seg` footer `tenant_id` and `class_uid` against header metadata and
    ///   canonicalizes `entry.meta.tenant_ids` from the verified `.seg` footer.
    /// - Charges `live_seg.estimated_heap_bytes()` in addition to raw `.seg` bytes against
    ///   `search_max_bytes`.
    /// - Discards the in-flight response if `expected_local_gdpr_gen` changed while the HTTP poll
    ///   was in flight (zero GDPR zombie PII resurrection!).
    /// - Never advances `node.last_seq` past any surviving chunk in `opened_chunks`.
    pub fn apply_poll_batch_fenced(
        &self,
        node_id: &str,
        base_url: &str,
        batch: HotTailPollBatch,
        expected_local_gdpr_gen: Option<u64>,
    ) -> (bool, bool) {
        // Open validated `.seg` headers OUTSIDE the mirror lock so concurrent queries never block.
        let mut opened_chunks: Vec<MirroredChunkEntry> = Vec::with_capacity(batch.chunks.len());
        let committed_set: HashSet<&str> = batch
            .header
            .committed_flush_ids
            .iter()
            .map(String::as_str)
            .collect();
        for mut chunk in batch.chunks {
            match open_chunk_as_live_segment(&chunk) {
                Ok((live_seg, footer_tenant)) => {
                    // Fable P1-5: canonicalize tenant_ids directly from the verified `.seg` footer
                    // so GDPR purges can NEVER be bypassed by a header mismatch.
                    chunk.meta.tenant_ids = vec![footer_tenant];
                    // Fable P2-2: charge BOTH raw `.seg` backing bytes AND resident `SegmentReader`
                    // heap RSS (stripe indexes, dictionaries, bloom/zone-map filters).
                    let accounted_bytes = chunk
                        .accounted_bytes()
                        .saturating_add(live_seg.estimated_heap_bytes());
                    let ingest_reported_committed = chunk.meta.committed_at_ms.is_some()
                        || committed_set.contains(chunk.meta.flush_id.as_str());
                    opened_chunks.push(MirroredChunkEntry {
                        meta: chunk.meta,
                        live_segment: live_seg,
                        accounted_bytes,
                        ingest_reported_committed,
                        catalog_confirmed_at_ms: None,
                    });
                }
                Err(err) => {
                    tracing::warn!(
                        node_id = %node_id,
                        seq = chunk.meta.seq,
                        flush_id = %chunk.meta.flush_id,
                        error = %format!("{err:#}"),
                        "rejecting invalid hot-tail .seg chunk from ingest peer"
                    );
                }
            }
        }

        let now_ms = now_unix_ms();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Fable P0-1: If a local GDPR purge ran while this HTTP poll was in flight, drop the
        // pre-purge response cleanly and immediately trigger a fresh re-poll + catalog wake!
        if expected_local_gdpr_gen
            .is_some_and(|exp| self.local_gdpr_gen.load(Ordering::Acquire) != exp)
        {
            return (true, true);
        }

        let mut epoch_changed = false;
        let mut needs_catalog_wake = false;

        let (prev_bytes_for_node, prev_chunks_for_node) = guard
            .nodes
            .get(node_id)
            .map(|n| {
                (
                    n.chunks.iter().map(|c| c.accounted_bytes).sum::<usize>(),
                    n.chunks.len(),
                )
            })
            .unwrap_or((0, 0));

        let node = guard
            .nodes
            .entry(node_id.to_string())
            .or_insert_with(|| MirroredNodeState::new(node_id.to_string(), base_url.to_string()));
        node.base_url = base_url.to_string();
        node.active = true;
        node.consecutive_failures = 0;
        node.last_error = None;
        node.last_success_at = Some(Instant::now());

        // 1. Epoch change detection (ingest crash / restart + WAL replay): purge ALL chunks from
        //    the dead epoch immediately and reset watermark so new epoch starts cleanly from 0!
        if let Some(ref prev_epoch) = node.epoch_id {
            if prev_epoch != &batch.header.epoch_id {
                epoch_changed = true;
                needs_catalog_wake = true;
                node.chunks.clear();
                node.last_seq = 0;
                node.evicted_through_seq = 0;
                node.mirror_overflow_flushes.clear();
                node.epoch_reset_sync_at_ms = Some(now_ms);
                tracing::info!(
                    node_id = %node_id,
                    old_epoch = %prev_epoch,
                    new_epoch = %batch.header.epoch_id,
                    "Ingest hot-tail epoch changed (restart/WAL replay); purged stale-epoch chunks and waking catalog refresh"
                );
            }
        }
        node.epoch_id = Some(batch.header.epoch_id.clone());

        // 2. GDPR epoch bump detection: immediately drop purged tenant chunks (or fail-closed drop
        //    all chunks for this node if history didn't cover the full epoch jump!).
        if batch.header.gdpr_epoch > node.gdpr_epoch {
            let prev_gdpr = node.gdpr_epoch;
            let new_gdpr = batch.header.gdpr_epoch;
            let matching_tenants: Vec<String> = batch
                .header
                .gdpr_purged_tenants
                .iter()
                .filter(|(ep, _)| *ep > prev_gdpr)
                .map(|(_, t)| t.to_ascii_lowercase())
                .collect();
            let covered_start = batch
                .header
                .gdpr_purged_tenants
                .first()
                .map(|(ep, _)| *ep)
                .unwrap_or(u64::MAX);
            if matching_tenants.is_empty() || covered_start > prev_gdpr.saturating_add(1) {
                // Gap in purge history: fail closed by purging all mirrored chunks for this node.
                node.chunks.clear();
            } else {
                node.chunks.retain(|entry| {
                    let is_purged = matching_tenants.iter().any(|t| {
                        entry.meta.tenant_ids.iter().any(|et| et.eq_ignore_ascii_case(t))
                            || (t == "default" && entry.meta.tenant_ids.is_empty())
                    });
                    !is_purged
                });
            }
            node.gdpr_epoch = new_gdpr;
            self.gdpr_purges_total.fetch_add(1, Ordering::Relaxed);
        }

        // 3. Evicted watermark & committed/uncommitted metadata tracking.
        //    Fable P0-2: NEVER advance `node.last_seq` past the minimum `seq` present in
        //    `opened_chunks`! Clamp `evicted_through_seq` strictly below `opened_chunks` and
        //    advance `node.last_seq` AFTER inserting `opened_chunks`.
        let min_opened_seq = opened_chunks.iter().map(|c| c.meta.seq).min();
        let safe_evicted_through = match min_opened_seq {
            Some(min_seq) => batch
                .header
                .evicted_through_seq
                .min(min_seq.saturating_sub(1)),
            None => batch.header.evicted_through_seq,
        };
        if safe_evicted_through > node.last_seq {
            needs_catalog_wake = true;
        }
        node.evicted_through_seq = safe_evicted_through;
        // Merge (rather than overwrite) evicted committed flushes so locally mirror-evicted
        // committed flush_ids remain protected until their 5-minute safety horizon expires.
        for (fid, ts) in batch.header.evicted_committed_flush_ids {
            Self::record_node_evicted_committed(node, fid, ts, now_ms);
        }
        Self::prune_node_evicted_committed(node, now_ms);
        Self::prune_node_mirror_overflow(node, now_ms);
        node.evicted_uncommitted_flushes = batch
            .header
            .evicted_uncommitted_flush_ids
            .into_iter()
            .collect();

        // Update ingest_reported_committed on already-mirrored chunks.
        for existing in node.chunks.iter_mut() {
            if !existing.ingest_reported_committed
                && committed_set.contains(existing.meta.flush_id.as_str())
            {
                existing.ingest_reported_committed = true;
            }
        }

        // 4. Append new chunks in strict monotonic seq order (deduping overlapping retries).
        let mut existing_seqs: HashSet<u64> = node.chunks.iter().map(|c| c.meta.seq).collect();
        let mut max_inserted_seq = node.last_seq;
        for entry in opened_chunks {
            let seq = entry.meta.seq;
            if seq <= node.last_seq || !existing_seqs.insert(seq) {
                continue;
            }
            max_inserted_seq = max_inserted_seq.max(seq);
            node.chunks.push_back(entry);
        }
        node.last_seq = max_inserted_seq.max(safe_evicted_through);

        let new_bytes_for_node: usize = node.chunks.iter().map(|c| c.accounted_bytes).sum();
        let new_chunks_for_node = node.chunks.len();

        guard.total_mirrored_bytes = guard
            .total_mirrored_bytes
            .saturating_sub(prev_bytes_for_node)
            .saturating_add(new_bytes_for_node);
        guard.total_mirrored_chunks = guard
            .total_mirrored_chunks
            .saturating_sub(prev_chunks_for_node)
            .saturating_add(new_chunks_for_node);

        // 5. Enforce global bounded search mirror RAM cap (`NANO_HOT_TAIL_SEARCH_MAX_BYTES`),
        //    evicting committed chunks first before ever touching uncommitted chunks!
        Self::enforce_global_mirror_cap_locked(&mut guard, self.cfg.search_max_bytes);
        self.update_mirror_gauges_locked(&guard);

        (epoch_changed, needs_catalog_wake)
    }

    fn record_node_evicted_committed(
        node: &mut MirroredNodeState,
        flush_id: String,
        committed_at_ms: i64,
        now_ms: i64,
    ) {
        if !node
            .evicted_committed_flushes
            .iter()
            .any(|(f, _)| f == &flush_id)
        {
            node.evicted_committed_flushes
                .push((flush_id, committed_at_ms));
        }
        Self::prune_node_evicted_committed(node, now_ms);
    }

    fn prune_node_evicted_committed(node: &mut MirroredNodeState, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(EVICTED_COMMITTED_HISTORY_MS);
        node.evicted_committed_flushes
            .retain(|(_, ts)| *ts >= cutoff);
        if node.evicted_committed_flushes.len() > MAX_EVICTED_COMMITTED_TRACKED {
            let excess = node.evicted_committed_flushes.len() - MAX_EVICTED_COMMITTED_TRACKED;
            node.evicted_committed_flushes.drain(..excess);
        }
    }

    fn prune_node_mirror_overflow(node: &mut MirroredNodeState, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(EVICTED_UNCOMMITTED_TTL_MS);
        node.mirror_overflow_flushes
            .retain(|_, ts| *ts >= cutoff);
    }

    fn enforce_global_mirror_cap_locked(guard: &mut HotTailMirrorInner, max_bytes: usize) {
        let now_ms = now_unix_ms();
        while guard.total_mirrored_bytes > max_bytes && guard.total_mirrored_chunks > 0 {
            // Pass 1: find oldest committed chunk across all nodes.
            let mut best_committed: Option<(String, usize, i64)> = None;
            for (nid, node) in &guard.nodes {
                for (idx, chunk) in node.chunks.iter().enumerate() {
                    if chunk.ingest_reported_committed {
                        let ts = chunk.meta.emitted_at_ms;
                        if best_committed.as_ref().is_none_or(|b| ts < b.2) {
                            best_committed = Some((nid.clone(), idx, ts));
                        }
                        break;
                    }
                }
            }
            if let Some((nid, idx, _)) = best_committed {
                if let Some(node) = guard.nodes.get_mut(&nid) {
                    if let Some(evicted) = node.chunks.remove(idx) {
                        guard.total_mirrored_bytes = guard
                            .total_mirrored_bytes
                            .saturating_sub(evicted.accounted_bytes);
                        guard.total_mirrored_chunks = guard.total_mirrored_chunks.saturating_sub(1);
                        let evicted_ts = evicted
                            .catalog_confirmed_at_ms
                            .or(evicted.meta.committed_at_ms)
                            .unwrap_or(now_ms);
                        Self::record_node_evicted_committed(
                            node,
                            evicted.meta.flush_id,
                            evicted_ts,
                            now_ms,
                        );
                        continue;
                    }
                }
            }
            // Pass 2: no committed chunks left — evict oldest uncommitted chunk and mark overflow!
            let mut best_uncommitted: Option<(String, i64)> = None;
            for (nid, node) in &guard.nodes {
                if let Some(front) = node.chunks.front() {
                    let ts = front.meta.emitted_at_ms;
                    if best_uncommitted.as_ref().is_none_or(|b| ts < b.1) {
                        best_uncommitted = Some((nid.clone(), ts));
                    }
                }
            }
            if let Some((nid, _)) = best_uncommitted {
                if let Some(node) = guard.nodes.get_mut(&nid) {
                    if let Some(evicted) = node.chunks.pop_front() {
                        guard.total_mirrored_bytes = guard
                            .total_mirrored_bytes
                            .saturating_sub(evicted.accounted_bytes);
                        guard.total_mirrored_chunks = guard.total_mirrored_chunks.saturating_sub(1);
                        Self::prune_node_mirror_overflow(node, now_ms);
                        if node.mirror_overflow_flushes.len() < MAX_MIRROR_OVERFLOW_FLUSHES {
                            node.mirror_overflow_flushes
                                .insert(evicted.meta.flush_id, now_ms);
                        }
                        continue;
                    }
                }
            }
            break;
        }
    }

    fn update_mirror_gauges_locked(&self, guard: &HotTailMirrorInner) {
        self.mirror_chunks_gauge
            .store(guard.total_mirrored_chunks, Ordering::Relaxed);
        self.mirror_bytes_gauge
            .store(guard.total_mirrored_bytes, Ordering::Relaxed);
        let active_remote = guard.nodes.values().filter(|n| n.active).count();
        let degraded_remote = guard
            .nodes
            .values()
            .filter(|n| n.active && n.consecutive_failures > 0)
            .count();
        self.active_nodes_gauge.store(
            active_remote.saturating_add(guard.direct_rings.len()),
            Ordering::Relaxed,
        );
        self.degraded_nodes_gauge
            .store(degraded_remote, Ordering::Relaxed);
    }

    /// Record a poll transport / HTTP / decode failure for `node_id` so queries surface an
    /// explicit `PARTIAL_RESULTS_DEGRADED` warning instead of silently omitting that node's tail.
    pub fn record_node_poll_error(&self, node_id: &str, base_url: &str, err: String) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let node = guard
            .nodes
            .entry(node_id.to_string())
            .or_insert_with(|| MirroredNodeState::new(node_id.to_string(), base_url.to_string()));
        node.base_url = base_url.to_string();
        node.active = true;
        node.consecutive_failures = node.consecutive_failures.saturating_add(1);
        node.last_error = Some(err);
        self.update_mirror_gauges_locked(&guard);
    }

    /// Reconcile active node membership (marks disappeared nodes inactive and frees their memory).
    pub fn reconcile_active_nodes(&self, active_nodes: &[(String, String)]) {
        let active_map: HashMap<&str, &str> = active_nodes
            .iter()
            .map(|(id, url)| (id.as_str(), url.as_str()))
            .collect();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.discovery_error = None;
        for (id, url) in active_nodes {
            let entry = guard
                .nodes
                .entry(id.clone())
                .or_insert_with(|| MirroredNodeState::new(id.clone(), url.clone()));
            entry.base_url = url.clone();
            entry.active = true;
        }
        let stale_ids: Vec<String> = guard
            .nodes
            .keys()
            .filter(|id| !active_map.contains_key(id.as_str()))
            .cloned()
            .collect();
        for stale_id in stale_ids {
            if let Some(removed) = guard.nodes.remove(&stale_id) {
                let b: usize = removed.chunks.iter().map(|c| c.accounted_bytes).sum();
                guard.total_mirrored_bytes = guard.total_mirrored_bytes.saturating_sub(b);
                guard.total_mirrored_chunks = guard
                    .total_mirrored_chunks
                    .saturating_sub(removed.chunks.len());
            }
        }
        self.update_mirror_gauges_locked(&guard);
    }

    /// Snapshot deduplicated hot-tail segments against a pinned catalog snapshot's
    /// `committed_flush_ids` and `catalog_synced_at_ms`.
    ///
    /// Exact-once contract:
    /// 1. Caller pins the catalog snapshot FIRST.
    /// 2. Any hot-tail chunk whose `flush_id` is in `committed_flush_ids` is DROPPED (exact-once!).
    /// 3. If an active ingest node reports an evicted committed `flush_id` (within the 5-min
    ///    history window) NOT yet in `committed_flush_ids`, OR an `epoch_id` reset happened after
    ///    `catalog_synced_at_ms`, sets `needs_catalog_refresh = true` so caller forces ONE
    ///    immediate catalog refresh and retries `snapshot_for_query`.
    /// 4. If an active ingest node is unreachable / lagging / overflowed (or still inconsistent
    ///    after catalog refresh), populates `degraded_reasons` so search surfaces a visible
    ///    `PARTIAL_RESULTS_DEGRADED` warning instead of silently lying!
    pub fn snapshot_for_query(
        &self,
        committed_flush_ids: &HashSet<String>,
        catalog_synced_at_ms: i64,
    ) -> HotTailQuerySnapshot {
        let now_ms = now_unix_ms();
        let evicted_cutoff_ms = now_ms.saturating_sub(EVICTED_COMMITTED_HISTORY_MS);
        let lag_threshold = Duration::from_secs(
            (self.cfg.chunk_interval_ms.saturating_mul(5) / 1000).max(10),
        );

        let mut out = HotTailQuerySnapshot::default();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(ref derr) = guard.discovery_error {
            out.degraded_reasons.push(format!(
                "Hot-tail ingest node discovery degraded ({derr}); recent unflushed events may be delayed"
            ));
        }

        // 1. Remote HTTP-mirrored ingest nodes
        let mut unreachable_nodes: Vec<String> = Vec::new();
        let mut lagging_nodes: Vec<String> = Vec::new();
        let mut overflow_nodes: Vec<String> = Vec::new();
        let mut stale_nodes: Vec<String> = Vec::new();

        for node in guard.nodes.values_mut() {
            if !node.active {
                continue;
            }
            // Clear epoch-reset fence once the pinned catalog snapshot synced after the reset.
            if let Some(reset_ms) = node.epoch_reset_sync_at_ms {
                if catalog_synced_at_ms >= reset_ms {
                    node.epoch_reset_sync_at_ms = None;
                } else {
                    out.needs_catalog_refresh = true;
                    stale_nodes.push(node.node_id.clone());
                }
            }

            // Check whether any recently evicted committed flush is still absent from pinned catalog.
            let missing_evicted_committed = node
                .evicted_committed_flushes
                .iter()
                .any(|(fid, ts)| *ts >= evicted_cutoff_ms && !committed_flush_ids.contains(fid));
            if missing_evicted_committed {
                out.needs_catalog_refresh = true;
                if !stale_nodes.contains(&node.node_id) {
                    stale_nodes.push(node.node_id.clone());
                }
            }

            // Check uncommitted overflow (ingest ring or search mirror dropped uncommitted chunks
            // whose flush_id has NOT yet committed into the pinned catalog).
            Self::prune_node_mirror_overflow(node, now_ms);
            let has_uncommitted_overflow = node
                .evicted_uncommitted_flushes
                .iter()
                .any(|fid| !committed_flush_ids.contains(fid))
                || node
                    .mirror_overflow_flushes
                    .keys()
                    .any(|fid| !committed_flush_ids.contains(fid));
            if has_uncommitted_overflow {
                overflow_nodes.push(node.node_id.clone());
            }

            // Check reachability & liveness lag.
            if node.consecutive_failures > 0 {
                unreachable_nodes.push(node.node_id.clone());
            } else if let Some(last_ok) = node.last_success_at {
                if last_ok.elapsed() > lag_threshold {
                    lagging_nodes.push(node.node_id.clone());
                }
            } else if node.discovered_at.elapsed() > lag_threshold {
                unreachable_nodes.push(node.node_id.clone());
            }

            for entry in &node.chunks {
                if committed_flush_ids.contains(&entry.meta.flush_id) {
                    out.dedup_dropped_chunks += 1;
                    continue;
                }
                out.segments.push(Arc::clone(&entry.live_segment));
            }
        }

        // 2. Direct in-process zero-hop rings (Single-VM / embedded / Cloudflare Containers / tests)
        //    Fable P0-3: Uses `snapshot_uncommitted` directly so committed chunks in the 60s grace
        //    window NEVER trigger HTTP 64-chunk / 16 MiB truncation of live uncommitted chunks!
        for direct in guard.direct_rings.values_mut() {
            let direct_snap = direct.ring.snapshot_uncommitted(committed_flush_ids);
            if direct_snap.epoch_id != direct.last_epoch_id {
                direct.opened_cache.clear();
                direct.last_epoch_id = direct_snap.epoch_id;
                direct.epoch_reset_sync_at_ms = Some(now_ms);
            }
            if direct_snap.gdpr_epoch != direct.last_gdpr_epoch {
                direct.opened_cache.clear();
                direct.last_gdpr_epoch = direct_snap.gdpr_epoch;
            }
            if let Some(reset_ms) = direct.epoch_reset_sync_at_ms {
                if catalog_synced_at_ms >= reset_ms {
                    direct.epoch_reset_sync_at_ms = None;
                } else {
                    out.needs_catalog_refresh = true;
                    stale_nodes.push(direct.ring.node_id().to_string());
                }
            }
            out.dedup_dropped_chunks += direct_snap.dedup_dropped_chunks;
            let missing_evicted = direct_snap
                .evicted_committed_flush_ids
                .iter()
                .any(|(fid, ts)| *ts >= evicted_cutoff_ms && !committed_flush_ids.contains(fid));
            if missing_evicted {
                out.needs_catalog_refresh = true;
                let nid = direct.ring.node_id().to_string();
                if !stale_nodes.contains(&nid) {
                    stale_nodes.push(nid);
                }
            }
            if direct_snap
                .evicted_uncommitted_flush_ids
                .iter()
                .any(|fid| !committed_flush_ids.contains(fid))
            {
                overflow_nodes.push(direct.ring.node_id().to_string());
            }
            let mut active_seqs = HashSet::with_capacity(direct_snap.uncommitted_chunks.len());
            for chunk in &direct_snap.uncommitted_chunks {
                active_seqs.insert(chunk.meta.seq);
                let live_seg = if let Some(cached) = direct.opened_cache.get(&chunk.meta.seq) {
                    Arc::clone(cached)
                } else {
                    match open_chunk_as_live_segment(chunk) {
                        Ok((seg, _)) => {
                            direct.opened_cache.insert(chunk.meta.seq, Arc::clone(&seg));
                            seg
                        }
                        Err(err) => {
                            tracing::warn!(
                                node_id = %direct.ring.node_id(),
                                seq = chunk.meta.seq,
                                error = %format!("{err:#}"),
                                "failed opening in-process hot-tail .seg chunk"
                            );
                            continue;
                        }
                    }
                };
                out.segments.push(live_seg);
            }
            direct.opened_cache.retain(|seq, _| active_seqs.contains(seq));
        }

        if out.dedup_dropped_chunks > 0 {
            self.dedup_dropped_chunks_total
                .fetch_add(out.dedup_dropped_chunks as u64, Ordering::Relaxed);
        }

        if !unreachable_nodes.is_empty() {
            out.degraded_reasons.push(format!(
                "Hot-tail mirror could not reach {} active ingest node(s) ({}); most recent unflushed events from those nodes may be missing until flushed",
                unreachable_nodes.len(),
                unreachable_nodes.join(", ")
            ));
        }
        if !lagging_nodes.is_empty() {
            out.degraded_reasons.push(format!(
                "Hot-tail mirror is lagging behind {} active ingest node(s) ({}); sub-second results may be incomplete",
                lagging_nodes.len(),
                lagging_nodes.join(", ")
            ));
        }
        if !overflow_nodes.is_empty() {
            out.degraded_reasons.push(format!(
                "Hot-tail memory cap reached on {} ingest node(s) ({}); some unflushed events will appear once flushed to object storage",
                overflow_nodes.len(),
                overflow_nodes.join(", ")
            ));
        }
        if !stale_nodes.is_empty() {
            out.degraded_reasons.push(format!(
                "Hot-tail catalog watermark behind evicted chunks on {} ingest node(s) ({}); results may be briefly incomplete",
                stale_nodes.len(),
                stale_nodes.join(", ")
            ));
        }

        out
    }

    /// Spawn background node discovery + per-node long-poll tasks on a dedicated lightweight Tokio
    /// runtime thread (matching `MultiVmCatalogState`'s background refresher lifecycle).
    ///
    /// Safe to call once; calling [`Self::stop`] cleanly cancels every poller task and shuts down
    /// the background thread.
    pub fn start_background_polling(
        self: &Arc<Self>,
        nodes_fetcher: Option<ActiveNodesFetcher>,
        static_fallback_urls: Vec<String>,
        internal_token: Option<String>,
        on_catalog_sync_needed: Option<CatalogSyncWakeCallback>,
        discovery_interval: Option<Duration>,
    ) {
        let (stop_tx, stop_rx) = watch::channel(false);
        {
            let mut slot = self.stop_tx.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_some() || self.stopped.load(Ordering::Acquire) {
                return;
            }
            *slot = Some(stop_tx);
        }

        let mirror = Arc::clone(self);
        let disc_interval = discovery_interval.unwrap_or(DEFAULT_DISCOVERY_INTERVAL);
        let _ = std::thread::Builder::new()
            .name("nano-hot-tail-mirror".to_string())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    tracing::warn!("failed building tokio runtime for nano-hot-tail-mirror");
                    return;
                };
                rt.block_on(run_hot_tail_mirror_loop(
                    mirror,
                    nodes_fetcher,
                    static_fallback_urls,
                    internal_token,
                    on_catalog_sync_needed,
                    disc_interval,
                    stop_rx,
                ));
            });
    }

    /// Stop all background discovery and per-node long-poll tasks cleanly.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut slot) = self.stop_tx.lock() {
            if let Some(tx) = slot.take() {
                let _ = tx.send(true);
            }
        }
    }

    /// Render bounded-cardinality Prometheus metrics for search `/metrics`.
    pub fn render_prometheus_metrics(&self) -> String {
        use std::fmt::Write as FmtWrite;
        let mut out = String::with_capacity(512);
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_mirror_chunks Current hot-tail chunks mirrored in search RAM."
        );
        let _ = writeln!(out, "# TYPE nanostore_hot_tail_mirror_chunks gauge");
        let _ = writeln!(
            out,
            "nanostore_hot_tail_mirror_chunks {}",
            self.mirror_chunks_gauge.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_mirror_bytes Current hot-tail bytes mirrored in search RAM."
        );
        let _ = writeln!(out, "# TYPE nanostore_hot_tail_mirror_bytes gauge");
        let _ = writeln!(
            out,
            "nanostore_hot_tail_mirror_bytes {}",
            self.mirror_bytes_gauge.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_mirror_active_nodes Active ingest nodes tracked by the search hot-tail mirror."
        );
        let _ = writeln!(out, "# TYPE nanostore_hot_tail_mirror_active_nodes gauge");
        let _ = writeln!(
            out,
            "nanostore_hot_tail_mirror_active_nodes {}",
            self.active_nodes_gauge.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_mirror_degraded_nodes Active ingest nodes currently unreachable or failing hot-tail polls."
        );
        let _ = writeln!(out, "# TYPE nanostore_hot_tail_mirror_degraded_nodes gauge");
        let _ = writeln!(
            out,
            "nanostore_hot_tail_mirror_degraded_nodes {}",
            self.degraded_nodes_gauge.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_dedup_dropped_chunks_total Hot-tail chunks excluded at query time because flush_id was already committed in catalog."
        );
        let _ = writeln!(
            out,
            "# TYPE nanostore_hot_tail_dedup_dropped_chunks_total counter"
        );
        let _ = writeln!(
            out,
            "nanostore_hot_tail_dedup_dropped_chunks_total {}",
            self.dedup_dropped_chunks_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP nanostore_hot_tail_stale_catalog_refreshes_total Immediate catalog refreshes triggered by hot-tail eviction or epoch-reset safety checks."
        );
        let _ = writeln!(
            out,
            "# TYPE nanostore_hot_tail_stale_catalog_refreshes_total counter"
        );
        let _ = writeln!(
            out,
            "nanostore_hot_tail_stale_catalog_refreshes_total {}",
            self.stale_catalog_refreshes_total.load(Ordering::Relaxed)
        );
        out
    }
}

impl Drop for HotTailMirror {
    fn drop(&mut self) {
        self.stop();
    }
}

fn build_hot_tail_http_client() -> Result<reqwest::Client> {
    // Fable P1-2: Disable redirects AND outbound HTTP proxies (matching `peer_cache.rs`) so
    // `X-Nano-Internal-Token` can NEVER be leaked via redirect or `HTTP_PROXY`/`HTTPS_PROXY`!
    let builder = reqwest::Client::builder()
        .connect_timeout(DEFAULT_POLL_CONNECT_TIMEOUT)
        .timeout(DEFAULT_POLL_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(2);
    let builder = crate::internal_tls::apply_client_tls(builder)
        .context("configure internal TLS for hot-tail HTTP client")?;
    builder.build().context("build hot-tail reqwest client")
}

async fn run_hot_tail_mirror_loop(
    mirror: Arc<HotTailMirror>,
    nodes_fetcher: Option<ActiveNodesFetcher>,
    static_fallback_urls: Vec<String>,
    internal_token: Option<String>,
    on_catalog_sync_needed: Option<CatalogSyncWakeCallback>,
    discovery_interval: Duration,
    mut stop_rx: watch::Receiver<bool>,
) {
    let client = match build_hot_tail_http_client() {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(
                error = %format!("{err:#}"),
                "Failed constructing hot-tail mirror HTTP client; hot-tail mirroring degraded"
            );
            if let Ok(mut g) = mirror.inner.lock() {
                g.discovery_error = Some(format!("HTTP client init failed: {err:#}"));
            }
            return;
        }
    };

    let mut active_workers: HashMap<String, (String, watch::Sender<bool>)> = HashMap::new();
    let mut ticker = tokio::time::interval(discovery_interval.max(Duration::from_millis(100)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if *stop_rx.borrow() {
            break;
        }

        // 1. Discover active ingest nodes dynamically from PG `nanostore_ingest_nodes`,
        //    falling back cleanly to static `NANO_OCSF_INGEST_URLS` on Single-VM / Compose / CF.
        let discovered: Result<Vec<(String, String)>> = if let Some(ref fetcher) = nodes_fetcher {
            match fetcher().await {
                Ok(nodes) if !nodes.is_empty() => Ok(nodes
                    .into_iter()
                    .filter_map(|n| {
                        normalize_ingest_base_url(&n.base_url).map(|u| (n.node_id, u))
                    })
                    .collect()),
                Ok(_) => Ok(static_fallback_urls
                    .iter()
                    .enumerate()
                    .map(|(i, u)| (format!("static-ingest-{i}"), u.clone()))
                    .collect()),
                Err(err) => {
                    if !static_fallback_urls.is_empty() {
                        tracing::debug!(
                            error = %format!("{err:#}"),
                            "nanostore_ingest_nodes discovery failed; falling back to static ingest URLs"
                        );
                        Ok(static_fallback_urls
                            .iter()
                            .enumerate()
                            .map(|(i, u)| (format!("static-ingest-{i}"), u.clone()))
                            .collect())
                    } else {
                        Err(err)
                    }
                }
            }
        } else {
            Ok(static_fallback_urls
                .iter()
                .enumerate()
                .map(|(i, u)| (format!("static-ingest-{i}"), u.clone()))
                .collect())
        };

        match discovered {
            Ok(targets) => {
                mirror.reconcile_active_nodes(&targets);
                let target_map: HashMap<String, String> = targets.into_iter().collect();

                // Stop workers for scaled-down / removed nodes or URL changes.
                let to_stop: Vec<String> = active_workers
                    .iter()
                    .filter(|(nid, (url, _))| target_map.get(*nid) != Some(url))
                    .map(|(nid, _)| nid.clone())
                    .collect();
                for nid in to_stop {
                    if let Some((_, w_tx)) = active_workers.remove(&nid) {
                        let _ = w_tx.send(true);
                    }
                }

                // Spawn one long-poll worker per newly discovered active ingest node.
                for (nid, base_url) in target_map {
                    if active_workers.contains_key(&nid) {
                        continue;
                    }
                    let (w_tx, w_rx) = watch::channel(false);
                    let m_cl = Arc::clone(&mirror);
                    let c_cl = client.clone();
                    let tok_cl = internal_token.clone();
                    let wake_cl = on_catalog_sync_needed.clone();
                    let nid_cl = nid.clone();
                    let url_cl = base_url.clone();
                    tokio::spawn(async move {
                        run_single_node_poller(m_cl, c_cl, nid_cl, url_cl, tok_cl, wake_cl, w_rx)
                            .await;
                    });
                    active_workers.insert(nid, (base_url, w_tx));
                }
            }
            Err(err) => {
                tracing::warn!(
                    error = %format!("{err:#}"),
                    "Hot-tail ingest node discovery failed"
                );
                if let Ok(mut g) = mirror.inner.lock() {
                    g.discovery_error = Some(format!("{err:#}"));
                }
            }
        }

        tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {}
        }
    }

    for (_, (_, w_tx)) in active_workers {
        let _ = w_tx.send(true);
    }
}

async fn run_single_node_poller(
    mirror: Arc<HotTailMirror>,
    client: reqwest::Client,
    node_id: String,
    base_url: String,
    internal_token: Option<String>,
    on_catalog_sync_needed: Option<CatalogSyncWakeCallback>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut backoff_ms: u64 = 200;
    let mut consecutive_failures: u32 = 0;

    loop {
        if *stop_rx.borrow() {
            break;
        }
        // Fable R2-P1-2: Arm `repoll_notify` BEFORE reading `(since_seq, poll_gdpr_gen)` so a
        // `purge_all_for_gdpr()` call arriving at any point cancels an in-flight 2s long-poll
        // wait immediately and re-syncs surviving uncommitted chunks from `since_seq = 0`!
        let repoll_notified = mirror.repoll_notify.notified();
        tokio::pin!(repoll_notified);
        repoll_notified.as_mut().enable();

        let (since_seq, known_epoch, known_gdpr_epoch) = {
            let guard = mirror.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .nodes
                .get(&node_id)
                .map(|n| (n.last_seq, n.epoch_id.clone(), n.gdpr_epoch))
                .unwrap_or((0, None, 0))
        };

        let mut url = format!(
            "{}/internal/hot-tail/chunks?since_seq={}&wait_ms={}&known_gdpr_epoch={}",
            base_url.trim_end_matches('/'),
            since_seq,
            DEFAULT_POLL_WAIT_MS,
            known_gdpr_epoch
        );
        if let Some(ref ep) = known_epoch {
            let safe_ep: String = ep
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .take(128)
                .collect();
            if !safe_ep.is_empty() {
                url.push_str("&known_epoch=");
                url.push_str(&safe_ep);
            }
        }

        let mut req = client.get(&url);
        if let Some(ref tok) = internal_token {
            if !tok.is_empty() {
                req = req.header(NANO_INTERNAL_TOKEN_HEADER, tok);
            }
        }

        // Fable P0-1: Capture local GDPR purge generation BEFORE sending HTTP poll so any
        // response arriving after a concurrent local GDPR purge is discarded instead of
        // resurrecting erased PII!
        let poll_gdpr_gen = mirror.local_gdpr_gen();

        let poll_res = tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
                continue;
            }
            _ = &mut repoll_notified => {
                continue;
            }
            resp = req.send() => resp,
        };

        let fetch_result: Result<HotTailPollBatch> = match poll_res {
            Ok(mut resp) => {
                let status = resp.status();
                if !status.is_success() {
                    Err(anyhow!("HTTP {status} from {base_url}/internal/hot-tail/chunks"))
                } else if let Some(cl) = resp
                    .content_length()
                    .filter(|&cl| cl > MAX_HOT_TAIL_FRAME_BYTES as u64)
                {
                    Err(anyhow!(
                        "hot-tail response Content-Length {cl} exceeds hard cap {}",
                        MAX_HOT_TAIL_FRAME_BYTES
                    ))
                } else {
                    let initial_cap = resp
                        .content_length()
                        .map(|cl| (cl as usize).min(256 * 1024))
                        .unwrap_or(0);
                    let mut body = Vec::with_capacity(initial_cap);
                    let mut read_err: Option<anyhow::Error> = None;
                    loop {
                        match resp.chunk().await {
                            Ok(Some(chunk)) => {
                                if body.len().saturating_add(chunk.len())
                                    > MAX_HOT_TAIL_FRAME_BYTES
                                {
                                    read_err = Some(anyhow!(
                                        "hot-tail response body exceeded hard cap {} bytes",
                                        MAX_HOT_TAIL_FRAME_BYTES
                                    ));
                                    break;
                                }
                                body.extend_from_slice(&chunk);
                            }
                            Ok(None) => break,
                            Err(err) => {
                                read_err = Some(anyhow!("read hot-tail response body: {err}"));
                                break;
                            }
                        }
                    }
                    match read_err {
                        Some(err) => Err(err),
                        None => decode_hot_tail_poll_frame(&body),
                    }
                }
            }
            Err(err) => Err(anyhow!("poll {base_url}/internal/hot-tail/chunks failed: {err}")),
        };

        match fetch_result {
            Ok(batch) => {
                consecutive_failures = 0;
                backoff_ms = 200;
                let (epoch_changed, needs_catalog_wake) = mirror.apply_poll_batch_fenced(
                    &node_id,
                    &base_url,
                    batch,
                    Some(poll_gdpr_gen),
                );
                if needs_catalog_wake {
                    if let Some(ref wake) = on_catalog_sync_needed {
                        wake();
                    }
                }
                if epoch_changed {
                    // Immediately re-poll from seq=0 on the new epoch without sleeping.
                    continue;
                }
            }
            Err(err) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                let msg = format!("{err:#}");
                mirror.record_node_poll_error(&node_id, &base_url, msg.clone());
                let sleep_dur = if consecutive_failures >= DEFAULT_CIRCUIT_FAILURE_THRESHOLD {
                    if consecutive_failures == DEFAULT_CIRCUIT_FAILURE_THRESHOLD
                        || consecutive_failures % 10 == 0
                    {
                        tracing::warn!(
                            node_id = %node_id,
                            base_url = %base_url,
                            consecutive_failures,
                            cooldown_secs = DEFAULT_CIRCUIT_COOLDOWN.as_secs(),
                            error = %msg,
                            "Hot-tail mirror circuit breaker open for ingest peer; queries will surface partial-results warning"
                        );
                    }
                    DEFAULT_CIRCUIT_COOLDOWN
                } else {
                    let d = Duration::from_millis(backoff_ms);
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(5_000);
                    d
                };
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::mint_uuidv8;
    use serde_json::json;

    fn mk_rec(ts: i64, class_uid: u32, tenant: &str, src: &str, seq: u64) -> OcsfRecord {
        let payload = json!({
            "class_uid": class_uid,
            "category_uid": 4,
            "activity_id": 1,
            "metadata": { "log_source": src },
            "device": { "hostname": format!("host-{seq}") },
            "raw_data": format!("tenant={tenant} src={src} seq={seq}")
        });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        let mut rec = OcsfRecord {
            id: mint_uuidv8(ts, class_uid, 0, seq),
            event_time_ms: ts,
            ingest_time_ms: ts,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: crate::ingest::deterministic_source_type_id(src),
            source_type: src.to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        };
        rec.stamp_authoritative_tenant_id(tenant);
        rec
    }

    #[test]
    fn test_hot_tail_config_fail_closed_default_and_overrides() {
        let default_cfg = HotTailConfig::from_lookup(|_| None);
        assert!(!default_cfg.enabled, "NANO_HOT_TAIL_ENABLED must default to false");
        assert_eq!(default_cfg.chunk_interval_ms, 1_000);
        assert_eq!(default_cfg.chunk_max_rows, 8_192);
        assert_eq!(default_cfg.grace_secs, 60);

        let custom = HotTailConfig::from_lookup(|k| match k {
            HOT_TAIL_ENABLED_ENV => Some("true".to_string()),
            HOT_TAIL_CHUNK_MS_ENV => Some("250".to_string()),
            HOT_TAIL_MAX_BYTES_ENV => Some("128MiB".to_string()),
            HOT_TAIL_SEARCH_MAX_BYTES_ENV => Some("256MiB".to_string()),
            HOT_TAIL_GRACE_SECS_ENV => Some("30".to_string()),
            _ => None,
        });
        assert!(custom.enabled);
        assert_eq!(custom.chunk_interval_ms, 250);
        assert_eq!(custom.max_ring_bytes, 128 * 1024 * 1024);
        assert_eq!(custom.search_max_bytes, 256 * 1024 * 1024);
        assert_eq!(custom.grace_secs, 30);
    }

    #[test]
    fn test_hot_tail_binary_frame_roundtrip_and_crc_tamper_detection() {
        let ring = HotTailRing::new("ingest-0", HotTailConfig::enabled_for_test());
        let recs = vec![
            mk_rec(1_760_000_001_000, 4001, "acme", "aws_vpcflow", 1),
            mk_rec(1_760_000_002_000, 4001, "acme", "aws_vpcflow", 2),
        ];
        let seq = ring
            .append_records_chunk("ingest-0:ULID1", "acme", 4001, OcsfVersion::V1_10, recs)
            .unwrap()
            .expect("chunk appended");
        assert_eq!(seq, 1);

        let batch = ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        let wire = encode_hot_tail_poll_frame(&batch).unwrap();
        let decoded = decode_hot_tail_poll_frame(&wire).unwrap();
        assert_eq!(decoded.header.node_id, "ingest-0");
        assert_eq!(decoded.header.latest_seq, 1);
        assert_eq!(decoded.chunks.len(), 1);
        assert_eq!(decoded.chunks[0].meta.row_count, 2);
        assert_eq!(decoded.chunks[0].meta.flush_id, "ingest-0:ULID1");

        // Flip 1 bit in payload -> CRC32 fails closed!
        let mut tampered = wire.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        assert!(decode_hot_tail_poll_frame(&tampered).is_err());
    }

    #[test]
    fn test_hot_tail_ring_evicts_committed_before_uncommitted_and_tracks_evictions() {
        let mut cfg = HotTailConfig::enabled_for_test();
        cfg.max_chunks = 2;
        let ring = HotTailRing::new("ingest-0", cfg);

        let s1 = ring
            .append_records_chunk(
                "ingest-0:F1",
                "acme",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_001_000, 4001, "acme", "src", 1)],
            )
            .unwrap()
            .unwrap();
        let _s2 = ring
            .append_records_chunk(
                "ingest-0:F2",
                "acme",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_002_000, 4001, "acme", "src", 2)],
            )
            .unwrap()
            .unwrap();
        // Mark F2 (newer!) committed while F1 is still uncommitted -> F2 MUST be evicted first!
        ring.mark_flush_committed("ingest-0:F2", now_unix_ms());

        let _s3 = ring
            .append_records_chunk(
                "ingest-0:F3",
                "acme",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_003_000, 4001, "acme", "src", 3)],
            )
            .unwrap()
            .unwrap();

        let batch = ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        let kept_fids: Vec<&str> = batch.chunks.iter().map(|c| c.meta.flush_id.as_str()).collect();
        assert_eq!(kept_fids, vec!["ingest-0:F1", "ingest-0:F3"]);
        assert!(batch
            .header
            .evicted_committed_flush_ids
            .iter()
            .any(|(f, _)| f == "ingest-0:F2"));
        assert!(batch.header.evicted_uncommitted_flush_ids.is_empty());
        assert!(s1 == 1);
    }

    #[test]
    fn test_hot_tail_mirror_epoch_reset_and_gdpr_purge() {
        let cfg = HotTailConfig::enabled_for_test();
        let mirror = HotTailMirror::new(cfg.clone());

        let ring_e1 = HotTailRing::with_epoch("ingest-0", "epoch-1", cfg.clone());
        ring_e1
            .append_records_chunk(
                "ingest-0:F_ACME",
                "acme",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_001_000, 4001, "acme", "src", 1)],
            )
            .unwrap();
        ring_e1
            .append_records_chunk(
                "ingest-0:F_BETA",
                "beta",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_002_000, 4001, "beta", "src", 2)],
            )
            .unwrap();

        let b1 = ring_e1.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        let (ep_chg, _) = mirror.apply_poll_batch("ingest-0", "http://127.0.0.1:18080", b1);
        assert!(!ep_chg);

        let snap1 = mirror.snapshot_for_query(&HashSet::new(), now_unix_ms());
        assert_eq!(snap1.segments.len(), 2);

        // GDPR purge for tenant "acme" on ingest -> propagated to mirror immediately!
        assert_eq!(ring_e1.purge_tenant_for_gdpr("acme"), 1);
        let b2 = ring_e1.poll_since(2, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        mirror.apply_poll_batch("ingest-0", "http://127.0.0.1:18080", b2);
        let snap2 = mirror.snapshot_for_query(&HashSet::new(), now_unix_ms());
        assert_eq!(snap2.segments.len(), 1);
        assert_eq!(snap2.segments[0].meta().tenant_id, "beta");

        // Ingest restarts with epoch-2 -> all epoch-1 chunks purged & catalog sync flagged!
        let ring_e2 = HotTailRing::with_epoch("ingest-0", "epoch-2", cfg);
        let b3 = ring_e2.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        let (ep_chg2, wake) = mirror.apply_poll_batch("ingest-0", "http://127.0.0.1:18080", b3);
        assert!(ep_chg2);
        assert!(wake);
        let snap3 = mirror.snapshot_for_query(&HashSet::new(), 0);
        assert!(snap3.segments.is_empty());
        assert!(snap3.needs_catalog_refresh);
    }

    #[test]
    fn fable_p0_1_gdpr_epoch_fence_and_purged_flush_block_zombie_pii_resurrection() {
        let cfg = HotTailConfig::enabled_for_test();
        let ring = HotTailRing::new("ingest-gdpr", cfg.clone());

        // 1. Ingest side: capture gdpr_epoch BEFORE concurrent GDPR purge; late fenced encode
        //    MUST be rejected (`Ok(None)`) and NEVER resurrect erased PII as an immortal chunk!
        let ep_before = ring.gdpr_epoch();
        ring.purge_tenant_for_gdpr("acme");
        assert!(ring.gdpr_epoch() > ep_before);
        let rejected = ring
            .append_records_chunk_fenced(
                "ingest-gdpr:F_ZOMBIE",
                "acme",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_001_000, 4001, "acme", "src", 1)],
                Some(ep_before),
            )
            .unwrap();
        assert!(
            rejected.is_none(),
            "stale gdpr_epoch encode MUST be rejected cleanly"
        );
        assert_eq!(ring.current_chunks(), 0);
        assert_eq!(ring.current_bytes(), 0);

        // Explicit `purge_flush_id` MUST also fence any subsequent append for that same flush_id.
        ring.purge_flush_id("ingest-gdpr:F_PURGED");
        let rejected_fid = ring
            .append_records_chunk_fenced(
                "ingest-gdpr:F_PURGED",
                "beta",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_002_000, 4001, "beta", "src", 2)],
                Some(ring.gdpr_epoch()),
            )
            .unwrap();
        assert!(
            rejected_fid.is_none(),
            "explicitly purged flush_id MUST be rejected cleanly"
        );
        assert_eq!(ring.current_chunks(), 0);

        // 2. Mirror side: an in-flight HTTP poll response captured BEFORE `mirror.purge_all_for_gdpr()`
        //    MUST be discarded cleanly instead of re-inserting erased PII!
        let seq_ok = ring
            .append_records_chunk_fenced(
                "ingest-gdpr:F_LIVE",
                "acme",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_003_000, 4001, "acme", "src", 3)],
                Some(ring.gdpr_epoch()),
            )
            .unwrap()
            .expect("live chunk appended");
        assert_eq!(seq_ok, 1);

        let mirror = HotTailMirror::new(cfg);
        let poll_gen_before = mirror.local_gdpr_gen();
        let inflight_batch = ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        assert_eq!(inflight_batch.chunks.len(), 1);

        // Concurrent `:gdpr` NOTIFY triggers local purge while HTTP poll was in flight!
        mirror.purge_all_for_gdpr();
        assert!(mirror.local_gdpr_gen() > poll_gen_before);

        let (repoll, wake) = mirror.apply_poll_batch_fenced(
            "ingest-gdpr",
            "http://127.0.0.1:18080",
            inflight_batch,
            Some(poll_gen_before),
        );
        assert!(repoll, "stale local_gdpr_gen MUST request immediate re-poll");
        assert!(wake);
        let snap = mirror.snapshot_for_query(&HashSet::new(), now_unix_ms());
        assert!(
            snap.segments.is_empty(),
            "in-flight pre-GDPR poll response MUST NOT resurrect erased PII in mirror!"
        );
    }

    #[test]
    fn fable_p0_2_out_of_order_committed_eviction_preserves_uncommitted_seq_for_cold_poller() {
        let mut cfg = HotTailConfig::enabled_for_test();
        cfg.max_chunks = 2;
        let ring = HotTailRing::new("ingest-ooo", cfg.clone());

        // seq=1 uncommitted, seq=2 committed, seq=3 uncommitted => evicts seq=2 out of order!
        let s1 = ring
            .append_records_chunk(
                "ingest-ooo:F1",
                "acme",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_001_000, 4001, "acme", "src", 1)],
            )
            .unwrap()
            .unwrap();
        let s2 = ring
            .append_records_chunk(
                "ingest-ooo:F2",
                "acme",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_002_000, 4001, "acme", "src", 2)],
            )
            .unwrap()
            .unwrap();
        assert_eq!((s1, s2), (1, 2));
        ring.mark_flush_committed("ingest-ooo:F2", now_unix_ms());

        let s3 = ring
            .append_records_chunk(
                "ingest-ooo:F3",
                "acme",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_003_000, 4001, "acme", "src", 3)],
            )
            .unwrap()
            .unwrap();
        assert_eq!(s3, 3);

        // Contiguous evicted prefix MUST still be 0 because seq=1 is STILL live in the ring!
        assert_eq!(
            ring.evicted_through_seq(),
            0,
            "out-of-order eviction of seq=2 MUST NOT advance evicted_through_seq past live seq=1"
        );

        let batch = ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        assert_eq!(batch.header.evicted_through_seq, 0);
        let seqs: Vec<u64> = batch.chunks.iter().map(|c| c.meta.seq).collect();
        assert_eq!(seqs, vec![1, 3]);

        // Cold-boot mirror receives BOTH seq=1 and seq=3!
        let cold_mirror = HotTailMirror::new(cfg.clone());
        cold_mirror.apply_poll_batch("ingest-ooo", "http://127.0.0.1:18080", batch.clone());
        let snap = cold_mirror.snapshot_for_query(&HashSet::new(), now_unix_ms());
        assert_eq!(snap.segments.len(), 2, "cold poller must retain BOTH seq=1 and seq=3");

        // Even if a buggy/older N-1 ingest node sent `evicted_through_seq = 2` alongside `[1, 3]`,
        // `apply_poll_batch` MUST clamp defensively and STILL ingest BOTH seq=1 and seq=3!
        let mut legacy_buggy_batch = batch;
        legacy_buggy_batch.header.evicted_through_seq = 2;
        let defensive_mirror = HotTailMirror::new(cfg);
        defensive_mirror.apply_poll_batch(
            "ingest-ooo",
            "http://127.0.0.1:18080",
            legacy_buggy_batch,
        );
        let def_snap = defensive_mirror.snapshot_for_query(&HashSet::new(), now_unix_ms());
        assert_eq!(
            def_snap.segments.len(),
            2,
            "mirror must never drop seq=1 even when N-1 header sends non-contiguous evicted_through_seq=2"
        );
    }

    #[test]
    fn fable_p0_3_direct_in_process_ring_unclamped_past_64_committed_chunks() {
        let mut cfg = HotTailConfig::enabled_for_test();
        cfg.max_chunks = 512;
        let ring = Arc::new(HotTailRing::new("single-vm", cfg.clone()));
        let mut committed_ids = HashSet::new();
        let now_ms = now_unix_ms();

        // Append 75 chunks (> MAX_HOT_TAIL_CHUNKS_PER_POLL == 64):
        // 70 committed in grace window + 5 newer uncommitted chunks at tail!
        for i in 1..=75u64 {
            let fid = format!("single-vm:F{i:03}");
            ring.append_records_chunk(
                &fid,
                "default",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_000_000 + (i as i64) * 1_000, 4001, "default", "src", i)],
            )
            .unwrap()
            .unwrap();
            if i <= 70 {
                ring.mark_flush_committed(&fid, now_ms);
                committed_ids.insert(fid);
            }
        }

        let mirror = HotTailMirror::new(cfg);
        mirror.attach_in_process_ring(Arc::clone(&ring));
        let snap = mirror.snapshot_for_query(&committed_ids, now_ms);
        assert_eq!(
            snap.segments.len(),
            5,
            "zero-hop DirectRingState MUST return ALL 5 uncommitted chunks past 70 committed grace chunks"
        );
        assert_eq!(snap.dedup_dropped_chunks, 70);
        assert!(snap.degraded_reasons.is_empty());
    }

    #[test]
    fn fable_p1_1_bounded_poll_header_json_and_oversized_chunk_rejection() {
        let cfg = HotTailConfig::enabled_for_test();
        let ring = HotTailRing::new("ingest-churn", cfg);
        let now_ms = now_unix_ms();

        // Simulate high commit churn (5,000 committed flush IDs): header wire lists MUST stay
        // strictly bounded and encode cleanly well below `MAX_HOT_TAIL_HEADER_JSON_BYTES`!
        let fids: Vec<String> = (0..5_000)
            .map(|i| format!("ingest-churn:01JTESTFLUSHID{i:010}"))
            .collect();
        ring.mark_flushes_committed(&fids, now_ms);

        let batch = ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        assert!(batch.header.committed_flush_ids.len() <= MAX_WIRE_COMMITTED_FLUSH_IDS);
        assert!(batch.header.evicted_committed_flush_ids.len() <= MAX_WIRE_EVICTED_COMMITTED_IDS);
        assert!(batch.header.evicted_uncommitted_flush_ids.len() <= MAX_WIRE_EVICTED_UNCOMMITTED_IDS);
        let wire = encode_hot_tail_poll_frame(&batch).expect("header must stay well under 2 MiB cap");
        let header_len = u32::from_le_bytes(wire[4..8].try_into().unwrap()) as usize;
        assert!(
            header_len < 512 * 1024,
            "bounded poll header JSON unexpectedly large: {header_len} bytes"
        );
        let decoded = decode_hot_tail_poll_frame(&wire).unwrap();
        assert_eq!(decoded.header.node_id, "ingest-churn");

        // Oversized single chunk exceeding `max_ring_bytes` MUST be cleanly rejected (recording
        // uncommitted overflow instead of deadlocking pollers) and clear once committed!
        let mut tiny_cfg = HotTailConfig::enabled_for_test();
        tiny_cfg.max_ring_bytes = 512;
        let tiny_ring = HotTailRing::new("ingest-tiny", tiny_cfg);
        let res = tiny_ring
            .append_records_chunk(
                "ingest-tiny:OVERSIZED",
                "default",
                4001,
                OcsfVersion::V1_10,
                vec![mk_rec(1_760_000_001_000, 4001, "default", "src", 1)],
            )
            .unwrap();
        assert!(res.is_none(), "chunk larger than max_ring_bytes must be rejected cleanly");
        let b_over = tiny_ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        assert!(
            b_over
                .header
                .evicted_uncommitted_flush_ids
                .contains(&"ingest-tiny:OVERSIZED".to_string())
        );
        tiny_ring.mark_flush_committed("ingest-tiny:OVERSIZED", now_ms);
        let b_after = tiny_ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        assert!(b_after.header.evicted_uncommitted_flush_ids.is_empty());
    }

    #[test]
    fn fable_p1_2_normalize_ingest_base_url_ssrf_and_injection_hardening() {
        assert_eq!(
            normalize_ingest_base_url("http://ingest-0.svc:8080/ingest"),
            Some("http://ingest-0.svc:8080".to_string())
        );
        assert_eq!(
            normalize_ingest_base_url("https://ingest-1.internal:8443/health/"),
            Some("https://ingest-1.internal:8443".to_string())
        );
        assert_eq!(
            normalize_ingest_base_url("http://[::1]:8080/ingest"),
            Some("http://[::1]:8080".to_string())
        );
        assert_eq!(
            normalize_ingest_base_url("http://127.0.0.1:8080/"),
            Some("http://127.0.0.1:8080".to_string())
        );

        // Reject userinfo, query, fragment, non-http schemes, arbitrary paths, and empty host!
        for bad in [
            "",
            "   ",
            "ftp://ingest-0:8080",
            "file:///etc/passwd",
            "http://user:pass@ingest-0:8080",
            "http://user@ingest-0:8080/ingest",
            "http://ingest-0:8080/ingest?evil=1",
            "http://ingest-0:8080/ingest#frag",
            "http://ingest-0:8080/internal/admin",
            "http://ingest-0:8080/../secret",
            "http://",
        ] {
            assert_eq!(
                normalize_ingest_base_url(bad),
                None,
                "malicious/malformed URL MUST be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn fable_p1_5_tenant_and_class_cross_checks_on_ingest_and_mirror() {
        let cfg = HotTailConfig::enabled_for_test();
        let ring = HotTailRing::new("ingest-sec", cfg.clone());

        // 1. Ingest rejects cross-tenant record contamination fail-closed!
        let mixed_tenant_err = ring.append_records_chunk(
            "ingest-sec:F_MIXED",
            "tenant-a",
            4001,
            OcsfVersion::V1_10,
            vec![
                mk_rec(1_760_000_001_000, 4001, "tenant-a", "src", 1),
                mk_rec(1_760_000_002_000, 4001, "tenant-b", "src", 2),
            ],
        );
        assert!(
            mixed_tenant_err.is_err(),
            "cross-tenant record contamination MUST fail closed on ingest"
        );

        // 2. Ingest rejects class_uid mismatch fail-closed!
        let mixed_class_err = ring.append_records_chunk(
            "ingest-sec:F_CLS",
            "tenant-a",
            4001,
            OcsfVersion::V1_10,
            vec![mk_rec(1_760_000_003_000, 3002, "tenant-a", "src", 3)],
        );
        assert!(
            mixed_class_err.is_err(),
            "class_uid mismatch MUST fail closed on ingest"
        );

        // 3. Mirror rejects chunks whose wire header tenant_ids or class_uid disagree with `.seg` footer!
        ring.append_records_chunk(
            "ingest-sec:F_VALID",
            "tenant-a",
            4001,
            OcsfVersion::V1_10,
            vec![mk_rec(1_760_000_004_000, 4001, "tenant-a", "src", 4)],
        )
        .unwrap();

        let mut spoofed_tenant = ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        spoofed_tenant.chunks[0].meta.tenant_ids = vec!["tenant-b".to_string()];
        spoofed_tenant.header.chunks[0].tenant_ids = vec!["tenant-b".to_string()];
        let mirror = HotTailMirror::new(cfg.clone());
        mirror.apply_poll_batch("ingest-sec", "http://127.0.0.1:18080", spoofed_tenant);
        assert!(
            mirror
                .snapshot_for_query(&HashSet::new(), now_unix_ms())
                .segments
                .is_empty(),
            "mirror MUST reject chunk whose header tenant_ids mismatches verified .seg footer"
        );

        let mut spoofed_class = ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        spoofed_class.chunks[0].meta.class_uid = 3002;
        spoofed_class.header.chunks[0].class_uid = 3002;
        let mirror2 = HotTailMirror::new(cfg);
        mirror2.apply_poll_batch("ingest-sec", "http://127.0.0.1:18080", spoofed_class);
        assert!(
            mirror2
                .snapshot_for_query(&HashSet::new(), now_unix_ms())
                .segments
                .is_empty(),
            "mirror MUST reject chunk whose header class_uid mismatches verified .seg footer"
        );
    }

    #[test]
    fn fable_p2_2_tight_byte_cap_mirror_eviction_accounts_reader_heap_and_surfaces_overflow() {
        let ring = HotTailRing::new("ingest-cap", HotTailConfig::enabled_for_test());
        ring.append_records_chunk(
            "ingest-cap:F1",
            "default",
            4001,
            OcsfVersion::V1_10,
            vec![mk_rec(1_760_000_001_000, 4001, "default", "src", 1)],
        )
        .unwrap();
        let b1 = ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        let raw_chunk_bytes = b1.chunks[0].accounted_bytes();

        // Uncapped mirror charges BOTH raw `.seg` bytes AND `LiveSegment::estimated_heap_bytes()`.
        let big_mirror = HotTailMirror::new(HotTailConfig::enabled_for_test());
        big_mirror.apply_poll_batch("ingest-cap", "http://127.0.0.1:18080", b1.clone());
        let accounted_single = big_mirror.mirror_bytes_gauge.load(Ordering::Relaxed);
        assert!(
            accounted_single > raw_chunk_bytes,
            "mirror accounted_bytes ({accounted_single}) MUST include LiveSegment/SegmentReader heap RSS (> raw {raw_chunk_bytes})"
        );

        // Tight mirror cap sized for 1 chunk (< 2 chunks, with headroom for minor compression
        // variance between F1 and F2): pushing a 2nd uncommitted chunk evicts F1 and surfaces an
        // explicit overflow degraded reason until F1 commits!
        let mut tight_cfg = HotTailConfig::enabled_for_test();
        tight_cfg.search_max_bytes = accounted_single + accounted_single / 2;
        let tight_mirror = HotTailMirror::new(tight_cfg);
        tight_mirror.apply_poll_batch("ingest-cap", "http://127.0.0.1:18080", b1);

        ring.append_records_chunk(
            "ingest-cap:F2",
            "default",
            4001,
            OcsfVersion::V1_10,
            vec![mk_rec(1_760_000_002_000, 4001, "default", "src", 2)],
        )
        .unwrap();
        let b2 = ring.poll_since(1, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        tight_mirror.apply_poll_batch("ingest-cap", "http://127.0.0.1:18080", b2);

        let snap_overflow = tight_mirror.snapshot_for_query(&HashSet::new(), now_unix_ms());
        assert_eq!(snap_overflow.segments.len(), 1);
        assert!(
            snap_overflow
                .degraded_reasons
                .iter()
                .any(|r| r.contains("Hot-tail memory cap reached")),
            "expected overflow degraded warning, got {:?}",
            snap_overflow.degraded_reasons
        );

        // Once F1 commits in catalog, the overflow degraded warning clears cleanly!
        let mut committed = HashSet::new();
        committed.insert("ingest-cap:F1".to_string());
        let snap_recovered = tight_mirror.snapshot_for_query(&committed, now_unix_ms());
        assert!(snap_recovered.degraded_reasons.is_empty());
    }

    #[test]
    fn fable_r2_p1_2_and_p2_1_purge_all_resets_watermark_and_overflow_ttl() {
        let cfg = HotTailConfig::enabled_for_test();
        let ring = HotTailRing::new("ingest-r2", cfg.clone());
        ring.append_records_chunk(
            "ingest-r2:F1",
            "tenant-keep",
            4001,
            OcsfVersion::V1_10,
            vec![mk_rec(1_760_000_001_000, 4001, "tenant-keep", "src", 1)],
        )
        .unwrap();
        ring.append_records_chunk(
            "ingest-r2:F2",
            "tenant-erase",
            4001,
            OcsfVersion::V1_10,
            vec![mk_rec(1_760_000_002_000, 4001, "tenant-erase", "src", 2)],
        )
        .unwrap();

        let mirror = HotTailMirror::new(cfg);
        let b1 = ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        mirror.apply_poll_batch("ingest-r2", "http://127.0.0.1:18080", b1);

        // Inject an expired overflow entry (older than EVICTED_UNCOMMITTED_TTL_MS) to verify TTL pruning.
        {
            let mut g = mirror.inner.lock().unwrap();
            let node = g.nodes.get_mut("ingest-r2").unwrap();
            node.mirror_overflow_flushes.insert(
                "ingest-r2:ANCIENT_OVERFLOW".to_string(),
                now_unix_ms().saturating_sub(EVICTED_UNCOMMITTED_TTL_MS + 10_000),
            );
        }
        let snap_after_ttl = mirror.snapshot_for_query(&HashSet::new(), now_unix_ms());
        assert!(
            snap_after_ttl.degraded_reasons.is_empty(),
            "Fable R2-P2-1: expired mirror_overflow_flushes entry MUST prune cleanly by TTL"
        );

        // Inject a fresh overflow entry, then simulate `PgListener` reconnect -> `purge_all_for_gdpr()`.
        {
            let mut g = mirror.inner.lock().unwrap();
            let node = g.nodes.get_mut("ingest-r2").unwrap();
            node.mirror_overflow_flushes
                .insert("ingest-r2:FRESH_OVERFLOW".to_string(), now_unix_ms());
            assert_eq!(node.last_seq, 2);
        }
        assert_eq!(mirror.purge_all_for_gdpr(), 2);

        // Verify watermark reset to 0, overflow cleared, and epoch_reset_sync_at_ms set!
        {
            let g = mirror.inner.lock().unwrap();
            let node = g.nodes.get("ingest-r2").unwrap();
            assert_eq!(node.last_seq, 0);
            assert_eq!(node.evicted_through_seq, 0);
            assert!(node.mirror_overflow_flushes.is_empty());
            assert!(node.epoch_reset_sync_at_ms.is_some());
        }

        // Ingest purges `tenant-erase`; mirror re-polls from `since_seq = 0` -> surviving chunk
        // `seq=1` (`tenant-keep`) is immediately re-populated while `tenant-erase` stays absent!
        assert_eq!(ring.purge_tenant_for_gdpr("tenant-erase"), 1);
        let b2 = ring.poll_since(0, MAX_HOT_TAIL_RESPONSE_BYTES, 64);
        mirror.apply_poll_batch("ingest-r2", "http://127.0.0.1:18080", b2);
        let snap_resynced = mirror.snapshot_for_query(&HashSet::new(), now_unix_ms());
        assert_eq!(snap_resynced.segments.len(), 1);
        assert_eq!(snap_resynced.segments[0].meta().tenant_id, "tenant-keep");
    }
}
