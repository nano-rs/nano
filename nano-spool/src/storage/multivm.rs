// SPDX-License-Identifier: AGPL-3.0-or-later

//! Multi-VM Split Ingest (`--role ingest` behind LB), Stateless Search (`--role search`),
//! and Dedicated Leader-Elected Compactor/GC (`--role compactor`) for `nanostore`.
//!
//! Single-VM NVMe-only (`--role all`) remains the zero-dependency default!
//!
//! Multi-VM object storage supports **RustFS (latest)**, **AWS S3**, **Cloudflare R2**, and
//! local filesystem stores via [`ColdTierConfig`] / [`ObjectStore`]:
//! - **`NodeRole`**: `All | Ingest | Search | Compactor` (`NANO_ROLE` / `--role`).
//! - **`MultiVmConfig`**: unified role, node identity (`NANO_NODE_ID`), catalog URL
//!   (`NANO_CATALOG_URL`, redacted in `Debug`), object-store config, WAL & NVMe LRU cache budgets.
//! - **`MultiVmIngestFlusher`**: zero-contention stateless ingest flusher writing collision-free
//!   `<prefix>/segments/node=<sanitized_node_id>/day=<YYYY-MM-DD>/seg_<ulid>_c<class_uid>.<ext>`
//!   objects with SHA-256 + `PUT` + `HEAD` verification BEFORE catalog registration, backed by a
//!   local NVMe `WalWriter` so transient RustFS/S3/R2 or catalog outages never drop events!
//! - **`StatelessSearchNode`**: stateless query worker querying active catalog segments through
//!   [`NvmeLruCache`] + [`QueryEngine`].

use crate::ingest::{IngestEnricher, IngestSink, PrevalenceBuilder, DEFAULT_TENANT_ID};
use crate::query::gear2_duckdb::{
    execute_federated_npl_with_cache, summarize_cold_parquet_metadata,
};
use crate::query::{DuckDbConfig, QueryEngine};
use crate::storage::catalog::{
    build_object_uri, collect_promoted_parquet_columns, format_utc_date, generate_ulid,
    now_unix_ms, sanitize_key_component, serialize_segment_payload,
    serialize_segment_payload_with_writer_opts, verify_uploaded_object, CatalogFilter,
    CatalogSegmentRecord, CatalogTier, CompactorCycleReport, DistributedCompactorGc,
    InMemorySegmentCatalog, NvmeLruCache, NvmeLruCacheMetrics, PgSegmentCatalog, SegmentCatalog,
    SegmentFormat, DEFAULT_DISTRIBUTED_COMPACT_MIN_SEGMENTS, DEFAULT_MULTI_VM_GC_GRACE_SECS,
    DEFAULT_MULTI_VM_ORPHAN_GRACE_SECS, DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY,
};
use crate::storage::entity_directory::{
    configured_entity_dir_snapshot_max_bytes, decode_entity_directory_snapshot_bytes,
    decode_entity_directory_snapshot_bytes_with_cap, encode_empty_scrubbed_entity_directory_bytes,
    encode_entity_directory_snapshot_bytes, encode_identity_sidecar_zstd, entity_dir_delta_key,
    entity_dir_delta_prefix, entity_dir_object_key, scrub_entity_directory_snapshot_with,
    EntityDirectorySnapshot, SegmentIdentitySidecar,
};
use crate::storage::live_store::{
    append_gdpr_erasure_rule, decode_prevalence_snapshot_bytes, event_utc_day_bucket,
    finalize_verified_gdpr_erasure, query_fs_stats, read_stripe_records,
    stream_wal_file_with_frame_info, ColdSegmentRef, CompiledGdprRules, DiskPressureConfig,
    DiskPressureStatus, FallibleIngestSink, FsDiskStats, GdprErasureRule, GdprPurgeReport,
    GdprRulesCache, ReparseOptions, ReparseReport, WalBatchRef, WalFileStreamSummary, WalWriter,
    DEFAULT_FLUSH_SECS, DEFAULT_L2_TARGET_ROWS, WAL_DIR_NAME, WAL_QUARANTINE_DIR_NAME,
    WAL_RECOVERY_MAX_BUFFERED_BYTES, WAL_RECOVERY_MAX_BUFFERED_ROWS,
};
use crate::storage::object_store::{
    extract_tenant_from_object_key, CachedObjectSource, ColdTierConfig, ColdTierProvider,
    NvmeRangeCache, ObjectMeta, ObjectStore, DEFAULT_COLD_CACHE_MAX_BYTES,
};
use crate::storage::otel_store::OtelStore;
use crate::storage::reader::SegmentReader;
use crate::storage::writer::{
    build_identity_sidecar_for_records, SegmentWriter, StreamingSegmentWriter, WriterConfig,
};
use crate::storage::{hex_encode, sha256, StorageError, SEGMENT_MAGIC};
use crate::types::{OcsfRecord, OcsfVersion, PrevalenceSnapshot, RbacScope, MS_PER_DAY};
use anyhow::{anyhow, bail, Context, Result};
use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch, Notify};
use tokio::task::JoinHandle;

/// Default cadence in seconds for `--role compactor` leader-election + GC loop.
pub const DEFAULT_COMPACTOR_INTERVAL_SECS: u64 = 30;
/// Default max upload retries per flush attempt before queuing for next background retry cycle.
pub const DEFAULT_UPLOAD_MAX_RETRIES: usize = 3;
/// Default hard RAM cap on `MultiVmIngestFlusher::retry_queue` bytes (`64 MiB`); overflow retry
/// payloads automatically spill to local WAL disk so sustained S3 outages never OOM ingest pods!
pub const DEFAULT_MAX_RETRY_QUEUE_BYTES: usize = 64 * 1024 * 1024;
/// Default short TTL (`2s`) for [`StatelessSearchNode`]'s in-memory incremental catalog cache
/// backed by `SegmentCatalog::list_changes_since(seq)` so 50 search pods never hammer Postgres
/// with hundreds of full table scans per second.
pub const DEFAULT_CATALOG_CACHE_TTL: Duration = Duration::from_secs(2);
const RETRY_SPILL_DIR_NAME: &str = "retry_spill";
/// Persistent local journal of recovery segments currently in-flight for object-store PUT /
/// catalog registration, reconciled against all historical GDPR rules on reboot if a crash occurs
/// before post-publish GDPR verification completes (P0-01).
pub const RECOVERY_INFLIGHT_JOURNAL_FILE: &str = ".recovery_inflight.json";
/// Persistent local recovery ownership plan recording spill-owned record IDs and legacy spill
/// completion state across crashes between spill unlink and WAL prune/quarantine (P0-03 / NEW-P1-01).
pub const RECOVERY_PLAN_FILE: &str = ".recovery_plan.json";
/// HTTP request header carrying the shared internal RPC secret for `--role search` endpoints.
pub const NANO_INTERNAL_TOKEN_HEADER: &str = "x-nano-internal-token";
/// Fallback environment variable backing [`NANO_INTERNAL_TOKEN_HEADER`] when a role-scoped token
/// (`NANO_INTERNAL_QUERY_TOKEN`, `NANO_INTERNAL_ADMIN_TOKEN`, `NANO_INTERNAL_REPLAY_TOKEN`) is unset.
pub const NANO_INTERNAL_CONTROL_TOKEN_ENV: &str = "NANO_INTERNAL_CONTROL_TOKEN";
/// Optional least-privilege query-scoped internal RPC token (`C5`).
pub const NANO_INTERNAL_QUERY_TOKEN_ENV: &str = "NANO_INTERNAL_QUERY_TOKEN";
/// Optional least-privilege admin/metrics-scoped internal RPC token (`C5`).
pub const NANO_INTERNAL_ADMIN_TOKEN_ENV: &str = "NANO_INTERNAL_ADMIN_TOKEN";
/// Optional least-privilege replay-scoped internal RPC token (`C5`).
pub const NANO_INTERNAL_REPLAY_TOKEN_ENV: &str = "NANO_INTERNAL_REPLAY_TOKEN";
/// Default polling cadence in seconds for `--role ingest` prevalence snapshot sync (`A5.1`).
pub const DEFAULT_PREVALENCE_SYNC_INTERVAL_SECS: u64 = 60;

// =============================================================================
// 1. NodeRole & MultiVmConfig
// =============================================================================

/// Runtime deployment role for `nano-spool serve`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    /// Default single-VM NVMe-only all-in-one deployment (ZERO external dependencies).
    #[default]
    All,
    /// Stateless ingest VM behind an L4/L7 load balancer: local NVMe WAL + direct sealed-segment
    /// flush to RustFS / AWS S3 / Cloudflare R2 + distributed catalog registration.
    Ingest,
    /// Stateless search VM backed by distributed catalog + bounded local [`NvmeLruCache`].
    Search,
    /// Dedicated leader-elected compactor, retention TTL marker, tombstone GC, and orphan sweeper.
    Compactor,
}

impl NodeRole {
    #[inline]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Ingest => "ingest",
            Self::Search => "search",
            Self::Compactor => "compactor",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "all" | "single" | "standalone" => Ok(Self::All),
            "ingest" | "ingester" | "writer" => Ok(Self::Ingest),
            "search" | "query" | "querier" | "reader" => Ok(Self::Search),
            "compactor" | "compact" | "gc" => Ok(Self::Compactor),
            other => bail!(
                "unsupported NANO_ROLE {other:?} (expected one of: all, ingest, search, compactor)"
            ),
        }
    }

    #[inline]
    pub fn is_distributed(&self) -> bool {
        !matches!(self, Self::All)
    }
}

impl std::fmt::Display for NodeRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NodeRole {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Derive a safe default node identifier from environment / hostname + process ID.
pub fn default_node_id() -> String {
    let host = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "node".to_string());
    let clean = sanitize_key_component(&host, "node");
    format!("{clean}-{}", std::process::id())
}

/// Unified Multi-VM deployment configuration (`--role`, `--node-id`, `--catalog-url`, object store).
///
/// `catalog_url` is ALWAYS redacted in `Debug` so PostgreSQL credentials are never leaked to logs.
#[derive(Clone)]
pub struct MultiVmConfig {
    pub role: NodeRole,
    pub node_id: String,
    pub catalog_url: Option<String>,
    pub object_store: ColdTierConfig,
    pub segment_format: SegmentFormat,
    pub key_prefix: String,
    pub tenant_id: String,
    pub wal_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub cache_max_bytes: u64,
    pub flush_rows: usize,
    pub flush_secs: u64,
    pub compactor_interval_secs: u64,
    pub compact_min_segments: usize,
    pub compact_max_rows: usize,
    pub retention_days: u32,
    pub gc_grace_secs: u64,
    pub orphan_grace_secs: u64,
}

impl std::fmt::Debug for MultiVmConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_url = self.catalog_url.as_ref().map(|u| {
            if u.starts_with("memory://") {
                u.clone()
            } else {
                "[REDACTED_CATALOG_URL]".to_string()
            }
        });
        f.debug_struct("MultiVmConfig")
            .field("role", &self.role)
            .field("node_id", &self.node_id)
            .field("catalog_url", &redacted_url)
            .field("object_store", &self.object_store)
            .field("segment_format", &self.segment_format)
            .field("key_prefix", &self.key_prefix)
            .field("tenant_id", &self.tenant_id)
            .field("wal_dir", &self.wal_dir)
            .field("cache_dir", &self.cache_dir)
            .field("cache_max_bytes", &self.cache_max_bytes)
            .field("flush_rows", &self.flush_rows)
            .field("flush_secs", &self.flush_secs)
            .field("compactor_interval_secs", &self.compactor_interval_secs)
            .field("compact_min_segments", &self.compact_min_segments)
            .field("compact_max_rows", &self.compact_max_rows)
            .field("retention_days", &self.retention_days)
            .field("gc_grace_secs", &self.gc_grace_secs)
            .field("orphan_grace_secs", &self.orphan_grace_secs)
            .finish()
    }
}

impl Default for MultiVmConfig {
    fn default() -> Self {
        let node_id = default_node_id();
        let base = std::env::temp_dir().join(format!("nanostore-{node_id}"));
        Self {
            role: NodeRole::All,
            node_id,
            catalog_url: None,
            object_store: ColdTierConfig::disabled(),
            segment_format: SegmentFormat::Seg,
            key_prefix: String::new(),
            tenant_id: DEFAULT_TENANT_ID.to_string(),
            wal_dir: base.join("ingest_wal"),
            cache_dir: base.join("nvme_cache"),
            cache_max_bytes: DEFAULT_COLD_CACHE_MAX_BYTES,
            flush_rows: 65_536,
            flush_secs: DEFAULT_FLUSH_SECS,
            compactor_interval_secs: DEFAULT_COMPACTOR_INTERVAL_SECS,
            compact_min_segments: DEFAULT_DISTRIBUTED_COMPACT_MIN_SEGMENTS,
            compact_max_rows: DEFAULT_L2_TARGET_ROWS,
            retention_days: 0,
            gc_grace_secs: DEFAULT_MULTI_VM_GC_GRACE_SECS,
            orphan_grace_secs: DEFAULT_MULTI_VM_ORPHAN_GRACE_SECS,
        }
    }
}

impl MultiVmConfig {
    /// Resolve `(role, node_id, catalog_url)` from CLI overrides + `NANO_ROLE` / `NANO_NODE_ID` /
    /// `NANO_CATALOG_URL` lookup without mutating global environment variables.
    pub fn resolve_role_fields<F>(
        cli_role: Option<NodeRole>,
        cli_node_id: Option<String>,
        cli_catalog_url: Option<String>,
        lookup: F,
    ) -> Result<(NodeRole, String, Option<String>)>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |k: &str| -> Option<String> {
            lookup(k)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let role = match cli_role {
            Some(r) => r,
            None => match get("NANO_ROLE") {
                Some(raw) => NodeRole::parse(&raw)?,
                None => NodeRole::All,
            },
        };
        let raw_node_id = cli_node_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| get("NANO_NODE_ID"))
            .unwrap_or_else(default_node_id);
        let node_id = sanitize_key_component(&raw_node_id, "node-0");

        let catalog_url = cli_catalog_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| get("NANO_CATALOG_URL"));

        Ok((role, node_id, catalog_url))
    }

    /// Validate distributed role requirements while keeping `--role all` 100% zero-dependency.
    pub fn validate(&self) -> Result<()> {
        if self.node_id.trim().is_empty() {
            bail!("node_id cannot be empty");
        }
        if !self.role.is_distributed() {
            return Ok(());
        }
        if !self.object_store.is_enabled() {
            bail!(
                "--role {} requires an enabled object store (configure --cold-tier-provider rustfs|s3|r2|local or NANO_COLD_TIER_*)",
                self.role
            );
        }
        self.object_store.validate()?;
        if self
            .catalog_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            bail!(
                "--role {} requires --catalog-url (or NANO_CATALOG_URL), e.g. postgres://user:pass@host/nanostore or memory://local",
                self.role
            );
        }
        Ok(())
    }

    /// Canonical credential-free URI base matching the configured object store (e.g.
    /// `rustfs://bucket/prefix`, `s3://bucket`, `r2://bucket`, `file:///path`).
    pub fn canonical_uri_base(&self) -> String {
        let probe = self.object_store.object_uri("__placeholder__");
        probe
            .strip_suffix("/__placeholder__")
            .unwrap_or(&probe)
            .to_string()
    }

    /// Connect & initialize the configured [`SegmentCatalog`] (`postgres://...` or `memory://...`).
    pub async fn connect_catalog(&self) -> Result<Arc<dyn SegmentCatalog>> {
        let raw_url = self
            .catalog_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("missing catalog_url (set --catalog-url or NANO_CATALOG_URL)"))?;

        if raw_url.starts_with("memory://") {
            let cat = Arc::new(InMemorySegmentCatalog::new());
            cat.ensure_schema().await?;
            return Ok(cat);
        }
        if raw_url.starts_with("postgres://") || raw_url.starts_with("postgresql://") {
            let cat = Arc::new(PgSegmentCatalog::connect(raw_url).await?);
            cat.ensure_schema().await?;
            return Ok(cat);
        }
        bail!("unsupported catalog URL scheme (expected postgres://, postgresql://, or memory://)");
    }
}

// =============================================================================
// 2. Multi-VM Collision-Free Ingest Flusher (`MultiVmIngestFlusher`)
// =============================================================================

/// Build a collision-free multi-VM object key:
/// `[<prefix>/]segments/node=<sanitized_node_id>/day=<YYYY-MM-DD>/seg_<ulid>_c<class_uid>.<ext>`
///
/// Guarantees ZERO write contention across N concurrent ingest VMs behind a load balancer.
pub fn build_ingest_object_key(
    prefix: &str,
    node_id: &str,
    event_time_ms: i64,
    ulid: &str,
    class_uid: u32,
    format: SegmentFormat,
) -> String {
    let safe_node = sanitize_key_component(node_id, "node-0");
    let day = format_utc_date(event_time_ms);
    let pfx = prefix.trim_matches('/');
    let rel = format!(
        "segments/node={safe_node}/day={day}/seg_{ulid}_c{class_uid}.{}",
        format.extension()
    );
    if pfx.is_empty() {
        rel
    } else {
        format!("{pfx}/{rel}")
    }
}

/// Validate that a raw tenant directory segment extracted from an existing object key is safe to
/// preserve verbatim as a single Hive `tenant=<raw>` component (no path traversal, separators, or
/// control characters; P1-14).
/// Persist one `OCSFBHD1` segment behavioral delta to ObjectStore fail-closed BEFORE segment
/// registration and WAL acknowledgment (shared by both primary flush and retry paths so retries
/// can NEVER drop `pending.behavior_delta`!).
async fn persist_behavior_delta_before_wal_ack(
    catalog: &dyn SegmentCatalog,
    store: &Arc<dyn ObjectStore>,
    key_prefix: &str,
    segment_id: &str,
    bhd_ref: &mut crate::storage::behavior_ledger::SegmentBehaviorDelta,
) -> Result<()> {
    let bhl_ns = crate::storage::catalog::normalize_prevalence_namespace(
        &crate::storage::behavior_ledger::behavior_ledger_manifest_object_key(key_prefix),
    );
    let bhl_gen = catalog
        .prevalence_erasure_generation(&bhl_ns)
        .await
        .context("query behavior ledger erasure generation before WAL ack")?;
    bhd_ref.erasure_generation = bhl_gen;
    let bhd_clone = bhd_ref.clone();
    let store_bhd = Arc::clone(store);
    let prefix_owned = key_prefix.to_string();
    let seg_id_owned = segment_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let encoded_chunks =
            crate::storage::behavior_ledger::encode_behavior_delta_chunks_zstd(
                &bhd_clone,
                crate::storage::behavior_ledger::MAX_ENCODED_DELTA_RAW_BYTES,
            )
            .with_context(|| format!("encode chunked OCSFBHD1 behavior delta {seg_id_owned}"))?;
        for (chunk_seg_id, zst) in encoded_chunks {
            let chunk_key = crate::storage::behavior_ledger::behavior_delta_object_key(
                &prefix_owned,
                bhl_gen,
                &chunk_seg_id,
            );
            match store_bhd.put_if_match(&chunk_key, &zst, None) {
                Ok(_) | Err(crate::storage::StorageError::CasConflict { .. }) => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("put_if_match OCSFBHD1 behavior delta {chunk_key}")
                    });
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|join_err| anyhow!("join OCSFBHD1 behavior delta upload: {join_err}"))?
}

fn is_safe_verbatim_tenant_component(raw: &str) -> bool {
    !raw.is_empty()
        && raw != "."
        && raw != ".."
        && !raw.bytes().any(|b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f)
}

/// Extract the FULL logical storage prefix preceding the actual tier/section partition marker in
/// `object_key` (P1-14).
///
/// Crucially, for compactor-generated keys such as `segments/cold/tenant=t/...` or
/// `prod/segments/cold/tenant=t/...` or `segments/compacted/day=...`, this stops at the actual
/// tier/section marker (`cold` / `compacted`) rather than the leading `segments` root, so rewrites
/// NEVER escape `segments/` into bare `cold/...` where prefix-scoped rebuilds and orphan sweeps
/// would miss the survivor!
fn is_partition_dir_marker(p: &str) -> bool {
    p.starts_with("tenant=")
        || p.eq_ignore_ascii_case("tenants")
        || p.eq_ignore_ascii_case("tenant")
        || p.starts_with("node=")
        || p.starts_with("class=")
        || p.starts_with("day=")
}

/// Find the starting directory index past an explicitly configured storage prefix `fallback_prefix`
/// when `dirs` begins with those exact path components (`P1-14`).
fn prefix_dir_offset(dirs: &[&str], fallback_prefix: &str) -> usize {
    let trimmed = fallback_prefix.trim().trim_matches('/');
    if trimmed.is_empty() {
        return 0;
    }
    let pfx_parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if !pfx_parts.is_empty() && dirs.len() >= pfx_parts.len() && dirs[..pfx_parts.len()] == pfx_parts[..] {
        pfx_parts.len()
    } else {
        0
    }
}

/// Inspect the directory components of `object_key` relative to `fallback_prefix` and determine
/// `(prefix_before_tier, has_cold_tier_marker, has_compacted_tier_marker)` using the **LAST**
/// tier marker immediately preceding partition directories (`tenant=`/`class=`/`day=`/`node=`) so
/// nested prefixes containing tier words (e.g. `prod/cold/segments/cold/tenant=t/...` or hot
/// `prod/cold/segments/node=ing-1/...`) preserve the full configured storage root (`P1-14`).
fn parse_source_key_prefix_and_tier(
    object_key: &str,
    fallback_prefix: &str,
    catalog_tier_is_cold: bool,
) -> (String, bool, bool) {
    let trimmed = object_key.trim_matches('/');
    if trimmed.is_empty() {
        return (
            fallback_prefix.trim_matches('/').to_string(),
            catalog_tier_is_cold,
            false,
        );
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    let dirs = if parts.len() > 1 {
        &parts[..parts.len() - 1]
    } else {
        &parts[..0]
    };
    let search_start = prefix_dir_offset(dirs, fallback_prefix);
    let first_part_idx = dirs[search_start..]
        .iter()
        .position(|p| is_partition_dir_marker(p))
        .map(|rel| search_start + rel)
        .unwrap_or(dirs.len());
    let pre_part = &dirs[search_start..first_part_idx];

    // Check the LAST directory component immediately preceding the Hive partition suffix for an
    // actual tier marker (`cold`, `compacted`), preventing words inside an outer storage root
    // prefix (like `prod/cold/segments/node=ing-1/...`) from being mistaken for a tier!
    let trailing_is_cold = pre_part
        .last()
        .is_some_and(|p| p.eq_ignore_ascii_case("cold"));
    let trailing_is_compacted = pre_part
        .last()
        .is_some_and(|p| p.eq_ignore_ascii_case("compacted"));

    let source_is_cold = catalog_tier_is_cold || trailing_is_cold;
    let source_is_compacted = !source_is_cold && trailing_is_compacted;

    let prefix = if source_is_cold {
        if let Some(rel_idx) = pre_part.iter().rposition(|p| p.eq_ignore_ascii_case("cold")) {
            dirs[..search_start + rel_idx].join("/")
        } else if first_part_idx < dirs.len() {
            dirs[..first_part_idx].join("/")
        } else if search_start > 0 {
            dirs[..search_start].join("/")
        } else {
            fallback_prefix.trim_matches('/').to_string()
        }
    } else if source_is_compacted {
        if let Some(rel_idx) = pre_part
            .iter()
            .rposition(|p| p.eq_ignore_ascii_case("compacted"))
        {
            dirs[..search_start + rel_idx].join("/")
        } else {
            fallback_prefix.trim_matches('/').to_string()
        }
    } else if let Some(rel_idx) = pre_part
        .iter()
        .rposition(|p| p.eq_ignore_ascii_case("segments") || p.eq_ignore_ascii_case("packfiles"))
    {
        dirs[..search_start + rel_idx].join("/")
    } else if first_part_idx < dirs.len() {
        dirs[..first_part_idx].join("/")
    } else if search_start > 0 {
        dirs[..search_start].join("/")
    } else {
        fallback_prefix.trim_matches('/').to_string()
    };

    (prefix, source_is_cold, source_is_compacted)
}

/// Build a collision-free replacement object key when rewriting an existing catalog segment
/// (partial GDPR erasure or historical reparse), preserving the source object's storage tier
/// (`Hot` vs `Cold`), FULL leading storage root prefix (including nested prefixes containing
/// `"cold"` such as `prod/cold/segments/cold/tenant=t/...`), compaction path hint, and EXACT raw
/// tenant partition identity (e.g. `tenant=Acme.Co` without lossy sanitization) so per-tenant
/// KMS/CMEK/Azure encryption scope resolution (`extract_tenant_from_object_key`) and prefix-scoped
/// catalog rebuild tier inference (`parse_object_key_hints`) remain identical to `source` (P1-14).
#[allow(clippy::too_many_arguments)]
pub fn build_rewrite_object_key(
    source: &CatalogSegmentRecord,
    fallback_prefix: &str,
    node_id: &str,
    tenant_id: &str,
    event_time_ms: i64,
    ulid: &str,
    class_uid: u32,
    format: SegmentFormat,
) -> String {
    let safe_node = sanitize_key_component(node_id, "node-0");
    let day = format_utc_date(event_time_ms);
    let ext = format.extension();
    let (pfx, source_is_cold, source_is_compacted) = parse_source_key_prefix_and_tier(
        &source.object_key,
        fallback_prefix,
        source.tier == CatalogTier::Cold,
    );
    let src_key_tenant = extract_tenant_from_object_key(&source.object_key);
    // P1-14: When the source object key already carries a tenant partition (e.g. `tenant=Acme.Co`),
    // preserve the EXACT raw tenant component verbatim so provider CMEK/KMS lookup
    // (`lookup_tenant_in_map`, which prefers exact key matches!) never shifts to a sanitized alias
    // like `acme-co`. Only sanitize when synthesizing a tenant component from metadata.
    let effective_tenant_segment: String = match src_key_tenant {
        Some(raw) if is_safe_verbatim_tenant_component(raw) => raw.to_string(),
        other => {
            let resolved_tenant = other
                .or_else(|| {
                    let t = tenant_id.trim();
                    (!t.is_empty()).then_some(t)
                })
                .or_else(|| {
                    source
                        .tenant_ids
                        .first()
                        .map(String::as_str)
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                })
                .unwrap_or(DEFAULT_TENANT_ID);
            sanitize_key_component(resolved_tenant, DEFAULT_TENANT_ID)
        }
    };

    let pfx_has_trailing_segments = pfx == "segments" || pfx.ends_with("/segments");
    let rel = if source_is_cold {
        // Matches `catalog.rs` cold-tier layout (`<pfx>/cold/tenant=<t>/class=<c>/day=<d>/<stem>.<ext>`):
        // - `extract_tenant_from_object_key` resolves exact `tenant=<effective_tenant_segment>`
        // - `parse_object_key_hints` sees `is_cold_path = true` and `is_ingest_node_path = false`
        //   so catalog rebuild classifies both `.seg` and `.parquet` as `CatalogTier::Cold`!
        format!(
            "cold/tenant={effective_tenant_segment}/class={class_uid}/day={day}/seg_{safe_node}_{ulid}_c{class_uid}.{ext}"
        )
    } else if src_key_tenant.is_some() {
        // Preserve tenant-bearing hot layout so per-tenant encryption scope never degrades to
        // cluster default on rewrite while keeping `is_cold_path = false` (`CatalogTier::Hot`).
        if source_is_compacted {
            format!(
                "compacted/tenant={effective_tenant_segment}/day={day}/l2_{ulid}_c{class_uid}.{ext}"
            )
        } else if pfx_has_trailing_segments {
            format!(
                "tenant={effective_tenant_segment}/node={safe_node}/day={day}/seg_{ulid}_c{class_uid}.{ext}"
            )
        } else {
            format!(
                "segments/tenant={effective_tenant_segment}/node={safe_node}/day={day}/seg_{ulid}_c{class_uid}.{ext}"
            )
        }
    } else if source_is_compacted {
        format!("compacted/day={day}/l2_{ulid}_c{class_uid}.{ext}")
    } else if pfx_has_trailing_segments {
        format!("node={safe_node}/day={day}/seg_{ulid}_c{class_uid}.{ext}")
    } else {
        return build_ingest_object_key(
            &pfx,
            node_id,
            event_time_ms,
            ulid,
            class_uid,
            format,
        );
    };

    if pfx.is_empty() {
        rel
    } else {
        format!("{pfx}/{rel}")
    }
}

/// Fail-closed pre-upload/pre-swap verification that a rewritten object key preserves the source
/// segment's storage root prefix, storage tier (`Cold` vs `Hot`), and EXACT per-tenant encryption
/// key resolution identity (P1-14).
#[cfg(test)]
pub(crate) fn verify_rewrite_key_preserves_source_context(
    source: &CatalogSegmentRecord,
    new_object_key: &str,
) -> Result<()> {
    verify_rewrite_key_preserves_source_context_with_prefix(source, "", new_object_key)
}

/// Like [`verify_rewrite_key_preserves_source_context`] with an explicit configured storage
/// `key_prefix` so nested prefixes containing tier words (e.g. `prod/cold/segments/cold/...`) are
/// parsed strictly relative to the configured storage root (`P1-14`).
pub(crate) fn verify_rewrite_key_preserves_source_context_with_prefix(
    source: &CatalogSegmentRecord,
    key_prefix: &str,
    new_object_key: &str,
) -> Result<()> {
    let new_trimmed = new_object_key.trim_matches('/');
    let new_parts: Vec<&str> = new_trimmed.split('/').collect();
    let new_dirs = if new_parts.len() > 1 {
        &new_parts[..new_parts.len() - 1]
    } else {
        &new_parts[..0]
    };

    let (expected_prefix, source_is_cold, _source_is_compacted) = parse_source_key_prefix_and_tier(
        &source.object_key,
        key_prefix,
        source.tier == CatalogTier::Cold,
    );
    let (_new_prefix, new_is_cold, _new_is_compacted) =
        parse_source_key_prefix_and_tier(new_object_key, &expected_prefix, false);
    let new_has_node_partition = new_dirs.iter().any(|p| p.starts_with("node="));

    // P1-14: Ensure the rewritten key never escapes the source storage root prefix (e.g.
    // `prod/cold/segments/cold/...` MUST remain under `prod/cold/segments/`!).
    if !expected_prefix.is_empty() {
        let required_with_slash = format!("{expected_prefix}/");
        if !new_trimmed.starts_with(&required_with_slash) {
            bail!(
                "refusing rewrite key {new_object_key:?} for {} (source={:?}): escaped source storage prefix {expected_prefix:?}",
                source.segment_id,
                source.object_key
            );
        }
    }

    if source_is_cold && (!new_is_cold || new_has_node_partition) {
        bail!(
            "refusing cold rewrite key {new_object_key:?} for {} (source={:?}): cold rewrites must remain under cold/ without node= partitions",
            source.segment_id,
            source.object_key
        );
    }
    if !source_is_cold && new_is_cold {
        bail!(
            "refusing hot rewrite key {new_object_key:?} for {} (source={:?}): hot rewrites must not enter cold/",
            source.segment_id,
            source.object_key
        );
    }
    let actual_tenant = extract_tenant_from_object_key(new_object_key);
    if let Some(src_tenant) = extract_tenant_from_object_key(&source.object_key) {
        if actual_tenant != Some(src_tenant) {
            bail!(
                "refusing rewrite key {new_object_key:?} for {} (source={:?}): exact tenant encryption identity mismatch (expected={src_tenant:?}, actual={actual_tenant:?})",
                source.segment_id,
                source.object_key
            );
        }
    } else if !source_is_cold && actual_tenant.is_some() {
        bail!(
            "refusing hot rewrite key {new_object_key:?} for {} (source={:?}): unexpectedly introduced tenant partition {actual_tenant:?} when source used cluster-default key scope",
            source.segment_id,
            source.object_key
        );
    } else if source_is_cold {
        if let Some(actual_t) = actual_tenant {
            let expected_meta_tenant = source
                .tenant_ids
                .first()
                .map(String::as_str)
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .unwrap_or(DEFAULT_TENANT_ID);
            let expected_sanitized =
                sanitize_key_component(expected_meta_tenant, DEFAULT_TENANT_ID);
            if actual_t != expected_meta_tenant && actual_t != expected_sanitized {
                bail!(
                    "refusing cold rewrite key {new_object_key:?} for {} (source={:?}): synthesized tenant {actual_t:?} does not match catalog tenant {expected_meta_tenant:?}",
                    source.segment_id,
                    source.object_key
                );
            }
        }
    }
    Ok(())
}

/// Configuration for [`MultiVmIngestFlusher`].
#[derive(Debug, Clone)]
pub struct MultiVmFlusherConfig {
    pub node_id: String,
    pub tenant_id: String,
    /// Optional logical prefix prepended inside object keys (leave empty if `S3Config.prefix`
    /// already scopes the bucket!).
    pub key_prefix: String,
    /// Credential-free URI base recorded in [`CatalogSegmentRecord::object_uri`].
    pub uri_base: String,
    pub format: SegmentFormat,
    /// Local NVMe directory for crash-safe WAL + Parquet export scratch.
    pub local_dir: PathBuf,
    pub wal_enabled: bool,
    pub flush_rows: usize,
    pub flush_secs: u64,
    pub max_upload_retries: usize,
    pub retry_backoff_ms: u64,
    /// Hard RAM cap in bytes for pending upload retries (default `64 MiB`); any overflow retry
    /// payloads spill atomically to `<local_dir>/wal/retry_spill` on local NVMe disk.
    pub max_retry_queue_bytes: usize,
    /// Hard estimated RAM cap in bytes for live un-flushed in-memory ingest buckets before
    /// shedding load with HTTP `429 Too Many Requests` (`NANO_OCSF_MAX_BUFFER_BYTES`, auto-sized
    /// to `25%` of container/host RAM clamped `[512 MiB, 6 GiB]` when unset; `0` = disabled).
    /// Keeps ingest pods bounded safely below container OOM limits.
    pub max_buffered_bytes: usize,
    /// Hard row count cap for live un-flushed in-memory ingest buckets before shedding load with
    /// HTTP `429 Too Many Requests` (`NANO_OCSF_MAX_BUFFER_ROWS`, scaled proportionally to
    /// `max_buffered_bytes` up to `2_500_000` when unset; `0` = disabled).
    pub max_buffered_rows: usize,
    /// Maximum number of ingest buckets sealed, uploaded, HEAD-verified, and catalog-registered
    /// concurrently (`NANO_OCSF_FLUSH_CONCURRENCY`, default `(effective_cpus / 2).clamp(4, 12)`,
    /// explicit override clamped `1..=16`).
    pub flush_concurrency: usize,
    /// Zstd compression level used for ephemeral Multi-VM L1 `.seg` flushes
    /// (`NANO_OCSF_L1_ZSTD_LEVEL`, default `1`, clamped `1..=9`). L2 compaction & Cold `.seg`
    /// always keep full default compression (`Zstd-6/9 + CLP + FSST`).
    pub l1_zstd_level: i32,
    /// Enable fast ephemeral L1 flush mode (`NANO_OCSF_FAST_L1_FLUSH`, default `true`): skips
    /// Zstd-9 forcing, FSST training, and 2-pass CLP codec races on ephemeral L1 segments while
    /// preserving full BinaryFuse8/16 filters, IPv4Zstd zone maps, and DictZstdStrings.
    pub fast_l1_flush: bool,
    /// Disk-pressure & WAL-cap policy enforced by [`MultiVmIngestHandle::start_fallible`].
    pub disk_pressure: DiskPressureConfig,
    /// Optional deterministic filesystem stats override (used by tests to simulate emergency disk
    /// watermark without filling host volumes).
    pub fs_stats_override: Option<FsDiskStats>,
    /// Optional per-WAL file rotation threshold in bytes (defaults to `WalWriter`'s 64 MiB).
    pub wal_max_file_bytes: Option<u64>,
}

impl MultiVmFlusherConfig {
    pub fn new(node_id: impl Into<String>, local_dir: impl AsRef<Path>) -> Self {
        let max_buffered_bytes = configured_max_buffered_bytes();
        let max_buffered_rows = configured_max_buffered_rows_for(max_buffered_bytes);
        Self {
            node_id: sanitize_key_component(&node_id.into(), "node-0"),
            tenant_id: DEFAULT_TENANT_ID.to_string(),
            key_prefix: String::new(),
            uri_base: String::new(),
            format: SegmentFormat::Seg,
            local_dir: local_dir.as_ref().to_path_buf(),
            wal_enabled: true,
            flush_rows: 65_536,
            flush_secs: DEFAULT_FLUSH_SECS,
            max_upload_retries: DEFAULT_UPLOAD_MAX_RETRIES,
            retry_backoff_ms: 50,
            max_retry_queue_bytes: configured_max_retry_queue_bytes(),
            max_buffered_bytes,
            max_buffered_rows,
            flush_concurrency: configured_flush_concurrency(),
            l1_zstd_level: configured_l1_zstd_level(),
            fast_l1_flush: configured_fast_l1_flush(),
            disk_pressure: DiskPressureConfig::default(),
            fs_stats_override: None,
            wal_max_file_bytes: None,
        }
    }

    pub fn with_l1_zstd_level(mut self, level: i32) -> Self {
        self.l1_zstd_level = level.clamp(MIN_L1_ZSTD_LEVEL, MAX_L1_ZSTD_LEVEL);
        self
    }

    pub fn with_fast_l1_flush(mut self, fast_l1_flush: bool) -> Self {
        self.fast_l1_flush = fast_l1_flush;
        self
    }

    pub fn with_max_retry_queue_bytes(mut self, max_bytes: usize) -> Self {
        self.max_retry_queue_bytes = max_bytes;
        self
    }

    pub fn with_max_buffered_bytes(mut self, max_bytes: usize) -> Self {
        self.max_buffered_bytes = max_bytes;
        self
    }

    pub fn with_max_buffered_rows(mut self, max_rows: usize) -> Self {
        self.max_buffered_rows = max_rows;
        self
    }

    pub fn with_flush_concurrency(mut self, concurrency: usize) -> Self {
        self.flush_concurrency = concurrency.clamp(MIN_FLUSH_CONCURRENCY, MAX_FLUSH_CONCURRENCY);
        self
    }

    pub fn with_disk_pressure(mut self, disk_pressure: DiskPressureConfig) -> Self {
        self.disk_pressure = disk_pressure;
        self
    }

    pub fn with_wal_max_file_bytes(mut self, max_bytes: u64) -> Self {
        self.wal_max_file_bytes = Some(max_bytes);
        self
    }
}

/// Result of a single [`MultiVmIngestFlusher::ingest_batch`] call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IngestBatchOutcome {
    pub records_accepted: usize,
    pub wal_seq: Option<u64>,
    pub buckets_ready_for_flush: usize,
}

/// Monotonic generation fingerprint of PostgreSQL `nanostore_gdpr_erase_jobs` used to fence
/// long multi-VM boot WAL / `.retry` replays against newly arriving or completed erasures (P0-01).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootGdprGeneration {
    pub job_count: u64,
    pub max_created_at_us: i64,
    pub max_updated_at_us: i64,
}

/// Async source of authoritative GDPR erasure rules + generation checks for boot WAL / `.retry`
/// replay fencing (P0-01).
#[async_trait::async_trait]
pub trait BootGdprRuleFence: Send + Sync {
    async fn current_generation(&self) -> Result<BootGdprGeneration>;
    async fn load_rules(&self) -> Result<(BootGdprGeneration, Vec<GdprErasureRule>)>;
}

/// Shared lock-free progress heartbeat updated during boot WAL / `.retry` recovery so the
/// pre-recovery `/livez` startup probe observes live forward progress (P1-24).
#[derive(Debug)]
pub struct BootRecoveryProgress {
    started_at_ms: i64,
    last_progress_ms: AtomicI64,
    wal_frames_processed: AtomicU64,
    segments_recovered: AtomicU64,
    rows_recovered: AtomicU64,
}

impl Default for BootRecoveryProgress {
    fn default() -> Self {
        Self::new()
    }
}

impl BootRecoveryProgress {
    pub fn new() -> Self {
        let now = now_unix_ms();
        Self {
            started_at_ms: now,
            last_progress_ms: AtomicI64::new(now),
            wal_frames_processed: AtomicU64::new(0),
            segments_recovered: AtomicU64::new(0),
            rows_recovered: AtomicU64::new(0),
        }
    }

    pub fn touch(&self) {
        self.last_progress_ms
            .store(now_unix_ms(), Ordering::Release);
    }

    pub fn record_wal_frame(&self) {
        self.wal_frames_processed.fetch_add(1, Ordering::Relaxed);
        self.touch();
    }

    pub fn record_segment(&self, rows: u64) {
        self.segments_recovered.fetch_add(1, Ordering::Relaxed);
        self.rows_recovered.fetch_add(rows, Ordering::Relaxed);
        self.touch();
    }

    pub fn started_at_ms(&self) -> i64 {
        self.started_at_ms
    }

    pub fn last_progress_ms(&self) -> i64 {
        self.last_progress_ms.load(Ordering::Acquire)
    }

    pub fn wal_frames_processed(&self) -> u64 {
        self.wal_frames_processed.load(Ordering::Relaxed)
    }

    pub fn segments_recovered(&self) -> u64 {
        self.segments_recovered.load(Ordering::Relaxed)
    }

    pub fn rows_recovered(&self) -> u64 {
        self.rows_recovered.load(Ordering::Relaxed)
    }
}

/// Immutable durability receipt for one flushed segment committed to object storage and the
/// distributed segment catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushedSegmentReceipt {
    pub segment_id: String,
    pub object_key: String,
    pub object_uri: String,
    pub sha256: String,
    pub row_count: u64,
    pub bytes: u64,
}

impl FlushedSegmentReceipt {
    pub fn from_catalog_record(record: &CatalogSegmentRecord) -> Self {
        Self {
            segment_id: record.segment_id.clone(),
            object_key: record.object_key.clone(),
            object_uri: record.object_uri.clone(),
            sha256: record.sha256.clone(),
            row_count: record.row_count,
            bytes: record.bytes,
        }
    }
}

/// Summary report emitted by [`MultiVmIngestFlusher::flush_ready`] or [`MultiVmIngestFlusher::recover_from_wal`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiVmFlushReport {
    pub segments_flushed: usize,
    pub rows_flushed: u64,
    pub bytes_uploaded: u64,
    pub retries_succeeded: usize,
    pub failed_queued_for_retry: usize,
    pub wal_files_pruned: usize,
    pub flushed_segment_ids: Vec<String>,
    /// Per-segment durability receipts populated alongside `flushed_segment_ids`.
    #[serde(default)]
    pub flushed_segments: Vec<FlushedSegmentReceipt>,
    /// Peak rows buffered simultaneously in memory during streaming [`MultiVmIngestFlusher::recover_from_wal`].
    #[serde(default)]
    pub peak_buffered_rows: usize,
    /// Peak decoded bytes buffered simultaneously in memory during streaming [`MultiVmIngestFlusher::recover_from_wal`].
    #[serde(default)]
    pub peak_buffered_bytes: usize,
    /// Number of spilled `retry_spill/*.retry` files replayed during boot recovery.
    #[serde(default)]
    pub retry_spills_replayed: usize,
    /// Number of non-tail corrupt WAL frames encountered during recovery (P0-03).
    #[serde(default)]
    pub wal_corrupt_frames: usize,
    /// Number of suspect WAL files quarantined (preserved, NOT deleted) during recovery (P0-03).
    #[serde(default)]
    pub wal_files_quarantined: usize,
    /// Number of genuine torn-tail EOF WAL frames tolerated during recovery (P0-03).
    #[serde(default)]
    pub truncated_tail_frames: usize,
    /// Number of damaged/truncated `.retry` spill files quarantined instead of registered (P1-25).
    #[serde(default)]
    pub retry_spills_quarantined: usize,
    /// Non-empty when recovery detected unverified WAL corruption or quarantined damaged spills
    /// (causing `/readyz` to stay unhealthy until operator intervention).
    #[serde(default)]
    pub recovery_unhealthy_reasons: Vec<String>,
    /// Monotonic segment commit generation of this flusher after the flush barrier completed.
    /// Increments on every segment durably registered in object storage + catalog (including
    /// commits performed by concurrent background flushes).
    #[serde(default)]
    pub commit_generation: u64,
    /// Most recent segment durability receipt committed by this flusher as of `commit_generation`,
    /// populated even when a concurrent background flusher already drained buffered buckets before
    /// `flush_ready(true)` ran.
    #[serde(default)]
    pub last_committed_receipt: Option<FlushedSegmentReceipt>,
    /// Total pending rows still remaining in memory (queued buckets + queued retries) after the
    /// flush barrier completed.
    #[serde(default)]
    pub pending_rows_remaining: usize,
    /// Number of un-committed retry segments or failed/unrecovered seals still pending after the
    /// flush barrier completed.
    #[serde(default)]
    pub pending_retries_remaining: usize,
}

impl MultiVmFlushReport {
    /// Returns `true` iff boot recovery completed with zero unverified corruption or quarantined spills.
    pub fn is_recovery_healthy(&self) -> bool {
        self.recovery_unhealthy_reasons.is_empty()
    }
}

type BucketKey = (String, u32, OcsfVersion, i64);

#[inline]
fn resolve_record_tenant_id(rec: &OcsfRecord, fallback_tenant: &str) -> String {
    if let Some(explicit) = rec
        .payload
        .pointer("/metadata/_nano_tenant_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return explicit.to_string();
    }
    let fb = fallback_tenant.trim();
    if fb.is_empty() {
        "default".to_string()
    } else {
        fb.to_string()
    }
}

const MIN_AUTO_MAX_BUFFERED_BYTES: usize = 512 * 1024 * 1024;
const MAX_AUTO_MAX_BUFFERED_BYTES: usize = 6 * 1024 * 1024 * 1024;
const DEFAULT_MAX_BUFFERED_ROWS: usize = 250_000;
const MAX_AUTO_MAX_BUFFERED_ROWS: usize = 2_500_000;
pub const FLUSH_CONCURRENCY_ENV: &str = "NANO_OCSF_FLUSH_CONCURRENCY";
pub const MIN_FLUSH_CONCURRENCY: usize = 1;
pub const MAX_FLUSH_CONCURRENCY: usize = 32;
pub const L1_ZSTD_LEVEL_ENV: &str = "NANO_OCSF_L1_ZSTD_LEVEL";
pub const FAST_L1_FLUSH_ENV: &str = "NANO_OCSF_FAST_L1_FLUSH";
pub const DEFAULT_L1_ZSTD_LEVEL: i32 = 1;
pub const MIN_L1_ZSTD_LEVEL: i32 = 1;
pub const MAX_L1_ZSTD_LEVEL: i32 = 9;
const WAL_COMMITTED_FRAMES_FILE: &str = "committed_frames.jsonl";
const WAL_COMMITTED_FRAMES_PREFIX: &str = "committed_frames_";
const WAL_COMMITTED_FRAMES_SUFFIX: &str = ".jsonl";

#[inline]
fn high_water_threshold(cap: usize) -> usize {
    if cap == 0 {
        0
    } else {
        ((cap as u128).saturating_mul(60) / 100).max(1) as usize
    }
}

#[inline]
fn low_water_target(cap: usize) -> usize {
    if cap == 0 {
        0
    } else {
        ((cap as u128).saturating_mul(40) / 100) as usize
    }
}

/// Pure resolver for `NANO_OCSF_FLUSH_CONCURRENCY`:
/// - Explicit positive integer is clamped to `1..=32` (`MIN_FLUSH_CONCURRENCY..=MAX_FLUSH_CONCURRENCY`).
/// - When unset, empty, or `"auto"`, scales to `clamp(effective_cpus * 2, 4, 32)` matching
///   `nano_budget::RuntimeResourceBudget::ingest_flush_concurrency()`.
pub fn resolve_flush_concurrency(raw: Option<&str>, effective_cpus: usize) -> usize {
    if let Some(s) = raw
        .map(str::trim)
        .filter(|s| !crate::sizing::is_auto_or_empty(s))
    {
        if let Ok(n) = s.parse::<usize>() {
            if n > 0 {
                return n.clamp(MIN_FLUSH_CONCURRENCY, MAX_FLUSH_CONCURRENCY);
            }
        }
    }
    effective_cpus
        .saturating_mul(2)
        .clamp(4, MAX_FLUSH_CONCURRENCY)
}

pub fn configured_flush_concurrency() -> usize {
    if let Some(raw) = std::env::var(FLUSH_CONCURRENCY_ENV).ok() {
        let s = raw.trim();
        if !crate::sizing::is_auto_or_empty(s) {
            if let Ok(n) = s.parse::<usize>() {
                if n > 0 {
                    return n.clamp(MIN_FLUSH_CONCURRENCY, MAX_FLUSH_CONCURRENCY);
                }
            }
        }
    }
    nano_budget::RuntimeResourceBudget::detect()
        .ingest_flush_concurrency()
        .clamp(MIN_FLUSH_CONCURRENCY, MAX_FLUSH_CONCURRENCY)
}

/// Pure resolver for `NANO_OCSF_L1_ZSTD_LEVEL` (default `1`, clamped `1..=9`).
pub fn resolve_l1_zstd_level(raw: Option<&str>) -> i32 {
    if let Some(s) = raw
        .map(str::trim)
        .filter(|s| !crate::sizing::is_auto_or_empty(s))
    {
        if let Ok(lvl) = s.parse::<i32>() {
            return lvl.clamp(MIN_L1_ZSTD_LEVEL, MAX_L1_ZSTD_LEVEL);
        }
    }
    DEFAULT_L1_ZSTD_LEVEL
}

pub fn configured_l1_zstd_level() -> i32 {
    resolve_l1_zstd_level(std::env::var(L1_ZSTD_LEVEL_ENV).ok().as_deref())
}

/// Pure resolver for `NANO_OCSF_FAST_L1_FLUSH` (default `true`).
pub fn resolve_fast_l1_flush(raw: Option<&str>) -> bool {
    if let Some(s) = raw
        .map(str::trim)
        .filter(|s| !crate::sizing::is_auto_or_empty(s))
    {
        return !matches!(
            s.to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        );
    }
    true
}

pub fn configured_fast_l1_flush() -> bool {
    resolve_fast_l1_flush(std::env::var(FAST_L1_FLUSH_ENV).ok().as_deref())
}

#[inline]
fn committed_frames_shard_name(file_seq: u64) -> String {
    format!("{WAL_COMMITTED_FRAMES_PREFIX}{file_seq:08}{WAL_COMMITTED_FRAMES_SUFFIX}")
}

#[inline]
fn parse_committed_frames_shard_seq(file_name: &str) -> Option<u64> {
    file_name
        .strip_prefix(WAL_COMMITTED_FRAMES_PREFIX)
        .and_then(|s| s.strip_suffix(WAL_COMMITTED_FRAMES_SUFFIX))
        .and_then(|d| d.parse::<u64>().ok())
}

#[inline]
fn parse_wal_zst_seq(file_name: &str) -> Option<u64> {
    file_name
        .strip_prefix("wal_")
        .and_then(|s| s.strip_suffix(".zst"))
        .and_then(|d| d.parse::<u64>().ok())
}

fn configured_max_retry_queue_bytes() -> usize {
    if crate::sizing::effective_container_memory_mib() <= 5_120 {
        32 * 1024 * 1024
    } else {
        DEFAULT_MAX_RETRY_QUEUE_BYTES
    }
}

/// Pure auto-sizer for `NANO_OCSF_MAX_BUFFER_BYTES`:
/// - Explicit integer (including `0` = disabled) or human memory size (e.g. `"1GiB"`) is
///   preserved verbatim.
/// - When unset, empty, or `"auto"`, allocates `25%` of `effective_memory_bytes`, clamped to
///   `[512 MiB, 6 GiB]`.
pub fn resolve_max_buffered_bytes(raw: Option<&str>, effective_memory_bytes: u64) -> usize {
    if let Some(s) = raw
        .map(str::trim)
        .filter(|s| !crate::sizing::is_auto_or_empty(s))
    {
        if let Ok(exact) = s.parse::<usize>() {
            return exact;
        }
        if let Some(human) = crate::sizing::parse_human_memory_bytes(s) {
            return human;
        }
    }
    let quarter = usize::try_from(effective_memory_bytes / 4).unwrap_or(MAX_AUTO_MAX_BUFFERED_BYTES);
    quarter.clamp(MIN_AUTO_MAX_BUFFERED_BYTES, MAX_AUTO_MAX_BUFFERED_BYTES)
}

fn configured_max_buffered_bytes() -> usize {
    resolve_max_buffered_bytes(
        std::env::var("NANO_OCSF_MAX_BUFFER_BYTES").ok().as_deref(),
        crate::sizing::effective_container_memory_bytes(),
    )
}

/// Pure auto-sizer for `NANO_OCSF_MAX_BUFFER_ROWS`:
/// - Explicit integer (including `0` = disabled) is preserved verbatim.
/// - When unset, empty, or `"auto"`, scales proportionally to `resolved_max_buffered_bytes`
///   (`250_000` rows per `512 MiB`), clamped to `[250_000, 2_500_000]`.
pub fn resolve_max_buffered_rows(raw: Option<&str>, resolved_max_buffered_bytes: usize) -> usize {
    if let Some(s) = raw
        .map(str::trim)
        .filter(|s| !crate::sizing::is_auto_or_empty(s))
    {
        if let Ok(exact) = s.parse::<usize>() {
            return exact;
        }
    }
    if resolved_max_buffered_bytes == 0 {
        return DEFAULT_MAX_BUFFERED_ROWS;
    }
    let scaled = ((resolved_max_buffered_bytes as u128)
        .saturating_mul(DEFAULT_MAX_BUFFERED_ROWS as u128)
        / (MIN_AUTO_MAX_BUFFERED_BYTES as u128)) as usize;
    scaled.clamp(DEFAULT_MAX_BUFFERED_ROWS, MAX_AUTO_MAX_BUFFERED_ROWS)
}

fn configured_max_buffered_rows_for(resolved_max_buffered_bytes: usize) -> usize {
    resolve_max_buffered_rows(
        std::env::var("NANO_OCSF_MAX_BUFFER_ROWS").ok().as_deref(),
        resolved_max_buffered_bytes,
    )
}

/// Zero-allocation structural heap estimator for parsed `serde_json::Value` ASTs.
///
/// Accounts for `BTreeMap<String, Value>` per-entry overhead (~96 B/entry) and `Vec<Value>`
/// slots (~32 B/elem) so dense multi-key OCSF events cannot OOM small 4 GiB ingest pods, while
/// large leaf strings (`raw_data`, `message`) scale near `1×` their length rather than triggering
/// premature HTTP 429s under the old blunt `4×` wire multiplier.
fn estimate_json_ast_heap_bytes(val: &Value, depth: usize) -> usize {
    const MAX_AST_DEPTH: usize = 64;
    if depth >= MAX_AST_DEPTH {
        return crate::storage::writer::estimate_json_bytes(val).saturating_mul(2);
    }
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        Value::String(s) => s.capacity().max(s.len()),
        Value::Array(items) => {
            let mut total = items
                .capacity()
                .max(items.len())
                .saturating_mul(std::mem::size_of::<Value>());
            for item in items {
                total = total.saturating_add(estimate_json_ast_heap_bytes(item, depth + 1));
            }
            total
        }
        Value::Object(map) => {
            let mut total = map.len().saturating_mul(96);
            for (k, v) in map {
                total = total
                    .saturating_add(k.capacity().max(k.len()))
                    .saturating_add(estimate_json_ast_heap_bytes(v, depth + 1));
            }
            total
        }
    }
}

#[inline]
fn estimate_record_heap_bytes(rec: &OcsfRecord) -> usize {
    let ast_bytes = estimate_json_ast_heap_bytes(&rec.payload, 0);
    let extra = rec.source_type.len().saturating_add(
        rec.matched_rule_ids
            .len()
            .saturating_mul(std::mem::size_of::<String>() + 24),
    );
    ast_bytes
        .max(rec.wire_bytes)
        .saturating_add(extra)
        .saturating_add(std::mem::size_of::<OcsfRecord>())
        .saturating_add(128)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CommittedWalFrameEntry {
    file_seq: u64,
    frame_offset: u64,
    frame_checksum: u64,
    tenant_id: String,
    class_uid: u32,
    ocsf_version: OcsfVersion,
    utc_day: i64,
}

type CommittedFrameKey = (u64, u64, u64, String, u32, OcsfVersion, i64);

struct BufferedBucket {
    records: Vec<OcsfRecord>,
    wal_seqs: Vec<u64>,
    wal_refs: Vec<WalBatchRef>,
    est_heap_bytes: usize,
    first_buffered_at: Instant,
}

/// Persisted JSON metadata sidecar written alongside each spilled `.retry` segment payload so
/// boot recovery can deterministically replay `retry_spill` files even when `wal_enabled == false`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RetrySpillMeta {
    record: CatalogSegmentRecord,
    utc_day: i64,
    #[serde(default)]
    wal_seqs: Vec<u64>,
    #[serde(default)]
    wal_refs: Vec<(u64, u64, u64)>,
    #[serde(default)]
    had_wal: bool,
    /// True iff the object at `record.object_key` already passed PUT+HEAD verification and failed
    /// during `catalog.register_segment`, so replay MUST reuse the exact same `segment_id` and
    /// `object_key` (A2.10) instead of reminting and double-publishing!
    #[serde(default)]
    uploaded_awaiting_registration: bool,
}

fn retry_meta_path(retry_path: &Path) -> PathBuf {
    let mut os = retry_path.as_os_str().to_os_string();
    os.push(".meta.json");
    PathBuf::from(os)
}

enum PendingPayload {
    InMemory(Vec<u8>),
    SpilledToDisk { path: PathBuf, len: usize },
}

impl PendingPayload {
    #[inline]
    fn in_memory_bytes(&self) -> usize {
        match self {
            Self::InMemory(b) => b.len(),
            Self::SpilledToDisk { .. } => 0,
        }
    }

    #[inline]
    fn is_spilled(&self) -> bool {
        matches!(self, Self::SpilledToDisk { .. })
    }

    /// Load pending upload bytes, re-verifying BOTH length AND full SHA-256 against
    /// `expected_sha256` whenever reading a `SpilledToDisk` `.retry` file so same-length on-disk
    /// spill corruption is caught BEFORE upload / WAL pruning (`P1-25`).
    fn load_bytes_verified(&self, expected_sha256: &str) -> Result<Vec<u8>> {
        match self {
            Self::InMemory(b) => Ok(b.clone()),
            Self::SpilledToDisk { path, len } => {
                let bytes = fs::read(path).with_context(|| {
                    format!("read spilled retry payload {}", path.display())
                })?;
                if bytes.len() != *len {
                    bail!(
                        "spilled retry payload {} length mismatch: expected {len}, got {}",
                        path.display(),
                        bytes.len()
                    );
                }
                let expected = expected_sha256.trim();
                if !expected.is_empty() {
                    let actual = hex_encode(&sha256(&bytes));
                    if !actual.eq_ignore_ascii_case(expected) {
                        bail!(
                            "spilled retry payload {} SHA-256 checksum mismatch: expected {expected}, got {actual}",
                            path.display()
                        );
                    }
                }
                Ok(bytes)
            }
        }
    }

    fn remove_spill_file(&self) {
        if let Self::SpilledToDisk { path, .. } = self {
            let _ = fs::remove_file(path);
            let _ = fs::remove_file(retry_meta_path(path));
        }
    }

    fn remove_spill_file_checked(&self) -> Result<()> {
        if let Self::SpilledToDisk { path, .. } = self {
            remove_file_checked(path)?;
            remove_file_checked(&retry_meta_path(path))?;
        }
        Ok(())
    }
}

/// Remove a local file, ignoring ONLY `ErrorKind::NotFound` and propagating any other unlink
/// failure (P0-09: never silently ignore unlink errors on erased/replayed spills!).
fn remove_file_checked(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("remove file {}", path.display())),
    }
}

fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

fn atomic_write_json_file<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create parent dir {}", parent.display()))?;
    }
    let bytes = serde_json::to_vec(value).context("serialize recovery journal JSON")?;
    let ulid = generate_ulid(now_unix_ms());
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("journal.json");
    let tmp_path = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".{file_name}.{}.{ulid}.tmp", std::process::id()));
    let write_res = (|| -> Result<()> {
        let mut f = fs::File::create(&tmp_path)
            .with_context(|| format!("create temp journal {}", tmp_path.display()))?;
        f.write_all(&bytes)
            .with_context(|| format!("write temp journal {}", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync temp journal {}", tmp_path.display()))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("rename journal to {}", path.display()));
    }
    if let Some(parent) = path.parent() {
        sync_dir_best_effort(parent);
    }
    Ok(())
}

/// Entry persisted to `<local_dir>/.recovery_inflight.json` BEFORE object-store PUT / catalog
/// registration during boot WAL/spill recovery, and cleared ONLY AFTER post-registration GDPR
/// generation verification + any required rewrite completes (P0-01).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RecoveryInflightEntry {
    segment_id: String,
    object_key: String,
    tenant_id: String,
    record: CatalogSegmentRecord,
    gdpr_job_count: u64,
    gdpr_max_created_at_us: i64,
    gdpr_max_updated_at_us: i64,
    recorded_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RecoveryInflightJournal {
    #[serde(default)]
    entries: Vec<RecoveryInflightEntry>,
}

/// Durable ownership & completion plan persisted to `<local_dir>/.recovery_plan.json` across
/// crash boundaries between spill publication/unlink and WAL pruning/quarantine (P0-03 / NEW-P1-01).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedRecoveryPlan {
    /// Legacy spill content SHA-256 -> deterministic `segment_id` chosen before upload so crashes
    /// after catalog commit and before spill unlink reuse the exact same ID (`ON CONFLICT DO NOTHING`)
    /// instead of reminting and double-publishing.
    #[serde(default)]
    legacy_spill_segment_ids: BTreeMap<String, String>,
    /// Legacy spill content SHA-256s that have already committed to catalog and whose rows MUST be
    /// skipped if WAL replay resumes after a crash between spill unlink and WAL prune.
    #[serde(default)]
    committed_legacy_spill_shas: BTreeSet<String>,
    /// Exact `(tenant_id, class_uid, ocsf_version_str, utc_day, record_id_hex)` keys already
    /// published from legacy spills (which lacked `wal_refs`) so a crash after spill unlink and
    /// before WAL prune never double-publishes those rows from WAL salvage.
    #[serde(default)]
    committed_legacy_record_keys: BTreeSet<String>,
    /// Exact `(file_seq, frame_offset, frame_checksum, tenant_id, class_uid, ocsf_version, utc_day)`
    /// tuples owned and already committed via spill publication (defense-in-depth alongside durable
    /// catalog `WalFrameReceipt`s).
    #[serde(default)]
    committed_spill_frames: Vec<CommittedWalFrameEntry>,
}

fn legacy_record_ownership_key(bkey: &BucketKey, rec_id: &[u8; 16]) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        bkey.0,
        bkey.1,
        bkey.2.as_str(),
        bkey.3,
        hex_encode(rec_id)
    )
}

struct PendingUpload {
    payload: PendingPayload,
    record: CatalogSegmentRecord,
    wal_seqs: Vec<u64>,
    wal_refs: Vec<WalBatchRef>,
    bucket_key: BucketKey,
    utc_day: i64,
    /// True once `PUT` + `HEAD` verification succeeded for `record.object_key` and we entered
    /// `catalog.register_segment` (prevents reminting a duplicate `segment_id` on ambiguous PG
    /// commit timeouts — A2.10).
    uploaded_awaiting_registration: bool,
    /// Optional fast-lane DHCP (`class_uid == 4004`) identity sidecar emitted best-effort to
    /// `entity_directory/delta/g{gen}_{seg_id}.idl` after L1 registration so fresh DHCP leases
    /// propagate within 1 compactor cycle (~60s).
    dhcp_identity_sidecar: Option<SegmentIdentitySidecar>,
    /// Optional single-pass `OCSFBHD1` segment-local behavioral delta persisted BEFORE WAL ack
    /// so 5s Cloudflare `SIGKILL` can never lose behavioral memory on wake/sleep cycles.
    behavior_delta: Option<crate::storage::behavior_ledger::SegmentBehaviorDelta>,
}

#[derive(Default)]
struct FlusherState {
    buckets: BTreeMap<BucketKey, BufferedBucket>,
    retry_queue: Vec<PendingUpload>,
    retry_queue_in_memory_bytes: usize,
    retry_queue_spilled_count: usize,
    /// Buckets that failed sealing and were re-inserted into `buckets` awaiting retry (P1-13).
    failed_seal_buckets: BTreeSet<BucketKey>,
    /// Seal failures whose worker panicked or could not return owned records (remains dirty until
    /// restart WAL recovery; P1-13).
    unrecoverable_seal_failures: usize,
}

/// Stateless-remote, locally WAL-durable ingest flusher designed for N concurrent `--role ingest`
/// VMs sitting behind an L4/L7 load balancer.
///
/// Guarantees:
/// 1. **Zero write contention**: every sealed segment gets a globally unique key scoped to
///    `node=<sanitized_node_id>/day=<YYYY-MM-DD>/seg_<ulid>_c<class_uid>.<ext>`.
/// 2. **Verified durability**: computes SHA-256 + verifies `PUT` + `HEAD` byte-size/ETag against
///    RustFS / AWS S3 / Cloudflare R2 BEFORE atomically registering the segment in [`SegmentCatalog`].
/// 3. **Zero-drop resilience**: local NVMe `WalWriter` (`fsync`) persists every ingested batch
///    before acknowledging; if RustFS/S3/R2 or Postgres transiently fails, sealed uploads stay in
///    the retry queue (and un-acked in WAL) until a subsequent retry or startup WAL recovery succeeds!
pub struct MultiVmIngestFlusher {
    cfg: MultiVmFlusherConfig,
    store: Arc<dyn ObjectStore>,
    /// Optional dedicated cold-tier [`ObjectStore`] used when GDPR erasure rewrites or deletes
    /// `CatalogTier::Cold` segments/predecessors (defaults to `self.store` when `None`; `P0-04`).
    cold_store: Option<Arc<dyn ObjectStore>>,
    catalog: Arc<dyn SegmentCatalog>,
    wal: Option<Arc<WalWriter>>,
    disk_pressure_status: Arc<DiskPressureStatus>,
    otel_store: Mutex<Option<Arc<OtelStore>>>,
    behavior_ledger: Mutex<Option<Arc<crate::storage::behavior_ledger::BehaviorLedgerHandle>>>,
    state: Mutex<FlusherState>,
    /// Read/write barrier separating concurrent non-forced `flush_ready(false)` pipelines (`read`)
    /// from exclusive linearizable barriers (`flush_ready(true)` for GDPR/reparse/shutdown and
    /// `recover_from_wal`, which acquire `write`).
    in_flight_barrier: Arc<tokio::sync::RwLock<()>>,
    /// Short-lived lock held ONLY while taking ready buckets, draining the retry queue, and
    /// rotating the active WAL file — NEVER held across sealing, GCS/S3 PUT, HEAD, or PG register!
    take_lock: tokio::sync::Mutex<()>,
    /// Serializes overflow retry disk-spilling + `retry_queue` re-enqueue across concurrent
    /// flushers so aggregate in-memory retry bytes strictly obey `max_retry_queue_bytes`.
    retry_enqueue_lock: tokio::sync::Mutex<()>,
    /// Bounded concurrency gate (`NANO_OCSF_FLUSH_CONCURRENCY`) capping simultaneously sealing +
    /// uploading buckets across all overlapping `flush_ready` tasks.
    flush_sem: Arc<tokio::sync::Semaphore>,
    flush_notify: Arc<Notify>,
    committed_frames_lock: Arc<Mutex<()>>,
    buffered_rows: Arc<AtomicUsize>,
    buffered_bytes_est: Arc<AtomicUsize>,
    /// Number of buckets currently removed from `state.buckets` and in-flight sealing (still
    /// counted in `buffered_rows` / `buffered_bytes_est` until their `Vec<OcsfRecord>` drops).
    in_flight_sealing_buckets: Arc<AtomicUsize>,
    buffer_backpressure_rejects: AtomicU64,
    total_wal_batches_fsynced: AtomicU64,
    total_segments_flushed: Arc<AtomicU64>,
    total_rows_flushed: Arc<AtomicU64>,
    total_bytes_uploaded: Arc<AtomicU64>,
    /// Monotonic commit generation incremented every time a segment is durably uploaded and
    /// registered in the distributed segment catalog (across forced flushes, background flushes,
    /// retries, and WAL recovery).
    commit_generation: Arc<AtomicU64>,
    /// Latest committed `(commit_generation, FlushedSegmentReceipt)` recorded atomically under a
    /// short-lived mutex (never held across I/O) so `POST /internal/wal/ingest-batch` can verify
    /// that a racing background flusher already committed pushed rows without false errors.
    last_committed_receipt: Arc<Mutex<Option<(u64, FlushedSegmentReceipt)>>>,
    /// Hash-only GDPR erasure rules in `<local_dir>/gdpr_erasure_rules.json`, applied to rows as
    /// buckets are sealed (round 3 #7).
    gdpr_rules: GdprRulesCache,
    /// Non-`None` when boot WAL / `.retry` recovery detected non-tail corruption or quarantined a
    /// damaged spill (P0-03 / P1-25), keeping `/readyz` unhealthy until inspected.
    recovery_unhealthy: Mutex<Option<String>>,
    /// Test-only one-shot seal fault injector (`0` = normal, `1` = return `Err` during seal,
    /// `2` = panic inside seal worker) for deterministic P1-13 regression tests.
    test_seal_fault_mode: Arc<std::sync::atomic::AtomicU8>,
    #[cfg(test)]
    fail_next_wal_ack: std::sync::atomic::AtomicBool,
    /// Test-only metric recording the number of legacy row-ID keys retained by Phase 1 WAL
    /// pre-scan so `R2-09` tests can assert memory stays bounded by legacy spill row count.
    #[cfg(test)]
    last_prescan_observed_legacy_ids: AtomicUsize,
}

impl std::fmt::Debug for MultiVmIngestFlusher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiVmIngestFlusher")
            .field("node_id", &self.cfg.node_id)
            .field("format", &self.cfg.format)
            .field("wal_enabled", &self.wal.is_some())
            .field("segments_flushed", &self.total_segments_flushed.load(Ordering::Relaxed))
            .field("rows_flushed", &self.total_rows_flushed.load(Ordering::Relaxed))
            .finish()
    }
}

fn record_flushed_segment_receipt(
    commit_generation: &AtomicU64,
    last_committed_receipt: &Mutex<Option<(u64, FlushedSegmentReceipt)>>,
    receipt: FlushedSegmentReceipt,
) -> u64 {
    let mut guard = last_committed_receipt
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let generation = commit_generation.fetch_add(1, Ordering::AcqRel) + 1;
    *guard = Some((generation, receipt));
    generation
}

fn sweep_committed_frames_shards_locked(
    wal_dir: &Path,
    pruned_seqs: &[u64],
    remove_legacy: bool,
) {
    for &seq in pruned_seqs {
        let _ = fs::remove_file(wal_dir.join(committed_frames_shard_name(seq)));
        let unpadded = format!("{WAL_COMMITTED_FRAMES_PREFIX}{seq}{WAL_COMMITTED_FRAMES_SUFFIX}");
        let _ = fs::remove_file(wal_dir.join(unpadded));
    }
    if remove_legacy {
        let _ = fs::remove_file(wal_dir.join(WAL_COMMITTED_FRAMES_FILE));
    }
    if let Ok(entries) = fs::read_dir(wal_dir) {
        let mut existing_wal_seqs: HashSet<u64> = HashSet::new();
        let mut shard_files: Vec<(u64, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name_str) = fname.to_str() else {
                continue;
            };
            if let Some(seq) = parse_wal_zst_seq(name_str) {
                existing_wal_seqs.insert(seq);
            } else if let Some(seq) = parse_committed_frames_shard_seq(name_str) {
                shard_files.push((seq, entry.path()));
            }
        }
        for (seq, path) in shard_files {
            if !existing_wal_seqs.contains(&seq) {
                let _ = fs::remove_file(path);
            }
        }
    }
}

fn record_committed_wal_frames_checked(
    local_dir: &Path,
    wal: &Option<Arc<WalWriter>>,
    committed_frames_lock: &Mutex<()>,
    wal_refs: &[WalBatchRef],
    bucket_key: &BucketKey,
) -> Result<()> {
    if wal.is_none() || wal_refs.is_empty() {
        return Ok(());
    }
    let wal_dir = local_dir.join(WAL_DIR_NAME);
    let _guard = committed_frames_lock
        .lock()
        .map_err(|_| anyhow!("committed WAL frames lock poisoned"))?;
    fs::create_dir_all(&wal_dir)
        .with_context(|| format!("create WAL directory {}", wal_dir.display()))?;
    let mut seen: HashSet<(u64, u64, u64)> = HashSet::with_capacity(wal_refs.len());
    let mut by_seq: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for r in wal_refs {
        if !seen.insert((r.file_seq, r.frame_offset, r.frame_checksum)) {
            continue;
        }
        let entry = CommittedWalFrameEntry {
            file_seq: r.file_seq,
            frame_offset: r.frame_offset,
            frame_checksum: r.frame_checksum,
            tenant_id: bucket_key.0.clone(),
            class_uid: bucket_key.1,
            ocsf_version: bucket_key.2,
            utc_day: bucket_key.3,
        };
        let buf = by_seq.entry(r.file_seq).or_default();
        serde_json::to_writer(&mut *buf, &entry)
            .context("serialize local WAL committed-frame receipt entry")?;
        buf.push(b'\n');
    }
    for (file_seq, buf) in by_seq {
        if buf.is_empty() {
            continue;
        }
        let path = wal_dir.join(committed_frames_shard_name(file_seq));
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("open local WAL receipt shard {}", path.display()))?;
        file.write_all(&buf)
            .with_context(|| format!("write local WAL receipt shard {}", path.display()))?;
        file.sync_data()
            .with_context(|| format!("fsync local WAL receipt shard {}", path.display()))?;
    }
    Ok(())
}

fn record_committed_wal_frames_detached(
    local_dir: &Path,
    wal: &Option<Arc<WalWriter>>,
    committed_frames_lock: &Mutex<()>,
    wal_refs: &[WalBatchRef],
    bucket_key: &BucketKey,
) {
    if let Err(err) = record_committed_wal_frames_checked(
        local_dir,
        wal,
        committed_frames_lock,
        wal_refs,
        bucket_key,
    ) {
        tracing::warn!(
            local_dir = %local_dir.display(),
            tenant = %bucket_key.0,
            class_uid = bucket_key.1,
            error = %err,
            "failed persisting local WAL committed-frame receipt shard (catalog WAL provenance remains authoritative)"
        );
    }
}

fn ack_wal_seqs_pruned_detached(
    cfg: &MultiVmFlusherConfig,
    wal: &Option<Arc<WalWriter>>,
    disk_pressure_status: &DiskPressureStatus,
    committed_frames_lock: &Mutex<()>,
    wal_seqs: &[u64],
) -> Result<Vec<u64>> {
    if let Some(ref wal) = wal {
        let pruned_seqs = wal.ack_batches_pruned(wal_seqs)?;
        let wal_bytes = wal.total_wal_bytes();
        disk_pressure_status.update_wal_bytes(wal_bytes, cfg.disk_pressure.max_wal_bytes);
        if !pruned_seqs.is_empty() || wal_bytes == 0 {
            if let Ok(_guard) = committed_frames_lock.lock() {
                let wal_dir = cfg.local_dir.join(WAL_DIR_NAME);
                sweep_committed_frames_shards_locked(&wal_dir, &pruned_seqs, wal_bytes == 0);
            }
        }
        Ok(pruned_seqs)
    } else {
        Ok(Vec::new())
    }
}

#[allow(dead_code)]
fn ack_wal_seqs_detached(
    cfg: &MultiVmFlusherConfig,
    wal: &Option<Arc<WalWriter>>,
    disk_pressure_status: &DiskPressureStatus,
    committed_frames_lock: &Mutex<()>,
    wal_seqs: &[u64],
) -> Result<usize> {
    ack_wal_seqs_pruned_detached(cfg, wal, disk_pressure_status, committed_frames_lock, wal_seqs)
        .map(|pruned| pruned.len())
}

fn build_wal_frame_receipts(
    node_id: &str,
    segment_id: &str,
    wal_refs: &[WalBatchRef],
    bucket_key: &BucketKey,
    created_at_ms: i64,
) -> Vec<crate::storage::catalog::WalFrameReceipt> {
    if wal_refs.is_empty() {
        return Vec::new();
    }
    let mut seen: HashSet<(u64, u64, u64)> = HashSet::with_capacity(wal_refs.len());
    let mut out = Vec::with_capacity(wal_refs.len());
    for r in wal_refs {
        if !seen.insert((r.file_seq, r.frame_offset, r.frame_checksum)) {
            continue;
        }
        out.push(crate::storage::catalog::WalFrameReceipt {
            node_id: node_id.to_string(),
            wal_seq: r.file_seq,
            frame_offset: r.frame_offset,
            frame_checksum: r.frame_checksum,
            tenant_id: bucket_key.0.clone(),
            class_uid: bucket_key.1,
            ocsf_version: bucket_key.2,
            day_bucket: bucket_key.3,
            segment_id: segment_id.to_string(),
            created_at_ms,
        });
    }
    out
}

/// Detached helper for sealing a ready ingest bucket inside `tokio::task::spawn_blocking` so
/// CPU-heavy sorting + zstd/FSST compression never blocks Tokio async workers (`FP-3`).
fn seal_bucket_with_cfg(
    cfg: &MultiVmFlusherConfig,
    tenant_id: &str,
    class_uid: u32,
    ocsf_version: OcsfVersion,
    utc_day: i64,
    mut bucket: BufferedBucket,
    deterministic_tag: Option<&str>,
) -> Result<PendingUpload> {
    let bucket_tenant = {
        let trimmed = tenant_id.trim();
        if trimmed.is_empty() {
            "default".to_string()
        } else {
            trimmed.to_string()
        }
    };
    for rec in &mut bucket.records {
        rec.strip_internal_tenant_id();
    }
    bucket.records.sort_by(|a, b| {
        a.event_time_ms
            .cmp(&b.event_time_ms)
            .then_with(|| a.id.cmp(&b.id))
    });
    let created_at_ms = now_unix_ms();
    let id_tag = match deterministic_tag {
        Some(tag) if !tag.is_empty() => tag.to_string(),
        _ => generate_ulid(created_at_ms),
    };
    let segment_id = format!("seg_{}_{}", cfg.node_id, id_tag);
    let day_ms = utc_day.saturating_mul(MS_PER_DAY);
    let object_key = build_ingest_object_key(
        &cfg.key_prefix,
        &cfg.node_id,
        day_ms,
        &id_tag,
        class_uid,
        cfg.format,
    );

    let min_event_time_ms = bucket
        .records
        .iter()
        .map(|r| r.event_time_ms)
        .min()
        .unwrap_or(created_at_ms);
    let max_event_time_ms = bucket
        .records
        .iter()
        .map(|r| r.event_time_ms)
        .max()
        .unwrap_or(created_at_ms);
    let row_count = bucket.records.len() as u64;
    let raw_wire_bytes: u64 = bucket.records.iter().map(|r| r.wire_bytes as u64).sum();
    let mut st_ids: BTreeSet<u16> = BTreeSet::new();
    let mut st_names: BTreeMap<u16, String> = BTreeMap::new();
    for rec in &bucket.records {
        st_ids.insert(rec.source_type_id);
        st_names
            .entry(rec.source_type_id)
            .or_insert_with(|| rec.source_type.clone());
    }

    let scratch_dir = cfg.local_dir.join(".parquet_scratch");
    let bytes = serialize_segment_payload_with_writer_opts(
        bucket.records,
        &segment_id,
        &bucket_tenant,
        &object_key,
        cfg.format,
        &scratch_dir,
        Some(cfg.l1_zstd_level),
        cfg.fast_l1_flush,
    )?;
    let sha256_hex = hex_encode(&sha256(&bytes));
    let byte_len = bytes.len() as u64;

    let bucket_key: BucketKey = (bucket_tenant.clone(), class_uid, ocsf_version, utc_day);
    let record = CatalogSegmentRecord {
        segment_id,
        node_id: cfg.node_id.clone(),
        object_key: object_key.clone(),
        object_uri: build_object_uri(&cfg.uri_base, &object_key),
        format: cfg.format,
        sha256: sha256_hex,
        class_uid,
        ocsf_version,
        min_event_time_ms,
        max_event_time_ms,
        row_count,
        bytes: byte_len,
        raw_wire_bytes,
        source_type_ids: st_ids.into_iter().collect(),
        source_type_names: st_names,
        tenant_ids: vec![bucket_tenant],
        tier: CatalogTier::Hot,
        compaction_level: 1,
        created_at_ms,
        tombstoned_at_ms: None,
    };

    Ok(PendingUpload {
        payload: PendingPayload::InMemory(bytes),
        record,
        wal_seqs: bucket.wal_seqs,
        wal_refs: bucket.wal_refs,
        bucket_key,
        utc_day,
        uploaded_awaiting_registration: false,
        dhcp_identity_sidecar: None,
        behavior_delta: None,
    })
}

fn remint_upload_identity_with_cfg(
    cfg: &MultiVmFlusherConfig,
    record: &mut CatalogSegmentRecord,
    utc_day: i64,
) {
    let created_at_ms = now_unix_ms();
    let ulid = generate_ulid(created_at_ms);
    let segment_id = format!("seg_{}_{}", cfg.node_id, ulid);
    let day_ms = utc_day.saturating_mul(MS_PER_DAY);
    let object_key = build_ingest_object_key(
        &cfg.key_prefix,
        &cfg.node_id,
        day_ms,
        &ulid,
        record.class_uid,
        cfg.format,
    );
    record.segment_id = segment_id;
    record.object_key = object_key.clone();
    record.object_uri = build_object_uri(&cfg.uri_base, &object_key);
    record.created_at_ms = created_at_ms;
}

#[allow(clippy::too_many_arguments)]
async fn upload_verify_and_register_with_wal_receipts_detached(
    cfg: &MultiVmFlusherConfig,
    store: &Arc<dyn ObjectStore>,
    catalog: &Arc<dyn SegmentCatalog>,
    bytes: &[u8],
    record: &mut CatalogSegmentRecord,
    utc_day: i64,
    uploaded_awaiting_registration: &mut bool,
    wal_refs: &[WalBatchRef],
    bucket_key: &BucketKey,
) -> Result<()> {
    let attempts = cfg.max_upload_retries.max(1);
    let mut last_err: Option<anyhow::Error> = None;
    let shared_bytes = Arc::new(bytes.to_vec());
    for attempt in 0..attempts {
        if attempt > 0 {
            if !*uploaded_awaiting_registration {
                remint_upload_identity_with_cfg(cfg, record, utc_day);
            }
            if cfg.retry_backoff_ms > 0 {
                let delay = cfg
                    .retry_backoff_ms
                    .saturating_mul(1u64 << attempt.min(5));
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        }
        let store_cl = Arc::clone(store);
        let bytes_cl = Arc::clone(&shared_bytes);
        let obj_key = record.object_key.clone();
        let expected_len = record.bytes;
        let expected_sha = record.sha256.clone();
        let already_uploaded = *uploaded_awaiting_registration;

        let io_res = tokio::task::spawn_blocking(move || -> Result<()> {
            if already_uploaded {
                if verify_uploaded_object(
                    store_cl.as_ref(),
                    &obj_key,
                    expected_len,
                    &expected_sha,
                    "",
                )
                .is_ok()
                {
                    return Ok(());
                }
            }
            let put_meta = store_cl
                .put(&obj_key, &bytes_cl)
                .map_err(|err| anyhow!("PUT {obj_key} failed: {err}"))?;
            if let Err(err) = verify_uploaded_object(
                store_cl.as_ref(),
                &obj_key,
                expected_len,
                &expected_sha,
                &put_meta.etag,
            ) {
                if !already_uploaded {
                    let _ = store_cl.delete(&obj_key);
                }
                return Err(err);
            }
            Ok(())
        })
        .await
        .context("join multi-vm upload/HEAD verification task")?;

        if let Err(err) = io_res {
            last_err = Some(err);
            continue;
        }
        *uploaded_awaiting_registration = true;
        // P1-04: persist durable WAL frame provenance atomically in the SAME catalog transaction
        // as segment registration so a crash before local WAL receipt write/sync NEVER causes
        // duplicate segment registration on restart.
        let receipts = build_wal_frame_receipts(
            &cfg.node_id,
            &record.segment_id,
            wal_refs,
            bucket_key,
            record.created_at_ms,
        );
        match catalog
            .register_segment_with_wal_receipts(record.clone(), &receipts)
            .await
        {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                continue;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("upload/register failed for {}", record.segment_id)))
}

/// Scan all local WAL and retry-spill quarantine subdirectories under `local_dir` so unresolved
/// quarantine evidence keeps `/readyz` unhealthy across restarts until an operator inspects and
/// removes the quarantined files (P1-25).
fn scan_unresolved_quarantine_reasons_in_dir(local_dir: &Path) -> Vec<String> {
    let wal_dir = local_dir.join(WAL_DIR_NAME);
    let candidate_dirs = [
        ("WAL quarantine", wal_dir.join(WAL_QUARANTINE_DIR_NAME)),
        (
            "retry spill quarantine",
            wal_dir.join(RETRY_SPILL_DIR_NAME).join(WAL_QUARANTINE_DIR_NAME),
        ),
        (
            "top-level retry spill quarantine",
            local_dir.join(RETRY_SPILL_DIR_NAME).join(WAL_QUARANTINE_DIR_NAME),
        ),
    ];
    let mut reasons = Vec::new();
    for (label, qdir) in candidate_dirs {
        match fs::read_dir(&qdir) {
            Ok(rd) => {
                let mut count = 0usize;
                let mut sample_name: Option<String> = None;
                for ent_res in rd {
                    match ent_res {
                        Ok(ent) => {
                            let path = ent.path();
                            if path.is_file() || path.is_dir() {
                                count += 1;
                                if sample_name.is_none() {
                                    sample_name = ent.file_name().to_str().map(str::to_string);
                                }
                            }
                        }
                        Err(err) => {
                            reasons.push(format!(
                                "failed reading {label} directory {}: {err}",
                                qdir.display()
                            ));
                        }
                    }
                }
                if count > 0 {
                    reasons.push(format!(
                        "{count} unresolved file(s) remain in {label} {} (e.g. {:?}); operator inspection required",
                        qdir.display(),
                        sample_name.as_deref().unwrap_or("")
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                reasons.push(format!(
                    "could not inspect {label} directory {}: {err}",
                    qdir.display()
                ));
            }
        }
    }
    reasons
}

async fn upload_verify_and_register_detached(
    cfg: &MultiVmFlusherConfig,
    store: &Arc<dyn ObjectStore>,
    catalog: &Arc<dyn SegmentCatalog>,
    bytes: &[u8],
    record: &mut CatalogSegmentRecord,
    utc_day: i64,
    uploaded_awaiting_registration: &mut bool,
) -> Result<()> {
    let empty_bucket_key: BucketKey = (String::new(), 0, OcsfVersion::V1_9, 0);
    upload_verify_and_register_with_wal_receipts_detached(
        cfg,
        store,
        catalog,
        bytes,
        record,
        utc_day,
        uploaded_awaiting_registration,
        &[],
        &empty_bucket_key,
    )
    .await
}

impl MultiVmIngestFlusher {
    pub fn open(
        mut cfg: MultiVmFlusherConfig,
        store: Arc<dyn ObjectStore>,
        catalog: Arc<dyn SegmentCatalog>,
    ) -> Result<Self> {
        cfg.node_id = sanitize_key_component(&cfg.node_id, "node-0");
        fs::create_dir_all(&cfg.local_dir)
            .with_context(|| format!("create ingest local dir {}", cfg.local_dir.display()))?;
        let wal = if cfg.wal_enabled {
            let mut w = WalWriter::open(&cfg.local_dir)?;
            if let Some(max_bytes) = cfg.wal_max_file_bytes {
                w = w.with_max_file_bytes(max_bytes);
            }
            Some(Arc::new(w))
        } else {
            None
        };
        let committed_frames_lock = Arc::new(Mutex::new(()));
        if wal.is_some() {
            if let Ok(_guard) = committed_frames_lock.lock() {
                sweep_committed_frames_shards_locked(&cfg.local_dir.join(WAL_DIR_NAME), &[], false);
            }
        }
        let disk_pressure_status = Arc::new(DiskPressureStatus::new());
        if let Some(ref w) = wal {
            disk_pressure_status
                .update_wal_bytes(w.total_wal_bytes(), cfg.disk_pressure.max_wal_bytes);
        }
        let fs_stats = cfg
            .fs_stats_override
            .or_else(|| query_fs_stats(&cfg.local_dir));
        disk_pressure_status
            .update_fs_emergency_watermark(fs_stats, cfg.disk_pressure.emergency_pause_pct);

        let gdpr_rules = GdprRulesCache::new(&cfg.local_dir);
        let flush_concurrency = cfg
            .flush_concurrency
            .clamp(MIN_FLUSH_CONCURRENCY, MAX_FLUSH_CONCURRENCY);
        // P1-25: Scan quarantine subdirectories on EVERY boot so unresolved quarantined WAL or
        // `.retry` spill files keep `/readyz` unhealthy across restarts!
        let initial_quarantine_reasons = scan_unresolved_quarantine_reasons_in_dir(&cfg.local_dir);
        let initial_unhealthy = if initial_quarantine_reasons.is_empty() {
            None
        } else {
            Some(initial_quarantine_reasons.join("; "))
        };
        Ok(Self {
            cfg,
            store,
            cold_store: None,
            catalog,
            wal,
            disk_pressure_status,
            otel_store: Mutex::new(None),
            behavior_ledger: Mutex::new(None),
            state: Mutex::new(FlusherState::default()),
            in_flight_barrier: Arc::new(tokio::sync::RwLock::new(())),
            take_lock: tokio::sync::Mutex::new(()),
            retry_enqueue_lock: tokio::sync::Mutex::new(()),
            flush_sem: Arc::new(tokio::sync::Semaphore::new(flush_concurrency)),
            flush_notify: Arc::new(Notify::new()),
            committed_frames_lock,
            buffered_rows: Arc::new(AtomicUsize::new(0)),
            buffered_bytes_est: Arc::new(AtomicUsize::new(0)),
            in_flight_sealing_buckets: Arc::new(AtomicUsize::new(0)),
            buffer_backpressure_rejects: AtomicU64::new(0),
            total_wal_batches_fsynced: AtomicU64::new(0),
            total_segments_flushed: Arc::new(AtomicU64::new(0)),
            total_rows_flushed: Arc::new(AtomicU64::new(0)),
            total_bytes_uploaded: Arc::new(AtomicU64::new(0)),
            commit_generation: Arc::new(AtomicU64::new(0)),
            last_committed_receipt: Arc::new(Mutex::new(None)),
            gdpr_rules,
            recovery_unhealthy: Mutex::new(initial_unhealthy),
            test_seal_fault_mode: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            #[cfg(test)]
            fail_next_wal_ack: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            last_prescan_observed_legacy_ids: AtomicUsize::new(0),
        })
    }

    /// Attach a dedicated cold-tier [`ObjectStore`] so GDPR erasure rewrites, verifies, and
    /// deletes `CatalogTier::Cold` segments/predecessors on the actual cold store (`P0-04`).
    pub fn with_cold_store(mut self, cold_store: Arc<dyn ObjectStore>) -> Self {
        self.cold_store = Some(cold_store);
        self
    }

    fn store_for_tier(&self, tier: CatalogTier) -> &dyn ObjectStore {
        match tier {
            CatalogTier::Cold => self.cold_store.as_deref().unwrap_or(self.store.as_ref()),
            CatalogTier::Hot => self.store.as_ref(),
        }
    }

    #[cfg(test)]
    pub(crate) fn last_prescan_observed_legacy_ids(&self) -> usize {
        self.last_prescan_observed_legacy_ids.load(Ordering::Acquire)
    }

    /// Effective concurrent bucket flush limit (`NANO_OCSF_FLUSH_CONCURRENCY`).
    #[inline]
    pub fn flush_concurrency(&self) -> usize {
        self.cfg
            .flush_concurrency
            .clamp(MIN_FLUSH_CONCURRENCY, MAX_FLUSH_CONCURRENCY)
    }

    /// Returns `true` if any queued bucket has crossed `flush_rows` or the 60% proactive
    /// high-water mark (used by [`MultiVmIngestHandle::spawn_worker`] to chain pipelined flushes
    /// immediately when an in-flight flush slot frees up).
    fn has_ready_or_high_water_work(&self) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        let flush_rows = self.cfg.flush_rows.max(1);
        let mut queued_rows = 0usize;
        let mut queued_bytes = 0usize;
        for b in guard.buckets.values() {
            if b.records.len() >= flush_rows {
                return true;
            }
            queued_rows = queued_rows.saturating_add(b.records.len());
            queued_bytes = queued_bytes.saturating_add(b.est_heap_bytes);
        }
        let high_bytes = high_water_threshold(self.cfg.max_buffered_bytes);
        let high_rows = high_water_threshold(self.cfg.max_buffered_rows);
        let no_in_flight = self.in_flight_sealing_buckets.load(Ordering::Relaxed) == 0;
        (high_bytes > 0 && queued_bytes >= high_bytes)
            || (high_rows > 0 && queued_rows >= high_rows)
            || (no_in_flight && self.is_memory_backpressured() && queued_rows > 0)
    }

    /// Returns `true` if there is any pending retry payload or non-empty buffered bucket.
    fn has_pending_flush_work(&self) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        !guard.retry_queue.is_empty() || guard.buckets.values().any(|b| !b.records.is_empty())
    }

    /// True when live un-flushed in-memory buckets have reached `max_buffered_bytes` or
    /// `max_buffered_rows`, signalling ingest handlers to shed load with HTTP `429` before OOM.
    #[inline]
    pub fn is_memory_backpressured(&self) -> bool {
        let max_b = self.cfg.max_buffered_bytes;
        let max_r = self.cfg.max_buffered_rows;
        (max_b > 0 && self.buffered_bytes_est.load(Ordering::Relaxed) >= max_b)
            || (max_r > 0 && self.buffered_rows.load(Ordering::Relaxed) >= max_r)
    }

    /// Hard emergency memory ceiling (`+25%` above the public soft cap, min `+1` row / `+64 KiB`)
    /// reserved exclusively for small internal control-plane batches (`audit` 6003 / `signals` 2004)
    /// so external HEC overload bursts do not drop internal audit events or detection findings while
    /// still keeping container RSS strictly bounded against OOM (`NANO-SERVER-W`).
    #[inline]
    pub fn is_hard_memory_cap_exceeded(&self) -> bool {
        let max_b = self.cfg.max_buffered_bytes;
        let max_r = self.cfg.max_buffered_rows;
        let hard_b = if max_b > 0 {
            max_b.saturating_add((max_b / 4).max(64 * 1024))
        } else {
            0
        };
        let hard_r = if max_r > 0 {
            max_r.saturating_add((max_r / 4).max(1))
        } else {
            0
        };
        (hard_b > 0 && self.buffered_bytes_est.load(Ordering::Relaxed) >= hard_b)
            || (hard_r > 0 && self.buffered_rows.load(Ordering::Relaxed) >= hard_r)
    }

    /// True iff `batch` is a small internal control-plane write (`audit` 6003 or `signals` /
    /// `detection_finding` 2004). Untrusted external HEC shippers are prevented from stamping
    /// these reserved source types by `sanitize_untrusted_source_hint` in `ingest/server.rs`.
    #[inline]
    fn is_control_plane_batch(batch: &[OcsfRecord]) -> bool {
        const MAX_CP_ROWS: usize = 512;
        const MAX_CP_BYTES: usize = 2 * 1024 * 1024;
        if batch.is_empty() || batch.len() > MAX_CP_ROWS {
            return false;
        }
        let mut total_bytes: usize = 0;
        for rec in batch {
            total_bytes = total_bytes.saturating_add(rec.wire_bytes);
            if total_bytes > MAX_CP_BYTES {
                return false;
            }
            if !matches!(rec.class_uid, 2004 | 6003) {
                return false;
            }
            if !matches!(
                rec.source_type.as_str(),
                "audit" | "signals" | "detection_finding" | "detection_findings"
            ) {
                return false;
            }
        }
        true
    }

    #[inline]
    pub fn buffered_bytes_est(&self) -> usize {
        self.buffered_bytes_est.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn notify_flush(&self) {
        self.flush_notify.notify_one();
    }

    /// Durably record `(wal_ref, bucket_key)` entries immediately after a segment registers in
    /// `SegmentCatalog` into per-WAL-file shard `committed_frames_<file_seq>.jsonl` so
    /// partial-flush crash/OOM recovery skips already-committed buckets with zero duplicate events
    /// while sealed WAL shards are unlinked as soon as their WAL file rotates & prunes (`D30-1`).
    fn record_committed_wal_frames(&self, wal_refs: &[WalBatchRef], bucket_key: &BucketKey) {
        record_committed_wal_frames_detached(
            &self.cfg.local_dir,
            &self.wal,
            &self.committed_frames_lock,
            wal_refs,
            bucket_key,
        );
    }

    fn load_committed_wal_frames(&self) -> HashSet<CommittedFrameKey> {
        let wal_dir = self.cfg.local_dir.join(WAL_DIR_NAME);
        let mut out = HashSet::new();
        let Ok(_guard) = self.committed_frames_lock.lock() else {
            return out;
        };
        let Ok(entries) = fs::read_dir(&wal_dir) else {
            return out;
        };
        let mut existing_wal_seqs: HashSet<u64> = HashSet::new();
        let mut shard_files: Vec<(u64, PathBuf)> = Vec::new();
        let mut legacy_path: Option<PathBuf> = None;
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name_str) = fname.to_str() else {
                continue;
            };
            if let Some(seq) = parse_wal_zst_seq(name_str) {
                existing_wal_seqs.insert(seq);
            } else if let Some(seq) = parse_committed_frames_shard_seq(name_str) {
                shard_files.push((seq, entry.path()));
            } else if name_str == WAL_COMMITTED_FRAMES_FILE {
                legacy_path = Some(entry.path());
            }
        }

        let mut read_jsonl = |path: &Path| {
            let Ok(file) = fs::File::open(path) else {
                return;
            };
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(e) = serde_json::from_str::<CommittedWalFrameEntry>(trimmed) {
                    out.insert((
                        e.file_seq,
                        e.frame_offset,
                        e.frame_checksum,
                        e.tenant_id,
                        e.class_uid,
                        e.ocsf_version,
                        e.utc_day,
                    ));
                }
            }
        };

        // Backward-compatible load of legacy monolithic `committed_frames.jsonl` on boot.
        if let Some(legacy) = legacy_path {
            read_jsonl(&legacy);
        }
        for (seq, path) in shard_files {
            if existing_wal_seqs.contains(&seq) {
                read_jsonl(&path);
            } else {
                // Sweep orphaned shard whose WAL file no longer exists on disk.
                let _ = fs::remove_file(path);
            }
        }
        out
    }

    fn clear_committed_wal_frames(&self, replayed_seqs: &[u64]) {
        if let Ok(_guard) = self.committed_frames_lock.lock() {
            let wal_dir = self.cfg.local_dir.join(WAL_DIR_NAME);
            sweep_committed_frames_shards_locked(&wal_dir, replayed_seqs, true);
        }
    }

    pub fn node_id(&self) -> &str {
        &self.cfg.node_id
    }

    /// Live shared NVMe Disk-Pressure & WAL-Cap status tracker for HTTP `503` backpressure.
    pub fn disk_pressure_status(&self) -> &Arc<DiskPressureStatus> {
        &self.disk_pressure_status
    }

    /// Attach an [`OtelStore`] so [`Self::render_prometheus_metrics`], `/readyz`, and physical
    /// GDPR erasure cover native OTel traces and metrics (P0-09B / P0-11 / P1-18).
    pub fn attach_otel_store(&self, store: Arc<OtelStore>) {
        if let Ok(mut g) = self.otel_store.lock() {
            *g = Some(store);
        }
    }

    /// Attach this node's live [`crate::storage::behavior_ledger::BehaviorLedgerHandle`] so
    /// GDPR Art. 17 erasure immediately scrubs live RAM and any locally synced `.bhl` SSTable
    /// in addition to scrubbing shared ObjectStore artifacts.
    pub fn attach_behavior_ledger(
        &self,
        handle: Arc<crate::storage::behavior_ledger::BehaviorLedgerHandle>,
    ) {
        if let Ok(mut g) = self.behavior_ledger.lock() {
            *g = Some(handle);
        }
    }

    /// Return the currently attached [`crate::storage::behavior_ledger::BehaviorLedgerHandle`], if any.
    pub fn behavior_ledger(
        &self,
    ) -> Option<Arc<crate::storage::behavior_ledger::BehaviorLedgerHandle>> {
        self.behavior_ledger.lock().ok().and_then(|g| g.clone())
    }

    /// Snapshot the active compiled dynamic baseline definitions from the attached behavior ledger.
    pub fn baseline_definitions_snapshot(
        &self,
    ) -> Option<Arc<crate::storage::behavior_definitions::CompiledBaselineDefinitions>> {
        self.behavior_ledger()
            .map(|h| h.baseline_definitions_snapshot())
    }

    /// Return a readiness error if the attached [`OtelStore`] has quarantined corrupt WAL files
    /// or entered an unhealthy WAL rotation/handover state (P0-11 / P1-18).
    pub fn otel_health_error(&self) -> Option<String> {
        let otel = self.otel_store.lock().ok().and_then(|g| g.clone())?;
        if let Some(err) = otel.wal_health_error() {
            return Some(format!("OTel WAL unhealthy: {err}"));
        }
        if !otel.is_recovery_healthy() {
            let quarantined = otel.quarantined_wal_files().len();
            return Some(format!(
                "OTel WAL recovery quarantined {quarantined} corrupt WAL file(s); operator inspection required"
            ));
        }
        None
    }

    /// Re-evaluate WAL byte cap and local filesystem emergency watermark, returning whether
    /// ingest backpressure is currently active.
    pub fn refresh_disk_pressure(&self) -> bool {
        let fs_stats = self
            .cfg
            .fs_stats_override
            .or_else(|| query_fs_stats(&self.cfg.local_dir));
        self.refresh_disk_pressure_with_fs_stats(fs_stats)
    }

    /// Deterministic variant of [`Self::refresh_disk_pressure`] accepting explicit `FsDiskStats`.
    pub fn refresh_disk_pressure_with_fs_stats(&self, fs_stats: Option<FsDiskStats>) -> bool {
        if let Some(ref w) = self.wal {
            let wal_bytes = w.total_wal_bytes();
            self.disk_pressure_status
                .update_wal_bytes(wal_bytes, self.cfg.disk_pressure.max_wal_bytes);
        }
        self.disk_pressure_status
            .update_fs_emergency_watermark(fs_stats, self.cfg.disk_pressure.emergency_pause_pct)
    }

    pub fn wal_bytes(&self) -> u64 {
        self.wal.as_ref().map(|w| w.total_wal_bytes()).unwrap_or(0)
    }

    pub fn wal_fsyncs(&self) -> u64 {
        self.wal.as_ref().map(|w| w.fsync_count()).unwrap_or(0)
    }

    pub fn wal_batches_fsynced(&self) -> u64 {
        self.total_wal_batches_fsynced.load(Ordering::Relaxed)
    }

    /// Render Multi-VM ingest segments/rows/bytes/retry_queue/WAL/disk_pressure/OTel metrics in
    /// Prometheus text exposition format (`text/plain; version=0.0.4`).
    pub fn render_prometheus_metrics(&self) -> String {
        let otel_opt = self.otel_store.lock().ok().and_then(|g| g.clone());
        self.render_prometheus_metrics_with_otel(otel_opt.as_deref())
    }

    /// Render Prometheus metrics with an explicit optional [`OtelStore`] reference.
    pub fn render_prometheus_metrics_with_otel(&self, otel: Option<&OtelStore>) -> String {
        use std::fmt::Write as FmtWrite;

        let segs = self.total_segments_flushed();
        let rows = self.total_rows_flushed();
        let bytes = self.total_bytes_uploaded();
        let buffered_rows = self.buffered_row_count();
        let retry_segs = self.pending_retry_count();
        let retry_bytes = self.pending_retry_bytes();
        let retry_spilled = self.spilled_retry_count();
        let wal_batches = self.wal_batches_fsynced();
        let wal_fsyncs = self.wal_fsyncs();
        let wal_bytes = self.wal_bytes();
        let dp = self.disk_pressure_status.snapshot();
        let disk_used_pct = if dp.fs_total_bytes > 0 {
            dp.fs_used_pct
        } else {
            query_fs_stats(&self.cfg.local_dir)
                .map(|fs| fs.used_pct())
                .unwrap_or(0)
        };
        let backpressured: u8 = if dp.ingest_backpressured { 1 } else { 0 };

        let mut out = String::with_capacity(2048);
        let _ = writeln!(out, "# HELP nanostore_multivm_ingest_segments_flushed_total Total immutable segments uploaded and registered by this Multi-VM ingest node.");
        let _ = writeln!(out, "# TYPE nanostore_multivm_ingest_segments_flushed_total counter");
        let _ = writeln!(out, "nanostore_multivm_ingest_segments_flushed_total {segs}");

        let _ = writeln!(out, "# HELP nanostore_multivm_ingest_rows_flushed_total Total rows uploaded and registered by this Multi-VM ingest node.");
        let _ = writeln!(out, "# TYPE nanostore_multivm_ingest_rows_flushed_total counter");
        let _ = writeln!(out, "nanostore_multivm_ingest_rows_flushed_total {rows}");

        let _ = writeln!(out, "# HELP nanostore_multivm_ingest_bytes_uploaded_total Total segment bytes uploaded to ObjectStore by this Multi-VM ingest node.");
        let _ = writeln!(out, "# TYPE nanostore_multivm_ingest_bytes_uploaded_total counter");
        let _ = writeln!(out, "nanostore_multivm_ingest_bytes_uploaded_total {bytes}");

        let _ = writeln!(out, "# HELP nanostore_multivm_ingest_buffered_rows In-memory rows staged awaiting next segment flush.");
        let _ = writeln!(out, "# TYPE nanostore_multivm_ingest_buffered_rows gauge");
        let _ = writeln!(out, "nanostore_multivm_ingest_buffered_rows {buffered_rows}");

        let _ = writeln!(out, "# HELP nanostore_multivm_ingest_retry_queue_segments Pending sealed segments awaiting upload retry.");
        let _ = writeln!(out, "# TYPE nanostore_multivm_ingest_retry_queue_segments gauge");
        let _ = writeln!(out, "nanostore_multivm_ingest_retry_queue_segments {retry_segs}");

        let _ = writeln!(out, "# HELP nanostore_multivm_ingest_retry_queue_bytes In-memory bytes held in the Multi-VM upload retry queue.");
        let _ = writeln!(out, "# TYPE nanostore_multivm_ingest_retry_queue_bytes gauge");
        let _ = writeln!(out, "nanostore_multivm_ingest_retry_queue_bytes {retry_bytes}");

        let _ = writeln!(out, "# HELP nanostore_multivm_ingest_retry_queue_spilled_segments Pending retry segments spilled to local NVMe disk.");
        let _ = writeln!(out, "# TYPE nanostore_multivm_ingest_retry_queue_spilled_segments gauge");
        let _ = writeln!(out, "nanostore_multivm_ingest_retry_queue_spilled_segments {retry_spilled}");

        let _ = writeln!(out, "# HELP nanostore_wal_batches_fsynced_total Total WAL ingest batches durably fsynced.");
        let _ = writeln!(out, "# TYPE nanostore_wal_batches_fsynced_total counter");
        let _ = writeln!(out, "nanostore_wal_batches_fsynced_total {wal_batches}");

        let _ = writeln!(out, "# HELP nanostore_wal_fsyncs_total Total physical WAL sync_data calls after group-commit coalescing.");
        let _ = writeln!(out, "# TYPE nanostore_wal_fsyncs_total counter");
        let _ = writeln!(out, "nanostore_wal_fsyncs_total {wal_fsyncs}");

        let _ = writeln!(out, "# HELP nanostore_wal_bytes Current on-disk WAL bytes.");
        let _ = writeln!(out, "# TYPE nanostore_wal_bytes gauge");
        let _ = writeln!(out, "nanostore_wal_bytes {wal_bytes}");

        let _ = writeln!(out, "# HELP nanostore_disk_used_pct Local NVMe filesystem used percentage (0-100).");
        let _ = writeln!(out, "# TYPE nanostore_disk_used_pct gauge");
        let _ = writeln!(out, "nanostore_disk_used_pct {disk_used_pct}");

        let _ = writeln!(out, "# HELP nanostore_ingest_buffered_rows Current live un-flushed rows buffered in memory.");
        let _ = writeln!(out, "# TYPE nanostore_ingest_buffered_rows gauge");
        let _ = writeln!(out, "nanostore_ingest_buffered_rows {}", self.buffered_rows.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP nanostore_ingest_buffered_bytes_est Estimated heap bytes of live un-flushed rows buffered in memory.");
        let _ = writeln!(out, "# TYPE nanostore_ingest_buffered_bytes_est gauge");
        let _ = writeln!(out, "nanostore_ingest_buffered_bytes_est {}", self.buffered_bytes_est.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP nanostore_ingest_buffer_backpressure_rejects_total Total HTTP ingest batches shed with 429 due to memory buffer cap.");
        let _ = writeln!(out, "# TYPE nanostore_ingest_buffer_backpressure_rejects_total counter");
        let _ = writeln!(out, "nanostore_ingest_buffer_backpressure_rejects_total {}", self.buffer_backpressure_rejects.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP nanostore_ingest_backpressured Whether WAL cap or emergency disk watermark backpressure is active (1=yes, 0=no).");
        let _ = writeln!(out, "# TYPE nanostore_ingest_backpressured gauge");
        let _ = writeln!(out, "nanostore_ingest_backpressured {backpressured}");

        if let Some(os) = otel {
            let st = os.stats();
            let (bs, bm) = os.buffered_counts();
            let _ = writeln!(out, "# HELP nanostore_otel_segments_total Active on-disk OtelStore segments by signal.");
            let _ = writeln!(out, "# TYPE nanostore_otel_segments_total gauge");
            let _ = writeln!(out, "nanostore_otel_segments_total{{signal=\"spans\"}} {}", st.span_segments);
            let _ = writeln!(out, "nanostore_otel_segments_total{{signal=\"metrics\"}} {}", st.metric_segments);
            let _ = writeln!(out, "# HELP nanostore_otel_buffered_records In-memory buffered OtelStore records awaiting flush by signal.");
            let _ = writeln!(out, "# TYPE nanostore_otel_buffered_records gauge");
            let _ = writeln!(out, "nanostore_otel_buffered_records{{signal=\"spans\"}} {bs}");
            let _ = writeln!(out, "nanostore_otel_buffered_records{{signal=\"metrics\"}} {bm}");
            let _ = writeln!(out, "# HELP nanostore_otel_records_total Total spans and metric points in OtelStore.");
            let _ = writeln!(out, "# TYPE nanostore_otel_records_total gauge");
            let _ = writeln!(out, "nanostore_otel_records_total{{signal=\"spans\"}} {}", st.total_spans);
            let _ = writeln!(out, "nanostore_otel_records_total{{signal=\"metrics\"}} {}", st.total_metric_points);
        }

        out
    }

    pub fn pending_retry_count(&self) -> usize {
        self.state
            .lock()
            .map(|g| g.retry_queue.len())
            .unwrap_or(0)
    }

    /// Number of buckets that failed sealing and have not yet successfully sealed/uploaded (P1-13).
    pub fn failed_seal_count(&self) -> usize {
        self.state
            .lock()
            .map(|g| {
                g.failed_seal_buckets
                    .len()
                    .saturating_add(g.unrecoverable_seal_failures)
            })
            .unwrap_or(0)
    }

    /// Returns a human-readable error reason when boot WAL / `.retry` recovery encountered
    /// unverified corruption or quarantined a damaged spill (P0-03 / P1-25), including unresolved
    /// files lingering in `wal/quarantine/` or `retry_spill/quarantine/` across restarts.
    pub fn recovery_unhealthy_reason(&self) -> Option<String> {
        if let Some(reason) = self
            .recovery_unhealthy
            .lock()
            .ok()
            .and_then(|g| g.clone())
        {
            return Some(reason);
        }
        let persisted = scan_unresolved_quarantine_reasons_in_dir(&self.cfg.local_dir);
        if !persisted.is_empty() {
            return Some(persisted.join("; "));
        }
        None
    }

    /// Test-only hook for deterministic P1-13 regression tests: injects a one-shot failure
    /// (`panic_worker == false` -> returns `Err` inside seal; `panic_worker == true` -> panics
    /// inside the blocking seal worker) so both native `.seg` and Parquet error/join paths can be
    /// verified in process without restart.
    #[doc(hidden)]
    pub fn inject_next_seal_failure_for_test(&self, panic_worker: bool) {
        let mode = if panic_worker { 2u8 } else { 1u8 };
        self.test_seal_fault_mode.store(mode, Ordering::Release);
    }

    /// Current RAM bytes held by in-memory pending retry payloads (strictly capped by
    /// `MultiVmFlusherConfig::max_retry_queue_bytes`; overflow payloads spill to disk).
    pub fn pending_retry_bytes(&self) -> usize {
        self.state
            .lock()
            .map(|g| g.retry_queue_in_memory_bytes)
            .unwrap_or(0)
    }

    /// Number of pending retry payloads currently spilled to local WAL disk.
    pub fn spilled_retry_count(&self) -> usize {
        self.state
            .lock()
            .map(|g| g.retry_queue_spilled_count)
            .unwrap_or(0)
    }

    /// Spill every remaining in-memory retry payload to `<local_dir>/wal/retry_spill/*.retry`
    /// so a timed-out `SIGTERM` shutdown never drops sealed segments held in RAM.
    pub fn spill_in_memory_retries_to_disk(&self) -> usize {
        let mut spilled = 0usize;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut new_in_mem_bytes = 0usize;
        let mut new_spilled_count = 0usize;
        for pending in &mut guard.retry_queue {
            let maybe_bytes = match &pending.payload {
                PendingPayload::InMemory(b) => Some(b.clone()),
                PendingPayload::SpilledToDisk { .. } => None,
            };
            if let Some(bytes) = maybe_bytes {
                let len = bytes.len();
                match self.spill_payload_to_disk(
                    &pending.record,
                    pending.utc_day,
                    &pending.wal_seqs,
                    &pending.wal_refs,
                    pending.uploaded_awaiting_registration,
                    &bytes,
                ) {
                    Ok(path) => {
                        pending.payload = PendingPayload::SpilledToDisk { path, len };
                        spilled += 1;
                        new_spilled_count += 1;
                    }
                    Err(err) => {
                        tracing::error!(
                            segment_id = %pending.record.segment_id,
                            error = %err,
                            "Failed to spill in-memory retry segment to disk during shutdown"
                        );
                        new_in_mem_bytes = new_in_mem_bytes.saturating_add(len);
                    }
                }
            } else {
                new_spilled_count += 1;
            }
        }
        guard.retry_queue_in_memory_bytes = new_in_mem_bytes;
        guard.retry_queue_spilled_count = new_spilled_count;
        spilled
    }

    fn retry_spill_dir(&self) -> PathBuf {
        self.cfg
            .local_dir
            .join(WAL_DIR_NAME)
            .join(RETRY_SPILL_DIR_NAME)
    }

    fn spill_payload_to_disk(
        &self,
        record: &CatalogSegmentRecord,
        utc_day: i64,
        wal_seqs: &[u64],
        wal_refs: &[WalBatchRef],
        uploaded_awaiting_registration: bool,
        bytes: &[u8],
    ) -> Result<PathBuf> {
        let dir = self.retry_spill_dir();
        fs::create_dir_all(&dir)
            .with_context(|| format!("create retry spill dir {}", dir.display()))?;
        let safe_id = sanitize_key_component(&record.segment_id, "seg");
        let ulid = generate_ulid(now_unix_ms());
        let final_path = dir.join(format!("{safe_id}_{ulid}.retry"));
        let tmp_path = dir.join(format!(".{safe_id}_{ulid}.retry.tmp"));
        fs::write(&tmp_path, bytes)
            .with_context(|| format!("write retry spill temp file {}", tmp_path.display()))?;
        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err)
                .with_context(|| format!("rename retry spill file to {}", final_path.display()));
        }
        // Write atomic metadata sidecar so boot recovery can deterministically replay this
        // segment even when `wal_enabled == false`!
        self.write_retry_spill_meta(
            &final_path,
            record,
            utc_day,
            wal_seqs,
            wal_refs,
            uploaded_awaiting_registration,
        );
        Ok(final_path)
    }

    /// Atomically write or update the `.retry.meta.json` sidecar for an existing `.retry` spill
    /// file so A2.10 (`uploaded_awaiting_registration` and reminted `segment_id`/`object_key`)
    /// survives crashes across retries (Carbon-36 P0-3).
    fn write_retry_spill_meta(
        &self,
        retry_path: &Path,
        record: &CatalogSegmentRecord,
        utc_day: i64,
        wal_seqs: &[u64],
        wal_refs: &[WalBatchRef],
        uploaded_awaiting_registration: bool,
    ) {
        let meta = RetrySpillMeta {
            record: record.clone(),
            utc_day,
            wal_seqs: wal_seqs.to_vec(),
            wal_refs: wal_refs
                .iter()
                .map(|r| (r.file_seq, r.frame_offset, r.frame_checksum))
                .collect(),
            had_wal: self.wal.is_some() && !wal_seqs.is_empty(),
            uploaded_awaiting_registration,
        };
        if let Ok(meta_bytes) = serde_json::to_vec(&meta) {
            let meta_final = retry_meta_path(retry_path);
            let parent = retry_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.retry_spill_dir());
            let ulid = generate_ulid(now_unix_ms());
            let meta_tmp = parent.join(format!(".meta_{ulid}.retry.meta.tmp"));
            if fs::write(&meta_tmp, &meta_bytes).is_ok() {
                if fs::rename(&meta_tmp, &meta_final).is_err() {
                    let _ = fs::remove_file(&meta_tmp);
                }
            }
        }
    }

    fn cleanup_retry_spill_dir(&self) {
        let dir = self.retry_spill_dir();
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }

    pub fn buffered_row_count(&self) -> usize {
        self.state
            .lock()
            .map(|g| g.buckets.values().map(|b| b.records.len()).sum())
            .unwrap_or(0)
    }

    pub fn total_segments_flushed(&self) -> u64 {
        self.total_segments_flushed.load(Ordering::Relaxed)
    }

    pub fn total_rows_flushed(&self) -> u64 {
        self.total_rows_flushed.load(Ordering::Relaxed)
    }

    pub fn total_bytes_uploaded(&self) -> u64 {
        self.total_bytes_uploaded.load(Ordering::Relaxed)
    }

    /// Monotonic segment commit generation incremented on every segment durably committed to
    /// object storage + catalog (including commits performed by concurrent background flushes).
    #[inline]
    pub fn commit_generation(&self) -> u64 {
        self.commit_generation.load(Ordering::Acquire)
    }

    /// Snapshot of `(commit_generation, last_committed_receipt)` for durable commit verification.
    pub fn last_committed_receipt(&self) -> (u64, Option<FlushedSegmentReceipt>) {
        let guard = self
            .last_committed_receipt
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some((generation, receipt)) => (*generation, Some(receipt.clone())),
            None => (self.commit_generation.load(Ordering::Acquire), None),
        }
    }

    /// Total pending rows currently buffered in memory across queued buckets and retry queue.
    pub fn pending_rows(&self) -> usize {
        self.state
            .lock()
            .map(|g| {
                let bucket_rows: usize = g.buckets.values().map(|b| b.records.len()).sum();
                let retry_rows: usize = g
                    .retry_queue
                    .iter()
                    .map(|p| usize::try_from(p.record.row_count).unwrap_or(usize::MAX))
                    .fold(0usize, usize::saturating_add);
                bucket_rows.saturating_add(retry_rows)
            })
            .unwrap_or(0)
    }

    fn populate_commit_snapshot(&self, report: &mut MultiVmFlushReport) {
        let (commit_gen, last_receipt) = self.last_committed_receipt();
        report.commit_generation = commit_gen;
        report.last_committed_receipt = last_receipt;
        if let Ok(guard) = self.state.lock() {
            let bucket_rows: usize = guard.buckets.values().map(|b| b.records.len()).sum();
            let retry_rows: usize = guard
                .retry_queue
                .iter()
                .map(|p| usize::try_from(p.record.row_count).unwrap_or(usize::MAX))
                .fold(0usize, usize::saturating_add);
            report.pending_rows_remaining = bucket_rows.saturating_add(retry_rows);
            report.pending_retries_remaining = guard
                .retry_queue
                .len()
                .saturating_add(guard.failed_seal_buckets.len())
                .saturating_add(guard.unrecoverable_seal_failures);
        }
    }

    /// Persist a batch to local NVMe WAL (`fsync`) and stage it into event-time UTC-day buckets.
    pub fn ingest_batch(&self, records: Vec<OcsfRecord>) -> Result<IngestBatchOutcome> {
        if records.is_empty() {
            return Ok(IngestBatchOutcome::default());
        }
        let accepted = records.len();

        // 1. Local NVMe WAL durability FIRST so a RustFS/S3 blip or crash drops ZERO events!
        let wal_ref = if let Some(ref wal) = self.wal {
            let wref = wal.append_batch_with_token(&records)?;
            self.total_wal_batches_fsynced
                .fetch_add(1, Ordering::Relaxed);
            self.disk_pressure_status
                .update_wal_bytes(wal.total_wal_bytes(), self.cfg.disk_pressure.max_wal_bytes);
            Some(wref)
        } else {
            None
        };
        let wal_seq = wal_ref.map(|r| r.file_seq);

        // 2. Partition strictly by `(tenant_id, class_uid, ocsf_version, utc_day)` without
        //    locking while grouping so tenants NEVER co-mingle in one segment!
        let mut grouped: BTreeMap<BucketKey, (Vec<OcsfRecord>, usize)> = BTreeMap::new();
        let mut batch_heap_bytes: usize = 0;
        for rec in records {
            let est = estimate_record_heap_bytes(&rec);
            batch_heap_bytes = batch_heap_bytes.saturating_add(est);
            let key = (
                resolve_record_tenant_id(&rec, &self.cfg.tenant_id),
                rec.class_uid,
                rec.ocsf_version,
                event_utc_day_bucket(rec.event_time_ms),
            );
            let entry = grouped.entry(key).or_insert_with(|| (Vec::new(), 0));
            entry.1 = entry.1.saturating_add(est);
            entry.0.push(rec);
        }

        // If a single WAL batch fans out across K buckets, add (K - 1) extra pending refs so the
        // sealed WAL file is NEVER unlinked until ALL K buckets have committed to RustFS + Catalog!
        if let (Some(seq), Some(ref wal)) = (wal_seq, &self.wal) {
            if grouped.len() > 1 {
                wal.add_pending_refs(seq, grouped.len() - 1);
            }
        }

        let now_inst = Instant::now();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow!("MultiVmIngestFlusher state mutex poisoned"))?;
        let mut ready = 0usize;
        for (bkey, (recs, est_bytes)) in grouped {
            let bucket = guard.buckets.entry(bkey).or_insert_with(|| BufferedBucket {
                records: Vec::new(),
                wal_seqs: Vec::new(),
                wal_refs: Vec::new(),
                est_heap_bytes: 0,
                first_buffered_at: now_inst,
            });
            bucket.records.extend(recs);
            bucket.est_heap_bytes = bucket.est_heap_bytes.saturating_add(est_bytes);
            if let Some(wref) = wal_ref {
                bucket.wal_seqs.push(wref.file_seq);
                bucket.wal_refs.push(wref);
            }
            if bucket.records.len() >= self.cfg.flush_rows.max(1) {
                ready += 1;
            }
        }
        let queued_bytes: usize = guard.buckets.values().map(|b| b.est_heap_bytes).sum();
        let queued_rows: usize = guard.buckets.values().map(|b| b.records.len()).sum();
        drop(guard);

        let _ = self
            .buffered_rows
            .fetch_add(accepted, Ordering::Relaxed);
        let _ = self
            .buffered_bytes_est
            .fetch_add(batch_heap_bytes, Ordering::Relaxed);

        // Wake the background flusher IMMEDIATELY whenever any bucket hits `flush_rows` or
        // *queued* buffered memory/rows crosses the 60% proactive high-water mark (gating on
        // queued buckets avoids spurious wakes/micro-segment storms while a large bucket is
        // already in-flight sealing!).
        let high_bytes = high_water_threshold(self.cfg.max_buffered_bytes);
        let high_rows = high_water_threshold(self.cfg.max_buffered_rows);
        let no_in_flight = self.in_flight_sealing_buckets.load(Ordering::Relaxed) == 0;
        if ready > 0
            || (high_bytes > 0 && queued_bytes >= high_bytes)
            || (high_rows > 0 && queued_rows >= high_rows)
            || (no_in_flight && self.is_memory_backpressured() && queued_rows > 0)
        {
            self.flush_notify.notify_one();
        }

        Ok(IngestBatchOutcome {
            records_accepted: accepted,
            wal_seq,
            buckets_ready_for_flush: ready,
        })
    }

    /// Upload and catalog-register any previously queued retries AND any buffered buckets that
    /// meet `flush_rows`, `flush_secs`, the proactive 60% high-water mark, or `force_all == true`.
    ///
    /// Non-forced flushes (`force_all == false`) hold only a short-lived `take_lock` while taking
    /// ready buckets and rotating the WAL, then run sealing, object-store PUT+HEAD, and catalog
    /// registration concurrently up to `NANO_OCSF_FLUSH_CONCURRENCY` via `self.flush_sem`.
    /// Forced flushes (`force_all == true`, used by shutdown, GDPR barriers, and reparse) acquire
    /// the exclusive `in_flight_barrier` write lock so every in-flight flush finishes first.
    pub async fn flush_ready(&self, force_all: bool) -> Result<MultiVmFlushReport> {
        self.flush_ready_with_gdpr_retry_scrub(force_all, &[]).await
    }

    /// Same as [`Self::flush_ready`], but when `scrub_retry_rules` is non-empty, acquires the
    /// exclusive `in_flight_barrier` write lock and scrubs every already-sealed `.seg`/`.parquet`
    /// item in `retry_queue` BEFORE uploading retries or sealing memtable buckets (clearing
    /// `uploaded_awaiting_registration` on rewrites and failing closed with lossless restore on
    /// error), preventing any background flush or lease-lapse reconnect from registering
    /// unscrubbed sealed segments.
    pub async fn flush_ready_with_gdpr_retry_scrub(
        &self,
        force_all: bool,
        scrub_retry_rules: &[GdprErasureRule],
    ) -> Result<MultiVmFlushReport> {
        let (_read_barrier, _write_barrier) = if force_all || !scrub_retry_rules.is_empty() {
            (None, Some(self.in_flight_barrier.write().await))
        } else {
            (Some(self.in_flight_barrier.read().await), None)
        };
        if !scrub_retry_rules.is_empty() {
            let _take_guard = self.take_lock.lock().await;
            self.scrub_retry_queue_for_gdpr(scrub_retry_rules)?;
        }
        let mut report = MultiVmFlushReport::default();

        /// RAII guard attached IMMEDIATELY upon removing a bucket from `state.buckets` so
        /// `(rows, est_bytes)` accounting and `in_flight_sealing_buckets` can NEVER leak even if
        /// `flush_ready` errors during retries, waits on `flush_sem`, or is cancelled mid-flight.
        /// Call `disarm()` ONLY after re-inserting an un-processed bucket back into `state.buckets`.
        struct BucketAccountingGuard {
            buffered_rows: Arc<AtomicUsize>,
            buffered_bytes_est: Arc<AtomicUsize>,
            in_flight_sealing_buckets: Arc<AtomicUsize>,
            rows: usize,
            est_bytes: usize,
            armed: bool,
        }
        impl BucketAccountingGuard {
            fn new(
                buffered_rows: Arc<AtomicUsize>,
                buffered_bytes_est: Arc<AtomicUsize>,
                in_flight_sealing_buckets: Arc<AtomicUsize>,
                rows: usize,
                est_bytes: usize,
            ) -> Self {
                in_flight_sealing_buckets.fetch_add(1, Ordering::Relaxed);
                Self {
                    buffered_rows,
                    buffered_bytes_est,
                    in_flight_sealing_buckets,
                    rows,
                    est_bytes,
                    armed: true,
                }
            }

            fn disarm(mut self) {
                if self.armed {
                    self.armed = false;
                    let _ = self.in_flight_sealing_buckets.try_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |cur| Some(cur.saturating_sub(1)),
                    );
                }
            }
        }
        impl Drop for BucketAccountingGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                self.armed = false;
                let _ = self.in_flight_sealing_buckets.try_update(
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                    |cur| Some(cur.saturating_sub(1)),
                );
                if self.rows > 0 {
                    let _ = self.buffered_rows.try_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |cur| Some(cur.saturating_sub(self.rows)),
                    );
                }
                if self.est_bytes > 0 {
                    let _ = self.buffered_bytes_est.try_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |cur| Some(cur.saturating_sub(self.est_bytes)),
                    );
                }
            }
        }

        // Short critical section: atomically drain retry queue, select & remove ready buckets
        // (attaching `BucketAccountingGuard` immediately on removal!), and rotate the active WAL
        // file BEFORE releasing `take_lock` so overlapping flushes never double-take a bucket or
        // race on WAL rotation while sealing/uploading runs in parallel!
        let (pending_retries, ready_buckets) = {
            let _take_guard = self.take_lock.lock().await;
            let flush_age = Duration::from_secs(self.cfg.flush_secs.max(1));
            let high_bytes = high_water_threshold(self.cfg.max_buffered_bytes);
            let high_rows = high_water_threshold(self.cfg.max_buffered_rows);
            let low_bytes = low_water_target(self.cfg.max_buffered_bytes);
            let low_rows = low_water_target(self.cfg.max_buffered_rows);
            let other_in_flight = self.in_flight_sealing_buckets.load(Ordering::Relaxed);
            let backpressured = self.is_memory_backpressured();

            let (retries, taken) = {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| anyhow!("MultiVmIngestFlusher state mutex poisoned"))?;
                let retries = if guard.retry_queue.is_empty() {
                    Vec::new()
                } else {
                    guard.retry_queue_in_memory_bytes = 0;
                    guard.retry_queue_spilled_count = 0;
                    std::mem::take(&mut guard.retry_queue)
                };

                let now_inst = Instant::now();
                let flush_rows = self.cfg.flush_rows.max(1);
                let mut taken: Vec<(BucketKey, BufferedBucket, BucketAccountingGuard)> = Vec::new();
                let wrap_taken = |k: BucketKey, b: BufferedBucket| {
                    let acct = BucketAccountingGuard::new(
                        Arc::clone(&self.buffered_rows),
                        Arc::clone(&self.buffered_bytes_est),
                        Arc::clone(&self.in_flight_sealing_buckets),
                        b.records.len(),
                        b.est_heap_bytes,
                    );
                    (k, b, acct)
                };

                if force_all {
                    let keys_to_take: Vec<BucketKey> = guard
                        .buckets
                        .iter()
                        .filter(|(_, b)| !b.records.is_empty())
                        .map(|(k, _)| k.clone())
                        .collect();
                    taken.reserve(keys_to_take.len());
                    for k in keys_to_take {
                        if let Some(b) = guard.buckets.remove(&k) {
                            taken.push(wrap_taken(k, b));
                        }
                    }
                } else {
                    // Pass A: naturally ready buckets (`flush_rows` or `flush_secs`).
                    let natural_keys: Vec<BucketKey> = guard
                        .buckets
                        .iter()
                        .filter(|(_, b)| {
                            !b.records.is_empty()
                                && (b.records.len() >= flush_rows
                                    || now_inst.duration_since(b.first_buffered_at) >= flush_age)
                        })
                        .map(|(k, _)| k.clone())
                        .collect();
                    taken.reserve(natural_keys.len());
                    for k in natural_keys {
                        if let Some(b) = guard.buckets.remove(&k) {
                            taken.push(wrap_taken(k, b));
                        }
                    }

                    // Pass B: proactive 60% high-water drain — drain ONLY the largest remaining
                    // buckets down to the 40% low-water target instead of emergency-flushing all
                    // tiny buckets at 4.7k rows each! Only fall back to global `backpressured`
                    // when ZERO buckets are currently in-flight sealing so large in-flight buckets
                    // never trigger micro-segment storms on tiny remaining buckets.
                    let mut queued_bytes: usize =
                        guard.buckets.values().map(|b| b.est_heap_bytes).sum();
                    let mut queued_rows: usize =
                        guard.buckets.values().map(|b| b.records.len()).sum();
                    let over_high_bytes = high_bytes > 0 && queued_bytes >= high_bytes;
                    let over_high_rows = high_rows > 0 && queued_rows >= high_rows;
                    let fallback_backpressured =
                        backpressured && other_in_flight == 0 && taken.is_empty() && queued_rows > 0;

                    if over_high_bytes || over_high_rows || fallback_backpressured {
                        let mut ranked: Vec<(BucketKey, usize, usize)> = guard
                            .buckets
                            .iter()
                            .filter(|(_, b)| !b.records.is_empty())
                            .map(|(k, b)| (k.clone(), b.est_heap_bytes, b.records.len()))
                            .collect();
                        if over_high_rows && !over_high_bytes {
                            ranked.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));
                        } else {
                            ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
                        }

                        let need_bytes_relief =
                            over_high_bytes || (fallback_backpressured && high_bytes > 0);
                        let need_rows_relief =
                            over_high_rows || (fallback_backpressured && high_rows > 0);
                        let mut took_any_for_pressure = false;
                        for (k, est_b, rows_n) in ranked {
                            let bytes_ok = !need_bytes_relief || queued_bytes <= low_bytes;
                            let rows_ok = !need_rows_relief || queued_rows <= low_rows;
                            if bytes_ok
                                && rows_ok
                                && (took_any_for_pressure || !fallback_backpressured)
                            {
                                break;
                            }
                            if let Some(b) = guard.buckets.remove(&k) {
                                queued_bytes = queued_bytes.saturating_sub(est_b);
                                queued_rows = queued_rows.saturating_sub(rows_n);
                                taken.push(wrap_taken(k, b));
                                took_any_for_pressure = true;
                            }
                        }
                    }
                }
                // FP-3: keep `buffered_rows` and `buffered_bytes_est` accounted until each bucket's
                // `seal_bucket` drops its `Vec<OcsfRecord>` so live memory cannot double past the cap!
                (retries, taken)
            };

            // Rotate active WAL file before releasing `take_lock` so sealed WAL segments can be
            // pruned immediately after every bucket referencing them commits to ObjectStore + Catalog!
            if !taken.is_empty() {
                if let Some(ref wal) = self.wal {
                    let _ = wal.rotate();
                }
            }
            (retries, taken)
        };

        // 1. Drain any pending failed uploads first so transient outages self-heal immediately.
        let mut still_failed: Vec<PendingUpload> = Vec::new();
        let mut step3_err: Option<anyhow::Error> = None;
        let mut pending_iter = pending_retries.into_iter();
        while let Some(mut item) = pending_iter.next() {
            // A2.10: ONLY remint a fresh ULID + `segment_id` + `object_key` when the prior attempt
            // failed BEFORE catalog registration (confirmed pre-registration upload/HEAD failure).
            // If `uploaded_awaiting_registration == true`, the object was already uploaded & verified
            // and `catalog.register_segment` errored (possibly an ambiguous PG commit timeout!) ->
            // reuse the EXACT SAME `segment_id` and `object_key` so `ON CONFLICT (segment_id) DO NOTHING`
            // prevents double-publishing!
            if !item.uploaded_awaiting_registration {
                self.remint_upload_identity(&mut item.record, item.utc_day);
            }
            // P1-25: Re-verify full SHA-256 of spilled `.retry` bytes against `item.record.sha256`
            // right before upload so same-length on-disk spill corruption NEVER uploads or prunes WAL!
            let bytes = match item.payload.load_bytes_verified(&item.record.sha256) {
                Ok(b) => b,
                Err(err) => {
                    let msg = format!(
                        "live retry spill integrity verification failed for {}: {err}",
                        item.record.segment_id
                    );
                    tracing::error!(
                        node_id = %self.cfg.node_id,
                        segment_id = %item.record.segment_id,
                        error = %err,
                        "refusing to upload damaged spilled retry payload; retaining WAL & marking node unhealthy (P1-25)"
                    );
                    if let Ok(mut g) = self.recovery_unhealthy.lock() {
                        *g = Some(match g.take() {
                            Some(prev) if !prev.contains(&msg) => format!("{prev}; {msg}"),
                            Some(prev) => prev,
                            None => msg,
                        });
                    }
                    still_failed.push(item);
                    continue;
                }
            };
            // P1-1: If a prior attempt failed before persisting the `OCSFBHD1` behavior delta,
            // upload it BEFORE segment upload & WAL ack (updating `segment_id` if reminted!).
            if let Some(bhd_ref) = item.behavior_delta.as_mut() {
                bhd_ref.segment_id = item.record.segment_id.clone();
                if let Err(err) = persist_behavior_delta_before_wal_ack(
                    self.catalog.as_ref(),
                    &self.store,
                    &self.cfg.key_prefix,
                    &item.record.segment_id,
                    bhd_ref,
                )
                .await
                {
                    if let PendingPayload::SpilledToDisk { ref path, .. } = item.payload {
                        self.write_retry_spill_meta(
                            path,
                            &item.record,
                            item.utc_day,
                            &item.wal_seqs,
                            &item.wal_refs,
                            item.uploaded_awaiting_registration,
                        );
                    }
                    tracing::warn!(
                        node_id = %self.cfg.node_id,
                        segment_id = %item.record.segment_id,
                        error = %err,
                        "retrying OCSFBHD1 behavior delta upload failed before WAL ack; keeping in retry queue"
                    );
                    still_failed.push(item);
                    continue;
                }
                item.behavior_delta = None;
            }
            // P1-04: preserve original `wal_refs` + `bucket_key` through EVERY retry registration
            // so a crash after retry catalog commit and before local WAL receipt sync NEVER causes
            // boot recovery to remint and double-publish!
            match self
                .upload_verify_and_register_with_wal_receipts(
                    &bytes,
                    &mut item.record,
                    item.utc_day,
                    &mut item.uploaded_awaiting_registration,
                    &item.wal_refs,
                    &item.bucket_key,
                )
                .await
            {
                Ok(()) => {
                    if let Err(err) = item.payload.remove_spill_file_checked() {
                        tracing::warn!(
                            node_id = %self.cfg.node_id,
                            segment_id = %item.record.segment_id,
                            error = %err,
                            "failed removing committed retry spill file after catalog commit"
                        );
                        if step3_err.is_none() {
                            step3_err = Some(err);
                        }
                    }
                    report.segments_flushed += 1;
                    report.retries_succeeded += 1;
                    report.rows_flushed = report.rows_flushed.saturating_add(item.record.row_count);
                    report.bytes_uploaded = report.bytes_uploaded.saturating_add(item.record.bytes);
                    report
                        .flushed_segment_ids
                        .push(item.record.segment_id.clone());
                    let receipt = FlushedSegmentReceipt::from_catalog_record(&item.record);
                    record_flushed_segment_receipt(
                        &self.commit_generation,
                        &self.last_committed_receipt,
                        receipt.clone(),
                    );
                    report.flushed_segments.push(receipt);
                    self.record_committed_metrics(item.record.row_count, item.record.bytes);
                    if let Err(err) = record_committed_wal_frames_checked(
                        &self.cfg.local_dir,
                        &self.wal,
                        &self.committed_frames_lock,
                        &item.wal_refs,
                        &item.bucket_key,
                    ) {
                        tracing::warn!(
                            node_id = %self.cfg.node_id,
                            segment_id = %item.record.segment_id,
                            error = %err,
                            "local WAL receipt shard write/sync failed after retry catalog commit"
                        );
                        if step3_err.is_none() {
                            step3_err = Some(err);
                        }
                    }
                    match self.ack_wal_seqs_pruned(&item.wal_seqs) {
                        Ok(pruned_seqs) => {
                            report.wal_files_pruned += pruned_seqs.len();
                            if !pruned_seqs.is_empty() {
                                if let Err(err) = self
                                    .catalog
                                    .retire_wal_frame_receipts(&self.cfg.node_id, &pruned_seqs)
                                    .await
                                {
                                    tracing::warn!(
                                        node_id = %self.cfg.node_id,
                                        pruned_seqs = ?pruned_seqs,
                                        error = %err,
                                        "failed retiring catalog WAL frame receipts after retry WAL prune"
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            // Preserve remaining unattempted `pending_retries` and already-popped
                            // `ready_buckets` so they are re-enqueued/re-inserted below instead
                            // of being silently dropped by `?`!
                            step3_err = Some(err);
                            still_failed.extend(pending_iter);
                            break;
                        }
                    }
                }
                Err(err) => {
                    // Carbon-36 P0-3: persist updated `record` + `uploaded_awaiting_registration`
                    // to `.retry.meta.json` whenever an already-spilled retry fails so A2.10
                    // survives a crash before the next retry pass.
                    if let PendingPayload::SpilledToDisk { ref path, .. } = item.payload {
                        self.write_retry_spill_meta(
                            path,
                            &item.record,
                            item.utc_day,
                            &item.wal_seqs,
                            &item.wal_refs,
                            item.uploaded_awaiting_registration,
                        );
                    }
                    tracing::warn!(
                        node_id = %self.cfg.node_id,
                        segment_id = %item.record.segment_id,
                        error = %err,
                        "retrying failed segment upload did not succeed yet; keeping in WAL/retry queue"
                    );
                    still_failed.push(item);
                }
            }
        }

        enum BucketFlushOutcome {
            Committed {
                pending: PendingUpload,
                wal_pruned: usize,
                wal_ack_err: Option<anyhow::Error>,
            },
            UploadFailed {
                pending: PendingUpload,
                err: anyhow::Error,
            },
            SealFailed {
                bkey: BucketKey,
                bucket: Option<BufferedBucket>,
                accounting_guard: Option<BucketAccountingGuard>,
                err: anyhow::Error,
            },
        }

        #[allow(clippy::too_many_arguments)]
        fn seal_bucket_from_preserved_slot(
            cfg: &MultiVmFlusherConfig,
            tenant_id: &str,
            class_uid: u32,
            ocsf_version: OcsfVersion,
            utc_day: i64,
            preserved_slot: &Arc<Mutex<Option<(BufferedBucket, BucketAccountingGuard)>>>,
            deterministic_tag: Option<&str>,
            fault_mode: &Arc<std::sync::atomic::AtomicU8>,
            bhl_defs: Option<Arc<crate::storage::behavior_definitions::CompiledBaselineDefinitions>>,
        ) -> Result<PendingUpload> {
            let injected = fault_mode.swap(0, Ordering::AcqRel);
            if injected == 1 {
                bail!("injected segment seal error for test (P1-13)");
            }
            if injected == 2 {
                panic!("injected segment seal worker panic for test (P1-13)");
            }

            let bucket_tenant = {
                let trimmed = tenant_id.trim();
                if trimmed.is_empty() {
                    "default".to_string()
                } else {
                    trimmed.to_string()
                }
            };
            let created_at_ms = now_unix_ms();
            let id_tag = match deterministic_tag {
                Some(tag) if !tag.is_empty() => tag.to_string(),
                _ => generate_ulid(created_at_ms),
            };
            let segment_id = format!("seg_{}_{}", cfg.node_id, id_tag);
            let day_ms = utc_day.saturating_mul(MS_PER_DAY);
            let object_key = build_ingest_object_key(
                &cfg.key_prefix,
                &cfg.node_id,
                day_ms,
                &id_tag,
                class_uid,
                cfg.format,
            );

            // P1-13: Prepare metadata & cloned encode input while leaving the owned
            // `(BufferedBucket, BucketAccountingGuard)` intact inside `preserved_slot` and
            // releasing the lock BEFORE invoking the native `.seg` / Parquet encoder! Thus BOTH
            // a native `.seg` encode error AND a worker panic/cancellation leave the owned bucket
            // completely recoverable for automatic in-process retry with zero lost rows!
            let (
                records_for_encode,
                min_event_time_ms,
                max_event_time_ms,
                row_count,
                raw_wire_bytes,
                st_ids,
                st_names,
            ) = {
                let mut slot_guard = preserved_slot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let Some((bucket, _acct_guard)) = slot_guard.as_mut() else {
                    bail!("preserved bucket slot unexpectedly empty before seal");
                };
                if bucket.records.is_empty() {
                    bail!("cannot serialize empty segment");
                }
                for rec in &mut bucket.records {
                    rec.strip_internal_tenant_id();
                }
                bucket.records.sort_by(|a, b| {
                    a.event_time_ms
                        .cmp(&b.event_time_ms)
                        .then_with(|| a.id.cmp(&b.id))
                });
                let min_event_time_ms = bucket
                    .records
                    .iter()
                    .map(|r| r.event_time_ms)
                    .min()
                    .unwrap_or(created_at_ms);
                let max_event_time_ms = bucket
                    .records
                    .iter()
                    .map(|r| r.event_time_ms)
                    .max()
                    .unwrap_or(created_at_ms);
                let row_count = bucket.records.len() as u64;
                let raw_wire_bytes: u64 =
                    bucket.records.iter().map(|r| r.wire_bytes as u64).sum();
                let mut st_ids: BTreeSet<u16> = BTreeSet::new();
                let mut st_names: BTreeMap<u16, String> = BTreeMap::new();
                for rec in &bucket.records {
                    st_ids.insert(rec.source_type_id);
                    st_names
                        .entry(rec.source_type_id)
                        .or_insert_with(|| rec.source_type.clone());
                }
                (
                    bucket.records.clone(),
                    min_event_time_ms,
                    max_event_time_ms,
                    row_count,
                    raw_wire_bytes,
                    st_ids,
                    st_names,
                )
            };

            let dhcp_identity_sidecar = if class_uid == 4004 {
                let sc = build_identity_sidecar_for_records(
                    &segment_id,
                    &bucket_tenant,
                    &records_for_encode,
                );
                (!sc.is_empty()).then_some(sc)
            } else {
                None
            };

            let all_explicit_replay = !records_for_encode.is_empty()
                && records_for_encode
                    .iter()
                    .all(|r| {
                        r.payload
                            .get("unmapped")
                            .and_then(|u| u.get(crate::storage::live_store::NANO_REPLAY_FIELD))
                            .and_then(Value::as_bool)
                            == Some(true)
                    });
            let (bytes, behavior_delta) = match cfg.format {
                SegmentFormat::Parquet => {
                    let scratch_dir = cfg.local_dir.join(".parquet_scratch");
                    let cols = collect_promoted_parquet_columns(&records_for_encode);
                    let delta = (!crate::storage::writer::is_prevalence_excluded_class(class_uid))
                        .then(|| {
                            crate::storage::behavior_ledger::build_behavior_delta_from_records_with_defs(
                                &segment_id,
                                &bucket_tenant,
                                &records_for_encode,
                                crate::sizing::resolved_behavior_ledger_budget(),
                                0,
                                all_explicit_replay,
                                bhl_defs.clone(),
                            )
                        })
                        .filter(|d| !d.is_empty());
                    let b = crate::query::gear2_duckdb::export_records_to_parquet_bytes(
                        &records_for_encode,
                        &bucket_tenant,
                        &cols,
                        &scratch_dir,
                    )?;
                    (b, delta)
                }
                SegmentFormat::Seg => {
                    let mut wcfg = WriterConfig {
                        segment_id: segment_id.clone(),
                        tenant_id: bucket_tenant.clone(),
                        logical_path: Some(object_key.clone()),
                        ..Default::default()
                    }
                    .with_fast_l1(cfg.fast_l1_flush);
                    wcfg.zstd_level = cfg.l1_zstd_level.clamp(1, 19);
                    if crate::storage::writer::is_prevalence_excluded_class(class_uid) {
                        let (b, _meta) = SegmentWriter::write_to_vec(records_for_encode, wcfg)?;
                        (b, None)
                    } else {
                        // Single-pass extraction: prevalence + behavior delta in ONE JSON walk!
                        let (b, _meta, _prev, mut delta) =
                            SegmentWriter::write_to_vec_with_sidecars_and_defs(
                                records_for_encode,
                                wcfg,
                                crate::sizing::resolved_behavior_ledger_budget(),
                                0,
                                bhl_defs,
                            )?;
                        if all_explicit_replay {
                            delta.learn_only = true;
                        }
                        (b, (!delta.is_empty()).then_some(delta))
                    }
                }
            };

            // Encoding succeeded! Now take ownership of `(bucket, accounting_guard)` out of
            // `preserved_slot` and drop `accounting_guard` cleanly so backpressure counters drop
            // ONLY once the sealed payload is ready.
            let (bucket, accounting_guard) = {
                let mut slot_guard = preserved_slot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                slot_guard
                    .take()
                    .ok_or_else(|| anyhow!("preserved bucket slot unexpectedly empty after seal"))?
            };
            drop(accounting_guard);

            let sha256_hex = hex_encode(&sha256(&bytes));
            let byte_len = bytes.len() as u64;
            let bucket_key: BucketKey = (bucket_tenant.clone(), class_uid, ocsf_version, utc_day);
            let record = CatalogSegmentRecord {
                segment_id,
                node_id: cfg.node_id.clone(),
                object_key: object_key.clone(),
                object_uri: build_object_uri(&cfg.uri_base, &object_key),
                format: cfg.format,
                sha256: sha256_hex,
                class_uid,
                ocsf_version,
                min_event_time_ms,
                max_event_time_ms,
                row_count,
                bytes: byte_len,
                raw_wire_bytes,
                source_type_ids: st_ids.into_iter().collect(),
                source_type_names: st_names,
                tenant_ids: vec![bucket_tenant],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms,
                tombstoned_at_ms: None,
            };

            Ok(PendingUpload {
                payload: PendingPayload::InMemory(bytes),
                record,
                wal_seqs: bucket.wal_seqs,
                wal_refs: bucket.wal_refs,
                bucket_key,
                utc_day,
                uploaded_awaiting_registration: false,
                dhcp_identity_sidecar,
                behavior_delta,
            })
        }

        let mut failed_seal_reinsert: Vec<(BucketKey, BufferedBucket, BucketAccountingGuard)> =
            Vec::new();
        let mut succeeded_seal_bkeys: Vec<BucketKey> = Vec::new();
        let mut failed_seal_bkeys: Vec<BucketKey> = Vec::new();
        let mut unrecoverable_seal_failures: usize = 0;
        let mut active_seal_slots: Vec<(
            BucketKey,
            Arc<Mutex<Option<(BufferedBucket, BucketAccountingGuard)>>>,
        )> = Vec::new();

        let handle_bucket_outcome = |res: std::result::Result<
            BucketFlushOutcome,
            tokio::task::JoinError,
        >,
                                     report: &mut MultiVmFlushReport,
                                     still_failed: &mut Vec<PendingUpload>,
                                     failed_seal_reinsert: &mut Vec<(
            BucketKey,
            BufferedBucket,
            BucketAccountingGuard,
        )>,
                                     succeeded_seal_bkeys: &mut Vec<BucketKey>,
                                     failed_seal_bkeys: &mut Vec<BucketKey>,
                                     unrecoverable_seal_failures: &mut usize,
                                     step3_err: &mut Option<anyhow::Error>| {
            match res {
                Ok(BucketFlushOutcome::Committed {
                    pending,
                    wal_pruned,
                    wal_ack_err,
                }) => {
                    succeeded_seal_bkeys.push(pending.bucket_key.clone());
                    pending.payload.remove_spill_file();
                    report.segments_flushed += 1;
                    report.rows_flushed =
                        report.rows_flushed.saturating_add(pending.record.row_count);
                    report.bytes_uploaded =
                        report.bytes_uploaded.saturating_add(pending.record.bytes);
                    report
                        .flushed_segment_ids
                        .push(pending.record.segment_id.clone());
                    report
                        .flushed_segments
                        .push(FlushedSegmentReceipt::from_catalog_record(&pending.record));
                    report.wal_files_pruned += wal_pruned;
                    if let Some(err) = wal_ack_err {
                        if step3_err.is_none() {
                            *step3_err = Some(err);
                        }
                    }
                }
                Ok(BucketFlushOutcome::UploadFailed { pending, err }) => {
                    succeeded_seal_bkeys.push(pending.bucket_key.clone());
                    tracing::warn!(
                        node_id = %self.cfg.node_id,
                        segment_id = %pending.record.segment_id,
                        error = %err,
                        "segment upload/registration failed; retaining sealed segment + WAL for automatic retry"
                    );
                    still_failed.push(pending);
                }
                Ok(BucketFlushOutcome::SealFailed {
                    bkey,
                    bucket,
                    accounting_guard,
                    err,
                }) => {
                    tracing::warn!(
                        node_id = %self.cfg.node_id,
                        class_uid = bkey.1,
                        preserved_bucket = bucket.is_some(),
                        error = %err,
                        "segment sealing failed; preserving acknowledged bucket for automatic retry (P1-13)"
                    );
                    if let (Some(returned_bucket), Some(guard)) = (bucket, accounting_guard) {
                        failed_seal_reinsert.push((bkey.clone(), returned_bucket, guard));
                        failed_seal_bkeys.push(bkey);
                    } else {
                        *unrecoverable_seal_failures =
                            unrecoverable_seal_failures.saturating_add(1);
                    }
                    if step3_err.is_none() {
                        *step3_err = Some(err);
                    }
                }
                Err(join_err) => {
                    *unrecoverable_seal_failures = unrecoverable_seal_failures.saturating_add(1);
                    if step3_err.is_none() {
                        *step3_err = Some(anyhow!("flush worker join error: {join_err}"));
                    }
                }
            }
        };

        // 2. Seal (on `spawn_blocking`, never blocking Tokio async workers!), SHA-256 hash,
        //    PUT + HEAD verify, and register buckets with sliding-window concurrency bounded by
        //    `self.flush_sem` (`NANO_OCSF_FLUSH_CONCURRENCY`) across all overlapping flushes!
        let mut ready_iter = ready_buckets.into_iter();
        let mut unspawned_batch_leftover: Vec<(BucketKey, BufferedBucket, BucketAccountingGuard)> =
            Vec::new();
        let mut join_set: tokio::task::JoinSet<BucketFlushOutcome> = tokio::task::JoinSet::new();

        for ((tenant_id, class_uid, ocsf_version, utc_day), mut bucket, accounting_guard) in
            ready_iter.by_ref()
        {
            if step3_err.is_some() {
                unspawned_batch_leftover.push((
                    (tenant_id, class_uid, ocsf_version, utc_day),
                    bucket,
                    accounting_guard,
                ));
                break;
            }
            let bkey_for_commit: BucketKey =
                (tenant_id.clone(), class_uid, ocsf_version, utc_day);
            // Round 3 #7: rows named by an active GDPR rule never leave this node.
            if self.gdpr_filter(&tenant_id, &mut bucket.records) && bucket.records.is_empty() {
                drop(bucket.records);
                drop(accounting_guard);
                self.record_committed_wal_frames(&bucket.wal_refs, &bkey_for_commit);
                match self.ack_wal_seqs(&bucket.wal_seqs) {
                    Ok(pruned) => report.wal_files_pruned += pruned,
                    Err(err) => {
                        step3_err = Some(err);
                        break;
                    }
                }
                continue;
            }

            // Acquire a bounded concurrency permit while simultaneously reaping completed tasks so
            // slow buckets never head-of-line block faster buckets!
            let permit = loop {
                if step3_err.is_some() {
                    break None;
                }
                if join_set.is_empty() {
                    match Arc::clone(&self.flush_sem).acquire_owned().await {
                        Ok(p) => break Some(p),
                        Err(_) => {
                            step3_err = Some(anyhow!("ingest flush semaphore closed"));
                            break None;
                        }
                    }
                }
                tokio::select! {
                    biased;
                    Some(res) = join_set.join_next() => {
                        handle_bucket_outcome(
                            res,
                            &mut report,
                            &mut still_failed,
                            &mut failed_seal_reinsert,
                            &mut succeeded_seal_bkeys,
                            &mut failed_seal_bkeys,
                            &mut unrecoverable_seal_failures,
                            &mut step3_err,
                        );
                    }
                    perm_res = Arc::clone(&self.flush_sem).acquire_owned() => {
                        match perm_res {
                            Ok(p) => break Some(p),
                            Err(_) => {
                                step3_err = Some(anyhow!("ingest flush semaphore closed"));
                                break None;
                            }
                        }
                    }
                }
            };

            let Some(permit) = permit else {
                unspawned_batch_leftover.push((
                    (tenant_id, class_uid, ocsf_version, utc_day),
                    bucket,
                    accounting_guard,
                ));
                break;
            };

            let cfg_cl = self.cfg.clone();
            let store_cl = Arc::clone(&self.store);
            let catalog_cl = Arc::clone(&self.catalog);
            let wal_cl = self.wal.clone();
            let dp_cl = Arc::clone(&self.disk_pressure_status);
            let cfl_cl = Arc::clone(&self.committed_frames_lock);
            let segs_flushed_cl = Arc::clone(&self.total_segments_flushed);
            let rows_flushed_cl = Arc::clone(&self.total_rows_flushed);
            let bytes_uploaded_cl = Arc::clone(&self.total_bytes_uploaded);
            let commit_gen_cl = Arc::clone(&self.commit_generation);
            let last_receipt_cl = Arc::clone(&self.last_committed_receipt);
            let fault_mode_cl = Arc::clone(&self.test_seal_fault_mode);
            let bhl_defs_cl = self.baseline_definitions_snapshot();
            let preserved_slot: Arc<Mutex<Option<(BufferedBucket, BucketAccountingGuard)>>> =
                Arc::new(Mutex::new(Some((bucket, accounting_guard))));
            active_seal_slots.push((bkey_for_commit.clone(), Arc::clone(&preserved_slot)));
            join_set.spawn(async move {
                let _permit = permit;
                // Capture entity-directory erasure generation BEFORE sealing DHCP (4004) buckets
                // so any racing GDPR erasure skips fast-lane `.idl` delta emission fail-closed.
                let dhcp_ed_ns = (class_uid == 4004).then(|| {
                    crate::storage::catalog::normalize_prevalence_namespace(&entity_dir_object_key(
                        &cfg_cl.key_prefix,
                    ))
                });
                let dhcp_ed_gen_before: Option<u64> = if let Some(ref ns) = dhcp_ed_ns {
                    catalog_cl.prevalence_erasure_generation(ns).await.ok()
                } else {
                    None
                };
                let cfg_seal = cfg_cl.clone();
                let bkey_for_seal: BucketKey =
                    (tenant_id.clone(), class_uid, ocsf_version, utc_day);
                let slot_for_blocking = Arc::clone(&preserved_slot);
                let sealed = tokio::task::spawn_blocking(move || {
                    seal_bucket_from_preserved_slot(
                        &cfg_seal,
                        &tenant_id,
                        class_uid,
                        ocsf_version,
                        utc_day,
                        &slot_for_blocking,
                        None,
                        &fault_mode_cl,
                        bhl_defs_cl,
                    )
                })
                .await;
                let mut pending = match sealed {
                    Ok(Ok(p)) => p,
                    Ok(Err(err)) => {
                        let recovered = preserved_slot
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take();
                        let (ret_bucket, ret_guard) = match recovered {
                            Some((b, g)) => (Some(b), Some(g)),
                            None => (None, None),
                        };
                        return BucketFlushOutcome::SealFailed {
                            bkey: bkey_for_seal,
                            bucket: ret_bucket,
                            accounting_guard: ret_guard,
                            err,
                        };
                    }
                    Err(join_err) => {
                        // P1-13: Even when the blocking seal worker panics or is cancelled,
                        // recover the owned `(BufferedBucket, BucketAccountingGuard)` from the
                        // shared `preserved_slot` so zero acknowledged rows are dropped!
                        let recovered = preserved_slot
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take();
                        let (ret_bucket, ret_guard) = match recovered {
                            Some((b, g)) => (Some(b), Some(g)),
                            None => (None, None),
                        };
                        return BucketFlushOutcome::SealFailed {
                            bkey: bkey_for_seal,
                            bucket: ret_bucket,
                            accounting_guard: ret_guard,
                            err: anyhow!("join seal_bucket task: {join_err}"),
                        };
                    }
                };
                let bytes = match pending.payload.load_bytes_verified(&pending.record.sha256) {
                    Ok(b) => b,
                    Err(err) => {
                        return BucketFlushOutcome::UploadFailed { pending, err };
                    }
                };
                // 5s Cloudflare SIGKILL immunity: persist compact `OCSFBHD1` behavioral delta
                // to ObjectStore BEFORE registering the segment / acknowledging WAL!
                // Fail closed on ANY transient catalog, encode, or ObjectStore error so WAL is
                // NEVER acked while dropping a behavioral delta (retaining `pending.behavior_delta`
                // intact for automatic retry!).
                if let Some(bhd_ref) = pending.behavior_delta.as_mut() {
                    bhd_ref.segment_id = pending.record.segment_id.clone();
                    match persist_behavior_delta_before_wal_ack(
                        catalog_cl.as_ref(),
                        &store_cl,
                        &cfg_cl.key_prefix,
                        &pending.record.segment_id,
                        bhd_ref,
                    )
                    .await
                    {
                        Ok(()) => {
                            pending.behavior_delta = None;
                        }
                        Err(err) => {
                            tracing::warn!(
                                segment_id = %pending.record.segment_id,
                                error = %err,
                                "Failed to persist OCSFBHD1 behavior delta before WAL ack; failing flush for retry"
                            );
                            return BucketFlushOutcome::UploadFailed { pending, err };
                        }
                    }
                }
                match upload_verify_and_register_with_wal_receipts_detached(
                    &cfg_cl,
                    &store_cl,
                    &catalog_cl,
                    &bytes,
                    &mut pending.record,
                    pending.utc_day,
                    &mut pending.uploaded_awaiting_registration,
                    &pending.wal_refs,
                    &pending.bucket_key,
                )
                .await
                {
                    Ok(()) => {
                        // Record committed Prometheus counters immediately upon catalog commit
                        // (BEFORE WAL ack clears backpressure) so metrics are strictly consistent
                        // with `catalog.active_segment_count()` and `is_ingest_backpressured()`.
                        segs_flushed_cl.fetch_add(1, Ordering::Relaxed);
                        rows_flushed_cl.fetch_add(pending.record.row_count, Ordering::Relaxed);
                        bytes_uploaded_cl.fetch_add(pending.record.bytes, Ordering::Relaxed);
                        record_flushed_segment_receipt(
                            &commit_gen_cl,
                            &last_receipt_cl,
                            FlushedSegmentReceipt::from_catalog_record(&pending.record),
                        );

                        // Fast-lane DHCP (`class_uid == 4004`) L1 delta: best-effort emit
                        // `entity_directory/delta/g{gen}_{seg_id}.idl` so fresh DHCP leases
                        // propagate within 1 compactor cycle (~60s) before L1->L2 compaction.
                        // Never fails the segment flush; fenced on PG erasure generation!
                        if let (Some(dhcp_sc), Some(ns), Some(gen_before)) = (
                            pending.dhcp_identity_sidecar.take(),
                            dhcp_ed_ns.as_deref(),
                            dhcp_ed_gen_before,
                        ) {
                            let pre_ok = matches!(
                                catalog_cl.prevalence_erasure_generation(ns).await,
                                Ok(g) if g == gen_before
                            );
                            if pre_ok {
                                let delta_key = entity_dir_delta_key(
                                    &cfg_cl.key_prefix,
                                    gen_before,
                                    &pending.record.segment_id,
                                );
                                let delta_key_cl = delta_key.clone();
                                let store_delta = Arc::clone(&store_cl);
                                let put_ok = tokio::task::spawn_blocking(move || -> bool {
                                    let Ok(zst) = encode_identity_sidecar_zstd(&dhcp_sc) else {
                                        return false;
                                    };
                                    match store_delta.put_if_match(&delta_key_cl, &zst, None) {
                                        Ok(_) => true,
                                        Err(err) => {
                                            tracing::warn!(
                                                key = %delta_key_cl,
                                                error = %err,
                                                "best-effort fast-lane DHCP entity directory delta upload failed (non-fatal)"
                                            );
                                            false
                                        }
                                    }
                                })
                                .await
                                .unwrap_or(false);
                                if put_ok {
                                    let post_ok = matches!(
                                        catalog_cl.prevalence_erasure_generation(ns).await,
                                        Ok(g) if g == gen_before
                                    );
                                    if !post_ok {
                                        let store_del = Arc::clone(&store_cl);
                                        let _ = tokio::task::spawn_blocking(move || {
                                            let _ = store_del.delete(&delta_key);
                                        })
                                        .await;
                                    } else {
                                        let _ = catalog_cl
                                            .bump_prevalence_delta_seq(&cfg_cl.node_id)
                                            .await;
                                    }
                                }
                            }
                        }

                        // Offload blocking WAL frame persistence + ack (`sync_data`/`sync_dir`)
                        // together into a single `spawn_blocking` task so Tokio async workers are
                        // never blocked AND cancel-safety is preserved (Tokio runs the spawned
                        // blocking closure to completion even if the awaiting future is dropped).
                        // P1-04: never silently drop local WAL receipt write/sync errors; log and
                        // surface them in `wal_ack_err` while still retiring pruned catalog WAL
                        // receipts once local WAL files are unlinked.
                        let cfg_wal = cfg_cl.clone();
                        let wal_refs = pending.wal_refs.clone();
                        let bkey = pending.bucket_key.clone();
                        let wal_seqs = pending.wal_seqs.clone();
                        let (pruned_seqs, wal_ack_err) = match tokio::task::spawn_blocking(move || {
                            let receipt_err = record_committed_wal_frames_checked(
                                &cfg_wal.local_dir,
                                &wal_cl,
                                &cfl_cl,
                                &wal_refs,
                                &bkey,
                            )
                            .err();
                            if let Some(ref err) = receipt_err {
                                tracing::warn!(
                                    node_id = %cfg_wal.node_id,
                                    tenant = %bkey.0,
                                    class_uid = bkey.1,
                                    error = %err,
                                    "local WAL receipt shard write/sync failed after durable catalog commit"
                                );
                            }
                            let ack_res = ack_wal_seqs_pruned_detached(
                                &cfg_wal,
                                &wal_cl,
                                &dp_cl,
                                &cfl_cl,
                                &wal_seqs,
                            );
                            match ack_res {
                                Ok(pruned) => (pruned, receipt_err),
                                Err(err) => (Vec::new(), Some(err)),
                            }
                        })
                        .await
                        {
                            Ok((pruned, err)) => (pruned, err),
                            Err(join_err) => (
                                Vec::new(),
                                Some(anyhow!("join WAL commit/ack blocking task: {join_err}")),
                            ),
                        };
                        let wal_pruned = pruned_seqs.len();
                        if !pruned_seqs.is_empty() {
                            if let Err(err) = catalog_cl
                                .retire_wal_frame_receipts(&cfg_cl.node_id, &pruned_seqs)
                                .await
                            {
                                tracing::warn!(
                                    node_id = %cfg_cl.node_id,
                                    pruned_seqs = ?pruned_seqs,
                                    error = %err,
                                    "failed retiring catalog WAL frame receipts after WAL file prune"
                                );
                            }
                        }
                        BucketFlushOutcome::Committed {
                            pending,
                            wal_pruned,
                            wal_ack_err,
                        }
                    }
                    Err(err) => {
                        // Drop fast-lane DHCP sidecar on retry (L1->L2 compaction will still fold
                        // it once the segment commits; prevents stale PII lingering in retry queue).
                        pending.dhcp_identity_sidecar = None;
                        BucketFlushOutcome::UploadFailed { pending, err }
                    }
                }
            });
        }

        while let Some(res) = join_set.join_next().await {
            handle_bucket_outcome(
                res,
                &mut report,
                &mut still_failed,
                &mut failed_seal_reinsert,
                &mut succeeded_seal_bkeys,
                &mut failed_seal_bkeys,
                &mut unrecoverable_seal_failures,
                &mut step3_err,
            );
        }

        // P1-13: If any outer flush worker task panicked or was cancelled before returning its
        // `BucketFlushOutcome`, recover its still-owned `(BufferedBucket, BucketAccountingGuard)`
        // from `active_seal_slots` so zero acknowledged rows are ever lost in-process!
        for (bkey, slot) in active_seal_slots {
            if let Some((recovered_bucket, recovered_guard)) =
                slot.lock().unwrap_or_else(|e| e.into_inner()).take()
            {
                failed_seal_reinsert.push((bkey.clone(), recovered_bucket, recovered_guard));
                failed_seal_bkeys.push(bkey);
                unrecoverable_seal_failures = unrecoverable_seal_failures.saturating_sub(1);
            }
        }

        // Carbon-36 P0-3 & P1-13: re-insert any un-processed ready buckets AND any bucket whose
        // seal failed back into memory so acknowledged rows are never silently dropped, disarming
        // each `BucketAccountingGuard` ONLY after re-insertion so backpressure accounting stays
        // exact without leaking or double-subtracting!
        let mut remaining_buckets: Vec<(BucketKey, BufferedBucket, BucketAccountingGuard)> =
            unspawned_batch_leftover;
        remaining_buckets.extend(ready_iter);
        remaining_buckets.extend(failed_seal_reinsert);
        if !remaining_buckets.is_empty()
            || !succeeded_seal_bkeys.is_empty()
            || !failed_seal_bkeys.is_empty()
            || unrecoverable_seal_failures > 0
        {
            if let Ok(mut guard) = self.state.lock() {
                for (bkey, mut leftover, acct_guard) in remaining_buckets {
                    match guard.buckets.entry(bkey) {
                        std::collections::btree_map::Entry::Vacant(v) => {
                            v.insert(leftover);
                        }
                        std::collections::btree_map::Entry::Occupied(mut o) => {
                            let existing = o.get_mut();
                            leftover.records.append(&mut existing.records);
                            existing.records = leftover.records;
                            leftover.wal_seqs.append(&mut existing.wal_seqs);
                            existing.wal_seqs = leftover.wal_seqs;
                            leftover.wal_refs.append(&mut existing.wal_refs);
                            existing.wal_refs = leftover.wal_refs;
                            existing.est_heap_bytes = existing
                                .est_heap_bytes
                                .saturating_add(leftover.est_heap_bytes);
                            if leftover.first_buffered_at < existing.first_buffered_at {
                                existing.first_buffered_at = leftover.first_buffered_at;
                            }
                        }
                    }
                    acct_guard.disarm();
                }
                for bkey in succeeded_seal_bkeys {
                    guard.failed_seal_buckets.remove(&bkey);
                }
                for bkey in failed_seal_bkeys {
                    guard.failed_seal_buckets.insert(bkey);
                }
                if unrecoverable_seal_failures > 0 {
                    guard.unrecoverable_seal_failures = guard
                        .unrecoverable_seal_failures
                        .saturating_add(unrecoverable_seal_failures);
                }
            }
        }

        if !still_failed.is_empty() {
            // Serialize overflow spill + `retry_queue` re-enqueue across concurrent flushers so
            // aggregate in-memory retry bytes strictly obey `max_retry_queue_bytes` with zero TOCTOU!
            let _retry_enqueue_guard = self.retry_enqueue_lock.lock().await;
            let max_ram = self.cfg.max_retry_queue_bytes;
            let mut ram_used = self
                .state
                .lock()
                .map(|g| g.retry_queue_in_memory_bytes)
                .unwrap_or(0);
            for item in &mut still_failed {
                if item.payload.is_spilled() {
                    continue;
                }
                let item_len = item.payload.in_memory_bytes();
                if ram_used.saturating_add(item_len) > max_ram {
                    if let PendingPayload::InMemory(ref bytes) = item.payload {
                        match self.spill_payload_to_disk(
                            &item.record,
                            item.utc_day,
                            &item.wal_seqs,
                            &item.wal_refs,
                            item.uploaded_awaiting_registration,
                            bytes,
                        ) {
                            Ok(path) => {
                                item.payload = PendingPayload::SpilledToDisk {
                                    path,
                                    len: bytes.len(),
                                };
                                continue;
                            }
                            Err(err) => {
                                tracing::error!(
                                    node_id = %self.cfg.node_id,
                                    segment_id = %item.record.segment_id,
                                    error = %err,
                                    "failed spilling overflow retry payload to disk; keeping in memory"
                                );
                            }
                        }
                    }
                }
                ram_used = ram_used.saturating_add(item_len);
            }

            report.failed_queued_for_retry = still_failed.len();
            let mut guard = self
                .state
                .lock()
                .map_err(|_| anyhow!("MultiVmIngestFlusher state mutex poisoned"))?;
            guard.retry_queue.extend(still_failed);
            guard.retry_queue_in_memory_bytes = guard
                .retry_queue
                .iter()
                .map(|p| p.payload.in_memory_bytes())
                .sum();
            guard.retry_queue_spilled_count = guard
                .retry_queue
                .iter()
                .filter(|p| p.payload.is_spilled())
                .count();
        }

        self.refresh_disk_pressure();
        self.populate_commit_snapshot(&mut report);

        if let Some(err) = step3_err {
            return Err(err);
        }
        Ok(report)
    }

    /// Convenience helper: ingest a batch into WAL + buffer and immediately flush to RustFS/S3/R2
    /// and [`SegmentCatalog`].
    pub async fn ingest_and_flush(&self, records: Vec<OcsfRecord>) -> Result<MultiVmFlushReport> {
        self.ingest_batch(records)?;
        self.flush_ready(true).await
    }

    /// Reconstruct a [`CatalogSegmentRecord`] + `utc_day` from raw `.retry` payload bytes when a
    /// `.retry.meta.json` sidecar is genuinely absent (`ErrorKind::NotFound`, legacy crash safety),
    /// validating EVERY stripe and row count before accepting so same-length body corruption
    /// outside the footer is caught and quarantined (P1-25).
    fn infer_retry_spill_record(&self, bytes: &[u8]) -> Result<(CatalogSegmentRecord, i64)> {
        let created_at_ms = now_unix_ms();
        let sha256_hex = hex_encode(&sha256(bytes));
        let byte_len = bytes.len() as u64;

        if bytes.len() >= 8 && bytes[..8] == SEGMENT_MAGIC {
            let reader = SegmentReader::open_source(Arc::new(
                crate::storage::object_store::MemorySource::new(bytes.to_vec()),
            ))?;
            let meta = reader.meta();
            if meta.row_count == 0 {
                bail!("sidecarless native .retry payload has 0 rows");
            }
            // P1-25: decode EVERY stripe and verify total row count matches footer metadata so
            // body-only corruption outside the readable footer is quarantined instead of uploaded!
            let mut verified_rows = 0u64;
            for s_idx in 0..reader.stripe_count() {
                let recs = read_stripe_records(&reader, s_idx).with_context(|| {
                    format!("validate stripe {s_idx} of sidecarless native .retry payload")
                })?;
                verified_rows = verified_rows.saturating_add(recs.len() as u64);
            }
            if verified_rows != meta.row_count {
                bail!(
                    "sidecarless native .retry payload row count mismatch: footer={}, decoded={verified_rows}",
                    meta.row_count
                );
            }
            let utc_day = event_utc_day_bucket(meta.max_event_time_ms);
            let ulid = generate_ulid(created_at_ms);
            let segment_id = format!("seg_{}_{}", self.cfg.node_id, ulid);
            let object_key = build_ingest_object_key(
                &self.cfg.key_prefix,
                &self.cfg.node_id,
                utc_day.saturating_mul(MS_PER_DAY),
                &ulid,
                meta.class_uid,
                SegmentFormat::Seg,
            );
            let rec = CatalogSegmentRecord {
                segment_id,
                node_id: self.cfg.node_id.clone(),
                object_key: object_key.clone(),
                object_uri: build_object_uri(&self.cfg.uri_base, &object_key),
                format: SegmentFormat::Seg,
                sha256: sha256_hex,
                class_uid: meta.class_uid,
                ocsf_version: meta.ocsf_version,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: meta.row_count,
                bytes: byte_len,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: meta.source_type_ids.clone(),
                source_type_names: meta.source_type_names.clone(),
                tenant_ids: vec![if meta.tenant_id.is_empty() {
                    self.cfg.tenant_id.clone()
                } else {
                    meta.tenant_id.clone()
                }],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms,
                tombstoned_at_ms: None,
            };
            return Ok((rec, utc_day));
        }

        if bytes.len() >= 8 && &bytes[..4] == b"PAR1" && &bytes[bytes.len() - 4..] == b"PAR1" {
            let scratch_dir = self.cfg.local_dir.join(".parquet_scratch");
            fs::create_dir_all(&scratch_dir)?;
            let tmp_path = scratch_dir.join(format!(
                ".retry_infer_{}_{}.parquet",
                std::process::id(),
                generate_ulid(created_at_ms)
            ));
            let _tmp_guard = ScratchFileGuard(tmp_path.clone());
            fs::write(&tmp_path, bytes)?;
            let summary = summarize_cold_parquet_metadata(&tmp_path)?;
            if summary.row_count == 0 {
                bail!("spilled Parquet retry payload has 0 rows");
            }
            // P1-25: decode ALL rows of a sidecarless Parquet spill and confirm exact row count!
            let mut verified_rows = 0u64;
            crate::query::gear2_duckdb::stream_cold_parquet_records(
                &tmp_path,
                (None, None),
                &RbacScope::default(),
                None,
                None,
                |row| {
                    let _ = cold_parquet_row_to_ocsf_record(row)?;
                    verified_rows = verified_rows.saturating_add(1);
                    Ok(true)
                },
            )
            .context("validate all rows of sidecarless Parquet .retry payload")?;
            if verified_rows != summary.row_count {
                bail!(
                    "sidecarless Parquet .retry payload row count mismatch: metadata={}, decoded={verified_rows}",
                    summary.row_count
                );
            }
            let class_uid = summary.class_uid.unwrap_or(0);
            let ocsf_version = summary.ocsf_version.unwrap_or(OcsfVersion::V1_9);
            let min_ts = summary.min_event_time_ms.unwrap_or(created_at_ms);
            let max_ts = summary.max_event_time_ms.unwrap_or(created_at_ms);
            let utc_day = event_utc_day_bucket(max_ts);
            let tenants = if summary.tenant_ids.is_empty() {
                vec![self.cfg.tenant_id.clone()]
            } else {
                summary.tenant_ids
            };
            let ulid = generate_ulid(created_at_ms);
            let segment_id = format!("seg_{}_{}", self.cfg.node_id, ulid);
            let object_key = build_ingest_object_key(
                &self.cfg.key_prefix,
                &self.cfg.node_id,
                utc_day.saturating_mul(MS_PER_DAY),
                &ulid,
                class_uid,
                SegmentFormat::Parquet,
            );
            let rec = CatalogSegmentRecord {
                segment_id,
                node_id: self.cfg.node_id.clone(),
                object_key: object_key.clone(),
                object_uri: build_object_uri(&self.cfg.uri_base, &object_key),
                format: SegmentFormat::Parquet,
                sha256: sha256_hex,
                class_uid,
                ocsf_version,
                min_event_time_ms: min_ts,
                max_event_time_ms: max_ts,
                row_count: summary.row_count,
                bytes: byte_len,
                raw_wire_bytes: byte_len,
                source_type_ids: summary.source_type_ids,
                source_type_names: summary.source_type_names,
                tenant_ids: tenants,
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms,
                tombstoned_at_ms: None,
            };
            return Ok((rec, utc_day));
        }

        bail!("unrecognized spilled retry payload format ({byte_len} bytes)")
    }

    fn extract_spill_record_ids(
        &self,
        bytes: &[u8],
        format: SegmentFormat,
    ) -> Result<Vec<[u8; 16]>> {
        let mut ids = Vec::new();
        match format {
            SegmentFormat::Seg => {
                let reader = SegmentReader::open_source(Arc::new(
                    crate::storage::object_store::MemorySource::new(bytes.to_vec()),
                ))?;
                for s_idx in 0..reader.stripe_count() {
                    for rec in read_stripe_records(&reader, s_idx)? {
                        ids.push(rec.id);
                    }
                }
            }
            SegmentFormat::Parquet => {
                let scratch_dir = self.cfg.local_dir.join(".parquet_scratch");
                fs::create_dir_all(&scratch_dir)?;
                let tmp_path = scratch_dir.join(format!(
                    ".retry_ids_{}_{}.parquet",
                    std::process::id(),
                    generate_ulid(now_unix_ms())
                ));
                let _tmp_guard = ScratchFileGuard(tmp_path.clone());
                fs::write(&tmp_path, bytes)?;
                crate::query::gear2_duckdb::stream_cold_parquet_records(
                    &tmp_path,
                    (None, None),
                    &RbacScope::default(),
                    None,
                    None,
                    |row| {
                        let rec = cold_parquet_row_to_ocsf_record(row)?;
                        ids.push(rec.id);
                        Ok(true)
                    },
                )?;
            }
        }
        Ok(ids)
    }

    fn recovery_inflight_journal_path(&self) -> PathBuf {
        self.cfg.local_dir.join(RECOVERY_INFLIGHT_JOURNAL_FILE)
    }

    fn load_recovery_inflight_journal(&self) -> Result<RecoveryInflightJournal> {
        let path = self.recovery_inflight_journal_path();
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("parse recovery in-flight journal {}", path.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok(RecoveryInflightJournal::default())
            }
            Err(err) => {
                Err(err).with_context(|| format!("read recovery in-flight journal {}", path.display()))
            }
        }
    }

    fn save_recovery_inflight_journal(&self, journal: &RecoveryInflightJournal) -> Result<()> {
        let path = self.recovery_inflight_journal_path();
        if journal.entries.is_empty() {
            remove_file_checked(&path)?;
            sync_dir_best_effort(&self.cfg.local_dir);
            return Ok(());
        }
        atomic_write_json_file(&path, journal)
    }

    fn record_recovery_inflight(
        &self,
        record: &CatalogSegmentRecord,
        tenant: &str,
        gdpr_gen: BootGdprGeneration,
    ) -> Result<()> {
        let mut journal = self.load_recovery_inflight_journal()?;
        journal.entries.retain(|e| {
            e.segment_id != record.segment_id && e.object_key != record.object_key
        });
        journal.entries.push(RecoveryInflightEntry {
            segment_id: record.segment_id.clone(),
            object_key: record.object_key.clone(),
            tenant_id: tenant.to_string(),
            record: record.clone(),
            gdpr_job_count: gdpr_gen.job_count,
            gdpr_max_created_at_us: gdpr_gen.max_created_at_us,
            gdpr_max_updated_at_us: gdpr_gen.max_updated_at_us,
            recorded_at_ms: now_unix_ms(),
        });
        self.save_recovery_inflight_journal(&journal)
    }

    fn clear_recovery_inflight(&self, segment_id: &str, object_key: &str) -> Result<()> {
        let mut journal = self.load_recovery_inflight_journal()?;
        let before = journal.entries.len();
        journal
            .entries
            .retain(|e| e.segment_id != segment_id && e.object_key != object_key);
        if journal.entries.len() != before || journal.entries.is_empty() {
            self.save_recovery_inflight_journal(&journal)?;
        }
        Ok(())
    }

    fn recovery_plan_path(&self) -> PathBuf {
        self.cfg.local_dir.join(RECOVERY_PLAN_FILE)
    }

    fn load_recovery_plan(&self) -> Result<PersistedRecoveryPlan> {
        let path = self.recovery_plan_path();
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("parse recovery ownership plan {}", path.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok(PersistedRecoveryPlan::default())
            }
            Err(err) => {
                Err(err).with_context(|| format!("read recovery ownership plan {}", path.display()))
            }
        }
    }

    fn save_recovery_plan(&self, plan: &PersistedRecoveryPlan) -> Result<()> {
        let path = self.recovery_plan_path();
        if plan.legacy_spill_segment_ids.is_empty()
            && plan.committed_legacy_spill_shas.is_empty()
            && plan.committed_legacy_record_keys.is_empty()
            && plan.committed_spill_frames.is_empty()
        {
            remove_file_checked(&path)?;
            sync_dir_best_effort(&self.cfg.local_dir);
            return Ok(());
        }
        atomic_write_json_file(&path, plan)
    }

    async fn refresh_recovery_gdpr_rules_if_changed(
        &self,
        extra_rules: &mut Vec<GdprErasureRule>,
        compiled_extra_gdpr: &mut Option<CompiledGdprRules>,
        gdpr_generation: &mut BootGdprGeneration,
        gdpr_fence: Option<&dyn BootGdprRuleFence>,
        phase: &str,
    ) -> Result<bool> {
        let Some(fence) = gdpr_fence else {
            return Ok(false);
        };
        let cur_gen = fence
            .current_generation()
            .await
            .with_context(|| format!("check PostgreSQL GDPR generation ({phase})"))?;
        if cur_gen == *gdpr_generation {
            return Ok(false);
        }
        let (new_gen, new_rules) = fence
            .load_rules()
            .await
            .with_context(|| format!("reload PostgreSQL GDPR rules after generation change ({phase})"))?;
        let compiled = if new_rules.is_empty() {
            None
        } else {
            let c = CompiledGdprRules::compile_for_dir(&new_rules, &self.cfg.local_dir);
            if c.keyed_without_key > 0 {
                bail!(
                    "refusing recovery publish ({phase}): {} keyed PostgreSQL GDPR rule(s) active without gdpr_receipt.key",
                    c.keyed_without_key
                );
            }
            Some(c)
        };
        *extra_rules = new_rules;
        *compiled_extra_gdpr = compiled;
        *gdpr_generation = new_gen;
        Ok(true)
    }

    /// P0-01: Inventory and scrub any segments recorded in `<local_dir>/.recovery_inflight.json`
    /// left behind when a previous recovery crashed after PUT/register and before post-registration
    /// GDPR generation verification!
    async fn reconcile_recovery_inflight_journal(
        &self,
        active_extra_rules: &mut Vec<GdprErasureRule>,
        compiled_extra_gdpr: &mut Option<CompiledGdprRules>,
        gdpr_generation: &mut BootGdprGeneration,
        gdpr_fence: Option<&dyn BootGdprRuleFence>,
    ) -> Result<()> {
        let journal = self.load_recovery_inflight_journal()?;
        if journal.entries.is_empty() {
            return Ok(());
        }

        let mut remaining: Vec<RecoveryInflightEntry> = journal.entries;
        while let Some(entry) = remaining.first().cloned() {
            // Refresh latest GDPR generation before inspecting this journaled entry.
            let _ = self
                .refresh_recovery_gdpr_rules_if_changed(
                    active_extra_rules,
                    compiled_extra_gdpr,
                    gdpr_generation,
                    gdpr_fence,
                    "reconcile_inflight_journal_pre",
                )
                .await?;
            let mut merged_rules =
                crate::storage::live_store::load_gdpr_erasure_rules(&self.cfg.local_dir)
                    .context("load local gdpr_erasure_rules.json during inflight journal reconciliation")?;
            merged_rules.extend(active_extra_rules.iter().cloned());
            let compiled = if merged_rules.is_empty() {
                None
            } else {
                let c = CompiledGdprRules::compile_for_dir(&merged_rules, &self.cfg.local_dir);
                if c.keyed_without_key > 0 {
                    bail!(
                        "cannot reconcile recovery in-flight journal {}: {} keyed GDPR rule(s) active without gdpr_receipt.key",
                        entry.segment_id,
                        c.keyed_without_key
                    );
                }
                Some(c)
            };

            let active = self
                .catalog
                .list_active_segments(&CatalogFilter {
                    tenant_id: Some(entry.tenant_id.clone()),
                    ..CatalogFilter::default()
                })
                .await
                .with_context(|| {
                    format!(
                        "check catalog for journaled recovery segment {}",
                        entry.segment_id
                    )
                })?;
            let active_match = active
                .into_iter()
                .find(|s| s.segment_id == entry.segment_id || s.object_key == entry.object_key);

            if let Some(active_seg) = active_match {
                if let Some(ref c) = compiled {
                    if c.has_tenant(&entry.tenant_id) {
                        self.post_publish_gdpr_recheck_segment(&active_seg, &entry.tenant_id, c)
                            .await?;
                    }
                }
            } else {
                // Segment is NOT active in catalog (either crashed after PUT before register, or
                // was already tombstoned). Check whether the physical object still exists!
                match self.store.head(&entry.object_key) {
                    Err(crate::storage::StorageError::NotFound { .. }) => {}
                    Ok(_) => {
                        // Use O(1) catalog membership check (`key_exists`) and propagate catalog
                        // errors (fail closed — never treat catalog error as absent!).
                        let key_known = self
                            .catalog
                            .key_exists(&entry.object_key)
                            .await
                            .with_context(|| {
                                format!(
                                    "check catalog key existence while reconciling journaled object {}",
                                    entry.object_key
                                )
                            })?;
                        let must_delete = if !key_known {
                            // Never registered in catalog at all -> unreferenced pre-registration
                            // crash artifact; delete physically so erased bytes never linger!
                            true
                        } else if let Some(ref c) = compiled {
                            // Tombstoned in catalog; delete immediately if it matches any GDPR rule
                            // (physical GDPR erasure takes precedence over GC grace!).
                            if c.has_tenant(&entry.tenant_id) {
                                let scratch = self.cfg.local_dir.join(".gdpr_scratch");
                                fs::create_dir_all(&scratch)?;
                                let probe_tmp = scratch.join(format!(
                                    ".gdpr_inflight_probe_{}_{}.{}",
                                    std::process::id(),
                                    generate_ulid(now_unix_ms()),
                                    entry.record.format.extension()
                                ));
                                let _probe_guard = ScratchFileGuard(probe_tmp.clone());
                                self.store
                                    .download_to_path(&entry.object_key, &probe_tmp)
                                    .map_err(anyhow::Error::from)?;
                                match entry.record.format {
                                    SegmentFormat::Seg => {
                                        let reader = SegmentReader::open_local(&probe_tmp)?;
                                        let mut matched = false;
                                        for s_idx in 0..reader.stripe_count() {
                                            let recs = read_stripe_records(&reader, s_idx)?;
                                            if recs.iter().any(|r| c.record_matches(&entry.tenant_id, r)) {
                                                matched = true;
                                                break;
                                            }
                                        }
                                        matched
                                    }
                                    SegmentFormat::Parquet => {
                                        let mut matched = false;
                                        let stats =
                                            crate::query::gear2_duckdb::stream_cold_parquet_records(
                                                &probe_tmp,
                                                (None, None),
                                                &RbacScope::default(),
                                                Some(crate::storage::live_store::GDPR_COLD_MAX_ROWS),
                                                Some(crate::storage::live_store::GDPR_COLD_MAX_BYTES),
                                                |row| {
                                                    let rec = cold_parquet_row_to_ocsf_record(row)?;
                                                    if c.record_matches(&entry.tenant_id, &rec) {
                                                        matched = true;
                                                        return Ok(false);
                                                    }
                                                    Ok(true)
                                                },
                                            )?;
                                        matched || stats.truncated
                                    }
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if must_delete {
                            self.store
                                .delete(&entry.object_key)
                                .map_err(anyhow::Error::from)
                                .with_context(|| {
                                    format!(
                                        "delete journaled pre-erasure recovery object {}",
                                        entry.object_key
                                    )
                                })?;
                        }
                    }
                    Err(err) => {
                        return Err(anyhow!(
                            "HEAD failed while reconciling recovery in-flight journal: {err}"
                        ));
                    }
                }
            }

            // Re-check GDPR generation right after scrubbing; if a new rule arrived while we were
            // reconciling this journal entry, keep it and re-scrub against the new rules!
            if self
                .refresh_recovery_gdpr_rules_if_changed(
                    active_extra_rules,
                    compiled_extra_gdpr,
                    gdpr_generation,
                    gdpr_fence,
                    "reconcile_inflight_journal_post",
                )
                .await?
            {
                if let Some(ref c) = compiled_extra_gdpr {
                    if c.has_tenant(&entry.tenant_id) {
                        let active_again = self
                            .catalog
                            .list_active_segments(&CatalogFilter {
                                tenant_id: Some(entry.tenant_id.clone()),
                                ..CatalogFilter::default()
                            })
                            .await?;
                        if let Some(seg) = active_again.into_iter().find(|s| {
                            s.segment_id == entry.segment_id || s.object_key == entry.object_key
                        }) {
                            self.post_publish_gdpr_recheck_segment(&seg, &entry.tenant_id, c)
                                .await?;
                        }
                    }
                }
            }

            // Entry fully reconciled: pop ONLY this completed entry and persist the remaining
            // journal atomically so an error on any later entry NEVER drops unprocessed entries!
            remaining.remove(0);
            self.save_recovery_inflight_journal(&RecoveryInflightJournal {
                entries: remaining.clone(),
            })?;
        }

        Ok(())
    }

    /// P0-01 + P1-04: Upload, HEAD-verify, and catalog-register a recovery segment (WAL chunk or
    /// `.retry` spill) with:
    /// 1. Local `.recovery_inflight.json` journaling BEFORE PUT/register (fsynced),
    /// 2. Live GDPR generation checks right BEFORE PUT, right BEFORE catalog registration, AND
    ///    right AFTER catalog registration,
    /// 3. Exact `WalFrameReceipt` provenance passed into `register_segment_with_wal_receipts`,
    /// 4. Immediate post-publish GDPR rewrite if generation advanced during registration,
    /// 5. Journal clearance ONLY AFTER post-registration GDPR verification succeeds.
    ///
    /// Returns `Ok(true)` if published and verified cleanly, or `Ok(false)` if the GDPR generation
    /// advanced BEFORE catalog registration (unregistered upload cleaned up so caller should reload
    /// rules, re-scrub payload, and retry!).
    #[allow(clippy::too_many_arguments)]
    async fn upload_verify_and_register_recovery_segment(
        &self,
        bytes: &[u8],
        record: &mut CatalogSegmentRecord,
        utc_day: i64,
        uploaded_awaiting_registration: &mut bool,
        wal_refs: &[WalBatchRef],
        bucket_key: &BucketKey,
        tenant: &str,
        preserve_deterministic_identity: bool,
        extra_rules: &mut Vec<GdprErasureRule>,
        compiled_extra_gdpr: &mut Option<CompiledGdprRules>,
        gdpr_generation: &mut BootGdprGeneration,
        gdpr_fence: Option<&dyn BootGdprRuleFence>,
    ) -> Result<bool> {
        // 1. Pre-PUT GDPR generation check: abort BEFORE touching object storage if generation moved!
        if self
            .refresh_recovery_gdpr_rules_if_changed(
                extra_rules,
                compiled_extra_gdpr,
                gdpr_generation,
                gdpr_fence,
                "pre_put_recovery",
            )
            .await?
        {
            return Ok(false);
        }

        // 2. Journal the in-flight segment/object key locally (fsynced) BEFORE PUT/register!
        self.record_recovery_inflight(record, tenant, gdpr_generation.clone())?;

        let attempts = self.cfg.max_upload_retries.max(1);
        let mut last_err: Option<anyhow::Error> = None;
        let shared_bytes = Arc::new(bytes.to_vec());

        for attempt in 0..attempts {
            if attempt > 0 {
                // NEW-P1-01: NEVER remint a deterministic recovery identity (`spillrec_*` legacy
                // spill or deterministic `walrec_*` WAL chunk) on PUT retry! Keeping the exact
                // deterministic `segment_id` + `object_key` ensures a crash after catalog commit
                // and before local receipt/plan flush hits `ON CONFLICT (segment_id) DO NOTHING`
                // on next boot instead of double-publishing!
                if !*uploaded_awaiting_registration && !preserve_deterministic_identity {
                    self.remint_upload_identity(record, utc_day);
                    self.record_recovery_inflight(record, tenant, gdpr_generation.clone())?;
                }
                if self.cfg.retry_backoff_ms > 0 {
                    let delay = self
                        .cfg
                        .retry_backoff_ms
                        .saturating_mul(1u64 << attempt.min(5));
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                if self
                    .refresh_recovery_gdpr_rules_if_changed(
                        extra_rules,
                        compiled_extra_gdpr,
                        gdpr_generation,
                        gdpr_fence,
                        "pre_put_retry_recovery",
                    )
                    .await?
                {
                    if !*uploaded_awaiting_registration {
                        self.clear_recovery_inflight(&record.segment_id, &record.object_key)?;
                    }
                    return Ok(false);
                }
            }

            let store_cl = Arc::clone(&self.store);
            let bytes_cl = Arc::clone(&shared_bytes);
            let obj_key = record.object_key.clone();
            let expected_len = record.bytes;
            let expected_sha = record.sha256.clone();
            let already_uploaded = *uploaded_awaiting_registration;

            let io_res = tokio::task::spawn_blocking(move || -> Result<()> {
                if already_uploaded
                    && verify_uploaded_object(
                        store_cl.as_ref(),
                        &obj_key,
                        expected_len,
                        &expected_sha,
                        "",
                    )
                    .is_ok()
                {
                    return Ok(());
                }
                let put_meta = store_cl
                    .put(&obj_key, &bytes_cl)
                    .map_err(|err| anyhow!("PUT {obj_key} failed: {err}"))?;
                if let Err(err) = verify_uploaded_object(
                    store_cl.as_ref(),
                    &obj_key,
                    expected_len,
                    &expected_sha,
                    &put_meta.etag,
                ) {
                    if !already_uploaded {
                        let _ = store_cl.delete(&obj_key);
                    }
                    return Err(err);
                }
                Ok(())
            })
            .await
            .context("join recovery upload/HEAD verification task")?;

            if let Err(err) = io_res {
                last_err = Some(err);
                continue;
            }

            // 3. Re-check GDPR generation RIGHT BEFORE catalog registration! If an erasure job
            //    arrived during a long PUT upload, refuse to register the un-scrubbed object,
            //    clean up the unreferenced blob, and ask the caller to re-scrub!
            if self
                .refresh_recovery_gdpr_rules_if_changed(
                    extra_rules,
                    compiled_extra_gdpr,
                    gdpr_generation,
                    gdpr_fence,
                    "pre_register_recovery",
                )
                .await?
            {
                if !already_uploaded {
                    let del_store = Arc::clone(&self.store);
                    let del_key = record.object_key.clone();
                    let del_res = tokio::task::spawn_blocking(move || del_store.delete(&del_key))
                        .await
                        .context("join pre-register GDPR abort delete task")?;
                    match del_res {
                        Ok(()) | Err(crate::storage::StorageError::NotFound { .. }) => {
                            self.clear_recovery_inflight(&record.segment_id, &record.object_key)?;
                            return Ok(false);
                        }
                        Err(err) => {
                            // Keep entry in `.recovery_inflight.json` so next boot scrubs/deletes!
                            bail!(
                                "GDPR generation advanced before registering {} and cleanup DELETE failed: {err}",
                                record.object_key
                            );
                        }
                    }
                }
                // `already_uploaded` spill may already exist in catalog from a prior ambiguous
                // attempt: fall through to post-publish scrub after registering idempotently, OR
                // let caller re-scrub with a fresh object!
                *uploaded_awaiting_registration = false;
                return Ok(false);
            }

            *uploaded_awaiting_registration = true;
            let receipts = build_wal_frame_receipts(
                &self.cfg.node_id,
                &record.segment_id,
                wal_refs,
                bucket_key,
                record.created_at_ms,
            );
            // P0-01: capture the catalog's GDPR generation BEFORE a final `gdpr_fence` check so
            // PostgreSQL atomically validates that NO GDPR job arrived before the registration
            // transaction commits!
            let expected_catalog_gdpr_gen = if gdpr_fence.is_some() {
                let cgen = self
                    .catalog
                    .gdpr_erasure_job_generation()
                    .await
                    .context("query catalog GDPR generation before fenced registration")?;
                if self
                    .refresh_recovery_gdpr_rules_if_changed(
                        extra_rules,
                        compiled_extra_gdpr,
                        gdpr_generation,
                        gdpr_fence,
                        "pre_fenced_register_recovery",
                    )
                    .await?
                {
                    if !already_uploaded {
                        match self.store.delete(&record.object_key) {
                            Ok(()) | Err(StorageError::NotFound { .. }) => {
                                self.clear_recovery_inflight(&record.segment_id, &record.object_key)?;
                            }
                            Err(del_err) => {
                                tracing::warn!(
                                    segment_id = %record.segment_id,
                                    object_key = %record.object_key,
                                    error = %del_err,
                                    "failed deleting unregistered recovery upload after GDPR generation change; retaining in-flight journal"
                                );
                            }
                        }
                    }
                    *uploaded_awaiting_registration = false;
                    return Ok(false);
                }
                Some(cgen)
            } else {
                None
            };
            match self
                .catalog
                .register_segment_with_wal_receipts_and_gdpr_fence(
                    record.clone(),
                    &receipts,
                    expected_catalog_gdpr_gen,
                )
                .await
            {
                Ok(()) => {
                    // 4. Post-registration GDPR generation check: if a GDPR rule arrived during
                    //    the catalog registration commit itself, immediately reload and rewrite
                    //    the just-published segment BEFORE clearing `.recovery_inflight.json`!
                    if self
                        .refresh_recovery_gdpr_rules_if_changed(
                            extra_rules,
                            compiled_extra_gdpr,
                            gdpr_generation,
                            gdpr_fence,
                            "post_register_recovery",
                        )
                        .await?
                    {
                        if let Some(ref c) = compiled_extra_gdpr {
                            self.post_publish_gdpr_recheck_segment(record, tenant, c)
                                .await?;
                        }
                    }
                    // 5. ONLY after post-registration check (+ any required rewrite) succeeds,
                    //    clear the in-flight recovery journal entry!
                    self.clear_recovery_inflight(&record.segment_id, &record.object_key)?;
                    return Ok(true);
                }
                Err(err) if crate::storage::catalog::is_gdpr_generation_changed_error(&err) => {
                    // Transactional GDPR fence rejected the stale registration atomically inside
                    // PostgreSQL! Delete the unregistered stale object and force the caller to
                    // reload rules and re-scrub before retrying.
                    let _ = self
                        .refresh_recovery_gdpr_rules_if_changed(
                            extra_rules,
                            compiled_extra_gdpr,
                            gdpr_generation,
                            gdpr_fence,
                            "tx_gdpr_fence_abort_recovery",
                        )
                        .await?;
                    if !already_uploaded {
                        match self.store.delete(&record.object_key) {
                            Ok(()) | Err(StorageError::NotFound { .. }) => {
                                self.clear_recovery_inflight(&record.segment_id, &record.object_key)?;
                            }
                            Err(del_err) => {
                                tracing::warn!(
                                    segment_id = %record.segment_id,
                                    object_key = %record.object_key,
                                    error = %del_err,
                                    "failed deleting unregistered recovery upload after TX GDPR fence abort; retaining in-flight journal"
                                );
                            }
                        }
                    }
                    *uploaded_awaiting_registration = false;
                    return Ok(false);
                }
                Err(err) if crate::storage::catalog::is_wal_receipt_conflict_error(&err) => {
                    // R2-01 (P0): NEVER blindly delete our fresh upload and return `Ok(true)` on a
                    // WAL receipt conflict! A multi-frame upload `[A, B]` conflicts if even ONE
                    // frame (`A`) already has an owner while surviving frame `B` is NOT durably
                    // committed anywhere! Query `list_wal_frame_receipts_for_node` AND verify that
                    // EVERY SINGLE frame+bucket in `receipts` is ALREADY durably owned by an
                    // active segment in the catalog before treating the conflict as covered!
                    let wal_seqs: Vec<u64> = receipts
                        .iter()
                        .map(|r| r.wal_seq)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let existing_receipts = self
                        .catalog
                        .list_wal_frame_receipts_for_node(&self.cfg.node_id, &wal_seqs)
                        .await
                        .with_context(|| {
                            format!(
                                "verify durable WAL receipt coverage after conflict for {} ({err})",
                                record.segment_id
                            )
                        })?;
                    let active_segs = self
                        .catalog
                        .list_active_segments(&CatalogFilter {
                            class_uid: Some(bucket_key.1),
                            ..CatalogFilter::default()
                        })
                        .await
                        .with_context(|| {
                            format!(
                                "verify active catalog segments after WAL receipt conflict for {} ({err})",
                                record.segment_id
                            )
                        })?;
                    let active_ids: HashSet<&str> =
                        active_segs.iter().map(|s| s.segment_id.as_str()).collect();
                    let mut owned_by_active: HashSet<CommittedFrameKey> = HashSet::new();
                    for er in &existing_receipts {
                        if active_ids.contains(er.segment_id.as_str()) {
                            owned_by_active.insert((
                                er.wal_seq,
                                er.frame_offset,
                                er.frame_checksum,
                                er.tenant_id.clone(),
                                er.class_uid,
                                er.ocsf_version,
                                er.day_bucket,
                            ));
                        }
                    }
                    let covered_count = receipts
                        .iter()
                        .filter(|r| {
                            owned_by_active.contains(&(
                                r.wal_seq,
                                r.frame_offset,
                                r.frame_checksum,
                                r.tenant_id.clone(),
                                r.class_uid,
                                r.ocsf_version,
                                r.day_bucket,
                            ))
                        })
                        .count();
                    let all_covered_by_active =
                        !receipts.is_empty() && covered_count == receipts.len();

                    if !all_covered_by_active {
                        // Partial conflict (or dangling receipt whose owning segment is not active):
                        // clean up ONLY our unregistered duplicate blob if we uploaded it fresh,
                        // NEVER mark surviving frames covered, and return explicit `Err` so the
                        // `.retry` spill is preserved intact on disk!
                        if !already_uploaded {
                            match self.store.delete(&record.object_key) {
                                Ok(()) | Err(StorageError::NotFound { .. }) => {
                                    let _ = self.clear_recovery_inflight(
                                        &record.segment_id,
                                        &record.object_key,
                                    );
                                }
                                Err(del_err) => {
                                    tracing::warn!(
                                        segment_id = %record.segment_id,
                                        object_key = %record.object_key,
                                        error = %del_err,
                                        "failed deleting unregistered recovery upload after partial WAL receipt conflict"
                                    );
                                }
                            }
                        }
                        bail!(
                            "partial WAL receipt conflict for {} ({covered_count}/{} frame receipt(s) owned by active catalog segments); refusing to mark uncovered rows committed or delete spill: {err}",
                            record.segment_id,
                            receipts.len()
                        );
                    }

                    // Every single frame+bucket in `receipts` is confirmed durably owned by an
                    // active catalog segment: safe to clean up our duplicate upload and succeed.
                    if !already_uploaded {
                        match self.store.delete(&record.object_key) {
                            Ok(()) | Err(StorageError::NotFound { .. }) => {
                                self.clear_recovery_inflight(&record.segment_id, &record.object_key)?;
                            }
                            Err(del_err) => {
                                tracing::warn!(
                                    segment_id = %record.segment_id,
                                    object_key = %record.object_key,
                                    error = %del_err,
                                    "failed deleting duplicate recovery upload after verified full WAL receipt conflict"
                                );
                            }
                        }
                    } else {
                        self.clear_recovery_inflight(&record.segment_id, &record.object_key)?;
                    }
                    return Ok(true);
                }
                Err(err) => {
                    last_err = Some(err);
                    continue;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            anyhow!("recovery upload/register failed for {}", record.segment_id)
        }))
    }

    async fn post_publish_gdpr_recheck_segment(
        &self,
        published: &CatalogSegmentRecord,
        tenant: &str,
        compiled: &CompiledGdprRules,
    ) -> Result<()> {
        if compiled.is_empty() || !compiled.has_tenant(tenant) {
            return Ok(());
        }
        let scratch = self.cfg.local_dir.join(".gdpr_scratch");
        fs::create_dir_all(&scratch)?;
        let target = GdprCatalogRewriteTarget {
            node_id: &self.cfg.node_id,
            key_prefix: &self.cfg.key_prefix,
            uri_base: &self.cfg.uri_base,
            scratch_dir: &scratch,
        };
        let mut post_report = GdprPurgeReport::default();
        gdpr_process_one_catalog_segment(
            self.store_for_tier(published.tier),
            self.catalog.as_ref(),
            &target,
            published,
            tenant,
            compiled,
            &mut post_report,
        )
        .await?;
        if !post_report.errors.is_empty() {
            bail!(
                "post-publish GDPR generation fence scrub failed for {}: {}",
                published.segment_id,
                post_report.errors.join("; ")
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn flush_recovery_chunk(
        &self,
        key: BucketKey,
        mut chunk: Vec<OcsfRecord>,
        chunk_wal_refs: Vec<WalBatchRef>,
        committed_frames: &mut HashSet<CommittedFrameKey>,
        extra_rules: &mut Vec<GdprErasureRule>,
        compiled_extra_gdpr: &mut Option<CompiledGdprRules>,
        gdpr_generation: &mut BootGdprGeneration,
        gdpr_fence: Option<&dyn BootGdprRuleFence>,
        progress: Option<&BootRecoveryProgress>,
        report: &mut MultiVmFlushReport,
    ) -> Result<()> {
        const MAX_GDPR_RESCRUB_RETRIES: usize = 5;
        let tenant = match key.0.trim() {
            "" => DEFAULT_TENANT_ID,
            t => t,
        }
        .to_string();

        for _rescrub_attempt in 0..MAX_GDPR_RESCRUB_RETRIES {
            // P0-01: Re-check PostgreSQL GDPR generation before sealing/publishing so any erasure
            // rule arriving during a long WAL replay is applied BEFORE the recovered segment publishes.
            let _ = self
                .refresh_recovery_gdpr_rules_if_changed(
                    extra_rules,
                    compiled_extra_gdpr,
                    gdpr_generation,
                    gdpr_fence,
                    "flush_recovery_chunk_pre",
                )
                .await?;

            self.gdpr_filter(&key.0, &mut chunk);
            if let Some(extra) = compiled_extra_gdpr.as_ref() {
                if !extra.is_empty() && !chunk.is_empty() {
                    let _ = extra.apply_to_records(&tenant, &mut chunk);
                }
            }
            if chunk.is_empty() {
                if !chunk_wal_refs.is_empty() {
                    record_committed_wal_frames_checked(
                        &self.cfg.local_dir,
                        &self.wal,
                        &self.committed_frames_lock,
                        &chunk_wal_refs,
                        &key,
                    )?;
                    for wref in &chunk_wal_refs {
                        committed_frames.insert((
                            wref.file_seq,
                            wref.frame_offset,
                            wref.frame_checksum,
                            key.0.clone(),
                            key.1,
                            key.2,
                            key.3,
                        ));
                    }
                }
                return Ok(());
            }

            let (tenant_id, class_uid, ocsf_version, utc_day) = key.clone();
            // Carbon-46 P0: compute deterministic chunk content digest BEFORE `seal_bucket_with_id`
            // AND pass the derived `det_tag` into `seal_bucket_with_id` so the `.seg` internal footer
            // `segment_id` / `object_key` AND `sha256` match the catalog 100% identically across crashes!
            chunk.sort_by(|a, b| {
                a.event_time_ms
                    .cmp(&b.event_time_ms)
                    .then_with(|| a.id.cmp(&b.id))
            });
            let mut content_hasher = crate::storage::Sha256Hasher::new();
            content_hasher.update(tenant_id.as_bytes());
            content_hasher.update(&class_uid.to_le_bytes());
            content_hasher.update(ocsf_version.as_str().as_bytes());
            content_hasher.update(&utc_day.to_le_bytes());
            content_hasher.update(&(chunk.len() as u64).to_le_bytes());
            for rec in &chunk {
                content_hasher.update(&rec.id);
                content_hasher.update(&rec.event_time_ms.to_le_bytes());
                content_hasher.update(&rec.ingest_time_ms.to_le_bytes());
                content_hasher.update(&rec.source_type_id.to_le_bytes());
                content_hasher.update(rec.source_type.as_bytes());
                content_hasher.update(&[0xff]);
            }
            let det_digest = hex_encode(&content_hasher.finalize());
            let det_tag = format!("walrec_{}", &det_digest[..det_digest.len().min(26)]);
            let records_for_seal = if gdpr_fence.is_some() {
                chunk.clone()
            } else {
                std::mem::take(&mut chunk)
            };
            let mut pending = self.seal_bucket_with_id(
                &tenant_id,
                class_uid,
                ocsf_version,
                utc_day,
                BufferedBucket {
                    records: records_for_seal,
                    wal_seqs: Vec::new(),
                    wal_refs: chunk_wal_refs.clone(),
                    est_heap_bytes: 0,
                    first_buffered_at: Instant::now(),
                },
                Some(&det_tag),
            )?;
            let bytes = pending.payload.load_bytes_verified(&pending.record.sha256)?;
            // P0-01 + P1-04 + NEW-P1-01: journal in-flight key, check GDPR generation before
            // PUT/register/post, preserve deterministic `walrec_*` identity across PUT retries,
            // AND atomically record exact `chunk_wal_refs` receipts inside the catalog registration TX!
            let published = self
                .upload_verify_and_register_recovery_segment(
                    &bytes,
                    &mut pending.record,
                    pending.utc_day,
                    &mut pending.uploaded_awaiting_registration,
                    &chunk_wal_refs,
                    &key,
                    &tenant,
                    true,
                    extra_rules,
                    compiled_extra_gdpr,
                    gdpr_generation,
                    gdpr_fence,
                )
                .await?;
            if !published {
                // GDPR generation advanced before catalog registration; loop to re-scrub `chunk`!
                continue;
            }

            if !chunk_wal_refs.is_empty() {
                if let Err(err) = record_committed_wal_frames_checked(
                    &self.cfg.local_dir,
                    &self.wal,
                    &self.committed_frames_lock,
                    &chunk_wal_refs,
                    &key,
                ) {
                    tracing::warn!(
                        node_id = %self.cfg.node_id,
                        segment_id = %pending.record.segment_id,
                        error = %err,
                        "local WAL receipt shard write/sync failed after chunked recovery catalog commit"
                    );
                }
                for wref in &chunk_wal_refs {
                    committed_frames.insert((
                        wref.file_seq,
                        wref.frame_offset,
                        wref.frame_checksum,
                        key.0.clone(),
                        key.1,
                        key.2,
                        key.3,
                    ));
                }
            }

            report.segments_flushed += 1;
            report.rows_flushed = report.rows_flushed.saturating_add(pending.record.row_count);
            report.bytes_uploaded = report.bytes_uploaded.saturating_add(pending.record.bytes);
            report
                .flushed_segment_ids
                .push(pending.record.segment_id.clone());
            let receipt = FlushedSegmentReceipt::from_catalog_record(&pending.record);
            record_flushed_segment_receipt(
                &self.commit_generation,
                &self.last_committed_receipt,
                receipt.clone(),
            );
            report.flushed_segments.push(receipt);
            self.record_committed_metrics(pending.record.row_count, pending.record.bytes);
            if let Some(p) = progress {
                p.record_segment(pending.record.row_count);
            }
            return Ok(());
        }
        bail!(
            "WAL recovery chunk for tenant={tenant} exhausted GDPR generation fence rescrub retries"
        )
    }

    /// Replay any un-flushed local NVMe WAL files AND spilled `retry_spill/*.retry` files left
    /// behind after a crash or object-store outage, streaming WAL frames in bounded
    /// `<= 65,536`-row AND `<= 64 MiB` (`WAL_RECOVERY_MAX_BUFFERED_BYTES`) chunks (zero OOM
    /// crash-loop on multi-GiB WAL backlogs!) and deleting replayed WAL / retry-spill files ONLY
    /// after remote durability is confirmed!
    ///
    /// Also replays `retry_spill/*.retry` files even when `wal_enabled == false` (never unlinking
    /// spilled segments without replaying them first!).
    pub async fn recover_from_wal(&self) -> Result<MultiVmFlushReport> {
        self.recover_from_wal_with_options(
            WAL_RECOVERY_MAX_BUFFERED_BYTES,
            &[],
            None,
            None,
        )
        .await
    }

    /// Like [`Self::recover_from_wal`], additionally scrubbing every recovered WAL frame and
    /// `.retry` spill file through `extra_gdpr_rules` loaded from PostgreSQL
    /// `nanostore_gdpr_erase_jobs` so a dormant retained PVC from an HPA scale-down can never
    /// resurrect previously erased PII when scaled back up.
    pub async fn recover_from_wal_with_extra_gdpr_rules(
        &self,
        extra_gdpr_rules: &[GdprErasureRule],
    ) -> Result<MultiVmFlushReport> {
        self.recover_from_wal_with_options(
            WAL_RECOVERY_MAX_BUFFERED_BYTES,
            extra_gdpr_rules,
            None,
            None,
        )
        .await
    }

    /// Production multi-VM boot recovery with live GDPR generation fencing (P0-01) and live
    /// recovery progress reporting for pre-recovery `/livez` probes (P1-24).
    pub async fn recover_from_wal_with_gdpr_fence_and_progress(
        &self,
        extra_gdpr_rules: &[GdprErasureRule],
        gdpr_fence: Option<&dyn BootGdprRuleFence>,
        progress: Option<&BootRecoveryProgress>,
    ) -> Result<MultiVmFlushReport> {
        self.recover_from_wal_with_options(
            WAL_RECOVERY_MAX_BUFFERED_BYTES,
            extra_gdpr_rules,
            gdpr_fence,
            progress,
        )
        .await
    }

    #[cfg(test)]
    async fn recover_from_wal_with_byte_cap(&self, byte_cap: usize) -> Result<MultiVmFlushReport> {
        self.recover_from_wal_with_options(byte_cap, &[], None, None)
            .await
    }

    async fn recover_from_wal_with_options(
        &self,
        byte_cap: usize,
        extra_gdpr_rules: &[GdprErasureRule],
        gdpr_fence: Option<&dyn BootGdprRuleFence>,
        progress: Option<&BootRecoveryProgress>,
    ) -> Result<MultiVmFlushReport> {
        const MAX_GDPR_RESCRUB_RETRIES: usize = 5;

        let _barrier_guard = self.in_flight_barrier.write().await;
        let (mut gdpr_generation, mut active_extra_rules) = if let Some(fence) = gdpr_fence {
            let (gen, mut loaded) = fence
                .load_rules()
                .await
                .context("load initial PostgreSQL GDPR rules before WAL recovery")?;
            if !extra_gdpr_rules.is_empty() {
                loaded.extend(extra_gdpr_rules.iter().cloned());
            }
            (gen, loaded)
        } else {
            (BootGdprGeneration::default(), extra_gdpr_rules.to_vec())
        };
        let mut compiled_extra_gdpr = if active_extra_rules.is_empty() {
            None
        } else {
            let compiled = crate::storage::live_store::CompiledGdprRules::compile_for_dir(
                &active_extra_rules,
                &self.cfg.local_dir,
            );
            if compiled.keyed_without_key > 0 {
                anyhow::bail!(
                    "refusing WAL recovery: {} keyed PostgreSQL GDPR erasure rule(s) active but gdpr_receipt.key is unavailable",
                    compiled.keyed_without_key
                );
            }
            Some(compiled)
        };
        let mut report = MultiVmFlushReport::default();
        let wal_dir = self.cfg.local_dir.join(WAL_DIR_NAME);
        let spill_dir = self.retry_spill_dir();
        let byte_cap = byte_cap.max(1);
        if let Some(p) = progress {
            p.touch();
        }

        // P0-01: Reconcile any segments recorded in `<local_dir>/.recovery_inflight.json` from a
        // prior recovery that crashed after PUT/register and before post-publish GDPR verification!
        self.reconcile_recovery_inflight_journal(
            &mut active_extra_rules,
            &mut compiled_extra_gdpr,
            &mut gdpr_generation,
            gdpr_fence,
        )
        .await
        .context("reconcile recovery in-flight GDPR journal on boot")?;

        // Load durable local frame receipts AND persisted recovery ownership plan.
        let mut committed_frames = self.load_committed_wal_frames();
        let mut recovery_plan = self.load_recovery_plan()?;
        for e in &recovery_plan.committed_spill_frames {
            committed_frames.insert((
                e.file_seq,
                e.frame_offset,
                e.frame_checksum,
                e.tenant_id.clone(),
                e.class_uid,
                e.ocsf_version,
                e.utc_day,
            ));
        }

        // Discover all closed WAL files (`seq < active_seq`) sorted by sequence number and
        // bulk-preload durable catalog WAL frame receipts ONCE before deciding ownership!
        let mut wal_files: Vec<(u64, PathBuf)> = Vec::new();
        if wal_dir.is_dir() {
            let active_seq = self.wal.as_ref().map(|w| w.current_seq()).unwrap_or(u64::MAX);
            for entry in fs::read_dir(&wal_dir)? {
                let entry = entry?;
                let fname = entry.file_name();
                let Some(name_str) = fname.to_str() else {
                    continue;
                };
                if let Some(seq) = name_str
                    .strip_prefix("wal_")
                    .and_then(|s| s.strip_suffix(".zst"))
                    .and_then(|d| d.parse::<u64>().ok())
                {
                    if seq < active_seq {
                        wal_files.push((seq, entry.path()));
                    }
                }
            }
            wal_files.sort_by_key(|(seq, _)| *seq);
        }

        if !wal_files.is_empty() {
            let all_wal_seqs: Vec<u64> = wal_files.iter().map(|(s, _)| *s).collect();
            let catalog_receipts = self
                .catalog
                .list_wal_frame_receipts_for_node(&self.cfg.node_id, &all_wal_seqs)
                .await
                .context("preload durable catalog WAL frame receipts before WAL recovery")?;
            for r in catalog_receipts {
                committed_frames.insert((
                    r.wal_seq,
                    r.frame_offset,
                    r.frame_checksum,
                    r.tenant_id,
                    r.class_uid,
                    r.ocsf_version,
                    r.day_bucket,
                ));
            }
        }

        let quarantine_retry_spill = |spill_dir: &Path, retry_path: &Path, meta_path: &Path| {
            let qdir = spill_dir.join(WAL_QUARANTINE_DIR_NAME);
            if fs::create_dir_all(&qdir).is_err() {
                return None;
            }
            let orig_name = retry_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("damaged.retry");
            let mut dest = qdir.join(orig_name);
            if dest.exists() {
                dest = qdir.join(format!("{orig_name}.q{}", now_unix_ms()));
            }
            match fs::rename(retry_path, &dest) {
                Ok(()) => {
                    if meta_path.exists() {
                        let meta_dest = retry_meta_path(&dest);
                        let _ = fs::rename(meta_path, &meta_dest);
                    }
                    sync_dir_best_effort(&qdir);
                    sync_dir_best_effort(spill_dir);
                    Some(dest)
                }
                Err(_) => None,
            }
        };

        enum RetryMetaLoad {
            Valid(RetrySpillMeta),
            LegacyAbsent,
            Invalid(String),
        }

        fn load_retry_spill_meta(meta_path: &Path) -> RetryMetaLoad {
            match fs::read(meta_path) {
                Ok(raw) => match serde_json::from_slice::<RetrySpillMeta>(&raw) {
                    Ok(meta) => RetryMetaLoad::Valid(meta),
                    Err(err) => RetryMetaLoad::Invalid(format!(
                        "malformed JSON sidecar {}: {err}",
                        meta_path.display()
                    )),
                },
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    RetryMetaLoad::LegacyAbsent
                }
                Err(err) => RetryMetaLoad::Invalid(format!(
                    "unreadable sidecar {}: {err}",
                    meta_path.display()
                )),
            }
        }

        struct VerifiedSpill {
            retry_path: PathBuf,
            meta_path: PathBuf,
            record: CatalogSegmentRecord,
            utc_day: i64,
            bucket_key: BucketKey,
            had_wal: bool,
            wal_seqs: Vec<u64>,
            wal_refs: Vec<(u64, u64, u64)>,
            uploaded_awaiting_registration: bool,
            is_legacy_without_refs: bool,
            spill_sha256: String,
            legacy_record_ids: Vec<[u8; 16]>,
        }

        enum SpillDecision {
            DiscardAlreadyCommitted,
            CoveredByCleanWal,
            PublishFromSpill,
        }

        // =========================================================================
        // Phase 0: Inspect & validate ALL `.retry` spills FIRST (before publishing
        // ANY WAL frames!) so P1-25 sidecar/body integrity and P0-03/NEW-P1-01
        // unified frame+bucket ownership are decided once up-front!
        // =========================================================================
        let mut verified_spills: Vec<VerifiedSpill> = Vec::new();
        if spill_dir.is_dir() {
            let mut retry_files: Vec<PathBuf> = Vec::new();
            for entry in fs::read_dir(&spill_dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_file()
                    && path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(".retry"))
                {
                    retry_files.push(path);
                }
            }
            retry_files.sort();

            for retry_path in retry_files {
                let meta_path = retry_meta_path(&retry_path);
                let meta_load = load_retry_spill_meta(&meta_path);

                // P1-25: Distinguish true legacy absence (`ErrorKind::NotFound`) from unreadable or
                // malformed existing sidecar files! A broken sidecar MUST NEVER fall through to
                // metadata inference — quarantine BOTH `.retry` and `.retry.meta.json` and mark
                // recovery unhealthy!
                if let RetryMetaLoad::Invalid(reason) = meta_load {
                    let quarantined_to =
                        quarantine_retry_spill(&spill_dir, &retry_path, &meta_path);
                    report.retry_spills_quarantined += 1;
                    let msg = format!(
                        "quarantined retry spill {} with invalid sidecar ({reason}), quarantined_to={:?}",
                        retry_path.display(),
                        quarantined_to
                    );
                    tracing::error!(
                        node_id = %self.cfg.node_id,
                        path = %retry_path.display(),
                        reason = %reason,
                        quarantined_to = ?quarantined_to,
                        "{msg}"
                    );
                    report.recovery_unhealthy_reasons.push(msg);
                    continue;
                }

                let bytes = match fs::read(&retry_path) {
                    Ok(b) => b,
                    Err(err) => {
                        let quarantined_to =
                            quarantine_retry_spill(&spill_dir, &retry_path, &meta_path);
                        report.retry_spills_quarantined += 1;
                        let msg = format!(
                            "quarantined unreadable retry spill {} ({err}), quarantined_to={:?}",
                            retry_path.display(),
                            quarantined_to
                        );
                        tracing::error!(
                            node_id = %self.cfg.node_id,
                            path = %retry_path.display(),
                            error = %err,
                            quarantined_to = ?quarantined_to,
                            "{msg}"
                        );
                        report.recovery_unhealthy_reasons.push(msg);
                        continue;
                    }
                };
                let actual_bytes = bytes.len() as u64;
                let actual_sha = hex_encode(&sha256(&bytes));

                match meta_load {
                    RetryMetaLoad::Valid(meta) => {
                        // P1-25: VERIFY actual spill file length and SHA-256 against the sidecar's
                        // expected values BEFORE accepting! On mismatch, quarantine both files!
                        let expected_bytes = meta.record.bytes;
                        let expected_sha = meta.record.sha256.trim();
                        let len_mismatch = actual_bytes == 0
                            || (expected_bytes > 0 && actual_bytes != expected_bytes);
                        let sha_mismatch = !expected_sha.is_empty()
                            && !actual_sha.eq_ignore_ascii_case(expected_sha);
                        if len_mismatch || sha_mismatch {
                            let quarantined_to =
                                quarantine_retry_spill(&spill_dir, &retry_path, &meta_path);
                            report.retry_spills_quarantined += 1;
                            let msg = format!(
                                "quarantined damaged retry spill {} (segment_id={}): expected_bytes={}, actual_bytes={}, expected_sha256={}, actual_sha256={}, quarantined_to={:?}",
                                retry_path.display(),
                                meta.record.segment_id,
                                expected_bytes,
                                actual_bytes,
                                expected_sha,
                                actual_sha,
                                quarantined_to
                            );
                            tracing::error!(
                                node_id = %self.cfg.node_id,
                                segment_id = %meta.record.segment_id,
                                expected_bytes,
                                actual_bytes,
                                expected_sha256 = expected_sha,
                                actual_sha256 = %actual_sha,
                                quarantined_to = ?quarantined_to,
                                "{msg}"
                            );
                            report.recovery_unhealthy_reasons.push(msg);
                            continue;
                        }
                        let mut rec = meta.record;
                        if rec.bytes == 0 {
                            rec.bytes = actual_bytes;
                        }
                        if rec.sha256.trim().is_empty() {
                            rec.sha256 = actual_sha.clone();
                        }
                        let spill_tenant = rec
                            .tenant_ids
                            .first()
                            .map(String::as_str)
                            .filter(|t| !t.is_empty())
                            .unwrap_or(DEFAULT_TENANT_ID)
                            .to_string();
                        let bucket_key: BucketKey = (
                            spill_tenant,
                            rec.class_uid,
                            rec.ocsf_version,
                            meta.utc_day,
                        );
                        let is_legacy_without_refs = meta.wal_refs.is_empty();
                        let legacy_record_ids = if is_legacy_without_refs {
                            match self.extract_spill_record_ids(&bytes, rec.format) {
                                Ok(ids) if !ids.is_empty() => ids,
                                Ok(_) => {
                                    let quarantined_to = quarantine_retry_spill(
                                        &spill_dir,
                                        &retry_path,
                                        &meta_path,
                                    );
                                    report.retry_spills_quarantined += 1;
                                    let msg = format!(
                                        "quarantined empty legacy retry spill {} (0 decoded rows), quarantined_to={:?}",
                                        retry_path.display(),
                                        quarantined_to
                                    );
                                    report.recovery_unhealthy_reasons.push(msg);
                                    continue;
                                }
                                Err(err) => {
                                    let quarantined_to = quarantine_retry_spill(
                                        &spill_dir,
                                        &retry_path,
                                        &meta_path,
                                    );
                                    report.retry_spills_quarantined += 1;
                                    let msg = format!(
                                        "quarantined unreadable legacy retry spill {} ({err:#}), quarantined_to={:?}",
                                        retry_path.display(),
                                        quarantined_to
                                    );
                                    report.recovery_unhealthy_reasons.push(msg);
                                    continue;
                                }
                            }
                        } else {
                            Vec::new()
                        };
                        verified_spills.push(VerifiedSpill {
                            retry_path,
                            meta_path,
                            record: rec,
                            utc_day: meta.utc_day,
                            bucket_key,
                            had_wal: meta.had_wal,
                            wal_seqs: meta.wal_seqs,
                            wal_refs: meta.wal_refs,
                            uploaded_awaiting_registration: meta.uploaded_awaiting_registration,
                            is_legacy_without_refs,
                            spill_sha256: actual_sha,
                            legacy_record_ids,
                        });
                    }
                    RetryMetaLoad::LegacyAbsent => {
                        match self.infer_retry_spill_record(&bytes) {
                            Ok((rec, day)) => {
                                let spill_tenant = rec
                                    .tenant_ids
                                    .first()
                                    .map(String::as_str)
                                    .filter(|t| !t.is_empty())
                                    .unwrap_or(DEFAULT_TENANT_ID)
                                    .to_string();
                                let bucket_key: BucketKey =
                                    (spill_tenant, rec.class_uid, rec.ocsf_version, day);
                                let legacy_record_ids =
                                    match self.extract_spill_record_ids(&bytes, rec.format) {
                                        Ok(ids) => ids,
                                        Err(err) => {
                                            let quarantined_to = quarantine_retry_spill(
                                                &spill_dir,
                                                &retry_path,
                                                &meta_path,
                                            );
                                            report.retry_spills_quarantined += 1;
                                            let msg = format!(
                                                "quarantined unreadable sidecarless retry spill {} ({err:#}), quarantined_to={:?}",
                                                retry_path.display(),
                                                quarantined_to
                                            );
                                            report.recovery_unhealthy_reasons.push(msg);
                                            continue;
                                        }
                                    };
                                verified_spills.push(VerifiedSpill {
                                    retry_path,
                                    meta_path,
                                    record: rec,
                                    utc_day: day,
                                    bucket_key,
                                    had_wal: false,
                                    wal_seqs: Vec::new(),
                                    wal_refs: Vec::new(),
                                    uploaded_awaiting_registration: false,
                                    is_legacy_without_refs: true,
                                    spill_sha256: actual_sha,
                                    legacy_record_ids,
                                });
                            }
                            Err(err) => {
                                let quarantined_to =
                                    quarantine_retry_spill(&spill_dir, &retry_path, &meta_path);
                                report.retry_spills_quarantined += 1;
                                let msg = format!(
                                    "quarantined unreadable sidecarless retry spill {} ({err:#}), quarantined_to={:?}",
                                    retry_path.display(),
                                    quarantined_to
                                );
                                tracing::error!(
                                    node_id = %self.cfg.node_id,
                                    path = %retry_path.display(),
                                    error = %err,
                                    quarantined_to = ?quarantined_to,
                                    "{msg}"
                                );
                                report.recovery_unhealthy_reasons.push(msg);
                                continue;
                            }
                        }
                    }
                    RetryMetaLoad::Invalid(_) => unreachable!(),
                }
            }
        }

        // =========================================================================
        // Phase 1: Lightweight pre-scan of WAL files (metadata, corruption summary,
        // exact `(wal_ref, bucket_key)` coverage, and BOUNDED legacy row-ID presence)
        // BEFORE publishing EITHER spills OR WAL chunks! (P0-03, NEW-P1-01, R2-09)
        // =========================================================================
        let mut clean_wal_seqs: BTreeSet<u64> = BTreeSet::new();
        let mut suspect_wal_files: Vec<(u64, PathBuf, usize)> = Vec::new();
        let mut clean_wal_observed_frame_buckets: HashSet<CommittedFrameKey> = HashSet::new();
        let mut clean_wal_observed_legacy_records: HashSet<String> = HashSet::new();
        let mut already_committed_spill_row_ids: HashSet<[u8; 16]> = HashSet::new();

        // R2-09: Pre-build BOUNDED target sets strictly from the verified `.retry` spills BEFORE
        // scanning any WAL file so even a 10M-row WAL with 1 small legacy spill inserts ZERO
        // unrelated WAL row IDs or unrelated frame buckets into RAM!
        let mut legacy_spill_target_wal_seqs: HashSet<u64> = HashSet::new();
        let mut legacy_spill_target_raw_ids_set: HashSet<[u8; 16]> = HashSet::new();
        let mut legacy_spill_target_keys_set: HashSet<String> = HashSet::new();
        let mut modern_spill_target_frame_buckets_set: HashSet<CommittedFrameKey> = HashSet::new();

        // If a modern spill has SOME (but not all) of its `(wal_ref, bucket_key)` pairs already
        // in `committed_frames`, record those already-committed frames so we can strip their exact
        // record IDs from the spill before publishing (zero duplicate rows across partial crash!).
        let mut partial_committed_spill_frames: HashSet<CommittedFrameKey> = HashSet::new();
        for s in &verified_spills {
            if !s.wal_refs.is_empty() {
                let mut committed_in_spill = Vec::new();
                for &(fseq, foff, fck) in &s.wal_refs {
                    let fk: CommittedFrameKey = (
                        fseq,
                        foff,
                        fck,
                        s.bucket_key.0.clone(),
                        s.bucket_key.1,
                        s.bucket_key.2,
                        s.bucket_key.3,
                    );
                    if committed_frames.contains(&fk) {
                        committed_in_spill.push(fk);
                    } else if !s.uploaded_awaiting_registration && s.had_wal && !s.wal_seqs.is_empty()
                    {
                        modern_spill_target_frame_buckets_set.insert(fk);
                    }
                }
                if !committed_in_spill.is_empty() && committed_in_spill.len() < s.wal_refs.len() {
                    partial_committed_spill_frames.extend(committed_in_spill);
                }
            } else if s.is_legacy_without_refs && s.had_wal && !s.wal_seqs.is_empty() {
                legacy_spill_target_wal_seqs.extend(s.wal_seqs.iter().copied());
                for id in &s.legacy_record_ids {
                    legacy_spill_target_raw_ids_set.insert(*id);
                    legacy_spill_target_keys_set
                        .insert(legacy_record_ownership_key(&s.bucket_key, id));
                }
            }
        }
        let legacy_spill_target_raw_ids = Arc::new(legacy_spill_target_raw_ids_set);
        let legacy_spill_target_keys = Arc::new(legacy_spill_target_keys_set);
        let modern_spill_target_frame_buckets = Arc::new(modern_spill_target_frame_buckets_set);
        let partial_committed_spill_frames = Arc::new(partial_committed_spill_frames);

        let need_prescan = !wal_files.is_empty() && !verified_spills.is_empty();
        if need_prescan {
            for (seq, path) in &wal_files {
                let path_cl = path.clone();
                let file_seq = *seq;
                let default_tenant = self.cfg.tenant_id.clone();
                let scan_legacy = !legacy_spill_target_raw_ids.is_empty()
                    && legacy_spill_target_wal_seqs.contains(seq);
                let legacy_raw_ids_cl = Arc::clone(&legacy_spill_target_raw_ids);
                let legacy_keys_cl = Arc::clone(&legacy_spill_target_keys);
                let modern_targets_cl = Arc::clone(&modern_spill_target_frame_buckets);
                let partial_frames_cl = Arc::clone(&partial_committed_spill_frames);
                let (
                    summary,
                    file_frame_buckets,
                    file_legacy_keys,
                    file_partial_row_ids,
                ) = tokio::task::spawn_blocking(
                    move || -> Result<(
                        WalFileStreamSummary,
                        HashSet<CommittedFrameKey>,
                        HashSet<String>,
                        HashSet<[u8; 16]>,
                    )> {
                        let mut frame_buckets: HashSet<CommittedFrameKey> = HashSet::new();
                        let mut legacy_keys: HashSet<String> = HashSet::new();
                        let mut partial_ids: HashSet<[u8; 16]> = HashSet::new();
                        let check_modern = !modern_targets_cl.is_empty();
                        let check_partial = !partial_frames_cl.is_empty();
                        let summary = stream_wal_file_with_frame_info(
                            &path_cl,
                            |frame_offset, frame_checksum, batch, _decoded_bytes| {
                                if !scan_legacy && !check_modern && !check_partial {
                                    return Ok(());
                                }
                                for rec in batch {
                                    // R2-09: Fast-path reject unrelated rows BEFORE any String
                                    // formatting when only legacy target IDs are being tracked!
                                    let is_legacy_hit =
                                        scan_legacy && legacy_raw_ids_cl.contains(&rec.id);
                                    if !is_legacy_hit && !check_modern && !check_partial {
                                        continue;
                                    }
                                    let bkey: BucketKey = (
                                        resolve_record_tenant_id(&rec, &default_tenant),
                                        rec.class_uid,
                                        rec.ocsf_version,
                                        event_utc_day_bucket(rec.event_time_ms),
                                    );
                                    if is_legacy_hit {
                                        let rkey = legacy_record_ownership_key(&bkey, &rec.id);
                                        if legacy_keys_cl.contains(&rkey) {
                                            legacy_keys.insert(rkey);
                                        }
                                    }
                                    if check_modern || check_partial {
                                        let fk: CommittedFrameKey = (
                                            file_seq,
                                            frame_offset,
                                            frame_checksum,
                                            bkey.0,
                                            bkey.1,
                                            bkey.2,
                                            bkey.3,
                                        );
                                        if check_partial && partial_frames_cl.contains(&fk) {
                                            partial_ids.insert(rec.id);
                                        }
                                        if check_modern && modern_targets_cl.contains(&fk) {
                                            frame_buckets.insert(fk);
                                        }
                                    }
                                }
                                Ok(())
                            },
                        )?;
                        Ok((summary, frame_buckets, legacy_keys, partial_ids))
                    },
                )
                .await
                .context("join WAL pre-scan task")??;

                already_committed_spill_row_ids.extend(file_partial_row_ids);
                if summary.has_mid_file_corruption || summary.corrupt_frames > 0 {
                    report.wal_corrupt_frames = report
                        .wal_corrupt_frames
                        .saturating_add(summary.corrupt_frames);
                    suspect_wal_files.push((*seq, path.clone(), summary.corrupt_frames));
                    let msg = format!(
                        "WAL file {} (seq={}) had {} non-tail corrupt frame(s) (salvaged {} valid frame(s)); preserving WAL in quarantine and replaying spills",
                        path.display(),
                        seq,
                        summary.corrupt_frames,
                        summary.frames_read
                    );
                    tracing::error!(
                        node_id = %self.cfg.node_id,
                        path = %path.display(),
                        seq = *seq,
                        corrupt_frames = summary.corrupt_frames,
                        frames_salvaged = summary.frames_read,
                        "{msg}"
                    );
                    report.recovery_unhealthy_reasons.push(msg);
                } else {
                    clean_wal_seqs.insert(*seq);
                    clean_wal_observed_frame_buckets.extend(file_frame_buckets);
                    clean_wal_observed_legacy_records.extend(file_legacy_keys);
                    if summary.truncated_tail {
                        report.truncated_tail_frames =
                            report.truncated_tail_frames.saturating_add(1);
                        tracing::warn!(
                            node_id = %self.cfg.node_id,
                            path = %path.display(),
                            seq = *seq,
                            frames_read = summary.frames_read,
                            valid_bytes = summary.valid_bytes,
                            "Multi-VM WAL recovery tolerated genuine torn trailing frame"
                        );
                    }
                }
            }
        }
        #[cfg(test)]
        self.last_prescan_observed_legacy_ids
            .store(clean_wal_observed_legacy_records.len(), Ordering::Release);

        // =========================================================================
        // Phase 1.5: Decide ONE authoritative source (Spill vs WAL) per frame +
        // bucket (and per legacy record ID) BEFORE publishing either! (P0-03 / NEW-P1-01)
        // =========================================================================
        let mut spill_owned_frame_buckets: HashSet<CommittedFrameKey> = HashSet::new();
        let mut spill_owned_legacy_records: HashSet<String> = recovery_plan
            .committed_legacy_record_keys
            .iter()
            .cloned()
            .collect();
        let mut spill_plans: Vec<(VerifiedSpill, SpillDecision)> =
            Vec::with_capacity(verified_spills.len());
        let mut plan_dirty = false;

        for spill in verified_spills {
            let decision = if !spill.wal_refs.is_empty() {
                let all_committed = spill.wal_refs.iter().all(|&(fseq, foff, fck)| {
                    committed_frames.contains(&(
                        fseq,
                        foff,
                        fck,
                        spill.bucket_key.0.clone(),
                        spill.bucket_key.1,
                        spill.bucket_key.2,
                        spill.bucket_key.3,
                    ))
                });
                if all_committed {
                    SpillDecision::DiscardAlreadyCommitted
                } else {
                    let all_in_clean_wal = !spill.uploaded_awaiting_registration
                        && spill.had_wal
                        && !spill.wal_seqs.is_empty()
                        && spill.wal_seqs.iter().all(|s| clean_wal_seqs.contains(s))
                        && spill.wal_refs.iter().all(|&(fseq, foff, fck)| {
                            let fk: CommittedFrameKey = (
                                fseq,
                                foff,
                                fck,
                                spill.bucket_key.0.clone(),
                                spill.bucket_key.1,
                                spill.bucket_key.2,
                                spill.bucket_key.3,
                            );
                            clean_wal_observed_frame_buckets.contains(&fk)
                                || committed_frames.contains(&fk)
                        });
                    if all_in_clean_wal {
                        SpillDecision::CoveredByCleanWal
                    } else {
                        // Spill owns EVERY `(wal_ref, bucket_key)` it covers so WAL salvage NEVER
                        // double-publishes intact frame A while damaged frame B forces spill replay!
                        for &(fseq, foff, fck) in &spill.wal_refs {
                            spill_owned_frame_buckets.insert((
                                fseq,
                                foff,
                                fck,
                                spill.bucket_key.0.clone(),
                                spill.bucket_key.1,
                                spill.bucket_key.2,
                                spill.bucket_key.3,
                            ));
                        }
                        SpillDecision::PublishFromSpill
                    }
                }
            } else {
                // P0-03: Legacy spill lacking per-frame `wal_refs`! NEVER trust `wal_seqs` alone
                // (a clean truncation at a valid frame boundary before the spilled frame omits the
                // spilled rows with zero torn-tail flag!). Discard ONLY if every single row ID in
                // the legacy spill is positively proven present in clean WAL frames for the same
                // bucket (or already committed in `.recovery_plan.json`).
                if recovery_plan
                    .committed_legacy_spill_shas
                    .contains(&spill.spill_sha256)
                {
                    SpillDecision::DiscardAlreadyCommitted
                } else {
                    let all_rows_proven_in_clean_wal = !spill.uploaded_awaiting_registration
                        && spill.had_wal
                        && !spill.wal_seqs.is_empty()
                        && spill.wal_seqs.iter().all(|s| clean_wal_seqs.contains(s))
                        && !spill.legacy_record_ids.is_empty()
                        && spill.legacy_record_ids.iter().all(|id| {
                            let rkey = legacy_record_ownership_key(&spill.bucket_key, id);
                            clean_wal_observed_legacy_records.contains(&rkey)
                                || recovery_plan.committed_legacy_record_keys.contains(&rkey)
                        });
                    if all_rows_proven_in_clean_wal {
                        SpillDecision::CoveredByCleanWal
                    } else {
                        for id in &spill.legacy_record_ids {
                            spill_owned_legacy_records
                                .insert(legacy_record_ownership_key(&spill.bucket_key, id));
                        }
                        if !spill.uploaded_awaiting_registration
                            && !recovery_plan
                                .legacy_spill_segment_ids
                                .contains_key(&spill.spill_sha256)
                        {
                            let det_tag = format!(
                                "spillrec_{}",
                                &spill.spill_sha256[..spill.spill_sha256.len().min(26)]
                            );
                            recovery_plan
                                .legacy_spill_segment_ids
                                .insert(spill.spill_sha256.clone(), det_tag);
                            plan_dirty = true;
                        }
                        SpillDecision::PublishFromSpill
                    }
                }
            };
            spill_plans.push((spill, decision));
        }
        if plan_dirty {
            self.save_recovery_plan(&recovery_plan)?;
        }

        // =========================================================================
        // Phase 2a: Execute `DiscardAlreadyCommitted` and `PublishFromSpill` spills
        // FIRST, unlinking each completed spill cleanly (P0-09 checked unlink) and
        // persisting durable receipts BEFORE WAL salvage or WAL pruning!
        // =========================================================================
        let mut covered_by_clean_wal_spills: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (spill, decision) in spill_plans {
            match decision {
                SpillDecision::DiscardAlreadyCommitted => {
                    remove_file_checked(&spill.retry_path)?;
                    remove_file_checked(&spill.meta_path)?;
                    sync_dir_best_effort(&spill_dir);
                    continue;
                }
                SpillDecision::CoveredByCleanWal => {
                    // Defer unlink until AFTER Phase 2b WAL replay commits those frames,
                    // and ALWAYS unlink BEFORE Phase 2d WAL prune & receipt retirement!
                    covered_by_clean_wal_spills.push((spill.retry_path, spill.meta_path));
                    continue;
                }
                SpillDecision::PublishFromSpill => {}
            }

            let VerifiedSpill {
                retry_path,
                meta_path,
                mut record,
                utc_day,
                bucket_key,
                wal_refs,
                mut uploaded_awaiting_registration,
                is_legacy_without_refs,
                spill_sha256,
                legacy_record_ids,
                ..
            } = spill;

            let spill_tenant = bucket_key.0.clone();
            // R2-01 (P0): Carry ONLY outstanding (uncommitted) `wal_refs` into `spill_wal_refs`!
            // When frame A was already committed on a prior boot and frame B survives only in this
            // spill (A+B), NEVER pass A's already-committed `wal_ref` in `receipts` alongside B!
            let spill_wal_refs: Vec<WalBatchRef> = wal_refs
                .iter()
                .filter(|&&(file_seq, frame_offset, frame_checksum)| {
                    !committed_frames.contains(&(
                        file_seq,
                        frame_offset,
                        frame_checksum,
                        bucket_key.0.clone(),
                        bucket_key.1,
                        bucket_key.2,
                        bucket_key.3,
                    ))
                })
                .map(|&(file_seq, frame_offset, frame_checksum)| WalBatchRef {
                    file_seq,
                    frame_offset,
                    frame_checksum,
                })
                .collect();

            let mut bytes = fs::read(&retry_path).with_context(|| {
                format!("read spilled retry file for recovery {}", retry_path.display())
            })?;

            // If a prior partial recovery already committed a proper subset of this spill's
            // frames, strip those already-committed record IDs before publishing so zero rows
            // are double-published!
            if !already_committed_spill_row_ids.is_empty() && !wal_refs.is_empty() {
                let scratch = self.cfg.local_dir.join(".gdpr_scratch");
                fs::create_dir_all(&scratch)?;
                let mut filtered_recs: Vec<OcsfRecord> = Vec::new();
                let mut dropped_committed = 0usize;
                match record.format {
                    SegmentFormat::Seg => {
                        let reader = SegmentReader::open_source(Arc::new(
                            crate::storage::object_store::MemorySource::new(bytes.clone()),
                        ))?;
                        for s_idx in 0..reader.stripe_count() {
                            for rec in read_stripe_records(&reader, s_idx)? {
                                if already_committed_spill_row_ids.contains(&rec.id) {
                                    dropped_committed += 1;
                                } else {
                                    filtered_recs.push(rec);
                                }
                            }
                        }
                    }
                    SegmentFormat::Parquet => {
                        crate::query::gear2_duckdb::stream_cold_parquet_records(
                            &retry_path,
                            (None, None),
                            &RbacScope::default(),
                            None,
                            None,
                            |row| {
                                let rec = cold_parquet_row_to_ocsf_record(row)?;
                                if already_committed_spill_row_ids.contains(&rec.id) {
                                    dropped_committed += 1;
                                } else {
                                    filtered_recs.push(rec);
                                }
                                Ok(true)
                            },
                        )?;
                    }
                }
                if dropped_committed > 0 {
                    if filtered_recs.is_empty() {
                        remove_file_checked(&retry_path)?;
                        remove_file_checked(&meta_path)?;
                        sync_dir_best_effort(&spill_dir);
                        continue;
                    }
                    record.row_count = filtered_recs.len() as u64;
                    record.min_event_time_ms = filtered_recs
                        .iter()
                        .map(|r| r.event_time_ms)
                        .min()
                        .unwrap_or(record.min_event_time_ms);
                    record.max_event_time_ms = filtered_recs
                        .iter()
                        .map(|r| r.event_time_ms)
                        .max()
                        .unwrap_or(record.max_event_time_ms);
                    bytes = serialize_segment_payload(
                        filtered_recs,
                        &record.segment_id,
                        &spill_tenant,
                        &record.object_key,
                        record.format,
                        &scratch,
                    )?;
                    record.bytes = bytes.len() as u64;
                    record.sha256 = hex_encode(&sha256(&bytes));
                    uploaded_awaiting_registration = false;
                }
            }

            let mut spill_published_or_dropped = false;
            for _rescrub_attempt in 0..MAX_GDPR_RESCRUB_RETRIES {
                // P0-01: Re-check PostgreSQL GDPR generation before scrubbing/publishing this spill.
                let _ = self
                    .refresh_recovery_gdpr_rules_if_changed(
                        &mut active_extra_rules,
                        &mut compiled_extra_gdpr,
                        &mut gdpr_generation,
                        gdpr_fence,
                        "retry_spill_replay_pre",
                    )
                    .await?;

                // Carbon-17 P0-4 & Carbon-40 P1-6: fail closed on corrupt GDPR erasure rules or
                // missing receipt key before replaying spilled `.retry` payloads (merging local
                // disk rules with PostgreSQL historical rules for dormant retained PVCs).
                let mut rules =
                    crate::storage::live_store::load_gdpr_erasure_rules(&self.cfg.local_dir)
                        .context("load gdpr_erasure_rules.json before replaying .retry spill")?;
                rules.extend(active_extra_rules.iter().cloned());
                let mut gdpr_dropped_all = false;
                if !rules.is_empty() {
                    let compiled = crate::storage::live_store::CompiledGdprRules::compile_for_dir(
                        &rules,
                        &self.cfg.local_dir,
                    );
                    if compiled.keyed_without_key > 0 {
                        anyhow::bail!(
                            "refusing to replay .retry spill: {} keyed GDPR erasure rule(s) active but gdpr_receipt.key is unavailable",
                            compiled.keyed_without_key
                        );
                    }
                    let scratch = self.cfg.local_dir.join(".gdpr_scratch");
                    let tenant = spill_tenant.as_str();
                    if compiled.has_tenant(tenant) {
                        fs::create_dir_all(&scratch)?;
                        match record.format {
                            SegmentFormat::Seg => {
                                let reader = SegmentReader::open_source(Arc::new(
                                    crate::storage::object_store::MemorySource::new(bytes.clone()),
                                ))?;
                                let shredded_unmapped: HashSet<String> =
                                    reader.shredded_unmapped_paths().iter().cloned().collect();
                                let out_tmp = scratch.join(format!(
                                    ".gdpr_retry_{}_{}.seg",
                                    std::process::id(),
                                    generate_ulid(now_unix_ms())
                                ));
                                let _out_guard = ScratchFileGuard(out_tmp.clone());
                                let mut writer_opt: Option<StreamingSegmentWriter> = None;
                                let mut total_dropped = 0u64;
                                let mut total_redacted = 0u64;
                                let mut kept_rows = 0u64;
                                let mut min_t: Option<i64> = None;
                                let mut max_t: Option<i64> = None;

                                for s_idx in 0..reader.stripe_count() {
                                    let mut stripe_recs = read_stripe_records(&reader, s_idx)?;
                                    let (d, r) = compiled.apply_to_records(tenant, &mut stripe_recs);
                                    total_dropped += d;
                                    total_redacted += r;
                                    if total_dropped + total_redacted > 0 && writer_opt.is_none() {
                                        let cfg = WriterConfig {
                                            segment_id: record.segment_id.clone(),
                                            tenant_id: tenant.to_string(),
                                            logical_path: Some(record.object_key.clone()),
                                            ..WriterConfig::default()
                                        };
                                        let mut w = StreamingSegmentWriter::create(
                                            &out_tmp,
                                            cfg,
                                            shredded_unmapped.clone(),
                                            false,
                                        )?;
                                        for prev_idx in 0..s_idx {
                                            for rec in read_stripe_records(&reader, prev_idx)? {
                                                kept_rows = kept_rows.saturating_add(1);
                                                min_t = Some(min_t.map_or(
                                                    rec.event_time_ms,
                                                    |m| m.min(rec.event_time_ms),
                                                ));
                                                max_t = Some(max_t.map_or(
                                                    rec.event_time_ms,
                                                    |m| m.max(rec.event_time_ms),
                                                ));
                                                w.push(rec)?;
                                            }
                                        }
                                        writer_opt = Some(w);
                                    }
                                    if let Some(ref mut w) = writer_opt {
                                        for rec in stripe_recs {
                                            kept_rows = kept_rows.saturating_add(1);
                                            min_t = Some(min_t.map_or(
                                                rec.event_time_ms,
                                                |m| m.min(rec.event_time_ms),
                                            ));
                                            max_t = Some(max_t.map_or(
                                                rec.event_time_ms,
                                                |m| m.max(rec.event_time_ms),
                                            ));
                                            w.push(rec)?;
                                        }
                                    }
                                }
                                if total_dropped + total_redacted > 0 {
                                    if kept_rows == 0 {
                                        drop(writer_opt);
                                        gdpr_dropped_all = true;
                                    } else {
                                        let _ = writer_opt
                                            .expect("writer initialized on match")
                                            .finish()?;
                                        bytes = fs::read(&out_tmp)?;
                                        record.row_count = kept_rows;
                                        record.min_event_time_ms =
                                            min_t.unwrap_or(record.min_event_time_ms);
                                        record.max_event_time_ms =
                                            max_t.unwrap_or(record.max_event_time_ms);
                                        record.bytes = bytes.len() as u64;
                                        record.sha256 = hex_encode(&sha256(&bytes));
                                        uploaded_awaiting_registration = false;
                                    }
                                }
                            }
                            SegmentFormat::Parquet => {
                                let pq_tmp = scratch.join(format!(
                                    ".gdpr_retry_in_{}_{}.parquet",
                                    std::process::id(),
                                    generate_ulid(now_unix_ms())
                                ));
                                let _pq_guard = ScratchFileGuard(pq_tmp.clone());
                                fs::write(&pq_tmp, &bytes)?;
                                let mut any_match = false;
                                let stats =
                                    crate::query::gear2_duckdb::stream_cold_parquet_records(
                                        &pq_tmp,
                                        (None, None),
                                        &RbacScope::default(),
                                        Some(crate::storage::live_store::GDPR_COLD_MAX_ROWS),
                                        Some(crate::storage::live_store::GDPR_COLD_MAX_BYTES),
                                        |row| {
                                            let rec = cold_parquet_row_to_ocsf_record(row)?;
                                            if compiled.record_matches(tenant, &rec) {
                                                any_match = true;
                                                return Ok(false);
                                            }
                                            Ok(true)
                                        },
                                    )?;
                                if stats.truncated {
                                    bail!(
                                        "spilled parquet exceeded GDPR decode ceiling; refusing partial replay"
                                    );
                                }
                                if any_match {
                                    let mut recs = Vec::new();
                                    let mut dropped = 0u64;
                                    let mut redacted = 0u64;
                                    let stats2 =
                                        crate::query::gear2_duckdb::stream_cold_parquet_records(
                                            &pq_tmp,
                                            (None, None),
                                            &RbacScope::default(),
                                            Some(crate::storage::live_store::GDPR_COLD_MAX_ROWS),
                                            Some(crate::storage::live_store::GDPR_COLD_MAX_BYTES),
                                            |row| {
                                                let mut single =
                                                    vec![cold_parquet_row_to_ocsf_record(row)?];
                                                let (d, r) =
                                                    compiled.apply_to_records(tenant, &mut single);
                                                dropped += d;
                                                redacted += r;
                                                recs.extend(single);
                                                Ok(true)
                                            },
                                        )?;
                                    if stats2.truncated {
                                        bail!(
                                            "spilled parquet exceeded GDPR decode ceiling; refusing partial replay"
                                        );
                                    }
                                    if dropped + redacted > 0 {
                                        if recs.is_empty() {
                                            gdpr_dropped_all = true;
                                        } else {
                                            record.row_count = recs.len() as u64;
                                            record.min_event_time_ms = recs
                                                .iter()
                                                .map(|r| r.event_time_ms)
                                                .min()
                                                .unwrap_or(record.min_event_time_ms);
                                            record.max_event_time_ms = recs
                                                .iter()
                                                .map(|r| r.event_time_ms)
                                                .max()
                                                .unwrap_or(record.max_event_time_ms);
                                            bytes = serialize_segment_payload(
                                                recs,
                                                &record.segment_id,
                                                tenant,
                                                &record.object_key,
                                                record.format,
                                                &scratch,
                                            )?;
                                            record.bytes = bytes.len() as u64;
                                            record.sha256 = hex_encode(&sha256(&bytes));
                                            uploaded_awaiting_registration = false;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if gdpr_dropped_all {
                    if !spill_wal_refs.is_empty() {
                        record_committed_wal_frames_checked(
                            &self.cfg.local_dir,
                            &self.wal,
                            &self.committed_frames_lock,
                            &spill_wal_refs,
                            &bucket_key,
                        )?;
                        for wref in &spill_wal_refs {
                            committed_frames.insert((
                                wref.file_seq,
                                wref.frame_offset,
                                wref.frame_checksum,
                                bucket_key.0.clone(),
                                bucket_key.1,
                                bucket_key.2,
                                bucket_key.3,
                            ));
                            recovery_plan.committed_spill_frames.push(CommittedWalFrameEntry {
                                file_seq: wref.file_seq,
                                frame_offset: wref.frame_offset,
                                frame_checksum: wref.frame_checksum,
                                tenant_id: bucket_key.0.clone(),
                                class_uid: bucket_key.1,
                                ocsf_version: bucket_key.2,
                                utc_day: bucket_key.3,
                            });
                        }
                    }
                    if is_legacy_without_refs {
                        recovery_plan
                            .committed_legacy_spill_shas
                            .insert(spill_sha256.clone());
                        for id in &legacy_record_ids {
                            recovery_plan
                                .committed_legacy_record_keys
                                .insert(legacy_record_ownership_key(&bucket_key, id));
                        }
                    }
                    self.save_recovery_plan(&recovery_plan)?;
                    // P0-09: NEVER ignore unlink errors when deleting a 100%-erased spill!
                    remove_file_checked(&retry_path)?;
                    remove_file_checked(&meta_path)?;
                    sync_dir_best_effort(&spill_dir);
                    spill_published_or_dropped = true;
                    break;
                }

                if !uploaded_awaiting_registration {
                    if is_legacy_without_refs {
                        // Use deterministic planned tag derived from payload SHA-256 so a crash
                        // after catalog commit and before spill unlink reuses the exact same
                        // `segment_id` (`ON CONFLICT DO NOTHING`)!
                        let cur_sha = hex_encode(&sha256(&bytes));
                        let det_tag = recovery_plan
                            .legacy_spill_segment_ids
                            .get(&spill_sha256)
                            .filter(|_| cur_sha == spill_sha256)
                            .cloned()
                            .unwrap_or_else(|| {
                                format!("spillrec_{}", &cur_sha[..cur_sha.len().min(26)])
                            });
                        // NEW-P1-01: Persist any newly derived deterministic tag (e.g. after GDPR
                        // rescrub changed `cur_sha`) BEFORE PUT so retries and crashes stay pinned.
                        if recovery_plan.legacy_spill_segment_ids.get(&cur_sha) != Some(&det_tag) {
                            recovery_plan
                                .legacy_spill_segment_ids
                                .insert(cur_sha.clone(), det_tag.clone());
                            self.save_recovery_plan(&recovery_plan)?;
                        }
                        let seg_id = format!("seg_{}_{}", self.cfg.node_id, det_tag);
                        let obj_key = build_ingest_object_key(
                            &self.cfg.key_prefix,
                            &self.cfg.node_id,
                            utc_day.saturating_mul(MS_PER_DAY),
                            &det_tag,
                            record.class_uid,
                            record.format,
                        );
                        record.segment_id = seg_id;
                        record.object_key = obj_key.clone();
                        record.object_uri = build_object_uri(&self.cfg.uri_base, &obj_key);
                        record.bytes = bytes.len() as u64;
                        record.sha256 = cur_sha;
                    } else {
                        self.remint_upload_identity(&mut record, utc_day);
                    }
                }

                let published = self
                    .upload_verify_and_register_recovery_segment(
                        &bytes,
                        &mut record,
                        utc_day,
                        &mut uploaded_awaiting_registration,
                        &spill_wal_refs,
                        &bucket_key,
                        &spill_tenant,
                        is_legacy_without_refs,
                        &mut active_extra_rules,
                        &mut compiled_extra_gdpr,
                        &mut gdpr_generation,
                        gdpr_fence,
                    )
                    .await?;
                if !published {
                    continue;
                }

                // Persist durable frame/legacy receipts BEFORE unlinking the spill!
                if !spill_wal_refs.is_empty() {
                    if let Err(err) = record_committed_wal_frames_checked(
                        &self.cfg.local_dir,
                        &self.wal,
                        &self.committed_frames_lock,
                        &spill_wal_refs,
                        &bucket_key,
                    ) {
                        tracing::warn!(
                            node_id = %self.cfg.node_id,
                            segment_id = %record.segment_id,
                            error = %err,
                            "local WAL receipt shard write/sync failed after spill recovery commit"
                        );
                    }
                    for wref in &spill_wal_refs {
                        committed_frames.insert((
                            wref.file_seq,
                            wref.frame_offset,
                            wref.frame_checksum,
                            bucket_key.0.clone(),
                            bucket_key.1,
                            bucket_key.2,
                            bucket_key.3,
                        ));
                        recovery_plan.committed_spill_frames.push(CommittedWalFrameEntry {
                            file_seq: wref.file_seq,
                            frame_offset: wref.frame_offset,
                            frame_checksum: wref.frame_checksum,
                            tenant_id: bucket_key.0.clone(),
                            class_uid: bucket_key.1,
                            ocsf_version: bucket_key.2,
                            utc_day: bucket_key.3,
                        });
                    }
                }
                if is_legacy_without_refs {
                    recovery_plan
                        .committed_legacy_spill_shas
                        .insert(spill_sha256.clone());
                    for id in &legacy_record_ids {
                        recovery_plan
                            .committed_legacy_record_keys
                            .insert(legacy_record_ownership_key(&bucket_key, id));
                    }
                }
                self.save_recovery_plan(&recovery_plan)?;

                // P0-09: NEVER ignore unlink errors after committing a `.retry` spill!
                remove_file_checked(&retry_path)?;
                remove_file_checked(&meta_path)?;
                sync_dir_best_effort(&spill_dir);

                report.segments_flushed += 1;
                report.retry_spills_replayed += 1;
                report.rows_flushed = report.rows_flushed.saturating_add(record.row_count);
                report.bytes_uploaded = report.bytes_uploaded.saturating_add(record.bytes);
                report.flushed_segment_ids.push(record.segment_id.clone());
                let receipt = FlushedSegmentReceipt::from_catalog_record(&record);
                record_flushed_segment_receipt(
                    &self.commit_generation,
                    &self.last_committed_receipt,
                    receipt.clone(),
                );
                report.flushed_segments.push(receipt);
                self.record_committed_metrics(record.row_count, record.bytes);
                if let Some(p) = progress {
                    p.record_segment(record.row_count);
                }
                spill_published_or_dropped = true;
                break;
            }
            if !spill_published_or_dropped {
                bail!(
                    "retry spill {} exhausted GDPR generation fence rescrub retries",
                    retry_path.display()
                );
            }
        }

        // =========================================================================
        // Phase 2b: Stream WAL files chunk-by-chunk (`<= 65,536` rows AND
        // `<= byte_cap` decoded bytes in RAM at any time), skipping EVERY
        // `(wal_ref, bucket_key)` already committed OR owned by a spill in Phase 2a,
        // and flushing chunks with exact per-frame `WalFrameReceipt`s! (P1-04 / NEW-P1-01)
        // =========================================================================
        let mut skipped_committed_rows: u64 = 0;
        if !wal_files.is_empty() {
            let chunk_cap = self.cfg.flush_rows.clamp(1, WAL_RECOVERY_MAX_BUFFERED_ROWS);
            struct RecoveryBucket {
                records: Vec<OcsfRecord>,
                wal_refs: Vec<WalBatchRef>,
                est_bytes: usize,
            }
            let mut buckets: BTreeMap<BucketKey, RecoveryBucket> = BTreeMap::new();
            let mut total_buffered_rows: usize = 0;
            let mut total_buffered_bytes: usize = 0;

            for (seq, path) in &wal_files {
                let path_cl = path.clone();
                let file_seq = *seq;
                let (tx, mut rx) =
                    tokio::sync::mpsc::channel::<(u64, u64, Vec<OcsfRecord>, usize)>(2);
                let reader_task =
                    tokio::task::spawn_blocking(move || -> Result<WalFileStreamSummary> {
                        stream_wal_file_with_frame_info(
                            &path_cl,
                            |frame_offset, frame_checksum, batch, decoded_bytes| {
                                if !batch.is_empty() {
                                    tx.blocking_send((
                                        frame_offset,
                                        frame_checksum,
                                        batch,
                                        decoded_bytes,
                                    ))
                                    .map_err(|_| {
                                        anyhow!("streaming WAL recovery consumer closed")
                                    })?;
                                }
                                Ok(())
                            },
                        )
                    });

                while let Some((frame_offset, frame_checksum, batch, decoded_bytes)) = rx.recv().await
                {
                    if let Some(p) = progress {
                        p.record_wal_frame();
                    }
                    let frame_wref = WalBatchRef {
                        file_seq,
                        frame_offset,
                        frame_checksum,
                    };
                    let avg_row_bytes = (decoded_bytes / batch.len().max(1)).max(1);

                    // Group this single WAL frame's uncommitted, non-spill-owned records by
                    // `BucketKey` so chunk flushes happen cleanly at complete frame boundaries
                    // with exact `WalFrameReceipt`s (P1-04)!
                    let mut frame_by_bucket: BTreeMap<BucketKey, (Vec<OcsfRecord>, usize)> =
                        BTreeMap::new();
                    for rec in batch {
                        let key: BucketKey = (
                            resolve_record_tenant_id(&rec, &self.cfg.tenant_id),
                            rec.class_uid,
                            rec.ocsf_version,
                            event_utc_day_bucket(rec.event_time_ms),
                        );
                        let fk: CommittedFrameKey = (
                            file_seq,
                            frame_offset,
                            frame_checksum,
                            key.0.clone(),
                            key.1,
                            key.2,
                            key.3,
                        );
                        let already_committed = committed_frames.contains(&fk)
                            || spill_owned_frame_buckets.contains(&fk)
                            || (!spill_owned_legacy_records.is_empty()
                                && spill_owned_legacy_records
                                    .contains(&legacy_record_ownership_key(&key, &rec.id)));
                        if already_committed {
                            skipped_committed_rows = skipped_committed_rows.saturating_add(1);
                            continue;
                        }
                        let row_bytes = avg_row_bytes.max(rec.wire_bytes).max(1);
                        let entry = frame_by_bucket
                            .entry(key)
                            .or_insert_with(|| (Vec::new(), 0));
                        entry.0.push(rec);
                        entry.1 = entry.1.saturating_add(row_bytes);
                    }

                    for (key, (mut frame_recs, frame_bytes)) in frame_by_bucket {
                        // If adding this frame would push an existing buffered bucket past
                        // `chunk_cap` or `byte_cap`, flush the existing bucket FIRST while all of
                        // its `wal_refs` are 100% complete!
                        let existing_would_overflow = buckets.get(&key).is_some_and(|b| {
                            !b.records.is_empty()
                                && (b.records.len().saturating_add(frame_recs.len()) > chunk_cap
                                    || b.est_bytes.saturating_add(frame_bytes) > byte_cap)
                        });
                        if existing_would_overflow {
                            if let Some(existing) = buckets.remove(&key) {
                                total_buffered_rows =
                                    total_buffered_rows.saturating_sub(existing.records.len());
                                total_buffered_bytes =
                                    total_buffered_bytes.saturating_sub(existing.est_bytes);
                                self.flush_recovery_chunk(
                                    key.clone(),
                                    existing.records,
                                    existing.wal_refs,
                                    &mut committed_frames,
                                    &mut active_extra_rules,
                                    &mut compiled_extra_gdpr,
                                    &mut gdpr_generation,
                                    gdpr_fence,
                                    progress,
                                    &mut report,
                                )
                                .await?;
                            }
                        }

                        // Sub-frame split handling (P1-04): if a single WAL frame for this bucket
                        // exceeds `chunk_cap`, flush any existing buffered bucket first, then
                        // publish each `<= chunk_cap` sub-chunk deterministically (`walrec_<sha>`)
                        // and attach `frame_wref` ONLY on the FINAL sub-chunk of this frame so a
                        // crash mid-frame never prematurely marks the frame complete!
                        if frame_recs.len() > chunk_cap {
                            if let Some(existing) = buckets.remove(&key) {
                                total_buffered_rows =
                                    total_buffered_rows.saturating_sub(existing.records.len());
                                total_buffered_bytes =
                                    total_buffered_bytes.saturating_sub(existing.est_bytes);
                                self.flush_recovery_chunk(
                                    key.clone(),
                                    existing.records,
                                    existing.wal_refs,
                                    &mut committed_frames,
                                    &mut active_extra_rules,
                                    &mut compiled_extra_gdpr,
                                    &mut gdpr_generation,
                                    gdpr_fence,
                                    progress,
                                    &mut report,
                                )
                                .await?;
                            }
                            while !frame_recs.is_empty() {
                                let (sub_chunk, is_final) = if frame_recs.len() > chunk_cap {
                                    let tail = frame_recs.split_off(chunk_cap);
                                    (std::mem::replace(&mut frame_recs, tail), false)
                                } else {
                                    (std::mem::take(&mut frame_recs), true)
                                };
                                let sub_rows = sub_chunk.len();
                                let peak_rows = total_buffered_rows.saturating_add(sub_rows);
                                if peak_rows > report.peak_buffered_rows {
                                    report.peak_buffered_rows = peak_rows;
                                }
                                let sub_refs = if is_final {
                                    vec![frame_wref]
                                } else {
                                    Vec::new()
                                };
                                self.flush_recovery_chunk(
                                    key.clone(),
                                    sub_chunk,
                                    sub_refs,
                                    &mut committed_frames,
                                    &mut active_extra_rules,
                                    &mut compiled_extra_gdpr,
                                    &mut gdpr_generation,
                                    gdpr_fence,
                                    progress,
                                    &mut report,
                                )
                                .await?;
                            }
                            continue;
                        }

                        // Normal case: whole frame fits in bucket; append + record `frame_wref`!
                        let added_rows = frame_recs.len();
                        let (bucket_len, this_bucket_bytes) = {
                            let b = buckets.entry(key.clone()).or_insert_with(|| RecoveryBucket {
                                records: Vec::new(),
                                wal_refs: Vec::new(),
                                est_bytes: 0,
                            });
                            b.records.extend(frame_recs);
                            b.wal_refs.push(frame_wref);
                            b.est_bytes = b.est_bytes.saturating_add(frame_bytes);
                            (b.records.len(), b.est_bytes)
                        };
                        total_buffered_rows = total_buffered_rows.saturating_add(added_rows);
                        if total_buffered_rows > report.peak_buffered_rows {
                            report.peak_buffered_rows = total_buffered_rows;
                        }
                        total_buffered_bytes = total_buffered_bytes.saturating_add(frame_bytes);
                        if total_buffered_bytes > report.peak_buffered_bytes {
                            report.peak_buffered_bytes = total_buffered_bytes;
                        }

                        if bucket_len >= chunk_cap || this_bucket_bytes >= byte_cap {
                            if let Some(b) = buckets.remove(&key) {
                                total_buffered_rows =
                                    total_buffered_rows.saturating_sub(b.records.len());
                                total_buffered_bytes =
                                    total_buffered_bytes.saturating_sub(b.est_bytes);
                                self.flush_recovery_chunk(
                                    key,
                                    b.records,
                                    b.wal_refs,
                                    &mut committed_frames,
                                    &mut active_extra_rules,
                                    &mut compiled_extra_gdpr,
                                    &mut gdpr_generation,
                                    gdpr_fence,
                                    progress,
                                    &mut report,
                                )
                                .await?;
                            }
                        } else if total_buffered_rows >= chunk_cap
                            || total_buffered_bytes >= byte_cap
                        {
                            let by_bytes = total_buffered_bytes >= byte_cap;
                            if let Some(largest_key) = buckets
                                .iter()
                                .max_by_key(|(_, b)| {
                                    if by_bytes {
                                        b.est_bytes
                                    } else {
                                        b.records.len()
                                    }
                                })
                                .map(|(k, _)| k.clone())
                            {
                                if let Some(b) = buckets.remove(&largest_key) {
                                    total_buffered_rows =
                                        total_buffered_rows.saturating_sub(b.records.len());
                                    total_buffered_bytes =
                                        total_buffered_bytes.saturating_sub(b.est_bytes);
                                    self.flush_recovery_chunk(
                                        largest_key,
                                        b.records,
                                        b.wal_refs,
                                        &mut committed_frames,
                                        &mut active_extra_rules,
                                        &mut compiled_extra_gdpr,
                                        &mut gdpr_generation,
                                        gdpr_fence,
                                        progress,
                                        &mut report,
                                    )
                                    .await?;
                                }
                            }
                        }
                    }
                }

                let summary = reader_task
                    .await
                    .context("join streaming WAL file reader task")??;
                if !need_prescan {
                    if summary.has_mid_file_corruption || summary.corrupt_frames > 0 {
                        report.wal_corrupt_frames = report
                            .wal_corrupt_frames
                            .saturating_add(summary.corrupt_frames);
                        suspect_wal_files.push((*seq, path.clone(), summary.corrupt_frames));
                        let msg = format!(
                            "WAL file {} (seq={}) had {} non-tail corrupt frame(s) (salvaged {} valid frame(s)); preserving WAL in quarantine and replaying spills",
                            path.display(),
                            seq,
                            summary.corrupt_frames,
                            summary.frames_read
                        );
                        tracing::error!(
                            node_id = %self.cfg.node_id,
                            path = %path.display(),
                            seq = *seq,
                            corrupt_frames = summary.corrupt_frames,
                            frames_salvaged = summary.frames_read,
                            "{msg}"
                        );
                        report.recovery_unhealthy_reasons.push(msg);
                    } else {
                        clean_wal_seqs.insert(*seq);
                        if summary.truncated_tail {
                            report.truncated_tail_frames =
                                report.truncated_tail_frames.saturating_add(1);
                            tracing::warn!(
                                node_id = %self.cfg.node_id,
                                path = %path.display(),
                                seq = *seq,
                                frames_read = summary.frames_read,
                                valid_bytes = summary.valid_bytes,
                                "Multi-VM WAL recovery tolerated genuine torn trailing frame"
                            );
                        }
                    }
                }
            }

            // Drain any remaining partial buckets with their complete `wal_refs`.
            for (key, b) in buckets {
                if b.records.is_empty() {
                    continue;
                }
                self.flush_recovery_chunk(
                    key,
                    b.records,
                    b.wal_refs,
                    &mut committed_frames,
                    &mut active_extra_rules,
                    &mut compiled_extra_gdpr,
                    &mut gdpr_generation,
                    gdpr_fence,
                    progress,
                    &mut report,
                )
                .await?;
            }
        }

        // =========================================================================
        // Phase 2c: Unlink ALL `CoveredByCleanWal` spills BEFORE pruning WAL files
        // or retiring receipts! (NEW-P1-01 crash ordering invariant: a crash after
        // WAL prune and before spill unlink is now IMPOSSIBLE, and a crash before
        // spill unlink still finds the WAL + durable catalog receipts intact!)
        // =========================================================================
        if !covered_by_clean_wal_spills.is_empty() {
            for (retry_path, meta_path) in covered_by_clean_wal_spills {
                remove_file_checked(&retry_path)?;
                remove_file_checked(&meta_path)?;
            }
            sync_dir_best_effort(&spill_dir);
        }

        // =========================================================================
        // Phase 2d: Prune clean WAL files strictly before `first_suspect_seq`,
        // quarantine suspect WAL files, retire receipts ONLY for pruned seqs, and
        // clear `.recovery_plan.json` once WAL cleanup completes!
        // =========================================================================
        if !wal_files.is_empty() {
            let first_suspect_seq = suspect_wal_files.iter().map(|(s, _, _)| *s).min();
            let prunable_seqs: Vec<u64> = wal_files
                .iter()
                .map(|(s, _)| *s)
                .filter(|s| first_suspect_seq.is_none_or(|cut| *s < cut))
                .collect();
            if let Some(&max_prunable) = prunable_seqs.last() {
                if let Some(ref wal) = self.wal {
                    report.wal_files_pruned += wal.delete_wal_files_up_to(max_prunable)?;
                } else {
                    for (seq, path) in &wal_files {
                        if *seq <= max_prunable {
                            remove_file_checked(path)?;
                            report.wal_files_pruned += 1;
                        }
                    }
                }
            }
            let mut all_suspect_quarantined = true;
            for (seq, path, _corrupt_cnt) in &suspect_wal_files {
                if let Some(ref wal) = self.wal {
                    match wal.quarantine_wal_file_seq(*seq) {
                        Ok(Some(dest)) => {
                            report.wal_files_quarantined += 1;
                            tracing::error!(
                                node_id = %self.cfg.node_id,
                                seq = *seq,
                                quarantine = %dest.display(),
                                "Quarantined damaged Multi-VM WAL file instead of pruning"
                            );
                        }
                        Ok(None) => {}
                        Err(err) => {
                            all_suspect_quarantined = false;
                            let msg = format!(
                                "Failed quarantining damaged Multi-VM WAL file {} (seq={seq}): {err}",
                                path.display()
                            );
                            tracing::error!(
                                node_id = %self.cfg.node_id,
                                seq = *seq,
                                path = %path.display(),
                                error = %err,
                                "{msg}"
                            );
                            report.recovery_unhealthy_reasons.push(msg);
                        }
                    }
                } else {
                    let qdir = wal_dir.join(WAL_QUARANTINE_DIR_NAME);
                    if let Err(err) = fs::create_dir_all(&qdir) {
                        all_suspect_quarantined = false;
                        report.recovery_unhealthy_reasons.push(format!(
                            "Failed creating WAL quarantine dir {}: {err}",
                            qdir.display()
                        ));
                        continue;
                    }
                    let orig_name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("wal_corrupt.zst");
                    let mut dest = qdir.join(orig_name);
                    if dest.exists() {
                        dest = qdir.join(format!("{orig_name}.q{}", now_unix_ms()));
                    }
                    match fs::rename(path, &dest) {
                        Ok(()) => {
                            sync_dir_best_effort(&qdir);
                            sync_dir_best_effort(&wal_dir);
                            report.wal_files_quarantined += 1;
                        }
                        Err(err) => {
                            all_suspect_quarantined = false;
                            report.recovery_unhealthy_reasons.push(format!(
                                "Failed quarantining damaged Multi-VM WAL file {}: {err}",
                                path.display()
                            ));
                        }
                    }
                }
            }
            if skipped_committed_rows > 0 {
                tracing::info!(
                    node_id = %self.cfg.node_id,
                    skipped_committed_rows,
                    replayed_rows = report.rows_flushed,
                    "Multi-VM WAL recovery skipped already-committed / spill-owned frame buckets (zero duplicates)"
                );
            }
            if !prunable_seqs.is_empty() {
                self.clear_committed_wal_frames(&prunable_seqs);
                // P1-04 + P0-03: retire durable catalog WAL frame receipts ONLY for WAL seqs
                // that were actually pruned (never for quarantined/suspect WAL files).
                if let Err(err) = self
                    .catalog
                    .retire_wal_frame_receipts(&self.cfg.node_id, &prunable_seqs)
                    .await
                {
                    tracing::warn!(
                        node_id = %self.cfg.node_id,
                        prunable_seqs = ?prunable_seqs,
                        error = %err,
                        "failed retiring catalog WAL frame receipts after recovery WAL prune"
                    );
                }
            }
            // Clear `.recovery_plan.json` ONLY when no suspect WAL files remain unquarantined in
            // top-level `wal/` and no WAL files after `first_suspect_seq` remain unpruned!
            let remaining_top_level_wal = first_suspect_seq.is_some_and(|cut| {
                wal_files
                    .iter()
                    .any(|(s, _)| *s > cut && !suspect_wal_files.iter().any(|(ss, _, _)| ss == s))
            });
            if all_suspect_quarantined && !remaining_top_level_wal {
                self.save_recovery_plan(&PersistedRecoveryPlan::default())?;
            }
        } else {
            if !committed_frames.is_empty() {
                self.clear_committed_wal_frames(&[]);
            }
            // No top-level WAL files left -> safe to clear recovery plan!
            self.save_recovery_plan(&PersistedRecoveryPlan::default())?;
        }

        // =========================================================================
        // Phase 2e: Persistent quarantine health check across restarts (P1-25)!
        // Rescan BOTH `wal/quarantine/` AND `retry_spill/quarantine/` so a second
        // boot with unresolved files in either subdirectory STILL reports unhealthy!
        // =========================================================================
        let persisted_quarantine_reasons =
            scan_unresolved_quarantine_reasons_in_dir(&self.cfg.local_dir);
        for reason in persisted_quarantine_reasons {
            if !report.recovery_unhealthy_reasons.contains(&reason) {
                report.recovery_unhealthy_reasons.push(reason);
            }
        }

        if let Ok(mut u) = self.recovery_unhealthy.lock() {
            if report.recovery_unhealthy_reasons.is_empty() {
                *u = None;
            } else {
                *u = Some(report.recovery_unhealthy_reasons.join("; "));
            }
        }
        self.refresh_disk_pressure();
        self.populate_commit_snapshot(&mut report);
        Ok(report)
    }

    /// Clean up empty trailing WAL files on clean graceful shutdown after `flush_ready(true)`.
    pub fn cleanup_wal_on_shutdown(&self) -> Result<usize> {
        if self.pending_retry_count() > 0
            || self.buffered_row_count() > 0
            || self.failed_seal_count() > 0
        {
            return Ok(0);
        }
        self.cleanup_retry_spill_dir();
        if let Some(ref wal) = self.wal {
            let removed = wal.cleanup_on_clean_shutdown()?;
            let wal_bytes = wal.total_wal_bytes();
            if removed > 0 || wal_bytes == 0 {
                if let Ok(_guard) = self.committed_frames_lock.lock() {
                    let wal_dir = self.cfg.local_dir.join(WAL_DIR_NAME);
                    sweep_committed_frames_shards_locked(&wal_dir, &[], wal_bytes == 0);
                }
            }
            Ok(removed)
        } else {
            Ok(0)
        }
    }

    fn seal_bucket_with_id(
        &self,
        tenant_id: &str,
        class_uid: u32,
        ocsf_version: OcsfVersion,
        utc_day: i64,
        bucket: BufferedBucket,
        deterministic_tag: Option<&str>,
    ) -> Result<PendingUpload> {
        seal_bucket_with_cfg(
            &self.cfg,
            tenant_id,
            class_uid,
            ocsf_version,
            utc_day,
            bucket,
            deterministic_tag,
        )
    }

    /// Mint a brand-new ULID, `segment_id`, `object_key`, `object_uri`, and `created_at_ms` for
    /// a confirmed pre-registration upload/HEAD failure retry so stale blobs from prior failed
    /// uploads can NEVER alias a newly committed segment during `DistributedCompactorGc::sweep_orphans`.
    fn remint_upload_identity(&self, record: &mut CatalogSegmentRecord, utc_day: i64) {
        remint_upload_identity_with_cfg(&self.cfg, record, utc_day);
    }

    #[allow(dead_code)]
    async fn upload_verify_and_register(
        &self,
        bytes: &[u8],
        record: &mut CatalogSegmentRecord,
        utc_day: i64,
        uploaded_awaiting_registration: &mut bool,
    ) -> Result<()> {
        upload_verify_and_register_detached(
            &self.cfg,
            &self.store,
            &self.catalog,
            bytes,
            record,
            utc_day,
            uploaded_awaiting_registration,
        )
        .await
    }

    async fn upload_verify_and_register_with_wal_receipts(
        &self,
        bytes: &[u8],
        record: &mut CatalogSegmentRecord,
        utc_day: i64,
        uploaded_awaiting_registration: &mut bool,
        wal_refs: &[WalBatchRef],
        bucket_key: &BucketKey,
    ) -> Result<()> {
        upload_verify_and_register_with_wal_receipts_detached(
            &self.cfg,
            &self.store,
            &self.catalog,
            bytes,
            record,
            utc_day,
            uploaded_awaiting_registration,
            wal_refs,
            bucket_key,
        )
        .await
    }

    /// Apply active GDPR rules to rows about to be sealed; `true` when anything changed.
    fn gdpr_filter(&self, tenant_id: &str, records: &mut Vec<OcsfRecord>) -> bool {
        let compiled = self.gdpr_rules.current();
        if compiled.is_empty() {
            return false;
        }
        let tenant = match tenant_id.trim() {
            "" => "default",
            t => t,
        };
        let (dropped, redacted) = compiled.apply_to_records(tenant, records);
        dropped + redacted > 0
    }

    /// Local-only GDPR memtable/WAL scrub for Multi-VM HPA background acknowledgement: records
    /// the rule locally, flushes this pod's buffered memtable + WAL through it, verifies local WAL
    /// holds zero matching records, and cleans up the local rule once verified (leaving shared
    /// object-store catalog rewriting to the authoritative `gdpr_erase` coordinator pass).
    pub async fn flush_local_for_gdpr_rule(&self, mut rule: GdprErasureRule) -> Result<()> {
        if rule.created_at_ms <= 0 {
            rule.created_at_ms = now_unix_ms();
        }
        rule.rule_id = rule.to_persisted().rule_id;
        append_gdpr_erasure_rule(&self.cfg.local_dir, rule.clone())?;
        let mut report = GdprPurgeReport::default();
        self.flush_ready_with_gdpr_retry_scrub(true, std::slice::from_ref(&rule))
            .await
            .context("flush local buffer and sealed retries through GDPR rule")?;
        let queued = self.pending_retry_count();
        if queued > 0 {
            anyhow::bail!(
                "{queued} failed upload(s) remain queued on this ingest node during local GDPR scrub"
            );
        }
        let compiled_local = crate::storage::live_store::CompiledGdprRules::compile_for_dir(
            std::slice::from_ref(&rule),
            &self.cfg.local_dir,
        );
        if compiled_local.keyed_without_key > 0 {
            anyhow::bail!(
                "{} keyed GDPR rule(s) cannot be evaluated because the receipt key is unavailable",
                compiled_local.keyed_without_key
            );
        }
        crate::storage::live_store::verify_gdpr_wal_clean(
            &self.cfg.local_dir,
            &compiled_local,
            &mut report,
        );
        if !report.errors.is_empty() {
            anyhow::bail!(
                "local WAL GDPR verification failed: {}",
                report.errors.join("; ")
            );
        }
        // P0-09 Part B: scrub this node's attached native OTel store (RAM, WAL, and local
        // span/metric segments) BEFORE acknowledging the pending GDPR job!
        if let Some(otel) = self.otel_store.lock().ok().and_then(|g| g.clone()) {
            let eff_tenant = {
                let t = rule.tenant_id.trim();
                if t.is_empty() { DEFAULT_TENANT_ID } else { t }.to_string()
            };
            let rule_cl = rule.clone();
            let key_dir = self.cfg.local_dir.clone();
            let otel_rep = tokio::task::spawn_blocking(move || {
                otel.gdpr_erase_tenant_with_key_dir(
                    &eff_tenant,
                    std::slice::from_ref(&rule_cl),
                    &key_dir,
                )
            })
            .await
            .context("join local OTel GDPR scrub task")?
            .context("local OTel GDPR scrub failed")?;
            if !otel_rep.verified_clean || !otel_rep.errors.is_empty() {
                anyhow::bail!(
                    "local native OTel GDPR erasure incomplete (verified_clean={}): {}",
                    otel_rep.verified_clean,
                    otel_rep.errors.join("; ")
                );
            }
        }
        // Clean up the per-pod local rule entry once local memtable + WAL are verified clean so
        // non-coordinator HPA pods never accumulate unkeyed `subject_sha256` digests on disk or
        // degrade flush performance. The authoritative `gdpr_erase` coordinator re-appends the
        // rule on its own local dir before rewriting shared object storage and recording a receipt.
        crate::storage::live_store::remove_gdpr_erasure_rule(&self.cfg.local_dir, &rule.rule_id)
            .context("remove verified local GDPR rule")?;
        Ok(())
    }

    /// Scrub a single sealed retry-queue item (`.seg` or `.parquet`) in place against `compiled`.
    /// Returns `Ok(false)` when every record in the segment belonged to erased subject(s) and the
    /// segment should be dropped, `Ok(true)` when surviving/rewritten, or `Err` on any I/O/decode
    /// failure (leaving `item` untouched so the caller can losslessly restore it for PVC spill).
    fn scrub_retry_item_for_gdpr_in_place(
        &self,
        item: &mut PendingUpload,
        compiled: &crate::storage::live_store::CompiledGdprRules,
        scratch: &Path,
    ) -> Result<bool> {
        let tenant = item
            .record
            .tenant_ids
            .first()
            .map(String::as_str)
            .unwrap_or(DEFAULT_TENANT_ID)
            .to_string();
        if !compiled.has_tenant(&tenant) {
            return Ok(true);
        }
        let bytes = item
            .payload
            .load_bytes_verified(&item.record.sha256)
            .context("load and verify sealed retry segment bytes for drain GDPR scrub")?;
        fs::create_dir_all(scratch)?;

        match item.record.format {
            SegmentFormat::Seg => {
                let in_tmp = scratch.join(format!(
                    ".gdpr_drain_in_{}_{}.seg",
                    std::process::id(),
                    generate_ulid(now_unix_ms())
                ));
                let _in_guard = ScratchFileGuard(in_tmp.clone());
                fs::write(&in_tmp, &bytes)?;
                let reader = SegmentReader::open_local(&in_tmp)?;
                let shredded_unmapped: HashSet<String> =
                    reader.shredded_unmapped_paths().iter().cloned().collect();
                let out_tmp = scratch.join(format!(
                    ".gdpr_drain_out_{}_{}.seg",
                    std::process::id(),
                    generate_ulid(now_unix_ms())
                ));
                let _out_guard = ScratchFileGuard(out_tmp.clone());
                let mut writer_opt: Option<StreamingSegmentWriter> = None;
                let mut bhd_acc_opt: Option<
                    crate::storage::behavior_ledger::BehaviorDeltaAccumulator,
                > = None;
                let orig_bhd_meta: Option<(u64, bool)> = item
                    .behavior_delta
                    .as_ref()
                    .filter(|_| {
                        !crate::storage::writer::is_prevalence_excluded_class(item.record.class_uid)
                    })
                    .map(|d| (d.erasure_generation, d.learn_only));
                let mut total_dropped = 0u64;
                let mut total_redacted = 0u64;
                let mut kept_rows = 0u64;
                let mut min_t: Option<i64> = None;
                let mut max_t: Option<i64> = None;

                for s_idx in 0..reader.stripe_count() {
                    let mut stripe_recs = read_stripe_records(&reader, s_idx)?;
                    let (d, r) = compiled.apply_to_records(&tenant, &mut stripe_recs);
                    total_dropped += d;
                    total_redacted += r;
                    if total_dropped + total_redacted > 0 && writer_opt.is_none() {
                        let wcfg = WriterConfig {
                            segment_id: item.record.segment_id.clone(),
                            tenant_id: tenant.clone(),
                            logical_path: Some(item.record.object_key.clone()),
                            ..WriterConfig::default()
                        };
                        let mut w = StreamingSegmentWriter::create(
                            &out_tmp,
                            wcfg,
                            shredded_unmapped.clone(),
                            false,
                        )?;
                        let bhl_defs_retry = self.baseline_definitions_snapshot();
                        let mut acc_opt = orig_bhd_meta.map(|(egen, lo)| {
                            let acc = crate::storage::behavior_ledger::BehaviorDeltaAccumulator::new(
                                tenant.clone(),
                                crate::sizing::resolved_behavior_ledger_budget(),
                                egen,
                            )
                            .with_learn_only(lo);
                            if let Some(d) = bhl_defs_retry {
                                acc.with_baseline_definitions(d)
                            } else {
                                acc
                            }
                        });
                        for prev_s in 0..s_idx {
                            for pr in read_stripe_records(&reader, prev_s)? {
                                kept_rows = kept_rows.saturating_add(1);
                                min_t = Some(
                                    min_t.map_or(pr.event_time_ms, |m| m.min(pr.event_time_ms)),
                                );
                                max_t = Some(
                                    max_t.map_or(pr.event_time_ms, |m| m.max(pr.event_time_ms)),
                                );
                                if let Some(ref mut acc) = acc_opt {
                                    if let Some(root) = pr.payload.as_object() {
                                        acc.observe_record_root(&pr, root);
                                    }
                                }
                                w.push(pr)?;
                            }
                        }
                        bhd_acc_opt = acc_opt;
                        writer_opt = Some(w);
                    }
                    if let Some(ref mut w) = writer_opt {
                        for rec in stripe_recs {
                            kept_rows = kept_rows.saturating_add(1);
                            min_t = Some(
                                min_t.map_or(rec.event_time_ms, |m| m.min(rec.event_time_ms)),
                            );
                            max_t = Some(
                                max_t.map_or(rec.event_time_ms, |m| m.max(rec.event_time_ms)),
                            );
                            if let Some(ref mut acc) = bhd_acc_opt {
                                if let Some(root) = rec.payload.as_object() {
                                    acc.observe_record_root(&rec, root);
                                }
                            }
                            w.push(rec)?;
                        }
                    }
                }

                if let Some(w) = writer_opt {
                    if kept_rows == 0 {
                        item.payload.remove_spill_file_checked()?;
                        return Ok(false);
                    }
                    w.finish()?;
                    let new_bytes = fs::read(&out_tmp)?;
                    item.record.bytes = new_bytes.len() as u64;
                    item.record.row_count = kept_rows;
                    item.record.sha256 = hex_encode(&sha256(&new_bytes));
                    if let Some(lo) = min_t {
                        item.record.min_event_time_ms = lo;
                    }
                    if let Some(hi) = max_t {
                        item.record.max_event_time_ms = hi;
                    }
                    item.uploaded_awaiting_registration = false;
                    // Rebuild `item.behavior_delta` from surviving `kept_rows` instead of dropping
                    // it so non-erased subjects never lose behavioral telemetry during GDPR scrubs!
                    item.behavior_delta = bhd_acc_opt
                        .map(|acc| acc.finish(&item.record.segment_id))
                        .filter(|d| !d.is_empty());
                    item.dhcp_identity_sidecar = None;
                    item.payload.remove_spill_file_checked()?;
                    item.payload = PendingPayload::InMemory(new_bytes);
                }
            }
            SegmentFormat::Parquet => {
                let in_tmp = scratch.join(format!(
                    ".gdpr_drain_in_{}_{}.parquet",
                    std::process::id(),
                    generate_ulid(now_unix_ms())
                ));
                let _in_guard = ScratchFileGuard(in_tmp.clone());
                fs::write(&in_tmp, &bytes)?;
                let mut any_match = false;
                let stats = crate::query::gear2_duckdb::stream_cold_parquet_records(
                    &in_tmp,
                    (None, None),
                    &RbacScope::default(),
                    Some(crate::storage::live_store::GDPR_COLD_MAX_ROWS),
                    Some(crate::storage::live_store::GDPR_COLD_MAX_BYTES),
                    |row| {
                        let rec = cold_parquet_row_to_ocsf_record(row)?;
                        if compiled.record_matches(&tenant, &rec) {
                            any_match = true;
                            return Ok(false);
                        }
                        Ok(true)
                    },
                )?;
                if stats.truncated {
                    bail!(
                        "sealed parquet retry exceeded GDPR decode ceiling; refusing partial drain scrub"
                    );
                }
                if any_match {
                    let mut recs = Vec::new();
                    let mut dropped = 0u64;
                    let mut redacted = 0u64;
                    let stats2 = crate::query::gear2_duckdb::stream_cold_parquet_records(
                        &in_tmp,
                        (None, None),
                        &RbacScope::default(),
                        Some(crate::storage::live_store::GDPR_COLD_MAX_ROWS),
                        Some(crate::storage::live_store::GDPR_COLD_MAX_BYTES),
                        |row| {
                            let mut single = vec![cold_parquet_row_to_ocsf_record(row)?];
                            let (d, r) = compiled.apply_to_records(&tenant, &mut single);
                            dropped += d;
                            redacted += r;
                            recs.extend(single);
                            Ok(true)
                        },
                    )?;
                    if stats2.truncated {
                        bail!(
                            "sealed parquet retry exceeded GDPR decode ceiling; refusing partial drain scrub"
                        );
                    }
                    if dropped + redacted > 0 {
                        if recs.is_empty() {
                            item.payload.remove_spill_file_checked()?;
                            return Ok(false);
                        }
                        let new_row_count = recs.len() as u64;
                        let new_min = recs
                            .iter()
                            .map(|r| r.event_time_ms)
                            .min()
                            .unwrap_or(item.record.min_event_time_ms);
                        let new_max = recs
                            .iter()
                            .map(|r| r.event_time_ms)
                            .max()
                            .unwrap_or(item.record.max_event_time_ms);
                        let bhl_defs_retry_pq = self.baseline_definitions_snapshot();
                        let rebuilt_bhd = item
                            .behavior_delta
                            .as_ref()
                            .filter(|_| {
                                !crate::storage::writer::is_prevalence_excluded_class(
                                    item.record.class_uid,
                                )
                            })
                            .map(|orig| {
                                crate::storage::behavior_ledger::build_behavior_delta_from_records_with_defs(
                                    &item.record.segment_id,
                                    &tenant,
                                    &recs,
                                    crate::sizing::resolved_behavior_ledger_budget(),
                                    orig.erasure_generation,
                                    orig.learn_only,
                                    bhl_defs_retry_pq,
                                )
                            })
                            .filter(|d| !d.is_empty());
                        let new_bytes = serialize_segment_payload(
                            recs,
                            &item.record.segment_id,
                            &tenant,
                            &item.record.object_key,
                            item.record.format,
                            scratch,
                        )?;
                        item.record.row_count = new_row_count;
                        item.record.min_event_time_ms = new_min;
                        item.record.max_event_time_ms = new_max;
                        item.record.bytes = new_bytes.len() as u64;
                        item.record.sha256 = hex_encode(&sha256(&new_bytes));
                        item.uploaded_awaiting_registration = false;
                        item.behavior_delta = rebuilt_bhd;
                        item.dhcp_identity_sidecar = None;
                        item.payload.remove_spill_file_checked()?;
                        item.payload = PendingPayload::InMemory(new_bytes);
                    }
                }
            }
        }
        Ok(true)
    }

    fn restore_retry_queue(&self, items: Vec<PendingUpload>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.retry_queue.extend(items);
        let mut in_mem_bytes = 0usize;
        let mut spilled_count = 0usize;
        for p in &guard.retry_queue {
            match &p.payload {
                PendingPayload::InMemory(b) => {
                    in_mem_bytes = in_mem_bytes.saturating_add(b.len());
                }
                PendingPayload::SpilledToDisk { .. } => spilled_count += 1,
            }
        }
        guard.retry_queue_in_memory_bytes = in_mem_bytes;
        guard.retry_queue_spilled_count = spilled_count;
    }

    /// Scrub ONLY already-sealed retry-queue entries (`.seg` and `.parquet`) against
    /// `extra_gdpr_rules` without touching live `guard.buckets` accounting (callers holding
    /// `in_flight_barrier.write()` + `take_lock` invoke this before `flush_ready` filters live
    /// buckets via `gdpr_filter` under `BucketAccountingGuard`). Strictly fail-closed AND lossless.
    fn scrub_retry_queue_for_gdpr(&self, extra_gdpr_rules: &[GdprErasureRule]) -> Result<()> {
        if extra_gdpr_rules.is_empty() {
            return Ok(());
        }
        let compiled = crate::storage::live_store::CompiledGdprRules::compile_for_dir(
            extra_gdpr_rules,
            &self.cfg.local_dir,
        );
        if compiled.keyed_without_key > 0 {
            anyhow::bail!(
                "refusing retry-queue GDPR scrub: {} keyed GDPR rule(s) active but gdpr_receipt.key is unavailable",
                compiled.keyed_without_key
            );
        }
        let pending_items: Vec<PendingUpload> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.retry_queue.is_empty() {
                return Ok(());
            }
            guard.retry_queue_in_memory_bytes = 0;
            guard.retry_queue_spilled_count = 0;
            std::mem::take(&mut guard.retry_queue)
        };
        let scratch = self.cfg.local_dir.join(".gdpr_scratch");
        let mut surviving: Vec<PendingUpload> = Vec::with_capacity(pending_items.len());
        let mut iter = pending_items.into_iter();
        while let Some(mut item) = iter.next() {
            match self.scrub_retry_item_for_gdpr_in_place(&mut item, &compiled, &scratch) {
                Ok(true) => surviving.push(item),
                Ok(false) => {
                    // Every row in this sealed retry segment belonged to erased subject(s): commit
                    // its WAL frames and ack its WAL seqs so sealed WAL files holding the erased
                    // subject are pruned immediately and `verify_gdpr_wal_clean` succeeds!
                    self.record_committed_wal_frames(&item.wal_refs, &item.bucket_key);
                    if let Err(err) = self.ack_wal_seqs(&item.wal_seqs) {
                        surviving.extend(iter);
                        self.restore_retry_queue(surviving);
                        return Err(err);
                    }
                }
                Err(err) => {
                    surviving.push(item);
                    surviving.extend(iter);
                    self.restore_retry_queue(surviving);
                    return Err(err);
                }
            }
        }
        self.restore_retry_queue(surviving);
        Ok(())
    }

    /// Scrub in-memory buffered buckets and already-sealed retry queue entries (both `.seg` and
    /// `.parquet`) against `extra_gdpr_rules` (loaded fresh from PostgreSQL right before final
    /// `SIGTERM` drain) so a draining pod can never upload erased PII to shared object storage
    /// after the API marked a GDPR job done.
    ///
    /// Strictly fail-closed AND lossless: on any I/O or decode error, restores every surviving
    /// plus unvisited retry item back into `retry_queue` before returning `Err` so the caller's
    /// `spill_in_memory_retries_to_disk()` preserves every segment on the retained PVC.
    pub fn scrub_in_memory_state_for_gdpr(&self, extra_gdpr_rules: &[GdprErasureRule]) -> Result<()> {
        if extra_gdpr_rules.is_empty() {
            return Ok(());
        }
        let compiled = crate::storage::live_store::CompiledGdprRules::compile_for_dir(
            extra_gdpr_rules,
            &self.cfg.local_dir,
        );
        if compiled.keyed_without_key > 0 {
            anyhow::bail!(
                "refusing drain GDPR scrub: {} keyed GDPR rule(s) active but gdpr_receipt.key is unavailable",
                compiled.keyed_without_key
            );
        }

        // 1. Scrub buffered memtable buckets in-place under lock (safe on shutdown drain).
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut empty_keys = Vec::new();
            for (key, bucket) in &mut guard.buckets {
                if !compiled.has_tenant(&key.0) {
                    continue;
                }
                let (dropped, redacted) = compiled.apply_to_records(&key.0, &mut bucket.records);
                if dropped + redacted > 0 {
                    bucket.est_heap_bytes = bucket
                        .records
                        .iter()
                        .map(|r| r.wire_bytes.max(128))
                        .sum();
                    if bucket.records.is_empty() {
                        empty_keys.push(key.clone());
                    }
                }
            }
            for k in empty_keys {
                guard.buckets.remove(&k);
            }
        }

        // 2. Inspect and scrub every sealed retry segment (`.seg` and `.parquet`), preserving
        //    the entire queue on any error so PVC spill never loses segments.
        self.scrub_retry_queue_for_gdpr(extra_gdpr_rules)
    }

    /// Physical GDPR erasure on a multi-VM ingest node (round 3 #7): record the hash-only rule,
    /// flush this node's buffer and WAL through it, rewrite the tenant's catalog segments in the
    /// shared object store, and verify. `complete` only when nothing is left and no failed
    /// upload is queued; a clean run deletes the rule and keeps a receipt.
    pub async fn gdpr_erase(&self, mut rule: GdprErasureRule) -> Result<Value> {
        if rule.created_at_ms <= 0 {
            rule.created_at_ms = now_unix_ms();
        }
        rule.rule_id = rule.to_persisted().rule_id;
        append_gdpr_erasure_rule(&self.cfg.local_dir, rule.clone())?;
        let mut report = GdprPurgeReport::default();
        if let Err(err) = self
            .flush_ready_with_gdpr_retry_scrub(true, std::slice::from_ref(&rule))
            .await
        {
            report.errors.push(format!("flush through the erasure rule failed: {err:#}"));
        }
        let queued = self.pending_retry_count();
        if queued > 0 {
            report.errors.push(format!(
                "{queued} failed upload(s) are queued on this node; they are erased once uploaded (retry)"
            ));
        }
        let compiled_local = crate::storage::live_store::CompiledGdprRules::compile_for_dir(
            std::slice::from_ref(&rule),
            &self.cfg.local_dir,
        );
        if compiled_local.keyed_without_key > 0 {
            report.errors.push(format!(
                "{} keyed GDPR rule(s) cannot be evaluated because the receipt key is unavailable",
                compiled_local.keyed_without_key
            ));
        }
        // Carbon-17 P0-4: verify local WAL & quarantine dirs hold zero erased records before
        // declaring `complete: true` (matching Single-VM).
        crate::storage::live_store::verify_gdpr_wal_clean(
            &self.cfg.local_dir,
            &compiled_local,
            &mut report,
        );
        let eff_tenant = {
            let trimmed = rule.tenant_id.trim();
            if trimmed.is_empty() {
                "default"
            } else {
                trimmed
            }
        };
        // P0-04: enroll ALL outstanding tombstoned predecessors for this tenant (including
        // pre-upgrade failed-delete tombstones AND recent compaction L1 inputs awaiting GC grace)
        // into the durable deletion ledger, then drain and physically verify absence of every one
        // (routing `CatalogTier::Cold` to `self.cold_store` when configured!) BEFORE scanning
        // active segments or declaring completion!
        if let Err(err) = self
            .catalog
            .enroll_tombstoned_predecessors_for_gdpr(eff_tenant, &rule.rule_id)
            .await
        {
            report.errors.push(format!(
                "enroll tombstoned GDPR predecessors for tenant {eff_tenant:?}: {err:#}"
            ));
        }
        drain_pending_gdpr_deletes_with_cold_store(
            self.store.as_ref(),
            self.cold_store.as_deref(),
            self.catalog.as_ref(),
            eff_tenant,
            &mut report,
        )
        .await;

        let scratch = self.cfg.local_dir.join(".gdpr_scratch");
        let target = GdprCatalogRewriteTarget {
            node_id: &self.cfg.node_id,
            key_prefix: &self.cfg.key_prefix,
            uri_base: &self.cfg.uri_base,
            scratch_dir: &scratch,
        };
        let tagged_catalog = GdprJobTaggingCatalog {
            inner: self.catalog.as_ref(),
            job_id: &rule.rule_id,
        };
        purge_gdpr_catalog_segments_with_cold_store(
            self.store.as_ref(),
            self.cold_store.as_deref(),
            &tagged_catalog,
            &target,
            std::slice::from_ref(&rule),
            &mut report,
        )
        .await;
        // P0-04: Re-run tombstone enrollment + pending delete drain a SECOND time AFTER
        // `purge_gdpr_catalog_segments` so any ordinary compaction L1 -> L2 that tombstoned an L1
        // predecessor while the active scan was starting/running is caught and physically deleted
        // (with tier-accurate cold-store routing) BEFORE declaring `complete: true`! Snapshot
        // obligations that already failed earlier in THIS same `gdpr_erase` call so we only issue
        // fresh DELETE attempts for newly enrolled predecessors (preserving their pending rows so
        // the final obligation check still fails closed).
        let already_pending_before_post_enroll: HashSet<(String, CatalogTier)> = match self
            .catalog
            .list_pending_gdpr_deletes(eff_tenant)
            .await
        {
            Ok(rows) => rows
                .into_iter()
                .map(|r| (r.object_key, r.bucket_tier))
                .collect(),
            Err(err) => {
                report.errors.push(format!(
                    "list pending GDPR deletes before post-purge enroll for tenant {eff_tenant:?}: {err:#}"
                ));
                HashSet::new()
            }
        };
        if let Err(err) = self
            .catalog
            .enroll_tombstoned_predecessors_for_gdpr(eff_tenant, &rule.rule_id)
            .await
        {
            report.errors.push(format!(
                "post-purge enroll tombstoned GDPR predecessors for tenant {eff_tenant:?}: {err:#}"
            ));
        }
        drain_pending_gdpr_deletes_with_cold_store_excluding(
            self.store.as_ref(),
            self.cold_store.as_deref(),
            self.catalog.as_ref(),
            eff_tenant,
            Some(&already_pending_before_post_enroll),
            &mut report,
        )
        .await;
        // R3-a3-2 + Carbon-17 P1-8 + Astra P0-06: serialize prevalence scrubbing against compactor
        // publication via a shared per-namespace advisory lock, atomically bump the durable
        // monotonic erasure generation, and rewrite `.state` + `.snap` with conditional CAS PUTs
        // (`put_if_match`) so a stale compactor can NEVER republish erased subjects!
        let prev_key = resolve_prevalence_snapshot_object_key(&self.cfg.key_prefix);
        let prev_ns = crate::storage::catalog::normalize_prevalence_namespace(&prev_key);
        let state_key = crate::storage::catalog::prevalence_state_object_key(&prev_key);
        let gdpr_prev_holder = format!("gdpr:{}:{}", self.cfg.node_id, rule.rule_id);
        let lock_res = crate::storage::catalog::acquire_prevalence_namespace_lock(
            self.catalog.as_ref(),
            &prev_ns,
            &gdpr_prev_holder,
            Duration::from_secs(10),
        )
        .await;
        match lock_res {
            Ok(true) => {
                struct PrevalenceLockDropGuard<'a> {
                    catalog: &'a dyn SegmentCatalog,
                    holder: String,
                    armed: bool,
                }
                impl Drop for PrevalenceLockDropGuard<'_> {
                    fn drop(&mut self) {
                        if self.armed {
                            self.catalog.on_holder_dropped(&self.holder);
                        }
                    }
                }
                let mut lock_guard = PrevalenceLockDropGuard {
                    catalog: self.catalog.as_ref(),
                    holder: gdpr_prev_holder.clone(),
                    armed: true,
                };

                let new_prev_gen = match self
                    .catalog
                    .bump_prevalence_erasure_generation(&prev_ns)
                    .await
                {
                    Ok(gen) => gen,
                    Err(err) => {
                        report.errors.push(format!(
                            "bump prevalence erasure generation for {prev_ns}: {err:#}"
                        ));
                        0
                    }
                };
                if new_prev_gen > 0 {
                    if let Err(err) = crate::storage::catalog::write_prevalence_generation_marker(
                        self.store.as_ref(),
                        &prev_key,
                        new_prev_gen,
                    ) {
                        report.errors.push(format!(
                            "write prevalence generation marker for {prev_ns}: {err:#}"
                        ));
                    }
                }

                // P0-06: Fail closed on ANY unreadable `.state` or `.snap` object (NEVER suppress
                // HTTP 403 / AccessDenied on `.state` even when `.snap` is readable or missing!).
                // When EITHER `.state` OR `.snap` is `NotFound` (or undecodable), conditionally
                // write a valid versioned empty scrubbed marker (`put_if_match(..., None)` /
                // `Some(etag)`) so any detached stale compactor's create-if-absent PUT (even after
                // losing its advisory-lock session!) fails closed with `CasConflict`!
                let scrub_marker_now_ms = now_unix_ms();
                let empty_scrubbed_state_bytes =
                    crate::storage::catalog::encode_scrubbed_empty_prevalence_state(
                        scrub_marker_now_ms,
                    )
                    .map_err(|err| format!("{err:#}"));
                let empty_scrubbed_snap_bytes =
                    crate::storage::catalog::encode_scrubbed_empty_prevalence_snapshot(
                        new_prev_gen,
                        scrub_marker_now_ms,
                    )
                    .map_err(|err| format!("{err:#}"));

                for (key, what, is_state) in [
                    (&state_key, "prevalence builder state", true),
                    (&prev_key, "prevalence snapshot", false),
                ] {
                    let empty_marker = if is_state {
                        &empty_scrubbed_state_bytes
                    } else {
                        &empty_scrubbed_snap_bytes
                    };
                    let mut done = false;
                    for cas_attempt in 0..4u8 {
                        let head_res = self.store.head(key);
                        let meta = match head_res {
                            Ok(m) => m,
                            Err(crate::storage::StorageError::NotFound { .. }) => {
                                // Write a versioned empty scrubbed marker via conditional
                                // `put_if_absent` (`expected_etag = None`) for BOTH `.state` AND
                                // `.snap` so no detached stale compactor can ever succeed on
                                // absence!
                                match empty_marker {
                                    Ok(marker) => {
                                        match self.store.put_if_match(key, marker, None) {
                                            Ok(_) => {
                                                done = true;
                                                break;
                                            }
                                            Err(crate::storage::StorageError::CasConflict {
                                                ..
                                            }) if cas_attempt < 3 => {
                                                // A racing writer just created this object — loop
                                                // around to fetch and scrub it!
                                                continue;
                                            }
                                            Err(err) => {
                                                report.errors.push(format!(
                                                    "write empty scrubbed {what} marker (CAS): {err}"
                                                ));
                                                done = true;
                                                break;
                                            }
                                        }
                                    }
                                    Err(err_msg) => {
                                        report.errors.push(err_msg.clone());
                                        done = true;
                                        break;
                                    }
                                }
                            }
                            Err(err) => {
                                // Fail closed on ALL errors including 403 AccessDenied!
                                report.errors.push(format!("head shared {what}: {err}"));
                                done = true;
                                break;
                            }
                        };
                        let read = self.store.get_all(key);
                        match read {
                            Ok(bytes) => {
                                let scrubbed = if is_state {
                                    crate::storage::live_store::scrub_gdpr_prevalence_state_bytes(
                                        &bytes,
                                        &compiled_local,
                                    )
                                } else {
                                    crate::storage::live_store::scrub_gdpr_prevalence_bytes(
                                        &bytes,
                                        &compiled_local,
                                    )
                                };
                                match scrubbed {
                                    Ok(Some(clean)) => {
                                        let expected_etag = meta.etag.trim();
                                        if expected_etag.is_empty() {
                                            report.errors.push(format!(
                                                "rewrite shared {what}: missing ETag for CAS put_if_match"
                                            ));
                                            done = true;
                                            break;
                                        }
                                        match self.store.put_if_match(
                                            key,
                                            &clean,
                                            Some(expected_etag),
                                        ) {
                                            Ok(_) => {
                                                done = true;
                                                break;
                                            }
                                            Err(crate::storage::StorageError::CasConflict {
                                                ..
                                            }) if cas_attempt < 3 => {
                                                continue;
                                            }
                                            Err(err) => {
                                                report.errors.push(format!(
                                                    "rewrite shared {what} (CAS): {err}"
                                                ));
                                                done = true;
                                                break;
                                            }
                                        }
                                    }
                                    Ok(None) => {
                                        done = true;
                                        break;
                                    }
                                    // An undecodable state is never seeded from (the compactor
                                    // falls back to the snapshot) but may still hold the subject's
                                    // bytes: replace it atomically with a valid empty scrubbed
                                    // state marker so it is scrubbed AND remains non-absent!
                                    Err(err) if is_state => {
                                        tracing::warn!(error = %err, key = %key, "undecodable shared prevalence builder state during GDPR erasure; replacing with empty scrubbed marker");
                                        let expected_etag = meta.etag.trim();
                                        match empty_marker {
                                            Ok(marker) if !expected_etag.is_empty() => {
                                                match self.store.put_if_match(
                                                    key,
                                                    marker,
                                                    Some(expected_etag),
                                                ) {
                                                    Ok(_) => {
                                                        done = true;
                                                        break;
                                                    }
                                                    Err(
                                                        crate::storage::StorageError::CasConflict {
                                                            ..
                                                        },
                                                    ) if cas_attempt < 3 => continue,
                                                    Err(put_err) => {
                                                        report.errors.push(format!(
                                                            "replace undecodable shared {what} (CAS): {put_err}"
                                                        ));
                                                        done = true;
                                                        break;
                                                    }
                                                }
                                            }
                                            Ok(_) => {
                                                report.errors.push(format!(
                                                    "replace undecodable shared {what}: missing ETag for CAS put_if_match"
                                                ));
                                                done = true;
                                                break;
                                            }
                                            Err(err_msg) => {
                                                report.errors.push(err_msg.clone());
                                                done = true;
                                                break;
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        report
                                            .errors
                                            .push(format!("scrub shared {what}: {err:#}"));
                                        done = true;
                                        break;
                                    }
                                }
                            }
                            Err(crate::storage::StorageError::NotFound { .. }) => {
                                if cas_attempt < 3 {
                                    // Object vanished between HEAD and GET -> retry so the
                                    // `NotFound` branch writes the empty scrubbed marker!
                                    continue;
                                }
                                // Exhausted retry budget without materializing scrubbed marker ->
                                // leave `done = false` so caller fails closed!
                                break;
                            }
                            Err(err) => {
                                // Fail closed on ALL errors including 403 AccessDenied!
                                report.errors.push(format!("read shared {what}: {err}"));
                                done = true;
                                break;
                            }
                        }
                    }
                    if !done {
                        report.errors.push(format!(
                            "scrub shared {what}: exhausted CAS retry budget under concurrent writes"
                        ));
                    }
                }
                // P0 #2 (rc.13): sharded compactor standby pods upload per-L2-segment prevalence
                // delta sidecars under `prevalence/delta/<seg_id>.snap` BEFORE committing
                // compaction. Delete every delta sidecar under the namespace lock so erased
                // subjects can never be folded back into a future snapshot.
                let delta_prefix = crate::storage::catalog::prevalence_delta_prefix(&prev_key);
                match self.store.list_prefix(&delta_prefix) {
                    Ok(objs) => {
                        for obj in objs {
                            if obj.key.ends_with(".snap") {
                                if let Err(err) = self.store.delete(&obj.key) {
                                    if !matches!(
                                        err,
                                        crate::storage::StorageError::NotFound { .. }
                                    ) {
                                        report.errors.push(format!(
                                            "delete shared prevalence delta {}: {err}",
                                            obj.key
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    Err(crate::storage::StorageError::NotFound { .. }) => {}
                    Err(err) => {
                        report
                            .errors
                            .push(format!("list shared prevalence deltas: {err}"));
                    }
                }

                // v2.6.1: Scrub the disk-backed `.prev` manifest & parts under the same namespace
                // lock + CAS discipline so erased subjects can NEVER survive in stateless ingest /
                // search `.prev` mmap indexes or get published by a detached stale compactor!
                let disk_manifest_key =
                    crate::storage::prevalence_disk::prevalence_disk_manifest_object_key(&prev_key);
                let disk_parts_prefix =
                    crate::storage::prevalence_disk::prevalence_disk_parts_prefix(&prev_key);
                let empty_disk_manifest_bytes =
                    crate::storage::prevalence_disk::encode_empty_scrubbed_disk_manifest(
                        new_prev_gen,
                        scrub_marker_now_ms,
                    )
                    .map_err(|err| format!("{err:#}"));
                let mut disk_done = false;
                for cas_attempt in 0..4u8 {
                    match self.store.head(&disk_manifest_key) {
                        Ok(meta) => {
                            let expected_etag = meta.etag.trim();
                            if expected_etag.is_empty() {
                                report.errors.push(
                                    "scrub shared prevalence disk manifest: missing ETag for CAS put_if_match"
                                        .to_string(),
                                );
                                disk_done = true;
                                break;
                            }
                            match &empty_disk_manifest_bytes {
                                Ok(marker) => match self.store.put_if_match(
                                    &disk_manifest_key,
                                    marker,
                                    Some(expected_etag),
                                ) {
                                    Ok(_) => {
                                        disk_done = true;
                                        break;
                                    }
                                    Err(crate::storage::StorageError::CasConflict { .. })
                                        if cas_attempt < 3 =>
                                    {
                                        continue;
                                    }
                                    Err(err) => {
                                        report.errors.push(format!(
                                            "rewrite shared prevalence disk manifest (CAS): {err}"
                                        ));
                                        disk_done = true;
                                        break;
                                    }
                                },
                                Err(err_msg) => {
                                    report.errors.push(err_msg.clone());
                                    disk_done = true;
                                    break;
                                }
                            }
                        }
                        Err(crate::storage::StorageError::NotFound { .. }) => {
                            match &empty_disk_manifest_bytes {
                                Ok(marker) => match self.store.put_if_match(
                                    &disk_manifest_key,
                                    marker,
                                    None,
                                ) {
                                    Ok(_) => {
                                        disk_done = true;
                                        break;
                                    }
                                    Err(crate::storage::StorageError::CasConflict { .. })
                                        if cas_attempt < 3 =>
                                    {
                                        continue;
                                    }
                                    Err(err) => {
                                        report.errors.push(format!(
                                            "write empty scrubbed prevalence disk manifest (CAS): {err}"
                                        ));
                                        disk_done = true;
                                        break;
                                    }
                                },
                                Err(err_msg) => {
                                    report.errors.push(err_msg.clone());
                                    disk_done = true;
                                    break;
                                }
                            }
                        }
                        Err(err) => {
                            report.errors.push(format!(
                                "head shared prevalence disk manifest: {err}"
                            ));
                            disk_done = true;
                            break;
                        }
                    }
                }
                if !disk_done {
                    report.errors.push(
                        "scrub shared prevalence disk manifest: exhausted CAS retry budget"
                            .to_string(),
                    );
                }
                let (_deleted_disk_objs, disk_del_errors) =
                    crate::storage::prevalence_disk::delete_prevalence_disk_index_for_erasure(
                        self.store.as_ref(),
                        &prev_key,
                    );
                let _ = disk_parts_prefix;
                report.errors.extend(disk_del_errors);

                if let Err(err) = crate::storage::catalog::release_prevalence_namespace_lock(
                    self.catalog.as_ref(),
                    &prev_ns,
                    &gdpr_prev_holder,
                )
                .await
                {
                    tracing::warn!(
                        namespace = %prev_ns,
                        holder = %gdpr_prev_holder,
                        error = %err,
                        "failed releasing GDPR prevalence namespace lock"
                    );
                } else {
                    lock_guard.armed = false;
                }
            }
            Ok(false) => {
                report.errors.push(format!(
                    "timed out acquiring prevalence namespace lock for {prev_ns}; retry erasure"
                ));
            }
            Err(err) => {
                report.errors.push(format!(
                    "acquire prevalence namespace lock for {prev_ns}: {err:#}"
                ));
            }
        }

        // Entity Directory GDPR Art. 17 fail-closed scrub (exact same fenced CAS protocol as
        // `prevalence.snap`, reusing `nanostore_prevalence_erasure_state` + namespace advisory
        // lock under `entity_directory/entity_dir.snap` with ZERO new PG migrations!).
        let ed_key = entity_dir_object_key(&self.cfg.key_prefix);
        let ed_ns = crate::storage::catalog::normalize_prevalence_namespace(&ed_key);
        let gdpr_ed_holder = format!("gdpr-ed:{}:{}", self.cfg.node_id, rule.rule_id);
        let ed_lock_res = crate::storage::catalog::acquire_prevalence_namespace_lock(
            self.catalog.as_ref(),
            &ed_ns,
            &gdpr_ed_holder,
            Duration::from_secs(10),
        )
        .await;
        match ed_lock_res {
            Ok(true) => {
                struct EntityDirLockDropGuard<'a> {
                    catalog: &'a dyn SegmentCatalog,
                    holder: String,
                    armed: bool,
                }
                impl Drop for EntityDirLockDropGuard<'_> {
                    fn drop(&mut self) {
                        if self.armed {
                            self.catalog.on_holder_dropped(&self.holder);
                        }
                    }
                }
                let mut ed_lock_guard = EntityDirLockDropGuard {
                    catalog: self.catalog.as_ref(),
                    holder: gdpr_ed_holder.clone(),
                    armed: true,
                };

                let new_ed_gen = match self
                    .catalog
                    .bump_prevalence_erasure_generation(&ed_ns)
                    .await
                {
                    Ok(gen) => gen,
                    Err(err) => {
                        report.errors.push(format!(
                            "bump entity directory erasure generation for {ed_ns}: {err:#}"
                        ));
                        0
                    }
                };
                if new_ed_gen > 0 {
                    if let Err(err) = crate::storage::catalog::write_entity_dir_generation_marker(
                        self.store.as_ref(),
                        &self.cfg.key_prefix,
                        new_ed_gen,
                    ) {
                        report.errors.push(format!(
                            "write entity directory generation marker for {ed_ns}: {err:#}"
                        ));
                    }
                }

                let empty_scrubbed_ed_bytes =
                    encode_empty_scrubbed_entity_directory_bytes(new_ed_gen)
                        .map_err(|err| format!("{err:#}"));
                let mut ed_done = false;
                for cas_attempt in 0..4u8 {
                    let meta = match self.store.head(&ed_key) {
                        Ok(m) => m,
                        Err(crate::storage::StorageError::NotFound { .. }) => {
                            // CAS-write empty scrubbed snapshot marker on NotFound so a detached
                            // stale compactor can NEVER publish on absence!
                            match &empty_scrubbed_ed_bytes {
                                Ok(marker) => match self.store.put_if_match(&ed_key, marker, None) {
                                    Ok(_) => {
                                        ed_done = true;
                                        break;
                                    }
                                    Err(crate::storage::StorageError::CasConflict { .. })
                                        if cas_attempt < 3 =>
                                    {
                                        continue;
                                    }
                                    Err(err) => {
                                        report.errors.push(format!(
                                            "write empty scrubbed entity_dir.snap marker (CAS): {err}"
                                        ));
                                        ed_done = true;
                                        break;
                                    }
                                },
                                Err(err_msg) => {
                                    report.errors.push(err_msg.clone());
                                    ed_done = true;
                                    break;
                                }
                            }
                        }
                        Err(err) => {
                            report.errors.push(format!("head shared entity_dir.snap: {err}"));
                            ed_done = true;
                            break;
                        }
                    };
                    match self.store.get_all(&ed_key) {
                        Ok(bytes) => {
                            let expected_etag = meta.etag.trim();
                            if expected_etag.is_empty() {
                                report.errors.push(
                                    "rewrite shared entity_dir.snap: missing ETag for CAS put_if_match"
                                        .to_string(),
                                );
                                ed_done = true;
                                break;
                            }
                            let replacement_res: Result<Vec<u8>, String> =
                                match decode_entity_directory_snapshot_bytes(&bytes) {
                                    Ok(snap) => {
                                        let effective_gen = new_ed_gen
                                            .max(snap.erasure_generation().saturating_add(1));
                                        let (scrubbed, _removed) =
                                            scrub_entity_directory_snapshot_with(
                                                &snap,
                                                effective_gen,
                                                |t, v| compiled_local.value_matches(t, v),
                                            );
                                        encode_entity_directory_snapshot_bytes(&scrubbed)
                                            .map_err(|e| format!("encode scrubbed entity_dir.snap: {e:#}"))
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            key = %ed_key,
                                            error = %err,
                                            "undecodable shared entity_dir.snap during GDPR erasure; replacing with empty scrubbed marker"
                                        );
                                        empty_scrubbed_ed_bytes.clone()
                                    }
                                };
                            match replacement_res {
                                Ok(clean_bytes) => {
                                    match self.store.put_if_match(
                                        &ed_key,
                                        &clean_bytes,
                                        Some(expected_etag),
                                    ) {
                                        Ok(_) => {
                                            ed_done = true;
                                            break;
                                        }
                                        Err(crate::storage::StorageError::CasConflict { .. })
                                            if cas_attempt < 3 =>
                                        {
                                            continue;
                                        }
                                        Err(err) => {
                                            report.errors.push(format!(
                                                "rewrite shared entity_dir.snap (CAS): {err}"
                                            ));
                                            ed_done = true;
                                            break;
                                        }
                                    }
                                }
                                Err(err_msg) => {
                                    report.errors.push(err_msg);
                                    ed_done = true;
                                    break;
                                }
                            }
                        }
                        Err(crate::storage::StorageError::NotFound { .. }) => {
                            if cas_attempt < 3 {
                                continue;
                            }
                            break;
                        }
                        Err(err) => {
                            report.errors.push(format!("read shared entity_dir.snap: {err}"));
                            ed_done = true;
                            break;
                        }
                    }
                }
                if !ed_done {
                    report.errors.push(
                        "scrub shared entity_dir.snap: exhausted CAS retry budget under concurrent writes"
                            .to_string(),
                    );
                }

                // Delete ALL `entity_directory/delta/*.idl` objects fail-closed so erased PII
                // from standby compactors or fast-lane DHCP deltas can NEVER resurrect!
                let ed_delta_prefix = entity_dir_delta_prefix(&self.cfg.key_prefix);
                match self.store.list_prefix(&ed_delta_prefix) {
                    Ok(objs) => {
                        for obj in objs {
                            if obj.key.ends_with(".idl") {
                                if let Err(err) = self.store.delete(&obj.key) {
                                    if !matches!(
                                        err,
                                        crate::storage::StorageError::NotFound { .. }
                                    ) {
                                        report.errors.push(format!(
                                            "delete shared entity directory delta {}: {err}",
                                            obj.key
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    Err(crate::storage::StorageError::NotFound { .. }) => {}
                    Err(err) => {
                        report.errors.push(format!(
                            "list shared entity directory deltas: {err}"
                        ));
                    }
                }

                if let Err(err) = crate::storage::catalog::release_prevalence_namespace_lock(
                    self.catalog.as_ref(),
                    &ed_ns,
                    &gdpr_ed_holder,
                )
                .await
                {
                    tracing::warn!(
                        namespace = %ed_ns,
                        holder = %gdpr_ed_holder,
                        error = %err,
                        "failed releasing GDPR entity directory namespace lock"
                    );
                } else {
                    ed_lock_guard.armed = false;
                }
            }
            Ok(false) => {
                report.errors.push(format!(
                    "timed out acquiring entity directory namespace lock for {ed_ns}; retry erasure"
                ));
            }
            Err(err) => {
                report.errors.push(format!(
                    "acquire entity directory namespace lock for {ed_ns}: {err:#}"
                ));
            }
        }

        // GDPR Art. 17 scrub of shared Continuous Behavior Ledger artifacts (`.bhl` manifest,
        // checkpoint, prior `.bhl.zst` parts, and pending `.bhd` deltas), serialized under the
        // catalog namespace lock, failing closed on any catalog/lock error (NEVER falling back to
        // a hardcoded generation!), AND scrubbing this node's live `BehaviorLedgerHandle` RAM/mmap!
        let bhl_ns = crate::storage::catalog::normalize_prevalence_namespace(
            &crate::storage::behavior_ledger::behavior_ledger_manifest_object_key(
                &self.cfg.key_prefix,
            ),
        );
        let gdpr_bhl_holder = format!("gdpr_bhl_{}_{}", self.cfg.node_id, now_unix_ms());
        let bhl_lock_res = crate::storage::catalog::acquire_prevalence_namespace_lock(
            self.catalog.as_ref(),
            &bhl_ns,
            &gdpr_bhl_holder,
            Duration::from_secs(10),
        )
        .await;
        match bhl_lock_res {
            Ok(true) => {
                struct BehaviorLedgerLockDropGuard<'a> {
                    catalog: &'a dyn SegmentCatalog,
                    holder: String,
                    armed: bool,
                }
                impl Drop for BehaviorLedgerLockDropGuard<'_> {
                    fn drop(&mut self) {
                        if self.armed {
                            self.catalog.on_holder_dropped(&self.holder);
                        }
                    }
                }
                let mut bhl_lock_guard = BehaviorLedgerLockDropGuard {
                    catalog: self.catalog.as_ref(),
                    holder: gdpr_bhl_holder.clone(),
                    armed: true,
                };

                // P1-9: Scrub & persist the remote behavior ledger FIRST at `cur_gen + 1`, and
                // ONLY bump the authoritative catalog `erasure_generation` AFTER the scrub has
                // succeeded so a transient scrub error NEVER leaves catalog ahead of the remote
                // checkpoint and causes the compactor to wipe the entire fleet ledger!
                match self
                    .catalog
                    .prevalence_erasure_generation(&bhl_ns)
                    .await
                {
                    Ok(cur_bhl_gen) => {
                        let target_bhl_gen = cur_bhl_gen.saturating_add(1);
                        let store_bhl = Arc::clone(&self.store);
                        let pfx_bhl = self.cfg.key_prefix.clone();
                        let rule_for_bhl = rule.clone();
                        let ts_bhl = now_unix_ms();
                        let scrub_res = tokio::task::spawn_blocking(move || {
                            let compiled_bhl =
                                CompiledGdprRules::compile(std::slice::from_ref(&rule_for_bhl));
                            crate::storage::behavior_ledger::scrub_gdpr_behavior_ledger_object_store(
                                store_bhl.as_ref(),
                                &pfx_bhl,
                                &compiled_bhl,
                                target_bhl_gen,
                                ts_bhl,
                            )
                        })
                        .await;
                        match scrub_res {
                            Ok(Ok(_)) => match self
                                .catalog
                                .bump_prevalence_erasure_generation(&bhl_ns)
                                .await
                            {
                                Ok(bumped_gen) if bumped_gen > target_bhl_gen => {
                                    // Defense-in-depth if another actor advanced catalog generation
                                    // concurrently: re-stamp remote checkpoint & `.bhl` at `bumped_gen`
                                    // so the compactor never sees remote_gen < catalog_gen!
                                    let store_bhl2 = Arc::clone(&self.store);
                                    let pfx_bhl2 = self.cfg.key_prefix.clone();
                                    let rule_for_bhl2 = rule.clone();
                                    let ts_bhl2 = now_unix_ms();
                                    let catchup_res = tokio::task::spawn_blocking(move || {
                                        let compiled_bhl = CompiledGdprRules::compile(
                                            std::slice::from_ref(&rule_for_bhl2),
                                        );
                                        crate::storage::behavior_ledger::scrub_gdpr_behavior_ledger_object_store(
                                            store_bhl2.as_ref(),
                                            &pfx_bhl2,
                                            &compiled_bhl,
                                            bumped_gen,
                                            ts_bhl2,
                                        )
                                    })
                                    .await;
                                    match catchup_res {
                                        Ok(Ok(_)) => {}
                                        Ok(Err(err)) => report.errors.push(format!(
                                            "catch-up scrub shared behavior ledger for {bhl_ns} at gen {bumped_gen}: {err:#}"
                                        )),
                                        Err(err) => report.errors.push(format!(
                                            "join catch-up behavior ledger scrub for {bhl_ns}: {err}"
                                        )),
                                    }
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    report.errors.push(format!(
                                        "bump behavior ledger erasure generation for {bhl_ns} after scrub: {err:#}"
                                    ));
                                }
                            },
                            Ok(Err(err)) => {
                                report.errors.push(format!(
                                    "scrub shared behavior ledger for {bhl_ns}: {err:#}"
                                ));
                            }
                            Err(err) => {
                                report.errors.push(format!(
                                    "join shared behavior ledger scrub for {bhl_ns}: {err}"
                                ));
                            }
                        }
                    }
                    Err(err) => {
                        report.errors.push(format!(
                            "query behavior ledger erasure generation for {bhl_ns}: {err:#}"
                        ));
                    }
                }

                if let Err(err) = crate::storage::catalog::release_prevalence_namespace_lock(
                    self.catalog.as_ref(),
                    &bhl_ns,
                    &gdpr_bhl_holder,
                )
                .await
                {
                    tracing::warn!(
                        namespace = %bhl_ns,
                        holder = %gdpr_bhl_holder,
                        error = %err,
                        "failed releasing GDPR behavior ledger namespace lock"
                    );
                } else {
                    bhl_lock_guard.armed = false;
                }
            }
            Ok(false) => {
                report.errors.push(format!(
                    "timed out acquiring behavior ledger namespace lock for {bhl_ns}; retry erasure"
                ));
            }
            Err(err) => {
                report.errors.push(format!(
                    "acquire behavior ledger namespace lock for {bhl_ns}: {err:#}"
                ));
            }
        }
        // Scrub live local `BehaviorLedgerHandle` (RAM reducer + synced `.bhl` mmap) immediately!
        if let Some(bhl_handle) = self.behavior_ledger.lock().ok().and_then(|g| g.clone()) {
            let rule_for_live_bhl = rule.clone();
            let ts_live_bhl = now_unix_ms();
            let live_scrub_res = tokio::task::spawn_blocking(move || {
                bhl_handle.scrub_gdpr_rules(std::slice::from_ref(&rule_for_live_bhl), ts_live_bhl)
            })
            .await;
            match live_scrub_res {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    report
                        .errors
                        .push(format!("scrub live local behavior ledger: {err:#}"));
                }
                Err(err) => {
                    report
                        .errors
                        .push(format!("join live local behavior ledger scrub: {err}"));
                }
            }
        }
        // P0-09 Part B: physically scrub native OTel traces & metrics — BOTH this node's local
        // OtelStore (RAM + WAL + local segments) AND shared remote multi-VM OTel objects under
        // the `"otel"` object-store prefix — failing closed if any segment, manifest, or delete
        // obligation cannot be verified clean!
        let mut otel_local_report: Option<crate::storage::otel_store::OtelGdprPurgeReport> = None;
        let mut otel_native_verified_clean = true;
        if let Some(otel) = self.otel_store.lock().ok().and_then(|g| g.clone()) {
            let eff_tenant_owned = eff_tenant.to_string();
            let rule_cl = rule.clone();
            let key_dir = self.cfg.local_dir.clone();
            match tokio::task::spawn_blocking(move || {
                otel.gdpr_erase_tenant_with_key_dir(
                    &eff_tenant_owned,
                    std::slice::from_ref(&rule_cl),
                    &key_dir,
                )
            })
            .await
            {
                Ok(Ok(rep)) => {
                    if !rep.verified_clean || !rep.errors.is_empty() {
                        otel_native_verified_clean = false;
                        for err in &rep.errors {
                            report.errors.push(format!("local OTel GDPR erase: {err}"));
                        }
                        if rep.errors.is_empty() {
                            report.errors.push(
                                "local OTel GDPR erase did not verify clean".to_string(),
                            );
                        }
                    }
                    otel_local_report = Some(rep);
                }
                Ok(Err(err)) => {
                    otel_native_verified_clean = false;
                    report.errors.push(format!("local OTel GDPR erase failed: {err:#}"));
                }
                Err(err) => {
                    otel_native_verified_clean = false;
                    report.errors.push(format!("join local OTel GDPR erase task: {err}"));
                }
            }
        }
        let mut otel_remote_report: Option<crate::storage::otel_store::OtelGdprPurgeReport> = None;
        {
            let store_cl = Arc::clone(&self.store);
            let eff_tenant_owned = eff_tenant.to_string();
            let rule_cl = rule.clone();
            let key_dir = self.cfg.local_dir.clone();
            match tokio::task::spawn_blocking(move || {
                crate::storage::otel_store::gdpr_erase_remote_otel_objects(
                    store_cl.as_ref(),
                    "otel",
                    &eff_tenant_owned,
                    std::slice::from_ref(&rule_cl),
                    Some(&key_dir),
                )
            })
            .await
            {
                Ok(Ok(rep)) => {
                    if !rep.verified_clean || !rep.errors.is_empty() {
                        otel_native_verified_clean = false;
                        for err in &rep.errors {
                            report.errors.push(format!("remote OTel GDPR erase: {err}"));
                        }
                        if rep.errors.is_empty() {
                            report.errors.push(
                                "remote OTel GDPR erase did not verify clean".to_string(),
                            );
                        }
                    }
                    otel_remote_report = Some(rep);
                }
                Ok(Err(err)) => {
                    otel_native_verified_clean = false;
                    report.errors.push(format!("remote OTel GDPR erase failed: {err:#}"));
                }
                Err(err) => {
                    otel_native_verified_clean = false;
                    report.errors.push(format!("join remote OTel GDPR erase task: {err}"));
                }
            }
        }

        // P0-04: NEVER declare physical erasure `complete` while any predecessor deletion
        // obligation remains persisted for this tenant!
        match self.catalog.list_pending_gdpr_deletes(eff_tenant).await {
            Ok(remaining) if !remaining.is_empty() => {
                report.errors.push(format!(
                    "{} predecessor object deletion obligation(s) still pending for tenant {eff_tenant:?} (first={})",
                    remaining.len(),
                    remaining[0].object_key
                ));
            }
            Ok(_) => {}
            Err(err) => {
                report.errors.push(format!(
                    "verify pending GDPR predecessor deletions for tenant {eff_tenant:?}: {err:#}"
                ));
            }
        }
        let complete = report.errors.is_empty();
        let mut v = serde_json::to_value(&report)?;
        if let Some(obj) = v.as_object_mut() {
            obj.insert("complete".into(), Value::Bool(complete));
            obj.insert("rule_id".into(), Value::String(rule.rule_id.clone()));
            obj.insert(
                "otel_native_verified_clean".into(),
                Value::Bool(otel_native_verified_clean),
            );
            obj.insert(
                "otel_native".into(),
                serde_json::json!({
                    "verified_clean": otel_native_verified_clean,
                    "local": otel_local_report,
                    "remote": otel_remote_report,
                }),
            );
            let mut deleted = false;
            if complete {
                match finalize_verified_gdpr_erasure(&self.cfg.local_dir, &rule, &report) {
                    Ok(receipt) => {
                        deleted = true;
                        obj.insert("receipt".into(), serde_json::to_value(receipt)?);
                    }
                    Err(err) => tracing::warn!(error = %err, "GDPR erasure verified clean but its rule could not be removed"),
                }
            }
            obj.insert("rule_deleted".into(), Value::Bool(deleted));
        }
        Ok(v)
    }

    /// Multi-VM back-parse over active shared catalog segments (`POST /internal/storage/reparse`,
    /// WS3 P1-5): optionally flushes this ingest node's local buffer first, re-parses matching
    /// catalog segments through `registry` (disabling `allow_direct_ocsf` and preserving RBAC/ID
    /// invariants), uploads replacement immutable objects, and atomically swaps them in via
    /// `SegmentCatalog::commit_compaction` (leaving old blobs to compactor `gc_grace_secs` GC so
    /// concurrent Multi-VM searches stay reader-safe).
    pub async fn reparse_catalog_segments(
        &self,
        registry: &crate::ingest::ParserRegistry,
        opts: &ReparseOptions,
        flush_first: bool,
    ) -> Result<ReparseReport> {
        let started = Instant::now();
        if let (Some(since), Some(until)) = (opts.since_ms, opts.until_ms) {
            if since > until {
                bail!("since_ms ({since}) cannot be greater than until_ms ({until})");
            }
        }
        if flush_first {
            self.flush_ready(true).await?;
        }

        let target_source_lc = opts
            .source_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let effective_class = match (opts.class_uid, target_source_lc.as_deref()) {
            (Some(c), _) => Some(c),
            (None, None) => Some(0),
            (None, Some(_)) => None,
        };
        let target_tenant = opts.tenant_id.as_deref();

        let filter = CatalogFilter {
            tenant_id: target_tenant.filter(|t| !t.is_empty()).map(str::to_string),
            class_uid: effective_class,
            ..CatalogFilter::default()
        };
        let all_active = self.catalog.list_active_segments(&filter).await?;

        let mut report = ReparseReport {
            dry_run: opts.dry_run,
            segments_scanned: all_active.len(),
            ..ReparseReport::default()
        };

        let mut older_than_since_segments = 0usize;
        let mut older_than_since_rows = 0u64;
        let mut candidates: Vec<CatalogSegmentRecord> = Vec::new();
        for seg in all_active {
            if let Some(tid) = target_tenant {
                if !segment_belongs_to_tenant_for_erasure(&seg, tid) {
                    continue;
                }
            }
            if let Some(cls) = effective_class {
                if seg.class_uid != cls {
                    continue;
                }
            }
            if let Some(ref st_lc) = target_source_lc {
                let map_is_exact = !seg.source_type_names.is_empty()
                    && !seg.source_type_ids.contains(&0)
                    && !seg.source_type_names.contains_key(&0)
                    && seg.source_type_names.len() >= seg.source_type_ids.len()
                    && seg.source_type_names.values().all(|n| !n.is_empty());
                if map_is_exact
                    && !seg
                        .source_type_names
                        .values()
                        .any(|n| n.eq_ignore_ascii_case(st_lc))
                {
                    continue;
                }
            }
            if let Some(since) = opts.since_ms {
                if seg.max_event_time_ms < since {
                    older_than_since_segments += 1;
                    older_than_since_rows = older_than_since_rows.saturating_add(seg.row_count);
                    continue;
                }
            }
            if let Some(until) = opts.until_ms {
                if seg.min_event_time_ms > until {
                    continue;
                }
            }
            candidates.push(seg);
        }

        if opts.newest_first {
            candidates.sort_by(|a, b| {
                b.max_event_time_ms
                    .cmp(&a.max_event_time_ms)
                    .then_with(|| b.min_event_time_ms.cmp(&a.min_event_time_ms))
                    .then_with(|| b.segment_id.cmp(&a.segment_id))
            });
        }

        let scratch_dir = self.cfg.local_dir.join(".reparse_scratch");
        let _ = fs::create_dir_all(&scratch_dir);
        let mut changed_segments = 0usize;
        let mut dry_run_matching_rows_scanned = 0u64;
        let mut deferred_rest: Vec<CatalogSegmentRecord> = Vec::new();

        for (idx, seg) in candidates.iter().enumerate() {
            let budget_rows = if opts.dry_run {
                dry_run_matching_rows_scanned.max(report.rows_reparsed)
            } else {
                report.rows_reparsed
            };
            if opts.max_segments.is_some_and(|lim| changed_segments >= lim)
                || opts.max_rows.is_some_and(|lim| budget_rows >= lim)
            {
                deferred_rest = candidates[idx..].to_vec();
                break;
            }
            // Refuse rewriting multi-tenant mixed segments without splitting per tenant.
            if seg.tenant_ids.len() > 1 {
                continue;
            }
            let seg_tenant = seg
                .tenant_ids
                .first()
                .map(String::as_str)
                .filter(|t| !t.is_empty())
                .unwrap_or(DEFAULT_TENANT_ID);

            let src_tmp = scratch_dir.join(format!(
                ".reparse_src_{}_{}.{}",
                std::process::id(),
                generate_ulid(now_unix_ms()),
                seg.format.extension()
            ));
            let _src_guard = ScratchFileGuard(src_tmp.clone());
            match self.store.download_to_path(&seg.object_key, &src_tmp) {
                Ok(_) => {}
                Err(StorageError::NotFound { .. }) => {
                    report.race_lost_segments += 1;
                    continue;
                }
                Err(err) => {
                    tracing::warn!(
                        segment_id = %seg.segment_id,
                        error = %err,
                        "skipping unreadable catalog segment during Multi-VM reparse"
                    );
                    continue;
                }
            }

            let mut seg_rows_scanned = 0u64;
            let mut seg_rows_reparsed = 0u64;
            let mut seg_rows_reclassified = 0u64;
            let mut seg_rows_unchanged = 0u64;
            let mut seg_dry_matching = 0u64;
            let mut seg_changed = false;

            // Fable P2: use authoritative catalog server clock (`catalog_now_ms`) instead of
            // local VM wall clock so a skewed/fast VM clock never causes premature tombstone GC.
            let now = self.catalog.catalog_now_ms().await?;
            let mut uploaded: Vec<(String, CatalogSegmentRecord)> = Vec::new();
            let mut upload_err: Option<anyhow::Error> = None;

            match seg.format {
                SegmentFormat::Seg => {
                    let reader = match SegmentReader::open_local(&src_tmp) {
                        Ok(r) => r,
                        Err(err) => {
                            tracing::warn!(
                                segment_id = %seg.segment_id,
                                error = %err,
                                "skipping undecodable catalog segment during Multi-VM reparse"
                            );
                            continue;
                        }
                    };
                    let shredded_unmapped: HashSet<String> =
                        reader.shredded_unmapped_paths().iter().cloned().collect();
                    let mut group_writers: BTreeMap<
                        (u32, OcsfVersion),
                        StreamingReparseGroupWriter,
                    > = BTreeMap::new();
                    let mut decode_failed = false;

                    for s_idx in 0..reader.stripe_count() {
                        let stripe_recs = match read_stripe_records(&reader, s_idx) {
                            Ok(r) => r,
                            Err(err) => {
                                tracing::warn!(
                                    segment_id = %seg.segment_id,
                                    stripe = s_idx,
                                    error = %err,
                                    "skipping undecodable stripe during Multi-VM reparse"
                                );
                                decode_failed = true;
                                break;
                            }
                        };
                        let mut stripe_out: Vec<OcsfRecord> = if opts.dry_run {
                            Vec::new()
                        } else {
                            Vec::with_capacity(stripe_recs.len())
                        };
                        let mut stripe_had_change = false;
                        for orig in stripe_recs {
                            seg_rows_scanned += 1;
                            let (rec, changed, reclassified, dry_matching) = reparse_single_record(
                                orig,
                                registry,
                                seg_tenant,
                                target_source_lc.as_deref(),
                                opts,
                            );
                            if dry_matching {
                                seg_dry_matching += 1;
                            }
                            if changed {
                                stripe_had_change = true;
                                seg_rows_reparsed += 1;
                                if reclassified {
                                    seg_rows_reclassified += 1;
                                }
                            } else {
                                seg_rows_unchanged += 1;
                            }
                            if !opts.dry_run {
                                stripe_out.push(rec);
                            }
                        }

                        if !opts.dry_run {
                            if !seg_changed && stripe_had_change {
                                seg_changed = true;
                                // Lazily replay earlier unchanged stripes one stripe at a time so
                                // untouched segments incur zero disk writes and peak RAM stays O(1 stripe).
                                for prev_idx in 0..s_idx {
                                    match read_stripe_records(&reader, prev_idx) {
                                        Ok(prev_recs) => {
                                            if let Err(e) = push_reparse_stripe_into_groups(
                                                &mut group_writers,
                                                prev_recs,
                                                &shredded_unmapped,
                                                seg_tenant,
                                                &scratch_dir,
                                            ) {
                                                upload_err = Some(e);
                                                break;
                                            }
                                        }
                                        Err(e) => {
                                            upload_err = Some(e);
                                            break;
                                        }
                                    }
                                }
                                if upload_err.is_some() {
                                    break;
                                }
                            }
                            if seg_changed {
                                if let Err(e) = push_reparse_stripe_into_groups(
                                    &mut group_writers,
                                    stripe_out,
                                    &shredded_unmapped,
                                    seg_tenant,
                                    &scratch_dir,
                                ) {
                                    upload_err = Some(e);
                                    break;
                                }
                            }
                        } else if stripe_had_change {
                            seg_changed = true;
                        }
                    }

                    if decode_failed {
                        continue;
                    }

                    report.segments_matched += 1;
                    report.rows_scanned = report.rows_scanned.saturating_add(seg_rows_scanned);
                    dry_run_matching_rows_scanned =
                        dry_run_matching_rows_scanned.saturating_add(seg_dry_matching);

                    if !seg_changed {
                        report.rows_unchanged =
                            report.rows_unchanged.saturating_add(seg_rows_unchanged);
                        continue;
                    }

                    changed_segments += 1;
                    if opts.dry_run {
                        report.rows_reparsed =
                            report.rows_reparsed.saturating_add(seg_rows_reparsed);
                        report.rows_reclassified = report
                            .rows_reclassified
                            .saturating_add(seg_rows_reclassified);
                        report.rows_unchanged =
                            report.rows_unchanged.saturating_add(seg_rows_unchanged);
                        continue;
                    }

                    if upload_err.is_none() {
                        for ((cls_uid, ocsf_ver), gw) in group_writers {
                            let ulid = generate_ulid(now);
                            let new_seg_id = format!(
                                "seg_{}_{}",
                                sanitize_key_component(&self.cfg.node_id, "node-0"),
                                ulid
                            );
                            let max_t = gw.max_event_time_ms.unwrap_or(seg.max_event_time_ms);
                            let min_t = gw.min_event_time_ms.unwrap_or(seg.min_event_time_ms);
                            let object_key = build_rewrite_object_key(
                                seg,
                                &self.cfg.key_prefix,
                                &self.cfg.node_id,
                                seg_tenant,
                                max_t,
                                &ulid,
                                cls_uid,
                                SegmentFormat::Seg,
                            );
                            if let Err(e) = verify_rewrite_key_preserves_source_context_with_prefix(
                                seg,
                                &self.cfg.key_prefix,
                                &object_key,
                            ) {
                                upload_err = Some(e);
                                break;
                            }
                            let row_count = gw.row_count;
                            let raw_wire_bytes = gw.raw_wire_bytes;
                            let st_ids: Vec<u16> = gw.source_type_ids.iter().copied().collect();
                            let st_names = gw.source_type_names.clone();
                            let out_file = match gw.finish_to_file(
                                &new_seg_id,
                                seg_tenant,
                                &object_key,
                                &shredded_unmapped,
                                &scratch_dir,
                            ) {
                                Ok(p) => p,
                                Err(e) => {
                                    upload_err = Some(e);
                                    break;
                                }
                            };
                            let _out_guard = ScratchFileGuard(out_file.clone());
                            let bytes = match fs::read(&out_file) {
                                Ok(b) => b,
                                Err(e) => {
                                    upload_err = Some(e.into());
                                    break;
                                }
                            };
                            let sha = hex_encode(&sha256(&bytes));
                            let put_meta = match self.store.put(&object_key, &bytes) {
                                Ok(m) => m,
                                Err(e) => {
                                    upload_err = Some(e.into());
                                    break;
                                }
                            };
                            if let Err(e) = verify_uploaded_object(
                                self.store.as_ref(),
                                &object_key,
                                bytes.len() as u64,
                                &sha,
                                &put_meta.etag,
                            ) {
                                let _ = self.store.delete(&object_key);
                                upload_err = Some(e);
                                break;
                            }
                            let new_rec = CatalogSegmentRecord {
                                segment_id: new_seg_id,
                                node_id: self.cfg.node_id.clone(),
                                object_key: object_key.clone(),
                                object_uri: build_object_uri(&self.cfg.uri_base, &object_key),
                                format: SegmentFormat::Seg,
                                sha256: sha,
                                class_uid: cls_uid,
                                ocsf_version: ocsf_ver,
                                min_event_time_ms: min_t,
                                max_event_time_ms: max_t,
                                row_count,
                                bytes: bytes.len() as u64,
                                raw_wire_bytes,
                                source_type_ids: st_ids,
                                source_type_names: st_names,
                                tenant_ids: vec![seg_tenant.to_string()],
                                tier: seg.tier,
                                compaction_level: seg.compaction_level,
                                created_at_ms: now,
                                tombstoned_at_ms: None,
                            };
                            uploaded.push((object_key, new_rec));
                        }
                    }
                }
                SegmentFormat::Parquet => {
                    let mut groups: BTreeMap<(u32, OcsfVersion), Vec<OcsfRecord>> = BTreeMap::new();
                    let stream_res = crate::query::gear2_duckdb::stream_cold_parquet_records(
                        &src_tmp,
                        (None, None),
                        &RbacScope::default(),
                        Some(crate::storage::live_store::GDPR_COLD_MAX_ROWS),
                        Some(crate::storage::live_store::GDPR_COLD_MAX_BYTES),
                        |row| {
                            let orig = cold_parquet_row_to_ocsf_record(row)?;
                            seg_rows_scanned += 1;
                            let (rec, changed, reclassified, dry_matching) = reparse_single_record(
                                orig,
                                registry,
                                seg_tenant,
                                target_source_lc.as_deref(),
                                opts,
                            );
                            if dry_matching {
                                seg_dry_matching += 1;
                            }
                            if changed {
                                seg_changed = true;
                                seg_rows_reparsed += 1;
                                if reclassified {
                                    seg_rows_reclassified += 1;
                                }
                            } else {
                                seg_rows_unchanged += 1;
                            }
                            if !opts.dry_run {
                                groups
                                    .entry((rec.class_uid, rec.ocsf_version))
                                    .or_default()
                                    .push(rec);
                            }
                            Ok(true)
                        },
                    );
                    let stats = match stream_res {
                        Ok(s) if !s.truncated => s,
                        Ok(_) => {
                            tracing::warn!(
                                segment_id = %seg.segment_id,
                                "skipping oversized cold parquet segment during Multi-VM reparse"
                            );
                            continue;
                        }
                        Err(err) => {
                            tracing::warn!(
                                segment_id = %seg.segment_id,
                                error = %err,
                                "skipping undecodable cold parquet segment during Multi-VM reparse"
                            );
                            continue;
                        }
                    };
                    let _ = stats;

                    report.segments_matched += 1;
                    report.rows_scanned = report.rows_scanned.saturating_add(seg_rows_scanned);
                    dry_run_matching_rows_scanned =
                        dry_run_matching_rows_scanned.saturating_add(seg_dry_matching);

                    if !seg_changed {
                        report.rows_unchanged =
                            report.rows_unchanged.saturating_add(seg_rows_unchanged);
                        continue;
                    }

                    changed_segments += 1;
                    if opts.dry_run {
                        report.rows_reparsed =
                            report.rows_reparsed.saturating_add(seg_rows_reparsed);
                        report.rows_reclassified = report
                            .rows_reclassified
                            .saturating_add(seg_rows_reclassified);
                        report.rows_unchanged =
                            report.rows_unchanged.saturating_add(seg_rows_unchanged);
                        continue;
                    }

                    for ((cls_uid, ocsf_ver), recs) in groups {
                        let ulid = generate_ulid(now);
                        let new_seg_id = format!(
                            "seg_{}_{}",
                            sanitize_key_component(&self.cfg.node_id, "node-0"),
                            ulid
                        );
                        let max_t_for_key = recs
                            .iter()
                            .map(|r| r.event_time_ms)
                            .max()
                            .unwrap_or(seg.max_event_time_ms);
                        let object_key = build_rewrite_object_key(
                            seg,
                            &self.cfg.key_prefix,
                            &self.cfg.node_id,
                            seg_tenant,
                            max_t_for_key,
                            &ulid,
                            cls_uid,
                            SegmentFormat::Parquet,
                        );
                        if let Err(e) = verify_rewrite_key_preserves_source_context_with_prefix(
                            seg,
                            &self.cfg.key_prefix,
                            &object_key,
                        ) {
                            upload_err = Some(e);
                            break;
                        }
                        let row_count = recs.len() as u64;
                        let raw_wire_bytes: u64 = recs.iter().map(|r| r.wire_bytes as u64).sum();
                        let min_t = recs
                            .iter()
                            .map(|r| r.event_time_ms)
                            .min()
                            .unwrap_or(seg.min_event_time_ms);
                        let max_t = recs
                            .iter()
                            .map(|r| r.event_time_ms)
                            .max()
                            .unwrap_or(seg.max_event_time_ms);
                        let mut st_ids_set = BTreeSet::new();
                        let mut st_names = BTreeMap::new();
                        for r in &recs {
                            st_ids_set.insert(r.source_type_id);
                            if !r.source_type.is_empty() {
                                st_names
                                    .entry(r.source_type_id)
                                    .or_insert_with(|| r.source_type.clone());
                            }
                        }
                        let payload_res = serialize_segment_payload(
                            recs,
                            &new_seg_id,
                            seg_tenant,
                            &object_key,
                            SegmentFormat::Parquet,
                            &scratch_dir,
                        );
                        let bytes = match payload_res {
                            Ok(b) => b,
                            Err(e) => {
                                upload_err = Some(e);
                                break;
                            }
                        };
                        let sha = hex_encode(&sha256(&bytes));
                        let put_meta = match self.store.put(&object_key, &bytes) {
                            Ok(m) => m,
                            Err(e) => {
                                upload_err = Some(e.into());
                                break;
                            }
                        };
                        if let Err(e) = verify_uploaded_object(
                            self.store.as_ref(),
                            &object_key,
                            bytes.len() as u64,
                            &sha,
                            &put_meta.etag,
                        ) {
                            let _ = self.store.delete(&object_key);
                            upload_err = Some(e);
                            break;
                        }
                        let new_rec = CatalogSegmentRecord {
                            segment_id: new_seg_id,
                            node_id: self.cfg.node_id.clone(),
                            object_key: object_key.clone(),
                            object_uri: build_object_uri(&self.cfg.uri_base, &object_key),
                            format: SegmentFormat::Parquet,
                            sha256: sha,
                            class_uid: cls_uid,
                            ocsf_version: ocsf_ver,
                            min_event_time_ms: min_t,
                            max_event_time_ms: max_t,
                            row_count,
                            bytes: bytes.len() as u64,
                            raw_wire_bytes,
                            source_type_ids: st_ids_set.into_iter().collect(),
                            source_type_names: st_names,
                            tenant_ids: vec![seg_tenant.to_string()],
                            tier: seg.tier,
                            compaction_level: seg.compaction_level,
                            created_at_ms: now,
                            tombstoned_at_ms: None,
                        };
                        uploaded.push((object_key, new_rec));
                    }
                }
            }
            if let Some(err) = upload_err {
                for (key, _) in &uploaded {
                    let _ = self.store.delete(key);
                }
                return Err(err).with_context(|| {
                    format!("reparse upload replacement for segment {}", seg.segment_id)
                });
            }
            if uploaded.is_empty() {
                continue;
            }
            let uploaded_keys: Vec<String> = uploaded.iter().map(|(k, _)| k.clone()).collect();
            let new_recs: Vec<CatalogSegmentRecord> =
                uploaded.into_iter().map(|(_, r)| r).collect();
            let written_ids: Vec<String> =
                new_recs.iter().map(|r| r.segment_id.clone()).collect();
            let commit_now = self.catalog.catalog_now_ms().await.unwrap_or(now);
            // Fable P1 #5: Commit tombstoning of the superseded segment AND registration of ALL N
            // output segments atomically in a single catalog transaction, and delete uncommitted
            // replacement objects on CAS loss / error after confirming they are not in the catalog.
            match self
                .catalog
                .commit_compaction_multi(
                    std::slice::from_ref(&seg.segment_id),
                    new_recs,
                    commit_now,
                )
                .await
            {
                Ok(_) => {
                    report.segments_replaced += 1;
                    report.segments_written += written_ids.len();
                    report.replaced_segment_ids.push(seg.segment_id.clone());
                    report.written_segment_ids.extend(written_ids);
                    report.rows_reparsed = report.rows_reparsed.saturating_add(seg_rows_reparsed);
                    report.rows_reclassified = report
                        .rows_reclassified
                        .saturating_add(seg_rows_reclassified);
                    report.rows_unchanged =
                        report.rows_unchanged.saturating_add(seg_rows_unchanged);
                }
                Err(err) => {
                    tracing::warn!(
                        segment_id = %seg.segment_id,
                        replacement_count = uploaded_keys.len(),
                        error = %err,
                        "Multi-VM reparse CAS lost to concurrent compaction/rewrite; cleaning up uncommitted replacements"
                    );
                    match self.catalog.filter_known_keys_or_uris(&uploaded_keys).await {
                        Ok(known) => {
                            for key in &uploaded_keys {
                                if !known.contains(key) {
                                    if let Err(del_err) = self.store.delete(key) {
                                        tracing::warn!(
                                            object_key = %key,
                                            error = %del_err,
                                            "failed deleting uncommitted reparse replacement object"
                                        );
                                    }
                                }
                            }
                        }
                        Err(check_err) => {
                            tracing::warn!(
                                segment_id = %seg.segment_id,
                                error = %check_err,
                                "unable to verify uncommitted reparse objects in catalog; deferring cleanup to orphan sweeper"
                            );
                        }
                    }
                    report.race_lost_segments += 1;
                }
            }
        }

        report.remaining_matching_segments = deferred_rest.len();
        report.remaining_matching_rows = deferred_rest.iter().map(|s| s.row_count).sum();
        report.older_unparsed_segments =
            older_than_since_segments.saturating_add(deferred_rest.len());
        report.older_unparsed_rows =
            older_than_since_rows.saturating_add(report.remaining_matching_rows);
        report.duration_ms = started.elapsed().as_millis() as u64;
        Ok(report)
    }

    fn ack_wal_seqs(&self, wal_seqs: &[u64]) -> Result<usize> {
        self.ack_wal_seqs_pruned(wal_seqs).map(|v| v.len())
    }

    fn ack_wal_seqs_pruned(&self, wal_seqs: &[u64]) -> Result<Vec<u64>> {
        #[cfg(test)]
        if self.fail_next_wal_ack.swap(false, Ordering::AcqRel) {
            bail!("injected ack_wal_seqs failure");
        }
        ack_wal_seqs_pruned_detached(
            &self.cfg,
            &self.wal,
            &self.disk_pressure_status,
            &self.committed_frames_lock,
            wal_seqs,
        )
    }

    fn record_committed_metrics(&self, rows: u64, bytes: u64) {
        self.total_segments_flushed.fetch_add(1, Ordering::Relaxed);
        self.total_rows_flushed.fetch_add(rows, Ordering::Relaxed);
        self.total_bytes_uploaded
            .fetch_add(bytes, Ordering::Relaxed);
    }
}

/// Running background handle for a `--role ingest` [`MultiVmIngestFlusher`] wired into the HTTP
/// ingest front door via [`IngestSink`] or [`FallibleIngestSink`].
pub struct MultiVmIngestHandle {
    flusher: Arc<MultiVmIngestFlusher>,
    shutdown_tx: watch::Sender<bool>,
    worker: JoinHandle<Result<()>>,
}

impl MultiVmIngestHandle {
    /// Spawn the background periodic flush + disk-pressure refresh loop for `flusher`.
    ///
    /// Pipelines up to `flusher.flush_concurrency()` concurrent `flush_ready(false)` tasks via a
    /// bounded [`tokio::task::JoinSet`] so staggered buckets hitting `flush_rows` or the 60%
    /// high-water mark immediately seal, upload, and register in parallel across multiple cores
    /// instead of waiting behind a single in-flight flush!
    fn spawn_worker(
        flusher: Arc<MultiVmIngestFlusher>,
        flush_interval: Duration,
    ) -> (watch::Sender<bool>, JoinHandle<Result<()>>) {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let worker_flusher = Arc::clone(&flusher);
        let cadence = flush_interval.max(Duration::from_millis(200));

        let worker = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(cadence);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let max_in_flight = worker_flusher.flush_concurrency();
            let mut in_flight: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();

            let spawn_flush = |set: &mut tokio::task::JoinSet<()>,
                               f: Arc<MultiVmIngestFlusher>,
                               label: &'static str| {
                set.spawn(async move {
                    if let Err(err) = f.flush_ready(false).await {
                        tracing::warn!(
                            node_id = %f.node_id(),
                            error = %err,
                            "multi-vm {label} flush error"
                        );
                    }
                });
            };

            loop {
                tokio::select! {
                    Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {
                        if in_flight.len() < max_in_flight
                            && worker_flusher.has_ready_or_high_water_work()
                        {
                            spawn_flush(&mut in_flight, Arc::clone(&worker_flusher), "demand-triggered");
                        }
                    }
                    _ = ticker.tick() => {
                        worker_flusher.refresh_disk_pressure();
                        if in_flight.len() < max_in_flight
                            && worker_flusher.has_pending_flush_work()
                        {
                            spawn_flush(&mut in_flight, Arc::clone(&worker_flusher), "periodic");
                        }
                    }
                    _ = worker_flusher.flush_notify.notified(), if in_flight.len() < max_in_flight => {
                        if worker_flusher.has_ready_or_high_water_work() {
                            spawn_flush(&mut in_flight, Arc::clone(&worker_flusher), "demand-triggered");
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            while in_flight.join_next().await.is_some() {}
            Ok(())
        });

        (shutdown_tx, worker)
    }

    /// Start a background periodic flush loop for `flusher` and return `(IngestSink, Handle)`.
    pub fn start(flusher: Arc<MultiVmIngestFlusher>, flush_interval: Duration) -> (IngestSink, Self) {
        let (shutdown_tx, worker) = Self::spawn_worker(Arc::clone(&flusher), flush_interval);

        let sink_flusher = Arc::clone(&flusher);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            if let Err(err) = sink_flusher.ingest_batch(batch) {
                tracing::error!(
                    node_id = %sink_flusher.node_id(),
                    error = %err,
                    "multi-vm ingest WAL/buffer write failed"
                );
            }
        });

        (
            sink,
            Self {
                flusher,
                shutdown_tx,
                worker,
            },
        )
    }

    /// Start a background periodic flush loop for `flusher` returning a **fallible**
    /// [`FallibleIngestSink`] wired to the shared [`DiskPressureStatus`] + `--max-wal-bytes` cap.
    ///
    /// Returns `Err(...)` (mapped to HTTP `503 Service Unavailable`, NEVER `200 OK`!) whenever:
    /// - local WAL bytes exceed `max_wal_bytes`,
    /// - emergency disk watermark (`ingest_paused`) is active, OR
    /// - durable WAL `append_batch`/`sync_data` fails (`ENOSPC` / `EIO`).
    pub fn start_fallible(
        flusher: Arc<MultiVmIngestFlusher>,
        flush_interval: Duration,
    ) -> (FallibleIngestSink, Self) {
        let (shutdown_tx, worker) = Self::spawn_worker(Arc::clone(&flusher), flush_interval);

        let sink_flusher = Arc::clone(&flusher);
        let sink: FallibleIngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            if batch.is_empty() {
                return Ok(());
            }
            // Enforce hard in-memory buffer cap BEFORE writing to WAL or extending buckets so
            // slow object-store uploads shed load cleanly with HTTP 429 instead of OOM-killing!
            // Small internal control-plane writes (`audit` 6003 / `signals` 2004) are admitted
            // within the reserved `+25%` headroom (`NANO-SERVER-W`) while waking the flusher.
            if sink_flusher.is_memory_backpressured() {
                sink_flusher.notify_flush();
                let control_plane = MultiVmIngestFlusher::is_control_plane_batch(&batch);
                if !control_plane || sink_flusher.is_hard_memory_cap_exceeded() {
                    sink_flusher
                        .buffer_backpressure_rejects
                        .fetch_add(1, Ordering::Relaxed);
                    let buffered_rows = sink_flusher.buffered_rows.load(Ordering::Relaxed);
                    let buffered_bytes = sink_flusher.buffered_bytes_est.load(Ordering::Relaxed);
                    tracing::warn!(
                        node_id = %sink_flusher.node_id(),
                        buffered_rows,
                        max_buffered_rows = sink_flusher.cfg.max_buffered_rows,
                        buffered_bytes,
                        max_buffered_bytes = sink_flusher.cfg.max_buffered_bytes,
                        control_plane,
                        "multi-vm ingest batch shed with 429: in-memory buffer cap reached"
                    );
                    return Err(format!(
                        "OVERLOADED: multi-vm ingest buffer cap reached (node_id={}, buffered_rows={buffered_rows}, buffered_bytes={buffered_bytes})",
                        sink_flusher.node_id()
                    ));
                }
            }
            // Refresh live WAL byte cap check before accepting new batches.
            if let Some(ref wal) = sink_flusher.wal {
                sink_flusher.disk_pressure_status.update_wal_bytes(
                    wal.total_wal_bytes(),
                    sink_flusher.cfg.disk_pressure.max_wal_bytes,
                );
            }
            if sink_flusher.disk_pressure_status.is_ingest_backpressured() {
                let wal_bytes = sink_flusher.disk_pressure_status.current_wal_bytes();
                let max_wal_bytes = sink_flusher.cfg.disk_pressure.max_wal_bytes;
                let paused = sink_flusher.disk_pressure_status.is_ingest_paused();
                tracing::warn!(
                    node_id = %sink_flusher.node_id(),
                    wal_bytes,
                    max_wal_bytes,
                    ingest_paused = paused,
                    "multi-vm ingest batch rejected: backpressure active"
                );
                return Err(format!(
                    "multi-vm ingest backpressured (node_id={}, wal_bytes={wal_bytes}, max_wal_bytes={max_wal_bytes}, ingest_paused={paused})",
                    sink_flusher.node_id()
                ));
            }
            sink_flusher.ingest_batch(batch).map(|_| ()).map_err(|err| {
                tracing::error!(
                    node_id = %sink_flusher.node_id(),
                    error = %err,
                    "multi-vm ingest WAL/buffer write failed"
                );
                format!("multi-vm ingest WAL/buffer write failed: {err}")
            })
        });

        (
            sink,
            Self {
                flusher,
                shutdown_tx,
                worker,
            },
        )
    }

    /// Reference to the underlying [`MultiVmIngestFlusher`].
    pub fn flusher(&self) -> &Arc<MultiVmIngestFlusher> {
        &self.flusher
    }

    /// Shared [`DiskPressureStatus`] tracker for HTTP `503` backpressure and telemetry.
    pub fn disk_pressure_status(&self) -> &Arc<DiskPressureStatus> {
        self.flusher.disk_pressure_status()
    }

    /// Render Multi-VM ingest Prometheus metrics.
    pub fn render_prometheus_metrics(&self) -> String {
        self.flusher.render_prometheus_metrics()
    }

    /// Fail-closed shutdown when PostgreSQL GDPR rules could not be reloaded during `SIGTERM`
    /// drain: stops the background worker within `deadline`, applies any fallback `fallback_rules`,
    /// spills all in-memory retries to the retained PVC, leaves WAL files intact (never uploading
    /// unverified segments to shared object storage), and returns `Err` when any local data
    /// remains stranded so the node is recorded `stopped_dirty`.
    pub async fn shutdown_spill_only(
        mut self,
        deadline: Duration,
        fallback_rules: &[GdprErasureRule],
        reason: &str,
    ) -> Result<MultiVmFlushReport> {
        let _ = self.shutdown_tx.send(true);
        let budget = deadline.max(Duration::from_secs(1));
        if tokio::time::timeout(budget, &mut self.worker)
            .await
            .is_err()
        {
            self.worker.abort();
        }
        if !fallback_rules.is_empty() {
            let _ = self.flusher.scrub_in_memory_state_for_gdpr(fallback_rules);
        }
        let has_buffered = {
            let guard = self.flusher.state.lock().unwrap_or_else(|e| e.into_inner());
            !guard.buckets.is_empty()
        };
        let pending = self.flusher.pending_retry_count();
        let failed_seals = self.flusher.failed_seal_count();
        let spilled = self.flusher.spill_in_memory_retries_to_disk();
        if pending == 0 && failed_seals == 0 && spilled == 0 && !has_buffered {
            return Ok(MultiVmFlushReport::default());
        }
        tracing::error!(
            pending_retries = pending,
            failed_seals,
            newly_spilled = spilled,
            has_buffered,
            reason,
            "Refusing final shutdown upload because PostgreSQL GDPR state could not be verified; preserved WAL and spilled retries on retained PVC"
        );
        anyhow::bail!(
            "refused final shutdown upload ({reason}): preserved local WAL, {pending} retry segment(s) (spilled {spilled}), and {failed_seals} unsealed bucket(s) on PVC"
        )
    }

    /// Gracefully stop the background flusher, apply any late-arriving `extra_gdpr_rules` to
    /// remaining buffered/retry segments, retry `flush_ready(true)` with exponential backoff
    /// strictly bounded within `deadline` (bounding BOTH `self.worker` join AND each flush
    /// attempt so a hung object-store PUT never skips PVC spill before `SIGKILL`), and clean up
    /// committed WAL files ONLY when `pending_retry_count() == 0`.
    ///
    /// On deadline expiry with remaining retries, spills all in-memory retries durably to
    /// `<local_dir>/wal/retry_spill/*.retry`, leaves WAL files intact on the retained PVC, logs a
    /// loud error, and returns `Err`.
    pub async fn shutdown_with_deadline_and_gdpr(
        mut self,
        deadline: Duration,
        extra_gdpr_rules: &[GdprErasureRule],
    ) -> Result<MultiVmFlushReport> {
        let started = Instant::now();
        let budget = deadline.max(Duration::from_secs(1));
        let _ = self.shutdown_tx.send(true);
        let worker_budget = budget.saturating_sub(started.elapsed());
        if !worker_budget.is_zero() {
            if tokio::time::timeout(worker_budget, &mut self.worker)
                .await
                .is_err()
            {
                tracing::warn!(
                    deadline_secs = budget.as_secs(),
                    "Multi-VM background flusher worker did not finish within drain deadline; aborting worker to preserve PVC spill"
                );
                self.worker.abort();
            }
        } else {
            self.worker.abort();
        }

        if !extra_gdpr_rules.is_empty() {
            if let Err(err) = self.flusher.scrub_in_memory_state_for_gdpr(extra_gdpr_rules) {
                tracing::error!(
                    error = %err,
                    "Failed applying PostgreSQL GDPR rules before final shutdown flush; preserving WAL/retries on PVC instead of uploading unscrubbed data"
                );
                let spilled = self.flusher.spill_in_memory_retries_to_disk();
                anyhow::bail!(
                    "refusing final shutdown upload after GDPR scrub failure (spilled {spilled} retries to PVC): {err:#}"
                );
            }
        }

        let mut backoff = Duration::from_millis(250);
        let mut total_report = MultiVmFlushReport::default();

        loop {
            let attempt_budget = budget.saturating_sub(started.elapsed());
            if attempt_budget.is_zero() {
                let pending = self.flusher.pending_retry_count();
                let buffered = self.flusher.buffered_row_count();
                let failed_seals = self.flusher.failed_seal_count();
                let spilled = self.flusher.spill_in_memory_retries_to_disk();
                tracing::error!(
                    pending_retries = pending,
                    buffered_rows = buffered,
                    failed_seals,
                    newly_spilled = spilled,
                    deadline_secs = budget.as_secs(),
                    "Multi-VM shutdown drain deadline expired before flush attempt; preserved WAL and spilled retries on PVC for recovery"
                );
                anyhow::bail!(
                    "Multi-VM shutdown drain timed out after {}s with {pending} pending retry segment(s), {buffered} buffered row(s), and {failed_seals} failed seal(s) (spilled {spilled} to PVC)",
                    budget.as_secs()
                );
            }

            let last_err = match tokio::time::timeout(attempt_budget, self.flusher.flush_ready(true))
                .await
            {
                Ok(Ok(rep)) => {
                    total_report.segments_flushed += rep.segments_flushed;
                    total_report.rows_flushed += rep.rows_flushed;
                    total_report.bytes_uploaded += rep.bytes_uploaded;
                    total_report.wal_files_pruned += rep.wal_files_pruned;
                    total_report.retry_spills_replayed += rep.retry_spills_replayed;
                    total_report
                        .flushed_segment_ids
                        .extend(rep.flushed_segment_ids);
                    total_report
                        .flushed_segments
                        .extend(rep.flushed_segments);
                    total_report.peak_buffered_rows =
                        total_report.peak_buffered_rows.max(rep.peak_buffered_rows);
                    None
                }
                Ok(Err(err)) => {
                    tracing::warn!(
                        error = %err,
                        pending_retries = self.flusher.pending_retry_count(),
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "Multi-VM shutdown flush attempt failed; will retry within drain deadline"
                    );
                    Some(err)
                }
                Err(_) => {
                    tracing::error!(
                        pending_retries = self.flusher.pending_retry_count(),
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "Multi-VM shutdown flush attempt timed out against drain deadline"
                    );
                    Some(anyhow!("flush_ready(true) timed out against shutdown drain deadline"))
                }
            };

            let pending = self.flusher.pending_retry_count();
            let buffered = self.flusher.buffered_row_count();
            let failed_seals = self.flusher.failed_seal_count();
            if pending == 0 && buffered == 0 && failed_seals == 0 && last_err.is_none() {
                let _ = self.flusher.cleanup_wal_on_shutdown();
                return Ok(total_report);
            }

            let remaining = budget.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                let spilled = self.flusher.spill_in_memory_retries_to_disk();
                tracing::error!(
                    pending_retries = pending,
                    buffered_rows = buffered,
                    failed_seals,
                    newly_spilled = spilled,
                    deadline_secs = budget.as_secs(),
                    last_error = ?last_err,
                    "Multi-VM shutdown drain deadline expired with unflushed or unsealed segments; preserved WAL and spilled retries on PVC for recovery"
                );
                let detail = last_err
                    .map(|e| format!("; last error: {e:#}"))
                    .unwrap_or_default();
                anyhow::bail!(
                    "Multi-VM shutdown drain timed out after {}s with {pending} pending retry segment(s), {buffered} buffered row(s), and {failed_seals} failed seal(s) (spilled {spilled} to PVC){detail}",
                    budget.as_secs()
                );
            }

            let sleep_for = backoff.min(remaining);
            tokio::time::sleep(sleep_for).await;
            backoff = (backoff.saturating_mul(2)).min(Duration::from_secs(5));
        }
    }

    /// Convenience wrapper around [`Self::shutdown_with_deadline_and_gdpr`] with no extra PG rules.
    pub async fn shutdown_with_deadline(self, deadline: Duration) -> Result<MultiVmFlushReport> {
        self.shutdown_with_deadline_and_gdpr(deadline, &[]).await
    }

    /// Gracefully stop the background flusher, apply `extra_gdpr_rules`, force-flush all remaining
    /// buffered batches to RustFS/S3/R2 + Catalog with bounded retries, and clean up committed WAL files.
    pub async fn shutdown_with_gdpr(
        self,
        extra_gdpr_rules: &[GdprErasureRule],
    ) -> Result<MultiVmFlushReport> {
        let drain_secs = std::env::var("NANO_SHUTDOWN_DRAIN_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(90);
        self.shutdown_with_deadline_and_gdpr(Duration::from_secs(drain_secs), extra_gdpr_rules)
            .await
    }

    /// Gracefully stop the background flusher, force-flush all remaining buffered batches to
    /// RustFS/S3/R2 + Catalog with bounded retries, and clean up committed WAL files.
    pub async fn shutdown(self) -> Result<MultiVmFlushReport> {
        self.shutdown_with_gdpr(&[]).await
    }
}

// =============================================================================
// 3. Stateless Search Node (`--role search`) + Lightweight HTTP Query Server
// =============================================================================

/// Result returned by [`StatelessSearchNode::query_npl`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatelessSearchResult {
    pub segments_queried: usize,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub rows: Vec<Value>,
}

/// Telemetry for [`StatelessSearchNode`]'s short-TTL incremental in-memory catalog mirror.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCacheStats {
    pub cache_hits: u64,
    pub delta_refreshes: u64,
    pub cached_active_segments: usize,
    pub watermark_seq: u64,
}

/// Periodic safety full-resync cadence for [`IncrementalCatalogCache`] so even extreme PG
/// transaction stalls beyond [`CATALOG_DELTA_SEQ_LOOKBACK`] or hard deletes always converge.
/// R2 A-6: the full resync re-reads the whole catalog, so its cadence is configurable
/// (`NANO_CATALOG_FULL_RESYNC_SECS`, default 300 s; was a fixed 60 s). Deltas still run
/// every TTL, and the 1,024-seq lookback covers ordinary commit-order races.
fn catalog_cache_full_resync_interval() -> Duration {
    static SECS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    Duration::from_secs(*SECS.get_or_init(|| {
        std::env::var("NANO_CATALOG_FULL_RESYNC_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(300)
    }))
}

#[derive(Default)]
struct IncrementalCatalogCacheState {
    initialized: bool,
    last_seq: u64,
    last_refresh: Option<Instant>,
    last_full_resync: Option<Instant>,
    active_segments: BTreeMap<String, CatalogSegmentRecord>,
    cache_hits: u64,
    delta_refreshes: u64,
    /// R3-a3-2: segments that left the active set (tombstoned or gone) since the last take;
    /// their cached copies on this node must be dropped (GDPR rewrites, compaction, TTL).
    removed: Vec<CatalogSegmentRecord>,
    /// Bounded dedup window of recently invalidated tombstoned `segment_id`s (D30-5 / Opus MEDIUM #11):
    /// ensures tombstoned segments absent from `active_segments` (e.g. after a restart with a warm
    /// NVMe range cache) still fire `invalidate_object` ONCE, while suppressing repeated lookback
    /// window replays on every subsequent 2s poll!
    recently_invalidated: HashSet<String>,
    recently_invalidated_order: std::collections::VecDeque<String>,
}

const RECENTLY_INVALIDATED_MAX: usize = 4_096;

impl IncrementalCatalogCacheState {
    fn record_invalidated(&mut self, seg_id: &str) -> bool {
        if !self.recently_invalidated.insert(seg_id.to_string()) {
            return false;
        }
        self.recently_invalidated_order
            .push_back(seg_id.to_string());
        while self.recently_invalidated_order.len() > RECENTLY_INVALIDATED_MAX {
            if let Some(evicted) = self.recently_invalidated_order.pop_front() {
                self.recently_invalidated.remove(&evicted);
            }
        }
        true
    }
}

/// Short-TTL (`2s` default) single-flight incremental catalog mirror backed by
/// [`SegmentCatalog::list_changes_since`] so dozens of stateless search pods never hammer
/// PostgreSQL with repeated full-table segment scans!
struct IncrementalCatalogCache {
    ttl: Duration,
    inner: tokio::sync::Mutex<IncrementalCatalogCacheState>,
}

impl IncrementalCatalogCache {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            inner: tokio::sync::Mutex::new(IncrementalCatalogCacheState::default()),
        }
    }

    async fn get_active_segments(
        &self,
        catalog: &Arc<dyn SegmentCatalog>,
        filter: &CatalogFilter,
        force_refresh: bool,
    ) -> Result<Vec<CatalogSegmentRecord>> {
        let mut st = self.inner.lock().await;
        let fresh = !force_refresh
            && st.initialized
            && !self.ttl.is_zero()
            && st.last_refresh.is_some_and(|t| t.elapsed() < self.ttl);

        if fresh {
            st.cache_hits = st.cache_hits.saturating_add(1);
        } else {
            // Pull an authoritative active snapshot (`since_seq = 0`) on explicit `force_refresh`,
            // cold start, OR every `catalog_cache_full_resync_interval()` (300 s default) so hard-deleted rows
            // or long-stalled concurrent PostgreSQL transactions always converge cleanly (A2.3).
            let resync_due = st
                .last_full_resync
                .is_none_or(|t| t.elapsed() >= catalog_cache_full_resync_interval());
            let since = if force_refresh || !st.initialized || resync_due {
                0
            } else {
                st.last_seq
            };
            let changes = catalog.list_changes_since(since).await?;
            let before = if since == 0 {
                st.last_full_resync = Some(Instant::now());
                std::mem::take(&mut st.active_segments)
            } else {
                BTreeMap::new()
            };
            for rec in changes.records {
                if rec.is_active() {
                    st.active_segments.insert(rec.segment_id.clone(), rec);
                } else if let Some(old) = st.active_segments.remove(&rec.segment_id) {
                    st.record_invalidated(&old.segment_id);
                    st.removed.push(old);
                } else if st.record_invalidated(&rec.segment_id) {
                    // Opus MEDIUM #11: fire invalidation ONCE for tombstoned segments already
                    // absent from `active_segments` (e.g. warm NVMe cache after restart), then
                    // suppress lookback-window duplicates on subsequent polls!
                    st.removed.push(rec);
                }
            }
            for (id, old) in before {
                if !st.active_segments.contains_key(&id) {
                    st.record_invalidated(&old.segment_id);
                    st.removed.push(old);
                }
            }
            st.last_seq = if since == 0 {
                changes.max_seq
            } else {
                st.last_seq.max(changes.max_seq)
            };
            st.initialized = true;
            st.last_refresh = Some(Instant::now());
            st.delta_refreshes = st.delta_refreshes.saturating_add(1);
        }

        let mut out: Vec<CatalogSegmentRecord> = st
            .active_segments
            .values()
            .filter(|rec| filter.matches(rec))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.max_event_time_ms
                .cmp(&a.max_event_time_ms)
                .then_with(|| a.segment_id.cmp(&b.segment_id))
        });
        Ok(out)
    }

    async fn invalidate(&self) {
        let mut st = self.inner.lock().await;
        st.last_refresh = None;
        // Force an authoritative snapshot (`since = 0`) on the next refresh so segments hard-deleted
        // immediately after verified GDPR predecessor removal (`P0-04`) are detected and evicted from
        // local NVMe LRU / range / reader caches right away instead of waiting for the 300s resync!
        st.last_full_resync = None;
    }

    async fn take_removed(&self) -> Vec<CatalogSegmentRecord> {
        std::mem::take(&mut self.inner.lock().await.removed)
    }

    async fn stats(&self) -> CatalogCacheStats {
        let st = self.inner.lock().await;
        CatalogCacheStats {
            cache_hits: st.cache_hits,
            delta_refreshes: st.delta_refreshes,
            cached_active_segments: st.active_segments.len(),
            watermark_seq: st.last_seq,
        }
    }
}

fn is_not_found_segment_err(err: &anyhow::Error) -> bool {
    if err
        .chain()
        .any(|cause| matches!(cause.downcast_ref::<StorageError>(), Some(StorageError::NotFound { .. })))
    {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("not found") || msg.contains("404") || msg.contains("no such key")
}

struct CachedStatelessReaderEntry {
    reader: Arc<SegmentReader>,
    est_bytes: usize,
    seq: u64,
}

#[derive(Default)]
struct StatelessReaderLruState {
    entries: HashMap<(String, String), CachedStatelessReaderEntry>,
    lru_order: BTreeMap<u64, (String, String)>,
    next_seq: u64,
    current_bytes: usize,
}

/// Bounded LRU cache of opened [`SegmentReader`] handles for [`StatelessSearchNode::query_npl`],
/// capped by BOTH entry count (`NANO_OCSF_MAX_CACHED_SEGMENT_READERS`) AND estimated reader heap
/// bytes so repeated queries reuse decoded footers/filters while memory stays strictly bounded.
struct StatelessReaderLruCache {
    max_entries: usize,
    max_bytes: usize,
    inner: Mutex<StatelessReaderLruState>,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl StatelessReaderLruCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(64 * 1024),
            inner: Mutex::new(StatelessReaderLruState {
                next_seq: 1,
                ..StatelessReaderLruState::default()
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    fn auto_sized() -> Self {
        let max_entries = crate::sizing::resolved_max_cached_segment_readers();
        let max_bytes = crate::sizing::resolved_reader_cache_max_bytes();
        Self::new(max_entries, max_bytes)
    }

    fn get(&self, object_key: &str, sha256: &str) -> Option<Arc<SegmentReader>> {
        let lookup = (object_key.to_string(), sha256.to_string());
        let mut g = self.inner.lock().ok()?;
        let old_seq = g.entries.get(&lookup)?.seq;
        let new_seq = g.next_seq;
        g.next_seq = g.next_seq.saturating_add(1);
        g.lru_order.remove(&old_seq);
        let reader = {
            let entry = g.entries.get_mut(&lookup)?;
            entry.seq = new_seq;
            Arc::clone(&entry.reader)
        };
        g.lru_order.insert(new_seq, lookup);
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(reader)
    }

    fn insert(&self, object_key: String, sha256: String, reader: Arc<SegmentReader>) {
        self.misses.fetch_add(1, Ordering::Relaxed);
        let est_bytes = reader.estimated_heap_bytes().max(1);
        let key = (object_key, sha256);
        let mut evicted: Vec<Arc<SegmentReader>> = Vec::new();
        if let Ok(mut g) = self.inner.lock() {
            if let Some(old) = g.entries.remove(&key) {
                g.lru_order.remove(&old.seq);
                g.current_bytes = g.current_bytes.saturating_sub(old.est_bytes);
                evicted.push(old.reader);
            }
            let seq = g.next_seq;
            g.next_seq = g.next_seq.saturating_add(1);
            g.entries.insert(
                key.clone(),
                CachedStatelessReaderEntry {
                    reader,
                    est_bytes,
                    seq,
                },
            );
            g.lru_order.insert(seq, key.clone());
            g.current_bytes = g.current_bytes.saturating_add(est_bytes);

            while g.entries.len() > self.max_entries
                || (g.current_bytes > self.max_bytes && g.entries.len() > 1)
            {
                let Some((oldest_seq, oldest_key)) = g.lru_order.pop_first() else {
                    break;
                };
                if oldest_key == key {
                    g.lru_order.insert(oldest_seq, oldest_key);
                    break;
                }
                if let Some(old) = g.entries.remove(&oldest_key) {
                    g.current_bytes = g.current_bytes.saturating_sub(old.est_bytes);
                    evicted.push(old.reader);
                    self.evictions.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        drop(evicted);
    }

    fn invalidate_object(&self, object_key: &str) -> usize {
        let mut dropped: Vec<Arc<SegmentReader>> = Vec::new();
        if let Ok(mut g) = self.inner.lock() {
            let matching: Vec<(String, String)> = g
                .entries
                .keys()
                .filter(|(k, _)| k == object_key)
                .cloned()
                .collect();
            for key in matching {
                if let Some(old) = g.entries.remove(&key) {
                    g.lru_order.remove(&old.seq);
                    g.current_bytes = g.current_bytes.saturating_sub(old.est_bytes);
                    dropped.push(old.reader);
                }
            }
        }
        dropped.len()
    }

    fn len(&self) -> usize {
        self.inner.lock().map(|g| g.entries.len()).unwrap_or(0)
    }

    fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }
}

/// Injects a leading dataset class predicate (e.g., `class_uid!=2099` or `class_uid=2099`) into
/// the search clause of an nPL query while preserving any top-level pipe stages (`| stats ...`).
fn inject_dataset_filter_into_npl(npl: &str, predicate: &str) -> String {
    let trimmed = npl.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return predicate.to_string();
    }
    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut pipe_idx: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_single || in_double {
            if b == b'\\' {
                escaped = true;
            } else if in_single && b == b'\'' {
                in_single = false;
            } else if in_double && b == b'"' {
                in_double = false;
            }
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'|' if paren_depth == 0 && bracket_depth == 0 => {
                // Distinguish single pipe stage `|` from logical `||` if ever used.
                if bytes.get(i + 1) != Some(&b'|') && (i == 0 || bytes[i - 1] != b'|') {
                    pipe_idx = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    match pipe_idx {
        Some(idx) => {
            let head = trimmed[..idx].trim();
            let tail = &trimmed[idx..];
            if head.is_empty() || head == "*" {
                format!("{predicate} {tail}")
            } else {
                format!("{predicate} ({head}) {tail}")
            }
        }
        None => format!("{predicate} ({trimmed})"),
    }
}

/// Stateless search worker backed by [`SegmentCatalog`] (short-TTL incremental cache) +
/// RustFS/S3/R2 [`ObjectStore`] + HTTP Range-cached [`CachedObjectSource`]/[`NvmeRangeCache`] +
/// bounded local [`NvmeLruCache`] + bounded `SegmentReader` LRU cache + shared pooled Two-Gear [`QueryEngine`].
pub struct StatelessSearchNode {
    node_id: String,
    catalog: Arc<dyn SegmentCatalog>,
    store: Arc<dyn ObjectStore>,
    cache: Arc<NvmeLruCache>,
    range_cache: Arc<NvmeRangeCache>,
    reader_cache: Arc<StatelessReaderLruCache>,
    engine: Arc<QueryEngine>,
    catalog_cache: Arc<IncrementalCatalogCache>,
    queries_executed: AtomicU64,
}

impl StatelessSearchNode {
    pub fn new(
        node_id: impl Into<String>,
        catalog: Arc<dyn SegmentCatalog>,
        store: Arc<dyn ObjectStore>,
        cache: Arc<NvmeLruCache>,
    ) -> Self {
        let sanitized_id = sanitize_key_component(&node_id.into(), "search-0");
        let range_dir = cache.cache_dir().join("ranges");
        // D30-13 / Opus HIGH #4: idempotently split the shared local NVMe disk cache budget 50/50
        // ONCE between `NvmeLruCache` (cold Parquet whole-file cache) and `NvmeRangeCache` (hot
        // `.seg` range block cache), so constructing multiple `StatelessSearchNode`s sharing the
        // same `Arc<NvmeLruCache>` never repeatedly halves the budget!
        let (_lru_budget, range_budget) = cache.split_budget_once();
        let range_cache = NvmeRangeCache::open(&range_dir, range_budget)
            .or_else(|_| {
                let fallback = std::env::temp_dir()
                    .join(format!("nanostore-ranges-{}-{}", sanitized_id, std::process::id()));
                NvmeRangeCache::open(fallback, range_budget)
            })
            .expect("initialize NvmeRangeCache for StatelessSearchNode");

        Self {
            node_id: sanitized_id,
            catalog,
            store,
            cache,
            range_cache: Arc::new(range_cache),
            reader_cache: Arc::new(StatelessReaderLruCache::auto_sized()),
            engine: Arc::new(QueryEngine::new(DuckDbConfig::default())),
            catalog_cache: Arc::new(IncrementalCatalogCache::new(DEFAULT_CATALOG_CACHE_TTL)),
            queries_executed: AtomicU64::new(0),
        }
    }

    /// Override the bounded `SegmentReader` LRU cache limits (for tuning or deterministic tests).
    pub fn with_reader_cache_limits(mut self, max_entries: usize, max_bytes: usize) -> Self {
        self.reader_cache = Arc::new(StatelessReaderLruCache::new(max_entries, max_bytes));
        self
    }

    /// Number of decoded `SegmentReader` handles currently resident in the bounded LRU cache.
    pub fn reader_cache_len(&self) -> usize {
        self.reader_cache.len()
    }

    /// Cache hits served directly from the bounded in-memory `SegmentReader` LRU cache.
    pub fn reader_cache_hits(&self) -> u64 {
        self.reader_cache.hits()
    }

    /// Evictions from the bounded in-memory `SegmentReader` LRU cache.
    pub fn reader_cache_evictions(&self) -> u64 {
        self.reader_cache.evictions()
    }

    /// Render `--role search` cache, range-cache, catalog-mirror, and query counters in
    /// Prometheus text exposition format (`text/plain; version=0.0.4`).
    pub async fn render_prometheus_metrics(&self) -> String {
        use std::fmt::Write as FmtWrite;

        let lru = self.cache.metrics();
        let rc = self.range_cache.metrics();
        let cat = self.catalog_cache.stats().await;
        let queries = self.queries_executed.load(Ordering::Relaxed);
        let active_pins = self.cache.active_pin_count();

        let mut out = String::with_capacity(2048);
        let _ = writeln!(out, "# HELP nanostore_search_queries_total Total nPL queries executed by this stateless search node.");
        let _ = writeln!(out, "# TYPE nanostore_search_queries_total counter");
        let _ = writeln!(out, "nanostore_search_queries_total {queries}");

        let _ = writeln!(out, "# HELP nanostore_search_lru_cache_hits_total Cold Parquet NVMe LRU cache hits.");
        let _ = writeln!(out, "# TYPE nanostore_search_lru_cache_hits_total counter");
        let _ = writeln!(out, "nanostore_search_lru_cache_hits_total {}", lru.hits);

        let _ = writeln!(out, "# HELP nanostore_search_lru_cache_misses_total Cold Parquet NVMe LRU cache misses.");
        let _ = writeln!(out, "# TYPE nanostore_search_lru_cache_misses_total counter");
        let _ = writeln!(out, "nanostore_search_lru_cache_misses_total {}", lru.misses);

        let _ = writeln!(out, "# HELP nanostore_search_lru_cache_evictions_total Cold Parquet NVMe LRU cache evictions.");
        let _ = writeln!(out, "# TYPE nanostore_search_lru_cache_evictions_total counter");
        let _ = writeln!(out, "nanostore_search_lru_cache_evictions_total {}", lru.evictions);

        let _ = writeln!(out, "# HELP nanostore_search_lru_cache_bytes Current resident bytes in NVMe LRU cache.");
        let _ = writeln!(out, "# TYPE nanostore_search_lru_cache_bytes gauge");
        let _ = writeln!(out, "nanostore_search_lru_cache_bytes {}", lru.current_bytes);

        let _ = writeln!(out, "# HELP nanostore_search_lru_cache_active_pins Currently pinned NVMe LRU cache files.");
        let _ = writeln!(out, "# TYPE nanostore_search_lru_cache_active_pins gauge");
        let _ = writeln!(out, "nanostore_search_lru_cache_active_pins {active_pins}");

        let _ = writeln!(out, "# HELP nanostore_search_range_cache_hits_total HTTP Range block cache hits for .seg reads.");
        let _ = writeln!(out, "# TYPE nanostore_search_range_cache_hits_total counter");
        let _ = writeln!(out, "nanostore_search_range_cache_hits_total {}", rc.hits);

        let _ = writeln!(out, "# HELP nanostore_search_range_cache_misses_total HTTP Range block cache misses for .seg reads.");
        let _ = writeln!(out, "# TYPE nanostore_search_range_cache_misses_total counter");
        let _ = writeln!(out, "nanostore_search_range_cache_misses_total {}", rc.misses);

        let _ = writeln!(out, "# HELP nanostore_search_catalog_cached_segments Active segments tracked in incremental catalog mirror.");
        let _ = writeln!(out, "# TYPE nanostore_search_catalog_cached_segments gauge");
        let _ = writeln!(out, "nanostore_search_catalog_cached_segments {}", cat.cached_active_segments);

        let _ = writeln!(out, "# HELP nanostore_search_catalog_delta_refreshes_total Incremental catalog delta refreshes.");
        let _ = writeln!(out, "# TYPE nanostore_search_catalog_delta_refreshes_total counter");
        let _ = writeln!(out, "nanostore_search_catalog_delta_refreshes_total {}", cat.delta_refreshes);

        let _ = writeln!(out, "# HELP nanostore_search_catalog_watermark_seq Highest observed catalog updated_seq watermark.");
        let _ = writeln!(out, "# TYPE nanostore_search_catalog_watermark_seq gauge");
        let _ = writeln!(out, "nanostore_search_catalog_watermark_seq {}", cat.watermark_seq);

        out
    }

    /// Inject a custom shared [`QueryEngine`] (e.g. with configured `DuckDbConfig`,
    /// `PrevalenceSnapshot`, or custom `max_concurrent_duckdb` gate).
    pub fn with_query_engine(mut self, engine: Arc<QueryEngine>) -> Self {
        self.engine = engine;
        self
    }

    /// Override the short TTL for the incremental in-memory catalog mirror (default `2s`).
    pub fn with_catalog_cache_ttl(mut self, ttl: Duration) -> Self {
        self.catalog_cache = Arc::new(IncrementalCatalogCache::new(ttl));
        self
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn cache(&self) -> &Arc<NvmeLruCache> {
        &self.cache
    }

    pub fn range_cache(&self) -> &Arc<NvmeRangeCache> {
        &self.range_cache
    }

    pub fn engine(&self) -> &Arc<QueryEngine> {
        &self.engine
    }

    pub fn catalog(&self) -> &Arc<dyn SegmentCatalog> {
        &self.catalog
    }

    /// Return active segments matching `filter` via the short-TTL incremental catalog cache.
    pub async fn list_active_segments(
        &self,
        filter: &CatalogFilter,
    ) -> Result<Vec<CatalogSegmentRecord>> {
        let out = self
            .catalog_cache
            .get_active_segments(&self.catalog, filter, false)
            .await?;
        self.drop_cached_copies_of_removed_segments().await;
        Ok(out)
    }

    /// R3-a3-2: drop this node's NVMe copies (whole segment and ranges) of segments the catalog
    /// no longer lists. A GDPR rewrite tombstones the old segment; without this its cached
    /// bytes stayed on the search node after the erasure reported complete.
    pub async fn drop_cached_copies_of_removed_segments(&self) -> usize {
        let removed = self.catalog_cache.take_removed().await;
        let mut dropped = 0;
        for rec in removed {
            if self.cache.invalidate(&rec.sha256, rec.format) {
                dropped += 1;
            }
            dropped += self.range_cache.invalidate_object(&rec.object_key);
            dropped += self
                .reader_cache
                .invalidate_object(rec.effective_object_key());
        }
        dropped
    }

    /// Mark the incremental catalog cache stale so the next query fetches a fresh delta immediately.
    pub async fn invalidate_catalog_cache(&self) {
        self.catalog_cache.invalidate().await;
    }

    /// Return telemetry counters for the incremental in-memory catalog mirror.
    pub async fn catalog_cache_stats(&self) -> CatalogCacheStats {
        self.catalog_cache.stats().await
    }

    /// Execute an nPL query over active catalog segments matching `filter` and `rbac`:
    /// - Resolves active segments through the short-TTL (`2s`) incremental `list_changes_since`
    ///   catalog mirror (auto-refreshing once on `NotFound` if a segment was compacted & GC'd).
    /// - Opens `.seg` segments via HTTP `Range`-cached [`CachedObjectSource`] + [`NvmeRangeCache`]
    ///   so only footer/filter/queried column byte ranges are fetched (ZERO blind `get_all`!).
    /// - Reuses the shared [`Arc<QueryEngine>`] (pooled DuckDB + bounded concurrency gate!).
    pub async fn query_npl(
        &self,
        npl: &str,
        filter: &CatalogFilter,
        rbac: &RbacScope,
    ) -> Result<StatelessSearchResult> {
        self.query_npl_with_dataset(npl, filter, rbac, None).await
    }

    /// Execute an nPL query scoped to an optional `dataset` (`logs` default excludes
    /// `class_uid = 2099` deviations; `deviations` returns ONLY `class_uid = 2099`).
    /// Unknown dataset names are rejected fail-closed.
    pub async fn query_npl_with_dataset(
        &self,
        npl: &str,
        filter: &CatalogFilter,
        rbac: &RbacScope,
        dataset: Option<&str>,
    ) -> Result<StatelessSearchResult> {
        let mut eff_filter = filter.clone();
        let dev_class_uid = crate::storage::behavior_ledger::DEVIATION_CLASS_UID;
        let normalized_ds = dataset
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let is_logs_ds = matches!(normalized_ds.as_deref(), None | Some("logs"));
        let effective_npl = match normalized_ds.as_deref() {
            None | Some("logs") => {
                if eff_filter.class_uid == Some(dev_class_uid) {
                    return Ok(StatelessSearchResult {
                        segments_queried: 0,
                        cache_hits: 0,
                        cache_misses: 0,
                        rows: Vec::new(),
                    });
                }
                inject_dataset_filter_into_npl(npl, &format!("class_uid!={dev_class_uid}"))
            }
            Some("deviations") | Some("deviation") => {
                eff_filter.class_uid = Some(dev_class_uid);
                inject_dataset_filter_into_npl(npl, &format!("class_uid={dev_class_uid}"))
            }
            Some("signals") | Some("risk") => {
                eff_filter.class_uid = Some(2004);
                npl.to_string()
            }
            Some(other) => {
                bail!("unknown dataset '{other}': expected logs, deviations, signals, or risk");
            }
        };
        let filter = &eff_filter;
        let npl = effective_npl.as_str();
        self.queries_executed.fetch_add(1, Ordering::Relaxed);
        for attempt in 0..2 {
            let force_refresh = attempt > 0;
            let active = self
                .catalog_cache
                .get_active_segments(&self.catalog, filter, force_refresh)
                .await?;
            self.drop_cached_copies_of_removed_segments().await;
            let permitted: Vec<CatalogSegmentRecord> = active
                .into_iter()
                .filter(|s| {
                    s.allows_rbac(rbac) && (!is_logs_ds || s.class_uid != dev_class_uid)
                })
                .collect();

            let npl_owned = npl.to_string();
            let rbac_owned = rbac.clone();
            let cache = Arc::clone(&self.cache);
            let range_cache = Arc::clone(&self.range_cache);
            let reader_cache = Arc::clone(&self.reader_cache);
            let store = Arc::clone(&self.store);
            let engine = Arc::clone(&self.engine);

            let exec_res = tokio::task::spawn_blocking(move || -> Result<StatelessSearchResult> {
                let mut seg_readers = Vec::new();
                let mut parquet_refs = Vec::new();
                let mut cache_hits = 0usize;
                let mut cache_misses = 0usize;

                for seg in &permitted {
                    match seg.format {
                        SegmentFormat::Seg => {
                            let effective_key = seg.effective_object_key();
                            if let Some(cached_reader) =
                                reader_cache.get(effective_key, &seg.sha256)
                            {
                                cache_hits += 1;
                                seg_readers.push(cached_reader);
                                continue;
                            }
                            // Wire HTTP Range-cached `CachedObjectSource` so `.seg` footer,
                            // `BinaryFuse8` filters, and projected columns are fetched via exact
                            // byte ranges rather than blindly downloading 100% of every `.seg` blob!
                            let before = range_cache.metrics();
                            let src = CachedObjectSource::from_meta(
                                Arc::clone(&store),
                                Some(Arc::clone(&range_cache)),
                                ObjectMeta {
                                    key: effective_key.to_string(),
                                    size: seg.bytes,
                                    etag: seg.sha256.clone(),
                                    last_modified_ms: Some(seg.created_at_ms),
                                },
                            );
                            let reader = Arc::new(SegmentReader::open_source(Arc::new(src))?);
                            let after = range_cache.metrics();
                            if after.misses > before.misses {
                                cache_misses += 1;
                            } else {
                                cache_hits += 1;
                            }
                            reader_cache.insert(
                                effective_key.to_string(),
                                seg.sha256.clone(),
                                Arc::clone(&reader),
                            );
                            seg_readers.push(reader);
                        }
                        SegmentFormat::Parquet => {
                            let provider = if seg.object_uri.starts_with("rustfs://") {
                                ColdTierProvider::RustFs
                            } else if seg.object_uri.starts_with("r2://") {
                                ColdTierProvider::R2
                            } else if seg.object_uri.starts_with("gs://")
                                || seg.object_uri.contains("storage.googleapis.com")
                            {
                                ColdTierProvider::Gcs
                            } else if seg.object_uri.starts_with("az://")
                                || seg.object_uri.starts_with("azblob://")
                                || seg.object_uri.starts_with("abfs://")
                                || seg.object_uri.starts_with("abfss://")
                                || seg.object_uri.contains(".blob.core.windows.net")
                            {
                                ColdTierProvider::Azure
                            } else if seg.object_uri.starts_with("s3://") {
                                ColdTierProvider::S3
                            } else {
                                ColdTierProvider::Local
                            };
                            parquet_refs.push(ColdSegmentRef {
                                segment_id: seg.segment_id.clone(),
                                object_key: seg.effective_object_key().to_string(),
                                object_uri: seg.object_uri.clone(),
                                provider,
                                class_uid: seg.class_uid,
                                ocsf_version: seg.ocsf_version,
                                min_event_time_ms: seg.min_event_time_ms,
                                max_event_time_ms: seg.max_event_time_ms,
                                row_count: seg.row_count,
                                raw_wire_bytes: seg.bytes,
                                bytes: seg.bytes,
                                source_type_ids: seg.source_type_ids.clone(),
                                source_type_names: seg.source_type_names.clone(),
                                source_type_counts: BTreeMap::new(),
                                tenant_ids: seg.tenant_ids.clone(),
                                sha256: seg.sha256.clone(),
                                tiered_at_ms: seg.created_at_ms,
                                trailer_sha256: None,
                            });
                        }
                    }
                }

                let mut rows: Vec<Value> = Vec::new();
                if !parquet_refs.is_empty() {
                    // P1-5: Execute federated query directly against our bounded `NvmeLruCache` so
                    // every Parquet file is protected by an RAII `PinnedSegmentFile` guard for the
                    // entire DuckDB `read_parquet` duration (zero concurrent-eviction TOCTOU!).
                    let (res, _scan, cold_stats) = execute_federated_npl_with_cache(
                        engine.as_ref(),
                        &npl_owned,
                        &seg_readers,
                        &parquet_refs,
                        Some(&store),
                        &cache,
                        &rbac_owned,
                    )?;
                    cache_hits = cache_hits.saturating_add(cold_stats.cold_cache_hits);
                    cache_misses = cache_misses.saturating_add(cold_stats.cold_remote_fetches);
                    for row_map in res.rows {
                        rows.push(Value::Object(row_map.into_iter().collect()));
                    }
                } else if !seg_readers.is_empty() {
                    let (res, _stats) = engine.execute_npl(&npl_owned, &seg_readers, &rbac_owned)?;
                    for row_map in res.rows {
                        rows.push(Value::Object(row_map.into_iter().collect()));
                    }
                }

                Ok(StatelessSearchResult {
                    segments_queried: permitted.len(),
                    cache_hits,
                    cache_misses,
                    rows,
                })
            })
            .await
            .context("join stateless search query task")?;

            match exec_res {
                Ok(res) => return Ok(res),
                Err(err) if attempt == 0 && is_not_found_segment_err(&err) => {
                    tracing::info!(
                        node_id = %self.node_id,
                        error = %err,
                        "cached segment disappeared (likely compacted/GC'd); refreshing incremental catalog cache and retrying once"
                    );
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!("loop executes 1 or 2 attempts and always returns")
    }
}

#[derive(Debug, Deserialize)]
struct SearchQueryRequest {
    npl: String,
    #[serde(default)]
    filter: CatalogFilter,
    /// Mandatory caller-validated RBAC scope: omitting `rbac` is rejected with `400 Bad Request`
    /// rather than silently defaulting to unrestricted!
    rbac: RbacScope,
    /// R2 C5: an `rbac` without `tenant_id` reads every tenant. That must be asked for
    /// explicitly, and only with the admin-scope token.
    #[serde(default)]
    all_tenants: bool,
    /// Optional dataset selector (`logs` default excludes `class_uid = 2099`; `deviations` selects
    /// ONLY `class_uid = 2099`; unknown datasets fail closed with 400).
    #[serde(default)]
    dataset: Option<String>,
}

#[derive(Debug, Serialize)]
struct SearchHealthResponse {
    status: &'static str,
    role: &'static str,
    node_id: String,
    cache: NvmeLruCacheMetrics,
}

/// Least-privilege scope for internal cluster RPC token verification (`C5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InternalTokenScope {
    /// Stateless search query / catalog read endpoints (`/query`, `/catalog/segments`).
    Query,
    /// Administrative & observability endpoints (`/metrics`, admin mutations).
    Admin,
    /// Replay / backfill internal RPC endpoints.
    Replay,
}

impl InternalTokenScope {
    #[inline]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Admin => "admin",
            Self::Replay => "replay",
        }
    }

    #[inline]
    pub fn env_var(&self) -> &'static str {
        match self {
            Self::Query => NANO_INTERNAL_QUERY_TOKEN_ENV,
            Self::Admin => NANO_INTERNAL_ADMIN_TOKEN_ENV,
            Self::Replay => NANO_INTERNAL_REPLAY_TOKEN_ENV,
        }
    }
}

/// Scoped internal RPC token verifier (`C5`).
///
/// Supports distinct optional role tokens (`NANO_INTERNAL_QUERY_TOKEN`,
/// `NANO_INTERNAL_ADMIN_TOKEN`, `NANO_INTERNAL_REPLAY_TOKEN`) with seamless fallback to
/// `NANO_INTERNAL_CONTROL_TOKEN` ONLY when the requested scoped token is unset.
///
/// - Uses constant-time SHA-256 digest comparison (`constant_time_token_eq`).
/// - Fails closed when neither the scoped token nor the fallback control token is configured.
/// - Redacts all secrets in `Debug`.
#[derive(Clone, Default)]
pub struct ScopedInternalTokens {
    control_token: Option<String>,
    query_token: Option<String>,
    admin_token: Option<String>,
    replay_token: Option<String>,
}

impl std::fmt::Debug for ScopedInternalTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopedInternalTokens")
            .field("control_token_set", &self.control_token.is_some())
            .field("query_token_set", &self.query_token.is_some())
            .field("admin_token_set", &self.admin_token.is_some())
            .field("replay_token_set", &self.replay_token.is_some())
            .finish()
    }
}

impl ScopedInternalTokens {
    fn normalize(raw: Option<String>) -> Option<String> {
        raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    }

    fn read_env(var: &str) -> Option<String> {
        Self::normalize(std::env::var(var).ok())
    }

    /// Construct from explicit optional tokens (normalizing whitespace / empty strings to `None`).
    pub fn new(
        control_token: Option<String>,
        query_token: Option<String>,
        admin_token: Option<String>,
        replay_token: Option<String>,
    ) -> Self {
        Self {
            control_token: Self::normalize(control_token),
            query_token: Self::normalize(query_token),
            admin_token: Self::normalize(admin_token),
            replay_token: Self::normalize(replay_token),
        }
    }

    /// Load scoped tokens + fallback control token from process environment variables.
    pub fn from_env() -> Self {
        Self {
            control_token: Self::read_env(NANO_INTERNAL_CONTROL_TOKEN_ENV),
            query_token: Self::read_env(NANO_INTERNAL_QUERY_TOKEN_ENV),
            admin_token: Self::read_env(NANO_INTERNAL_ADMIN_TOKEN_ENV),
            replay_token: Self::read_env(NANO_INTERNAL_REPLAY_TOKEN_ENV),
        }
    }

    /// Construct with only the fallback `NANO_INTERNAL_CONTROL_TOKEN` configured.
    pub fn from_control_token(control_token: Option<String>) -> Self {
        Self::new(control_token, None, None, None)
    }

    /// Builder setter for the query-scoped token.
    pub fn with_query_token(mut self, token: impl Into<String>) -> Self {
        self.query_token = Self::normalize(Some(token.into()));
        self
    }

    /// Builder setter for the admin-scoped token.
    pub fn with_admin_token(mut self, token: impl Into<String>) -> Self {
        self.admin_token = Self::normalize(Some(token.into()));
        self
    }

    /// Builder setter for the replay-scoped token.
    pub fn with_replay_token(mut self, token: impl Into<String>) -> Self {
        self.replay_token = Self::normalize(Some(token.into()));
        self
    }

    /// Resolve the effective expected token for `scope`: uses the scoped token when explicitly
    /// configured, otherwise falls back seamlessly to `control_token`.
    #[inline]
    pub fn expected_token(&self, scope: InternalTokenScope) -> Option<&str> {
        match scope {
            InternalTokenScope::Query => self
                .query_token
                .as_deref()
                .or(self.control_token.as_deref()),
            InternalTokenScope::Admin => self
                .admin_token
                .as_deref()
                .or(self.control_token.as_deref()),
            InternalTokenScope::Replay => self
                .replay_token
                .as_deref()
                .or(self.control_token.as_deref()),
        }
    }

    /// Returns `true` when an effective token (scoped or fallback control) exists for `scope`.
    #[inline]
    pub fn has_token_for(&self, scope: InternalTokenScope) -> bool {
        self.expected_token(scope).is_some()
    }

    /// Constant-time verification of `presented` against the effective token for `scope`.
    pub fn verify(&self, scope: InternalTokenScope, presented: Option<&str>) -> bool {
        let Some(expected) = self.expected_token(scope) else {
            return false;
        };
        let Some(tok) = presented.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        constant_time_token_eq(tok, expected)
    }

    /// Verify HTTP request header `X-Nano-Internal-Token` for `scope`, failing closed with `401`.
    pub fn verify_headers(
        &self,
        scope: InternalTokenScope,
        headers: &HeaderMap,
    ) -> std::result::Result<(), (StatusCode, Json<Value>)> {
        verify_internal_rpc_auth(headers, self.expected_token(scope))
    }
}

#[derive(Clone)]
struct SearchServerState {
    node: Arc<StatelessSearchNode>,
    tokens: ScopedInternalTokens,
}

/// Constant-time comparison over fixed-length SHA-256 digests (eliminating both byte-content and
/// length timing side-channels without extra crate dependencies).
#[inline]
fn constant_time_token_eq(presented: &str, expected: &str) -> bool {
    let da = sha256(presented.as_bytes());
    let db = sha256(expected.as_bytes());
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= da[i] ^ db[i];
    }
    let len_diff = (presented.len() ^ expected.len()) != 0;
    diff == 0 && !len_diff
}

fn verify_internal_rpc_auth(
    headers: &HeaderMap,
    expected_token: Option<&str>,
) -> std::result::Result<(), (StatusCode, Json<Value>)> {
    // Fail closed whenever no internal control/scoped token is configured!
    let Some(expected) = expected_token.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "internal RPC authentication token is not configured"
            })),
        ));
    };
    let presented = headers
        .get(NANO_INTERNAL_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match presented {
        Some(tok) if constant_time_token_eq(tok, expected) => Ok(()),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "missing or invalid X-Nano-Internal-Token"
            })),
        )),
    }
}

/// Running handle for the `--role search` HTTP endpoint.
/// Concurrent TLS connections accepted by the stateless search RPC.
const STATELESS_SEARCH_MAX_TLS_CONNECTIONS: usize = 1024;

pub struct StatelessSearchServerHandle {
    addr: SocketAddr,
    tls: bool,
    shutdown_tx: oneshot::Sender<()>,
    join: JoinHandle<()>,
}

impl StatelessSearchServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// `https://` when the RPC serves TLS (round 3 #6).
    pub fn base_url(&self) -> String {
        format!("{}://{}", if self.tls { "https" } else { "http" }, self.addr)
    }

    pub fn tls_enabled(&self) -> bool {
        self.tls
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
        let _ = self.join.await;
    }
}

/// Bind a lightweight stateless search HTTP server (`GET /health`, `GET /catalog/segments`,
/// `POST /query`, `GET /metrics`) for `--role search`, loading [`ScopedInternalTokens::from_env`]
/// (`NANO_INTERNAL_QUERY_TOKEN` / `NANO_INTERNAL_ADMIN_TOKEN` with fallback to
/// `NANO_INTERNAL_CONTROL_TOKEN`).
///
/// Security (`P0-3`, `C5`):
/// - Refuses to bind on any non-loopback address when no effective query token is configured.
/// - Fails closed (`401 Unauthorized`) on `/catalog/segments` and `/query` unless
///   `X-Nano-Internal-Token` matches the query token (or fallback control token) in constant time.
/// - Fails closed (`401 Unauthorized`) on `/metrics` unless `X-Nano-Internal-Token` matches the
///   admin token (or fallback control token) in constant time.
/// - Requires an explicit `rbac` object on `POST /query` (`400 Bad Request` when omitted).
pub async fn serve_stateless_search(
    addr: SocketAddr,
    node: Arc<StatelessSearchNode>,
) -> Result<StatelessSearchServerHandle> {
    serve_stateless_search_with_tokens(addr, node, ScopedInternalTokens::from_env()).await
}

/// Like [`serve_stateless_search`] with an explicit fallback internal control token (useful for
/// isolated tests and programmatic wiring without mutating process environment variables).
pub async fn serve_stateless_search_with_token(
    addr: SocketAddr,
    node: Arc<StatelessSearchNode>,
    internal_token: Option<String>,
) -> Result<StatelessSearchServerHandle> {
    serve_stateless_search_with_tokens(
        addr,
        node,
        ScopedInternalTokens::from_control_token(internal_token),
    )
    .await
}

/// Like [`serve_stateless_search`] with explicit [`ScopedInternalTokens`] (`C5`). TLS / mTLS
/// and the plaintext policy come from the `NANO_INTERNAL_TLS_*` environment (round 3 #6).
pub async fn serve_stateless_search_with_tokens(
    addr: SocketAddr,
    node: Arc<StatelessSearchNode>,
    tokens: ScopedInternalTokens,
) -> Result<StatelessSearchServerHandle> {
    let tls = crate::internal_tls::InternalTlsServerConfig::from_env()?;
    let required = crate::internal_tls::tls_required_from_env();
    serve_stateless_search_with_tls(addr, node, tokens, tls, required).await
}

/// [`serve_stateless_search_with_tokens`] with explicit TLS settings (round 3 #6, R2 C5):
/// `tls = Some(..)` serves HTTPS (mTLS when it names a client CA); `tls = None` serves plain
/// HTTP, refused on a non-loopback address when `require_tls`.
pub async fn serve_stateless_search_with_tls(
    addr: SocketAddr,
    node: Arc<StatelessSearchNode>,
    tokens: ScopedInternalTokens,
    tls: Option<crate::internal_tls::InternalTlsServerConfig>,
    require_tls: bool,
) -> Result<StatelessSearchServerHandle> {
    let acceptor = match &tls {
        Some(cfg) => Some(cfg.build_acceptor()?),
        None => {
            crate::internal_tls::check_plaintext_bind(addr, require_tls, "stateless search RPC")?;
            None
        }
    };
    if !tokens.has_token_for(InternalTokenScope::Query) && !addr.ip().is_loopback() {
        bail!(
            "refusing to bind stateless search RPC on non-loopback address {addr} without {} or {} configured",
            NANO_INTERNAL_QUERY_TOKEN_ENV,
            NANO_INTERNAL_CONTROL_TOKEN_ENV
        );
    }

    async fn health(State(st): State<SearchServerState>) -> Json<SearchHealthResponse> {
        Json(SearchHealthResponse {
            status: "ok",
            role: "search",
            node_id: st.node.node_id().to_string(),
            cache: st.node.cache().metrics(),
        })
    }

    async fn list_segments(
        State(st): State<SearchServerState>,
        headers: HeaderMap,
    ) -> std::result::Result<Json<Vec<CatalogSegmentRecord>>, (StatusCode, Json<Value>)> {
        // R2 C5: the full catalog lists every tenant's segments, so it is an admin read.
        st.tokens
            .verify_headers(InternalTokenScope::Admin, &headers)?;
        st.node
            .list_active_segments(&CatalogFilter::default())
            .await
            .map(Json)
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                )
            })
    }

    async fn run_query(
        State(st): State<SearchServerState>,
        headers: HeaderMap,
        payload: std::result::Result<Json<SearchQueryRequest>, JsonRejection>,
    ) -> std::result::Result<Json<StatelessSearchResult>, (StatusCode, Json<Value>)> {
        // Authenticate before looking at the body (either scope), then enforce the exact scope
        // the request needs once it is parsed.
        if st.tokens.verify_headers(InternalTokenScope::Admin, &headers).is_err() {
            st.tokens
                .verify_headers(InternalTokenScope::Query, &headers)?;
        }
        let Json(req) = payload.map_err(|rej| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": rej.body_text() })),
            )
        })?;
        // R2 C5: a caller-supplied empty scope must not silently widen to all tenants.
        let unscoped = req
            .rbac
            .tenant_id
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty);
        if unscoped && req.all_tenants {
            // Explicit cross-tenant read: admin scope only.
            st.tokens
                .verify_headers(InternalTokenScope::Admin, &headers)?;
        } else {
            st.tokens
                .verify_headers(InternalTokenScope::Query, &headers)?;
            if unscoped {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "rbac.tenant_id is required; set all_tenants=true with the admin-scope token for a cross-tenant read"
                    })),
                ));
            }
        }
        st.node
            .query_npl_with_dataset(&req.npl, &req.filter, &req.rbac, req.dataset.as_deref())
            .await
            .map(Json)
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
            })
    }

    async fn metrics(
        State(st): State<SearchServerState>,
        headers: HeaderMap,
    ) -> std::result::Result<
        ([(axum::http::header::HeaderName, &'static str); 1], String),
        (StatusCode, Json<Value>),
    > {
        st.tokens
            .verify_headers(InternalTokenScope::Admin, &headers)?;
        let body = st.node.render_prometheus_metrics().await;
        Ok((
            [(
                axum::http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        ))
    }

    let state = SearchServerState { node, tokens };
    let app = Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/catalog/segments", get(list_segments))
        .route("/query", post(run_query))
        .with_state(state);

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind stateless search server on {addr}"))?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let tls_enabled = acceptor.is_some();
    let join = match acceptor {
        Some(acceptor) => {
            let tls_listener = crate::ingest::server::BoundedTlsListener::new(
                listener,
                acceptor,
                STATELESS_SEARCH_MAX_TLS_CONNECTIONS,
                Arc::new(std::sync::atomic::AtomicU64::new(0)),
            )?;
            tokio::spawn(async move {
                let _ = axum::serve(tls_listener, app)
                    .with_graceful_shutdown(async {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            })
        }
        None => tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        }),
    };

    Ok(StatelessSearchServerHandle {
        addr: local_addr,
        tls: tls_enabled,
        shutdown_tx,
        join,
    })
}

/// Concurrent TLS connections on the compactor metrics listener (a scrape target: a few
/// Prometheus servers and probes).
const COMPACTOR_METRICS_MAX_TLS_CONNECTIONS: usize = 64;

#[derive(Debug, Serialize)]
struct CompactorHealthResponse {
    status: &'static str,
    role: &'static str,
    holder_id: String,
    is_leader: bool,
    fencing_epoch: u64,
    retention_days: u32,
    cold_tier_retention_days: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct CompactorRetentionUpdateBody {
    retention_days: u32,
    #[serde(default)]
    cold_tier_retention_days: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct CompactorRetentionRunBody {
    #[serde(default)]
    retention_days: Option<u32>,
}

#[derive(Clone)]
struct CompactorMetricsServerState {
    compactor: Arc<DistributedCompactorGc>,
    catalog: Option<Arc<dyn SegmentCatalog>>,
    tokens: ScopedInternalTokens,
}

/// Persisted SQL for direct operator retention updates on `PUT /internal/storage/retention`,
/// stamping explicit operator provenance (`source = 'api'`, and `cold_tier_source = 'api'` when
/// `cold_tier_retention_days` is supplied) so subsequent deployment reloads never overwrite an
/// admin-set policy (`P1-15`).
pub const COMPACTOR_ADMIN_RETENTION_UPSERT_SQL: &str =
    "INSERT INTO nanostore_retention_policy ( \
         id, retention_days, cold_tier_retention_days, source, cold_tier_source, updated_at \
     ) VALUES ('default', $1, $2, 'api', CASE WHEN $3 THEN 'api' ELSE 'deployment' END, NOW()) \
     ON CONFLICT (id) DO UPDATE SET \
         retention_days = EXCLUDED.retention_days, \
         source = 'api', \
         cold_tier_retention_days = CASE \
             WHEN $3 THEN EXCLUDED.cold_tier_retention_days \
             ELSE nanostore_retention_policy.cold_tier_retention_days \
         END, \
         cold_tier_source = CASE \
             WHEN $3 THEN 'api' \
             ELSE nanostore_retention_policy.cold_tier_source \
         END, \
         updated_at = NOW()";

/// Running handle for the `--role compactor` `/health` + authenticated `/metrics` HTTP endpoint.
pub struct CompactorMetricsServerHandle {
    addr: SocketAddr,
    tls: bool,
    shutdown_tx: oneshot::Sender<()>,
    join: JoinHandle<()>,
}

impl CompactorMetricsServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}", self.addr)
    }

    /// The listener serves HTTPS (round 3 a6-4).
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
        let _ = self.join.await;
    }
}

/// Bind a lightweight `--role compactor` observability HTTP server (`GET /health`,
/// authenticated `GET /metrics` via `NANO_INTERNAL_ADMIN_TOKEN` or fallback
/// `NANO_INTERNAL_CONTROL_TOKEN`).
pub async fn serve_compactor_metrics(
    addr: SocketAddr,
    compactor: Arc<DistributedCompactorGc>,
) -> Result<CompactorMetricsServerHandle> {
    serve_compactor_metrics_with_tokens(addr, compactor, ScopedInternalTokens::from_env()).await
}

/// Like [`serve_compactor_metrics`] with an explicit fallback internal control token.
pub async fn serve_compactor_metrics_with_token(
    addr: SocketAddr,
    compactor: Arc<DistributedCompactorGc>,
    internal_token: Option<String>,
) -> Result<CompactorMetricsServerHandle> {
    serve_compactor_metrics_with_tokens(
        addr,
        compactor,
        ScopedInternalTokens::from_control_token(internal_token),
    )
    .await
}

/// Like [`serve_compactor_metrics`] with explicit [`ScopedInternalTokens`] (`C5`). TLS / mTLS
/// and the plaintext policy come from the `NANO_INTERNAL_TLS_*` environment, the same variables
/// as the ingest and search listeners (round 3 a6-4).
pub async fn serve_compactor_metrics_with_tokens(
    addr: SocketAddr,
    compactor: Arc<DistributedCompactorGc>,
    tokens: ScopedInternalTokens,
) -> Result<CompactorMetricsServerHandle> {
    serve_compactor_metrics_with_tokens_and_catalog(addr, compactor, None, tokens).await
}

/// Like [`serve_compactor_metrics_with_tokens`], additionally attaching the authoritative
/// [`SegmentCatalog`] so direct admin HTTP retention updates (`PUT /internal/storage/retention`)
/// persist operator provenance (`source = 'api'`) to PostgreSQL and manual retention execution
/// (`POST /internal/storage/retention/run`) fails closed if authoritative PG policy cannot be read
/// (`P1-15`).
pub async fn serve_compactor_metrics_with_tokens_and_catalog(
    addr: SocketAddr,
    compactor: Arc<DistributedCompactorGc>,
    catalog: Option<Arc<dyn SegmentCatalog>>,
    tokens: ScopedInternalTokens,
) -> Result<CompactorMetricsServerHandle> {
    let tls = crate::internal_tls::InternalTlsServerConfig::from_env()?;
    let required = crate::internal_tls::tls_required_from_env();
    serve_compactor_metrics_with_tls_and_catalog(addr, compactor, catalog, tokens, tls, required)
        .await
}

/// [`serve_compactor_metrics_with_tokens`] with explicit TLS settings (round 3 a6-4): the
/// `/metrics` route takes the admin token, so with `require_tls` a plain-HTTP bind on a
/// non-loopback address is refused instead of sending that token in cleartext.
pub async fn serve_compactor_metrics_with_tls(
    addr: SocketAddr,
    compactor: Arc<DistributedCompactorGc>,
    tokens: ScopedInternalTokens,
    tls: Option<crate::internal_tls::InternalTlsServerConfig>,
    require_tls: bool,
) -> Result<CompactorMetricsServerHandle> {
    serve_compactor_metrics_with_tls_and_catalog(addr, compactor, None, tokens, tls, require_tls)
        .await
}

/// Full constructor for the compactor metrics & admin HTTP listener with explicit TLS and optional
/// [`SegmentCatalog`] handle (`P1-15`).
pub async fn serve_compactor_metrics_with_tls_and_catalog(
    addr: SocketAddr,
    compactor: Arc<DistributedCompactorGc>,
    catalog: Option<Arc<dyn SegmentCatalog>>,
    tokens: ScopedInternalTokens,
    tls: Option<crate::internal_tls::InternalTlsServerConfig>,
    require_tls: bool,
) -> Result<CompactorMetricsServerHandle> {
    let acceptor = match &tls {
        Some(cfg) => Some(cfg.build_acceptor()?),
        None => {
            crate::internal_tls::check_plaintext_bind(addr, require_tls, "compactor metrics")?;
            None
        }
    };
    if !tokens.has_token_for(InternalTokenScope::Admin) && !addr.ip().is_loopback() {
        bail!(
            "refusing to bind compactor metrics on non-loopback address {addr} without {} or {} configured",
            NANO_INTERNAL_ADMIN_TOKEN_ENV,
            NANO_INTERNAL_CONTROL_TOKEN_ENV
        );
    }

    async fn health(
        State(st): State<CompactorMetricsServerState>,
    ) -> Json<CompactorHealthResponse> {
        Json(CompactorHealthResponse {
            status: "ok",
            role: "compactor",
            holder_id: st.compactor.holder_id().to_string(),
            is_leader: st.compactor.is_leader(),
            fencing_epoch: st.compactor.fencing_epoch(),
            retention_days: st.compactor.effective_retention_days(),
            cold_tier_retention_days: st.compactor.effective_cold_tier_retention_days(),
        })
    }

    async fn metrics(
        State(st): State<CompactorMetricsServerState>,
        headers: HeaderMap,
    ) -> std::result::Result<
        ([(axum::http::header::HeaderName, &'static str); 1], String),
        (StatusCode, Json<Value>),
    > {
        st.tokens
            .verify_headers(InternalTokenScope::Admin, &headers)?;
        Ok((
            [(
                axum::http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            st.compactor.render_prometheus_metrics(),
        ))
    }

    async fn update_retention(
        State(st): State<CompactorMetricsServerState>,
        headers: HeaderMap,
        payload: std::result::Result<Json<CompactorRetentionUpdateBody>, JsonRejection>,
    ) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
        st.tokens
            .verify_headers(InternalTokenScope::Admin, &headers)?;
        let Json(body) = payload.map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid retention update payload: {e}") })),
            )
        })?;
        let valid_hot = crate::storage::validate_retention_days(body.retention_days).map_err(
            |e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
            },
        )?;
        if let Some(cold_days) = body.cold_tier_retention_days {
            if cold_days > 0 {
                let _ = crate::storage::validate_retention_days(cold_days).map_err(|e| {
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "error": e.to_string() })),
                    )
                })?;
            }
        }
        // P1-15 + NEW-P0-02: delegate directly to `apply_retention_policy_override`, which
        // persists operator provenance (`source = 'api'`, `cold_tier_source = 'api'` when cold is
        // supplied) via `SegmentCatalog::save_operator_retention_policy` using N-1 rollback-safe
        // `(3650, *_forever = TRUE)` encoding for `0 = forever` on both PG and InMemory catalogs!
        let (days, cold_days) = st
            .compactor
            .apply_retention_policy_override(valid_hot, body.cold_tier_retention_days)
            .await
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": e.to_string() })),
                )
            })?;
        Ok(Json(json!({
            "success": true,
            "role": "compactor",
            "holder_id": st.compactor.holder_id(),
            "source": "api",
            "cold_tier_source": if body.cold_tier_retention_days.is_some() { "api" } else { "unchanged" },
            "retention_days": days,
            "engine_retention_days": days,
            "cold_tier_retention_days": cold_days,
        })))
    }

    async fn run_retention(
        State(st): State<CompactorMetricsServerState>,
        headers: HeaderMap,
        payload: std::result::Result<Json<CompactorRetentionRunBody>, JsonRejection>,
    ) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
        st.tokens
            .verify_headers(InternalTokenScope::Admin, &headers)?;
        let body = match payload {
            Ok(Json(b)) => b,
            Err(_) => CompactorRetentionRunBody {
                retention_days: None,
            },
        };
        // P1-15: Always read & reload authoritative retention policy from PostgreSQL BEFORE
        // executing manual retention so a freshly booted compactor (before its first poll cycle)
        // never expires segments using stale startup defaults, and fail closed if PG is unreachable!
        if let Some(ref catalog) = st.catalog {
            if let Err(err) = catalog.load_retention_policy().await {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "error": format!("failed reloading authoritative retention policy from catalog before manual run: {err:#}")
                    })),
                ));
            }
        }
        let (reloaded_hot, _reloaded_cold) = st.compactor.reload_retention_policy().await;
        let eff_days = body
            .retention_days
            .filter(|&d| d > 0)
            .unwrap_or(reloaded_hot);
        if eff_days == 0 {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "retention_days must be >= 1" })),
            ));
        }
        let now_ms = st
            .compactor
            .catalog_now_ms()
            .await
            .unwrap_or_else(|_| now_unix_ms());
        let rep = st
            .compactor
            .execute_manual_retention_run(eff_days, now_ms)
            .await
            .map_err(|e| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "error": e.to_string() })),
                )
            })?;
        Ok(Json(json!({
            "success": true,
            "role": "compactor",
            "holder_id": st.compactor.holder_id(),
            "retention_days": rep.retention_days,
            "cold_tier_retention_days": st.compactor.effective_cold_tier_retention_days(),
            "segments_tombstoned": rep.segments_tombstoned,
            "rows_deleted": rep.rows_tombstoned,
            "rows_tombstoned": rep.rows_tombstoned,
            "tombstones_gc_deleted": rep.tombstones_gc_deleted,
            "tombstones_gc_bytes_freed": rep.tombstones_gc_bytes_freed,
        })))
    }

    let state = CompactorMetricsServerState {
        compactor,
        catalog,
        tokens,
    };
    let app = Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/internal/storage/retention", put(update_retention))
        .route("/internal/storage/retention/run", post(run_retention))
        .with_state(state);

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind compactor metrics server on {addr}"))?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let tls_enabled = acceptor.is_some();
    let join = match acceptor {
        Some(acceptor) => {
            let tls_listener = crate::ingest::server::BoundedTlsListener::new(
                listener,
                acceptor,
                COMPACTOR_METRICS_MAX_TLS_CONNECTIONS,
                Arc::new(std::sync::atomic::AtomicU64::new(0)),
            )?;
            tokio::spawn(async move {
                let _ = axum::serve(tls_listener, app)
                    .with_graceful_shutdown(async {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            })
        }
        None => tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        }),
    };

    Ok(CompactorMetricsServerHandle {
        addr: local_addr,
        tls: tls_enabled,
        shutdown_tx,
        join,
    })
}

/// Run the `--role compactor` leader-elected loop until `shutdown_rx` signals `true` or optional
/// `max_cycles` completes, releasing leadership cleanly on exit.
pub async fn run_compactor_daemon(
    compactor: Arc<DistributedCompactorGc>,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<CompactorCycleReport> {
    let mut aggregate = CompactorCycleReport::default();
    let cadence = interval.max(Duration::from_millis(200));
    let mut ticker = tokio::time::interval(cadence);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // WS3 P0-1: Fast 1s control-plane poll ticker so UI retention updates and manual
    // `POST /api/settings/storage/clickhouse/retention/run` trigger rows in PostgreSQL are
    // picked up by the leader compactor promptly without waiting for a full compaction interval.
    let control_cadence = cadence.min(Duration::from_secs(1));
    let mut control_ticker = tokio::time::interval(control_cadence);
    control_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Watch `shutdown_rx` concurrently so SIGTERM immediately flips `compactor.request_shutdown()`
    // even while `run_cycle_now().await` is mid-cycle (preventing 120s Kubernetes SIGKILL hangs).
    let mut watcher_rx = shutdown_rx.clone();
    let watcher_compactor = Arc::clone(&compactor);
    let shutdown_watcher = tokio::spawn(async move {
        if *watcher_rx.borrow() {
            watcher_compactor.request_shutdown();
            return;
        }
        while watcher_rx.changed().await.is_ok() {
            if *watcher_rx.borrow() {
                watcher_compactor.request_shutdown();
                break;
            }
        }
    });

    loop {
        if *shutdown_rx.borrow() || compactor.is_shutdown_requested() {
            break;
        }
        tokio::select! {
            _ = control_ticker.tick() => {
                if compactor.is_shutdown_requested() {
                    break;
                }
                if let Err(err) = compactor.poll_control_requests().await {
                    tracing::warn!(
                        holder_id = %compactor.holder_id(),
                        error = %err,
                        "compactor control-plane retention poll failed"
                    );
                }
            }
            _ = ticker.tick() => {
                if compactor.is_shutdown_requested() {
                    break;
                }
                // A2.8: Use the catalog server's authoritative clock (`PgSegmentCatalog::catalog_now_ms`
                // = PostgreSQL `NOW()`) instead of trusting the compactor VM's local wall clock!
                match compactor.run_cycle_now().await {
                    Ok(rep) => {
                        if rep.acquired_leadership {
                            aggregate.acquired_leadership = true;
                        }
                        if rep.skipped_not_leader {
                            aggregate.skipped_not_leader = true;
                        }
                        if rep.aborted_for_shutdown {
                            aggregate.aborted_for_shutdown = true;
                        }
                        aggregate.compaction_groups_merged += rep.compaction_groups_merged;
                        aggregate.l1_segments_compacted += rep.l1_segments_compacted;
                        aggregate.l2_segments_compacted += rep.l2_segments_compacted;
                        aggregate.l2_segments_written += rep.l2_segments_written;
                        aggregate.rows_compacted = aggregate.rows_compacted.saturating_add(rep.rows_compacted);
                        aggregate.duplicates_removed = aggregate.duplicates_removed.saturating_add(rep.duplicates_removed);
                        aggregate.segments_tiered_cold += rep.segments_tiered_cold;
                        aggregate.cold_bytes_uploaded = aggregate.cold_bytes_uploaded.saturating_add(rep.cold_bytes_uploaded);
                        aggregate.prevalence_snapshots_uploaded += rep.prevalence_snapshots_uploaded;
                        aggregate.entity_directory_snapshots_uploaded +=
                            rep.entity_directory_snapshots_uploaded;
                        aggregate.expired_segments_tombstoned += rep.expired_segments_tombstoned;
                        aggregate.tombstones_gc_deleted += rep.tombstones_gc_deleted;
                        aggregate.tombstones_gc_bytes_freed = aggregate.tombstones_gc_bytes_freed.saturating_add(rep.tombstones_gc_bytes_freed);
                        aggregate.orphans_swept += rep.orphans_swept;
                        aggregate.orphans_bytes_freed = aggregate.orphans_bytes_freed.saturating_add(rep.orphans_bytes_freed);
                        aggregate.orphans_preserved_fresh += rep.orphans_preserved_fresh;
                        aggregate.otel_orphans_swept += rep.otel_orphans_swept;
                        aggregate.otel_orphans_bytes_freed = aggregate.otel_orphans_bytes_freed.saturating_add(rep.otel_orphans_bytes_freed);
                        if rep.aborted_for_shutdown {
                            break;
                        }
                    }
                    Err(err) => {
                        tracing::error!(holder_id = %compactor.holder_id(), error = %err, "compactor cycle failed");
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    compactor.request_shutdown();
                    break;
                }
            }
        }
    }

    shutdown_watcher.abort();
    let _ = compactor.release_leadership().await;
    Ok(aggregate)
}

// =============================================================================
// 6. Multi-VM Ingest Prevalence Sync (A5.1)
// =============================================================================

/// Resolve the remote object key for `prevalence.snap` under an optional deployment `prefix`.
///
/// Accepts:
/// - `""` -> `"prevalence/prevalence.snap"` (`DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY`)
/// - `"prod"` -> `"prod/prevalence/prevalence.snap"`
/// - `"prod/prevalence"` -> `"prod/prevalence/prevalence.snap"`
/// - `"prod/prevalence/prevalence.snap"` -> `"prod/prevalence/prevalence.snap"`
pub fn resolve_prevalence_snapshot_object_key(prefix: &str) -> String {
    let trimmed = prefix.trim().trim_matches('/');
    if trimmed.is_empty() {
        DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY.to_string()
    } else if trimmed.ends_with(".snap") {
        trimmed.to_string()
    } else if trimmed == "prevalence" || trimmed.ends_with("/prevalence") {
        format!("{trimmed}/prevalence.snap")
    } else {
        format!("{trimmed}/{DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY}")
    }
}

/// Incremental ETag / SHA-256 sync cursor persisted across [`sync_prevalence_snapshot_once`] calls.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrevalenceSyncState {
    pub last_etag: Option<String>,
    pub last_sha256: Option<String>,
    pub last_snapshot_version: Option<String>,
    pub last_synced_at_ms: Option<i64>,
    pub syncs_applied: u64,
    pub syncs_skipped_unchanged: u64,
    pub syncs_not_found: u64,
}

/// Result of a single [`sync_prevalence_snapshot_once`] check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrevalenceSyncOutcome {
    /// Snapshot does not exist yet on object storage (expected on fresh clusters).
    NotFound,
    /// Remote ETag or SHA-256 content hash matched the already-applied snapshot; skipped swap.
    Unchanged { etag: String },
    /// Downloaded, decoded, and hot-swapped a newer `PrevalenceSnapshot`.
    Updated {
        etag: String,
        sha256: String,
        version: String,
        entity_count: usize,
    },
}

/// Atomically replace a local [`PrevalenceBuilder`] with a fresh instance seeded from `snapshot`,
/// preserving its configured `window_days` and `max_entities` cap.
pub fn hot_swap_prevalence_builder(
    builder: &Mutex<PrevalenceBuilder>,
    snapshot: &PrevalenceSnapshot,
) -> Result<usize> {
    let (window_days, max_entities) = {
        let guard = builder
            .lock()
            .map_err(|_| anyhow!("PrevalenceBuilder mutex poisoned"))?;
        (guard.window_days(), guard.max_entities())
    };
    let mut fresh = PrevalenceBuilder::new(window_days).with_max_entities(max_entities);
    let seeded = fresh.seed_from_snapshot(snapshot);
    let mut guard = builder
        .lock()
        .map_err(|_| anyhow!("PrevalenceBuilder mutex poisoned"))?;
    *guard = fresh;
    Ok(seeded)
}

/// Poll object storage once for the Compactor's published `prevalence.snap` (`A5.1`).
///
/// - Resilient to `StorageError::NotFound` on fresh clusters (returns `Ok(NotFound)`).
/// - Uses `HEAD` ETag comparison BEFORE downloading to skip unchanged snapshots with zero GET
///   bandwidth, plus SHA-256 content-hash deduplication for stores with rotating/empty ETags.
/// - Decodes via [`decode_prevalence_snapshot_bytes`] (bounded Zstd + bincode) and invokes
///   `on_snapshot` ONLY when the payload decoded cleanly and differs from the previously applied
///   snapshot.
pub fn sync_prevalence_snapshot_once<F>(
    object_store: &dyn ObjectStore,
    prefix: &str,
    state: &mut PrevalenceSyncState,
    mut on_snapshot: F,
) -> Result<PrevalenceSyncOutcome>
where
    F: FnMut(Arc<PrevalenceSnapshot>),
{
    let object_key = resolve_prevalence_snapshot_object_key(prefix);
    let meta = match object_store.head(&object_key) {
        Ok(m) => m,
        Err(StorageError::NotFound { .. }) => {
            state.syncs_not_found = state.syncs_not_found.saturating_add(1);
            return Ok(PrevalenceSyncOutcome::NotFound);
        }
        Err(err) => {
            return Err(anyhow!(
                "head remote prevalence snapshot {object_key}: {err}"
            ));
        }
    };

    let etag = meta.etag.trim().to_string();
    if !etag.is_empty() && state.last_etag.as_deref() == Some(etag.as_str()) {
        state.syncs_skipped_unchanged = state.syncs_skipped_unchanged.saturating_add(1);
        return Ok(PrevalenceSyncOutcome::Unchanged { etag });
    }

    let bytes = match object_store.get_all(&object_key) {
        Ok(b) => b,
        Err(StorageError::NotFound { .. }) => {
            state.syncs_not_found = state.syncs_not_found.saturating_add(1);
            return Ok(PrevalenceSyncOutcome::NotFound);
        }
        Err(err) => {
            return Err(anyhow!(
                "download remote prevalence snapshot {object_key}: {err}"
            ));
        }
    };

    let content_sha256 = hex_encode(&sha256(&bytes));
    if state.last_sha256.as_deref() == Some(content_sha256.as_str()) {
        if !etag.is_empty() {
            state.last_etag = Some(etag.clone());
        }
        state.syncs_skipped_unchanged = state.syncs_skipped_unchanged.saturating_add(1);
        return Ok(PrevalenceSyncOutcome::Unchanged {
            etag: if etag.is_empty() {
                content_sha256
            } else {
                etag
            },
        });
    }

    let snap = decode_prevalence_snapshot_bytes(&bytes)
        .with_context(|| format!("decode remote prevalence snapshot {object_key}"))?;
    let entity_count = snap.len();
    let version = snap.revision.clone();
    let snap_arc = Arc::new(snap);
    on_snapshot(snap_arc);

    state.last_etag = (!etag.is_empty()).then_some(etag.clone());
    state.last_sha256 = Some(content_sha256.clone());
    state.last_snapshot_version = Some(version.clone());
    state.last_synced_at_ms = Some(now_unix_ms());
    state.syncs_applied = state.syncs_applied.saturating_add(1);

    Ok(PrevalenceSyncOutcome::Updated {
        etag: if etag.is_empty() {
            content_sha256.clone()
        } else {
            etag
        },
        sha256: content_sha256,
        version,
        entity_count,
    })
}

/// Convenience helper for `--role ingest` nodes: pulls the latest `prevalence.snap` from object
/// storage via [`sync_prevalence_snapshot_once`], hot-swaps it into `builder`, and optionally
/// hot-swaps the same `Arc<PrevalenceSnapshot>` into `enricher`.
pub fn sync_prevalence_to_builder_once(
    object_store: &dyn ObjectStore,
    prefix: &str,
    state: &mut PrevalenceSyncState,
    builder: &Mutex<PrevalenceBuilder>,
    enricher: Option<&IngestEnricher>,
) -> Result<PrevalenceSyncOutcome> {
    let mut swap_err: Option<anyhow::Error> = None;
    let outcome = sync_prevalence_snapshot_once(object_store, prefix, state, |snap| {
        if let Err(err) = hot_swap_prevalence_builder(builder, snap.as_ref()) {
            swap_err = Some(err);
            return;
        }
        if let Some(enr) = enricher {
            enr.hot_swap_prevalence(snap);
        }
    })?;
    if let Some(err) = swap_err {
        return Err(err);
    }
    Ok(outcome)
}

type SharedDiskIndexSlot =
    Arc<arc_swap::ArcSwap<Option<Arc<dyn crate::types::PrevalenceDiskLookup>>>>;

/// Remove all local `prevalence.prev` / `prevalence.*.prev` files and stale `.tmp` files in
/// `cache_dir` (called under `PrevalenceSyncLoop::sync_mu` on `NotFound` or `Oversized` GDPR drop).
fn remove_local_prev_files_in_dir(cache_dir: &Path) {
    if let Ok(entries) = fs::read_dir(cache_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else {
                continue;
            };
            let is_prev_file = s == crate::storage::prevalence_disk::PREVALENCE_DISK_FILE_NAME
                || (s.starts_with("prevalence.") && s.ends_with(".prev"));
            if is_prev_file && entry.path().is_file() {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    crate::storage::prevalence_disk::cleanup_stale_prev_tmp_files(cache_dir);
}

/// Internal cursor tracking the optional disk-backed `.prev` mmap index synced alongside
/// `prevalence.snap` by [`PrevalenceSyncLoop`].
#[derive(Debug, Default)]
struct PrevalenceDiskSyncCursor {
    last_manifest_etag: Option<String>,
    last_file_sha256: Option<String>,
    last_erasure_generation: u64,
    /// True once at least one `prevalence.snap` base snapshot has been delivered.
    has_base_snapshot: bool,
    /// True when a disk-only shell `PrevalenceSnapshot` was delivered before `prevalence.snap`.
    installed_disk_only: bool,
}

/// Periodic background sync loop for `NodeRole::Ingest` VMs that pulls the Compactor's published
/// `prevalence.snap` (and optional disk-backed `.prev` index when `disk_cache_dir` is set) from
/// object storage and hot-swaps it into the local [`PrevalenceBuilder`] (and optional
/// [`IngestEnricher`]) whenever the remote ETag / content hash changes (`A5.1`, v2.6.1).
#[derive(Clone)]
pub struct PrevalenceSyncLoop {
    object_store: Arc<dyn ObjectStore>,
    prefix: String,
    interval: Duration,
    /// Serializes BOTH the `.prev` disk poll AND `prevalence.snap` poll end-to-end so concurrent
    /// callers can never race out-of-order and overwrite newer state with older polls (P1 #7d).
    sync_mu: Arc<Mutex<()>>,
    state: Arc<Mutex<PrevalenceSyncState>>,
    disk_cache_dir: Option<PathBuf>,
    disk_cursor: Arc<Mutex<PrevalenceDiskSyncCursor>>,
    /// Shared wait-free `ArcSwap` disk slot attached to every delivered `PrevalenceSnapshot` via
    /// `with_shared_disk_index`, eliminating 2-3x RAM `HashMap` deep-clones on `.prev` swaps (P1 #7c).
    live_disk_index: SharedDiskIndexSlot,
}

impl PrevalenceSyncLoop {
    pub fn new(
        object_store: Arc<dyn ObjectStore>,
        prefix: impl Into<String>,
        interval: Duration,
    ) -> Self {
        Self {
            object_store,
            prefix: prefix.into(),
            interval: interval.max(Duration::from_millis(50)),
            sync_mu: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(PrevalenceSyncState::default())),
            disk_cache_dir: None,
            disk_cursor: Arc::new(Mutex::new(PrevalenceDiskSyncCursor::default())),
            live_disk_index: Arc::new(arc_swap::ArcSwap::from_pointee(None)),
        }
    }

    /// Enable syncing the Compactor's disk-backed `.prev` index into `cache_dir` and attaching it
    /// to every hot-swapped [`PrevalenceSnapshot`] (`NANO_PREVALENCE_DISK_ENABLED`).
    pub fn with_disk_cache_dir(mut self, cache_dir: impl Into<PathBuf>) -> Self {
        self.disk_cache_dir = Some(cache_dir.into());
        self
    }

    pub fn object_key(&self) -> String {
        resolve_prevalence_snapshot_object_key(&self.prefix)
    }

    pub fn state_snapshot(&self) -> PrevalenceSyncState {
        self.state
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Sync the optional `.prev` disk index if `disk_cache_dir` is set and enabled, updating
    /// `live_disk_index` wait-free and returning `(changed, current_disk_index)`.
    /// Caller MUST hold `self.sync_mu`.
    fn poll_disk_index_blocking(
        store: &dyn ObjectStore,
        snapshot_object_key: &str,
        disk_cache_dir: Option<&Path>,
        disk_cursor: &Mutex<PrevalenceDiskSyncCursor>,
        live_disk_index: &SharedDiskIndexSlot,
    ) -> (bool, Option<Arc<dyn crate::types::PrevalenceDiskLookup>>) {
        let existing = (**live_disk_index.load()).clone();
        let Some(cache_dir) = disk_cache_dir else {
            return (false, None);
        };
        if !crate::storage::prevalence_disk::configured_prevalence_disk_enabled() {
            if existing.is_some() {
                live_disk_index.store(Arc::new(None));
                return (true, None);
            }
            return (false, None);
        }
        let (last_etag, last_sha) = match disk_cursor.lock() {
            Ok(g) => (g.last_manifest_etag.clone(), g.last_file_sha256.clone()),
            Err(_) => return (false, existing),
        };
        let max_bytes =
            crate::storage::prevalence_disk::configured_prevalence_disk_max_bytes_for_dir(
                cache_dir,
            );
        match crate::storage::prevalence_disk::sync_disk_index_from_store(
            store,
            snapshot_object_key,
            cache_dir,
            last_etag.as_deref(),
            last_sha.as_deref(),
            max_bytes,
        ) {
            Ok(crate::storage::prevalence_disk::DiskIndexSyncOutcome::Updated {
                etag,
                manifest,
                index,
                ..
            }) => {
                let dyn_idx: Arc<dyn crate::types::PrevalenceDiskLookup> = index;
                tracing::info!(
                    snapshot_key = %snapshot_object_key,
                    revision = %manifest.revision,
                    entry_count = manifest.entry_count,
                    uncompressed_bytes = manifest.uncompressed_bytes,
                    erasure_generation = manifest.erasure_generation,
                    "Multi-VM ingest hot-swapped mmap .prev disk index from ObjectStore"
                );
                live_disk_index.store(Arc::new(Some(Arc::clone(&dyn_idx))));
                if let Ok(mut g) = disk_cursor.lock() {
                    g.last_manifest_etag = Some(etag);
                    g.last_file_sha256 = Some(manifest.file_sha256);
                    g.last_erasure_generation = manifest.erasure_generation;
                }
                (true, Some(dyn_idx))
            }
            Ok(crate::storage::prevalence_disk::DiskIndexSyncOutcome::Cleared {
                etag,
                erasure_generation,
            }) => {
                let had_prev = existing.is_some();
                live_disk_index.store(Arc::new(None));
                if let Ok(mut g) = disk_cursor.lock() {
                    g.last_manifest_etag = Some(etag);
                    g.last_file_sha256 = None;
                    g.last_erasure_generation = erasure_generation;
                }
                if had_prev {
                    tracing::info!(
                        snapshot_key = %snapshot_object_key,
                        erasure_generation,
                        "Multi-VM ingest cleared mmap .prev disk index (scrubbed/empty remote manifest)"
                    );
                }
                (had_prev, None)
            }
            Ok(crate::storage::prevalence_disk::DiskIndexSyncOutcome::NotFound) => {
                // P1 #7b: Drop any active mmap & local files if `.prev.manifest` disappeared.
                let had_prev = existing.is_some();
                if had_prev {
                    live_disk_index.store(Arc::new(None));
                    remove_local_prev_files_in_dir(cache_dir);
                    tracing::info!(
                        snapshot_key = %snapshot_object_key,
                        "Multi-VM ingest dropped mmap .prev disk index (remote manifest NotFound)"
                    );
                }
                if let Ok(mut g) = disk_cursor.lock() {
                    g.last_manifest_etag = None;
                    g.last_file_sha256 = None;
                }
                (had_prev, None)
            }
            Ok(crate::storage::prevalence_disk::DiskIndexSyncOutcome::Oversized {
                etag,
                erasure_generation,
                uncompressed_bytes,
            }) => {
                // P0 #6: Fail-closed GDPR safety — if the oversized remote manifest has a higher
                // `erasure_generation` than our active local mmap, we MUST drop the older-gen
                // local mmap and unlink local `.prev` files immediately!
                let must_drop_older_gen = existing
                    .as_ref()
                    .is_some_and(|e| e.erasure_generation() < erasure_generation);
                if must_drop_older_gen {
                    live_disk_index.store(Arc::new(None));
                    remove_local_prev_files_in_dir(cache_dir);
                    if let Ok(mut g) = disk_cursor.lock() {
                        if !etag.trim().is_empty() {
                            g.last_manifest_etag = Some(etag);
                        }
                        g.last_file_sha256 = None;
                        g.last_erasure_generation = erasure_generation;
                    }
                    tracing::warn!(
                        snapshot_key = %snapshot_object_key,
                        erasure_generation,
                        uncompressed_bytes,
                        max_bytes,
                        "Multi-VM ingest dropped older-generation .prev mmap fail-closed: remote oversized manifest has newer erasure_generation (P0 #6)"
                    );
                    (true, None)
                } else {
                    if let Ok(mut g) = disk_cursor.lock() {
                        if !etag.trim().is_empty() {
                            g.last_manifest_etag = Some(etag);
                        }
                        g.last_erasure_generation =
                            g.last_erasure_generation.max(erasure_generation);
                    }
                    (false, existing)
                }
            }
            Ok(crate::storage::prevalence_disk::DiskIndexSyncOutcome::Unchanged { etag }) => {
                if let Ok(mut g) = disk_cursor.lock() {
                    if !etag.trim().is_empty() {
                        g.last_manifest_etag = Some(etag);
                    }
                }
                (false, existing)
            }
            Err(err) => {
                tracing::warn!(
                    snapshot_key = %snapshot_object_key,
                    error = %err,
                    "Multi-VM ingest .prev disk index sync failed; retaining existing disk tier"
                );
                (false, existing)
            }
        }
    }

    /// Execute one non-blocking sync poll on Tokio's blocking pool, invoking `on_snapshot` on change.
    pub async fn sync_once_with<F>(&self, on_snapshot: F) -> Result<PrevalenceSyncOutcome>
    where
        F: FnMut(Arc<PrevalenceSnapshot>) + Send + 'static,
    {
        let store = Arc::clone(&self.object_store);
        let prefix = self.prefix.clone();
        let sync_mu = Arc::clone(&self.sync_mu);
        let state = Arc::clone(&self.state);
        let disk_cache_dir = self.disk_cache_dir.clone();
        let disk_cursor = Arc::clone(&self.disk_cursor);
        let live_disk_index = Arc::clone(&self.live_disk_index);
        let snap_obj_key = self.object_key();
        tokio::task::spawn_blocking(move || {
            // P1 #7d: Hold `sync_mu` across BOTH polls so concurrent callers cannot interleave.
            let _sync_guard = sync_mu
                .lock()
                .map_err(|_| anyhow!("PrevalenceSyncLoop sync mutex poisoned"))?;
            let (disk_changed, disk_idx) = Self::poll_disk_index_blocking(
                store.as_ref(),
                &snap_obj_key,
                disk_cache_dir.as_deref(),
                disk_cursor.as_ref(),
                &live_disk_index,
            );
            let mut guard = state
                .lock()
                .map_err(|_| anyhow!("PrevalenceSyncLoop state mutex poisoned"))?;
            let mut on_snapshot = on_snapshot;
            let mut invoked = false;
            let cursor_for_cb = Arc::clone(&disk_cursor);
            let live_slot_for_cb = Arc::clone(&live_disk_index);
            let has_disk_dir = disk_cache_dir.is_some();
            let outcome = sync_prevalence_snapshot_once(store.as_ref(), &prefix, &mut guard, |snap| {
                invoked = true;
                if let Ok(mut dc) = cursor_for_cb.lock() {
                    dc.has_base_snapshot = true;
                    dc.installed_disk_only = false;
                }
                let effective = if has_disk_dir {
                    let owned = Arc::try_unwrap(snap).unwrap_or_else(|a| (*a).clone());
                    Arc::new(owned.with_shared_disk_index(Arc::clone(&live_slot_for_cb)))
                } else {
                    snap
                };
                on_snapshot(effective);
            })?;
            if !invoked && disk_changed {
                if let Ok(mut dc) = disk_cursor.lock() {
                    if !dc.has_base_snapshot {
                        if let Some(idx) = disk_idx {
                            let mut shell = PrevalenceSnapshot::default();
                            shell.built_at_ms = idx.built_at_ms();
                            let disk_only = Arc::new(
                                shell.with_shared_disk_index(Arc::clone(&live_disk_index)),
                            );
                            dc.installed_disk_only = true;
                            on_snapshot(disk_only);
                        } else if dc.installed_disk_only {
                            // P1 #7a: Clear disk-only shell snapshot fail-closed on GDPR Cleared /
                            // NotFound / Oversized drop!
                            dc.installed_disk_only = false;
                            on_snapshot(Arc::new(PrevalenceSnapshot::default()));
                        }
                    }
                }
            }
            Ok(outcome)
        })
        .await
        .context("join PrevalenceSyncLoop::sync_once_with task")?
    }

    /// Execute one non-blocking sync poll, hot-swapping `builder` (and optional `enricher`) on change.
    pub async fn sync_once_into_builder(
        &self,
        builder: Arc<Mutex<PrevalenceBuilder>>,
        enricher: Option<Arc<IngestEnricher>>,
    ) -> Result<PrevalenceSyncOutcome> {
        let store = Arc::clone(&self.object_store);
        let prefix = self.prefix.clone();
        let sync_mu = Arc::clone(&self.sync_mu);
        let state = Arc::clone(&self.state);
        let disk_cache_dir = self.disk_cache_dir.clone();
        let disk_cursor = Arc::clone(&self.disk_cursor);
        let live_disk_index = Arc::clone(&self.live_disk_index);
        let snap_obj_key = self.object_key();
        tokio::task::spawn_blocking(move || {
            // P1 #7d: Hold `sync_mu` across BOTH polls so concurrent callers cannot interleave.
            let _sync_guard = sync_mu
                .lock()
                .map_err(|_| anyhow!("PrevalenceSyncLoop sync mutex poisoned"))?;
            let (disk_changed, disk_idx) = Self::poll_disk_index_blocking(
                store.as_ref(),
                &snap_obj_key,
                disk_cache_dir.as_deref(),
                disk_cursor.as_ref(),
                &live_disk_index,
            );
            let mut guard = state
                .lock()
                .map_err(|_| anyhow!("PrevalenceSyncLoop state mutex poisoned"))?;
            let mut swap_err: Option<anyhow::Error> = None;
            let mut snap_updated = false;
            let cursor_for_cb = Arc::clone(&disk_cursor);
            let live_slot_for_cb = Arc::clone(&live_disk_index);
            let has_disk_dir = disk_cache_dir.is_some();
            let outcome = sync_prevalence_snapshot_once(store.as_ref(), &prefix, &mut guard, |snap| {
                snap_updated = true;
                if let Ok(mut dc) = cursor_for_cb.lock() {
                    dc.has_base_snapshot = true;
                    dc.installed_disk_only = false;
                }
                if let Err(err) = hot_swap_prevalence_builder(builder.as_ref(), snap.as_ref()) {
                    swap_err = Some(err);
                    return;
                }
                if let Some(enr) = enricher.as_deref() {
                    let effective = if has_disk_dir {
                        let owned = Arc::try_unwrap(snap).unwrap_or_else(|a| (*a).clone());
                        Arc::new(owned.with_shared_disk_index(Arc::clone(&live_slot_for_cb)))
                    } else {
                        snap
                    };
                    enr.hot_swap_prevalence(effective);
                }
            })?;
            if let Some(err) = swap_err {
                return Err(err);
            }
            if !snap_updated && disk_changed {
                if let Ok(mut dc) = disk_cursor.lock() {
                    if !dc.has_base_snapshot {
                        if let Some(idx) = disk_idx {
                            let mut shell = PrevalenceSnapshot::default();
                            shell.built_at_ms = idx.built_at_ms();
                            let disk_only = Arc::new(
                                shell.with_shared_disk_index(Arc::clone(&live_disk_index)),
                            );
                            dc.installed_disk_only = true;
                            if let Some(enr) = enricher.as_deref() {
                                enr.hot_swap_prevalence(disk_only);
                            }
                        } else if dc.installed_disk_only {
                            // P1 #7a: Clear disk-only shell snapshot fail-closed on GDPR Cleared /
                            // NotFound / Oversized drop!
                            dc.installed_disk_only = false;
                            if let Some(enr) = enricher.as_deref() {
                                enr.hot_swap_prevalence(Arc::new(PrevalenceSnapshot::default()));
                            }
                        }
                    }
                }
            }
            Ok(outcome)
        })
        .await
        .context("join PrevalenceSyncLoop::sync_once_into_builder task")?
    }

    /// Spawn a background Tokio task polling object storage until `shutdown_rx` signals `true`.
    pub fn spawn_with_callback<F>(
        self,
        mut shutdown_rx: watch::Receiver<bool>,
        on_snapshot: F,
    ) -> JoinHandle<PrevalenceSyncState>
    where
        F: Fn(Arc<PrevalenceSnapshot>) + Send + Sync + 'static,
    {
        let callback = Arc::new(on_snapshot);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(self.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let cb = Arc::clone(&callback);
                        match self.sync_once_with(move |snap| cb(snap)).await {
                            Ok(PrevalenceSyncOutcome::Updated { version, entity_count, .. }) => {
                                tracing::info!(
                                    object_key = %self.object_key(),
                                    version = %version,
                                    entity_count,
                                    "Multi-VM ingest hot-swapped PrevalenceSnapshot from ObjectStore"
                                );
                            }
                            Ok(PrevalenceSyncOutcome::Unchanged { .. })
                            | Ok(PrevalenceSyncOutcome::NotFound) => {}
                            Err(err) => {
                                tracing::warn!(
                                    object_key = %self.object_key(),
                                    error = %err,
                                    "Multi-VM ingest prevalence snapshot sync failed; retaining existing snapshot"
                                );
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            self.state_snapshot()
        })
    }

    /// Spawn a background Tokio task keeping `builder` (and optional `enricher`) synchronized with
    /// object storage until `shutdown_rx` signals `true`.
    pub fn spawn_for_builder(
        self,
        builder: Arc<Mutex<PrevalenceBuilder>>,
        enricher: Option<Arc<IngestEnricher>>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<PrevalenceSyncState> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(self.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        match self
                            .sync_once_into_builder(Arc::clone(&builder), enricher.clone())
                            .await
                        {
                            Ok(PrevalenceSyncOutcome::Updated { version, entity_count, .. }) => {
                                tracing::info!(
                                    object_key = %self.object_key(),
                                    version = %version,
                                    entity_count,
                                    "Multi-VM ingest hot-swapped PrevalenceBuilder from ObjectStore"
                                );
                            }
                            Ok(PrevalenceSyncOutcome::Unchanged { .. })
                            | Ok(PrevalenceSyncOutcome::NotFound) => {}
                            Err(err) => {
                                tracing::warn!(
                                    object_key = %self.object_key(),
                                    error = %err,
                                    "Multi-VM ingest prevalence builder sync failed; retaining existing state"
                                );
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            self.state_snapshot()
        })
    }
}

// =============================================================================
// 6b. Multi-VM Ingest Entity Directory Sync (`entity_directory/entity_dir.snap`)
// =============================================================================

/// Environment variable overriding the Multi-VM Entity Directory sync poll interval (seconds).
pub const ENTITY_DIR_SYNC_INTERVAL_SECS_ENV: &str = "NANO_ENTITY_DIR_SYNC_SECS";
/// Default Multi-VM Entity Directory sync poll interval (`60s`).
pub const DEFAULT_ENTITY_DIR_SYNC_INTERVAL_SECS: u64 = 60;

/// Live status cursor maintained by [`EntityDirectorySyncLoop`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntityDirectorySyncState {
    pub last_etag: Option<String>,
    /// P1-11 / P2-8: ETag of a snapshot that failed decode or exceeded `max_snapshot_bytes`,
    /// remembered so nodes do not re-download the exact same failing object every 60s until a
    /// newer snapshot is published.
    pub last_failed_etag: Option<String>,
    pub last_sha256: Option<String>,
    pub last_revision: Option<String>,
    pub last_erasure_generation: u64,
    pub last_entry_count: usize,
    pub last_synced_at_ms: Option<i64>,
    pub syncs_applied: u64,
    pub syncs_skipped_unchanged: u64,
    pub syncs_skipped_failed: u64,
    pub syncs_skipped_oversize: u64,
    pub syncs_not_found: u64,
    pub had_snapshot: bool,
}

/// Result of a single [`EntityDirectorySyncLoop`] poll against object storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityDirectorySyncOutcome {
    Updated {
        etag: String,
        sha256: String,
        revision: String,
        erasure_generation: u64,
        entry_count: usize,
    },
    Unchanged {
        etag: String,
    },
    NotFound,
}

/// Upload a normalized CrowdStrike FDR lookup [`SegmentIdentitySidecar`] (`aidmaster`,
/// `managedassets`, `userinfo`) via the Multi-VM fast-lane entity-directory delta protocol:
/// 1. Check GDPR erasure generation BEFORE upload (`prevalence_erasure_generation`).
/// 2. Encode via [`encode_identity_sidecar_zstd`] and conditionally PUT
///    `entity_dir_delta_key(prefix, gen_before, &format!("fdr_{batch_hash_16}"))`
///    with `If-None-Match: *` (`CasConflict` treated as idempotent success -> `Ok(false)`).
/// 3. Re-check GDPR erasure generation AFTER upload; if it advanced during the PUT, delete the
///    delta fail-closed and return `Ok(false)`.
/// 4. Call `catalog.bump_prevalence_delta_seq(node_id)` so the compactor folds the delta promptly.
pub async fn upload_fdr_lookups_sidecar(
    store: Arc<dyn ObjectStore>,
    catalog: Arc<dyn SegmentCatalog>,
    key_prefix: &str,
    node_id: &str,
    batch_hash_16: &str,
    sidecar: SegmentIdentitySidecar,
) -> Result<bool> {
    if sidecar.is_empty() {
        return Ok(false);
    }
    let ed_ns =
        crate::storage::catalog::normalize_prevalence_namespace(&entity_dir_object_key(key_prefix));
    let gen_before = catalog
        .prevalence_erasure_generation(&ed_ns)
        .await
        .context("read entity-directory GDPR erasure generation before FDR delta upload")?;

    let delta_key = entity_dir_delta_key(key_prefix, gen_before, &format!("fdr_{batch_hash_16}"));
    let delta_key_put = delta_key.clone();
    let store_put = Arc::clone(&store);
    let uploaded_new: bool = tokio::task::spawn_blocking(move || -> Result<bool> {
        let zst = encode_identity_sidecar_zstd(&sidecar)
            .context("encode FDR lookups OCSFIDL1 sidecar")?;
        match store_put.put_if_match(&delta_key_put, &zst, None) {
            Ok(_) => Ok(true),
            Err(StorageError::CasConflict { .. }) => Ok(false),
            Err(err) => Err(anyhow!(
                "conditional PUT FDR entity-directory delta {delta_key_put}: {err}"
            )),
        }
    })
    .await
    .context("join FDR lookups delta upload task")??;

    if !uploaded_new {
        return Ok(false);
    }

    let gen_after = catalog
        .prevalence_erasure_generation(&ed_ns)
        .await
        .unwrap_or(gen_before.saturating_add(1));
    if gen_after != gen_before {
        let store_del = Arc::clone(&store);
        let del_key = delta_key.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = store_del.delete(&del_key);
        })
        .await;
        return Ok(false);
    }

    if let Err(err) = catalog.bump_prevalence_delta_seq(node_id).await {
        tracing::warn!(
            node_id,
            key = %delta_key,
            error = %err,
            "best-effort bump_prevalence_delta_seq after FDR lookups delta upload failed"
        );
    }
    Ok(true)
}

/// Poll object storage once for the Compactor's published `entity_directory/entity_dir.snap`.
///
/// - `HEAD` ETag short-circuits unchanged snapshots with zero GET bandwidth.
/// - Enforces [`configured_entity_dir_snapshot_max_bytes()`] before downloading.
/// - Handles `StorageError::NotFound` by clearing any previously installed snapshot (`on_snapshot(None)`).
pub fn sync_entity_directory_snapshot_once<F>(
    object_store: &dyn ObjectStore,
    prefix: &str,
    state: &mut EntityDirectorySyncState,
    mut on_snapshot: F,
) -> Result<EntityDirectorySyncOutcome>
where
    F: FnMut(Option<Arc<EntityDirectorySnapshot>>),
{
    let object_key = entity_dir_object_key(prefix);
    let max_snapshot_bytes = configured_entity_dir_snapshot_max_bytes();
    let meta = match object_store.head(&object_key) {
        Ok(m) => m,
        Err(StorageError::NotFound { .. }) => {
            state.syncs_not_found = state.syncs_not_found.saturating_add(1);
            state.last_failed_etag = None;
            if state.had_snapshot {
                state.had_snapshot = false;
                state.last_etag = None;
                state.last_sha256 = None;
                state.last_revision = None;
                state.last_entry_count = 0;
                on_snapshot(None);
            }
            return Ok(EntityDirectorySyncOutcome::NotFound);
        }
        Err(err) => {
            return Err(anyhow!(
                "head remote entity directory snapshot {object_key}: {err}"
            ));
        }
    };

    let etag = meta.etag.trim().to_string();
    if !etag.is_empty() && state.last_etag.as_deref() == Some(etag.as_str()) {
        state.syncs_skipped_unchanged = state.syncs_skipped_unchanged.saturating_add(1);
        return Ok(EntityDirectorySyncOutcome::Unchanged { etag });
    }
    if !etag.is_empty() && state.last_failed_etag.as_deref() == Some(etag.as_str()) {
        state.syncs_skipped_failed = state.syncs_skipped_failed.saturating_add(1);
        return Ok(EntityDirectorySyncOutcome::Unchanged { etag });
    }

    if meta.size > max_snapshot_bytes as u64 {
        state.syncs_skipped_oversize = state.syncs_skipped_oversize.saturating_add(1);
        crate::storage::entity_directory::record_entity_dir_snapshot_oversize_skip();
        if !etag.is_empty() {
            state.last_failed_etag = Some(etag);
        }
        tracing::warn!(
            object_key = %object_key,
            remote_bytes = meta.size,
            max_snapshot_bytes,
            oversize_skips_total = crate::storage::entity_directory::entity_dir_snapshot_oversize_skips_total(),
            "skipping remote entity directory snapshot exceeding cap (configure fleet-wide NANO_ENTITY_DIR_MAX_SNAPSHOT_BYTES if intentional)"
        );
        bail!(
            "remote entity directory snapshot {object_key} size {} exceeds cap {max_snapshot_bytes}",
            meta.size
        );
    }

    let bytes = match object_store.get_all(&object_key) {
        Ok(b) => b,
        Err(StorageError::NotFound { .. }) => {
            state.syncs_not_found = state.syncs_not_found.saturating_add(1);
            state.last_failed_etag = None;
            if state.had_snapshot {
                state.had_snapshot = false;
                state.last_etag = None;
                state.last_sha256 = None;
                state.last_revision = None;
                state.last_entry_count = 0;
                on_snapshot(None);
            }
            return Ok(EntityDirectorySyncOutcome::NotFound);
        }
        Err(err) => {
            return Err(anyhow!(
                "download remote entity directory snapshot {object_key}: {err}"
            ));
        }
    };

    if bytes.len() > max_snapshot_bytes {
        state.syncs_skipped_oversize = state.syncs_skipped_oversize.saturating_add(1);
        crate::storage::entity_directory::record_entity_dir_snapshot_oversize_skip();
        if !etag.is_empty() {
            state.last_failed_etag = Some(etag);
        }
        bail!(
            "downloaded entity directory snapshot {object_key} size {} exceeds cap {max_snapshot_bytes}",
            bytes.len()
        );
    }

    let content_sha256 = hex_encode(&sha256(&bytes));
    if state.last_sha256.as_deref() == Some(content_sha256.as_str()) {
        if !etag.is_empty() {
            state.last_etag = Some(etag.clone());
        }
        state.last_failed_etag = None;
        state.syncs_skipped_unchanged = state.syncs_skipped_unchanged.saturating_add(1);
        return Ok(EntityDirectorySyncOutcome::Unchanged {
            etag: if etag.is_empty() {
                content_sha256
            } else {
                etag
            },
        });
    }

    let snap = match decode_entity_directory_snapshot_bytes_with_cap(&bytes, max_snapshot_bytes) {
        Ok(s) => s,
        Err(err) => {
            // P1-11: Remember failing ETag so N-1 / incompatible readers do not re-download the
            // same snapshot on every 60s poll until a newer snapshot is published.
            if !etag.is_empty() {
                state.last_failed_etag = Some(etag);
            }
            return Err(err)
                .with_context(|| format!("decode remote entity directory snapshot {object_key}"));
        }
    };
    let entry_count = snap.total_entries();
    let revision = snap.revision().to_string();
    let erasure_generation = snap.erasure_generation();
    let is_empty = snap.is_empty();
    let snap_arc = Arc::new(snap);
    if is_empty {
        on_snapshot(None);
    } else {
        on_snapshot(Some(snap_arc));
    }

    state.last_etag = (!etag.is_empty()).then_some(etag.clone());
    state.last_failed_etag = None;
    state.last_sha256 = Some(content_sha256.clone());
    state.last_revision = Some(revision.clone());
    state.last_erasure_generation = erasure_generation;
    state.last_entry_count = entry_count;
    state.last_synced_at_ms = Some(now_unix_ms());
    state.syncs_applied = state.syncs_applied.saturating_add(1);
    state.had_snapshot = !is_empty;

    Ok(EntityDirectorySyncOutcome::Updated {
        etag: if etag.is_empty() {
            content_sha256.clone()
        } else {
            etag
        },
        sha256: content_sha256,
        revision,
        erasure_generation,
        entry_count,
    })
}

/// Periodic background sync loop for `NodeRole::Ingest` VMs that polls
/// `HEAD entity_directory/entity_dir.snap` (default 60s, configurable via
/// `NANO_ENTITY_DIR_SYNC_SECS`) and hot-swaps updated snapshots into [`IngestEnricher`]
/// (or clears on `NotFound` / empty scrubbed snapshot).
#[derive(Clone)]
pub struct EntityDirectorySyncLoop {
    object_store: Arc<dyn ObjectStore>,
    prefix: String,
    interval: Duration,
    sync_mu: Arc<Mutex<()>>,
    state: Arc<Mutex<EntityDirectorySyncState>>,
}

impl EntityDirectorySyncLoop {
    pub fn new(
        object_store: Arc<dyn ObjectStore>,
        prefix: impl Into<String>,
        interval: Duration,
    ) -> Self {
        Self {
            object_store,
            prefix: prefix.into(),
            interval: interval.max(Duration::from_millis(50)),
            sync_mu: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(EntityDirectorySyncState::default())),
        }
    }

    pub fn object_key(&self) -> String {
        entity_dir_object_key(&self.prefix)
    }

    pub fn state_snapshot(&self) -> EntityDirectorySyncState {
        self.state
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn sync_once_blocking_with<F>(&self, on_snapshot: F) -> Result<EntityDirectorySyncOutcome>
    where
        F: FnMut(Option<Arc<EntityDirectorySnapshot>>),
    {
        let _sync_guard = self
            .sync_mu
            .lock()
            .map_err(|_| anyhow!("EntityDirectorySyncLoop sync mutex poisoned"))?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow!("EntityDirectorySyncLoop state mutex poisoned"))?;
        sync_entity_directory_snapshot_once(
            self.object_store.as_ref(),
            &self.prefix,
            &mut guard,
            on_snapshot,
        )
    }

    /// Execute one non-blocking sync poll on Tokio's blocking pool, invoking `on_snapshot` on
    /// change (`Some(snap)` on non-empty update, `None` on `NotFound` / empty scrubbed snapshot).
    pub async fn sync_once_with<F>(&self, on_snapshot: F) -> Result<EntityDirectorySyncOutcome>
    where
        F: FnMut(Option<Arc<EntityDirectorySnapshot>>) + Send + 'static,
    {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.sync_once_blocking_with(on_snapshot))
            .await
            .context("join EntityDirectorySyncLoop::sync_once_with task")?
    }

    /// Execute one sync poll and apply directly to `enricher` (`hot_swap_entity_directory` or
    /// `clear_entity_directory` on `NotFound` / empty snapshot).
    pub async fn sync_once_into_enricher(
        &self,
        enricher: Arc<IngestEnricher>,
    ) -> Result<EntityDirectorySyncOutcome> {
        self.sync_once_with(move |snap_opt| match snap_opt {
            Some(snap) => {
                enricher.hot_swap_entity_directory(snap);
            }
            None => {
                enricher.clear_entity_directory();
            }
        })
        .await
    }

    /// Spawn a background Tokio task polling object storage until `shutdown_rx` signals `true`.
    pub fn spawn_for_enricher(
        self,
        enricher: Arc<IngestEnricher>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<EntityDirectorySyncState> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(self.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        match self.sync_once_into_enricher(Arc::clone(&enricher)).await {
                            Ok(EntityDirectorySyncOutcome::Updated {
                                revision,
                                entry_count,
                                erasure_generation,
                                ..
                            }) => {
                                tracing::info!(
                                    object_key = %self.object_key(),
                                    revision = %revision,
                                    entry_count,
                                    erasure_generation,
                                    "Multi-VM ingest hot-swapped EntityDirectorySnapshot from ObjectStore"
                                );
                            }
                            Ok(EntityDirectorySyncOutcome::Unchanged { .. })
                            | Ok(EntityDirectorySyncOutcome::NotFound) => {}
                            Err(err) => {
                                tracing::warn!(
                                    object_key = %self.object_key(),
                                    error = %err,
                                    "Multi-VM ingest entity directory sync failed; retaining existing snapshot"
                                );
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            self.state_snapshot()
        })
    }

    /// Spawn a dedicated blocking OS thread polling object storage until `stop` is set to `true`.
    pub fn spawn_blocking(
        self,
        enricher: Arc<IngestEnricher>,
        stop: Arc<std::sync::atomic::AtomicBool>,
    ) -> std::thread::JoinHandle<EntityDirectorySyncState> {
        std::thread::Builder::new()
            .name("entity-dir-sync".into())
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let res = self.sync_once_blocking_with(|snap_opt| match snap_opt {
                        Some(snap) => {
                            enricher.hot_swap_entity_directory(snap);
                        }
                        None => {
                            enricher.clear_entity_directory();
                        }
                    });
                    match res {
                        Ok(EntityDirectorySyncOutcome::Updated {
                            revision,
                            entry_count,
                            erasure_generation,
                            ..
                        }) => {
                            tracing::info!(
                                object_key = %self.object_key(),
                                revision = %revision,
                                entry_count,
                                erasure_generation,
                                "Multi-VM ingest (blocking sync) hot-swapped EntityDirectorySnapshot"
                            );
                        }
                        Ok(EntityDirectorySyncOutcome::Unchanged { .. })
                        | Ok(EntityDirectorySyncOutcome::NotFound) => {}
                        Err(err) => {
                            tracing::warn!(
                                object_key = %self.object_key(),
                                error = %err,
                                "Multi-VM ingest (blocking sync) entity directory poll failed; retaining existing snapshot"
                            );
                        }
                    }
                    let deadline = Instant::now() + self.interval;
                    while Instant::now() < deadline && !stop.load(Ordering::Acquire) {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        std::thread::sleep(rem.min(Duration::from_millis(50)));
                    }
                }
                self.state_snapshot()
            })
            .expect("spawn entity-dir-sync thread")
    }
}


/// RAII cleanup guard for scratch temp files in Multi-VM reparse / GDPR streaming paths.
struct ScratchFileGuard(PathBuf);

impl Drop for ScratchFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(crate) fn cold_parquet_row_to_ocsf_record(
    row: crate::query::gear2_duckdb::ColdParquetRow,
) -> Result<OcsfRecord> {
    let id = uuid::Uuid::parse_str(&row.id)
        .map(|u| *u.as_bytes())
        .map_err(|e| anyhow!("parquet row id {}: {e}", row.id))?;
    let payload: Value = serde_json::from_str(&row.ocsf_json)
        .map_err(|e| anyhow!("parquet row {} JSON: {e}", row.id))?;
    Ok(OcsfRecord {
        id,
        event_time_ms: row.event_time_ms,
        ingest_time_ms: row.ingest_time_ms,
        class_uid: row.class_uid,
        ocsf_version: row.ocsf_version,
        source_type_id: row.source_type_id,
        source_type: row.source_type,
        wire_bytes: row.ocsf_json.len(),
        payload,
        matched_rule_ids: Vec::new(),
    })
}

fn reparse_single_record(
    orig: OcsfRecord,
    registry: &crate::ingest::ParserRegistry,
    seg_tenant: &str,
    target_source_lc: Option<&str>,
    opts: &ReparseOptions,
) -> (OcsfRecord, bool, bool, bool) {
    if let Some(st_lc) = target_source_lc {
        if !orig.source_type.eq_ignore_ascii_case(st_lc) {
            return (orig, false, false, false);
        }
    }
    if let Some(since) = opts.since_ms {
        if orig.event_time_ms < since && orig.ingest_time_ms < since {
            return (orig, false, false, false);
        }
    }
    if let Some(until) = opts.until_ms {
        if orig.event_time_ms > until {
            return (orig, false, false, false);
        }
    }
    // Direct OCSF events (`POST /v1/direct-ocsf`) are already OCSF-normalized by the upstream
    // pipeline and must never be overwritten by VRL back-parse/reparse.
    if crate::types::is_direct_ocsf_marked_payload(&orig.payload) {
        return (orig, false, false, false);
    }

    let raw_text = orig
        .payload
        .get("raw_data")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            orig.payload
                .get("message")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| serde_json::to_string(&orig.payload).unwrap_or_default());

    if raw_text.is_empty() {
        return (orig, false, false, true);
    }

    let hint_owned = target_source_lc
        .filter(|h| {
            *h != "unknown"
                && *h != "quarantined"
                && registry
                    .get_parser_info_for_tenant(seg_tenant, h)
                    .is_some()
        })
        .or_else(|| {
            let s = orig.source_type.as_str();
            if !s.is_empty()
                && !s.eq_ignore_ascii_case("unknown")
                && !s.eq_ignore_ascii_case("quarantined")
            {
                Some(s)
            } else {
                None
            }
        })
        .map(str::to_string);

    let mut reparsed = match registry.try_parse_raw_for_tenant_untrusted_outcome(
        seg_tenant,
        hint_owned.as_deref(),
        &raw_text,
        None,
        orig.ingest_time_ms,
        0,
    ) {
        Ok(Some(r)) => r,
        Ok(None) | Err(_) => return (orig, false, false, true),
    };

    let is_priv_src = |s: &str| {
        let t = s.trim();
        t.eq_ignore_ascii_case("detection_finding")
            || t.eq_ignore_ascii_case("signals")
            || t.eq_ignore_ascii_case("findings")
            || t.eq_ignore_ascii_case("audit")
            || t.eq_ignore_ascii_case("synthetics")
    };
    let orig_was_downgraded_2004 = orig
        .payload
        .pointer("/unmapped/_downgraded_class_uid")
        .is_some();
    if (orig_was_downgraded_2004 && reparsed.class_uid == 2004)
        || (is_priv_src(&reparsed.source_type) && !is_priv_src(&orig.source_type))
    {
        return (orig, false, false, true);
    }
    if orig.class_uid == 0
        && reparsed.class_uid == 0
        && !orig.source_type.is_empty()
        && !orig.source_type.eq_ignore_ascii_case("unknown")
        && (reparsed.source_type.eq_ignore_ascii_case("unknown")
            || (orig.source_type_id != 0 && reparsed.source_type_id == 0))
    {
        return (orig, false, false, true);
    }
    if orig.source_type_id != 0
        && reparsed.source_type_id == 0
        && !orig.source_type.is_empty()
        && !orig.source_type.eq_ignore_ascii_case("unknown")
    {
        reparsed.source_type = orig.source_type.clone();
        reparsed.source_type_id = orig.source_type_id;
        if let Some(md) = reparsed
            .payload
            .as_object_mut()
            .and_then(|o| o.get_mut("metadata"))
            .and_then(Value::as_object_mut)
        {
            md.insert(
                "log_source".to_string(),
                Value::String(orig.source_type.clone()),
            );
        }
    }

    let orig_uid = uuid::Uuid::from_bytes(orig.id).to_string();
    let orig_had_meta_uid = orig
        .payload
        .get("metadata")
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .is_some();
    reparsed.id = orig.id;
    reparsed.ingest_time_ms = orig.ingest_time_ms;
    if orig_had_meta_uid {
        if let Some(md) = reparsed
            .payload
            .as_object_mut()
            .and_then(|o| o.get_mut("metadata"))
            .and_then(Value::as_object_mut)
        {
            md.insert("uid".to_string(), Value::String(orig_uid));
        }
    }

    let changed = reparsed.class_uid != orig.class_uid
        || reparsed.source_type_id != orig.source_type_id
        || reparsed.payload != orig.payload;
    if changed {
        let reclassified = reparsed.class_uid != orig.class_uid;
        (reparsed, true, reclassified, true)
    } else {
        (orig, false, false, true)
    }
}

/// Streaming per-`(class_uid, ocsf_version)` segment writer for Multi-VM reparse: writes sorted
/// stripes straight to disk via [`StreamingSegmentWriter`] (`O(1 stripe)` RAM) and performs a
/// bounded stripe-cursor k-way merge only if reparsing reorders `(source_type_id, event_time_ms, id)`
/// across stripe boundaries.
struct StreamingReparseGroupWriter {
    active: Option<StreamingSegmentWriter>,
    active_path: Option<PathBuf>,
    last_key: Option<(u16, i64, [u8; 16])>,
    completed_runs: Vec<PathBuf>,
    row_count: u64,
    raw_wire_bytes: u64,
    min_event_time_ms: Option<i64>,
    max_event_time_ms: Option<i64>,
    source_type_ids: BTreeSet<u16>,
    source_type_names: BTreeMap<u16, String>,
}

impl StreamingReparseGroupWriter {
    fn new() -> Self {
        Self {
            active: None,
            active_path: None,
            last_key: None,
            completed_runs: Vec::new(),
            row_count: 0,
            raw_wire_bytes: 0,
            min_event_time_ms: None,
            max_event_time_ms: None,
            source_type_ids: BTreeSet::new(),
            source_type_names: BTreeMap::new(),
        }
    }

    fn start_new_run(
        &mut self,
        shredded_unmapped: &HashSet<String>,
        tenant: &str,
        scratch_dir: &Path,
    ) -> Result<()> {
        if let Some(prev) = self.active.take() {
            let _ = prev.finish()?;
            if let Some(p) = self.active_path.take() {
                self.completed_runs.push(p);
            }
        }
        let run_path = scratch_dir.join(format!(
            ".reparse_run_{}_{}.seg",
            std::process::id(),
            generate_ulid(now_unix_ms())
        ));
        let cfg = WriterConfig {
            segment_id: format!("run_{}", generate_ulid(now_unix_ms())),
            tenant_id: tenant.to_string(),
            logical_path: Some(run_path.to_string_lossy().to_string()),
            ..WriterConfig::default()
        };
        let writer =
            StreamingSegmentWriter::create(&run_path, cfg, shredded_unmapped.clone(), false)?;
        self.active = Some(writer);
        self.active_path = Some(run_path);
        self.last_key = None;
        Ok(())
    }

    fn push_sorted_batch(
        &mut self,
        mut recs: Vec<OcsfRecord>,
        shredded_unmapped: &HashSet<String>,
        tenant: &str,
        scratch_dir: &Path,
    ) -> Result<()> {
        if recs.is_empty() {
            return Ok(());
        }
        recs.sort_by_key(|r| (r.source_type_id, r.event_time_ms, r.id));
        let first_key = (recs[0].source_type_id, recs[0].event_time_ms, recs[0].id);
        let need_new_run = self.active.is_none()
            || self.last_key.is_some_and(|prev| first_key < prev);
        if need_new_run {
            self.start_new_run(shredded_unmapped, tenant, scratch_dir)?;
        }
        let w = self.active.as_mut().expect("active StreamingSegmentWriter");
        for r in recs {
            self.row_count = self.row_count.saturating_add(1);
            self.raw_wire_bytes = self.raw_wire_bytes.saturating_add(r.wire_bytes as u64);
            self.min_event_time_ms = Some(
                self.min_event_time_ms
                    .map_or(r.event_time_ms, |m| m.min(r.event_time_ms)),
            );
            self.max_event_time_ms = Some(
                self.max_event_time_ms
                    .map_or(r.event_time_ms, |m| m.max(r.event_time_ms)),
            );
            self.source_type_ids.insert(r.source_type_id);
            if !r.source_type.is_empty() {
                self.source_type_names
                    .entry(r.source_type_id)
                    .or_insert_with(|| r.source_type.clone());
            }
            let key = (r.source_type_id, r.event_time_ms, r.id);
            w.push(r)?;
            self.last_key = Some(key);
        }
        Ok(())
    }

    fn finish_to_file(
        mut self,
        segment_id: &str,
        tenant: &str,
        object_key: &str,
        shredded_unmapped: &HashSet<String>,
        scratch_dir: &Path,
    ) -> Result<PathBuf> {
        if let Some(w) = self.active.take() {
            let _ = w.finish()?;
            if let Some(p) = self.active_path.take() {
                self.completed_runs.push(p);
            }
        }
        let runs = std::mem::take(&mut self.completed_runs);
        let _run_guards: Vec<ScratchFileGuard> =
            runs.iter().cloned().map(ScratchFileGuard).collect();

        let final_path = scratch_dir.join(format!(
            ".reparse_out_{}_{}.seg",
            std::process::id(),
            generate_ulid(now_unix_ms())
        ));
        let cfg = WriterConfig {
            segment_id: segment_id.to_string(),
            tenant_id: tenant.to_string(),
            logical_path: Some(object_key.to_string()),
            ..WriterConfig::default()
        };
        let mut out_writer =
            StreamingSegmentWriter::create(&final_path, cfg, shredded_unmapped.clone(), false)?;

        if runs.len() == 1 {
            let reader = SegmentReader::open_local(&runs[0])?;
            for s_idx in 0..reader.stripe_count() {
                for rec in read_stripe_records(&reader, s_idx)? {
                    out_writer.push(rec)?;
                }
            }
        } else {
            struct RunCursor {
                reader: SegmentReader,
                next_stripe: u32,
                buf: std::vec::IntoIter<OcsfRecord>,
            }
            impl RunCursor {
                fn next_record(&mut self) -> Result<Option<OcsfRecord>> {
                    loop {
                        if let Some(rec) = self.buf.next() {
                            return Ok(Some(rec));
                        }
                        if self.next_stripe >= self.reader.stripe_count() {
                            return Ok(None);
                        }
                        let recs = read_stripe_records(&self.reader, self.next_stripe)?;
                        self.next_stripe += 1;
                        self.buf = recs.into_iter();
                    }
                }
            }

            let mut cursors: Vec<RunCursor> = Vec::with_capacity(runs.len());
            let mut heap: BinaryHeap<Reverse<((u16, i64, [u8; 16]), usize)>> = BinaryHeap::new();
            let mut head_recs: Vec<Option<OcsfRecord>> = Vec::with_capacity(runs.len());

            for (run_idx, run_path) in runs.iter().enumerate() {
                let reader = SegmentReader::open_local(run_path)?;
                let mut cursor = RunCursor {
                    reader,
                    next_stripe: 0,
                    buf: Vec::new().into_iter(),
                };
                let first = cursor.next_record()?;
                if let Some(ref rec) = first {
                    heap.push(Reverse((
                        (rec.source_type_id, rec.event_time_ms, rec.id),
                        run_idx,
                    )));
                }
                head_recs.push(first);
                cursors.push(cursor);
            }

            while let Some(Reverse((_, run_idx))) = heap.pop() {
                if let Some(rec) = head_recs[run_idx].take() {
                    out_writer.push(rec)?;
                }
                if let Some(next_rec) = cursors[run_idx].next_record()? {
                    heap.push(Reverse((
                        (next_rec.source_type_id, next_rec.event_time_ms, next_rec.id),
                        run_idx,
                    )));
                    head_recs[run_idx] = Some(next_rec);
                }
            }
        }

        let _ = out_writer.finish()?;
        Ok(final_path)
    }
}

impl Drop for StreamingReparseGroupWriter {
    fn drop(&mut self) {
        self.active = None;
        if let Some(p) = self.active_path.take() {
            let _ = fs::remove_file(p);
        }
        for p in self.completed_runs.drain(..) {
            let _ = fs::remove_file(p);
        }
    }
}

fn push_reparse_stripe_into_groups(
    groups: &mut BTreeMap<(u32, OcsfVersion), StreamingReparseGroupWriter>,
    recs: Vec<OcsfRecord>,
    shredded_unmapped: &HashSet<String>,
    tenant: &str,
    scratch_dir: &Path,
) -> Result<()> {
    let mut by_group: BTreeMap<(u32, OcsfVersion), Vec<OcsfRecord>> = BTreeMap::new();
    for rec in recs {
        by_group
            .entry((rec.class_uid, rec.ocsf_version))
            .or_default()
            .push(rec);
    }
    for (gkey, group_recs) in by_group {
        groups
            .entry(gkey)
            .or_insert_with(StreamingReparseGroupWriter::new)
            .push_sorted_batch(group_recs, shredded_unmapped, tenant, scratch_dir)?;
    }
    Ok(())
}

// =============================================================================
// Multi-VM physical GDPR erasure over the shared catalog (round 3 #7)
// =============================================================================

/// Where a GDPR rewrite writes its replacement segments.
pub struct GdprCatalogRewriteTarget<'a> {
    pub node_id: &'a str,
    pub key_prefix: &'a str,
    pub uri_base: &'a str,
    pub scratch_dir: &'a Path,
}

/// Stream-scan a single `.seg` or `.parquet` segment on disk for GDPR erasure:
/// - For `.seg`: reads ONE stripe at a time (`read_stripe_records`, `<= 64k` rows) and streams
///   surviving rows directly into [`StreamingSegmentWriter`] (`O(1 stripe)` RAM!).
/// - For `.parquet`: performs an `O(1)` streaming probe pass first so untouched segments allocate
///   zero `Vec<OcsfRecord>`, and only materializes filtered records for rewriting when matched.
async fn gdpr_process_one_catalog_segment(
    store: &dyn ObjectStore,
    catalog: &dyn SegmentCatalog,
    target: &GdprCatalogRewriteTarget<'_>,
    seg: &CatalogSegmentRecord,
    tenant: &str,
    compiled: &CompiledGdprRules,
    report: &mut GdprPurgeReport,
) -> Result<()> {
    fs::create_dir_all(target.scratch_dir)?;
    let src_tmp = target.scratch_dir.join(format!(
        ".gdpr_src_{}_{}.{}",
        std::process::id(),
        generate_ulid(now_unix_ms()),
        seg.format.extension()
    ));
    let _src_guard = ScratchFileGuard(src_tmp.clone());
    store
        .download_to_path(&seg.object_key, &src_tmp)
        .map_err(anyhow::Error::from)
        .with_context(|| format!("read segment {}", seg.segment_id))?;

    match seg.format {
        SegmentFormat::Seg => {
            let reader = SegmentReader::open_local(&src_tmp)
                .with_context(|| format!("read segment {}", seg.segment_id))?;
            let shredded_unmapped: HashSet<String> =
                reader.shredded_unmapped_paths().iter().cloned().collect();
            let now = now_unix_ms();
            let ulid = generate_ulid(now);
            let new_seg_id = format!(
                "seg_{}_{}",
                sanitize_key_component(target.node_id, "node-0"),
                ulid
            );
            let new_object_key = build_rewrite_object_key(
                seg,
                target.key_prefix,
                target.node_id,
                tenant,
                seg.max_event_time_ms,
                &ulid,
                seg.class_uid,
                SegmentFormat::Seg,
            );
            verify_rewrite_key_preserves_source_context_with_prefix(
                seg,
                target.key_prefix,
                &new_object_key,
            )?;
            let out_tmp = target.scratch_dir.join(format!(
                ".gdpr_out_{}_{}.seg",
                std::process::id(),
                generate_ulid(now)
            ));
            let _out_guard = ScratchFileGuard(out_tmp.clone());

            let mut writer_opt: Option<StreamingSegmentWriter> = None;
            let mut seg_dropped = 0u64;
            let mut seg_redacted = 0u64;
            let mut kept_rows = 0u64;
            let mut raw_wire_bytes = 0u64;
            let mut min_t: Option<i64> = None;
            let mut max_t: Option<i64> = None;

            for s_idx in 0..reader.stripe_count() {
                let mut stripe_recs = read_stripe_records(&reader, s_idx)
                    .with_context(|| format!("read segment {}", seg.segment_id))?;
                report.rows_scanned += stripe_recs.len() as u64;
                let (d, r) = compiled.apply_to_records(tenant, &mut stripe_recs);
                seg_dropped += d;
                seg_redacted += r;

                if seg_dropped + seg_redacted > 0 && writer_opt.is_none() {
                    let cfg = WriterConfig {
                        segment_id: new_seg_id.clone(),
                        tenant_id: tenant.to_string(),
                        logical_path: Some(new_object_key.clone()),
                        ..WriterConfig::default()
                    };
                    let mut w = StreamingSegmentWriter::create(
                        &out_tmp,
                        cfg,
                        shredded_unmapped.clone(),
                        false,
                    )?;
                    // Replay unchanged preceding stripes one stripe at a time into the writer.
                    for prev_idx in 0..s_idx {
                        let prev_recs = read_stripe_records(&reader, prev_idx)?;
                        for rec in prev_recs {
                            kept_rows = kept_rows.saturating_add(1);
                            raw_wire_bytes =
                                raw_wire_bytes.saturating_add(rec.wire_bytes as u64);
                            min_t =
                                Some(min_t.map_or(rec.event_time_ms, |m| m.min(rec.event_time_ms)));
                            max_t =
                                Some(max_t.map_or(rec.event_time_ms, |m| m.max(rec.event_time_ms)));
                            w.push(rec)?;
                        }
                    }
                    writer_opt = Some(w);
                }

                if let Some(ref mut w) = writer_opt {
                    for rec in stripe_recs {
                        kept_rows = kept_rows.saturating_add(1);
                        raw_wire_bytes = raw_wire_bytes.saturating_add(rec.wire_bytes as u64);
                        min_t = Some(min_t.map_or(rec.event_time_ms, |m| m.min(rec.event_time_ms)));
                        max_t = Some(max_t.map_or(rec.event_time_ms, |m| m.max(rec.event_time_ms)));
                        w.push(rec)?;
                    }
                }
            }

            if seg_dropped + seg_redacted == 0 {
                report.segments_unchanged += 1;
                return Ok(());
            }

            let pending_del = crate::storage::catalog::PendingGdprDelete {
                job_id: String::new(),
                tenant_id: tenant.to_string(),
                object_key: seg.object_key.clone(),
                bucket_tier: seg.tier,
                created_at_ms: now,
            };
            let swapped = if kept_rows == 0 {
                drop(writer_opt);
                catalog
                    .tombstone_segments_with_pending_deletes(
                        std::slice::from_ref(&seg.segment_id),
                        now,
                        std::slice::from_ref(&pending_del),
                    )
                    .await
                    .map(|_| None)
            } else {
                let w = writer_opt.expect("writer initialized on match");
                let _ = w.finish()?;
                let bytes = fs::read(&out_tmp)?;
                let obligation_catalog = GdprSwapObligationCatalog {
                    inner: catalog,
                    pending: pending_del.clone(),
                };
                upload_and_swap_gdpr_segment(
                    store,
                    &obligation_catalog,
                    target,
                    seg,
                    tenant,
                    new_seg_id,
                    new_object_key,
                    bytes,
                    kept_rows,
                    raw_wire_bytes,
                    min_t.unwrap_or(seg.min_event_time_ms),
                    max_t.unwrap_or(seg.max_event_time_ms),
                    now,
                )
                .await
                .map(Some)
            };

            match swapped {
                Ok(new_id) => {
                    report.rows_dropped += seg_dropped;
                    report.rows_redacted += seg_redacted;
                    report.old_segments_tombstoned += 1;
                    report.removed_segment_ids.push(seg.segment_id.clone());
                    match new_id {
                        Some(id) => {
                            report.segments_rewritten += 1;
                            report.rewritten_segment_ids.push(id);
                        }
                        None => report.segments_fully_dropped += 1,
                    }
                    delete_and_verify_gdpr_predecessor(
                        store,
                        catalog,
                        &pending_del,
                        &seg.segment_id,
                        report,
                    )
                    .await;
                }
                Err(err) => report
                    .errors
                    .push(format!("rewrite segment {}: {err:#}", seg.segment_id)),
            }
            Ok(())
        }
        SegmentFormat::Parquet => {
            // Pass 1: streaming O(1)-RAM scan to check whether ANY row matches before allocating
            // a rewrite buffer; fail closed if segment exceeds GDPR decode ceiling.
            let mut scanned_rows = 0u64;
            let mut any_match = false;
            let stats = crate::query::gear2_duckdb::stream_cold_parquet_records(
                &src_tmp,
                (None, None),
                &RbacScope::default(),
                Some(crate::storage::live_store::GDPR_COLD_MAX_ROWS),
                Some(crate::storage::live_store::GDPR_COLD_MAX_BYTES),
                |row| {
                    let rec = cold_parquet_row_to_ocsf_record(row)?;
                    scanned_rows += 1;
                    if compiled.record_matches(tenant, &rec) {
                        any_match = true;
                        return Ok(false);
                    }
                    Ok(true)
                },
            )?;
            if stats.truncated {
                bail!(
                    "cold parquet segment exceeded GDPR decode ceiling; refusing partial rewrite"
                );
            }
            if !any_match {
                report.rows_scanned += scanned_rows;
                report.segments_unchanged += 1;
                return Ok(());
            }

            // Pass 2: segment has a matching subject; stream-filter surviving rows for rewrite.
            let mut recs = Vec::new();
            let mut total_rows = 0u64;
            let mut seg_dropped = 0u64;
            let mut seg_redacted = 0u64;
            let stats2 = crate::query::gear2_duckdb::stream_cold_parquet_records(
                &src_tmp,
                (None, None),
                &RbacScope::default(),
                Some(crate::storage::live_store::GDPR_COLD_MAX_ROWS),
                Some(crate::storage::live_store::GDPR_COLD_MAX_BYTES),
                |row| {
                    let mut single = vec![cold_parquet_row_to_ocsf_record(row)?];
                    total_rows += 1;
                    let (d, r) = compiled.apply_to_records(tenant, &mut single);
                    seg_dropped += d;
                    seg_redacted += r;
                    recs.extend(single);
                    Ok(true)
                },
            )?;
            if stats2.truncated {
                bail!(
                    "cold parquet segment exceeded GDPR decode ceiling; refusing partial rewrite"
                );
            }
            report.rows_scanned += total_rows;
            if seg_dropped + seg_redacted == 0 {
                report.segments_unchanged += 1;
                return Ok(());
            }
            let now = now_unix_ms();
            let pending_del = crate::storage::catalog::PendingGdprDelete {
                job_id: String::new(),
                tenant_id: tenant.to_string(),
                object_key: seg.object_key.clone(),
                bucket_tier: seg.tier,
                created_at_ms: now,
            };
            let swapped = if recs.is_empty() {
                catalog
                    .tombstone_segments_with_pending_deletes(
                        std::slice::from_ref(&seg.segment_id),
                        now,
                        std::slice::from_ref(&pending_del),
                    )
                    .await
                    .map(|_| None)
            } else {
                let obligation_catalog = GdprSwapObligationCatalog {
                    inner: catalog,
                    pending: pending_del.clone(),
                };
                rewrite_catalog_segment(
                    store,
                    &obligation_catalog,
                    target,
                    seg,
                    tenant,
                    recs,
                    now,
                )
                .await
                .map(Some)
            };
            match swapped {
                Ok(new_id) => {
                    report.rows_dropped += seg_dropped;
                    report.rows_redacted += seg_redacted;
                    report.old_segments_tombstoned += 1;
                    report.removed_segment_ids.push(seg.segment_id.clone());
                    match new_id {
                        Some(id) => {
                            report.segments_rewritten += 1;
                            report.rewritten_segment_ids.push(id);
                        }
                        None => report.segments_fully_dropped += 1,
                    }
                    delete_and_verify_gdpr_predecessor(
                        store,
                        catalog,
                        &pending_del,
                        &seg.segment_id,
                        report,
                    )
                    .await;
                }
                Err(err) => report
                    .errors
                    .push(format!("rewrite segment {}: {err:#}", seg.segment_id)),
            }
            Ok(())
        }
    }
}

/// Delete a GDPR predecessor object, verify physical absence via `HEAD -> NotFound`, and ONLY
/// then remove the durable deletion obligation from the catalog (`P0-04`).
async fn delete_and_verify_gdpr_predecessor(
    store: &dyn ObjectStore,
    catalog: &dyn SegmentCatalog,
    pending: &crate::storage::catalog::PendingGdprDelete,
    label: &str,
    report: &mut GdprPurgeReport,
) {
    match store.delete(&pending.object_key) {
        Ok(()) | Err(StorageError::NotFound { .. }) => {}
        Err(err) => {
            report
                .errors
                .push(format!("delete old object of {label}: {err}"));
            return;
        }
    }
    match store.head(&pending.object_key) {
        Err(StorageError::NotFound { .. }) => {}
        Ok(_) => {
            report.errors.push(format!(
                "predecessor object {} of {label} still exists after DELETE",
                pending.object_key
            ));
            return;
        }
        Err(err) => {
            report.errors.push(format!(
                "verify absence of old object of {label}: {err}"
            ));
            return;
        }
    }
    match catalog
        .remove_pending_gdpr_delete(&pending.tenant_id, &pending.object_key, pending.bucket_tier)
        .await
    {
        Ok(_) => {
            report.old_segments_unlinked += 1;
            if let Err(err) = catalog
                .delete_tombstoned_rows_for_object_key(&pending.object_key, pending.bucket_tier)
                .await
            {
                tracing::warn!(
                    object_key = %pending.object_key,
                    error = %err,
                    "failed cleaning tombstoned catalog rows after verified GDPR predecessor delete"
                );
            }
        }
        Err(err) => report.errors.push(format!(
            "clear pending GDPR delete obligation for {label}: {err:#}"
        )),
    }
}

/// Drain and physically verify deletion of all durable GDPR predecessor obligations recorded for
/// `tenant` (`P0-04`). Refuses to unlink any key currently referenced by an active catalog row.
pub async fn drain_pending_gdpr_deletes(
    store: &dyn ObjectStore,
    catalog: &dyn SegmentCatalog,
    tenant: &str,
    report: &mut GdprPurgeReport,
) {
    drain_pending_gdpr_deletes_with_cold_store(store, None, catalog, tenant, report).await;
}

/// Like [`drain_pending_gdpr_deletes`], routing `CatalogTier::Cold` predecessor deletions and
/// `HEAD -> NotFound` verification to `cold_store` when a separate cold object store is configured
/// (defaulting to `hot_store` otherwise; `P0-04`).
pub async fn drain_pending_gdpr_deletes_with_cold_store(
    hot_store: &dyn ObjectStore,
    cold_store: Option<&dyn ObjectStore>,
    catalog: &dyn SegmentCatalog,
    tenant: &str,
    report: &mut GdprPurgeReport,
) {
    drain_pending_gdpr_deletes_with_cold_store_excluding(
        hot_store, cold_store, catalog, tenant, None, report,
    )
    .await;
}

async fn drain_pending_gdpr_deletes_with_cold_store_excluding(
    hot_store: &dyn ObjectStore,
    cold_store: Option<&dyn ObjectStore>,
    catalog: &dyn SegmentCatalog,
    tenant: &str,
    skip_already_attempted: Option<&HashSet<(String, CatalogTier)>>,
    report: &mut GdprPurgeReport,
) {
    let pending = match catalog.list_pending_gdpr_deletes(tenant).await {
        Ok(rows) => rows,
        Err(err) => {
            report.errors.push(format!(
                "list pending GDPR predecessor deletions for tenant {tenant:?}: {err:#}"
            ));
            return;
        }
    };
    let pending: Vec<crate::storage::catalog::PendingGdprDelete> = match skip_already_attempted {
        Some(skip) if !skip.is_empty() => pending
            .into_iter()
            .filter(|p| !skip.contains(&(p.object_key.clone(), p.bucket_tier)))
            .collect(),
        _ => pending,
    };
    if pending.is_empty() {
        return;
    }
    let keys: Vec<String> = pending.iter().map(|p| p.object_key.clone()).collect();
    let active_keys = match catalog.filter_active_object_keys(&keys).await {
        Ok(active) => active,
        Err(err) => {
            report.errors.push(format!(
                "check active catalog keys before draining pending GDPR deletes for tenant {tenant:?}: {err:#}"
            ));
            return;
        }
    };
    for item in pending {
        if active_keys.contains(&item.object_key) {
            report.errors.push(format!(
                "refusing to delete pending GDPR predecessor {}: key is still active in catalog",
                item.object_key
            ));
            continue;
        }
        let target_store = match item.bucket_tier {
            CatalogTier::Cold => cold_store.unwrap_or(hot_store),
            CatalogTier::Hot => hot_store,
        };
        delete_and_verify_gdpr_predecessor(target_store, catalog, &item, &item.object_key, report)
            .await;
    }
}

/// Thin catalog adapter attaching a [`PendingGdprDelete`] obligation atomically to
/// `commit_compaction` inside GDPR segment rewrites without altering helper call signatures (`P0-04`).
struct GdprSwapObligationCatalog<'a> {
    inner: &'a dyn SegmentCatalog,
    pending: crate::storage::catalog::PendingGdprDelete,
}

#[async_trait::async_trait]
impl SegmentCatalog for GdprSwapObligationCatalog<'_> {
    fn pg_pool(&self) -> Option<&sqlx::PgPool> {
        self.inner.pg_pool()
    }
    async fn ensure_schema(&self) -> Result<()> {
        self.inner.ensure_schema().await
    }
    async fn register_segment(&self, record: CatalogSegmentRecord) -> Result<()> {
        self.inner.register_segment(record).await
    }
    async fn list_active_segments(&self, filter: &CatalogFilter) -> Result<Vec<CatalogSegmentRecord>> {
        self.inner.list_active_segments(filter).await
    }
    async fn list_changes_since(&self, since_seq: u64) -> Result<crate::storage::catalog::CatalogChanges> {
        self.inner.list_changes_since(since_seq).await
    }
    async fn commit_compaction(
        &self,
        old_ids: &[String],
        new_seg: CatalogSegmentRecord,
        tombstoned_at_ms: i64,
    ) -> Result<usize> {
        self.inner
            .commit_compaction_with_pending_deletes(
                old_ids,
                new_seg,
                tombstoned_at_ms,
                std::slice::from_ref(&self.pending),
            )
            .await
    }
    async fn tombstone_segments(&self, ids: &[String], tombstoned_at_ms: i64) -> Result<usize> {
        self.inner
            .tombstone_segments_with_pending_deletes(
                ids,
                tombstoned_at_ms,
                std::slice::from_ref(&self.pending),
            )
            .await
    }
    async fn mark_expired_tombstones_at(&self, cutoff_ms: i64, tombstoned_at_ms: i64) -> Result<usize> {
        self.inner
            .mark_expired_tombstones_at(cutoff_ms, tombstoned_at_ms)
            .await
    }
    async fn list_reclaimable_tombstones(&self, gc_grace_cutoff_ms: i64) -> Result<Vec<CatalogSegmentRecord>> {
        self.inner
            .list_reclaimable_tombstones(gc_grace_cutoff_ms)
            .await
    }
    async fn delete_tombstones(&self, ids: &[String]) -> Result<usize> {
        self.inner.delete_tombstones(ids).await
    }
    async fn all_known_object_uris(&self) -> Result<HashSet<String>> {
        self.inner.all_known_object_uris().await
    }
    async fn all_known_object_keys(&self) -> Result<HashSet<String>> {
        self.inner.all_known_object_keys().await
    }
    async fn filter_active_object_keys(&self, candidates: &[String]) -> Result<HashSet<String>> {
        self.inner.filter_active_object_keys(candidates).await
    }
    async fn key_exists(&self, key_or_uri: &str) -> Result<bool> {
        self.inner.key_exists(key_or_uri).await
    }
    async fn try_advisory_lock_fenced(&self, holder_id: &str) -> Result<Option<u64>> {
        self.inner.try_advisory_lock_fenced(holder_id).await
    }
    async fn verify_fencing_epoch(&self, holder_id: &str, expected_epoch: u64) -> Result<bool> {
        self.inner
            .verify_fencing_epoch(holder_id, expected_epoch)
            .await
    }
    async fn commit_compaction_fenced(
        &self,
        holder_id: &str,
        fencing_epoch: u64,
        old_ids: &[String],
        new_seg: CatalogSegmentRecord,
        tombstoned_at_ms: i64,
    ) -> Result<usize> {
        self.inner
            .commit_compaction_fenced(holder_id, fencing_epoch, old_ids, new_seg, tombstoned_at_ms)
            .await
    }
    async fn mark_expired_tombstones_fenced(
        &self,
        holder_id: &str,
        fencing_epoch: u64,
        cutoff_ms: i64,
        tombstoned_at_ms: i64,
    ) -> Result<usize> {
        self.inner
            .mark_expired_tombstones_fenced(holder_id, fencing_epoch, cutoff_ms, tombstoned_at_ms)
            .await
    }
    async fn delete_tombstones_fenced(
        &self,
        holder_id: &str,
        fencing_epoch: u64,
        ids: &[String],
    ) -> Result<usize> {
        self.inner
            .delete_tombstones_fenced(holder_id, fencing_epoch, ids)
            .await
    }
    async fn release_advisory_lock(&self, holder_id: &str) -> Result<bool> {
        self.inner.release_advisory_lock(holder_id).await
    }
    async fn commit_compaction_with_pending_deletes(
        &self,
        old_ids: &[String],
        new_seg: CatalogSegmentRecord,
        tombstoned_at_ms: i64,
        pending_deletes: &[crate::storage::catalog::PendingGdprDelete],
    ) -> Result<usize> {
        self.inner
            .commit_compaction_with_pending_deletes(old_ids, new_seg, tombstoned_at_ms, pending_deletes)
            .await
    }
    async fn tombstone_segments_with_pending_deletes(
        &self,
        ids: &[String],
        tombstoned_at_ms: i64,
        pending_deletes: &[crate::storage::catalog::PendingGdprDelete],
    ) -> Result<usize> {
        self.inner
            .tombstone_segments_with_pending_deletes(ids, tombstoned_at_ms, pending_deletes)
            .await
    }
    async fn list_pending_gdpr_deletes(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<crate::storage::catalog::PendingGdprDelete>> {
        self.inner.list_pending_gdpr_deletes(tenant_id).await
    }
    async fn remove_pending_gdpr_delete(
        &self,
        tenant_id: &str,
        object_key: &str,
        bucket_tier: CatalogTier,
    ) -> Result<bool> {
        self.inner
            .remove_pending_gdpr_delete(tenant_id, object_key, bucket_tier)
            .await
    }
}

/// Thin catalog adapter stamping `job_id` onto persisted [`PendingGdprDelete`] obligations (`P0-04`).
struct GdprJobTaggingCatalog<'a> {
    inner: &'a dyn SegmentCatalog,
    job_id: &'a str,
}

impl GdprJobTaggingCatalog<'_> {
    fn tag_pending(
        &self,
        pending_deletes: &[crate::storage::catalog::PendingGdprDelete],
    ) -> Vec<crate::storage::catalog::PendingGdprDelete> {
        pending_deletes
            .iter()
            .cloned()
            .map(|mut p| {
                if p.job_id.trim().is_empty() {
                    p.job_id = self.job_id.to_string();
                }
                p
            })
            .collect()
    }
}

#[async_trait::async_trait]
impl SegmentCatalog for GdprJobTaggingCatalog<'_> {
    fn pg_pool(&self) -> Option<&sqlx::PgPool> {
        self.inner.pg_pool()
    }
    async fn ensure_schema(&self) -> Result<()> {
        self.inner.ensure_schema().await
    }
    async fn register_segment(&self, record: CatalogSegmentRecord) -> Result<()> {
        self.inner.register_segment(record).await
    }
    async fn list_active_segments(&self, filter: &CatalogFilter) -> Result<Vec<CatalogSegmentRecord>> {
        self.inner.list_active_segments(filter).await
    }
    async fn list_changes_since(&self, since_seq: u64) -> Result<crate::storage::catalog::CatalogChanges> {
        self.inner.list_changes_since(since_seq).await
    }
    async fn commit_compaction(
        &self,
        old_ids: &[String],
        new_seg: CatalogSegmentRecord,
        tombstoned_at_ms: i64,
    ) -> Result<usize> {
        self.inner
            .commit_compaction(old_ids, new_seg, tombstoned_at_ms)
            .await
    }
    async fn tombstone_segments(&self, ids: &[String], tombstoned_at_ms: i64) -> Result<usize> {
        self.inner.tombstone_segments(ids, tombstoned_at_ms).await
    }
    async fn mark_expired_tombstones_at(&self, cutoff_ms: i64, tombstoned_at_ms: i64) -> Result<usize> {
        self.inner
            .mark_expired_tombstones_at(cutoff_ms, tombstoned_at_ms)
            .await
    }
    async fn list_reclaimable_tombstones(&self, gc_grace_cutoff_ms: i64) -> Result<Vec<CatalogSegmentRecord>> {
        self.inner
            .list_reclaimable_tombstones(gc_grace_cutoff_ms)
            .await
    }
    async fn delete_tombstones(&self, ids: &[String]) -> Result<usize> {
        self.inner.delete_tombstones(ids).await
    }
    async fn all_known_object_uris(&self) -> Result<HashSet<String>> {
        self.inner.all_known_object_uris().await
    }
    async fn all_known_object_keys(&self) -> Result<HashSet<String>> {
        self.inner.all_known_object_keys().await
    }
    async fn filter_active_object_keys(&self, candidates: &[String]) -> Result<HashSet<String>> {
        self.inner.filter_active_object_keys(candidates).await
    }
    async fn key_exists(&self, key_or_uri: &str) -> Result<bool> {
        self.inner.key_exists(key_or_uri).await
    }
    async fn try_advisory_lock_fenced(&self, holder_id: &str) -> Result<Option<u64>> {
        self.inner.try_advisory_lock_fenced(holder_id).await
    }
    async fn verify_fencing_epoch(&self, holder_id: &str, expected_epoch: u64) -> Result<bool> {
        self.inner
            .verify_fencing_epoch(holder_id, expected_epoch)
            .await
    }
    async fn commit_compaction_fenced(
        &self,
        holder_id: &str,
        fencing_epoch: u64,
        old_ids: &[String],
        new_seg: CatalogSegmentRecord,
        tombstoned_at_ms: i64,
    ) -> Result<usize> {
        self.inner
            .commit_compaction_fenced(holder_id, fencing_epoch, old_ids, new_seg, tombstoned_at_ms)
            .await
    }
    async fn mark_expired_tombstones_fenced(
        &self,
        holder_id: &str,
        fencing_epoch: u64,
        cutoff_ms: i64,
        tombstoned_at_ms: i64,
    ) -> Result<usize> {
        self.inner
            .mark_expired_tombstones_fenced(holder_id, fencing_epoch, cutoff_ms, tombstoned_at_ms)
            .await
    }
    async fn delete_tombstones_fenced(
        &self,
        holder_id: &str,
        fencing_epoch: u64,
        ids: &[String],
    ) -> Result<usize> {
        self.inner
            .delete_tombstones_fenced(holder_id, fencing_epoch, ids)
            .await
    }
    async fn release_advisory_lock(&self, holder_id: &str) -> Result<bool> {
        self.inner.release_advisory_lock(holder_id).await
    }
    async fn commit_compaction_with_pending_deletes(
        &self,
        old_ids: &[String],
        new_seg: CatalogSegmentRecord,
        tombstoned_at_ms: i64,
        pending_deletes: &[crate::storage::catalog::PendingGdprDelete],
    ) -> Result<usize> {
        let tagged = self.tag_pending(pending_deletes);
        self.inner
            .commit_compaction_with_pending_deletes(old_ids, new_seg, tombstoned_at_ms, &tagged)
            .await
    }
    async fn tombstone_segments_with_pending_deletes(
        &self,
        ids: &[String],
        tombstoned_at_ms: i64,
        pending_deletes: &[crate::storage::catalog::PendingGdprDelete],
    ) -> Result<usize> {
        let tagged = self.tag_pending(pending_deletes);
        self.inner
            .tombstone_segments_with_pending_deletes(ids, tombstoned_at_ms, &tagged)
            .await
    }
    async fn list_pending_gdpr_deletes(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<crate::storage::catalog::PendingGdprDelete>> {
        self.inner.list_pending_gdpr_deletes(tenant_id).await
    }
    async fn remove_pending_gdpr_delete(
        &self,
        tenant_id: &str,
        object_key: &str,
        bucket_tier: CatalogTier,
    ) -> Result<bool> {
        self.inner
            .remove_pending_gdpr_delete(tenant_id, object_key, bucket_tier)
            .await
    }
}

/// Streaming post-erasure verification: returns `Ok(true)` if any record in `seg` still matches
/// `compiled` for `tenant`, keeping peak RAM at `O(1 stripe)` for `.seg` and `O(1 row)` for `.parquet`.
fn verify_gdpr_segment_has_match_streaming(
    store: &dyn ObjectStore,
    seg: &CatalogSegmentRecord,
    tenant: &str,
    compiled: &CompiledGdprRules,
    scratch: &Path,
) -> Result<bool> {
    fs::create_dir_all(scratch)?;
    let src_tmp = scratch.join(format!(
        ".gdpr_verify_{}_{}.{}",
        std::process::id(),
        generate_ulid(now_unix_ms()),
        seg.format.extension()
    ));
    let _guard = ScratchFileGuard(src_tmp.clone());
    store
        .download_to_path(&seg.object_key, &src_tmp)
        .map_err(anyhow::Error::from)?;
    match seg.format {
        SegmentFormat::Seg => {
            let reader = SegmentReader::open_local(&src_tmp)?;
            for s_idx in 0..reader.stripe_count() {
                let stripe_recs = read_stripe_records(&reader, s_idx)?;
                if stripe_recs.iter().any(|r| compiled.record_matches(tenant, r)) {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        SegmentFormat::Parquet => {
            let mut found = false;
            let stats = crate::query::gear2_duckdb::stream_cold_parquet_records(
                &src_tmp,
                (None, None),
                &RbacScope::default(),
                Some(crate::storage::live_store::GDPR_COLD_MAX_ROWS),
                Some(crate::storage::live_store::GDPR_COLD_MAX_BYTES),
                |row| {
                    let rec = cold_parquet_row_to_ocsf_record(row)?;
                    if compiled.record_matches(tenant, &rec) {
                        found = true;
                        return Ok(false);
                    }
                    Ok(true)
                },
            )?;
            if stats.truncated {
                bail!("cold parquet segment exceeded GDPR verification ceiling");
            }
            Ok(found)
        }
    }
}

/// Shared tenant membership predicate matching the catalog contract (`CatalogFilter::matches`):
/// matches when `seg.tenant_ids` explicitly contains `tenant`, OR when `tenant == "default"` and
/// `seg.tenant_ids` is empty (legacy upgraded default-tenant segment; P0-05).
pub(crate) fn segment_belongs_to_tenant_for_erasure(
    seg: &CatalogSegmentRecord,
    tenant: &str,
) -> bool {
    let target = tenant.trim();
    if target.is_empty() {
        return false;
    }
    seg.tenant_ids
        .iter()
        .any(|t| t.eq_ignore_ascii_case(target))
        || (target.eq_ignore_ascii_case(DEFAULT_TENANT_ID) && seg.tenant_ids.is_empty())
}

/// Rewrite every active catalog segment of the rules' tenants that names a subject: drop or
/// redact the rows stripe-by-stripe, upload the replacement, swap it in atomically
/// (`commit_compaction`), and delete the old object right away (no GC grace: the old blob still
/// holds the subject). A segment left empty is tombstoned. Then stream-verify every remaining
/// segment of the tenant and record an error for any row that still matches.
pub async fn purge_gdpr_catalog_segments(
    store: &dyn ObjectStore,
    catalog: &dyn SegmentCatalog,
    target: &GdprCatalogRewriteTarget<'_>,
    rules: &[GdprErasureRule],
    report: &mut GdprPurgeReport,
) {
    purge_gdpr_catalog_segments_with_cold_store(store, None, catalog, target, rules, report).await;
}

/// Like [`purge_gdpr_catalog_segments`], routing reads, rewrites, predecessor deletes, and
/// post-erasure verification of `CatalogTier::Cold` segments to `cold_store` when a separate cold
/// object store is configured (defaulting to `hot_store` otherwise; `P0-04`).
pub async fn purge_gdpr_catalog_segments_with_cold_store(
    hot_store: &dyn ObjectStore,
    cold_store: Option<&dyn ObjectStore>,
    catalog: &dyn SegmentCatalog,
    target: &GdprCatalogRewriteTarget<'_>,
    rules: &[GdprErasureRule],
    report: &mut GdprPurgeReport,
) {
    let key_dir = target.scratch_dir.parent().unwrap_or(target.scratch_dir);
    let compiled = CompiledGdprRules::compile_for_dir(rules, key_dir);
    if compiled.keyed_without_key > 0 {
        report.errors.push(format!(
            "{} keyed GDPR rule(s) cannot be evaluated because the receipt key is unavailable",
            compiled.keyed_without_key
        ));
        return;
    }
    let tenants: BTreeSet<String> = rules
        .iter()
        .map(|r| r.tenant_id.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    for tenant in &tenants {
        let filter = CatalogFilter {
            tenant_id: Some(tenant.clone()),
            ..CatalogFilter::default()
        };
        let segments = match catalog.list_active_segments(&filter).await {
            Ok(s) => s,
            Err(err) => {
                report
                    .errors
                    .push(format!("list catalog segments for {tenant}: {err:#}"));
                continue;
            }
        };
        for seg in segments
            .iter()
            .filter(|s| segment_belongs_to_tenant_for_erasure(s, tenant))
        {
            report.segments_scanned += 1;
            if seg.tenant_ids.len() > 1 {
                report.errors.push(format!(
                    "segment {} holds several tenants and cannot be rewritten for one",
                    seg.segment_id
                ));
                continue;
            }
            if seg.tenant_ids.iter().any(|t| t.trim().is_empty()) {
                report.errors.push(format!(
                    "segment {} has unresolved blank tenant ownership and cannot be safely erased",
                    seg.segment_id
                ));
                continue;
            }
            let seg_store = match seg.tier {
                CatalogTier::Cold => cold_store.unwrap_or(hot_store),
                CatalogTier::Hot => hot_store,
            };
            if let Err(err) = gdpr_process_one_catalog_segment(
                seg_store, catalog, target, seg, tenant, &compiled, report,
            )
            .await
            {
                report.errors.push(format!("{err:#}"));
            }
        }
        // Verify: nothing left for this tenant (stripe-streaming, O(1 stripe) RAM).
        match catalog.list_active_segments(&filter).await {
            Ok(after) => {
                for seg in after
                    .iter()
                    .filter(|s| segment_belongs_to_tenant_for_erasure(s, tenant))
                {
                    let seg_store = match seg.tier {
                        CatalogTier::Cold => cold_store.unwrap_or(hot_store),
                        CatalogTier::Hot => hot_store,
                    };
                    match verify_gdpr_segment_has_match_streaming(
                        seg_store,
                        seg,
                        tenant,
                        &compiled,
                        target.scratch_dir,
                    ) {
                        Ok(true) => {
                            report.errors.push(format!(
                                "verification: segment {} still holds the subject",
                                seg.segment_id
                            ));
                        }
                        Ok(false) => {}
                        Err(err) => report.errors.push(format!(
                            "verification read of {}: {err:#}",
                            seg.segment_id
                        )),
                    }
                }
            }
            Err(err) => report
                .errors
                .push(format!("verification list for {tenant}: {err:#}")),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn upload_and_swap_gdpr_segment(
    store: &dyn ObjectStore,
    catalog: &dyn SegmentCatalog,
    target: &GdprCatalogRewriteTarget<'_>,
    old: &CatalogSegmentRecord,
    tenant: &str,
    segment_id: String,
    object_key: String,
    bytes: Vec<u8>,
    row_count: u64,
    raw_wire_bytes: u64,
    min_t: i64,
    max_t: i64,
    now: i64,
) -> Result<String> {
    verify_rewrite_key_preserves_source_context_with_prefix(old, target.key_prefix, &object_key)?;
    let sha = hex_encode(&sha256(&bytes));
    let meta = store.put(&object_key, &bytes)?;
    verify_uploaded_object(store, &object_key, bytes.len() as u64, &sha, &meta.etag)?;
    let normalized_tenants = if old.tenant_ids.is_empty() {
        vec![tenant.to_string()]
    } else {
        old.tenant_ids.clone()
    };
    let new_rec = CatalogSegmentRecord {
        segment_id: segment_id.clone(),
        node_id: target.node_id.to_string(),
        object_key: object_key.clone(),
        object_uri: build_object_uri(target.uri_base, &object_key),
        sha256: sha,
        min_event_time_ms: min_t,
        max_event_time_ms: max_t,
        row_count,
        bytes: bytes.len() as u64,
        raw_wire_bytes,
        tenant_ids: normalized_tenants,
        created_at_ms: now,
        tombstoned_at_ms: None,
        ..old.clone()
    };
    if let Err(err) = catalog
        .commit_compaction(std::slice::from_ref(&old.segment_id), new_rec, now)
        .await
    {
        // Carbon-04 P0-1: NEVER blindly delete `object_key` on an ambiguous PG error (e.g.
        // connection drop right after PG committed `commit_compaction`). Only unlink `object_key`
        // if a fresh catalog query positively confirms `segment_id` is absent; otherwise fail
        // closed and let GC handle any orphan rather than causing permanent data loss!
        let filter = CatalogFilter {
            tenant_id: Some(tenant.to_string()),
            ..CatalogFilter::default()
        };
        if let Ok(active) = catalog.list_active_segments(&filter).await {
            let committed = active
                .iter()
                .any(|s| s.segment_id == segment_id || s.object_key == object_key);
            if !committed {
                let _ = store.delete(&object_key);
            }
        }
        return Err(err);
    }
    Ok(segment_id)
}

async fn rewrite_catalog_segment(
    store: &dyn ObjectStore,
    catalog: &dyn SegmentCatalog,
    target: &GdprCatalogRewriteTarget<'_>,
    old: &CatalogSegmentRecord,
    tenant: &str,
    recs: Vec<OcsfRecord>,
    now: i64,
) -> Result<String> {
    let ulid = generate_ulid(now);
    let segment_id = format!(
        "seg_{}_{}",
        sanitize_key_component(target.node_id, "node-0"),
        ulid
    );
    let object_key = build_rewrite_object_key(
        old,
        target.key_prefix,
        target.node_id,
        tenant,
        old.max_event_time_ms,
        &ulid,
        old.class_uid,
        old.format,
    );
    verify_rewrite_key_preserves_source_context_with_prefix(old, target.key_prefix, &object_key)?;
    let row_count = recs.len() as u64;
    let raw_wire_bytes: u64 = recs.iter().map(|r| r.wire_bytes as u64).sum();
    let min_t = recs
        .iter()
        .map(|r| r.event_time_ms)
        .min()
        .unwrap_or(old.min_event_time_ms);
    let max_t = recs
        .iter()
        .map(|r| r.event_time_ms)
        .max()
        .unwrap_or(old.max_event_time_ms);
    let bytes = serialize_segment_payload(
        recs,
        &segment_id,
        tenant,
        &object_key,
        old.format,
        target.scratch_dir,
    )?;
    upload_and_swap_gdpr_segment(
        store,
        catalog,
        target,
        old,
        tenant,
        segment_id,
        object_key,
        bytes,
        row_count,
        raw_wire_bytes,
        min_t,
        max_t,
        now,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::catalog::CompactorGcConfig;
    use crate::storage::object_store::{
        InMemoryObjectStore, LocalFsObjectStore, ObjectMeta,
    };
    use crate::storage::StorageError;
    use crate::types::mint_uuidv8;
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::AtomicBool;

    fn decode_catalog_payload(
        bytes: Vec<u8>,
        format: SegmentFormat,
        tmp_dir: &Path,
    ) -> anyhow::Result<Vec<OcsfRecord>> {
        let tmp_path = tmp_dir.join(format!(
            ".test_decode_{}.{:?}",
            uuid::Uuid::now_v7(),
            format
        ));
        std::fs::write(&tmp_path, &bytes)?;
        let res: anyhow::Result<Vec<OcsfRecord>> = match format {
            SegmentFormat::Seg => {
                let reader = SegmentReader::open_local(&tmp_path)?;
                let mut out = Vec::new();
                for s_idx in 0..reader.stripe_count() {
                    out.extend(read_stripe_records(&reader, s_idx)?);
                }
                Ok(out)
            }
            SegmentFormat::Parquet => {
                let mut out = Vec::new();
                crate::query::gear2_duckdb::stream_cold_parquet_records(
                    &tmp_path,
                    (None, None),
                    &RbacScope::default(),
                    None,
                    None,
                    |row| {
                        out.push(cold_parquet_row_to_ocsf_record(row)?);
                        Ok(true)
                    },
                )?;
                Ok(out)
            }
        };
        let _ = std::fs::remove_file(&tmp_path);
        res
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r3_7_multivm_gdpr_erase_cleans_buffer_wal_and_shared_catalog_segments() {
        use crate::storage::live_store::{
            gdpr_subject_hash, load_gdpr_erasure_rules, read_wal_file, GdprErasureMode,
            GDPR_ERASURE_RECEIPTS_FILE_NAME,
        };
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let mut cfg_a = MultiVmFlusherConfig::new("ingest-a", dir_a.path());
        cfg_a.uri_base = "rustfs://nanostore".into();
        let mut cfg_b = MultiVmFlusherConfig::new("ingest-b", dir_b.path());
        cfg_b.uri_base = "rustfs://nanostore".into();
        cfg_b.format = SegmentFormat::Parquet;
        let a = MultiVmIngestFlusher::open(cfg_a, Arc::clone(&store), Arc::clone(&catalog)).unwrap();
        let b = MultiVmIngestFlusher::open(cfg_b, Arc::clone(&store), Arc::clone(&catalog)).unwrap();
        let subject = "user-ingest-a-3";
        let base_ts = 1_760_000_000_000i64;

        // Node A: the subject is in a segment already in the shared store.
        let recs_a: Vec<OcsfRecord> = (0..8).map(|i| make_test_record(base_ts + i * 100, 3002, "ingest-a", i as u64)).collect();
        a.ingest_and_flush(recs_a).await.unwrap();
        let old_keys: Vec<String> = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.object_key)
            .collect();
        assert_eq!(old_keys.len(), 1);
        // Node B: the subject is still buffered (and in B's WAL), inside text too.
        let mut on_b = make_test_record(base_ts + 5_000, 3002, "ingest-b", 1);
        on_b.payload["raw_data"] = json!(format!("login by {subject} from vpn"));
        let keep_b = make_test_record(base_ts + 5_100, 3002, "ingest-b", 2);
        b.ingest_batch(vec![on_b, keep_b]).unwrap();
        assert_eq!(b.buffered_row_count(), 2);

        // Hash-only rule: no plaintext reaches the node.
        let rule = GdprErasureRule {
            rule_id: String::new(),
            tenant_id: "default".into(),
            subject_values: Vec::new(),
            subject_hashes: vec![gdpr_subject_hash(subject)],
            subject_lengths: vec![subject.len()],
            created_at_ms: 0,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };
        let res = b.gdpr_erase(rule.clone()).await.unwrap();
        assert_eq!(res["complete"], true, "{res}");
        assert_eq!(res["rule_deleted"], true, "{res}");
        assert!(res["rows_dropped"].as_u64().unwrap() >= 1, "{res}");

        // Nothing left anywhere: every active segment, old object gone, B's buffer and WAL.
        let active = catalog.list_active_segments(&CatalogFilter::default()).await.unwrap();
        let mut rows = 0usize;
        for seg in &active {
            let recs = decode_catalog_payload(store.get_all(&seg.object_key).unwrap(), seg.format, dir_b.path()).unwrap();
            rows += recs.len();
            assert!(!serde_json::to_string(&recs).unwrap().contains(subject), "segment {} still names the subject", seg.segment_id);
        }
        assert_eq!(rows, 8 - 1 + 1, "7 kept rows of A + 1 kept row of B");
        assert!(store.get_all(&old_keys[0]).is_err(), "the old object holding the subject is deleted");
        assert_eq!(b.buffered_row_count(), 0);
        for e in std::fs::read_dir(dir_b.path().join(WAL_DIR_NAME)).into_iter().flatten().flatten() {
            if let Ok(w) = read_wal_file(&e.path()) {
                assert!(!serde_json::to_string(&w.batches).unwrap().contains(subject));
            }
        }
        // Rule gone, receipt kept, neither holds the plaintext.
        assert!(load_gdpr_erasure_rules(dir_b.path()).unwrap().is_empty());
        let receipts = std::fs::read_to_string(dir_b.path().join(GDPR_ERASURE_RECEIPTS_FILE_NAME)).unwrap();
        // Wave 6B (R3-a3-7): the receipt holds the keyed digest, never the plain SHA-256.
        let key = crate::storage::live_store::gdpr_receipt_key(dir_b.path()).unwrap();
        let plain = gdpr_subject_hash(subject);
        let keyed = crate::storage::live_store::gdpr_keyed_subject_hash(&key, &plain);
        assert!(receipts.contains(&keyed) && !receipts.contains(&plain) && !receipts.contains(subject));
        // The same erasure on node A (the API posts to every node) finds nothing left.
        let res_a = a.gdpr_erase(rule).await.unwrap();
        assert_eq!(res_a["complete"], true, "{res_a}");
        assert_eq!(res_a["rows_dropped"], 0);
    }

    fn make_test_record(ts_ms: i64, class_uid: u32, node: &str, idx: u64) -> OcsfRecord {
        let payload = json!({
            "class_uid": class_uid,
            "category_uid": 3,
            "activity_id": 1,
            "status_id": 1,
            "user": { "name": format!("user-{node}-{idx}") },
            "src_endpoint": { "ip": format!("10.0.{}.{}", (idx / 200) % 255, (idx % 200) + 1) },
            "raw_data": format!("auth node={node} idx={idx} ts={ts_ms}")
        });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        OcsfRecord {
            id: mint_uuidv8(ts_ms, class_uid, 1, idx),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 3,
            class_uid,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 12,
            source_type: "okta_auth".to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    #[tokio::test]
    async fn test_three_concurrent_ingest_nodes_zero_collisions_and_zero_lost_rows() {
        let store_dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(store_dir.path()).unwrap());
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        let base_ts = 1_760_000_000_000i64;
        let nodes = ["ingest-1", "ingest-2", "ingest-3"];
        let batches_per_node = 6usize;
        let rows_per_batch = 15usize;

        let mut handles = Vec::new();
        for (n_idx, node_name) in nodes.iter().enumerate() {
            let node_local = tempfile::tempdir().unwrap();
            let mut fcfg = MultiVmFlusherConfig::new(*node_name, node_local.path());
            fcfg.key_prefix = "prod".into();
            fcfg.uri_base = format!("file://{}", store_dir.path().display());
            fcfg.format = SegmentFormat::Seg;
            fcfg.flush_rows = rows_per_batch;

            let flusher = Arc::new(
                MultiVmIngestFlusher::open(fcfg, Arc::clone(&store), catalog.clone()).unwrap(),
            );
            let node_str = (*node_name).to_string();
            handles.push(tokio::spawn(async move {
                let _keep_dir = node_local;
                let mut total_flushed_rows = 0u64;
                let mut total_segs = 0usize;
                for b in 0..batches_per_node {
                    let mut batch = Vec::with_capacity(rows_per_batch);
                    for r in 0..rows_per_batch {
                        let global_seq =
                            (n_idx as u64) * 100_000 + (b as u64) * 1_000 + (r as u64);
                        batch.push(make_test_record(
                            base_ts + (global_seq as i64) * 10,
                            3002,
                            &node_str,
                            global_seq,
                        ));
                    }
                    let rep = flusher.ingest_and_flush(batch).await.unwrap();
                    total_flushed_rows += rep.rows_flushed;
                    total_segs += rep.segments_flushed;
                }
                (node_str, total_segs, total_flushed_rows)
            }));
        }

        let mut all_rows = 0u64;
        let mut all_segs = 0usize;
        for h in handles {
            let (_node, segs, rows) = h.await.unwrap();
            assert_eq!(segs, batches_per_node);
            assert_eq!(rows, (batches_per_node * rows_per_batch) as u64);
            all_rows += rows;
            all_segs += segs;
        }

        let expected_segs = nodes.len() * batches_per_node;
        let expected_rows = (expected_segs * rows_per_batch) as u64;
        assert_eq!(all_segs, expected_segs);
        assert_eq!(all_rows, expected_rows);

        // Verify catalog has exact 18 unique segments with ZERO filename/URI collisions!
        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active.len(), expected_segs);
        let unique_keys: HashSet<&str> = active.iter().map(|s| s.object_key.as_str()).collect();
        let unique_ids: HashSet<&str> = active.iter().map(|s| s.segment_id.as_str()).collect();
        assert_eq!(unique_keys.len(), expected_segs);
        assert_eq!(unique_ids.len(), expected_segs);
        assert_eq!(
            active.iter().map(|s| s.row_count).sum::<u64>(),
            expected_rows
        );

        // Every object key must carry `prod/segments/node=ingest-X/day=YYYY-MM-DD/seg_...`!
        for seg in &active {
            assert!(
                seg.object_key
                    .starts_with(&format!("prod/segments/node={}/day=", seg.node_id)),
                "unexpected object key: {}",
                seg.object_key
            );
            assert!(store.head(&seg.object_key).is_ok());
        }

        // Stateless search node queries all 3 ingest nodes' segments via NvmeLruCache!
        let cache_dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 64 * 1024 * 1024).unwrap());
        let search = StatelessSearchNode::new("search-1", catalog.clone(), store.clone(), cache.clone());
        let res1 = search
            .query_npl("* | stats count", &CatalogFilter::default(), &RbacScope::default())
            .await
            .unwrap();
        assert_eq!(res1.segments_queried, expected_segs);
        assert_eq!(res1.cache_misses, expected_segs);
        assert_eq!(res1.cache_hits, 0);
        assert_eq!(res1.rows[0]["count"], json!(expected_rows));

        // Second identical query serves 100% from local NVMe LRU cache!
        let res2 = search
            .query_npl("* | stats count", &CatalogFilter::default(), &RbacScope::default())
            .await
            .unwrap();
        assert_eq!(res2.cache_hits, expected_segs);
        assert_eq!(res2.cache_misses, 0);
        assert_eq!(res2.rows[0]["count"], json!(expected_rows));
    }

    /// Fault-injecting ObjectStore wrapper proving local NVMe WAL prevents event loss during S3/RustFS blips.
    struct FlakyObjectStore {
        inner: Arc<InMemoryObjectStore>,
        fail_puts: AtomicBool,
    }

    impl ObjectStore for FlakyObjectStore {
        fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
            self.inner.head(key)
        }
        fn get_range(&self, key: &str, offset: u64, len: usize) -> crate::storage::Result<Vec<u8>> {
            self.inner.get_range(key, offset, len)
        }
        fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
            self.inner.get_all(key)
        }
        fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<ObjectMeta> {
            if self.fail_puts.load(Ordering::SeqCst) {
                return Err(StorageError::ObjectStore {
                    backend: "FlakyRustFs",
                    detail: "simulated transient RustFS 503 outage".into(),
                });
            }
            self.inner.put(key, data)
        }
        fn put_if_match(
            &self,
            key: &str,
            data: &[u8],
            expected_etag: Option<&str>,
        ) -> crate::storage::Result<ObjectMeta> {
            self.inner.put_if_match(key, data, expected_etag)
        }
        fn delete(&self, key: &str) -> crate::storage::Result<()> {
            self.inner.delete(key)
        }
        fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
            self.inner.list_prefix(prefix)
        }
    }

    #[tokio::test]
    async fn test_wal_preserves_events_during_object_store_blip_and_recovers_on_retry_and_restart() {
        let backing = Arc::new(InMemoryObjectStore::new());
        let flaky = Arc::new(FlakyObjectStore {
            inner: backing.clone(),
            fail_puts: AtomicBool::new(true),
        });
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let local_dir = tempfile::tempdir().unwrap();

        let mut cfg = MultiVmFlusherConfig::new("ingest-wal-1", local_dir.path());
        cfg.uri_base = "rustfs://nanostore".into();
        cfg.max_upload_retries = 1;
        cfg.retry_backoff_ms = 0;

        let flusher = MultiVmIngestFlusher::open(cfg.clone(), flaky.clone(), catalog.clone()).unwrap();
        let base_ts = 1_760_000_000_000i64;
        let batch1: Vec<OcsfRecord> = (0..10)
            .map(|i| make_test_record(base_ts + i * 100, 3002, "ingest-wal-1", i as u64))
            .collect();

        // While RustFS is down: ingest succeeds into WAL, flush queues sealed segment for retry!
        let rep_down = flusher.ingest_and_flush(batch1).await.unwrap();
        assert_eq!(rep_down.segments_flushed, 0);
        assert_eq!(rep_down.failed_queued_for_retry, 1);
        assert_eq!(flusher.pending_retry_count(), 1);
        assert_eq!(catalog.active_segment_count(), 0);

        // RustFS recovers -> next flush automatically succeeds with ZERO dropped events!
        flaky.fail_puts.store(false, Ordering::SeqCst);
        let rep_up = flusher.flush_ready(false).await.unwrap();
        assert_eq!(rep_up.segments_flushed, 1);
        assert_eq!(rep_up.retries_succeeded, 1);
        assert_eq!(rep_up.rows_flushed, 10);
        assert_eq!(flusher.pending_retry_count(), 0);
        assert_eq!(catalog.active_segment_count(), 1);

        // Now simulate a hard VM crash AFTER WAL append (before flush): write batch2, drop flusher!
        let batch2: Vec<OcsfRecord> = (10..18)
            .map(|i| make_test_record(base_ts + i * 100, 3002, "ingest-wal-1", i as u64))
            .collect();
        flusher.ingest_batch(batch2).unwrap();
        drop(flusher);

        // Rebooted ingest VM calls `recover_from_wal()` -> uploads & registers all 8 WAL records!
        let rebooted = MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap();
        let rec_rep = rebooted.recover_from_wal().await.unwrap();
        assert_eq!(rec_rep.segments_flushed, 1);
        assert_eq!(rec_rep.rows_flushed, 8);
        assert_eq!(catalog.active_segment_count(), 2);
        let total_rows: u64 = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap()
            .iter()
            .map(|s| s.row_count)
            .sum();
        assert_eq!(total_rows, 18);
    }

    #[tokio::test]
    async fn test_rustfs_loopback_http_e2e_ingest_compactor_orphan_gc_and_nvme_lru_cache() {
        use axum::body::Bytes;
        use axum::extract::{Path as AxumPath, Query};
        use axum::http::HeaderMap;
        use axum::response::{IntoResponse, Response};
        use axum::routing::any;

        #[derive(Clone)]
        struct RustFsMock {
            store: Arc<InMemoryObjectStore>,
            ops: Arc<Mutex<Vec<(String, String)>>>,
        }

        async fn handle_bucket(
            State(st): State<RustFsMock>,
            AxumPath(bucket): AxumPath<String>,
            Query(params): Query<HashMap<String, String>>,
            headers: HeaderMap,
        ) -> Response {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !auth.starts_with("AWS4-HMAC-SHA256 Credential=RUSTFS_KEY/") {
                return (StatusCode::FORBIDDEN, "bad sigv4").into_response();
            }
            st.ops
                .lock()
                .unwrap()
                .push(("LIST".into(), format!("/{bucket}")));
            let prefix = params.get("prefix").map(String::as_str).unwrap_or("");
            let items = st.store.list_prefix(prefix).unwrap_or_default();
            let mut xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#,
            );
            for item in items {
                let lm_iso = chrono::DateTime::from_timestamp_millis(
                    item.last_modified_ms.unwrap_or(0),
                )
                .unwrap_or(chrono::DateTime::UNIX_EPOCH)
                .to_rfc3339();
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><LastModified>{}</LastModified><Size>{}</Size><ETag>&quot;{}&quot;</ETag></Contents>",
                    item.key, lm_iso, item.size, item.etag
                ));
            }
            xml.push_str("</ListBucketResult>");
            (StatusCode::OK, [("content-type", "application/xml")], xml).into_response()
        }

        async fn handle_object(
            State(st): State<RustFsMock>,
            AxumPath((bucket, key)): AxumPath<(String, String)>,
            method: axum::http::Method,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !auth.starts_with("AWS4-HMAC-SHA256 Credential=RUSTFS_KEY/")
                || !headers.contains_key("x-amz-date")
                || !headers.contains_key("x-amz-content-sha256")
            {
                return (StatusCode::FORBIDDEN, "missing sigv4").into_response();
            }
            st.ops
                .lock()
                .unwrap()
                .push((method.as_str().to_string(), format!("/{bucket}/{key}")));
            match method {
                axum::http::Method::PUT => match st.store.put(&key, &body) {
                    Ok(meta) => (StatusCode::OK, [("etag", format!("\"{}\"", meta.etag))])
                        .into_response(),
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                },
                axum::http::Method::HEAD => match st.store.head(&key) {
                    Ok(meta) => (
                        StatusCode::OK,
                        [
                            ("content-length", meta.size.to_string()),
                            ("etag", format!("\"{}\"", meta.etag)),
                        ],
                    )
                        .into_response(),
                    Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                },
                axum::http::Method::GET => match st.store.get_all(&key) {
                    Ok(bytes) => (StatusCode::OK, bytes).into_response(),
                    Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                },
                axum::http::Method::DELETE => {
                    let _ = st.store.delete(&key);
                    StatusCode::NO_CONTENT.into_response()
                }
                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            }
        }

        let mock_state = RustFsMock {
            store: Arc::new(InMemoryObjectStore::new()),
            ops: Arc::new(Mutex::new(Vec::new())),
        };
        let ops_log = Arc::clone(&mock_state.ops);

        let app = Router::new()
            .route("/{bucket}", any(handle_bucket))
            .route("/{bucket}/{*key}", any(handle_object))
            .with_state(mock_state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });

        let rustfs_cfg = ColdTierConfig::rustfs(
            format!("http://{addr}"),
            "nanostore-lake",
            "RUSTFS_KEY",
            "RUSTFS_SECRET",
        )
        .with_prefix("cluster1");
        assert!(rustfs_cfg.path_style);
        let s3_store = rustfs_cfg.build_object_store().unwrap().unwrap();
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        // 2 ingest VMs flush Parquet segments to RustFS loopback over real SigV4 HTTP!
        let d1 = tempfile::tempdir().unwrap();
        let d2 = tempfile::tempdir().unwrap();
        let mut cfg1 = MultiVmFlusherConfig::new("ingest-eu-1", d1.path());
        cfg1.uri_base = "rustfs://nanostore-lake/cluster1".into();
        cfg1.format = SegmentFormat::Parquet;
        let mut cfg2 = MultiVmFlusherConfig::new("ingest-eu-2", d2.path());
        cfg2.uri_base = "rustfs://nanostore-lake/cluster1".into();
        cfg2.format = SegmentFormat::Parquet;

        let f1 = MultiVmIngestFlusher::open(cfg1, s3_store.clone(), catalog.clone()).unwrap();
        let f2 = MultiVmIngestFlusher::open(cfg2, s3_store.clone(), catalog.clone()).unwrap();

        let now = now_unix_ms();
        let b1 = vec![
            make_test_record(now - 5_000, 3002, "eu-1", 1),
            make_test_record(now - 4_000, 3002, "eu-1", 2),
        ];
        let b2 = vec![
            make_test_record(now - 3_000, 3002, "eu-2", 3),
            make_test_record(now - 2_000, 3002, "eu-2", 4),
        ];
        assert_eq!(f1.ingest_and_flush(b1).await.unwrap().segments_flushed, 1);
        assert_eq!(f2.ingest_and_flush(b2).await.unwrap().segments_flushed, 1);

        // Plant an orphan object directly in RustFS to test LIST + DELETE path-style sweeping!
        let orphan_key = "segments/node=crashed-vm/day=2026-11-27/seg_01J00000000000000000000099.parquet";
        let store_orphan = Arc::clone(&s3_store);
        tokio::task::spawn_blocking(move || store_orphan.put(orphan_key, b"orphan-bytes"))
            .await
            .unwrap()
            .unwrap();

        // Run Compactor + Tombstone GC + Orphan Sweeper over RustFS loopback HTTP!
        let scratch = tempfile::tempdir().unwrap();
        let mut comp_cfg = CompactorGcConfig::new("compactor-eu-1", scratch.path());
        comp_cfg.uri_base = "rustfs://nanostore-lake/cluster1".into();
        comp_cfg.min_segments_to_compact = 2;
        comp_cfg.output_format = SegmentFormat::Parquet;
        comp_cfg.gc_grace_secs = 10;
        comp_cfg.orphan_grace_secs = 60;
        comp_cfg.orphan_sweep_interval_secs = 0; // disable 6h throttle for loopback E2E test

        let compactor = DistributedCompactorGc::new(comp_cfg, catalog.clone(), s3_store.clone());
        let rep1 = compactor.run_cycle(now + 1_000).await.unwrap();
        assert!(rep1.acquired_leadership);
        assert_eq!(rep1.l1_segments_compacted, 2);
        assert_eq!(rep1.l2_segments_written, 1);
        assert_eq!(rep1.rows_compacted, 4);

        // Advance time beyond gc_grace_secs (10s) and orphan_grace_secs (60s) -> sweeps BOTH!
        let rep2 = compactor.run_cycle(now + 120_000).await.unwrap();
        assert_eq!(rep2.tombstones_gc_deleted, 2);
        assert_eq!(rep2.orphans_swept, 1);

        // Stateless Search VM fetches the compacted Parquet via NvmeLruCache & verifies SHA-256!
        let cache_dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 32 * 1024 * 1024).unwrap());
        let search = Arc::new(StatelessSearchNode::new(
            "search-eu-1",
            catalog.clone(),
            s3_store.clone(),
            cache,
        ));
        let qres = search
            .query_npl("* | stats count", &CatalogFilter::default(), &RbacScope::default())
            .await
            .unwrap();
        assert_eq!(qres.segments_queried, 1);
        assert_eq!(qres.rows.len(), 1);
        assert_eq!(qres.rows[0]["count"], json!(4));
        assert_eq!(qres.cache_misses, 1);

        // Also exercise `--role search` HTTP endpoint (`/health`, `/catalog/segments`, `/query`)
        // authenticated via `X-Nano-Internal-Token` and serving 100% from warm NVMe LRU cache!
        let internal_tok = "rustfs-e2e-internal-rpc-token";
        let search_srv = serve_stateless_search_with_token(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&search),
            Some(internal_tok.to_string()),
        )
        .await
        .unwrap();
        let http = reqwest::Client::new();
        let health: Value = http
            .get(format!("{}/health", search_srv.base_url()))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health["status"], "ok");
        assert_eq!(health["role"], "search");

        let http_qres: StatelessSearchResult = http
            .post(format!("{}/query", search_srv.base_url()))
            .header(NANO_INTERNAL_TOKEN_HEADER, internal_tok)
            .json(&json!({
                "npl": "* | stats count",
                "rbac": RbacScope::default(),
                // R2 C5: cross-tenant reads must be explicit (shared token = admin scope here).
                "all_tenants": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(http_qres.cache_hits, 1);
        assert_eq!(http_qres.cache_misses, 0);
        assert_eq!(http_qres.rows[0]["count"], json!(4));
        search_srv.shutdown().await;

        // Verify ALL 5 RustFS path-style HTTP operations (`PUT`, `HEAD`, `GET`, `LIST`, `DELETE`) fired!
        let ops = ops_log.lock().unwrap().clone();
        assert!(ops.iter().any(|(m, p)| m == "PUT" && p.starts_with("/nanostore-lake/cluster1/segments/")));
        assert!(ops.iter().any(|(m, p)| m == "HEAD" && p.starts_with("/nanostore-lake/cluster1/segments/")));
        assert!(ops.iter().any(|(m, p)| m == "GET" && p.starts_with("/nanostore-lake/cluster1/segments/")));
        assert!(ops.iter().any(|(m, p)| m == "LIST" && p == "/nanostore-lake"));
        assert!(ops.iter().any(|(m, p)| m == "DELETE" && p.starts_with("/nanostore-lake/cluster1/segments/")));

        let _ = tx.send(());
    }

    #[test]
    fn test_node_role_parsing_and_multivm_config_redaction_and_validation() {
        assert_eq!(NodeRole::default(), NodeRole::All);
        assert_eq!(NodeRole::parse("all").unwrap(), NodeRole::All);
        assert_eq!(NodeRole::parse("ingest").unwrap(), NodeRole::Ingest);
        assert_eq!(NodeRole::parse("search").unwrap(), NodeRole::Search);
        assert_eq!(NodeRole::parse("compactor").unwrap(), NodeRole::Compactor);
        assert!(NodeRole::parse("invalid-role").is_err());

        // Single-VM `--role all` validates cleanly with ZERO object store and ZERO catalog_url!
        let default_cfg = MultiVmConfig::default();
        assert!(default_cfg.validate().is_ok());

        // Distributed roles validate requirements & redact PostgreSQL secrets in Debug!
        let mut ingest_cfg = MultiVmConfig {
            role: NodeRole::Ingest,
            node_id: "ingest-prod-1".into(),
            catalog_url: Some("postgres://nano:SUPER_SECRET_PW@pg.internal:5432/nanostore".into()),
            object_store: ColdTierConfig::rustfs(
                "http://rustfs.internal:9000",
                "nanostore",
                "AK",
                "SK",
            ),
            ..MultiVmConfig::default()
        };
        assert!(ingest_cfg.validate().is_ok());
        let dbg = format!("{ingest_cfg:?}");
        assert!(!dbg.contains("SUPER_SECRET_PW"));
        assert!(dbg.contains("[REDACTED_CATALOG_URL]"));

        // Missing catalog URL fails distributed validation cleanly.
        ingest_cfg.catalog_url = None;
        assert!(ingest_cfg.validate().is_err());

        // Lookup resolution prefers CLI over env vars.
        let env_map: HashMap<&str, &str> = HashMap::from([
            ("NANO_ROLE", "compactor"),
            ("NANO_NODE_ID", "Env Node #7"),
            ("NANO_CATALOG_URL", "memory://env"),
        ]);
        let (role, node_id, url) = MultiVmConfig::resolve_role_fields(
            None,
            None,
            None,
            |k| env_map.get(k).map(|v| (*v).to_string()),
        )
        .unwrap();
        assert_eq!(role, NodeRole::Compactor);
        assert_eq!(node_id, "env-node-7");
        assert_eq!(url.as_deref(), Some("memory://env"));
    }

    #[tokio::test]
    async fn test_p0_3_stateless_search_rpc_auth_non_loopback_refusal_and_mandatory_rbac() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let cache_dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 16 * 1024 * 1024).unwrap());
        let node = Arc::new(StatelessSearchNode::new(
            "search-sec-1",
            catalog.clone(),
            store.clone(),
            cache,
        ));

        // 1. Non-loopback bind MUST be refused when no internal token is configured!
        let refuse = serve_stateless_search_with_token(
            "0.0.0.0:0".parse().unwrap(),
            Arc::clone(&node),
            None,
        )
        .await;
        assert!(
            refuse.is_err(),
            "non-loopback stateless search bind MUST fail when internal token is unset"
        );

        // 2. Loopback bind with unset token starts `/health` ONLY and fails closed 401 on `/catalog/segments` & `/query`!
        let unset_srv = serve_stateless_search_with_token(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&node),
            None,
        )
        .await
        .unwrap();
        let http = reqwest::Client::new();
        assert_eq!(
            http.get(format!("{}/health", unset_srv.base_url()))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            http.get(format!("{}/catalog/segments", unset_srv.base_url()))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            http.post(format!("{}/query", unset_srv.base_url()))
                .json(&json!({ "npl": "*", "rbac": RbacScope::default() }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        unset_srv.shutdown().await;

        // 3. Configured token gates `/catalog/segments` & `/query`, and omitting `rbac` returns 400 Bad Request!
        let secret = "super-secret-internal-token-32bytes";
        let auth_srv = serve_stateless_search_with_token(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&node),
            Some(secret.to_string()),
        )
        .await
        .unwrap();

        // Missing or wrong token -> 401 Unauthorized (even before JSON validation!)
        assert_eq!(
            http.get(format!("{}/catalog/segments", auth_srv.base_url()))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            http.get(format!("{}/catalog/segments", auth_srv.base_url()))
                .header(NANO_INTERNAL_TOKEN_HEADER, "wrong-token")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            http.post(format!("{}/query", auth_srv.base_url()))
                .header(NANO_INTERNAL_TOKEN_HEADER, "wrong-token")
                .json(&json!({ "npl": "*" }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // Valid token on `/catalog/segments` -> 200 OK
        assert_eq!(
            http.get(format!("{}/catalog/segments", auth_srv.base_url()))
                .header(NANO_INTERNAL_TOKEN_HEADER, secret)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );

        // Valid token on `/query` WITHOUT `rbac` -> MUST fail closed 400 Bad Request!
        assert_eq!(
            http.post(format!("{}/query", auth_srv.base_url()))
                .header(NANO_INTERNAL_TOKEN_HEADER, secret)
                .json(&json!({ "npl": "* | stats count" }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );

        // Valid token on `/query` WITH explicit `rbac` -> 200 OK!
        assert_eq!(
            http.post(format!("{}/query", auth_srv.base_url()))
                .header(NANO_INTERNAL_TOKEN_HEADER, secret)
                .json(&json!({ "npl": "* | stats count", "rbac": RbacScope::default(), "all_tenants": true }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );

        auth_srv.shutdown().await;
    }

    #[tokio::test]
    async fn test_p1_4_ingest_flusher_remints_fresh_ulid_and_object_key_on_retry() {
        use async_trait::async_trait;

        // Part 1 (P1-4): Confirmed pre-registration PUT failure MUST remint a fresh ULID & object_key!
        struct FlakyPutStore {
            inner: Arc<InMemoryObjectStore>,
            fail_put: AtomicBool,
            seen_put_keys: Mutex<Vec<String>>,
        }

        impl ObjectStore for FlakyPutStore {
            fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<ObjectMeta> {
                self.seen_put_keys.lock().unwrap().push(key.to_string());
                if self.fail_put.load(Ordering::SeqCst) {
                    return Err(crate::storage::StorageError::ObjectStore {
                        backend: "flaky-put",
                        detail: "simulated transient S3 503 during PUT".into(),
                    });
                }
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> crate::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> crate::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let backing = Arc::new(InMemoryObjectStore::new());
        let flaky_store = Arc::new(FlakyPutStore {
            inner: backing.clone(),
            fail_put: AtomicBool::new(true),
            seen_put_keys: Mutex::new(Vec::new()),
        });
        let put_cat = Arc::new(InMemorySegmentCatalog::new());
        let local_put_dir = tempfile::tempdir().unwrap();
        let mut put_cfg = MultiVmFlusherConfig::new("ingest-remint-put", local_put_dir.path());
        put_cfg.uri_base = "rustfs://nanostore".into();
        put_cfg.max_upload_retries = 2;
        put_cfg.retry_backoff_ms = 0;

        let put_flusher =
            MultiVmIngestFlusher::open(put_cfg, flaky_store.clone(), put_cat.clone()).unwrap();
        let now = now_unix_ms();
        let rep_put_fail = put_flusher
            .ingest_and_flush(vec![make_test_record(now, 3002, "remint-put", 1)])
            .await
            .unwrap();
        assert_eq!(rep_put_fail.failed_queued_for_retry, 1);

        flaky_store.fail_put.store(false, Ordering::SeqCst);
        let rep_put_ok = put_flusher.flush_ready(false).await.unwrap();
        assert_eq!(rep_put_ok.retries_succeeded, 1);

        let put_keys = flaky_store.seen_put_keys.lock().unwrap().clone();
        assert_eq!(put_keys.len(), 3, "expected 2 failed PUT attempts + 1 successful retry");
        let unique_put_keys: HashSet<&String> = put_keys.iter().collect();
        assert_eq!(
            unique_put_keys.len(),
            3,
            "every pre-registration PUT failure retry MUST remint a fresh ULID/object_key, got {put_keys:?}"
        );
        let active_put = put_cat
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active_put.len(), 1);
        assert_eq!(active_put[0].object_key, put_keys[2]);

        // Part 2 (A2.10): Post-upload `catalog.register_segment` ambiguous timeout MUST NOT remint
        // `segment_id` or `object_key` — retries reuse the EXACT SAME identity so an ambiguous PG
        // commit timeout NEVER double-publishes a duplicate segment!
        struct AmbiguousRegisterCatalog {
            inner: Arc<InMemorySegmentCatalog>,
            /// When true, commits into `inner` FIRST and THEN returns an ambiguous timeout error!
            commit_then_timeout: AtomicBool,
            seen_ids: Mutex<Vec<String>>,
            seen_keys: Mutex<Vec<String>>,
        }

        #[async_trait]
        impl SegmentCatalog for AmbiguousRegisterCatalog {
            async fn ensure_schema(&self) -> Result<()> { self.inner.ensure_schema().await }
            async fn register_segment(&self, record: CatalogSegmentRecord) -> Result<()> {
                self.seen_ids.lock().unwrap().push(record.segment_id.clone());
                self.seen_keys.lock().unwrap().push(record.object_key.clone());
                if self.commit_then_timeout.load(Ordering::SeqCst) {
                    // Simulate PG actually committing the row right before the TCP connection drops!
                    self.inner.register_segment(record).await?;
                    bail!("simulated ambiguous PostgreSQL commit timeout during register_segment");
                }
                self.inner.register_segment(record).await
            }
            async fn list_active_segments(&self, filter: &CatalogFilter) -> Result<Vec<CatalogSegmentRecord>> {
                self.inner.list_active_segments(filter).await
            }
            async fn list_changes_since(&self, since_seq: u64) -> Result<crate::storage::catalog::CatalogChanges> {
                self.inner.list_changes_since(since_seq).await
            }
            async fn commit_compaction(&self, old_ids: &[String], new_seg: CatalogSegmentRecord, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.commit_compaction(old_ids, new_seg, tombstoned_at_ms).await
            }
            async fn mark_expired_tombstones_at(&self, cutoff_ms: i64, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.mark_expired_tombstones_at(cutoff_ms, tombstoned_at_ms).await
            }
            async fn list_reclaimable_tombstones(&self, gc_grace_cutoff_ms: i64) -> Result<Vec<CatalogSegmentRecord>> {
                self.inner.list_reclaimable_tombstones(gc_grace_cutoff_ms).await
            }
            async fn delete_tombstones(&self, ids: &[String]) -> Result<usize> {
                self.inner.delete_tombstones(ids).await
            }
            async fn all_known_object_uris(&self) -> Result<HashSet<String>> {
                self.inner.all_known_object_uris().await
            }
            async fn all_known_object_keys(&self) -> Result<HashSet<String>> {
                self.inner.all_known_object_keys().await
            }
            async fn key_exists(&self, key_or_uri: &str) -> Result<bool> {
                self.inner.key_exists(key_or_uri).await
            }
            async fn try_advisory_lock_fenced(&self, holder_id: &str) -> Result<Option<u64>> {
                self.inner.try_advisory_lock_fenced(holder_id).await
            }
            async fn verify_fencing_epoch(&self, holder_id: &str, expected_epoch: u64) -> Result<bool> {
                self.inner.verify_fencing_epoch(holder_id, expected_epoch).await
            }
            async fn commit_compaction_fenced(&self, holder_id: &str, fencing_epoch: u64, old_ids: &[String], new_seg: CatalogSegmentRecord, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.commit_compaction_fenced(holder_id, fencing_epoch, old_ids, new_seg, tombstoned_at_ms).await
            }
            async fn mark_expired_tombstones_fenced(&self, holder_id: &str, fencing_epoch: u64, cutoff_ms: i64, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.mark_expired_tombstones_fenced(holder_id, fencing_epoch, cutoff_ms, tombstoned_at_ms).await
            }
            async fn delete_tombstones_fenced(&self, holder_id: &str, fencing_epoch: u64, ids: &[String]) -> Result<usize> {
                self.inner.delete_tombstones_fenced(holder_id, fencing_epoch, ids).await
            }
            async fn release_advisory_lock(&self, holder_id: &str) -> Result<bool> {
                self.inner.release_advisory_lock(holder_id).await
            }
            fn on_holder_dropped(&self, holder_id: &str) {
                self.inner.on_holder_dropped(holder_id);
            }
        }

        let store = Arc::new(InMemoryObjectStore::new());
        let inner_cat = Arc::new(InMemorySegmentCatalog::new());
        let flaky_cat = Arc::new(AmbiguousRegisterCatalog {
            inner: inner_cat.clone(),
            commit_then_timeout: AtomicBool::new(true),
            seen_ids: Mutex::new(Vec::new()),
            seen_keys: Mutex::new(Vec::new()),
        });
        let local_dir = tempfile::tempdir().unwrap();
        let mut cfg = MultiVmFlusherConfig::new("ingest-a210", local_dir.path());
        cfg.uri_base = "rustfs://nanostore".into();
        cfg.max_upload_retries = 2;
        cfg.retry_backoff_ms = 0;

        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), flaky_cat.clone()).unwrap();
        let batch = vec![make_test_record(now, 3002, "a210", 2)];

        // Initial flush hits ambiguous PG timeout across 2 attempts -> queued for retry.
        let rep_fail = flusher.ingest_and_flush(batch).await.unwrap();
        assert_eq!(rep_fail.failed_queued_for_retry, 1);

        // PG recovers -> retry flush succeeds idempotently with the EXACT SAME segment_id/object_key!
        flaky_cat.commit_then_timeout.store(false, Ordering::SeqCst);
        let rep_ok = flusher.flush_ready(false).await.unwrap();
        assert_eq!(rep_ok.retries_succeeded, 1);

        let ids = flaky_cat.seen_ids.lock().unwrap().clone();
        let keys = flaky_cat.seen_keys.lock().unwrap().clone();
        assert_eq!(ids.len(), 3, "expected 2 failed attempts + 1 successful retry");
        assert_eq!(
            ids.iter().collect::<HashSet<_>>().len(),
            1,
            "register_segment retries MUST reuse the exact same segment_id, got {ids:?}"
        );
        assert_eq!(
            keys.iter().collect::<HashSet<_>>().len(),
            1,
            "register_segment retries MUST reuse the exact same object_key, got {keys:?}"
        );

        let active = inner_cat
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(
            active.len(),
            1,
            "ambiguous register_segment retry MUST NOT double-publish duplicate segments!"
        );
        assert_eq!(active[0].segment_id, ids[0]);
        assert_eq!(active[0].object_key, keys[0]);
        assert!(store.head(&active[0].object_key).is_ok());
    }

    #[tokio::test]
    async fn test_w9_3_range_cached_seg_reads_shared_engine_incremental_catalog_cache_and_retry_spill() {
        use crate::storage::catalog::CatalogChanges;
        use crate::storage::object_store::SimulatedS3Store;
        use async_trait::async_trait;

        struct CountingCatalog {
            inner: Arc<InMemorySegmentCatalog>,
            list_changes_calls: AtomicU64,
            list_active_calls: AtomicU64,
        }

        #[async_trait]
        impl SegmentCatalog for CountingCatalog {
            async fn ensure_schema(&self) -> Result<()> { self.inner.ensure_schema().await }
            async fn register_segment(&self, record: CatalogSegmentRecord) -> Result<()> {
                self.inner.register_segment(record).await
            }
            async fn list_active_segments(&self, filter: &CatalogFilter) -> Result<Vec<CatalogSegmentRecord>> {
                self.list_active_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.list_active_segments(filter).await
            }
            async fn list_changes_since(&self, since_seq: u64) -> Result<CatalogChanges> {
                self.list_changes_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.list_changes_since(since_seq).await
            }
            async fn commit_compaction(&self, old_ids: &[String], new_seg: CatalogSegmentRecord, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.commit_compaction(old_ids, new_seg, tombstoned_at_ms).await
            }
            async fn mark_expired_tombstones_at(&self, cutoff_ms: i64, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.mark_expired_tombstones_at(cutoff_ms, tombstoned_at_ms).await
            }
            async fn list_reclaimable_tombstones(&self, gc_grace_cutoff_ms: i64) -> Result<Vec<CatalogSegmentRecord>> {
                self.inner.list_reclaimable_tombstones(gc_grace_cutoff_ms).await
            }
            async fn delete_tombstones(&self, ids: &[String]) -> Result<usize> {
                self.inner.delete_tombstones(ids).await
            }
            async fn all_known_object_uris(&self) -> Result<HashSet<String>> {
                self.inner.all_known_object_uris().await
            }
            async fn all_known_object_keys(&self) -> Result<HashSet<String>> {
                self.inner.all_known_object_keys().await
            }
            async fn key_exists(&self, key_or_uri: &str) -> Result<bool> {
                self.inner.key_exists(key_or_uri).await
            }
            async fn try_advisory_lock_fenced(&self, holder_id: &str) -> Result<Option<u64>> {
                self.inner.try_advisory_lock_fenced(holder_id).await
            }
            async fn verify_fencing_epoch(&self, holder_id: &str, expected_epoch: u64) -> Result<bool> {
                self.inner.verify_fencing_epoch(holder_id, expected_epoch).await
            }
            async fn commit_compaction_fenced(&self, holder_id: &str, fencing_epoch: u64, old_ids: &[String], new_seg: CatalogSegmentRecord, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.commit_compaction_fenced(holder_id, fencing_epoch, old_ids, new_seg, tombstoned_at_ms).await
            }
            async fn mark_expired_tombstones_fenced(&self, holder_id: &str, fencing_epoch: u64, cutoff_ms: i64, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.mark_expired_tombstones_fenced(holder_id, fencing_epoch, cutoff_ms, tombstoned_at_ms).await
            }
            async fn delete_tombstones_fenced(&self, holder_id: &str, fencing_epoch: u64, ids: &[String]) -> Result<usize> {
                self.inner.delete_tombstones_fenced(holder_id, fencing_epoch, ids).await
            }
            async fn release_advisory_lock(&self, holder_id: &str) -> Result<bool> {
                self.inner.release_advisory_lock(holder_id).await
            }
            fn on_holder_dropped(&self, holder_id: &str) {
                self.inner.on_holder_dropped(holder_id);
            }
        }

        let backing = Arc::new(InMemoryObjectStore::new());
        let sim_store = Arc::new(SimulatedS3Store::new(backing.clone(), Duration::ZERO));
        let inner_cat = Arc::new(InMemorySegmentCatalog::new());
        let counting_cat = Arc::new(CountingCatalog {
            inner: inner_cat.clone(),
            list_changes_calls: AtomicU64::new(0),
            list_active_calls: AtomicU64::new(0),
        });

        // 1. Ingest a `.seg` segment carrying large `raw_data` (~2 KiB per row x 80 rows) so a
        //    column-pruned query transfers FAR LESS than the full segment size via HTTP Range reads!
        let ingest_dir = tempfile::tempdir().unwrap();
        let mut fcfg = MultiVmFlusherConfig::new("ingest-range-1", ingest_dir.path());
        fcfg.uri_base = "s3://lake".into();
        fcfg.format = SegmentFormat::Seg;
        let flusher = MultiVmIngestFlusher::open(fcfg, sim_store.clone(), counting_cat.clone()).unwrap();
        let base_ts = 1_760_000_000_000i64;
        let mut recs = Vec::new();
        for i in 0..80 {
            let mut rec = make_test_record(base_ts + i * 100, 3002, "range-1", i as u64);
            // High-entropy incompressible raw_data (~2 KiB per row) so the compressed `.seg`
            // is large (~100 KiB) and header-only/column-pruned Range reads skip the payload blocks.
            let mut lcg = (i as u64).wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let mut huge_raw = String::with_capacity(2048);
            for _ in 0..256 {
                lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1);
                let hex = format!("{:08x}", (lcg >> 32) as u32);
                huge_raw.push_str(&hex);
            }
            rec.payload["raw_data"] = json!(huge_raw);
            recs.push(rec);
        }
        let flush_rep = flusher.ingest_and_flush(recs).await.unwrap();
        assert_eq!(flush_rep.segments_flushed, 1);
        let seg_bytes = flush_rep.bytes_uploaded;

        // 2. StatelessSearchNode uses HTTP Range-cached `CachedObjectSource`, shared `Arc<QueryEngine>`,
        //    and short-TTL (2s) incremental `list_changes_since` catalog cache!
        let cache_dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 32 * 1024 * 1024).unwrap());
        let shared_engine = Arc::new(QueryEngine::default().with_max_concurrent_duckdb(3));
        let search = StatelessSearchNode::new(
            "search-range-1",
            counting_cat.clone(),
            sim_store.clone(),
            cache,
        )
        .with_query_engine(Arc::clone(&shared_engine))
        .with_catalog_cache_ttl(Duration::from_secs(60));
        assert!(Arc::ptr_eq(search.engine(), &shared_engine));

        sim_store.reset_telemetry();
        let q1 = search
            .query_npl(
                r#"class_uid=3002 | stats count"#,
                &CatalogFilter::default(),
                &RbacScope::default(),
            )
            .await
            .unwrap();
        assert_eq!(q1.rows[0]["count"], json!(80));
        assert_eq!(
            sim_store.full_gets(),
            0,
            "StatelessSearchNode MUST NEVER issue full get_all for .seg files!"
        );
        assert!(
            sim_store.range_gets() > 0,
            "expected targeted HTTP Range GETs for .seg header/footer"
        );
        assert!(
            sim_store.bytes_transferred() < seg_bytes,
            "header-only/column-pruned Range read ({} B) MUST transfer less than full segment ({seg_bytes} B)",
            sim_store.bytes_transferred()
        );

        // Run 4 more queries within TTL: ZERO extra remote GETs AND ZERO extra catalog queries!
        sim_store.reset_telemetry();
        for _ in 0..4 {
            let qn = search
                .query_npl(
                    r#"class_uid=3002 | stats count"#,
                    &CatalogFilter::default(),
                    &RbacScope::default(),
                )
                .await
                .unwrap();
            assert_eq!(qn.rows[0]["count"], json!(80));
            assert_eq!(qn.cache_hits, 1);
            assert_eq!(qn.cache_misses, 0);
        }
        assert_eq!(sim_store.full_gets(), 0);
        assert_eq!(sim_store.range_gets(), 0);
        assert_eq!(counting_cat.list_active_calls.load(Ordering::SeqCst), 0);
        assert_eq!(counting_cat.list_changes_calls.load(Ordering::SeqCst), 1);
        let cstats = search.catalog_cache_stats().await;
        assert_eq!(cstats.delta_refreshes, 1);
        assert_eq!(cstats.cache_hits, 4);

        // 3. `MultiVmIngestFlusher::retry_queue` RAM cap + automatic local WAL disk spill!
        let flaky_backing = Arc::new(InMemoryObjectStore::new());
        let flaky = Arc::new(FlakyObjectStore {
            inner: flaky_backing,
            fail_puts: AtomicBool::new(true),
        });
        let spill_cat = Arc::new(InMemorySegmentCatalog::new());
        let spill_dir = tempfile::tempdir().unwrap();
        let mut scfg = MultiVmFlusherConfig::new("ingest-spill-1", spill_dir.path())
            .with_max_retry_queue_bytes(512);
        scfg.uri_base = "s3://lake".into();
        scfg.max_upload_retries = 1;
        scfg.retry_backoff_ms = 0;
        let spill_flusher =
            MultiVmIngestFlusher::open(scfg, flaky.clone(), spill_cat.clone()).unwrap();

        for b in 0..4 {
            let batch: Vec<OcsfRecord> = (0..10)
                .map(|i| make_test_record(base_ts + (b * 1000 + i) * 100, 3002, "spill", (b * 100 + i) as u64))
                .collect();
            let rep = spill_flusher.ingest_and_flush(batch).await.unwrap();
            assert_eq!(rep.segments_flushed, 0);
        }
        assert_eq!(spill_flusher.pending_retry_count(), 4);
        assert!(
            spill_flusher.pending_retry_bytes() <= 512,
            "retry_queue RAM bytes ({}) MUST stay <= cap (512)",
            spill_flusher.pending_retry_bytes()
        );
        assert!(
            spill_flusher.spilled_retry_count() >= 3,
            "overflow retry payloads MUST spill to local disk, got spilled={}",
            spill_flusher.spilled_retry_count()
        );

        // Restore S3 -> ALL 4 spilled retries upload & register with 0 lost rows and 0 leftover spill files!
        flaky.fail_puts.store(false, Ordering::SeqCst);
        let rec_rep = spill_flusher.flush_ready(false).await.unwrap();
        assert_eq!(rec_rep.segments_flushed, 4);
        assert_eq!(rec_rep.retries_succeeded, 4);
        assert_eq!(rec_rep.rows_flushed, 40);
        assert_eq!(spill_flusher.pending_retry_count(), 0);
        assert_eq!(spill_flusher.pending_retry_bytes(), 0);
        assert_eq!(spill_flusher.spilled_retry_count(), 0);
        assert_eq!(spill_cat.active_segment_count(), 4);
    }

    #[tokio::test]
    async fn test_multivm_ingest_handle_start_fallible_backpressure_and_prometheus_metrics() {
        use crate::storage::live_store::{DiskPressureConfig, FsDiskStats};

        let backing = Arc::new(InMemoryObjectStore::new());
        let flaky = Arc::new(FlakyObjectStore {
            inner: backing.clone(),
            fail_puts: AtomicBool::new(true),
        });
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let local_dir = tempfile::tempdir().unwrap();
        let base_ts = 1_766_600_000_000i64;

        // 1. REAL WAL byte cap backpressure while remote ObjectStore is unavailable!
        let mut cfg = MultiVmFlusherConfig::new("ingest-fallible-1", local_dir.path())
            .with_disk_pressure(DiskPressureConfig {
                high_water_pct: 0,
                emergency_pause_pct: 0,
                max_wal_bytes: 128,
                ..DiskPressureConfig::default()
            });
        cfg.uri_base = "rustfs://nanostore".into();
        cfg.flush_secs = 1;
        cfg.flush_rows = 2;
        cfg.max_upload_retries = 1;
        cfg.retry_backoff_ms = 0;

        let flusher =
            Arc::new(MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap());
        let (sink, handle) =
            MultiVmIngestHandle::start_fallible(flusher, Duration::from_millis(50));

        let batch1 = vec![
            make_test_record(base_ts, 3002, "ingest-fallible-1", 1),
            make_test_record(base_ts + 10, 3002, "ingest-fallible-1", 2),
        ];
        // First batch writes > 128 bytes into WAL, immediately tripping max_wal_bytes!
        sink(batch1.clone()).expect("first batch should be accepted and durably fsynced to WAL");
        let err_wal = sink(batch1.clone())
            .expect_err("start_fallible sink MUST reject batches when WAL exceeds max_wal_bytes");
        assert!(err_wal.contains("backpressured"), "unexpected err: {err_wal}");

        // Restore ObjectStore -> background worker flushes & rotates/truncates WAL -> backpressure clears!
        flaky.fail_puts.store(false, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < deadline {
            if catalog.active_segment_count() >= 1
                && !handle.disk_pressure_status().is_ingest_backpressured()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(catalog.active_segment_count(), 1);
        assert!(
            !handle.disk_pressure_status().is_ingest_backpressured(),
            "WAL backpressure should clear after flush+WAL cleanup"
        );

        let prom = handle.render_prometheus_metrics();
        assert!(
            prom.contains("nanostore_multivm_ingest_segments_flushed_total 1\n"),
            "prom=\n{prom}"
        );
        assert!(
            prom.contains("nanostore_multivm_ingest_rows_flushed_total 2\n"),
            "prom=\n{prom}"
        );
        assert!(
            prom.contains("nanostore_wal_batches_fsynced_total 1\n"),
            "prom=\n{prom}"
        );
        assert!(prom.contains("nanostore_ingest_backpressured 0\n"), "prom=\n{prom}");

        drop(sink);
        let flusher_ref = Arc::clone(handle.flusher());
        let _shutdown_rep = handle.shutdown().await.unwrap();
        assert_eq!(flusher_ref.total_segments_flushed(), 1);
        assert_eq!(flusher_ref.total_rows_flushed(), 2);

        // 2. REAL Emergency disk watermark backpressure via `fs_stats_override` (98% used >= 95%)!
        let local_dir2 = tempfile::tempdir().unwrap();
        let mut cfg2 = MultiVmFlusherConfig::new("ingest-fallible-disk", local_dir2.path())
            .with_disk_pressure(DiskPressureConfig {
                high_water_pct: 80,
                emergency_pause_pct: 95,
                max_wal_bytes: 1024 * 1024,
                ..DiskPressureConfig::default()
            });
        cfg2.uri_base = "rustfs://nanostore".into();
        cfg2.fs_stats_override = Some(FsDiskStats {
            total_bytes: 100,
            available_bytes: 2, // 98% used!
        });
        let flusher2 = Arc::new(
            MultiVmIngestFlusher::open(cfg2, backing.clone(), catalog.clone()).unwrap(),
        );
        let (sink2, handle2) =
            MultiVmIngestHandle::start_fallible(flusher2, Duration::from_secs(60));
        assert!(handle2.disk_pressure_status().is_ingest_paused());
        let err_disk = sink2(batch1)
            .expect_err("start_fallible sink MUST reject batches when emergency watermark trips");
        assert!(err_disk.contains("backpressured"), "unexpected err: {err_disk}");
        drop(sink2);
        let _ = handle2.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_multivm_streaming_wal_recovery_bounds_ram_and_replays_retry_spills_without_wal() {
        let base_ts = 1_766_650_000_000i64;

        // Part 1: Streaming WAL recovery caps peak buffered rows <= `max_batch_rows` (bounded RAM)!
        {
            let store = Arc::new(InMemoryObjectStore::new());
            let catalog = Arc::new(InMemorySegmentCatalog::new());
            let wal_dir = tempfile::tempdir().unwrap();

            let wal = WalWriter::open(wal_dir.path())
                .unwrap()
                .with_group_commit(Duration::ZERO, 1);
            for b in 0..6usize {
                let batch: Vec<OcsfRecord> = (0..20usize)
                    .map(|j| {
                        let idx = b * 20 + j;
                        make_test_record(base_ts + (idx as i64) * 50, 3002, "wal-stream", idx as u64)
                    })
                    .collect();
                wal.append_batch(&batch).unwrap();
                if b % 2 == 1 {
                    wal.rotate().unwrap();
                }
            }
            drop(wal);

            let mut cfg = MultiVmFlusherConfig::new("ingest-wal-stream", wal_dir.path());
            cfg.uri_base = "rustfs://nanostore".into();
            cfg.flush_rows = 25;
            cfg.wal_enabled = true;

            let flusher =
                MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
            let rep = flusher.recover_from_wal().await.unwrap();
            assert_eq!(rep.rows_flushed, 120);
            assert!(
                rep.peak_buffered_rows <= 25,
                "streaming WAL recovery buffered {} rows > cap 25",
                rep.peak_buffered_rows
            );
            assert!(rep.segments_flushed >= 5);
            let active = catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap();
            let total_rows: u64 = active.iter().map(|s| s.row_count).sum();
            assert_eq!(total_rows, 120);
        }

        // Part 2: `wal_enabled == false` MUST still replay `retry_spill/*.retry` files (NEVER unlink without replaying)!
        {
            let backing = Arc::new(InMemoryObjectStore::new());
            let flaky = Arc::new(FlakyObjectStore {
                inner: backing.clone(),
                fail_puts: AtomicBool::new(true),
            });
            let catalog = Arc::new(InMemorySegmentCatalog::new());
            let spill_dir = tempfile::tempdir().unwrap();

            let mut cfg = MultiVmFlusherConfig::new("ingest-nowal-spill", spill_dir.path())
                .with_max_retry_queue_bytes(128);
            cfg.uri_base = "rustfs://nanostore".into();
            cfg.wal_enabled = false;
            cfg.max_upload_retries = 1;
            cfg.retry_backoff_ms = 0;

            {
                let flusher =
                    MultiVmIngestFlusher::open(cfg.clone(), flaky.clone(), catalog.clone())
                        .unwrap();
                for b in 0..2u64 {
                    let batch: Vec<OcsfRecord> = (0..10u64)
                        .map(|i| {
                            make_test_record(
                                base_ts + ((b * 100 + i) as i64) * 50,
                                3002,
                                "nowal",
                                b * 100 + i,
                            )
                        })
                        .collect();
                    let rep = flusher.ingest_and_flush(batch).await.unwrap();
                    assert_eq!(rep.segments_flushed, 0);
                }
                assert!(flusher.spilled_retry_count() >= 1);
            }

            // Simulate process restart after outage heals while `wal_enabled == false`:
            flaky.fail_puts.store(false, Ordering::SeqCst);
            let recovered_flusher =
                MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap();
            let rec_rep = recovered_flusher.recover_from_wal().await.unwrap();
            assert!(
                rec_rep.retry_spills_replayed >= 1,
                "retry_spill files MUST be replayed even when wal_enabled == false!"
            );
            assert!(rec_rep.segments_flushed >= 1);
            assert!(rec_rep.rows_flushed >= 10);
            assert!(catalog.active_segment_count() >= 1);

            let spill_subdir = spill_dir.path().join(WAL_DIR_NAME).join(RETRY_SPILL_DIR_NAME);
            let remaining_retry: Vec<_> = std::fs::read_dir(&spill_subdir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("retry"))
                .collect();
            assert!(
                remaining_retry.is_empty(),
                "replayed retry_spill files should be cleaned after upload, left: {remaining_retry:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_search_and_compactor_metrics_endpoints_require_internal_token() {
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let cache_dir = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let token = "test-internal-metrics-token";

        // 1. StatelessSearchNode `/metrics`
        let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 4 * 1024 * 1024).unwrap());
        let search = Arc::new(StatelessSearchNode::new(
            "search-metrics-1",
            catalog.clone(),
            store.clone(),
            cache,
        ));
        let search_srv = serve_stateless_search_with_token(
            "127.0.0.1:0".parse().unwrap(),
            search,
            Some(token.to_string()),
        )
        .await
        .unwrap();

        // 2. DistributedCompactorGc `/metrics`
        let comp_cfg = CompactorGcConfig::new("compactor-metrics-1", scratch.path());
        let compactor = Arc::new(DistributedCompactorGc::new(
            comp_cfg,
            catalog.clone(),
            store.clone(),
        ));
        let _ = compactor.run_cycle(now_unix_ms()).await.unwrap();
        let comp_srv = serve_compactor_metrics_with_token(
            "127.0.0.1:0".parse().unwrap(),
            compactor,
            Some(token.to_string()),
        )
        .await
        .unwrap();

        let client = reqwest::Client::new();
        for (addr, expected_metric) in [
            (search_srv.addr, "nanostore_search_queries_total"),
            (comp_srv.addr, "nanostore_compactor_cycles_total 1"),
        ] {
            let unauth = client
                .get(format!("http://{addr}/metrics"))
                .send()
                .await
                .unwrap();
            assert_eq!(
                unauth.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "/metrics on {addr} MUST require X-Nano-Internal-Token"
            );

            let auth = client
                .get(format!("http://{addr}/metrics"))
                .header(NANO_INTERNAL_TOKEN_HEADER, token)
                .send()
                .await
                .unwrap();
            assert_eq!(auth.status(), reqwest::StatusCode::OK);
            let body = auth.text().await.unwrap();
            assert!(
                body.contains(expected_metric),
                "expected `{expected_metric}` in /metrics body from {addr}:\n{body}"
            );
        }

        search_srv.shutdown().await;
        comp_srv.shutdown().await;
    }

    #[tokio::test]
    async fn test_multivm_flusher_multi_tenant_isolation_clean_payloads_and_rbac() {
        use crate::types::INTERNAL_TENANT_META_KEY;

        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let local_dir = tempfile::tempdir().unwrap();
        let cache_dir = tempfile::tempdir().unwrap();

        let mut cfg = MultiVmFlusherConfig::new("ingest-mt-1", local_dir.path());
        cfg.flush_rows = 100;
        cfg.wal_enabled = true;
        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();

        let base_ts = 20_555 * MS_PER_DAY + 5_000;
        let build_rec = |ts: i64, rand62: u64, raw: String| OcsfRecord {
            id: crate::types::mint_uuidv8(ts, 1007, 1, rand62),
            event_time_ms: ts,
            ingest_time_ms: ts,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 11,
            source_type: "windows_sysmon_ocsf".to_string(),
            payload: serde_json::json!({
                "class_uid": 1007,
                "metadata": { "version": "1.10.0" },
                "raw_data": raw,
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };
        let mut batch = Vec::new();
        for i in 0..3u64 {
            let mut rec_a = build_rec(
                base_ts + (i as i64) * 100,
                100 + i,
                format!("tenant-a-mv-row-{i}"),
            );
            rec_a.stamp_authoritative_tenant_id("tenant-a");
            batch.push(rec_a);

            let mut rec_b = build_rec(
                base_ts + (i as i64) * 100 + 50,
                200 + i,
                format!("tenant-b-mv-row-{i}"),
            );
            rec_b.stamp_authoritative_tenant_id("tenant-b");
            batch.push(rec_b);
        }

        let report = flusher.ingest_and_flush(batch).await.unwrap();
        assert_eq!(report.segments_flushed, 2, "must emit separate per-tenant segments");
        assert_eq!(report.rows_flushed, 6);

        let segs = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(segs.len(), 2);

        let seg_a = segs
            .iter()
            .find(|s| s.tenant_ids == vec!["tenant-a".to_string()])
            .expect("tenant-a catalog segment");
        let seg_b = segs
            .iter()
            .find(|s| s.tenant_ids == vec!["tenant-b".to_string()])
            .expect("tenant-b catalog segment");
        assert_eq!(seg_a.row_count, 3);
        assert_eq!(seg_b.row_count, 3);

        // Verify written `.seg` SegmentMeta.tenant_id and clean payloads without `_nano_tenant_id`.
        for (seg, expected_tenant, expected_prefix) in [
            (seg_a, "tenant-a", "tenant-a-mv-row-"),
            (seg_b, "tenant-b", "tenant-b-mv-row-"),
        ] {
            let raw = store.get_all(&seg.object_key).unwrap();
            let rdr = SegmentReader::open_source(Arc::new(
                crate::storage::object_store::MemorySource::new(raw),
            ))
            .unwrap();
            assert_eq!(rdr.meta().tenant_id, expected_tenant);
            let recs = crate::storage::live_store::read_all_records_from_segment(&rdr).unwrap();
            assert_eq!(recs.len(), 3);
            for rec in &recs {
                assert!(
                    rec.payload
                        .pointer(&format!("/metadata/{INTERNAL_TENANT_META_KEY}"))
                        .is_none(),
                    "internal tenant key must be stripped before Multi-VM segment serialization"
                );
                let raw_data = rec.payload["raw_data"].as_str().unwrap_or("");
                assert!(raw_data.starts_with(expected_prefix));
            }
        }

        // Verify fail-closed StatelessSearchNode RbacScope queries: tenant-a sees 0 rows from tenant-b!
        let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 4 * 1024 * 1024).unwrap());
        let search = StatelessSearchNode::new("search-mt-1", catalog.clone(), store.clone(), cache);

        let rbac_a = RbacScope {
            tenant_id: Some("tenant-a".to_string()),
            allowed_source_type_ids: None,
            denied_source_type_ids: Vec::new(),
            segment_row_masks: None,
        };
        let res_a = search
            .query_npl("class_uid=1007 | table raw_data", &CatalogFilter::default(), &rbac_a)
            .await
            .unwrap();
        assert_eq!(res_a.segments_queried, 1);
        assert_eq!(res_a.rows.len(), 3);
        for row in &res_a.rows {
            let raw = row.get("raw_data").and_then(|v| v.as_str()).unwrap_or("");
            assert!(raw.starts_with("tenant-a-mv-row-"), "unexpected row: {raw}");
        }

        let rbac_b = RbacScope {
            tenant_id: Some("tenant-b".to_string()),
            allowed_source_type_ids: None,
            denied_source_type_ids: Vec::new(),
            segment_row_masks: None,
        };
        let res_b = search
            .query_npl("class_uid=1007 | table raw_data", &CatalogFilter::default(), &rbac_b)
            .await
            .unwrap();
        assert_eq!(res_b.segments_queried, 1);
        assert_eq!(res_b.rows.len(), 3);
        for row in &res_b.rows {
            let raw = row.get("raw_data").and_then(|v| v.as_str()).unwrap_or("");
            assert!(raw.starts_with("tenant-b-mv-row-"), "unexpected row: {raw}");
        }
    }

    #[tokio::test]
    async fn test_a2_3_a2_8_a2_10_out_of_order_delta_lookback_daemon_server_clock_and_spill_idempotency() {
        use async_trait::async_trait;
        use crate::storage::catalog::{effective_delta_since_seq, CatalogChanges};

        // 1. A2.3: Simulate PostgreSQL BIGSERIAL commit-order inversion where `seg-seq-100`
        //    becomes visible ONLY AFTER poll 1 already saw `seg-seq-101` (`max_seq = 101`).
        //    Because `list_changes_since` applies `effective_delta_since_seq(since_seq)` lookback
        //    and `IncrementalCatalogCache` merges idempotently, poll 2 MUST catch `seg-seq-100`!
        struct OutOfOrderDeltaCatalog {
            rows: Mutex<Vec<(u64, CatalogSegmentRecord)>>,
        }

        #[async_trait]
        impl SegmentCatalog for OutOfOrderDeltaCatalog {
            async fn ensure_schema(&self) -> Result<()> { Ok(()) }
            async fn register_segment(&self, _record: CatalogSegmentRecord) -> Result<()> { Ok(()) }
            async fn list_active_segments(&self, _filter: &CatalogFilter) -> Result<Vec<CatalogSegmentRecord>> {
                Ok(self.rows.lock().unwrap().iter().map(|(_, r)| r.clone()).collect())
            }
            async fn list_changes_since(&self, since_seq: u64) -> Result<CatalogChanges> {
                let eff_since = effective_delta_since_seq(since_seq);
                let guard = self.rows.lock().unwrap();
                let mut out: Vec<(u64, CatalogSegmentRecord)> = guard
                    .iter()
                    .filter(|(seq, _)| *seq > eff_since)
                    .cloned()
                    .collect();
                out.sort_by_key(|(seq, _)| *seq);
                let max_seq = guard
                    .iter()
                    .map(|(seq, _)| *seq)
                    .max()
                    .unwrap_or(0)
                    .max(since_seq);
                Ok(CatalogChanges {
                    records: out.into_iter().map(|(_, r)| r).collect(),
                    max_seq,
                })
            }
            async fn commit_compaction(&self, _old_ids: &[String], _new_seg: CatalogSegmentRecord, _tombstoned_at_ms: i64) -> Result<usize> { Ok(0) }
            async fn mark_expired_tombstones_at(&self, _cutoff_ms: i64, _tombstoned_at_ms: i64) -> Result<usize> { Ok(0) }
            async fn list_reclaimable_tombstones(&self, _gc_grace_cutoff_ms: i64) -> Result<Vec<CatalogSegmentRecord>> { Ok(Vec::new()) }
            async fn delete_tombstones(&self, _ids: &[String]) -> Result<usize> { Ok(0) }
            async fn all_known_object_uris(&self) -> Result<HashSet<String>> { Ok(HashSet::new()) }
            async fn all_known_object_keys(&self) -> Result<HashSet<String>> { Ok(HashSet::new()) }
            async fn key_exists(&self, _key_or_uri: &str) -> Result<bool> { Ok(false) }
            async fn try_advisory_lock_fenced(&self, _holder_id: &str) -> Result<Option<u64>> { Ok(Some(1)) }
            async fn verify_fencing_epoch(&self, _holder_id: &str, _expected_epoch: u64) -> Result<bool> { Ok(true) }
            async fn commit_compaction_fenced(&self, _holder_id: &str, _fencing_epoch: u64, _old_ids: &[String], _new_seg: CatalogSegmentRecord, _tombstoned_at_ms: i64) -> Result<usize> { Ok(0) }
            async fn mark_expired_tombstones_fenced(&self, _holder_id: &str, _fencing_epoch: u64, _cutoff_ms: i64, _tombstoned_at_ms: i64) -> Result<usize> { Ok(0) }
            async fn delete_tombstones_fenced(&self, _holder_id: &str, _fencing_epoch: u64, _ids: &[String]) -> Result<usize> { Ok(0) }
            async fn release_advisory_lock(&self, _holder_id: &str) -> Result<bool> { Ok(true) }
        }

        let now = now_unix_ms();
        let mk_cat_rec = |id: &str| CatalogSegmentRecord {
            segment_id: id.into(),
            node_id: "ing-1".into(),
            object_key: format!("segments/{id}.seg"),
            object_uri: format!("rustfs://nanostore/segments/{id}.seg"),
            format: SegmentFormat::Seg,
            sha256: "b".repeat(64),
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: now,
            max_event_time_ms: now,
            row_count: 1,
            bytes: 128,
            raw_wire_bytes: 0,
            source_type_ids: vec![11],
            source_type_names: BTreeMap::new(),
            tenant_ids: vec!["default".into()],
            tier: CatalogTier::Hot,
            compaction_level: 1,
            created_at_ms: now,
            tombstoned_at_ms: None,
        };

        let ooo_cat = Arc::new(OutOfOrderDeltaCatalog {
            rows: Mutex::new(vec![(101, mk_cat_rec("seg-seq-101"))]),
        });
        let store = Arc::new(InMemoryObjectStore::new());
        let cache_dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 4 * 1024 * 1024).unwrap());
        let search = StatelessSearchNode::new("search-ooo", ooo_cat.clone(), store.clone(), cache)
            .with_catalog_cache_ttl(Duration::ZERO);

        // Poll 1 sees seq 101 -> watermark advances to 101.
        let active1 = search
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active1.len(), 1);
        assert_eq!(active1[0].segment_id, "seg-seq-101");

        // Now late-committing transaction `seg-seq-100` (updated_seq = 100 < 101!) commits!
        ooo_cat
            .rows
            .lock()
            .unwrap()
            .push((100, mk_cat_rec("seg-seq-100")));

        // Poll 2 MUST catch `seg-seq-100` via lookback + idempotent merge (NEVER permanently missed!).
        let active2 = search
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        let ids2: HashSet<String> = active2.into_iter().map(|s| s.segment_id).collect();
        assert!(
            ids2.contains("seg-seq-100") && ids2.contains("seg-seq-101"),
            "late-committing lower BIGSERIAL updated_seq MUST be caught by delta lookback, got {ids2:?}"
        );

        // 2. A2.8: `run_compactor_daemon` uses `compactor.run_cycle_now()` (catalog server clock)
        //    so even when local wall clock is +30 days ahead of catalog server clock, fresh
        //    segments are NEVER prematurely expired!
        let daemon_cat = Arc::new(InMemorySegmentCatalog::new());
        let server_now = now - 30 * MS_PER_DAY;
        daemon_cat.set_server_clock_ms(Some(server_now));
        let daemon_store = Arc::new(InMemoryObjectStore::new());
        let seg_bytes = serialize_segment_payload(
            vec![make_test_record(server_now - 500, 1007, "daemon-a28", 1)],
            "seg_daemon_a28",
            "default",
            "segments/seg_daemon_a28.seg",
            SegmentFormat::Seg,
            cache_dir.path(),
        )
        .unwrap();
        let seg_sha = hex_encode(&sha256(&seg_bytes));
        daemon_store.put("segments/seg_daemon_a28.seg", &seg_bytes).unwrap();
        daemon_cat
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_daemon_a28".into(),
                node_id: "ing".into(),
                object_key: "segments/seg_daemon_a28.seg".into(),
                object_uri: "segments/seg_daemon_a28.seg".into(),
                format: SegmentFormat::Seg,
                sha256: seg_sha,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: server_now - 500,
                max_event_time_ms: server_now - 500,
                row_count: 1,
                bytes: seg_bytes.len() as u64,
                raw_wire_bytes: 0,
                source_type_ids: vec![11],
                source_type_names: BTreeMap::new(),
                tenant_ids: vec!["default".into()],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: server_now - 500,
                tombstoned_at_ms: None,
            })
            .await
            .unwrap();

        let scratch = tempfile::tempdir().unwrap();
        let mut comp_cfg = CompactorGcConfig::new("comp-daemon-a28", scratch.path())
            .with_orphan_sweep_interval_secs(3_600);
        comp_cfg.retention_days = 7;
        comp_cfg.prevalence_enabled = false;
        comp_cfg.otel_gc_enabled = false;
        let compactor = Arc::new(DistributedCompactorGc::new(
            comp_cfg,
            daemon_cat.clone(),
            daemon_store.clone(),
        ));
        let (shut_tx, shut_rx) = watch::channel(false);
        let daemon_handle = tokio::spawn(run_compactor_daemon(
            compactor.clone(),
            Duration::from_millis(200),
            shut_rx,
        ));
        tokio::time::sleep(Duration::from_millis(350)).await;
        let _ = shut_tx.send(true);
        let agg = daemon_handle.await.unwrap().unwrap();
        assert!(agg.acquired_leadership);
        assert_eq!(
            agg.expired_segments_tombstoned, 0,
            "run_compactor_daemon MUST use catalog server clock, not skewed local wall clock!"
        );
        assert_eq!(daemon_cat.active_segment_count(), 1);

        // 3. A2.10 retry-spill restart idempotency: when `register_segment` times out ambiguously
        //    and the pending upload spills to disk (`max_retry_queue_bytes = 1`, `wal_enabled = false`),
        //    restarting and calling `recover_from_wal()` MUST reuse the exact same `segment_id`
        //    and `object_key` (ZERO double-publishing)!
        struct AmbiguousSpillCatalog {
            inner: Arc<InMemorySegmentCatalog>,
            fail_after_commit: AtomicBool,
            seen_ids: Mutex<Vec<String>>,
        }

        #[async_trait]
        impl SegmentCatalog for AmbiguousSpillCatalog {
            async fn ensure_schema(&self) -> Result<()> { self.inner.ensure_schema().await }
            async fn register_segment(&self, record: CatalogSegmentRecord) -> Result<()> {
                self.seen_ids.lock().unwrap().push(record.segment_id.clone());
                if self.fail_after_commit.load(Ordering::SeqCst) {
                    self.inner.register_segment(record).await?;
                    bail!("simulated ambiguous PG timeout before spill");
                }
                self.inner.register_segment(record).await
            }
            async fn list_active_segments(&self, filter: &CatalogFilter) -> Result<Vec<CatalogSegmentRecord>> {
                self.inner.list_active_segments(filter).await
            }
            async fn list_changes_since(&self, since_seq: u64) -> Result<CatalogChanges> {
                self.inner.list_changes_since(since_seq).await
            }
            async fn commit_compaction(&self, old_ids: &[String], new_seg: CatalogSegmentRecord, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.commit_compaction(old_ids, new_seg, tombstoned_at_ms).await
            }
            async fn mark_expired_tombstones_at(&self, cutoff_ms: i64, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.mark_expired_tombstones_at(cutoff_ms, tombstoned_at_ms).await
            }
            async fn list_reclaimable_tombstones(&self, gc_grace_cutoff_ms: i64) -> Result<Vec<CatalogSegmentRecord>> {
                self.inner.list_reclaimable_tombstones(gc_grace_cutoff_ms).await
            }
            async fn delete_tombstones(&self, ids: &[String]) -> Result<usize> {
                self.inner.delete_tombstones(ids).await
            }
            async fn all_known_object_uris(&self) -> Result<HashSet<String>> {
                self.inner.all_known_object_uris().await
            }
            async fn all_known_object_keys(&self) -> Result<HashSet<String>> {
                self.inner.all_known_object_keys().await
            }
            async fn key_exists(&self, key_or_uri: &str) -> Result<bool> {
                self.inner.key_exists(key_or_uri).await
            }
            async fn try_advisory_lock_fenced(&self, holder_id: &str) -> Result<Option<u64>> {
                self.inner.try_advisory_lock_fenced(holder_id).await
            }
            async fn verify_fencing_epoch(&self, holder_id: &str, expected_epoch: u64) -> Result<bool> {
                self.inner.verify_fencing_epoch(holder_id, expected_epoch).await
            }
            async fn commit_compaction_fenced(&self, holder_id: &str, fencing_epoch: u64, old_ids: &[String], new_seg: CatalogSegmentRecord, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.commit_compaction_fenced(holder_id, fencing_epoch, old_ids, new_seg, tombstoned_at_ms).await
            }
            async fn mark_expired_tombstones_fenced(&self, holder_id: &str, fencing_epoch: u64, cutoff_ms: i64, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.mark_expired_tombstones_fenced(holder_id, fencing_epoch, cutoff_ms, tombstoned_at_ms).await
            }
            async fn delete_tombstones_fenced(&self, holder_id: &str, fencing_epoch: u64, ids: &[String]) -> Result<usize> {
                self.inner.delete_tombstones_fenced(holder_id, fencing_epoch, ids).await
            }
            async fn release_advisory_lock(&self, holder_id: &str) -> Result<bool> {
                self.inner.release_advisory_lock(holder_id).await
            }
        }

        let spill_dir = tempfile::tempdir().unwrap();
        let spill_store = Arc::new(InMemoryObjectStore::new());
        let spill_inner = Arc::new(InMemorySegmentCatalog::new());
        let spill_cat = Arc::new(AmbiguousSpillCatalog {
            inner: spill_inner.clone(),
            fail_after_commit: AtomicBool::new(true),
            seen_ids: Mutex::new(Vec::new()),
        });

        let mut spill_cfg = MultiVmFlusherConfig::new("ingest-spill-a210", spill_dir.path());
        spill_cfg.wal_enabled = false;
        spill_cfg.max_retry_queue_bytes = 1; // force spill to disk immediately on failure!
        spill_cfg.max_upload_retries = 1;
        spill_cfg.retry_backoff_ms = 0;

        let f1 = MultiVmIngestFlusher::open(spill_cfg.clone(), spill_store.clone(), spill_cat.clone()).unwrap();
        let rep_spill = f1
            .ingest_and_flush(vec![make_test_record(now, 1007, "spill-a210", 5)])
            .await
            .unwrap();
        assert_eq!(rep_spill.failed_queued_for_retry, 1);
        assert_eq!(f1.spilled_retry_count(), 1);
        drop(f1);

        // Restart node after PG recovers -> `recover_from_wal()` replays the `.retry` spill with
        // the EXACT SAME `segment_id` -> ZERO duplicate segments in catalog!
        spill_cat.fail_after_commit.store(false, Ordering::SeqCst);
        let f2 = MultiVmIngestFlusher::open(spill_cfg, spill_store.clone(), spill_cat.clone()).unwrap();
        let rec_rep = f2.recover_from_wal().await.unwrap();
        assert_eq!(rec_rep.retry_spills_replayed, 1);

        let seen = spill_cat.seen_ids.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0], seen[1], "spilled retry recovery MUST reuse exact same segment_id");
        assert_eq!(
            spill_inner.active_segment_count(),
            1,
            "spilled ambiguous register_segment recovery MUST NOT double-publish!"
        );
    }

    #[tokio::test]
    async fn test_a5_1_prevalence_sync_loop_and_etag_dedup_on_fresh_cluster() {
        use crate::ingest::EnrichmentSnapshot;
        use crate::storage::live_store::encode_prevalence_snapshot_bytes;
        use crate::types::{PrevalenceEntityKind, PrevalenceRecord};

        struct CountingStore {
            inner: InMemoryObjectStore,
            get_all_calls: AtomicU64,
        }

        impl ObjectStore for CountingStore {
            fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
                self.get_all_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> crate::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> crate::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let store = Arc::new(CountingStore {
            inner: InMemoryObjectStore::new(),
            get_all_calls: AtomicU64::new(0),
        });
        let builder = Arc::new(Mutex::new(PrevalenceBuilder::new(30)));
        let enricher = Arc::new(IngestEnricher::new(EnrichmentSnapshot::default()));
        let sync_loop = PrevalenceSyncLoop::new(store.clone(), "prod", Duration::from_millis(50));
        assert_eq!(sync_loop.object_key(), "prod/prevalence/prevalence.snap");

        // 1. Fresh cluster: missing `prevalence.snap` MUST return `Ok(NotFound)` gracefully!
        let out0 = sync_loop
            .sync_once_into_builder(Arc::clone(&builder), Some(Arc::clone(&enricher)))
            .await
            .unwrap();
        assert_eq!(out0, PrevalenceSyncOutcome::NotFound);
        assert_eq!(store.get_all_calls.load(Ordering::SeqCst), 0);
        assert!(builder.lock().unwrap().is_empty());

        // 2. Compactor publishes snapshot v1 -> ingest pulls & hot-swaps builder + enricher!
        let now_ms = 1_767_000_000_000i64;
        let mut snap1 = PrevalenceSnapshot {
            snapshot_sha256: "a".repeat(64),
            revision: "multivm-e1-v1".into(),
            window_days: 30,
            built_at_ms: now_ms,
            entries: HashMap::new(),
            tenant_entries: HashMap::new(),
            ..Default::default()
        };
        snap1.tenant_entries.insert(
            (
                "tenant-a".into(),
                PrevalenceEntityKind::Domain,
                "evil.example".into(),
            ),
            PrevalenceRecord {
                host_count: 3,
                event_count: 12,
                first_seen_ms: now_ms - 5_000,
                last_seen_ms: now_ms,
                is_exact: true,
            },
        );
        let bytes1 = encode_prevalence_snapshot_bytes(&snap1).unwrap();
        store
            .put("prod/prevalence/prevalence.snap", &bytes1)
            .unwrap();

        let out1 = sync_loop
            .sync_once_into_builder(Arc::clone(&builder), Some(Arc::clone(&enricher)))
            .await
            .unwrap();
        match out1 {
            PrevalenceSyncOutcome::Updated {
                version,
                entity_count,
                ..
            } => {
                assert_eq!(version, "multivm-e1-v1");
                assert_eq!(entity_count, 1);
            }
            other => panic!("expected Updated, got {other:?}"),
        }
        assert_eq!(store.get_all_calls.load(Ordering::SeqCst), 1);
        assert_eq!(builder.lock().unwrap().len(), 1);
        assert_eq!(
            enricher.prevalence_snapshot().unwrap().revision,
            "multivm-e1-v1"
        );

        // 3. Repeat sync with unchanged ETag -> skips `get_all` completely!
        let out2 = sync_loop
            .sync_once_into_builder(Arc::clone(&builder), Some(Arc::clone(&enricher)))
            .await
            .unwrap();
        assert!(matches!(out2, PrevalenceSyncOutcome::Unchanged { .. }));
        assert_eq!(
            store.get_all_calls.load(Ordering::SeqCst),
            1,
            "unchanged ETag MUST skip downloading snapshot bytes"
        );

        // 4. Compactor publishes snapshot v2 -> background `PrevalenceSyncLoop` hot-swaps automatically!
        let mut snap2 = snap1.clone();
        snap2.revision = "multivm-e1-v2".into();
        snap2.snapshot_sha256 = "b".repeat(64);
        snap2.tenant_entries.insert(
            (
                "tenant-b".into(),
                PrevalenceEntityKind::DestIp,
                "198.51.100.77".into(),
            ),
            PrevalenceRecord {
                host_count: 5,
                event_count: 25,
                first_seen_ms: now_ms - 1_000,
                last_seen_ms: now_ms + 1_000,
                is_exact: true,
            },
        );
        let bytes2 = encode_prevalence_snapshot_bytes(&snap2).unwrap();
        store
            .put("prod/prevalence/prevalence.snap", &bytes2)
            .unwrap();

        let (shut_tx, shut_rx) = watch::channel(false);
        let handle = sync_loop
            .clone()
            .spawn_for_builder(Arc::clone(&builder), Some(Arc::clone(&enricher)), shut_rx);
        tokio::time::sleep(Duration::from_millis(160)).await;
        let _ = shut_tx.send(true);
        let final_state = handle.await.unwrap();

        assert_eq!(final_state.syncs_applied, 2);
        assert!(final_state.syncs_skipped_unchanged >= 1);
        assert_eq!(
            final_state.last_snapshot_version.as_deref(),
            Some("multivm-e1-v2")
        );
        assert_eq!(builder.lock().unwrap().len(), 2);
        assert_eq!(
            enricher.prevalence_snapshot().unwrap().revision,
            "multivm-e1-v2"
        );
    }

    #[tokio::test]
    async fn test_c5_scoped_internal_tokens_fallback_and_stateless_search_isolation() {
        // 1. Unit verification of ScopedInternalTokens fallback & strict scope isolation:
        let fallback_only = ScopedInternalTokens::from_control_token(Some("ctrl-secret".into()));
        assert!(fallback_only.verify(InternalTokenScope::Query, Some("ctrl-secret")));
        assert!(fallback_only.verify(InternalTokenScope::Admin, Some("ctrl-secret")));
        assert!(fallback_only.verify(InternalTokenScope::Replay, Some("ctrl-secret")));
        assert!(!fallback_only.verify(InternalTokenScope::Query, Some("wrong")));
        assert!(!fallback_only.verify(InternalTokenScope::Query, None));

        // Scoped tokens override control fallback per role!
        let scoped = ScopedInternalTokens::new(
            Some("ctrl-fallback".into()),
            Some("query-only-secret".into()),
            Some("admin-only-secret".into()),
            None, // replay unset -> falls back seamlessly to `ctrl-fallback`!
        );
        // Debug formatting MUST NEVER leak raw token values!
        let dbg = format!("{scoped:?}");
        assert!(!dbg.contains("query-only-secret"));
        assert!(!dbg.contains("admin-only-secret"));
        assert!(!dbg.contains("ctrl-fallback"));

        assert!(scoped.verify(InternalTokenScope::Query, Some("query-only-secret")));
        assert!(!scoped.verify(InternalTokenScope::Query, Some("admin-only-secret")));
        assert!(!scoped.verify(InternalTokenScope::Query, Some("ctrl-fallback")));

        assert!(scoped.verify(InternalTokenScope::Admin, Some("admin-only-secret")));
        assert!(!scoped.verify(InternalTokenScope::Admin, Some("query-only-secret")));
        assert!(!scoped.verify(InternalTokenScope::Admin, Some("ctrl-fallback")));

        // Replay token is unset -> seamlessly falls back to `ctrl-fallback`, rejects query/admin!
        assert!(scoped.verify(InternalTokenScope::Replay, Some("ctrl-fallback")));
        assert!(!scoped.verify(InternalTokenScope::Replay, Some("query-only-secret")));
        assert!(!scoped.verify(InternalTokenScope::Replay, Some("admin-only-secret")));

        // Admin-only config without query or control token: Query fails closed!
        let admin_only = ScopedInternalTokens::new(None, None, Some("admin-only".into()), None);
        assert!(!admin_only.has_token_for(InternalTokenScope::Query));
        assert!(!admin_only.verify(InternalTokenScope::Query, Some("admin-only")));
        assert!(admin_only.verify(InternalTokenScope::Admin, Some("admin-only")));

        // 2. End-to-end HTTP verification on `serve_stateless_search_with_tokens`:
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let cache_dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 4 * 1024 * 1024).unwrap());
        let node = Arc::new(StatelessSearchNode::new(
            "search-c5",
            catalog,
            store,
            cache,
        ));

        // Non-loopback bind MUST fail if only admin token is set (no query/control token).
        assert!(
            serve_stateless_search_with_tokens(
                "0.0.0.0:0".parse().unwrap(),
                Arc::clone(&node),
                admin_only,
            )
            .await
            .is_err()
        );

        let srv = serve_stateless_search_with_tokens(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&node),
            scoped,
        )
        .await
        .unwrap();
        let http = reqwest::Client::new();

        // `/query` accepts query token, rejects admin & fallback control tokens!
        assert_eq!(
            http.post(format!("{}/query", srv.base_url()))
                .header(NANO_INTERNAL_TOKEN_HEADER, "query-only-secret")
                .json(&json!({ "npl": "*", "rbac": {"tenant_id": "default"} }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            http.post(format!("{}/query", srv.base_url()))
                .header(NANO_INTERNAL_TOKEN_HEADER, "admin-only-secret")
                .json(&json!({ "npl": "*", "rbac": {"tenant_id": "default"} }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            http.post(format!("{}/query", srv.base_url()))
                .header(NANO_INTERNAL_TOKEN_HEADER, "ctrl-fallback")
                .json(&json!({ "npl": "*", "rbac": {"tenant_id": "default"} }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // `/metrics` accepts admin token, rejects query token!
        assert_eq!(
            http.get(format!("{}/metrics", srv.base_url()))
                .header(NANO_INTERNAL_TOKEN_HEADER, "admin-only-secret")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            http.get(format!("{}/metrics", srv.base_url()))
                .header(NANO_INTERNAL_TOKEN_HEADER, "query-only-secret")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        srv.shutdown().await;
    }

    #[test]
    fn test_gke_fix_compactor_wire_byte_cap_splits_large_l1_groups() {
        let day_ms = 1_796_000_000_000i64;
        let segs: Vec<CatalogSegmentRecord> = (0..6)
            .map(|i| CatalogSegmentRecord {
                segment_id: format!("seg_n0_{i}"),
                node_id: "n0".into(),
                object_key: format!("segments/seg_{i}.seg"),
                object_uri: format!("gs://b/segments/seg_{i}.seg"),
                format: SegmentFormat::Seg,
                sha256: "a".repeat(64),
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: day_ms + i as i64 * 1_000,
                max_event_time_ms: day_ms + i as i64 * 1_000 + 500,
                row_count: 50_000,
                bytes: 6 * 1024 * 1024, // 6 MiB each -> 6 * 6 MiB = 36 MiB total
                raw_wire_bytes: 0,
                source_type_ids: vec![1],
                source_type_names: BTreeMap::from([(1u16, "windows_sysmon".into())]),
                tenant_ids: vec!["default".into()],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: day_ms,
                tombstoned_at_ms: None,
            })
            .collect();

        // With 16 MiB wire cap (and 500k row cap), 6 × 6 MiB MUST split into chunks of <= 2 segs
        // (12 MiB each) instead of merging all 36 MiB into one multi-GiB heap spike!
        let (l1_chunks, _) =
            DistributedCompactorGc::select_compaction_candidates_bounded(segs, 500_000, 4, 16 * 1024 * 1024);
        assert_eq!(l1_chunks.len(), 3, "6 × 6 MiB segments under 16 MiB cap should split into 3 pairs");
        for (_, ch) in &l1_chunks {
            let chunk_bytes: u64 = ch.iter().map(|s| s.bytes).sum();
            assert!(
                chunk_bytes <= 16 * 1024 * 1024,
                "each chunk must respect 16 MiB wire cap, got {chunk_bytes}"
            );
        }
    }

    #[tokio::test]
    async fn test_gke_fix_partial_flush_oom_wal_recovery_has_zero_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(
            crate::storage::object_store::LocalFsObjectStore::new(dir.path().join("obj")).unwrap(),
        );
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let now = now_unix_ms();

        // 1. Ingest ONE WAL batch spanning TWO classes (1007 + 4003), so one WAL file holds both!
        let mut cfg = MultiVmFlusherConfig::new("ingest-0", dir.path().join("wal_node"));
        cfg.flush_rows = 2; // trigger flush on class 1007 (2 rows), while class 4003 (1 row) stays buffered
        cfg.flush_secs = 3600;
        let f1 = MultiVmIngestFlusher::open(cfg.clone(), Arc::clone(&store), Arc::clone(&catalog))
            .unwrap();
        let batch = vec![
            make_test_record(now - 3_000, 1007, "host-a", 1),
            make_test_record(now - 2_000, 1007, "host-a", 2),
            make_test_record(now - 1_000, 4003, "host-a", 3),
        ];
        f1.ingest_batch(batch).unwrap();

        // Flush ONLY class 1007 (force_all = false): commits class 1007 to GCS+Catalog and records
        // its `(wal_ref, bucket_key)` in `committed_frames.jsonl`, while the WAL file MUST remain
        // on disk because class 4003 is still buffered in memory!
        let live_rep = f1.flush_ready(false).await.unwrap();
        assert_eq!(live_rep.segments_flushed, 1);
        assert_eq!(live_rep.rows_flushed, 2);

        // 2. Simulate abrupt OOM-kill (`drop(f1)` without shutdown drain) and restart a fresh flusher!
        drop(f1);
        let f2 = MultiVmIngestFlusher::open(cfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();
        let rec_rep = f2.recover_from_wal().await.unwrap();
        // Recovery MUST skip the 2 already-committed class 1007 rows and replay ONLY the 1 missing
        // class 4003 row -> ZERO duplicates, ZERO data loss!
        assert_eq!(rec_rep.rows_flushed, 1, "already-committed class 1007 rows must NOT duplicate");
        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        let total_rows: u64 = active.iter().map(|s| s.row_count).sum();
        assert_eq!(total_rows, 3, "exact 3 unique rows total across live flush + WAL recovery");
    }

    #[tokio::test]
    async fn test_gke_fix_ingest_memory_cap_sheds_overloaded_and_okta_zeek_parse() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(
            crate::storage::object_store::LocalFsObjectStore::new(dir.path().join("obj")).unwrap(),
        );
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let cfg = MultiVmFlusherConfig::new("ingest-mem", dir.path().join("wal_mem"))
            .with_max_buffered_rows(2)
            .with_max_buffered_bytes(0);
        let flusher = Arc::new(
            MultiVmIngestFlusher::open(cfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap(),
        );
        let (sink, handle) =
            MultiVmIngestHandle::start_fallible(Arc::clone(&flusher), Duration::from_secs(3600));
        let now = now_unix_ms();

        // First batch fills the 2-row buffer cap -> Ok(())
        sink(vec![
            make_test_record(now - 2_000, 1007, "h1", 1),
            make_test_record(now - 1_000, 1007, "h1", 2),
        ])
        .unwrap();
        assert!(flusher.is_memory_backpressured());

        // Second public batch MUST immediately shed with "OVERLOADED:" (mapped to HTTP 429) before OOM!
        let err = sink(vec![make_test_record(now, 1007, "h1", 3)]).unwrap_err();
        assert!(
            err.starts_with("OVERLOADED:"),
            "expected OVERLOADED 429 prefix, got: {err}"
        );

        // NANO-SERVER-W: Small internal control-plane audit batch (`class_uid=6003`, `source_type="audit"`)
        // MUST be admitted inside the reserved `+25%` headroom (+1 row for cap=2 -> hard cap=3),
        // then shed fail-closed once the hard cap is reached!
        let mut audit_rec = make_test_record(now + 10, 6003, "api-0", 4);
        audit_rec.source_type = "audit".into();
        sink(vec![audit_rec]).expect("control-plane audit batch must pass within reserved headroom");
        assert!(flusher.is_hard_memory_cap_exceeded());
        let mut audit_rec2 = make_test_record(now + 20, 6003, "api-0", 5);
        audit_rec2.source_type = "audit".into();
        let hard_err = sink(vec![audit_rec2]).unwrap_err();
        assert!(
            hard_err.starts_with("OVERLOADED:"),
            "control-plane writes must still bound hard OOM cap, got: {hard_err}"
        );
        handle.shutdown().await.unwrap();

        // Verify built-in Okta (`okta_system_log`) and Zeek DNS (`zeek_dns` without `_path`) parse!
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let parsers_dir = if manifest_dir.join("deploy/parsers-ocsf").is_dir() {
            manifest_dir.join("deploy/parsers-ocsf")
        } else {
            manifest_dir.join("../deploy/parsers-ocsf")
        };
        if parsers_dir.is_dir() || manifest_dir.join("../nanosiem-core/Cargo.toml").is_file() {
            let reg = crate::ingest::ParserRegistry::new();
            reg.reload_from_dir(&parsers_dir).unwrap();
            let okta_raw = r#"{"uuid":"o-1","eventType":"user.session.start","severity":"INFO","actor":{"alternateId":"alice@corp.local","displayName":"Alice"},"client":{"ipAddress":"198.51.100.1"},"outcome":{"result":"SUCCESS"}}"#;
            let okta_rec = reg.parse_raw(Some("okta_system_log"), okta_raw, now, 0);
            assert_eq!(okta_rec.class_uid, 3002, "okta_system_log must parse to Authentication (3002)");

            let zeek_dns_raw = r#"{"ts":1796135000.123,"uid":"Cz1","id.orig_h":"10.0.0.5","id.orig_p":51234,"id.resp_h":"8.8.8.8","id.resp_p":53,"proto":"udp","query":"evil.example.net","qtype_name":"A","rcode_name":"NOERROR","answers":["93.184.216.34"]}"#;
            let zeek_rec = reg.parse_raw(Some("zeek_dns"), zeek_dns_raw, now, 0);
            assert_eq!(zeek_rec.class_uid, 4003, "zeek_dns without _path must parse to DNS Activity (4003)");
        }
    }

    #[tokio::test]
    async fn d30_1_sharded_committed_frames_rotate_and_unlink_while_wal_active_and_recover_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(
            crate::storage::object_store::LocalFsObjectStore::new(dir.path().join("obj")).unwrap(),
        );
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let now = now_unix_ms();

        // Tiny WAL rotation cap (1 KiB) so continuous ingest rotates across several WAL files
        // while keeping active `wal_bytes > 0`!
        let mut cfg = MultiVmFlusherConfig::new("ingest-d30-1", dir.path().join("wal_node"))
            .with_wal_max_file_bytes(1024);
        cfg.flush_rows = 4;
        cfg.flush_secs = 3600;
        let wal_dir = cfg.local_dir.join(WAL_DIR_NAME);

        let f1 = MultiVmIngestFlusher::open(cfg.clone(), Arc::clone(&store), Arc::clone(&catalog))
            .unwrap();

        // Plant a stale orphaned shard whose WAL file does not exist; it must get swept.
        fs::write(wal_dir.join("committed_frames_00009999.jsonl"), "{}\n").unwrap();

        let mut total_ingested = 0u64;
        let mut first_seq: Option<u64> = None;
        for round in 0..8u64 {
            let mut batch = Vec::new();
            for i in 0..4u64 {
                let mut rec = make_test_record(
                    now - 10_000 + (round * 10 + i) as i64,
                    1007,
                    &format!("host-{round:02}-{i:02}"),
                    round * 10 + i + 1,
                );
                // Add enough payload entropy to guarantee each round rotates the 1 KiB WAL file.
                rec.payload["message"] = serde_json::Value::String(format!(
                    "round-{round}-idx-{i}-{}",
                    "x".repeat(600)
                ));
                batch.push(rec);
            }
            let out = f1.ingest_batch(batch).unwrap();
            total_ingested += 4;
            if first_seq.is_none() {
                first_seq = out.wal_seq;
            }
            // Flush class 1007 immediately after every round (except keep a partial class 4003
            // batch buffered in the latest WAL so `wal_bytes > 0` continuously!).
            let rep = f1.flush_ready(false).await.unwrap();
            assert_eq!(rep.rows_flushed, 4);
        }

        // Ingest one more un-flushed multi-class batch into the current active WAL so active
        // `wal_bytes > 0`, and flush ONLY class 1007 while leaving class 4003 un-flushed!
        let mut partial_batch = Vec::new();
        for i in 0..4u64 {
            partial_batch.push(make_test_record(now + i as i64, 1007, "host-tail", 1000 + i));
        }
        partial_batch.push(make_test_record(now + 100, 4003, "host-tail", 2000));
        f1.ingest_batch(partial_batch).unwrap();
        total_ingested += 5;
        let tail_rep = f1.flush_ready(false).await.unwrap();
        assert_eq!(tail_rep.rows_flushed, 4);

        // Active WAL bytes MUST still be > 0, monolithic `committed_frames.jsonl` MUST NOT exist,
        // old rotated shards (like `first_seq`) and orphan shard 9999 MUST already be deleted!
        assert!(f1.wal_bytes() > 0, "active WAL must remain non-empty");
        assert!(
            !wal_dir.join(WAL_COMMITTED_FRAMES_FILE).exists(),
            "legacy monolithic committed_frames.jsonl must not be created"
        );
        assert!(
            !wal_dir.join("committed_frames_00009999.jsonl").exists(),
            "orphaned committed_frames shard must be swept"
        );
        let first_seq = first_seq.unwrap();
        assert!(
            !wal_dir.join(committed_frames_shard_name(first_seq)).exists(),
            "rotated sealed WAL seq {first_seq} shard must be deleted while active wal_bytes > 0"
        );

        // Simulate abrupt crash (`drop(f1)`) and verify reboot recovery skips already-committed
        // tail class-1007 rows and replays ONLY the 1 un-flushed class-4003 row!
        drop(f1);
        let f2 = MultiVmIngestFlusher::open(cfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();
        let rec_rep = f2.recover_from_wal().await.unwrap();
        assert_eq!(rec_rep.rows_flushed, 1, "only the 1 uncommitted class 4003 row must replay");
        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        let total_rows: u64 = active.iter().map(|s| s.row_count).sum();
        assert_eq!(total_rows, total_ingested, "exact row conservation with zero duplicates");

        // All committed_frames shards must be cleaned up after recovery drains the WAL.
        let leftover_shards: Vec<_> = fs::read_dir(&wal_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("committed_frames"))
            })
            .collect();
        assert!(
            leftover_shards.is_empty(),
            "no committed_frames shards should remain after WAL recovery: {leftover_shards:?}"
        );
    }

    #[tokio::test]
    async fn d30_5_incremental_catalog_cache_skips_replaying_already_removed_tombstones() {
        let now = now_unix_ms();
        let tombstoned = CatalogSegmentRecord {
            segment_id: "seg-already-gone".into(),
            node_id: "n1".into(),
            object_key: "node=n1/day=2026-01-01/seg_gone.seg".into(),
            object_uri: "s3://b/node=n1/day=2026-01-01/seg_gone.seg".into(),
            format: SegmentFormat::Seg,
            sha256: "a".repeat(64),
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: now - 10_000,
            max_event_time_ms: now - 5_000,
            row_count: 10,
            bytes: 1024,
            raw_wire_bytes: 2048,
            source_type_ids: vec![1],
            source_type_names: BTreeMap::new(),
            tenant_ids: vec!["default".into()],
            tier: CatalogTier::Hot,
            compaction_level: 1,
            created_at_ms: now - 10_000,
            tombstoned_at_ms: Some(now - 1_000),
        };
        let cat = Arc::new(InMemorySegmentCatalog::new());
        cat.register_segment(CatalogSegmentRecord {
            tombstoned_at_ms: None,
            ..tombstoned.clone()
        })
        .await
        .unwrap();

        let cache = IncrementalCatalogCache::new(Duration::ZERO);
        let _ = cache
            .get_active_segments(&(cat.clone() as Arc<dyn SegmentCatalog>), &CatalogFilter::default(), false)
            .await
            .unwrap();
        assert!(cache.take_removed().await.is_empty());

        // Tombstone the active segment -> first delta poll reports it removed ONCE.
        cat.tombstone_segments(&["seg-already-gone".to_string()], now)
            .await
            .unwrap();
        let _ = cache
            .get_active_segments(&(cat.clone() as Arc<dyn SegmentCatalog>), &CatalogFilter::default(), false)
            .await
            .unwrap();
        assert_eq!(cache.take_removed().await.len(), 1);

        // Subsequent lookback polls that re-emit the already-tombstoned row MUST NOT re-enqueue
        // it into `st.removed`!
        let _ = cache
            .get_active_segments(&(cat.clone() as Arc<dyn SegmentCatalog>), &CatalogFilter::default(), false)
            .await
            .unwrap();
        assert!(
            cache.take_removed().await.is_empty(),
            "already-removed tombstone must not replay into st.removed on subsequent polls"
        );
    }

    #[test]
    fn d30_13_stateless_search_node_splits_nvme_cache_budget_50_50() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let cache = Arc::new(NvmeLruCache::open(dir.path(), 16 * 1024 * 1024).unwrap());
        let node1 = StatelessSearchNode::new(
            "search-split-1",
            Arc::clone(&catalog),
            Arc::clone(&store),
            Arc::clone(&cache),
        );
        assert_eq!(node1.cache().max_bytes(), 8 * 1024 * 1024);
        assert_eq!(node1.range_cache().max_bytes(), 8 * 1024 * 1024);
        // Opus HIGH #4: constructing a second StatelessSearchNode sharing the same Arc<NvmeLruCache>
        // must NOT halve the budget again!
        let node2 = StatelessSearchNode::new("search-split-2", catalog, store, cache);
        assert_eq!(node2.cache().max_bytes(), 8 * 1024 * 1024);
        assert_eq!(node2.range_cache().max_bytes(), 8 * 1024 * 1024);
    }

    #[tokio::test]
    async fn ws3_p0_1_compactor_http_retention_endpoints_enforce_admin_auth_and_execute() {
        use crate::storage::{SegmentWriter, WriterConfig};

        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let scratch = tempfile::tempdir().unwrap();

        let now = now_unix_ms();
        let old_ts = now - 10 * 86_400_000i64;
        let rec = make_test_record(old_ts, 3002, "ingest-1", 1);
        let (bytes, _) = SegmentWriter::write_to_vec(
            vec![rec],
            WriterConfig {
                segment_id: "seg-http-ret-1".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let key = "segments/node=ingest-1/day=2025-12-13/seg_http_ret_1.seg";
        store.put(key, &bytes).unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg-http-ret-1".into(),
                node_id: "ingest-1".into(),
                object_key: key.into(),
                object_uri: format!("rustfs://nanostore/{key}"),
                format: SegmentFormat::Seg,
                sha256: hex_encode(&sha256(&bytes)),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: old_ts,
                max_event_time_ms: old_ts,
                row_count: 1,
                bytes: bytes.len() as u64,
                raw_wire_bytes: 128,
                source_type_ids: vec![1],
                source_type_names: BTreeMap::new(),
                tenant_ids: vec!["default".into()],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: old_ts,
                tombstoned_at_ms: None,
            })
            .await
            .unwrap();

        let mut cfg = CompactorGcConfig::new("compactor-http", scratch.path());
        cfg.retention_days = 90;
        cfg.cold_tier_retention_days = Some(365);
        cfg.gc_grace_secs = 600;
        let compactor = Arc::new(DistributedCompactorGc::new(cfg, catalog.clone(), store.clone()));

        let token = "ws3-compactor-admin-token";
        let srv = serve_compactor_metrics_with_tls(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&compactor),
            ScopedInternalTokens::from_control_token(Some(token.to_string())),
            None,
            false,
        )
        .await
        .unwrap();
        let http = reqwest::Client::new();

        // 1. Unauthenticated PUT /internal/storage/retention -> 401
        let unauth = http
            .put(format!("{}/internal/storage/retention", srv.base_url()))
            .json(&json!({ "retention_days": 7 }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Authenticated PUT updates effective retention immediately and persists acknowledgment.
        let put_resp = http
            .put(format!("{}/internal/storage/retention", srv.base_url()))
            .header(NANO_INTERNAL_TOKEN_HEADER, token)
            .json(&json!({ "retention_days": 7, "cold_tier_retention_days": 7 }))
            .send()
            .await
            .unwrap();
        assert_eq!(put_resp.status(), StatusCode::OK);
        let put_body: Value = put_resp.json().await.unwrap();
        assert_eq!(put_body["retention_days"], json!(7));
        assert_eq!(put_body["cold_tier_retention_days"], json!(7));

        let health: Value = http
            .get(format!("{}/health", srv.base_url()))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health["retention_days"], json!(7));
        assert_eq!(health["cold_tier_retention_days"], json!(7));

        // 3. Authenticated POST /internal/storage/retention/run tombstones the 10-day-old segment!
        let run_resp = http
            .post(format!("{}/internal/storage/retention/run", srv.base_url()))
            .header(NANO_INTERNAL_TOKEN_HEADER, token)
            .json(&json!({ "retention_days": 5 }))
            .send()
            .await
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        let run_body: Value = run_resp.json().await.unwrap();
        assert_eq!(run_body["segments_tombstoned"], json!(1));
        assert_eq!(run_body["rows_tombstoned"], json!(1));
        assert_eq!(catalog.active_segment_count(), 0);

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn ws3_p1_5_multivm_ingest_reparse_catalog_segments_replaces_unmapped_segment() {
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let local_dir = tempfile::tempdir().unwrap();

        let mut cfg = MultiVmFlusherConfig::new("ingest-reparse-1", local_dir.path());
        cfg.uri_base = "rustfs://nanostore".into();
        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();

        let now = now_unix_ms();
        let unmapped = OcsfRecord {
            id: mint_uuidv8(now - 5_000, 0, 1, 1),
            event_time_ms: now - 5_000,
            ingest_time_ms: now - 4_000,
            class_uid: 0,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 77,
            source_type: "custom_unmapped".into(),
            payload: json!({
                "class_uid": 0,
                "source_type": "custom_unmapped",
                "raw_data": r#"{"reparse_host":"srv-reparse-01","proc":"sshd"}"#
            }),
            wire_bytes: 120,
            matched_rule_ids: Vec::new(),
        };
        let flush_rep = flusher.ingest_and_flush(vec![unmapped]).await.unwrap();
        assert_eq!(flush_rep.segments_flushed, 1);

        let before = catalog.list_active_segments(&CatalogFilter::default()).await.unwrap();
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].class_uid, 0);

        let registry = crate::ingest::ParserRegistry::new();
        let vrl = r#"
            raw_str = string!(.message)
            parsed = parse_json!(raw_str)
            .class_uid = 1007
            .device.hostname = string!(parsed.reparse_host)
            .process.name = string!(parsed.proc)
            .raw_data = raw_str
        "#;
        registry
            .hot_swap_parser("custom_unmapped", vrl, "1.10.0")
            .unwrap();

        let rep = flusher
            .reparse_catalog_segments(
                &registry,
                &ReparseOptions {
                    source_type: Some("custom_unmapped".into()),
                    class_uid: Some(0),
                    since_ms: Some(now - 60_000),
                    until_ms: Some(now + 60_000),
                    dry_run: false,
                    ..Default::default()
                },
                true,
            )
            .await
            .unwrap();
        assert_eq!(rep.segments_replaced, 1);
        assert_eq!(rep.rows_reparsed, 1);
        assert_eq!(rep.rows_scanned, 1);

        let after = catalog.list_active_segments(&CatalogFilter::default()).await.unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].class_uid, 1007, "catalog must now contain the reparsed class_uid=1007 segment");
        assert_ne!(after[0].segment_id, before[0].segment_id);
    }

    #[tokio::test]
    async fn cf2_wal_recovery_flushes_at_byte_cap_before_row_cap() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let local_dir = tempfile::tempdir().unwrap();

        let mut cfg = MultiVmFlusherConfig::new("ingest-wal-cap", local_dir.path());
        cfg.uri_base = "rustfs://nanostore".into();
        let flusher =
            MultiVmIngestFlusher::open(cfg.clone(), Arc::clone(&store), Arc::clone(&catalog))
                .unwrap();

        let base_ts = 1_766_700_000_000i64;
        let big_blob = "W".repeat(8 * 1024);
        for i in 0..20u64 {
            let mut rec = make_test_record(base_ts + i as i64 * 100, 1007, "wal-host", i + 1);
            rec.payload["raw_data"] = json!(big_blob);
            rec.wire_bytes = big_blob.len() + 256;
            flusher.ingest_batch(vec![rec]).unwrap();
        }
        // Crash without flushing so all 20 wide rows sit in WAL.
        drop(flusher);

        let reopened =
            MultiVmIngestFlusher::open(cfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();
        // Tight 36 KiB byte cap (far below 65,536 row cap) MUST flush in multiple small batches!
        let report = reopened.recover_from_wal_with_byte_cap(36 * 1024).await.unwrap();
        assert_eq!(report.rows_flushed, 20);
        assert!(
            report.segments_flushed >= 3,
            "expected >=3 flushed segments under 36 KiB byte cap, got {}",
            report.segments_flushed
        );
        assert!(
            report.peak_buffered_bytes <= 52 * 1024,
            "peak_buffered_bytes={} exceeded bounded batch window",
            report.peak_buffered_bytes
        );

        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        let total_rows: u64 = active.iter().map(|s| s.row_count).sum();
        assert_eq!(total_rows, 20);
    }

    #[tokio::test]
    async fn cf2_infer_retry_spill_record_parquet_metadata_only() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let local_dir = tempfile::tempdir().unwrap();
        let mut cfg = MultiVmFlusherConfig::new("ingest-retry-pq", local_dir.path());
        cfg.uri_base = "rustfs://nanostore".into();
        cfg.format = SegmentFormat::Parquet;
        let flusher =
            MultiVmIngestFlusher::open(cfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();

        let base_ts = 1_766_800_000_000i64;
        let recs: Vec<OcsfRecord> = (0..5u64)
            .map(|i| make_test_record(base_ts + i as i64 * 1_000, 3002, "pq-host", i + 1))
            .collect();
        flusher.ingest_and_flush(recs).await.unwrap();
        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active.len(), 1);
        let pq_bytes = store.get_all(&active[0].object_key).unwrap();

        let (rec_meta, _day_ts) = flusher.infer_retry_spill_record(&pq_bytes).unwrap();
        assert_eq!(rec_meta.format, SegmentFormat::Parquet);
        assert_eq!(rec_meta.row_count, 5);
        assert_eq!(rec_meta.class_uid, 3002);
        assert_eq!(rec_meta.min_event_time_ms, base_ts);
        assert_eq!(rec_meta.max_event_time_ms, base_ts + 4_000);
    }

    #[tokio::test]
    async fn cf2_streaming_reparse_multistripe_and_gdpr_purge() {
        use crate::storage::live_store::{gdpr_subject_hash, GdprErasureMode};
        use crate::storage::{hex_encode, sha256, write_segment_atomic_with_sidecar};

        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let local_dir = tempfile::tempdir().unwrap();
        let mut cfg = MultiVmFlusherConfig::new("ingest-stream-multi", local_dir.path());
        cfg.uri_base = "rustfs://nanostore".into();
        let flusher =
            MultiVmIngestFlusher::open(cfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();

        // Build a real 5-stripe `.seg` (4 rows/stripe, 20 rows total) directly and register it.
        let now = now_unix_ms();
        let mut recs = Vec::new();
        for i in 0..20u64 {
            let user = if i % 5 == 0 {
                "purge-target@example.com"
            } else {
                "keep-user@example.com"
            };
            recs.push(OcsfRecord {
                id: mint_uuidv8(now - 30_000 + i as i64 * 1_000, 0, 1, i + 1),
                event_time_ms: now - 30_000 + i as i64 * 1_000,
                ingest_time_ms: now - 30_000 + i as i64 * 1_000,
                class_uid: 0,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 77,
                source_type: "multi_stripe_src".into(),
                payload: json!({
                    "class_uid": 0,
                    "source_type": "multi_stripe_src",
                    "actor": { "user": { "name": user } },
                    "raw_data": format!("{{\"host\":\"h-{i:02}\",\"user\":\"{user}\"}}")
                }),
                wire_bytes: 160,
                matched_rule_ids: Vec::new(),
            });
        }
        let seg_path = local_dir.path().join("multistripe.seg");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &seg_path,
            recs,
            WriterConfig {
                segment_id: "seg-multi-stripe".into(),
                stripe_rows: 4,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            SegmentReader::open_local(&seg_path).unwrap().stripe_count(),
            5,
            "fixture must have 5 stripes"
        );
        let blob = std::fs::read(&seg_path).unwrap();
        let obj_key = "segments/node=ingest-stream-multi/day=2026-12-06/seg_multi_stripe.seg";
        store.put(obj_key, &blob).unwrap();
        let seg_rec = CatalogSegmentRecord {
            segment_id: "seg-multi-stripe".into(),
            node_id: "ingest-stream-multi".into(),
            object_key: obj_key.into(),
            object_uri: format!("rustfs://nanostore/{obj_key}"),
            format: SegmentFormat::Seg,
            sha256: hex_encode(&sha256(&blob)),
            class_uid: 0,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: meta.min_event_time_ms,
            max_event_time_ms: meta.max_event_time_ms,
            row_count: meta.row_count,
            bytes: blob.len() as u64,
            raw_wire_bytes: meta.raw_wire_bytes,
            source_type_ids: vec![77],
            source_type_names: [(77, "multi_stripe_src".to_string())].into_iter().collect(),
            tenant_ids: vec!["default".into()],
            tier: CatalogTier::Hot,
            compaction_level: 1,
            created_at_ms: now,
            tombstoned_at_ms: None,
        };
        catalog.register_segment(seg_rec).await.unwrap();

        // 1. Streaming stripe-by-stripe reparse rewrites all 20 rows across 5 stripes into class 1007.
        let registry = crate::ingest::ParserRegistry::new();
        let vrl = r#"
            raw_str = string!(.message)
            parsed = parse_json!(raw_str)
            .class_uid = 1007
            .device.hostname = string!(parsed.host)
            .actor.user.name = string!(parsed.user)
            .raw_data = raw_str
        "#;
        registry
            .hot_swap_parser("multi_stripe_src", vrl, "1.10.0")
            .unwrap();
        let rep = flusher
            .reparse_catalog_segments(
                &registry,
                &ReparseOptions {
                    source_type: Some("multi_stripe_src".into()),
                    class_uid: Some(0),
                    since_ms: Some(now - 120_000),
                    until_ms: Some(now + 120_000),
                    dry_run: false,
                    ..Default::default()
                },
                true,
            )
            .await
            .unwrap();
        assert_eq!(rep.segments_replaced, 1);
        assert_eq!(rep.rows_reparsed, 20);

        // 2. Streaming stripe-by-stripe GDPR purge drops the 4 matching rows (i = 0,5,10,15) and leaves 16!
        let rule = GdprErasureRule {
            rule_id: "gdpr-cf2".into(),
            tenant_id: "default".into(),
            subject_values: Vec::new(),
            subject_hashes: vec![gdpr_subject_hash("purge-target@example.com")],
            subject_lengths: vec!["purge-target@example.com".len()],
            created_at_ms: 0,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };
        let gdpr_res = flusher.gdpr_erase(rule).await.unwrap();
        assert_eq!(gdpr_res["complete"], true, "{gdpr_res}");
        assert_eq!(gdpr_res["rows_dropped"], 4, "{gdpr_res}");

        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].row_count, 16);
        let remaining = decode_catalog_payload(
            store.get_all(&active[0].object_key).unwrap(),
            active[0].format,
            local_dir.path(),
        )
        .unwrap();
        assert_eq!(remaining.len(), 16);
        assert!(!serde_json::to_string(&remaining)
            .unwrap()
            .contains("purge-target@example.com"));
    }

    #[tokio::test]
    async fn cf2_stateless_search_node_reader_cache_reuse_and_eviction() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let ingest_dir = tempfile::tempdir().unwrap();
        let search_dir = tempfile::tempdir().unwrap();

        let mut fcfg = MultiVmFlusherConfig::new("ingest-cache-node", ingest_dir.path());
        fcfg.uri_base = "rustfs://nanostore".into();
        let flusher =
            MultiVmIngestFlusher::open(fcfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();

        let base_ts = 1_766_900_000_000i64;
        for seg_idx in 0..4u64 {
            let rec = make_test_record(
                base_ts + seg_idx as i64 * 10_000,
                1007,
                &format!("cache-host-{seg_idx}"),
                seg_idx + 1,
            );
            flusher.ingest_and_flush(vec![rec]).await.unwrap();
        }
        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active.len(), 4);

        // Open StatelessSearchNode with a strict 2-reader cache limit!
        let lru_cache =
            Arc::new(crate::storage::catalog::NvmeLruCache::open(search_dir.path(), 64 * 1024 * 1024).unwrap());
        let node = StatelessSearchNode::new(
            "search-cache-node",
            Arc::clone(&catalog),
            Arc::clone(&store),
            lru_cache,
        )
        .with_reader_cache_limits(2, 64 * 1024 * 1024);

        // Query across all 4 segments -> cache holds at most 2 entries and evicts >= 2!
        let r1 = node
            .query_npl("*", &CatalogFilter::default(), &RbacScope::unrestricted())
            .await
            .unwrap();
        assert_eq!(r1.rows.len(), 4);
        assert!(
            node.reader_cache_len() <= 2,
            "reader_cache_len={} exceeded cap 2",
            node.reader_cache_len()
        );
        assert!(
            node.reader_cache_evictions() >= 2,
            "expected >=2 evictions, got {}",
            node.reader_cache_evictions()
        );

        // Query a single cached segment again -> MUST hit the reader cache!
        let target_seg = &active[3];
        let single_filter = CatalogFilter {
            min_time_ms: Some(target_seg.min_event_time_ms),
            max_time_ms: Some(target_seg.max_event_time_ms),
            ..Default::default()
        };
        let _ = node
            .query_npl("*", &single_filter, &RbacScope::unrestricted())
            .await
            .unwrap();
        let hits_before = node.reader_cache_hits();
        let _ = node
            .query_npl("*", &single_filter, &RbacScope::unrestricted())
            .await
            .unwrap();
        assert!(
            node.reader_cache_hits() > hits_before,
            "repeated query on cached segment must increment reader_cache_hits"
        );

        // Tombstoning all segments + refresh automatically evicts them via drop_cached_copies_of_removed_segments!
        let all_ids: Vec<String> = active.iter().map(|s| s.segment_id.clone()).collect();
        catalog
            .tombstone_segments(&all_ids, base_ts + 999_000)
            .await
            .unwrap();
        node.invalidate_catalog_cache().await;
        let _ = node
            .query_npl("*", &CatalogFilter::default(), &RbacScope::unrestricted())
            .await
            .unwrap();
        assert_eq!(
            node.reader_cache_len(),
            0,
            "tombstoned segments must be automatically evicted from StatelessReaderLruCache"
        );
    }

    #[tokio::test]
    async fn fable_p1_5_multivm_reparse_multi_output_atomic_cas_cleanup_and_catalog_clock() {
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let wal_dir = tempfile::tempdir().unwrap();

        let base_ts = 1_766_500_000_000i64;
        // Distinct synthetic catalog server clock far from local VM wall clock!
        let catalog_clock_ms = 1_766_500_999_000i64;
        catalog.set_server_clock_ms(Some(catalog_clock_ms));

        let flusher = MultiVmIngestFlusher::open(
            MultiVmFlusherConfig::new("reparse-node", wal_dir.path()),
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
        )
        .unwrap();

        // Ingest 4 class_uid=0 records: 2 with kind="proc" and 2 with kind="net".
        let mk_raw = |i: usize, kind: &str| {
            let raw = serde_json::json!({ "kind": kind, "host": format!("h{i}") }).to_string();
            OcsfRecord {
                id: mint_uuidv8(base_ts + (i as i64) * 1_000, 0, 88, (i + 1) as u64),
                event_time_ms: base_ts + (i as i64) * 1_000,
                ingest_time_ms: base_ts + (i as i64) * 1_000,
                class_uid: 0,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 88,
                source_type: "multi_out_src".to_string(),
                wire_bytes: raw.len() + 32,
                payload: serde_json::json!({
                    "class_uid": 0,
                    "message": raw,
                    "raw_data": raw,
                }),
                matched_rule_ids: Vec::new(),
            }
        };
        flusher
            .ingest_and_flush(vec![
                mk_raw(0, "proc"),
                mk_raw(1, "net"),
                mk_raw(2, "proc"),
                mk_raw(3, "net"),
            ])
            .await
            .unwrap();
        let before = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(before.len(), 1);
        let orig_seg_id = before[0].segment_id.clone();

        // Parser splits the single class_uid=0 segment into TWO output classes: 1007 AND 4001!
        let registry = crate::ingest::ParserRegistry::new();
        let vrl = r#"
            raw_str = string!(.message)
            parsed = parse_json!(raw_str)
            if string!(parsed.kind) == "proc" {
                .class_uid = 1007
            } else {
                .class_uid = 4001
            }
            .device.hostname = string!(parsed.host)
            .raw_data = raw_str
        "#;
        registry
            .hot_swap_parser("multi_out_src", vrl, "1.10.0")
            .unwrap();

        // 1. Atomic multi-output reparse: both 1007 & 4001 register atomically AND tombstone uses
        //    authoritative `catalog_now_ms()` (not local VM wall clock!).
        let rep = flusher
            .reparse_catalog_segments(
                &registry,
                &ReparseOptions {
                    source_type: Some("multi_out_src".into()),
                    class_uid: Some(0),
                    since_ms: Some(base_ts - 60_000),
                    until_ms: Some(base_ts + 60_000),
                    dry_run: false,
                    ..Default::default()
                },
                true,
            )
            .await
            .unwrap();
        assert_eq!(rep.segments_replaced, 1);
        assert_eq!(rep.segments_written, 2);
        assert_eq!(rep.rows_reparsed, 4);

        let orig_after = catalog.get_segment(&orig_seg_id).expect("original tombstoned row");
        assert_eq!(
            orig_after.tombstoned_at_ms,
            Some(catalog_clock_ms),
            "reparse tombstone clock MUST use authoritative catalog_now_ms()"
        );
        let active_after = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        let active_classes: BTreeSet<u32> = active_after.iter().map(|s| s.class_uid).collect();
        assert_eq!(active_classes, BTreeSet::from([1007u32, 4001u32]));

        // 2. CAS loss on multi-output reparse: ALL newly uploaded objects MUST be deleted from
        //    ObjectStore (zero leaks!) and zero partial replacement rows may be registered!
        struct AlwaysCasFailCatalog {
            inner: Arc<InMemorySegmentCatalog>,
        }
        #[async_trait::async_trait]
        impl SegmentCatalog for AlwaysCasFailCatalog {
            async fn ensure_schema(&self) -> Result<()> {
                self.inner.ensure_schema().await
            }
            async fn register_segment(&self, record: CatalogSegmentRecord) -> Result<()> {
                self.inner.register_segment(record).await
            }
            async fn list_active_segments(
                &self,
                filter: &CatalogFilter,
            ) -> Result<Vec<CatalogSegmentRecord>> {
                self.inner.list_active_segments(filter).await
            }
            async fn list_changes_since(
                &self,
                since_seq: u64,
            ) -> Result<crate::storage::catalog::CatalogChanges> {
                self.inner.list_changes_since(since_seq).await
            }
            async fn commit_compaction(
                &self,
                _old_ids: &[String],
                _new_seg: CatalogSegmentRecord,
                _tombstoned_at_ms: i64,
            ) -> Result<usize> {
                anyhow::bail!("simulated concurrent compaction CAS conflict")
            }
            async fn commit_compaction_multi(
                &self,
                _old_ids: &[String],
                _new_segs: Vec<CatalogSegmentRecord>,
                _tombstoned_at_ms: i64,
            ) -> Result<usize> {
                anyhow::bail!("simulated concurrent multi-output compaction CAS conflict")
            }
            async fn mark_expired_tombstones_at(&self, cutoff_ms: i64, tombstoned_at_ms: i64) -> Result<usize> {
                self.inner.mark_expired_tombstones_at(cutoff_ms, tombstoned_at_ms).await
            }
            async fn list_reclaimable_tombstones(&self, gc_grace_cutoff_ms: i64) -> Result<Vec<CatalogSegmentRecord>> {
                self.inner.list_reclaimable_tombstones(gc_grace_cutoff_ms).await
            }
            async fn delete_tombstones(&self, ids: &[String]) -> Result<usize> {
                self.inner.delete_tombstones(ids).await
            }
            async fn all_known_object_uris(&self) -> Result<HashSet<String>> {
                self.inner.all_known_object_uris().await
            }
            async fn all_known_object_keys(&self) -> Result<HashSet<String>> {
                self.inner.all_known_object_keys().await
            }
            async fn key_exists(&self, key_or_uri: &str) -> Result<bool> {
                self.inner.key_exists(key_or_uri).await
            }
            async fn try_advisory_lock_fenced(&self, holder_id: &str) -> Result<Option<u64>> {
                self.inner.try_advisory_lock_fenced(holder_id).await
            }
            async fn verify_fencing_epoch(&self, holder_id: &str, expected_epoch: u64) -> Result<bool> {
                self.inner.verify_fencing_epoch(holder_id, expected_epoch).await
            }
            async fn commit_compaction_fenced(
                &self,
                holder_id: &str,
                fencing_epoch: u64,
                old_ids: &[String],
                new_seg: CatalogSegmentRecord,
                tombstoned_at_ms: i64,
            ) -> Result<usize> {
                self.inner
                    .commit_compaction_fenced(holder_id, fencing_epoch, old_ids, new_seg, tombstoned_at_ms)
                    .await
            }
            async fn mark_expired_tombstones_fenced(
                &self,
                holder_id: &str,
                fencing_epoch: u64,
                cutoff_ms: i64,
                tombstoned_at_ms: i64,
            ) -> Result<usize> {
                self.inner
                    .mark_expired_tombstones_fenced(holder_id, fencing_epoch, cutoff_ms, tombstoned_at_ms)
                    .await
            }
            async fn delete_tombstones_fenced(
                &self,
                holder_id: &str,
                fencing_epoch: u64,
                ids: &[String],
            ) -> Result<usize> {
                self.inner.delete_tombstones_fenced(holder_id, fencing_epoch, ids).await
            }
            async fn release_advisory_lock(&self, holder_id: &str) -> Result<bool> {
                self.inner.release_advisory_lock(holder_id).await
            }
            fn on_holder_dropped(&self, holder_id: &str) {
                self.inner.on_holder_dropped(holder_id);
            }
            async fn catalog_now_ms(&self) -> Result<i64> {
                self.inner.catalog_now_ms().await
            }
        }

        let store2 = Arc::new(InMemoryObjectStore::new());
        let inner_cat2 = Arc::new(InMemorySegmentCatalog::new());
        inner_cat2.set_server_clock_ms(Some(catalog_clock_ms));
        let wal_dir2 = tempfile::tempdir().unwrap();
        let cas_cat: Arc<dyn SegmentCatalog> = Arc::new(AlwaysCasFailCatalog {
            inner: Arc::clone(&inner_cat2),
        });
        let flusher2 = MultiVmIngestFlusher::open(
            MultiVmFlusherConfig::new("reparse-cas-node", wal_dir2.path()),
            Arc::clone(&store2) as Arc<dyn ObjectStore>,
            cas_cat,
        )
        .unwrap();
        flusher2
            .ingest_and_flush(vec![mk_raw(10, "proc"), mk_raw(11, "net")])
            .await
            .unwrap();
        let keys_before: BTreeSet<String> = store2
            .list_prefix("")
            .unwrap()
            .into_iter()
            .map(|m| m.key)
            .collect();
        assert_eq!(keys_before.len(), 1);

        let rep_cas = flusher2
            .reparse_catalog_segments(
                &registry,
                &ReparseOptions {
                    source_type: Some("multi_out_src".into()),
                    class_uid: Some(0),
                    since_ms: Some(base_ts - 60_000),
                    until_ms: Some(base_ts + 120_000),
                    dry_run: false,
                    ..Default::default()
                },
                true,
            )
            .await
            .unwrap();
        assert_eq!(rep_cas.race_lost_segments, 1);
        assert_eq!(rep_cas.segments_replaced, 0);
        assert_eq!(rep_cas.segments_written, 0);

        let keys_after: BTreeSet<String> = store2
            .list_prefix("")
            .unwrap()
            .into_iter()
            .map(|m| m.key)
            .collect();
        assert_eq!(
            keys_after, keys_before,
            "CAS loss on multi-output reparse MUST delete all uncommitted replacement objects"
        );
        let active2 = inner_cat2
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active2.len(), 1, "original segment must remain active with zero partial outputs");
        assert_eq!(active2[0].class_uid, 0);
    }

    #[test]
    fn rc12_multivm_ingest_buffer_and_flush_concurrency_auto_sizing() {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;

        // `NANO_OCSF_MAX_BUFFER_BYTES`: 25% of container RAM clamped `[512 MiB, 6 GiB]`.
        assert_eq!(resolve_max_buffered_bytes(None, 1 * GIB), (512 * MIB) as usize);
        assert_eq!(resolve_max_buffered_bytes(None, 2 * GIB), (512 * MIB) as usize);
        assert_eq!(resolve_max_buffered_bytes(None, 4 * GIB), (1 * GIB) as usize);
        assert_eq!(resolve_max_buffered_bytes(None, 8 * GIB), (2 * GIB) as usize);
        assert_eq!(resolve_max_buffered_bytes(None, 16 * GIB), (4 * GIB) as usize);
        assert_eq!(resolve_max_buffered_bytes(None, 24 * GIB), (6 * GIB) as usize);
        assert_eq!(resolve_max_buffered_bytes(None, 64 * GIB), (6 * GIB) as usize);
        assert_eq!(
            resolve_max_buffered_bytes(Some("auto"), 4 * GIB),
            (1 * GIB) as usize
        );
        // Explicit overrides preserved verbatim (including `0` = disabled!).
        assert_eq!(resolve_max_buffered_bytes(Some("0"), 16 * GIB), 0);
        assert_eq!(
            resolve_max_buffered_bytes(Some("134217728"), 16 * GIB),
            134_217_728
        );
        assert_eq!(
            resolve_max_buffered_bytes(Some("768MiB"), 16 * GIB),
            (768 * MIB) as usize
        );

        // `NANO_OCSF_MAX_BUFFER_ROWS`: proportionally scaled up to `2_500_000`.
        assert_eq!(resolve_max_buffered_rows(None, (512 * MIB) as usize), 250_000);
        assert_eq!(resolve_max_buffered_rows(None, (1 * GIB) as usize), 500_000);
        assert_eq!(resolve_max_buffered_rows(None, (2 * GIB) as usize), 1_000_000);
        assert_eq!(resolve_max_buffered_rows(None, (4 * GIB) as usize), 2_000_000);
        assert_eq!(resolve_max_buffered_rows(None, (6 * GIB) as usize), 2_500_000);
        assert_eq!(resolve_max_buffered_rows(None, 0), 250_000);
        assert_eq!(resolve_max_buffered_rows(Some("0"), (2 * GIB) as usize), 0);
        assert_eq!(
            resolve_max_buffered_rows(Some("42000"), (2 * GIB) as usize),
            42_000
        );

        // `NANO_OCSF_FLUSH_CONCURRENCY`: `clamp(cpus * 2, 4, 32)` (matching `nano_budget`),
        // explicit clamped `1..=32`.
        assert_eq!(resolve_flush_concurrency(None, 2), 4);
        assert_eq!(resolve_flush_concurrency(None, 4), 8);
        assert_eq!(resolve_flush_concurrency(None, 8), 16);
        assert_eq!(resolve_flush_concurrency(None, 16), 32);
        assert_eq!(resolve_flush_concurrency(None, 32), 32);
        assert_eq!(resolve_flush_concurrency(Some("auto"), 6), 12);
        assert_eq!(resolve_flush_concurrency(Some("1"), 12), 1);
        assert_eq!(resolve_flush_concurrency(Some("12"), 12), 12);
        assert_eq!(resolve_flush_concurrency(Some("64"), 12), 32);

        // `NANO_OCSF_L1_ZSTD_LEVEL` & `NANO_OCSF_FAST_L1_FLUSH` resolvers.
        assert_eq!(resolve_l1_zstd_level(None), 1);
        assert_eq!(resolve_l1_zstd_level(Some("auto")), 1);
        assert_eq!(resolve_l1_zstd_level(Some("0")), 1);
        assert_eq!(resolve_l1_zstd_level(Some("3")), 3);
        assert_eq!(resolve_l1_zstd_level(Some("19")), 9);
        assert!(resolve_fast_l1_flush(None));
        assert!(resolve_fast_l1_flush(Some("true")));
        assert!(!resolve_fast_l1_flush(Some("false")));
        assert!(!resolve_fast_l1_flush(Some("0")));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rc12_multivm_concurrent_ingest_flush_breaks_single_lock_ceiling() {
        struct SlowMeasuringStore {
            inner: InMemoryObjectStore,
            delay: Duration,
            in_flight: AtomicUsize,
            max_in_flight: AtomicUsize,
        }
        impl ObjectStore for SlowMeasuringStore {
            fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<ObjectMeta> {
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
                std::thread::sleep(self.delay);
                let res = self.inner.put(key, data);
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                res
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> crate::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> crate::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let measured = Arc::new(SlowMeasuringStore {
            inner: InMemoryObjectStore::new(),
            delay: Duration::from_millis(80),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
        });
        let store: Arc<dyn ObjectStore> = measured.clone();
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        let mut cfg = MultiVmFlusherConfig::new("ingest-concurrent", dir.path())
            .with_flush_concurrency(4)
            .with_max_buffered_bytes(0)
            .with_max_buffered_rows(0);
        cfg.flush_rows = 2;
        cfg.flush_secs = 3600;
        let flusher = Arc::new(MultiVmIngestFlusher::open(cfg, store, catalog.clone()).unwrap());

        // Start pipelined worker and stagger 4 ready buckets across 4 distinct classes so
        // `flush_notify` fires while earlier buckets are still mid-PUT!
        let (sink, handle) = MultiVmIngestHandle::start(Arc::clone(&flusher), Duration::from_secs(3600));
        let now = now_unix_ms();
        for (idx, class_uid) in [1007u32, 3002, 4001, 4003].into_iter().enumerate() {
            sink(vec![
                make_test_record(now + idx as i64 * 10, class_uid, "wks-conc", (idx as u64) * 10 + 1),
                make_test_record(now + idx as i64 * 10 + 1, class_uid, "wks-conc", (idx as u64) * 10 + 2),
            ]);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Wait until all 4 buckets finish flushing (or shutdown linearizable barrier drains them).
        handle.shutdown().await.unwrap();

        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active.len(), 4, "all 4 buckets must flush cleanly");
        let total_rows: u64 = active.iter().map(|s| s.row_count).sum();
        assert_eq!(total_rows, 8, "zero lost or duplicated rows across concurrent flushes");
        assert_eq!(flusher.buffered_row_count(), 0);
        assert_eq!(flusher.buffered_bytes_est(), 0);
        assert!(
            measured.max_in_flight.load(Ordering::SeqCst) >= 2,
            "staggered ready buckets must seal/upload concurrently (got max_in_flight={})",
            measured.max_in_flight.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn rc12_multivm_proactive_60pct_high_water_drains_largest_buckets_only() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        // Cap = 100 rows -> 60% high-water = 60 rows, 40% low-water = 40 rows.
        // `flush_rows = 1_000` and `flush_secs = 3600` so NO bucket is naturally ready!
        let mut cfg = MultiVmFlusherConfig::new("ingest-highwater", dir.path())
            .with_max_buffered_rows(100)
            .with_max_buffered_bytes(0);
        cfg.flush_rows = 1_000;
        cfg.flush_secs = 3600;
        let flusher = MultiVmIngestFlusher::open(cfg, store, catalog.clone()).unwrap();

        let now = now_unix_ms();
        let mut seq = 1u64;
        // 1 large bucket (class 1007: 35 rows)
        let mut large_batch = Vec::new();
        for _ in 0..35 {
            large_batch.push(make_test_record(now + seq as i64, 1007, "wks-large", seq));
            seq += 1;
        }
        flusher.ingest_batch(large_batch).unwrap();

        // 1 medium bucket (class 3002: 20 rows)
        let mut med_batch = Vec::new();
        for _ in 0..20 {
            med_batch.push(make_test_record(now + seq as i64, 3002, "wks-med", seq));
            seq += 1;
        }
        flusher.ingest_batch(med_batch).unwrap();

        // 9 tiny buckets (classes 4001..=4009: 2 rows each = 18 rows)
        // Total = 35 + 20 + 18 = 73 rows (>= 60% high-water, < 100% 429 backpressure!)
        for class_uid in 4001u32..=4009 {
            flusher
                .ingest_batch(vec![
                    make_test_record(now + seq as i64, class_uid, "wks-tiny", seq),
                    make_test_record(now + seq as i64 + 1, class_uid, "wks-tiny", seq + 1),
                ])
                .unwrap();
            seq += 2;
        }
        assert!(!flusher.is_memory_backpressured(), "73 < 100 must NOT trigger 429 backpressure");
        assert_eq!(flusher.buffered_row_count(), 73);

        // Proactive non-forced flush MUST drain ONLY the largest bucket (class 1007, 35 rows),
        // dropping queued rows from 73 -> 38 (<= 40 low-water target) and leaving all 10 smaller
        // buckets intact in memory!
        let rep = flusher.flush_ready(false).await.unwrap();
        assert_eq!(
            rep.segments_flushed, 1,
            "proactive 60% drain must flush only the largest bucket(s), not emergency-flush all 11"
        );
        assert_eq!(rep.rows_flushed, 35);
        assert_eq!(flusher.buffered_row_count(), 38);

        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].class_uid, 1007);
        assert_eq!(active[0].row_count, 35);
    }

    #[tokio::test]
    async fn rc12_p1_6_p1_7_p1_9_concurrent_retry_cap_inflight_guard_and_row_sort() {
        struct AlwaysFailPutStore;
        impl ObjectStore for AlwaysFailPutStore {
            fn put(&self, key: &str, _bytes: &[u8]) -> crate::storage::Result<ObjectMeta> {
                Err(StorageError::ObjectStore {
                    backend: "always-fail-mem",
                    detail: format!("simulated S3 outage on {key}"),
                })
            }
            fn put_if_match(
                &self,
                key: &str,
                _data: &[u8],
                _expected_etag: Option<&str>,
            ) -> crate::storage::Result<ObjectMeta> {
                Err(StorageError::ObjectStore {
                    backend: "always-fail-mem",
                    detail: format!("simulated S3 outage on {key}"),
                })
            }
            fn get_range(&self, key: &str, _o: u64, _l: usize) -> crate::storage::Result<Vec<u8>> {
                Err(StorageError::NotFound { key: key.into() })
            }
            fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
                Err(StorageError::NotFound { key: key.into() })
            }
            fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
                Err(StorageError::NotFound { key: key.into() })
            }
            fn delete(&self, _key: &str) -> crate::storage::Result<()> {
                Ok(())
            }
            fn list_prefix(&self, _prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
                Ok(Vec::new())
            }
        }

        // 1. P1 #6: Concurrent flushers failing PUT strictly obey `max_retry_queue_bytes` with
        //    zero TOCTOU overshoot across concurrent `flush_ready(false)` calls!
        let dir = tempfile::tempdir().unwrap();
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let mut cfg = MultiVmFlusherConfig::new("node-retry-cap", dir.path())
            .with_flush_concurrency(4);
        cfg.flush_rows = 2;
        cfg.flush_secs = 3_600;
        cfg.wal_enabled = false;
        cfg.max_retry_queue_bytes = 1; // force EVERY overflow retry payload to spill to disk
        cfg.max_upload_retries = 1;
        cfg.retry_backoff_ms = 1;
        let flusher = Arc::new(
            MultiVmIngestFlusher::open(cfg, Arc::new(AlwaysFailPutStore), catalog).unwrap(),
        );
        let now = now_unix_ms();
        for cls in [1001u32, 1007, 3002, 4001, 4002, 4003] {
            flusher
                .ingest_batch(vec![
                    make_test_record(now, cls, "host-rc", cls as u64 * 10 + 1),
                    make_test_record(now + 1, cls, "host-rc", cls as u64 * 10 + 2),
                ])
                .unwrap();
        }
        let (r1, r2) = tokio::join!(flusher.flush_ready(false), flusher.flush_ready(false));
        r1.unwrap();
        r2.unwrap();
        let (retry_ram, retry_spilled) = {
            let g = flusher.state.lock().unwrap();
            (g.retry_queue_in_memory_bytes, g.retry_queue_spilled_count)
        };
        assert_eq!(
            retry_ram, 0,
            "P1 #6: concurrent failed flushes must strictly obey max_retry_queue_bytes=1 via disk spill"
        );
        assert!(
            retry_spilled >= 1,
            "spilled retry payloads must be tracked"
        );
        assert_eq!(flusher.buffered_row_count(), 0, "P1 #9: no buffered_rows leak");
        assert_eq!(flusher.buffered_bytes_est(), 0, "P1 #9: no buffered_bytes_est leak");
        assert_eq!(
            flusher.in_flight_sealing_buckets.load(Ordering::Relaxed),
            0,
            "P1 #9: no in_flight_sealing_buckets leak"
        );

        // 2. P1 #7 + P3 #15: Row-only high-water mark drains the bucket with the MOST rows first
        //    (even if a smaller-row bucket has more bytes!), AND while an in-flight bucket is
        //    sealing, `has_ready_or_high_water_work()` does NOT spin on tiny remaining buckets!
        let dir2 = tempfile::tempdir().unwrap();
        let store2 = Arc::new(InMemoryObjectStore::new());
        let catalog2 = Arc::new(InMemorySegmentCatalog::new());
        let mut cfg2 = MultiVmFlusherConfig::new("node-rowsort", dir2.path())
            .with_max_buffered_bytes(0)
            .with_max_buffered_rows(100);
        cfg2.flush_rows = 10_000;
        cfg2.flush_secs = 3_600;
        cfg2.wal_enabled = false;
        let flusher2 = MultiVmIngestFlusher::open(cfg2, store2, catalog2.clone()).unwrap();

        // Class 4001: 50 small rows; Class 3002: 20 huge-payload rows (total=70 >= high=60).
        let small_rows: Vec<OcsfRecord> = (0..50u64)
            .map(|i| make_test_record(now + i as i64, 4001, "s", i + 1))
            .collect();
        let mut big_rows: Vec<OcsfRecord> = Vec::new();
        for i in 0..20u64 {
            let mut r = make_test_record(now + 1_000 + i as i64, 3002, "b", 100 + i);
            r.payload["message"] = json!("X".repeat(4096));
            r.wire_bytes = 4200;
            big_rows.push(r);
        }
        flusher2.ingest_batch(small_rows).unwrap();
        flusher2.ingest_batch(big_rows).unwrap();

        let rep2 = flusher2.flush_ready(false).await.unwrap();
        assert_eq!(rep2.segments_flushed, 1, "only highest-row bucket should drain");
        let active2 = catalog2
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active2.len(), 1);
        assert_eq!(
            active2[0].class_uid, 4001,
            "P3 #15: row-triggered Pass B must drain highest-row bucket (class 4001, 50 rows) first, not higher-byte class 3002 (20 rows)"
        );
        // Simulate an in-flight sealing bucket holding 100% of row cap while 20 rows remain queued (< 60%):
        flusher2
            .buffered_rows
            .fetch_add(100, Ordering::Relaxed);
        flusher2
            .in_flight_sealing_buckets
            .fetch_add(1, Ordering::Relaxed);
        assert!(
            !flusher2.has_ready_or_high_water_work(),
            "P1 #7: must NOT trigger micro-segment drain while another bucket is already in-flight sealing"
        );
    }

    #[tokio::test]
    async fn rc12_fable_p1_4_ack_wal_seqs_error_in_retry_drain_preserves_ready_buckets_and_remaining_retries() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FlakyObjectStore {
            inner: Arc::new(InMemoryObjectStore::new()),
            fail_puts: AtomicBool::new(false),
        });
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let mut cfg = MultiVmFlusherConfig::new("node-p1-4", dir.path());
        cfg.flush_rows = 10_000;
        cfg.flush_secs = 3_600;
        cfg.wal_enabled = false;
        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
        let now = now_unix_ms();

        // 1. Stage 2 buckets and fail their PUTs so both enter `retry_queue`.
        store.fail_puts.store(true, Ordering::SeqCst);
        flusher
            .ingest_batch(vec![make_test_record(now, 4001, "retry1", 1)])
            .unwrap();
        flusher
            .ingest_batch(vec![make_test_record(now + 10, 3002, "retry2", 2)])
            .unwrap();
        let _ = flusher.flush_ready(true).await.unwrap();
        assert_eq!(flusher.state.lock().unwrap().retry_queue.len(), 2);

        // 2. Buffer a brand-new ready bucket (class 1007) AND restore ObjectStore,
        //    then inject an `ack_wal_seqs` failure on the FIRST retry's commit!
        store.fail_puts.store(false, Ordering::SeqCst);
        flusher
            .ingest_batch(vec![make_test_record(now + 20, 1007, "ready_bucket", 3)])
            .unwrap();
        flusher.fail_next_wal_ack.store(true, Ordering::SeqCst);

        let err = flusher
            .flush_ready(true)
            .await
            .expect_err("injected ack_wal_seqs failure must surface");
        assert!(err.to_string().contains("injected ack_wal_seqs failure"));

        // CRITICAL P1-4 INVARIANT:
        // - Retry #1 committed to catalog before `ack_wal_seqs` failed (1 segment in catalog).
        // - Retry #2 (unattempted!) MUST still be in `retry_queue` (not dropped!).
        // - The popped ready bucket (class 1007) MUST be re-inserted into `state.buckets` (not dropped!)
        //   with exact buffered_rows accounting (= 1)!
        assert_eq!(flusher.state.lock().unwrap().retry_queue.len(), 1);
        assert_eq!(flusher.state.lock().unwrap().buckets.len(), 1);
        assert_eq!(flusher.buffered_rows.load(Ordering::Relaxed), 1);

        // 3. Subsequent flush must commit BOTH the preserved remaining retry AND the preserved ready bucket!
        let rep = flusher.flush_ready(true).await.unwrap();
        assert_eq!(rep.retries_succeeded, 1);
        assert_eq!(rep.segments_flushed, 2);
        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(
            active.len(),
            3,
            "all 3 segments (retry1, retry2, ready_bucket) must survive ack_wal_seqs failure with zero data loss"
        );
        assert_eq!(flusher.buffered_rows.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn rc13_estimate_record_heap_bytes_tracks_ast_density_vs_large_leaf_strings() {
        let now = now_unix_ms();
        // 1. Dense 60-key nested OCSF object: must capture BTreeMap AST node overhead so small
        //    4 GiB ingest pods never OOM from under-counting dense structured events.
        let mut dense_map = serde_json::Map::new();
        for i in 0..60 {
            dense_map.insert(format!("field_{i:02}"), serde_json::json!(format!("v{i}")));
        }
        let dense_payload = Value::Object(dense_map);
        let dense_wire = serde_json::to_vec(&dense_payload).unwrap().len();
        let dense_rec = OcsfRecord {
            id: mint_uuidv8(now, 4001, 1, 1),
            event_time_ms: now,
            ingest_time_ms: now,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "dense".into(),
            payload: dense_payload,
            wire_bytes: dense_wire,
            matched_rule_ids: Vec::new(),
        };
        let dense_est = estimate_record_heap_bytes(&dense_rec);
        assert!(
            dense_est >= 5_500,
            "60-key dense OCSF AST must reflect BTreeMap heap overhead (got {dense_est}, wire={dense_wire})"
        );

        // 2. Large leaf-string log (`raw_data` 4 KiB, few keys): must NOT inflate 4x like the
        //    legacy multiplier; should stay well under 2.5x wire bytes.
        let leaf_payload = serde_json::json!({
            "class_uid": 4001,
            "time": now,
            "message": "ok",
            "raw_data": "x".repeat(4096)
        });
        let leaf_wire = serde_json::to_vec(&leaf_payload).unwrap().len();
        let leaf_rec = OcsfRecord {
            id: mint_uuidv8(now, 4001, 1, 2),
            event_time_ms: now,
            ingest_time_ms: now,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "leaf".into(),
            payload: leaf_payload,
            wire_bytes: leaf_wire,
            matched_rule_ids: Vec::new(),
        };
        let leaf_est = estimate_record_heap_bytes(&leaf_rec);
        assert!(
            leaf_est >= leaf_wire && leaf_est < leaf_wire * 2,
            "4 KiB leaf-string payload should track near ~1.2x wire bytes (got {leaf_est}, wire={leaf_wire})"
        );
    }

    #[tokio::test]
    async fn rc13_gdpr_erasure_deletes_standby_prevalence_delta_sidecars() {
        use crate::storage::live_store::{gdpr_subject_hash, GdprErasureMode};

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let mut cfg = MultiVmFlusherConfig::new("node-gdpr-delta", dir.path());
        cfg.key_prefix = "nanostore-test".into();
        cfg.wal_enabled = false;
        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();

        let now = now_unix_ms();
        let subject = "erased-user@example.com";
        let mut rec = make_test_record(now, 3002, subject, 1);
        rec.payload["actor"] = serde_json::json!({ "user": { "email_addr": subject } });
        flusher.ingest_batch(vec![rec]).unwrap();
        flusher.flush_ready(true).await.unwrap();

        // Plant standby prevalence delta sidecars under `<prefix>/prevalence/delta/*.snap` as
        // written by sharded standby compactor replicas.
        let prev_key = resolve_prevalence_snapshot_object_key("nanostore-test");
        let delta_prefix = crate::storage::catalog::prevalence_delta_prefix(&prev_key);
        let d1 = format!("{delta_prefix}l2-standby-1.snap");
        let d2 = format!("{delta_prefix}l2-standby-2.snap");
        store.put(&d1, b"standby-delta-1").unwrap();
        store.put(&d2, b"standby-delta-2").unwrap();
        assert_eq!(store.list_prefix(&delta_prefix).unwrap().len(), 2);

        let rule = GdprErasureRule {
            rule_id: String::new(),
            tenant_id: "default".into(),
            subject_values: Vec::new(),
            subject_hashes: vec![gdpr_subject_hash(subject)],
            subject_lengths: vec![subject.len()],
            created_at_ms: now,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };
        let res = flusher.gdpr_erase(rule).await.unwrap();
        assert_eq!(res["complete"], true, "{res}");
        assert!(
            store.list_prefix(&delta_prefix).unwrap().is_empty(),
            "GDPR erasure must wipe all standby prevalence delta sidecars so erased PII can never resurrect"
        );
    }

    #[tokio::test]
    async fn hpa_boot_wal_and_retry_spill_recovery_scrubs_extra_pg_gdpr_rules() {
        use crate::storage::live_store::{gdpr_subject_hash, GdprErasureMode};

        let now = now_unix_ms();
        let erased_subject = "dormant-erased@example.com";
        let keep_subject = "dormant-keep@example.com";
        let extra_rule = GdprErasureRule {
            rule_id: "pg-rule-dormant-1".into(),
            tenant_id: "default".into(),
            subject_values: Vec::new(),
            subject_hashes: vec![gdpr_subject_hash(erased_subject)],
            subject_lengths: vec![erased_subject.len()],
            created_at_ms: now + 1_000,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };

        // Part 1: Dormant retained PVC with unflushed WAL chunks containing an erased subject.
        {
            let store = Arc::new(InMemoryObjectStore::new());
            let catalog = Arc::new(InMemorySegmentCatalog::new());
            let wal_dir = tempfile::tempdir().unwrap();

            let wal = WalWriter::open(wal_dir.path())
                .unwrap()
                .with_group_commit(Duration::ZERO, 1);
            let mut rec_erased = make_test_record(now, 3002, erased_subject, 1);
            rec_erased.payload["actor"] =
                serde_json::json!({ "user": { "email_addr": erased_subject } });
            let mut rec_keep = make_test_record(now + 10, 3002, keep_subject, 2);
            rec_keep.payload["actor"] =
                serde_json::json!({ "user": { "email_addr": keep_subject } });
            wal.append_batch(&[rec_erased, rec_keep]).unwrap();
            drop(wal);

            let mut cfg = MultiVmFlusherConfig::new("ingest-hpa-wal-gdpr", wal_dir.path());
            cfg.uri_base = "rustfs://nanostore".into();
            cfg.wal_enabled = true;
            let flusher =
                MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
            let rep = flusher
                .recover_from_wal_with_extra_gdpr_rules(std::slice::from_ref(&extra_rule))
                .await
                .unwrap();
            assert_eq!(
                rep.rows_flushed, 1,
                "boot WAL recovery must drop erased subject before uploading to object storage"
            );
            let active = catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap();
            let total_rows: u64 = active.iter().map(|s| s.row_count).sum();
            assert_eq!(total_rows, 1);
        }

        // Part 2: Dormant retained PVC with unuploaded `.retry` spill containing an erased subject.
        {
            let backing = Arc::new(InMemoryObjectStore::new());
            let flaky = Arc::new(FlakyObjectStore {
                inner: backing.clone(),
                fail_puts: AtomicBool::new(true),
            });
            let catalog = Arc::new(InMemorySegmentCatalog::new());
            let spill_dir = tempfile::tempdir().unwrap();

            let mut cfg = MultiVmFlusherConfig::new("ingest-hpa-retry-gdpr", spill_dir.path())
                .with_max_retry_queue_bytes(128);
            cfg.uri_base = "rustfs://nanostore".into();
            cfg.wal_enabled = false;
            cfg.max_upload_retries = 1;
            cfg.retry_backoff_ms = 0;

            {
                let flusher =
                    MultiVmIngestFlusher::open(cfg.clone(), flaky.clone(), catalog.clone())
                        .unwrap();
                let mut rec_erased = make_test_record(now, 3002, erased_subject, 10);
                rec_erased.payload["actor"] =
                    serde_json::json!({ "user": { "email_addr": erased_subject } });
                let mut rec_keep = make_test_record(now + 10, 3002, keep_subject, 11);
                rec_keep.payload["actor"] =
                    serde_json::json!({ "user": { "email_addr": keep_subject } });
                let rep = flusher
                    .ingest_and_flush(vec![rec_erased, rec_keep])
                    .await
                    .unwrap();
                assert_eq!(rep.segments_flushed, 0);
                assert!(flusher.spilled_retry_count() >= 1);
            }

            flaky.fail_puts.store(false, Ordering::SeqCst);
            let recovered =
                MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap();
            let rec_rep = recovered
                .recover_from_wal_with_extra_gdpr_rules(std::slice::from_ref(&extra_rule))
                .await
                .unwrap();
            assert!(rec_rep.retry_spills_replayed >= 1);
            assert_eq!(
                rec_rep.rows_flushed, 1,
                "boot `.retry` spill recovery must scrub PG GDPR rules before uploading"
            );
            let active = catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap();
            let total_rows: u64 = active.iter().map(|s| s.row_count).sum();
            assert_eq!(total_rows, 1);
        }
    }

    #[tokio::test]
    async fn hpa_shutdown_with_deadline_retries_and_spills_on_timeout() {
        let now = now_unix_ms();

        // Part 1: Transient object-store outage clears mid-drain -> retry loop succeeds cleanly.
        {
            let backing = Arc::new(InMemoryObjectStore::new());
            let flaky = Arc::new(FlakyObjectStore {
                inner: backing.clone(),
                fail_puts: AtomicBool::new(true),
            });
            let catalog = Arc::new(InMemorySegmentCatalog::new());
            let dir = tempfile::tempdir().unwrap();

            let mut cfg = MultiVmFlusherConfig::new("ingest-hpa-drain-ok", dir.path());
            cfg.uri_base = "rustfs://nanostore".into();
            cfg.max_upload_retries = 1;
            cfg.retry_backoff_ms = 0;

            let flusher =
                Arc::new(MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap());
            let (sink, handle) =
                MultiVmIngestHandle::start_fallible(Arc::clone(&flusher), Duration::from_secs(60));
            sink(vec![make_test_record(now, 3002, "drain-ok", 1)]).unwrap();
            drop(sink);

            let heal = Arc::clone(&flaky);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(350)).await;
                heal.fail_puts.store(false, Ordering::SeqCst);
            });

            let rep = handle
                .shutdown_with_deadline(Duration::from_secs(5))
                .await
                .expect("drain should succeed once transient object-store outage heals");
            assert_eq!(flusher.pending_retry_count(), 0);
            assert!(rep.rows_flushed >= 1);
            let active = catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap();
            assert_eq!(active.iter().map(|s| s.row_count).sum::<u64>(), 1);
        }

        // Part 2: Persistent outage exceeds drain deadline -> spills retries to PVC and returns Err!
        {
            let backing = Arc::new(InMemoryObjectStore::new());
            let flaky = Arc::new(FlakyObjectStore {
                inner: backing.clone(),
                fail_puts: AtomicBool::new(true),
            });
            let catalog = Arc::new(InMemorySegmentCatalog::new());
            let dir = tempfile::tempdir().unwrap();

            let mut cfg = MultiVmFlusherConfig::new("ingest-hpa-drain-timeout", dir.path());
            cfg.uri_base = "rustfs://nanostore".into();
            cfg.max_upload_retries = 1;
            cfg.retry_backoff_ms = 0;

            let flusher =
                Arc::new(MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap());
            let (sink, handle) =
                MultiVmIngestHandle::start_fallible(Arc::clone(&flusher), Duration::from_secs(60));
            sink(vec![make_test_record(now, 3002, "drain-timeout", 2)]).unwrap();
            drop(sink);

            let err = handle
                .shutdown_with_deadline(Duration::from_millis(550))
                .await
                .expect_err("persistent outage past drain deadline must return Err loudly");
            let err_msg = err.to_string();
            assert!(
                err_msg.contains("timed out") && err_msg.contains("pending retry"),
                "expected clear timeout/pending-retry error message, got: {err_msg}"
            );
            let spill_subdir = dir.path().join(WAL_DIR_NAME).join(RETRY_SPILL_DIR_NAME);
            let spilled: Vec<_> = std::fs::read_dir(&spill_subdir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("retry"))
                .collect();
            assert!(
                !spilled.is_empty(),
                "timeout drain MUST spill in-memory retry queue onto PVC so data survives SIGKILL"
            );
        }

        // Part 3: Draining pod reloads PG GDPR rules right before final flush so erased PII in
        // buffered memtable or retry queue can NEVER be resurrected during SIGTERM drain!
        {
            use crate::storage::live_store::{gdpr_subject_hash, GdprErasureMode};

            let store = Arc::new(InMemoryObjectStore::new());
            let catalog = Arc::new(InMemorySegmentCatalog::new());
            let dir = tempfile::tempdir().unwrap();

            let mut cfg = MultiVmFlusherConfig::new("ingest-hpa-drain-gdpr", dir.path());
            cfg.uri_base = "rustfs://nanostore".into();
            cfg.wal_enabled = false;

            let flusher =
                Arc::new(MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap());
            let (sink, handle) =
                MultiVmIngestHandle::start_fallible(Arc::clone(&flusher), Duration::from_secs(60));
            let erased_subject = "draining-erased@example.com";
            let mut rec_erased = make_test_record(now, 3002, erased_subject, 21);
            rec_erased.payload["actor"] =
                serde_json::json!({ "user": { "email_addr": erased_subject } });
            let mut rec_keep = make_test_record(now + 10, 3002, "draining-keep@example.com", 22);
            rec_keep.payload["actor"] =
                serde_json::json!({ "user": { "email_addr": "draining-keep@example.com" } });
            sink(vec![rec_erased, rec_keep]).unwrap();
            drop(sink);

            let late_rule = GdprErasureRule {
                rule_id: "pg-rule-drain-1".into(),
                tenant_id: "default".into(),
                subject_values: Vec::new(),
                subject_hashes: vec![gdpr_subject_hash(erased_subject)],
                subject_lengths: vec![erased_subject.len()],
                created_at_ms: now + 1_000,
                mode: GdprErasureMode::DropMatchingRows,
                subject_hash_alg: None,
            };

            let rep = handle
                .shutdown_with_deadline_and_gdpr(
                    Duration::from_secs(5),
                    std::slice::from_ref(&late_rule),
                )
                .await
                .unwrap();
            assert_eq!(
                rep.rows_flushed, 1,
                "draining pod must scrub late PG GDPR rules before uploading buffered events"
            );
            let active = catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap();
            assert_eq!(active.iter().map(|s| s.row_count).sum::<u64>(), 1);
        }

        // Part 4: Sealed Parquet retry scrub + lossless error restoration + local rule cleanup!
        {
            use crate::storage::live_store::{
                gdpr_subject_hash, load_gdpr_erasure_rules, GdprErasureMode,
            };

            let backing = Arc::new(InMemoryObjectStore::new());
            let flaky = Arc::new(FlakyObjectStore {
                inner: backing.clone(),
                fail_puts: AtomicBool::new(true),
            });
            let catalog = Arc::new(InMemorySegmentCatalog::new());
            let dir = tempfile::tempdir().unwrap();

            let mut cfg = MultiVmFlusherConfig::new("ingest-hpa-parquet-gdpr", dir.path());
            cfg.uri_base = "rustfs://nanostore".into();
            cfg.format = SegmentFormat::Parquet;
            cfg.max_upload_retries = 1;
            cfg.retry_backoff_ms = 0;

            let flusher =
                Arc::new(MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap());
            let erased_subject = "parquet-erased@example.com";
            let mut rec_erased = make_test_record(now, 3002, erased_subject, 31);
            rec_erased.payload["actor"] =
                serde_json::json!({ "user": { "email_addr": erased_subject } });
            let mut rec_keep = make_test_record(now + 10, 3002, "parquet-keep@example.com", 32);
            rec_keep.payload["actor"] =
                serde_json::json!({ "user": { "email_addr": "parquet-keep@example.com" } });
            flusher.ingest_batch(vec![rec_erased, rec_keep]).unwrap();
            // Flush while object store is failing so the sealed Parquet segment enters retry_queue.
            let _ = flusher.flush_ready(true).await;
            assert_eq!(flusher.pending_retry_count(), 1);

            let late_rule = GdprErasureRule {
                rule_id: "pg-rule-parquet-1".into(),
                tenant_id: "default".into(),
                subject_values: Vec::new(),
                subject_hashes: vec![gdpr_subject_hash(erased_subject)],
                subject_lengths: vec![erased_subject.len()],
                created_at_ms: now + 1_000,
                mode: GdprErasureMode::DropMatchingRows,
                subject_hash_alg: None,
            };

            // Inject a broken spilled retry item (missing file) alongside the real Parquet retry:
            // `scrub_in_memory_state_for_gdpr` MUST fail closed AND restore BOTH items!
            {
                let mut guard = flusher.state.lock().unwrap();
                let mut broken_rec = guard.retry_queue[0].record.clone();
                broken_rec.segment_id = "missing-spill-seg".into();
                let broken = PendingUpload {
                    payload: PendingPayload::SpilledToDisk {
                        path: dir.path().join("does-not-exist.retry"),
                        len: 42,
                    },
                    record: broken_rec,
                    wal_seqs: Vec::new(),
                    wal_refs: Vec::new(),
                    bucket_key: guard.retry_queue[0].bucket_key.clone(),
                    utc_day: guard.retry_queue[0].utc_day,
                    uploaded_awaiting_registration: false,
                    dhcp_identity_sidecar: None,
                    behavior_delta: None,
                };
                guard.retry_queue.insert(0, broken);
                guard.retry_queue_spilled_count += 1;
            }
            assert!(
                flusher
                    .scrub_in_memory_state_for_gdpr(std::slice::from_ref(&late_rule))
                    .is_err(),
                "unreadable retry spill must fail closed during drain GDPR scrub"
            );
            assert_eq!(
                flusher.pending_retry_count(),
                2,
                "error during drain GDPR scrub must restore every surviving and unvisited retry item"
            );

            // Remove the synthetic broken item and set `uploaded_awaiting_registration = true`
            // (simulating a PG catalog-registration outage during a lease lapse). Calling
            // `flush_local_for_gdpr_rule` DIRECTLY (without any manual prior scrub) MUST rewrite
            // the sealed Parquet retry segment, drop the erased PII row, clear
            // `uploaded_awaiting_registration`, register only the surviving row, and clean up
            // `<local_dir>/gdpr_erasure_rules.json`!
            {
                let mut guard = flusher.state.lock().unwrap();
                guard.retry_queue.retain(|p| p.record.segment_id != "missing-spill-seg");
                guard.retry_queue_spilled_count = 0;
                guard.retry_queue[0].uploaded_awaiting_registration = true;
            }
            flaky.fail_puts.store(false, Ordering::SeqCst);
            flusher
                .flush_local_for_gdpr_rule(late_rule.clone())
                .await
                .expect("flush_local_for_gdpr_rule must directly scrub sealed Parquet retries and flush cleanly");
            assert_eq!(flusher.pending_retry_count(), 0);
            let remaining_rules = load_gdpr_erasure_rules(dir.path()).unwrap();
            assert!(
                remaining_rules.is_empty(),
                "flush_local_for_gdpr_rule must clean up local gdpr_erasure_rules.json once verified, found {remaining_rules:?}"
            );
            let active = catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap();
            assert_eq!(
                active.iter().map(|s| s.row_count).sum::<u64>(),
                1,
                "flush_local_for_gdpr_rule must have dropped the erased subject row from the sealed Parquet retry and uploaded only the surviving row"
            );

            // Also verify a 100%-erased sealed retry segment (Ok(false) drop path) acks its WAL
            // seqs cleanly so the sealed WAL file holding the erased subject is pruned and
            // `verify_gdpr_wal_clean` inside `flush_local_for_gdpr_rule` passes!
            let sole_subject = "sole-erased-wal@example.com";
            let mut rec_sole = make_test_record(now + 20, 3002, sole_subject, 33);
            rec_sole.payload["actor"] =
                serde_json::json!({ "user": { "email_addr": sole_subject } });
            flaky.fail_puts.store(true, Ordering::SeqCst);
            flusher.ingest_batch(vec![rec_sole]).unwrap();
            let _ = flusher.flush_ready(true).await;
            assert_eq!(flusher.pending_retry_count(), 1);

            let sole_rule = GdprErasureRule {
                rule_id: "pg-rule-sole-drop-1".into(),
                tenant_id: "default".into(),
                subject_values: Vec::new(),
                subject_hashes: vec![gdpr_subject_hash(sole_subject)],
                subject_lengths: vec![sole_subject.len()],
                created_at_ms: now + 2_000,
                mode: GdprErasureMode::DropMatchingRows,
                subject_hash_alg: None,
            };
            flaky.fail_puts.store(false, Ordering::SeqCst);
            flusher
                .flush_local_for_gdpr_rule(sole_rule)
                .await
                .expect("100%-erased retry segment must ack WAL seqs so verify_gdpr_wal_clean passes");
            assert_eq!(flusher.pending_retry_count(), 0);
            let active_after = catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap();
            assert_eq!(
                active_after.iter().map(|s| s.row_count).sum::<u64>(),
                1,
                "100%-erased retry segment must be dropped completely without uploading"
            );
        }
    }

    #[tokio::test]
    async fn astra_p0_04_failed_predecessor_delete_persists_obligation_and_blocks_complete_until_drained()
    {
        use crate::storage::live_store::{gdpr_subject_hash, GdprErasureMode};
        use std::sync::atomic::AtomicUsize;

        struct FailDeleteNTimesStore {
            inner: Arc<InMemoryObjectStore>,
            target_key: Mutex<String>,
            remaining_failures: AtomicUsize,
        }
        impl ObjectStore for FailDeleteNTimesStore {
            fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(
                &self,
                key: &str,
                offset: u64,
                len: usize,
            ) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> crate::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> crate::storage::Result<()> {
                let target = self.target_key.lock().unwrap().clone();
                if !target.is_empty() && key == target {
                    let prev = self
                        .remaining_failures
                        .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                            if v > 0 {
                                Some(v - 1)
                            } else {
                                None
                            }
                        });
                    if prev.is_ok() {
                        return Err(StorageError::ObjectStore {
                            backend: "sim-s3",
                            detail: "HTTP 503 injected predecessor delete failure".into(),
                        });
                    }
                }
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let inner = Arc::new(InMemoryObjectStore::new());
        let flaky = Arc::new(FailDeleteNTimesStore {
            inner: Arc::clone(&inner),
            target_key: Mutex::new(String::new()),
            remaining_failures: AtomicUsize::new(2),
        });
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let dir = tempfile::tempdir().unwrap();
        let now = now_unix_ms();

        let mut cfg = MultiVmFlusherConfig::new("ingest-p004", dir.path());
        cfg.uri_base = "rustfs://nanostore".into();
        cfg.wal_enabled = false;

        let flusher =
            MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap();

        let erased_subject = "erase-p004@example.com";
        let mut r_erase = make_test_record(now, 3002, erased_subject, 1);
        r_erase.payload["actor"] =
            serde_json::json!({ "user": { "email_addr": erased_subject } });
        let mut r_keep = make_test_record(now + 10, 3002, "keep-p004@example.com", 2);
        r_keep.payload["actor"] =
            serde_json::json!({ "user": { "email_addr": "keep-p004@example.com" } });

        flusher.ingest_batch(vec![r_erase, r_keep]).unwrap();
        flusher.flush_ready(true).await.unwrap();

        let initial_active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(initial_active.len(), 1);
        let predecessor_key = initial_active[0].object_key.clone();
        *flaky.target_key.lock().unwrap() = predecessor_key.clone();

        let rule = GdprErasureRule {
            rule_id: "gdpr-p004-job".into(),
            tenant_id: "default".into(),
            subject_values: Vec::new(),
            subject_hashes: vec![gdpr_subject_hash(erased_subject)],
            subject_lengths: vec![erased_subject.len()],
            created_at_ms: now + 100,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };

        // Attempt 1: swap succeeds, predecessor DELETE fails (#1) -> MUST record durable obligation
        // and return `complete == false`, `rule_deleted == false`!
        let res1 = flusher.gdpr_erase(rule.clone()).await.unwrap();
        assert_eq!(
            res1["complete"],
            Value::Bool(false),
            "failed predecessor delete must block complete=true: {res1}"
        );
        assert_eq!(res1["rule_deleted"], Value::Bool(false));
        assert!(
            inner.head(&predecessor_key).is_ok(),
            "predecessor blob still exists after failed delete #1"
        );
        let pending1 = catalog.list_pending_gdpr_deletes("default").await.unwrap();
        assert_eq!(pending1.len(), 1);
        assert_eq!(pending1[0].object_key, predecessor_key);

        // Attempt 2: predecessor is ALREADY tombstoned (invisible to `list_active_segments`),
        // DELETE fails (#2) -> durable obligation MUST keep retry failing closed!
        let res2 = flusher.gdpr_erase(rule.clone()).await.unwrap();
        assert_eq!(
            res2["complete"],
            Value::Bool(false),
            "second pass must NOT report complete=true while predecessor delete still fails: {res2}"
        );
        assert_eq!(res2["rule_deleted"], Value::Bool(false));
        assert!(inner.head(&predecessor_key).is_ok());
        assert_eq!(
            catalog
                .list_pending_gdpr_deletes("default")
                .await
                .unwrap()
                .len(),
            1
        );

        // Attempt 3: DELETE succeeds -> obligation drains, absence verified, `complete == true`!
        let res3 = flusher.gdpr_erase(rule).await.unwrap();
        assert_eq!(
            res3["complete"],
            Value::Bool(true),
            "third pass must succeed once predecessor is deleted & verified absent: {res3}"
        );
        assert_eq!(res3["rule_deleted"], Value::Bool(true));
        assert!(
            matches!(inner.head(&predecessor_key), Err(StorageError::NotFound { .. })),
            "predecessor object must be physically absent after attempt 3"
        );
        assert!(
            catalog
                .list_pending_gdpr_deletes("default")
                .await
                .unwrap()
                .is_empty(),
            "all pending GDPR deletion obligations must be cleared after verified deletion"
        );
        let final_active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(final_active.iter().map(|s| s.row_count).sum::<u64>(), 1);
    }

    #[tokio::test]
    async fn astra_p1_04_crash_after_catalog_commit_before_local_wal_receipt_has_zero_duplicates() {
        struct FailClassOnceStore {
            inner: Arc<InMemoryObjectStore>,
            fail_substr: String,
            armed: AtomicBool,
        }
        impl ObjectStore for FailClassOnceStore {
            fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(
                &self,
                key: &str,
                offset: u64,
                len: usize,
            ) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<ObjectMeta> {
                if self.armed.load(Ordering::SeqCst) && key.contains(&self.fail_substr) {
                    return Err(StorageError::ObjectStore {
                        backend: "sim-s3",
                        detail: "injected partial flush failure on second bucket".into(),
                    });
                }
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> crate::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> crate::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        // Part A: Crash immediately after PG catalog commit and BEFORE local
        // `committed_frames_*.jsonl` shard is written/synced -> restart MUST consult durable
        // catalog WAL receipts and recover with ZERO duplicate segments/rows!
        {
            let inner = Arc::new(InMemoryObjectStore::new());
            let store = Arc::new(FailClassOnceStore {
                inner: Arc::clone(&inner),
                fail_substr: "_c3002.".into(),
                armed: AtomicBool::new(true),
            });
            let catalog = Arc::new(InMemorySegmentCatalog::new());
            let dir = tempfile::tempdir().unwrap();
            let now = now_unix_ms();

            let mut cfg = MultiVmFlusherConfig::new("ingest-p104-crash", dir.path());
            cfg.uri_base = "rustfs://nanostore".into();
            cfg.wal_enabled = true;
            cfg.max_upload_retries = 1;
            cfg.retry_backoff_ms = 0;

            {
                let flusher =
                    MultiVmIngestFlusher::open(cfg.clone(), store.clone(), catalog.clone())
                        .unwrap();
                // Single WAL frame containing 2 rows of class 1007 AND 2 rows of class 3002.
                flusher
                    .ingest_batch(vec![
                        make_test_record(now, 1007, "p104-a", 1),
                        make_test_record(now + 1, 1007, "p104-b", 2),
                        make_test_record(now + 2, 3002, "p104-c", 3),
                        make_test_record(now + 3, 3002, "p104-d", 4),
                    ])
                    .unwrap();
                let rep = flusher.flush_ready(true).await.unwrap();
                // Class 1007 committed to catalog (with durable catalog WAL receipt!), while class
                // 3002 failed upload so the WAL file remains unpruned on disk!
                assert_eq!(rep.segments_flushed, 1);
                assert_eq!(rep.rows_flushed, 2);
                assert_eq!(flusher.pending_retry_count(), 1);

                // Verify durable WAL receipt was atomically persisted in the catalog!
                let cat_receipts = catalog
                    .list_wal_frame_receipts_for_node("ingest-p104-crash", &[])
                    .await
                    .unwrap();
                assert!(
                    !cat_receipts.is_empty(),
                    "live catalog commit must atomically persist durable WAL frame receipt"
                );
            }

            // Simulate SIGKILL right AFTER catalog commit and BEFORE local receipt write/sync:
            // delete ALL local `committed_frames_*.jsonl` shards (and any retry spills) while
            // keeping the unpruned WAL file on disk!
            let wal_dir = dir.path().join(WAL_DIR_NAME);
            for entry in std::fs::read_dir(&wal_dir).unwrap().flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("committed_frames_") {
                    std::fs::remove_file(entry.path()).unwrap();
                }
            }

            // Heal store & restart flusher: `recover_from_wal()` MUST consult durable catalog
            // WAL receipts, skip class 1007, replay ONLY class 3002, and yield EXACT 4 rows!
            store.armed.store(false, Ordering::SeqCst);
            let restarted =
                MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
            let rec_rep = restarted.recover_from_wal().await.unwrap();
            assert_eq!(
                rec_rep.rows_flushed, 2,
                "only uncommitted class 3002 rows should be replayed from WAL; class 1007 must be skipped via catalog WAL receipt: {rec_rep:?}"
            );
            let active = catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap();
            assert_eq!(
                active.len(),
                2,
                "expected exactly 2 segments (1 per class), zero duplicate class 1007 segment"
            );
            assert_eq!(
                active.iter().map(|s| s.row_count).sum::<u64>(),
                4,
                "exact 4 unique rows across crash before local WAL receipt write/sync"
            );
        }

        // Part B: Local WAL receipt shard write/sync failure MUST NOT be silently ignored!
        {
            let store = Arc::new(InMemoryObjectStore::new());
            let catalog = Arc::new(InMemorySegmentCatalog::new());
            let dir = tempfile::tempdir().unwrap();
            let now = now_unix_ms();

            let mut cfg = MultiVmFlusherConfig::new("ingest-p104-sync-err", dir.path());
            cfg.uri_base = "rustfs://nanostore".into();
            cfg.wal_enabled = true;

            let flusher =
                MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
            // Create a directory at `committed_frames_0000000000000001.jsonl` so opening it for
            // append fails with EISDIR!
            let bad_shard = dir
                .path()
                .join(WAL_DIR_NAME)
                .join(committed_frames_shard_name(1));
            std::fs::create_dir_all(&bad_shard).unwrap();

            flusher
                .ingest_batch(vec![make_test_record(now, 1007, "p104-sync", 9)])
                .unwrap();
            let flush_res = flusher.flush_ready(true).await;
            assert!(
                flush_res.is_err(),
                "local WAL receipt shard open/write/sync failure MUST surface an error instead of being silently dropped"
            );
            // Catalog still holds the durably committed segment!
            let active = catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap();
            assert_eq!(active.iter().map(|s| s.row_count).sum::<u64>(), 1);
        }
    }

    /// P1-14 (R2): `build_rewrite_object_key` MUST preserve the FULL storage root prefix preceding
    /// the actual tier/section marker (`segments/cold/...`, `prod/segments/cold/...`,
    /// `segments/compacted/...`), preserve the EXACT raw `tenant=<raw>` segment verbatim (e.g.
    /// `tenant=Acme.Co` without sanitizing to `acme-co`), and `verify_rewrite_key_preserves_source_context`
    /// MUST reject escaped prefixes or sanitized tenant mismatches!
    #[tokio::test]
    async fn astra_r2_p1_14_rewrite_preserves_full_storage_prefix_and_exact_tenant_cmek_identity() {
        use crate::storage::catalog::CompactorGcConfig;
        use crate::storage::live_store::{
            gdpr_subject_hash, write_segment_atomic_with_sidecar, GdprErasureMode,
        };
        let _ = std::any::TypeId::of::<CompactorGcConfig>();
        let day_ms = chrono::NaiveDate::from_ymd_opt(2026, 12, 11)
            .unwrap()
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp_millis();

        let dummy_src = |key: &str, tier: CatalogTier, tenant: &str| CatalogSegmentRecord {
            segment_id: "old_seg".to_string(),
            node_id: "n1".to_string(),
            object_key: key.to_string(),
            object_uri: format!("s3://bkt/{key}"),
            format: SegmentFormat::Seg,
            sha256: crate::storage::hex_encode(&crate::storage::sha256(b"src")),
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: day_ms,
            max_event_time_ms: day_ms + 1_000,
            row_count: 1,
            bytes: 3,
            raw_wire_bytes: 3,
            source_type_ids: vec![1],
            source_type_names: std::collections::BTreeMap::new(),
            tenant_ids: vec![tenant.to_string()],
            tier,
            compaction_level: 1,
            created_at_ms: day_ms,
            tombstoned_at_ms: None,
        };

        let cases = [
            (
                "segments/cold/tenant=Acme.Co/class=3002/day=2026-12-11/cold_old.seg",
                "segments/cold/tenant=Acme.Co/class=3002/day=2026-12-11/",
                CatalogTier::Cold,
                "Acme.Co",
            ),
            (
                "prod/segments/cold/tenant=Acme.Co/class=3002/day=2026-12-11/cold_old.seg",
                "prod/segments/cold/tenant=Acme.Co/class=3002/day=2026-12-11/",
                CatalogTier::Cold,
                "Acme.Co",
            ),
            (
                "segments/compacted/tenant=Acme.Co/day=2026-12-11/l2_old_c3002.seg",
                "segments/compacted/tenant=Acme.Co/day=2026-12-11/",
                CatalogTier::Hot,
                "Acme.Co",
            ),
            (
                "custom-root/segments/tenant=Org_Alpha.1/node=n1/day=2026-12-11/seg_old_c3002.seg",
                "custom-root/segments/tenant=Org_Alpha.1/node=n1/day=2026-12-11/",
                CatalogTier::Hot,
                "Org_Alpha.1",
            ),
        ];

        for (source_key, expected_dir_prefix, tier, tenant) in cases {
            let src = dummy_src(source_key, tier, tenant);
            let built = build_rewrite_object_key(
                &src,
                "segments",
                "n1",
                tenant,
                day_ms,
                "01TESTULID",
                3002,
                SegmentFormat::Seg,
            );
            assert!(
                built.starts_with(expected_dir_prefix) && built.ends_with(".seg"),
                "rewrite key must preserve full root prefix & verbatim tenant for {source_key}: got {built}"
            );
            verify_rewrite_key_preserves_source_context(&src, &built)
                .expect("valid rewrite key must pass prefix + exact tenant verification");
        }

        // Fail-closed rejection: prefix stripped from `segments/cold/...` down to `cold/...`!
        let acme_src = dummy_src(
            "segments/cold/tenant=Acme.Co/class=3002/day=2026-12-11/old.seg",
            CatalogTier::Cold,
            "Acme.Co",
        );
        let escaped_err = verify_rewrite_key_preserves_source_context(
            &acme_src,
            "cold/tenant=Acme.Co/class=3002/day=2026-12-11/new.seg",
        );
        assert!(
            escaped_err.is_err(),
            "escaping `segments/cold/...` to `cold/...` MUST fail closed!"
        );

        // Fail-closed rejection: verbatim `tenant=Acme.Co` rewritten to lowercased `tenant=acme-co`!
        let tenant_mismatch_err = verify_rewrite_key_preserves_source_context(
            &acme_src,
            "segments/cold/tenant=acme-co/class=3002/day=2026-12-11/new.seg",
        );
        assert!(
            tenant_mismatch_err.is_err(),
            "mutating `tenant=Acme.Co` to `tenant=acme-co` MUST fail closed!"
        );

        // End-to-end Multi-VM GDPR rewrite on `segments/cold/tenant=Acme.Co/...`!
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let ts = now_unix_ms();
        let src_key =
            "segments/cold/tenant=Acme.Co/class=3002/day=2026-12-11/cold_src_acme.seg".to_string();
        let mut r_erase = make_test_record(ts, 3002, "acme-erase@example.com", 71);
        r_erase.stamp_authoritative_tenant_id("Acme.Co");
        let mut r_keep = make_test_record(ts + 1, 3002, "acme-keep@example.com", 72);
        r_keep.stamp_authoritative_tenant_id("Acme.Co");

        let seg_file = dir.path().join("cold_src_acme.seg");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &seg_file,
            vec![r_erase, r_keep],
            WriterConfig {
                segment_id: "cold_src_acme".to_string(),
                tenant_id: "Acme.Co".to_string(),
                logical_path: Some(src_key.clone()),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        let seg_bytes = std::fs::read(&seg_file).unwrap();
        store.put(&src_key, &seg_bytes).unwrap();

        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "cold_src_acme".to_string(),
                node_id: "compactor".to_string(),
                object_key: src_key.clone(),
                object_uri: format!("s3://bkt/{src_key}"),
                format: SegmentFormat::Seg,
                sha256: crate::storage::hex_encode(&crate::storage::sha256(&seg_bytes)),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: 2,
                bytes: seg_bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: meta.source_type_ids,
                source_type_names: meta.source_type_names,
                tenant_ids: vec!["Acme.Co".to_string()],
                tier: CatalogTier::Cold,
                compaction_level: 2,
                created_at_ms: ts,
                tombstoned_at_ms: None,
            })
            .await
            .unwrap();

        let mut fcfg = MultiVmFlusherConfig::new("ingest-p114-e2e", dir.path());
        fcfg.uri_base = "s3://bkt".to_string();
        fcfg.wal_enabled = false;
        let flusher =
            MultiVmIngestFlusher::open(fcfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();
        let rule = GdprErasureRule {
            rule_id: "gdpr-acme-p114".to_string(),
            tenant_id: "Acme.Co".to_string(),
            subject_values: Vec::new(),
            subject_hashes: vec![gdpr_subject_hash("acme-erase@example.com")],
            subject_lengths: vec!["acme-erase@example.com".len()],
            created_at_ms: ts + 100,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };
        let rep = flusher.gdpr_erase(rule).await.unwrap();
        assert_eq!(rep["complete"].as_bool(), Some(true), "{rep}");

        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active.len(), 1);
        assert!(
            active[0]
                .object_key
                .starts_with("segments/cold/tenant=Acme.Co/class=3002/"),
            "rewritten cold segment MUST keep exact prefix `segments/cold/tenant=Acme.Co/...`, got {}",
            active[0].object_key
        );
    }

    /// P1-15 (R2): Compactor admin HTTP retention handler:
    /// - `COMPACTOR_ADMIN_RETENTION_UPSERT_SQL` records operator provenance (`source = 'api'`,
    ///   `cold_tier_source = 'api'` when cold supplied — NEVER `'deployment'`).
    /// - `PUT /internal/storage/retention` returns `"source": "api"` and supports `cold_tier_retention_days: 0`.
    /// - `POST /internal/storage/retention/run` reloads the authoritative catalog policy BEFORE
    ///   executing retention instead of running with stale startup defaults!
    #[tokio::test]
    async fn astra_r2_p1_15_compactor_admin_retention_records_api_provenance_and_reloads_before_run() {
        use crate::storage::catalog::CompactorGcConfig;

        // 1. Assert SQL contract records `'api'` provenance (never `'deployment'` for hot!).
        let sql_lower = COMPACTOR_ADMIN_RETENTION_UPSERT_SQL.to_ascii_lowercase();
        assert!(
            sql_lower.contains("source = 'api'") && sql_lower.contains("cold_tier_source"),
            "admin retention upsert SQL must set source='api' and preserve/update cold_tier_source: {COMPACTOR_ADMIN_RETENTION_UPSERT_SQL}"
        );

        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        // Seed two 30-day-old segments: one Hot, one Cold!
        let now = now_unix_ms();
        let thirty_days_ago = now - 30 * 86_400_000;
        for (seg_id, tier) in [("seg_hot_30d", CatalogTier::Hot), ("seg_cold_30d", CatalogTier::Cold)] {
            let key = format!("segments/{seg_id}.seg");
            store.put(&key, b"stub").unwrap();
            catalog
                .register_segment(CatalogSegmentRecord {
                    segment_id: seg_id.to_string(),
                    node_id: "ingest-1".to_string(),
                    object_key: key.clone(),
                    object_uri: format!("mem://p115/{key}"),
                    format: SegmentFormat::Seg,
                    sha256: crate::storage::hex_encode(&crate::storage::sha256(b"stub")),
                    class_uid: 3002,
                    ocsf_version: OcsfVersion::V1_10,
                    min_event_time_ms: thirty_days_ago,
                    max_event_time_ms: thirty_days_ago + 1_000,
                    row_count: 1,
                    bytes: 4,
                    raw_wire_bytes: 4,
                    source_type_ids: vec![1],
                    source_type_names: std::collections::BTreeMap::new(),
                    tenant_ids: vec!["default".to_string()],
                    tier,
                    compaction_level: 0,
                    created_at_ms: thirty_days_ago,
                    tombstoned_at_ms: None,
                })
                .await
                .unwrap();
        }

        // Compactor starts with stale 365-day defaults in memory!
        let comp_scratch = tempfile::tempdir().unwrap();
        let mut comp_cfg = CompactorGcConfig::new("compactor-p115", comp_scratch.path());
        comp_cfg.retention_days = 365;
        comp_cfg.cold_tier_retention_days = Some(365);
        let compactor = Arc::new(DistributedCompactorGc::new(
            comp_cfg,
            Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            Arc::clone(&store),
        ));

        // Meanwhile, authoritative catalog policy was updated out-of-band to hot=10d, cold=0 (Forever)!
        catalog.set_retention_policy(10, Some(0), "api");

        let admin_token = "p115-admin-secret".to_string();
        let tokens = ScopedInternalTokens::from_control_token(Some(admin_token.clone()));
        let srv = serve_compactor_metrics_with_tokens_and_catalog(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&compactor),
            Some(Arc::clone(&catalog) as Arc<dyn SegmentCatalog>),
            tokens,
        )
        .await
        .unwrap();

        let client = reqwest::Client::new();

        // 2. POST /internal/storage/retention/run MUST reload authoritative policy (hot=10d, cold=0)
        //    BEFORE executing -> expires `seg_hot_30d` (older than 10d) while keeping `seg_cold_30d` (Forever)!
        let run_resp = client
            .post(format!("{}/internal/storage/retention/run", srv.base_url()))
            .header(NANO_INTERNAL_TOKEN_HEADER, &admin_token)
            .send()
            .await
            .unwrap();
        assert_eq!(run_resp.status(), reqwest::StatusCode::OK);
        let run_json: serde_json::Value = run_resp.json().await.unwrap();
        assert_eq!(
            run_json["retention_days"].as_u64(),
            Some(10),
            "manual retention run must reload authoritative hot=10d from catalog: {run_json}"
        );
        assert_eq!(
            run_json["cold_tier_retention_days"].as_u64(),
            Some(0),
            "manual retention run must reload authoritative cold=0 (forever) from catalog: {run_json}"
        );
        assert_eq!(run_json["segments_tombstoned"].as_u64(), Some(1));
        assert_eq!(compactor.effective_cold_tier_retention_days(), Some(0));

        let remaining = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].segment_id, "seg_cold_30d");

        // 3. PUT /internal/storage/retention records `source: "api"` and honors cold=0 (Forever)!
        let put_resp = client
            .put(format!("{}/internal/storage/retention", srv.base_url()))
            .header(NANO_INTERNAL_TOKEN_HEADER, &admin_token)
            .json(&serde_json::json!({
                "retention_days": 45,
                "cold_tier_retention_days": 0
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(put_resp.status(), reqwest::StatusCode::OK);
        let put_json: serde_json::Value = put_resp.json().await.unwrap();
        assert_eq!(put_json["source"].as_str(), Some("api"));
        assert_eq!(put_json["cold_tier_source"].as_str(), Some("api"));
        assert_eq!(put_json["retention_days"].as_u64(), Some(45));
        assert_eq!(put_json["cold_tier_retention_days"].as_u64(), Some(0));
        assert_eq!(compactor.effective_retention_days(), 45);
        assert_eq!(compactor.effective_cold_tier_retention_days(), Some(0));

        srv.shutdown().await;
    }

    // =========================================================================
    // Astra Round-3 Track 2 Regression Tests
    // =========================================================================

    #[tokio::test]
    async fn astra_r3_r2_01_partial_receipt_conflict_preserves_surviving_row_b_and_rejects_partial_race() {
        use crate::storage::catalog::WalFrameReceipt;
        use crate::storage::write_segment_atomic_with_sidecar;

        let base_ts = now_unix_ms();
        let day_bucket = base_ts.div_euclid(MS_PER_DAY);
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        let rec_a = make_test_record(base_ts, 3002, "row-a-precommitted", 101);
        let rec_b = make_test_record(base_ts + 10, 3002, "row-b-surviving-spill-only", 102);

        // Append frames A and B to the WAL, then cleanly truncate frame B off the WAL tail
        // so ONLY the multi-frame `.retry` spill (A+B) holds row B!
        let (t_a, t_b, wal_path) = {
            let wal = WalWriter::open(dir.path())
                .unwrap()
                .with_group_commit(Duration::ZERO, 1);
            let ta = wal.append_batch_with_token(&[rec_a.clone()]).unwrap();
            let tb = wal.append_batch_with_token(&[rec_b.clone()]).unwrap();
            assert_eq!(ta.file_seq, tb.file_seq);
            assert!(tb.frame_offset > ta.frame_offset);
            (ta, tb, wal.current_wal_path())
        };

        // Pre-commit frame A in the catalog under `oldA` with its durable WAL frame receipt!
        let old_a_path = dir.path().join("old_a.seg");
        let old_a_key =
            "segments/node=ingest-r201/day=2026-12-11/seg_01J00000000000000000000201.seg";
        let (old_a_meta, _) = write_segment_atomic_with_sidecar(
            &old_a_path,
            vec![rec_a.clone()],
            WriterConfig {
                segment_id: "seg_01J00000000000000000000201".into(),
                tenant_id: "default".into(),
                logical_path: Some(old_a_key.into()),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        let old_a_bytes = fs::read(&old_a_path).unwrap();
        let _ = fs::remove_file(&old_a_path);
        store.put(old_a_key, &old_a_bytes).unwrap();
        let old_a_rec = CatalogSegmentRecord {
            segment_id: "seg_01J00000000000000000000201".into(),
            node_id: "ingest-r201".into(),
            object_key: old_a_key.into(),
            object_uri: format!("mem://r201/{old_a_key}"),
            format: SegmentFormat::Seg,
            sha256: hex_encode(&sha256(&old_a_bytes)),
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: old_a_meta.min_event_time_ms,
            max_event_time_ms: old_a_meta.max_event_time_ms,
            row_count: 1,
            bytes: old_a_bytes.len() as u64,
            raw_wire_bytes: old_a_meta.raw_wire_bytes,
            source_type_ids: old_a_meta.source_type_ids,
            source_type_names: old_a_meta.source_type_names,
            tenant_ids: vec!["default".into()],
            tier: CatalogTier::Hot,
            compaction_level: 1,
            created_at_ms: base_ts,
            tombstoned_at_ms: None,
        };
        let receipt_a = WalFrameReceipt {
            node_id: "ingest-r201".into(),
            wal_seq: t_a.file_seq,
            frame_offset: t_a.frame_offset,
            frame_checksum: t_a.frame_checksum,
            tenant_id: "default".into(),
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            day_bucket,
            segment_id: old_a_rec.segment_id.clone(),
            created_at_ms: base_ts,
        };
        catalog
            .register_segment_with_wal_receipts(old_a_rec.clone(), &[receipt_a.clone()])
            .await
            .unwrap();

        // Plant a `.retry` spill holding BOTH A and B (`wal_refs = [t_a, t_b]`) while frame B is
        // gone from the WAL tail!
        let spill_dir = dir.path().join(WAL_DIR_NAME).join("retry_spill");
        fs::create_dir_all(&spill_dir).unwrap();
        let spill_path = spill_dir.join("000001_seg_r201_ab.retry");
        let spill_key =
            "segments/node=ingest-r201/day=2026-12-11/seg_01J00000000000000000000202.seg";
        let (spill_meta, _) = write_segment_atomic_with_sidecar(
            &spill_path,
            vec![rec_a.clone(), rec_b.clone()],
            WriterConfig {
                segment_id: "seg_01J00000000000000000000202".into(),
                tenant_id: "default".into(),
                logical_path: Some(spill_key.into()),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        let spill_bytes = fs::read(&spill_path).unwrap();
        let spill_record = CatalogSegmentRecord {
            segment_id: "seg_01J00000000000000000000202".into(),
            node_id: "ingest-r201".into(),
            object_key: spill_key.into(),
            object_uri: format!("mem://r201/{spill_key}"),
            format: SegmentFormat::Seg,
            sha256: hex_encode(&sha256(&spill_bytes)),
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: spill_meta.min_event_time_ms,
            max_event_time_ms: spill_meta.max_event_time_ms,
            row_count: 2,
            bytes: spill_bytes.len() as u64,
            raw_wire_bytes: spill_meta.raw_wire_bytes,
            source_type_ids: spill_meta.source_type_ids,
            source_type_names: spill_meta.source_type_names,
            tenant_ids: vec!["default".into()],
            tier: CatalogTier::Hot,
            compaction_level: 1,
            created_at_ms: base_ts,
            tombstoned_at_ms: None,
        };
        let meta_json = json!({
            "record": spill_record,
            "utc_day": day_bucket,
            "wal_seqs": [t_a.file_seq],
            "wal_refs": [
                [t_a.file_seq, t_a.frame_offset, t_a.frame_checksum],
                [t_b.file_seq, t_b.frame_offset, t_b.frame_checksum]
            ],
            "had_wal": true,
            "uploaded_awaiting_registration": false
        });
        fs::write(
            spill_dir.join("000001_seg_r201_ab.retry.meta.json"),
            serde_json::to_vec_pretty(&meta_json).unwrap(),
        )
        .unwrap();

        // Truncate WAL right at frame B so ONLY the spill retains B!
        let wf = fs::OpenOptions::new().write(true).open(&wal_path).unwrap();
        wf.set_len(t_b.frame_offset).unwrap();
        wf.sync_all().unwrap();

        // Part 1: Direct partial-conflict safety gate! Calling `upload_verify_and_register_recovery_segment`
        // with `receipts = [A, B]` when ONLY A is owned by an active catalog segment MUST return
        // `Err` (NOT `Ok(true)`!), clean up the unregistered fresh upload, and preserve B!
        let mut cfg = MultiVmFlusherConfig::new("ingest-r201", dir.path());
        cfg.uri_base = "mem://r201".into();
        cfg.wal_enabled = true;
        cfg.retry_backoff_ms = 0;
        let flusher_part1 =
            MultiVmIngestFlusher::open(cfg.clone(), store.clone(), catalog.clone()).unwrap();
        let mut partial_rec = spill_record.clone();
        partial_rec.segment_id = "seg_01J00000000000000000000203".into();
        partial_rec.object_key =
            "segments/node=ingest-r201/day=2026-12-11/seg_01J00000000000000000000203.seg".into();
        partial_rec.object_uri = format!("mem://r201/{}", partial_rec.object_key);
        let partial_refs = vec![
            WalBatchRef {
                file_seq: t_a.file_seq,
                frame_offset: t_a.frame_offset,
                frame_checksum: t_a.frame_checksum,
            },
            WalBatchRef {
                file_seq: t_b.file_seq,
                frame_offset: t_b.frame_offset,
                frame_checksum: t_b.frame_checksum,
            },
        ];
        let bkey: BucketKey = ("default".into(), 3002, OcsfVersion::V1_9, day_bucket);
        let mut uploaded_flag = false;
        let mut extra_rules = Vec::new();
        let mut compiled_extra = None;
        let mut gdpr_gen = BootGdprGeneration::default();
        let partial_err = flusher_part1
            .upload_verify_and_register_recovery_segment(
                &spill_bytes,
                &mut partial_rec,
                day_bucket,
                &mut uploaded_flag,
                &partial_refs,
                &bkey,
                "default",
                true,
                &mut extra_rules,
                &mut compiled_extra,
                &mut gdpr_gen,
                None,
            )
            .await
            .expect_err("R2-01: partial WAL receipt conflict (A committed, B uncommitted) MUST return Err, NEVER Ok(true)");
        assert!(
            partial_err.to_string().contains("partial WAL receipt conflict"),
            "unexpected error: {partial_err:#}"
        );
        assert!(
            matches!(store.head(&partial_rec.object_key), Err(StorageError::NotFound { .. })),
            "R2-01: unregistered fresh upload on partial receipt conflict must be cleaned up"
        );
        assert!(
            spill_path.exists(),
            "R2-01: .retry spill holding surviving row B must stay intact on disk"
        );
        drop(flusher_part1);

        // Part 2: End-to-end `recover_from_wal()` filters A out of BOTH rows AND `spill_wal_refs`
        // so ONLY B is registered! Reboot twice more -> exact 1 A + 1 B (zero lost B, zero dups)!
        let flusher1 =
            MultiVmIngestFlusher::open(cfg.clone(), store.clone(), catalog.clone()).unwrap();
        let rep1 = flusher1.recover_from_wal().await.unwrap();
        assert!(rep1.is_recovery_healthy(), "rep1={rep1:?}");
        assert_eq!(rep1.rows_flushed, 1, "must register surviving row B cleanly");
        drop(flusher1);

        for boot in 2..=3 {
            let fl = MultiVmIngestFlusher::open(cfg.clone(), store.clone(), catalog.clone()).unwrap();
            let rep = fl.recover_from_wal().await.unwrap();
            assert_eq!(rep.rows_flushed, 0, "boot {boot} must be idempotent");
        }

        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        let mut recovered_ids = Vec::new();
        for seg in &active {
            let raw = store.get_all(&seg.object_key).unwrap();
            let tmp = dir.path().join(format!("verify_{}.seg", seg.segment_id));
            fs::write(&tmp, &raw).unwrap();
            let reader = SegmentReader::open_local(&tmp).unwrap();
            for r in crate::storage::live_store::read_all_records_from_segment(&reader).unwrap() {
                recovered_ids.push(r.id);
            }
            let _ = fs::remove_file(&tmp);
        }
        recovered_ids.sort();
        let mut expected_ids = vec![rec_a.id, rec_b.id];
        expected_ids.sort();
        assert_eq!(
            recovered_ids, expected_ids,
            "R2-01: exact 1 A + 1 B required (ZERO lost B, ZERO duplicates!)"
        );
    }

    #[tokio::test]
    async fn astra_r3_r2_09_legacy_spill_recovery_bounds_prescan_id_set_regardless_of_wal_size() {
        use crate::storage::write_segment_atomic_with_sidecar;
        let base_ts = now_unix_ms();
        let day_bucket = base_ts.div_euclid(MS_PER_DAY);
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        // 1. Write 2 legacy spill rows + 2,500 unrelated WAL rows across multiple WAL frames!
        let spill_r1 = make_test_record(base_ts, 3002, "legacy-spill-row-1", 1);
        let spill_r2 = make_test_record(base_ts + 1, 3002, "legacy-spill-row-2", 2);
        let wal_seq = {
            let wal = WalWriter::open(dir.path())
                .unwrap()
                .with_group_commit(Duration::ZERO, 1);
            let mut last_seq = 0u64;
            for chunk in 0..25u64 {
                let batch: Vec<OcsfRecord> = (0..100u64)
                    .map(|j| {
                        let seq = 10_000 + chunk * 100 + j;
                        make_test_record(base_ts + 100 + seq as i64, 3002, "wal-unrelated", seq)
                    })
                    .collect();
                let tok = wal.append_batch_with_token(&batch).unwrap();
                last_seq = tok.file_seq;
            }
            last_seq
        };

        // 2. Plant a small legacy `.retry` spill (2 rows, `wal_refs = []`) alongside the large WAL.
        let spill_dir = dir.path().join(WAL_DIR_NAME).join("retry_spill");
        fs::create_dir_all(&spill_dir).unwrap();
        let spill_path = spill_dir.join("000001_seg_r209_legacy.retry");
        let spill_key =
            "segments/node=ingest-r209/day=2026-12-11/seg_01J00000000000000000000210.seg";
        let (spill_meta, _) = write_segment_atomic_with_sidecar(
            &spill_path,
            vec![spill_r1, spill_r2],
            WriterConfig {
                segment_id: "seg_01J00000000000000000000210".into(),
                tenant_id: "default".into(),
                logical_path: Some(spill_key.into()),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        let spill_bytes = fs::read(&spill_path).unwrap();
        let spill_record = CatalogSegmentRecord {
            segment_id: "seg_01J00000000000000000000210".into(),
            node_id: "ingest-r209".into(),
            object_key: spill_key.into(),
            object_uri: format!("mem://r209/{spill_key}"),
            format: SegmentFormat::Seg,
            sha256: hex_encode(&sha256(&spill_bytes)),
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: spill_meta.min_event_time_ms,
            max_event_time_ms: spill_meta.max_event_time_ms,
            row_count: 2,
            bytes: spill_bytes.len() as u64,
            raw_wire_bytes: spill_meta.raw_wire_bytes,
            source_type_ids: spill_meta.source_type_ids,
            source_type_names: spill_meta.source_type_names,
            tenant_ids: vec!["default".into()],
            tier: CatalogTier::Hot,
            compaction_level: 1,
            created_at_ms: base_ts,
            tombstoned_at_ms: None,
        };
        let meta_json = json!({
            "record": spill_record,
            "utc_day": day_bucket,
            "wal_seqs": [wal_seq],
            "wal_refs": [],
            "had_wal": true,
            "uploaded_awaiting_registration": false
        });
        fs::write(
            spill_dir.join("000001_seg_r209_legacy.retry.meta.json"),
            serde_json::to_vec_pretty(&meta_json).unwrap(),
        )
        .unwrap();

        let mut cfg = MultiVmFlusherConfig::new("ingest-r209", dir.path());
        cfg.uri_base = "mem://r209".into();
        cfg.wal_enabled = true;
        cfg.retry_backoff_ms = 0;
        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
        let rep = flusher.recover_from_wal().await.unwrap();
        assert!(rep.is_recovery_healthy(), "rep={rep:?}");
        assert!(
            flusher.last_prescan_observed_legacy_ids() <= 2,
            "R2-09: legacy prescan ID set MUST stay bounded by legacy spill row count (<= 2), got {}",
            flusher.last_prescan_observed_legacy_ids()
        );
        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        let total_rows: u64 = active.iter().map(|s| s.row_count).sum();
        assert_eq!(total_rows, 2_502, "all 2 legacy spill + 2,500 WAL rows must recover cleanly");
    }

    #[tokio::test]
    async fn astra_r3_p1_25_live_retry_spill_corruption_detected_before_upload_on_opaque_etag_store() {
        use std::sync::atomic::AtomicUsize;

        struct CountingOpaqueStore {
            inner: InMemoryObjectStore,
            fail_initial_puts: AtomicBool,
            put_attempts_after_unblock: AtomicUsize,
        }
        impl ObjectStore for CountingOpaqueStore {
            fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
                let mut m = self.inner.head(key)?;
                m.etag = format!("opaque-etag-{}", m.size);
                Ok(m)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<ObjectMeta> {
                if self.fail_initial_puts.load(Ordering::Acquire) {
                    return Err(StorageError::ObjectStore {
                        backend: "CountingOpaqueStore",
                        detail: "HTTP 503 initial outage".into(),
                    });
                }
                self.put_attempts_after_unblock
                    .fetch_add(1, Ordering::AcqRel);
                let mut m = self.inner.put(key, data)?;
                m.etag = format!("opaque-etag-{}", m.size);
                Ok(m)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> crate::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> crate::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(CountingOpaqueStore {
            inner: InMemoryObjectStore::new(),
            fail_initial_puts: AtomicBool::new(true),
            put_attempts_after_unblock: AtomicUsize::new(0),
        });
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let base_ts = now_unix_ms();

        // Force immediate disk spill (`max_retry_queue_bytes = 1`) during initial store outage.
        let mut cfg = MultiVmFlusherConfig::new("ingest-p125", dir.path());
        cfg.uri_base = "mem://p125".into();
        cfg.wal_enabled = true;
        cfg.retry_backoff_ms = 0;
        cfg.max_retry_queue_bytes = 1;

        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
        flusher
            .ingest_batch(vec![
                make_test_record(base_ts, 3002, "p125-row-1", 1),
                make_test_record(base_ts + 10, 3002, "p125-row-2", 2),
            ])
            .unwrap();
        let rep_outage = flusher.flush_ready(true).await.unwrap();
        assert_eq!(rep_outage.failed_queued_for_retry, 1);

        // Locate the live `PendingPayload::SpilledToDisk` `.retry` file and flip a byte in-place
        // (preserving exact byte length!).
        let spill_path = {
            let g = flusher.state.lock().unwrap();
            assert_eq!(g.retry_queue.len(), 1);
            match &g.retry_queue[0].payload {
                PendingPayload::SpilledToDisk { path, .. } => path.clone(),
                PendingPayload::InMemory(_) => panic!("expected live retry item to spill to disk"),
            }
        };
        let mut bytes = fs::read(&spill_path).unwrap();
        assert!(bytes.len() > 32);
        bytes[16] ^= 0xFF;
        fs::write(&spill_path, &bytes).unwrap();

        // Unblock store and drain live retry queue: SHA-256 verification MUST catch corruption
        // BEFORE issuing `store.put(...)`, leave WAL unpruned, and flag recovery unhealthy!
        store.fail_initial_puts.store(false, Ordering::Release);
        let rep_retry = flusher.flush_ready(false).await.unwrap();
        assert_eq!(rep_retry.segments_flushed, 0);
        assert_eq!(
            store.put_attempts_after_unblock.load(Ordering::Acquire),
            0,
            "P1-25: corrupted live .retry spill MUST NEVER be uploaded to object storage"
        );
        assert!(
            flusher.recovery_unhealthy_reason().is_some(),
            "P1-25: live spill corruption must surface via recovery_unhealthy_reason()"
        );
        let wal_bytes =
            crate::storage::live_store::compute_wal_dir_bytes(&dir.path().join(WAL_DIR_NAME));
        assert!(
            wal_bytes > 0,
            "P1-25: WAL MUST NOT be pruned after corrupted live spill upload rejection"
        );
    }

    #[tokio::test]
    async fn astra_r3_p0_04_post_purge_catches_racing_compaction_l1_and_routes_cold_predecessors() {
        use crate::storage::live_store::{gdpr_subject_hash, GdprErasureMode};
        use crate::storage::write_segment_atomic_with_sidecar;

        /// Catalog wrapper simulating a concurrent compaction L1 -> L2 that tombstones an L1
        /// predecessor RIGHT AS `list_active_segments` runs (after pre-purge enroll already ran!).
        struct RacingCompactionCatalog {
            inner: Arc<InMemorySegmentCatalog>,
            l1_to_tombstone: Mutex<Option<(String, i64)>>,
        }
        #[async_trait::async_trait]
        impl SegmentCatalog for RacingCompactionCatalog {
            async fn ensure_schema(&self) -> Result<()> {
                self.inner.ensure_schema().await
            }
            async fn register_segment(&self, record: CatalogSegmentRecord) -> Result<()> {
                self.inner.register_segment(record).await
            }
            async fn list_active_segments(
                &self,
                filter: &CatalogFilter,
            ) -> Result<Vec<CatalogSegmentRecord>> {
                let pending = self.l1_to_tombstone.lock().unwrap().take();
                if let Some((seg_id, ts)) = pending {
                    let _ = self.inner.tombstone_segments(&[seg_id], ts).await;
                }
                self.inner.list_active_segments(filter).await
            }
            async fn list_changes_since(
                &self,
                since_seq: u64,
            ) -> Result<crate::storage::catalog::CatalogChanges> {
                self.inner.list_changes_since(since_seq).await
            }
            async fn commit_compaction(
                &self,
                old_segment_ids: &[String],
                new_segment: CatalogSegmentRecord,
                tombstoned_at_ms: i64,
            ) -> Result<usize> {
                self.inner
                    .commit_compaction(old_segment_ids, new_segment, tombstoned_at_ms)
                    .await
            }
            async fn mark_expired_tombstones_at(
                &self,
                cutoff_max_event_time_ms: i64,
                tombstoned_at_ms: i64,
            ) -> Result<usize> {
                self.inner
                    .mark_expired_tombstones_at(cutoff_max_event_time_ms, tombstoned_at_ms)
                    .await
            }
            async fn list_reclaimable_tombstones(
                &self,
                cutoff_tombstoned_before_ms: i64,
            ) -> Result<Vec<CatalogSegmentRecord>> {
                self.inner
                    .list_reclaimable_tombstones(cutoff_tombstoned_before_ms)
                    .await
            }
            async fn delete_tombstones(&self, segment_ids: &[String]) -> Result<usize> {
                self.inner.delete_tombstones(segment_ids).await
            }
            async fn all_known_object_uris(&self) -> Result<HashSet<String>> {
                self.inner.all_known_object_uris().await
            }
            async fn all_known_object_keys(&self) -> Result<HashSet<String>> {
                self.inner.all_known_object_keys().await
            }
            async fn key_exists(&self, object_key: &str) -> Result<bool> {
                self.inner.key_exists(object_key).await
            }
            async fn try_advisory_lock_fenced(&self, holder_id: &str) -> Result<Option<u64>> {
                self.inner.try_advisory_lock_fenced(holder_id).await
            }
            async fn verify_fencing_epoch(
                &self,
                holder_id: &str,
                expected_epoch: u64,
            ) -> Result<bool> {
                self.inner
                    .verify_fencing_epoch(holder_id, expected_epoch)
                    .await
            }
            async fn commit_compaction_fenced(
                &self,
                holder_id: &str,
                expected_epoch: u64,
                old_segment_ids: &[String],
                new_segment: CatalogSegmentRecord,
                tombstoned_at_ms: i64,
            ) -> Result<usize> {
                self.inner
                    .commit_compaction_fenced(
                        holder_id,
                        expected_epoch,
                        old_segment_ids,
                        new_segment,
                        tombstoned_at_ms,
                    )
                    .await
            }
            async fn mark_expired_tombstones_fenced(
                &self,
                holder_id: &str,
                fencing_epoch: u64,
                cutoff_ms: i64,
                tombstoned_at_ms: i64,
            ) -> Result<usize> {
                self.inner
                    .mark_expired_tombstones_fenced(
                        holder_id,
                        fencing_epoch,
                        cutoff_ms,
                        tombstoned_at_ms,
                    )
                    .await
            }
            async fn delete_tombstones_fenced(
                &self,
                holder_id: &str,
                fencing_epoch: u64,
                ids: &[String],
            ) -> Result<usize> {
                self.inner
                    .delete_tombstones_fenced(holder_id, fencing_epoch, ids)
                    .await
            }
            async fn release_advisory_lock(&self, holder_id: &str) -> Result<bool> {
                self.inner.release_advisory_lock(holder_id).await
            }
            async fn tombstone_segments(
                &self,
                segment_ids: &[String],
                tombstoned_at_ms: i64,
            ) -> Result<usize> {
                self.inner
                    .tombstone_segments(segment_ids, tombstoned_at_ms)
                    .await
            }
            async fn enroll_tombstoned_predecessors_for_gdpr(
                &self,
                tenant_id: &str,
                job_id: &str,
            ) -> Result<usize> {
                self.inner
                    .enroll_tombstoned_predecessors_for_gdpr(tenant_id, job_id)
                    .await
            }
            async fn list_pending_gdpr_deletes(
                &self,
                tenant_id: &str,
            ) -> Result<Vec<crate::storage::catalog::PendingGdprDelete>> {
                self.inner.list_pending_gdpr_deletes(tenant_id).await
            }
            async fn remove_pending_gdpr_delete(
                &self,
                tenant_id: &str,
                object_key: &str,
                bucket_tier: CatalogTier,
            ) -> Result<bool> {
                self.inner
                    .remove_pending_gdpr_delete(tenant_id, object_key, bucket_tier)
                    .await
            }
            async fn delete_tombstoned_rows_for_object_key(
                &self,
                object_key: &str,
                bucket_tier: CatalogTier,
            ) -> Result<usize> {
                self.inner
                    .delete_tombstoned_rows_for_object_key(object_key, bucket_tier)
                    .await
            }
            async fn filter_active_object_keys(
                &self,
                keys: &[String],
            ) -> Result<HashSet<String>> {
                self.inner.filter_active_object_keys(keys).await
            }
            async fn try_advisory_lock_for_key_fenced(
                &self,
                lock_key: i64,
                holder_id: &str,
            ) -> Result<Option<u64>> {
                self.inner
                    .try_advisory_lock_for_key_fenced(lock_key, holder_id)
                    .await
            }
            async fn release_advisory_lock_for_key(
                &self,
                lock_key: i64,
                holder_id: &str,
            ) -> Result<bool> {
                self.inner
                    .release_advisory_lock_for_key(lock_key, holder_id)
                    .await
            }
            async fn prevalence_erasure_generation(&self, namespace: &str) -> Result<u64> {
                self.inner.prevalence_erasure_generation(namespace).await
            }
            async fn bump_prevalence_erasure_generation(&self, namespace: &str) -> Result<u64> {
                self.inner.bump_prevalence_erasure_generation(namespace).await
            }
        }

        let hot_store = Arc::new(InMemoryObjectStore::new());
        let cold_store = Arc::new(InMemoryObjectStore::new());
        let base_catalog = Arc::new(InMemorySegmentCatalog::new());
        let dir = tempfile::tempdir().unwrap();
        let now = now_unix_ms();

        let subject = "p004-r3-erased@example.com";
        let mut r_subj = make_test_record(now, 3002, subject, 1);
        r_subj.payload["actor"] = serde_json::json!({ "user": { "email_addr": subject } });

        // 1. Seed a hot L1 segment (currently ACTIVE; will be tombstoned mid-GDPR by racing compaction!)
        let l1_key = "segments/node=ing-p004/day=2026-12-11/seg_01J00000000000000000000220.seg";
        let l1_path = dir.path().join("l1_race.seg");
        let (l1_meta, _) = write_segment_atomic_with_sidecar(
            &l1_path,
            vec![r_subj.clone()],
            WriterConfig {
                segment_id: "seg_01J00000000000000000000220".into(),
                tenant_id: "default".into(),
                logical_path: Some(l1_key.into()),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        let l1_bytes = fs::read(&l1_path).unwrap();
        let _ = fs::remove_file(&l1_path);
        hot_store.put(l1_key, &l1_bytes).unwrap();
        base_catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_01J00000000000000000000220".into(),
                node_id: "ing-p004".into(),
                object_key: l1_key.into(),
                object_uri: format!("mem://hot/{l1_key}"),
                format: SegmentFormat::Seg,
                sha256: hex_encode(&sha256(&l1_bytes)),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: l1_meta.min_event_time_ms,
                max_event_time_ms: l1_meta.max_event_time_ms,
                row_count: 1,
                bytes: l1_bytes.len() as u64,
                raw_wire_bytes: l1_meta.raw_wire_bytes,
                source_type_ids: l1_meta.source_type_ids.clone(),
                source_type_names: l1_meta.source_type_names.clone(),
                tenant_ids: vec!["default".into()],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: now,
                tombstoned_at_ms: None,
            })
            .await
            .unwrap();

        // 2. Seed a tombstoned Cold predecessor living ONLY in `cold_store` (absent from `hot_store`!)
        let cold_pred_key =
            "segments/cold/tenant=default/class=3002/day=2026-12-11/cold_01J00000000000000000000221.seg";
        cold_store.put(cold_pred_key, &l1_bytes).unwrap();
        base_catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "cold_01J00000000000000000000221".into(),
                node_id: "compactor".into(),
                object_key: cold_pred_key.into(),
                object_uri: format!("mem://cold/{cold_pred_key}"),
                format: SegmentFormat::Seg,
                sha256: hex_encode(&sha256(&l1_bytes)),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: l1_meta.min_event_time_ms,
                max_event_time_ms: l1_meta.max_event_time_ms,
                row_count: 1,
                bytes: l1_bytes.len() as u64,
                raw_wire_bytes: l1_meta.raw_wire_bytes,
                source_type_ids: l1_meta.source_type_ids.clone(),
                source_type_names: l1_meta.source_type_names.clone(),
                tenant_ids: vec!["default".into()],
                tier: CatalogTier::Cold,
                compaction_level: 2,
                created_at_ms: now,
                tombstoned_at_ms: Some(now - 5_000),
            })
            .await
            .unwrap();

        let racing_cat = Arc::new(RacingCompactionCatalog {
            inner: Arc::clone(&base_catalog),
            l1_to_tombstone: Mutex::new(Some(("seg_01J00000000000000000000220".into(), now))),
        });

        let mut cfg = MultiVmFlusherConfig::new("ing-p004", dir.path());
        cfg.uri_base = "mem://hot".into();
        cfg.wal_enabled = false;
        let flusher = MultiVmIngestFlusher::open(cfg, hot_store.clone(), racing_cat)
            .unwrap()
            .with_cold_store(cold_store.clone());

        let rule = GdprErasureRule {
            rule_id: "gdpr-r3-p004-race".into(),
            tenant_id: "default".into(),
            subject_values: Vec::new(),
            subject_hashes: vec![gdpr_subject_hash(subject)],
            subject_lengths: vec![subject.len()],
            created_at_ms: now + 100,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };
        let res = flusher.gdpr_erase(rule).await.unwrap();
        assert_eq!(res["complete"], Value::Bool(true), "gdpr_erase result: {res}");
        assert!(
            matches!(hot_store.head(l1_key), Err(StorageError::NotFound { .. })),
            "P0-04: post-purge second enroll+drain MUST catch & delete racing compaction L1 tombstone!"
        );
        assert!(
            matches!(cold_store.head(cold_pred_key), Err(StorageError::NotFound { .. })),
            "P0-04: CatalogTier::Cold predecessor MUST be routed to & deleted from separate cold_store!"
        );
    }

    #[test]
    fn astra_r3_p1_14_nested_cold_prefix_preserves_full_storage_root_and_rejects_escape() {
        let now = 1_766_800_000_000i64;
        let ulid = "01J00000000000000000000230";

        let mk_rec = |key: &str, tier: CatalogTier| CatalogSegmentRecord {
            segment_id: "seg_01J00000000000000000000229".into(),
            node_id: "ing-1".into(),
            object_key: key.into(),
            object_uri: format!("s3://b/{key}"),
            format: SegmentFormat::Seg,
            sha256: "a".repeat(64),
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: now,
            max_event_time_ms: now,
            row_count: 1,
            bytes: 128,
            raw_wire_bytes: 256,
            source_type_ids: vec![1],
            source_type_names: BTreeMap::new(),
            tenant_ids: vec!["Acme.Co".into()],
            tier,
            compaction_level: 1,
            created_at_ms: now,
            tombstoned_at_ms: None,
        };

        // 1. Nested cold prefix `prod/cold/segments/cold/tenant=Acme.Co/...` preserves FULL
        //    `prod/cold/segments/` storage root (both with explicit prefix and empty prefix)!
        let cold_nested = mk_rec(
            "prod/cold/segments/cold/tenant=Acme.Co/class=1007/day=2026-11-27/seg_01J00000000000000000000229.seg",
            CatalogTier::Cold,
        );
        for pfx in ["prod/cold/segments", "prod/cold", ""] {
            let rewritten = build_rewrite_object_key(
                &cold_nested,
                pfx,
                "ing-1",
                "Acme.Co",
                now,
                ulid,
                1007,
                SegmentFormat::Seg,
            );
            assert!(
                rewritten.starts_with("prod/cold/segments/cold/tenant=Acme.Co/class=1007/day="),
                "P1-14 (pfx={pfx:?}): expected full root preserved, got {rewritten:?}"
            );
            verify_rewrite_key_preserves_source_context_with_prefix(&cold_nested, pfx, &rewritten)
                .unwrap();
        }
        // Escaped key dropping `/segments` MUST be rejected!
        let escaped =
            "prod/cold/tenant=Acme.Co/class=1007/day=2026-11-27/seg_ing-1_01J00000000000000000000230_c1007.seg";
        assert!(
            verify_rewrite_key_preserves_source_context_with_prefix(
                &cold_nested,
                "prod/cold/segments",
                escaped
            )
            .is_err(),
            "P1-14: escaped key dropping storage prefix must fail verification"
        );

        // 2. Hot segment under `prod/cold/segments/node=ing-1/...` stays Hot (NEVER classified
        //    as Cold and NEVER duplicated into `segments/segments/`)!
        let hot_nested = mk_rec(
            "prod/cold/segments/node=ing-1/day=2026-11-27/seg_01J00000000000000000000229.seg",
            CatalogTier::Hot,
        );
        for pfx in ["prod/cold/segments", "prod/cold", ""] {
            let rewritten = build_rewrite_object_key(
                &hot_nested,
                pfx,
                "ing-1",
                "default",
                now,
                ulid,
                1007,
                SegmentFormat::Seg,
            );
            assert!(
                rewritten.starts_with("prod/cold/segments/node=ing-1/day="),
                "P1-14 hot nested (pfx={pfx:?}): unexpected key {rewritten:?}"
            );
            assert!(!rewritten.contains("/segments/segments/"));
            verify_rewrite_key_preserves_source_context_with_prefix(&hot_nested, pfx, &rewritten)
                .unwrap();
        }
    }

    #[tokio::test]
    async fn astra_r3_p0_09_parquet_scratch_blocks_gdpr_complete_and_p0_06_absent_snap_marker() {
        use crate::storage::live_store::{gdpr_subject_hash, GdprErasureMode};

        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let dir = tempfile::tempdir().unwrap();
        let now = now_unix_ms();

        let subject = "scratch-leak-p009@example.com";
        let scratch_dir = dir.path().join(".parquet_scratch");
        fs::create_dir_all(&scratch_dir).unwrap();
        let scratch_file = scratch_dir.join("leftover.parquet");
        fs::write(&scratch_file, format!("residual pii {subject}").as_bytes()).unwrap();

        let mut cfg = MultiVmFlusherConfig::new("ing-p009-p006", dir.path());
        cfg.uri_base = "mem://p009".into();
        cfg.wal_enabled = false;
        let flusher =
            MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();

        let rule = GdprErasureRule {
            rule_id: "gdpr-r3-p009-p006".into(),
            tenant_id: "default".into(),
            subject_values: vec![subject.into()],
            subject_hashes: vec![gdpr_subject_hash(subject)],
            subject_lengths: vec![subject.len()],
            created_at_ms: now,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };

        // 1. P0-09: Leftover `.parquet_scratch` file containing erased subject MUST block `complete: true`!
        let res_dirty = flusher.gdpr_erase(rule.clone()).await.unwrap();
        assert_eq!(
            res_dirty["complete"],
            Value::Bool(false),
            "P0-09: leftover .parquet_scratch file containing erased PII must block complete=true: {res_dirty}"
        );

        // 2. P0-06: Even though NO `.snap` existed before GDPR erase, GDPR MUST have written an
        //    empty scrubbed `.snap` marker + `prevalence.gen` so a stale leader calling
        //    `put_if_match(&snap_key, ..., None)` gets `CasConflict`!
        let snap_key = resolve_prevalence_snapshot_object_key(&flusher.cfg.key_prefix);
        assert!(
            store.head(&snap_key).is_ok(),
            "P0-06: GDPR erase must write an empty scrubbed .snap marker when .snap was absent"
        );
        let stale_put = store.put_if_match(&snap_key, b"stale-leader-snap", None);
        assert!(
            matches!(stale_put, Err(StorageError::CasConflict { .. })),
            "P0-06: stale leader put_if_absent on .snap MUST be blocked by GDPR scrubbed marker, got {stale_put:?}"
        );

        // 3. Removing the scratch residue allows GDPR verification to succeed cleanly!
        fs::remove_file(&scratch_file).unwrap();
        let res_clean = flusher.gdpr_erase(rule).await.unwrap();
        assert_eq!(
            res_clean["complete"],
            Value::Bool(true),
            "after cleaning .parquet_scratch, gdpr_erase must complete cleanly: {res_clean}"
        );
    }

    #[tokio::test]
    async fn astra_r3_new_p1_01_legacy_spill_put_retry_preserves_deterministic_identity() {
        use crate::storage::write_segment_atomic_with_sidecar;
        let base_ts = now_unix_ms();
        let day_bucket = base_ts.div_euclid(MS_PER_DAY);
        let dir = tempfile::tempdir().unwrap();
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        struct FailFirstPutRecordKeysStore {
            inner: InMemoryObjectStore,
            fail_once: AtomicBool,
            attempted_keys: Mutex<Vec<String>>,
        }
        impl ObjectStore for FailFirstPutRecordKeysStore {
            fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<ObjectMeta> {
                self.attempted_keys.lock().unwrap().push(key.to_string());
                if self.fail_once.swap(false, Ordering::AcqRel) {
                    return Err(StorageError::ObjectStore {
                        backend: "FailFirstPutRecordKeysStore",
                        detail: "HTTP 503 injected PUT retry failure".into(),
                    });
                }
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> crate::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> crate::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let store = Arc::new(FailFirstPutRecordKeysStore {
            inner: InMemoryObjectStore::new(),
            fail_once: AtomicBool::new(true),
            attempted_keys: Mutex::new(Vec::new()),
        });

        let spill_dir = dir.path().join(WAL_DIR_NAME).join("retry_spill");
        fs::create_dir_all(&spill_dir).unwrap();
        let spill_path = spill_dir.join("000001_seg_np101_legacy.retry");
        let orig_key =
            "segments/node=ingest-np101/day=2026-12-11/seg_01J00000000000000000000240.seg";
        let rec = make_test_record(base_ts, 3002, "np101-legacy-row", 1);
        let (spill_meta, _) = write_segment_atomic_with_sidecar(
            &spill_path,
            vec![rec],
            WriterConfig {
                segment_id: "seg_01J00000000000000000000240".into(),
                tenant_id: "default".into(),
                logical_path: Some(orig_key.into()),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        let spill_bytes = fs::read(&spill_path).unwrap();
        let spill_record = CatalogSegmentRecord {
            segment_id: "seg_01J00000000000000000000240".into(),
            node_id: "ingest-np101".into(),
            object_key: orig_key.into(),
            object_uri: format!("mem://np101/{orig_key}"),
            format: SegmentFormat::Seg,
            sha256: hex_encode(&sha256(&spill_bytes)),
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: spill_meta.min_event_time_ms,
            max_event_time_ms: spill_meta.max_event_time_ms,
            row_count: 1,
            bytes: spill_bytes.len() as u64,
            raw_wire_bytes: spill_meta.raw_wire_bytes,
            source_type_ids: spill_meta.source_type_ids,
            source_type_names: spill_meta.source_type_names,
            tenant_ids: vec!["default".into()],
            tier: CatalogTier::Hot,
            compaction_level: 1,
            created_at_ms: base_ts,
            tombstoned_at_ms: None,
        };
        let meta_json = json!({
            "record": spill_record,
            "utc_day": day_bucket,
            "wal_seqs": [],
            "wal_refs": [],
            "had_wal": false,
            "uploaded_awaiting_registration": false
        });
        fs::write(
            spill_dir.join("000001_seg_np101_legacy.retry.meta.json"),
            serde_json::to_vec_pretty(&meta_json).unwrap(),
        )
        .unwrap();

        let mut cfg = MultiVmFlusherConfig::new("ingest-np101", dir.path());
        cfg.uri_base = "mem://np101".into();
        cfg.wal_enabled = false;
        cfg.retry_backoff_ms = 0;

        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
        let rep = flusher.recover_from_wal().await.unwrap();
        assert_eq!(rep.rows_flushed, 1);

        let keys = store.attempted_keys.lock().unwrap().clone();
        assert_eq!(
            keys.len(),
            2,
            "expected exactly 2 PUT attempts (initial failure + retry), got {keys:?}"
        );
        assert_eq!(
            keys[0], keys[1],
            "NEW-P1-01: legacy spill PUT retry MUST preserve identical deterministic spillrec_* object key!"
        );
        assert!(
            keys[0].contains("spillrec_"),
            "legacy spill key must use deterministic spillrec_ tag: {:?}",
            keys[0]
        );
    }

    #[tokio::test]
    async fn entity_directory_multivm_sync_loop_fast_lane_dhcp_and_gdpr_anti_resurrection() {
        let dir = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let now_ms = now_unix_ms();

        let mut fcfg = MultiVmFlusherConfig::new("ingest-ed-1", dir.path());
        fcfg.key_prefix = "prod".into();
        fcfg.uri_base = "mem://ed-test".into();
        fcfg.wal_enabled = false;
        fcfg.flush_rows = 100;
        let flusher =
            MultiVmIngestFlusher::open(fcfg, store.clone(), catalog.clone()).unwrap();

        let dana_sid = "S-1-5-21-9-8-7-500";
        let bob_sid = "S-1-5-21-9-8-7-501";

        let mk_rec = |ts: i64, class_uid: u32, rand: u64, payload: Value| {
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: crate::types::mint_uuidv8(ts, class_uid, 1, rand),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 12,
                source_type: "dhcp_and_auth".into(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

        // 1. Ingest DHCP (class 4004 -> fast-lane `.idl` delta!) + 2 Auth segments (class 3002).
        flusher
            .ingest_batch(vec![mk_rec(
                now_ms - 5_000,
                4004,
                1,
                json!({
                    "class_uid": 4004,
                    "category_uid": 4,
                    "activity_id": 5,
                    "src_endpoint": {
                        "ip": "10.50.60.70",
                        "hostname": "laptop-dana"
                    },
                    "actor": { "user": { "name": "dana" } },
                    "raw_data": "dhcp dana"
                }),
            )])
            .unwrap();
        flusher.flush_ready(true).await.unwrap();

        let delta_prefix = entity_dir_delta_prefix("prod");
        let dhcp_deltas: Vec<String> = store
            .list_prefix(&delta_prefix)
            .unwrap()
            .into_iter()
            .filter(|o| o.key.ends_with(".idl"))
            .map(|o| o.key)
            .collect();
        assert_eq!(
            dhcp_deltas.len(),
            1,
            "MultiVmIngestFlusher must emit fast-lane DHCP .idl delta on class_uid == 4004 flush"
        );

        // Also ingest 2 Auth L1 segments so compactor merges L1->L2 with Dana + Bob SIDs.
        for (idx, (sid, uname)) in [(dana_sid, "dana"), (bob_sid, "bob")].into_iter().enumerate() {
            flusher
                .ingest_batch(vec![mk_rec(
                    now_ms - 4_000 + (idx as i64) * 50,
                    3002,
                    10 + idx as u64,
                    json!({
                        "class_uid": 3002,
                        "category_uid": 3,
                        "activity_id": 1,
                        "user": { "uid": sid, "name": uname },
                        "raw_data": format!("auth {uname}")
                    }),
                )])
                .unwrap();
            flusher.flush_ready(true).await.unwrap();
        }

        // 2. Run leader Compactor: folds L1->L2 + fast-lane DHCP `.idl` delta and publishes `entity_dir.snap`!
        let mut ccfg = crate::storage::catalog::CompactorGcConfig::new("comp-ed-mvm", scratch.path())
            .with_orphan_sweep_interval_secs(3_600);
        ccfg.object_prefix = "prod".into();
        ccfg.min_segments_to_compact = 2;
        ccfg.prevalence_enabled = false;
        ccfg.prevalence_upload_interval_secs = 0;
        ccfg.otel_gc_enabled = false;
        let compactor = DistributedCompactorGc::new(ccfg, catalog.clone(), store.clone());

        let rep1 = compactor.run_cycle(now_ms).await.unwrap();
        assert_eq!(rep1.entity_directory_snapshots_uploaded, 1);

        // 3. EntityDirectorySyncLoop syncs `entity_dir.snap` into IngestEnricher (and short-circuits on unchanged ETag).
        let enricher = Arc::new(IngestEnricher::new_empty());
        let sync_loop = EntityDirectorySyncLoop::new(
            store.clone(),
            "prod",
            Duration::from_millis(50),
        );
        let out1 = sync_loop
            .sync_once_into_enricher(Arc::clone(&enricher))
            .await
            .unwrap();
        assert!(matches!(out1, EntityDirectorySyncOutcome::Updated { .. }));
        let ed1 = enricher.entity_directory_snapshot().unwrap();
        assert_eq!(
            ed1.lookup_sid("default", dana_sid).map(|r| r.username),
            Some("dana".into())
        );
        assert_eq!(
            ed1.lookup_sid("default", bob_sid).map(|r| r.username),
            Some("bob".into())
        );
        assert!(matches!(
            ed1.lookup_ip_at("default", "10.50.60.70", now_ms - 4_000, 86_400_000, None),
            crate::storage::entity_directory::EntityIpLookupResult::Hit(ref lease)
                if lease.hostname.as_deref() == Some("laptop-dana")
        ));

        let out2 = sync_loop
            .sync_once_into_enricher(Arc::clone(&enricher))
            .await
            .unwrap();
        assert!(
            matches!(out2, EntityDirectorySyncOutcome::Unchanged { .. }),
            "second poll with unchanged ETag must short-circuit without re-decoding"
        );

        // 4. Plant a pre-scrub `.idl` delta and execute Multi-VM GDPR Art. 17 erasure for Dana!
        let stale_delta_key = entity_dir_delta_key("prod", 0, "l2_stale_dana");
        store.put(&stale_delta_key, b"stale-delta-bytes").unwrap();

        let erase_res = flusher
            .gdpr_erase(GdprErasureRule {
                rule_id: "mvm-ed-gdpr-dana".into(),
                tenant_id: "default".into(),
                mode: crate::storage::live_store::GdprErasureMode::DropMatchingRows,
                subject_values: vec![
                    "dana".into(),
                    "laptop-dana".into(),
                    "10.50.60.70".into(),
                ],
                subject_hashes: Vec::new(),
                subject_lengths: Vec::new(),
                created_at_ms: now_ms + 500,
                subject_hash_alg: None,
            })
            .await
            .unwrap();
        assert_eq!(
            erase_res["complete"].as_bool(),
            Some(true),
            "Multi-VM GDPR erase must complete cleanly: {erase_res}"
        );

        let ed_key = entity_dir_object_key("prod");
        let ed_ns = crate::storage::catalog::normalize_prevalence_namespace(&ed_key);
        assert_eq!(
            catalog.prevalence_erasure_generation(&ed_ns).await.unwrap(),
            1,
            "GDPR erase must bump durable erasure generation for entity_dir.snap"
        );
        let gen_marker = store
            .get_all(&crate::storage::entity_directory::entity_dir_gen_marker_key("prod"))
            .unwrap();
        assert_eq!(std::str::from_utf8(&gen_marker).unwrap().trim(), "1");
        assert!(
            store
                .list_prefix(&delta_prefix)
                .unwrap()
                .into_iter()
                .filter(|o| o.key.ends_with(".idl"))
                .count()
                == 0,
            "GDPR erase must wipe ALL entity_directory/delta/*.idl objects fail-closed"
        );

        // 5. Anti-resurrection: stale compactor (whose in-memory builder still held gen 0 + Dana)
        //    runs another cycle -> MUST detect generation advance, reload scrubbed snapshot, and
        //    NEVER resurrect Dana!
        let _ = compactor.run_cycle(now_ms + 2_000).await.unwrap();
        let after_comp_snap =
            decode_entity_directory_snapshot_bytes(&store.get_all(&ed_key).unwrap()).unwrap();
        assert!(
            after_comp_snap.lookup_sid("default", dana_sid).is_none(),
            "stale compactor MUST NOT resurrect erased Dana after GDPR scrub"
        );
        assert!(
            matches!(
                after_comp_snap.lookup_ip_at("default", "10.50.60.70", now_ms - 4_000, 86_400_000, None),
                crate::storage::entity_directory::EntityIpLookupResult::Miss { .. }
            ),
            "stale compactor MUST NOT resurrect erased DHCP IP lease after GDPR scrub"
        );
        assert_eq!(
            after_comp_snap
                .lookup_sid("default", bob_sid)
                .map(|r| r.username),
            Some("bob".into()),
            "unaffected Bob must remain preserved after GDPR scrub and compactor reload"
        );

        // 6. Verify `EntityDirectorySyncLoop::spawn_blocking` picks up the scrubbed snapshot and
        //    shuts down cleanly via `AtomicBool`!
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let jh = sync_loop.clone().spawn_blocking(Arc::clone(&enricher), Arc::clone(&stop));
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Some(cur) = enricher.entity_directory_snapshot() {
                if cur.lookup_sid("default", dana_sid).is_none() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop.store(true, Ordering::Release);
        let final_state = jh.join().unwrap();
        assert!(final_state.syncs_applied >= 2);
        let final_ed = enricher.entity_directory_snapshot().unwrap();
        assert!(final_ed.lookup_sid("default", dana_sid).is_none());
        assert_eq!(
            final_ed.lookup_sid("default", bob_sid).map(|r| r.username),
            Some("bob".into())
        );
    }

    #[test]
    fn p1_11_sync_remembers_failed_etag_until_new_snapshot_published() {
        let store = InMemoryObjectStore::new();
        let ed_key = entity_dir_object_key("prod");
        // Upload unreadable garbage snapshot
        store.put(&ed_key, b"CORRUPT_NOT_ZSTD").unwrap();

        let mut state = EntityDirectorySyncState::default();
        let mut applied = 0usize;

        // First poll fails decode and remembers `last_failed_etag`.
        assert!(sync_entity_directory_snapshot_once(&store, "prod", &mut state, |_| {
            applied += 1;
        })
        .is_err());
        assert!(state.last_failed_etag.is_some());
        assert_eq!(applied, 0);

        // Second poll with identical ETag short-circuits as Unchanged without re-downloading!
        let second = sync_entity_directory_snapshot_once(&store, "prod", &mut state, |_| {
            applied += 1;
        })
        .unwrap();
        assert!(matches!(second, EntityDirectorySyncOutcome::Unchanged { .. }));
        assert_eq!(state.syncs_skipped_failed, 1);

        // Publishing a new valid snapshot changes the ETag -> clears `last_failed_etag` and applies!
        let mut b = crate::storage::entity_directory::EntityDirectoryBuilder::new(30);
        b.fold_sidecar(&crate::storage::entity_directory::SegmentIdentitySidecar {
            segment_id: "seg-ok".into(),
            tenant_id: "default".into(),
            min_event_time_ms: 1_797_200_000_000,
            max_event_time_ms: 1_797_200_000_000,
            source_type_names: std::collections::BTreeMap::from([(1u16, "edr".into())]),
            sid_bindings: vec![],
            sensor_bindings: vec![
                crate::storage::entity_directory::IdentitySensorObservation {
                    sensor_id: "aid-recovered".into(),
                    hostname: "HOST-RECOVERED".into(),
                    fqdn: None,
                    os_name: None,
                    source_type_id: 1,
                    observed_at_ms: 1_797_200_000_000,
                },
            ],
            ip_intervals: vec![],
        });
        let snap = b.build_snapshot(1_797_200_001_000, 0, "rev-recovered".into());
        let bytes = encode_entity_directory_snapshot_bytes(&snap).unwrap();
        store.put(&ed_key, &bytes).unwrap();

        let third = sync_entity_directory_snapshot_once(&store, "prod", &mut state, |_| {
            applied += 1;
        })
        .unwrap();
        assert!(matches!(third, EntityDirectorySyncOutcome::Updated { .. }));
        assert!(state.last_failed_etag.is_none());
        assert_eq!(applied, 1);
    }

    #[test]
    fn multivm_reparse_skips_direct_ocsf_base_events_even_when_parser_or_pipeline_exists() {
        let registry = crate::ingest::ParserRegistry::new();
        let vrl = ".class_uid = 4001\n.category_uid = 4\n.activity_id = 1\n.type_uid = 400101";
        registry.hot_swap_compiled_parser_with_metadata(
            "vendor_x_ocsf",
            crate::ingest::registry::compile_vrl(vrl).unwrap(),
            vrl.len(),
            "1.10.0",
            &["vendor_x".to_string()],
            None,
            crate::ingest::HotSwapParserMetadata {
                tenant_scope: Some("acme".to_string()),
                ..Default::default()
            },
        );
        let ts = 1_797_700_000_000i64;
        let orig_payload = serde_json::json!({
            "class_uid": 0,
            "category_uid": 0,
            "activity_id": 0,
            "type_uid": 0,
            "severity_id": 3,
            "time": ts,
            "device": { "hostname": "edge-01" },
            "metadata": { "version": "1.10.0", "log_source": "vendor_x" },
            "message": "direct base event",
            "unmapped": {
                "vendor_tag": "KEEPME",
                "_nano_direct_ocsf": true
            }
        });
        let orig = OcsfRecord {
            id: crate::types::mint_uuidv8(ts, 0, 0, 123),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 0,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: crate::ingest::deterministic_source_type_id("vendor_x"),
            source_type: "vendor_x".to_string(),
            payload: orig_payload.clone(),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };
        let opts = ReparseOptions {
            source_type: Some("vendor_x".to_string()),
            class_uid: Some(0),
            tenant_id: Some("acme".to_string()),
            ..Default::default()
        };
        let (out, changed, reclassified, dry_matching) =
            reparse_single_record(orig, &registry, "acme", Some("vendor_x"), &opts);
        assert!(!changed, "direct OCSF Base Event must not be modified by Multi-VM reparse");
        assert!(!reclassified);
        assert!(!dry_matching, "direct OCSF Base Event must not count as dry-run unparsed match");
        assert_eq!(out.class_uid, 0);
        assert_eq!(out.event_time_ms, ts);
        assert_eq!(out.payload, orig_payload);
    }

    #[tokio::test]
    async fn rc3_ws3_multivm_gdpr_erasure_purges_mixed_case_acme_segment_for_lowercase_rule() {
        let tmp = tempfile::tempdir().unwrap();
        let scratch_dir = tmp.path().join("scratch");
        std::fs::create_dir_all(&scratch_dir).unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let base_ts = 1_765_600_000_000i64;

        let mk_rec = |seq: u64, email: &str| OcsfRecord {
            id: crate::types::mint_uuidv8(base_ts + seq as i64 * 100, 1007, 1, seq),
            event_time_ms: base_ts + seq as i64 * 100,
            ingest_time_ms: base_ts + seq as i64 * 100,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "sysmon".to_string(),
            payload: serde_json::json!({
                "class_uid": 1007,
                "actor": { "user": { "email_addr": email } }
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };

        let (bytes, meta) = SegmentWriter::write_to_vec(
            vec![
                mk_rec(1, "erase-mvm@acme.test"),
                mk_rec(2, "keep-mvm@acme.test"),
            ],
            WriterConfig {
                segment_id: "rc3_mvm_gdpr_acme".to_string(),
                tenant_id: "Acme".to_string(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        let sha = hex_encode(&sha256(&bytes));
        let key = "segments/node=ing/day=2026-12-20/rc3_mvm_gdpr_acme.seg";
        store.put(key, &bytes).unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "rc3_mvm_gdpr_acme".to_string(),
                node_id: "ing".to_string(),
                object_key: key.to_string(),
                object_uri: format!("mem://{key}"),
                format: SegmentFormat::Seg,
                sha256: sha,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: 2,
                bytes: bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: vec![1],
                source_type_names: std::collections::BTreeMap::from([(1, "sysmon".to_string())]),
                tenant_ids: vec!["Acme".to_string()],
                tier: CatalogTier::Hot,
                compaction_level: 0,
                created_at_ms: base_ts,
                tombstoned_at_ms: None,
            })
            .await
            .unwrap();

        let rule = GdprErasureRule {
            rule_id: "rc3-mvm-mixed-case".to_string(),
            tenant_id: "acme".to_string(),
            subject_values: vec!["erase-mvm@acme.test".to_string()],
            subject_hashes: Vec::new(),
            subject_lengths: Vec::new(),
            created_at_ms: base_ts + 60_000,
            mode: crate::storage::GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };
        let target = GdprCatalogRewriteTarget {
            node_id: "ing",
            key_prefix: "segments",
            uri_base: "mem://",
            scratch_dir: &scratch_dir,
        };
        let mut report = GdprPurgeReport::default();
        purge_gdpr_catalog_segments(store.as_ref(), catalog.as_ref(), &target, &[rule], &mut report)
            .await;

        assert!(
            report.errors.is_empty(),
            "Multi-VM GDPR purge must succeed with zero errors: {:?}",
            report.errors
        );
        assert_eq!(report.segments_scanned, 1, "mixed-case 'Acme' catalog segment MUST be scanned");
        assert_eq!(report.segments_rewritten, 1, "mixed-case 'Acme' catalog segment MUST be rewritten");
        assert_eq!(report.rows_dropped, 1, "matching PII row MUST be dropped from Multi-VM catalog segment");

        let active = catalog
            .list_active_segments(&CatalogFilter {
                tenant_id: Some("acme".to_string()),
                ..CatalogFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].row_count, 1);
    }

    #[tokio::test]
    async fn review_lane1_gdpr_retry_item_scrub_rebuilds_behavior_delta_for_kept_rows() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let local_dir = tempfile::tempdir().unwrap();
        let scratch_dir = tempfile::tempdir().unwrap();
        let mut fcfg = MultiVmFlusherConfig::new("ing-retry-bhd", local_dir.path());
        fcfg.uri_base = "mem://".into();
        let flusher = MultiVmIngestFlusher::open(fcfg, store, catalog).unwrap();

        let base_ts = 1_776_000_000_000i64;
        let erased = OcsfRecord {
            id: crate::types::mint_uuidv8(base_ts, 3002, 1, 1),
            event_time_ms: base_ts,
            ingest_time_ms: base_ts,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "okta".into(),
            payload: serde_json::json!({
                "class_uid": 3002,
                "status_id": 1,
                "user": {"name": "erased-retry@acme.test"},
                "src_endpoint": {"ip": "198.51.100.1", "autonomous_system": {"number": 15169}}
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };
        let kept = OcsfRecord {
            id: crate::types::mint_uuidv8(base_ts + 1_000, 3002, 1, 2),
            event_time_ms: base_ts + 1_000,
            ingest_time_ms: base_ts + 1_000,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "okta".into(),
            payload: serde_json::json!({
                "class_uid": 3002,
                "status_id": 1,
                "user": {"name": "survivor-retry@acme.test"},
                "src_endpoint": {"ip": "198.51.100.2", "autonomous_system": {"number": 13335}}
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };
        let wcfg = WriterConfig {
            segment_id: "seg-retry-bhd".into(),
            tenant_id: "acme".into(),
            ..WriterConfig::default()
        };
        let (seg_bytes, meta) =
            SegmentWriter::write_to_vec(vec![erased.clone(), kept.clone()], wcfg).unwrap();
        let orig_bhd = crate::storage::behavior_ledger::build_behavior_delta_from_records(
            "seg-retry-bhd",
            "acme",
            &[erased, kept],
            crate::sizing::resolved_behavior_ledger_budget(),
            3,
            false,
        );
        let mut item = PendingUpload {
            payload: PendingPayload::InMemory(seg_bytes.clone()),
            record: CatalogSegmentRecord {
                segment_id: "seg-retry-bhd".into(),
                node_id: "ing-retry-bhd".into(),
                object_key: "segments/seg-retry-bhd.seg".into(),
                object_uri: "mem://segments/seg-retry-bhd.seg".into(),
                format: SegmentFormat::Seg,
                sha256: hex_encode(&sha256(&seg_bytes)),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: meta.row_count,
                bytes: seg_bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: vec![1],
                source_type_names: BTreeMap::from([(1, "okta".into())]),
                tenant_ids: vec!["acme".into()],
                tier: CatalogTier::Hot,
                compaction_level: 0,
                created_at_ms: base_ts,
                tombstoned_at_ms: None,
            },
            wal_seqs: Vec::new(),
            wal_refs: Vec::new(),
            bucket_key: (
                "acme".into(),
                3002,
                OcsfVersion::V1_10,
                base_ts.div_euclid(86_400_000),
            ),
            utc_day: base_ts.div_euclid(86_400_000),
            uploaded_awaiting_registration: false,
            dhcp_identity_sidecar: None,
            behavior_delta: Some(orig_bhd),
        };

        let rule = GdprErasureRule {
            rule_id: "gdpr-retry-bhd-1".into(),
            tenant_id: "acme".into(),
            subject_values: vec!["erased-retry@acme.test".into()],
            subject_hashes: Vec::new(),
            subject_lengths: Vec::new(),
            created_at_ms: base_ts + 60_000,
            mode: crate::storage::GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };
        let compiled = crate::storage::live_store::CompiledGdprRules::compile(&[rule]);
        let keep = flusher
            .scrub_retry_item_for_gdpr_in_place(&mut item, &compiled, scratch_dir.path())
            .unwrap();
        assert!(keep, "segment with surviving row must be kept");
        assert_eq!(item.record.row_count, 1);
        let rebuilt = item
            .behavior_delta
            .as_ref()
            .expect("behavior_delta MUST be rebuilt for surviving kept_rows instead of set to None");
        assert_eq!(rebuilt.erasure_generation, 3);
        assert!(
            rebuilt.edges.iter().any(|e| e.subject == "survivor-retry@acme.test"),
            "rebuilt behavior_delta must retain surviving subject edges"
        );
        assert!(
            !rebuilt.edges.iter().any(|e| e.subject == "erased-retry@acme.test"),
            "rebuilt behavior_delta must contain ZERO erased subject edges"
        );
    }

    #[tokio::test]
    async fn fable_p1_9_gdpr_scrub_failure_does_not_bump_behavior_erasure_generation() {
        use crate::storage::behavior_ledger::{
            behavior_ledger_checkpoint_object_key, behavior_ledger_manifest_object_key,
            build_behavior_delta_from_records, BehaviorLedgerConfig, BehaviorLedgerReducer,
        };
        use std::sync::atomic::{AtomicBool, Ordering};

        struct FailBehaviorScrubStore {
            inner: Arc<InMemoryObjectStore>,
            fail_behavior_puts: AtomicBool,
        }
        impl ObjectStore for FailBehaviorScrubStore {
            fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<ObjectMeta> {
                if self.fail_behavior_puts.load(Ordering::Acquire)
                    && key.contains("behavior_ledger/")
                {
                    return Err(StorageError::ObjectStore {
                        backend: "fail-bhl-scrub",
                        detail: "simulated transient S3 503 during behavior ledger GDPR scrub"
                            .into(),
                    });
                }
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> crate::storage::Result<ObjectMeta> {
                if self.fail_behavior_puts.load(Ordering::Acquire)
                    && key.contains("behavior_ledger/")
                {
                    return Err(StorageError::ObjectStore {
                        backend: "fail-bhl-scrub",
                        detail: "simulated transient S3 503 during behavior ledger GDPR CAS"
                            .into(),
                    });
                }
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn get_range(
                &self,
                key: &str,
                offset: u64,
                len: usize,
            ) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
                self.inner.head(key)
            }
            fn delete(&self, key: &str) -> crate::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let inner = Arc::new(InMemoryObjectStore::new());
        let flaky = Arc::new(FailBehaviorScrubStore {
            inner: Arc::clone(&inner),
            fail_behavior_puts: AtomicBool::new(true),
        });
        let store: Arc<dyn ObjectStore> = flaky.clone();
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let local_dir = tempfile::tempdir().unwrap();
        let mut fcfg = MultiVmFlusherConfig::new("ing-gdpr-p19", local_dir.path());
        fcfg.uri_base = "mem://".into();
        let prefix = fcfg.key_prefix.clone();
        let flusher = MultiVmIngestFlusher::open(fcfg, store, Arc::clone(&catalog)).unwrap();

        // Seed a valid remote behavior checkpoint at erasure_generation = 0 containing both
        // a victim user and a fleet survivor user!
        let base_ts = now_unix_ms();
        let mut reducer = BehaviorLedgerReducer::new(BehaviorLedgerConfig::default());
        let recs = vec![
            OcsfRecord {
                id: crate::types::mint_uuidv8(base_ts, 3002, 1, 1),
                event_time_ms: base_ts,
                ingest_time_ms: base_ts,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "okta".into(),
                payload: serde_json::json!({
                    "class_uid": 3002,
                    "status_id": 1,
                    "user": {"name": "victim-p19@acme.test"},
                    "src_endpoint": {"ip": "198.51.100.1", "autonomous_system": {"number": 15169}}
                }),
                wire_bytes: 128,
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: crate::types::mint_uuidv8(base_ts + 1_000, 3002, 1, 2),
                event_time_ms: base_ts + 1_000,
                ingest_time_ms: base_ts + 1_000,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "okta".into(),
                payload: serde_json::json!({
                    "class_uid": 3002,
                    "status_id": 1,
                    "user": {"name": "fleet-survivor@acme.test"},
                    "src_endpoint": {"ip": "198.51.100.2", "autonomous_system": {"number": 13335}}
                }),
                wire_bytes: 128,
                matched_rule_ids: Vec::new(),
            },
        ];
        let delta = build_behavior_delta_from_records(
            "seg-p19-seed",
            "acme",
            &recs,
            crate::sizing::resolved_behavior_ledger_budget(),
            0,
            true,
        );
        let _ = reducer.fold_delta(&delta);
        let ckpt_key = behavior_ledger_checkpoint_object_key(&prefix);
        inner
            .put(&ckpt_key, &reducer.encode_checkpoint_zstd().unwrap())
            .unwrap();

        let bhl_ns = crate::storage::catalog::normalize_prevalence_namespace(
            &behavior_ledger_manifest_object_key(&prefix),
        );
        assert_eq!(
            catalog.prevalence_erasure_generation(&bhl_ns).await.unwrap(),
            0
        );

        let rule = GdprErasureRule {
            rule_id: "gdpr-p19-1".into(),
            tenant_id: "acme".into(),
            subject_values: vec!["victim-p19@acme.test".into()],
            subject_hashes: Vec::new(),
            subject_lengths: Vec::new(),
            created_at_ms: base_ts + 60_000,
            mode: crate::storage::GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };

        // 1. Transient failure during behavior ledger scrub -> MUST report error AND MUST NOT bump
        //    catalog erasure_generation (otherwise compactor would wipe the entire fleet ledger!).
        let rep1 = flusher.gdpr_erase(rule.clone()).await.unwrap();
        let errs1 = rep1["errors"].as_array().cloned().unwrap_or_default();
        assert!(
            errs1
                .iter()
                .any(|e| e.as_str().unwrap_or("").contains("scrub shared behavior ledger")),
            "transient behavior ledger scrub error must be reported: {errs1:?}"
        );
        assert_eq!(
            catalog.prevalence_erasure_generation(&bhl_ns).await.unwrap(),
            0,
            "catalog erasure_generation MUST NOT be bumped when behavior ledger scrub fails!"
        );

        // 2. Clear transient fault and retry -> scrub succeeds AND bumps generation to 1 matching
        //    the scrubbed remote checkpoint!
        flaky.fail_behavior_puts.store(false, Ordering::Release);
        let rep2 = flusher.gdpr_erase(rule).await.unwrap();
        let errs2 = rep2["errors"].as_array().cloned().unwrap_or_default();
        assert!(
            errs2.is_empty(),
            "retried GDPR erase must succeed with zero errors: {errs2:?}"
        );
        assert_eq!(
            catalog.prevalence_erasure_generation(&bhl_ns).await.unwrap(),
            1,
            "catalog erasure_generation MUST advance to 1 once scrub succeeded"
        );
        let scrubbed_ckpt = inner.get_all(&ckpt_key).unwrap();
        let restored = BehaviorLedgerReducer::from_checkpoint_zstd(
            &scrubbed_ckpt,
            BehaviorLedgerConfig::default(),
        )
        .unwrap();
        assert_eq!(restored.erasure_generation(), 1);
        assert!(
            restored
                .query_entity_baseline_live("acme", "fleet-survivor@acme.test", &HashSet::new(), 10)
                .total_events
                > 0,
            "fleet survivor baseline MUST be preserved"
        );
        assert_eq!(
            restored
                .query_entity_baseline_live("acme", "victim-p19@acme.test", &HashSet::new(), 10)
                .total_events,
            0,
            "erased victim MUST be completely scrubbed"
        );
    }
}
