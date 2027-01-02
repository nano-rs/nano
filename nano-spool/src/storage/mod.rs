// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stateless `OCSF-Seg v1` Storage Format:
//! - RFC 9562 `UUIDv8` self-routing event IDs
//! - Dremel-lite nested scalars & arrays-of-structs (`offsets: u32[]` per nesting level)
//! - Thresholded `unmapped` shredding (`>= 1%` or `>= 64` rows -> typed; `< 1%` -> Zstd JSON tail)
//! - Independent per-column Zstd-6 + FSST hunt strings + `uid_eq_id` / `msg_eq_raw` 1-bit dedup
//! - 1-GET/mini-block `UUIDv8` lossless columnar stripe reconstruction (256-row mini-blocks, zero duplicate `raw_ocsf`!)
//! - Dual `BinaryFuse8` + segment-level `BinaryFuse16` filters (field-agnostic raw tokens w/ 0% `>40B` drop + targeted trigrams)
//! - Scale-ready Metadata/Filter Packfiles (`OCSFPK02`: separated raw-token/trigram regions + `(day/week, class_uid)` support)

pub mod adaptive_flush;
pub mod behavior_definitions;
pub mod behavior_ledger;
pub mod behavior_sequence_signals;
pub mod behavior_temporal;
pub mod buffer_budget;
pub mod catalog;
#[forbid(unsafe_code)]
pub mod clone_fd;
pub(crate) mod clp_read;
#[forbid(unsafe_code)]
pub mod cold_pack;
pub mod dremel;
pub mod entity_directory;
pub mod filter;
pub(crate) mod gdpr_fit;
pub mod hot_tail;
#[forbid(unsafe_code)]
pub mod id_codec;
pub(crate) mod json_depth;
pub mod live_store;
pub mod multivm;
pub mod object_store;
pub mod otel_store;
pub mod packfile;
pub mod peer_cache;
pub mod peer_groups;
pub mod prevalence_backfill;
pub mod prevalence_disk;
pub mod reader;
#[forbid(unsafe_code)]
pub mod seg_v3;
#[forbid(unsafe_code)]
pub mod skeleton_ref;
#[forbid(unsafe_code)]
pub mod uuid_codec;
pub mod writer;
pub(crate) mod zstd_pool;

use thiserror::Error;

/// Magic header/trailer bytes for `OCSF-Seg` immutable segment files.
pub const SEGMENT_MAGIC: [u8; 8] = *b"OCSFSEG1";
/// Legacy binary format version for `OCSF-Seg v1` (positional `bincode` footer; supported on read).
pub const SEGMENT_FORMAT_VERSION_V1: u32 = 1;
/// Binary format version for `OCSF-Seg v2` (self-describing Zstd-compressed JSON footer,
/// selectable via `NANO_SEG_FORMAT_VERSION=2` or `WriterConfig::with_format_version(2)`).
pub const SEGMENT_FORMAT_VERSION: u32 = 2;
/// Default zero-`unsafe` compact binary footer + out-of-line binary blob arena (`OCSF-Seg v3`,
/// `SEG3_MIN_READER_REVISION = 1`, readable by `v2.7.9+`).
pub const SEGMENT_FORMAT_VERSION_V3: u32 = 3;
/// Highest `.seg` format version this build's `SegmentReader` supports.
pub const SEGMENT_MAX_SUPPORTED_FORMAT_VERSION: u32 = SEGMENT_FORMAT_VERSION_V3;

/// Segment v2 footer revision (round 3 #11, R2 E3-2, NAN-6526), recorded in
/// `SegmentFooter.writer_revision`:
/// 1 = first JSON footer; 2 = Wave 2 footer / stripe checksums and `parser_revisions`;
/// 3 = explicit `writer_revision` / `min_reader_revision`;
/// 4 = optional 1-bit `has_time_eq_event_time` `"time"` column elision (`min_reader_revision`
/// stays `1` when no column enables `has_time_eq_event_time`, and bumps to `4` only when a
/// segment actually writes `has_time_eq_event_time = true`).
pub const SEGMENT_WRITER_REVISION: u32 = 4;
/// Newest footer revision this build understands.
pub const SEGMENT_READER_REVISION: u32 = 4;
/// Oldest reader revision that reads segments without `has_time_eq_event_time` correctly.
pub const SEGMENT_MIN_READER_REVISION: u32 = 1;
/// Oldest v2 reader revision that understands `has_time_eq_event_time` elided `"time"` chunks.
pub const SEGMENT_MIN_READER_REVISION_TIME_ELISION: u32 = 4;

/// Magic header/trailer bytes for Scale-Ready Metadata & Filter Packfiles (`OCSFPK02`).
pub const PACKFILE_MAGIC: [u8; 8] = *b"OCSFPK02";
/// Current binary format version for Packfiles (`OCSFPK02`). v3 (round 3 #11/#15) extends the
/// preamble with the minimum reader version, an xxh3 of the compressed header and a per-blob
/// xxh3 table, verified on every read before a filter is decoded. v2 files are still read.
pub const PACKFILE_FORMAT_VERSION: u32 = 3;
/// Oldest packfile format this build reads.
pub const PACKFILE_FORMAT_VERSION_V2: u32 = 2;
/// Oldest reader version that can read packfiles this build writes.
pub const PACKFILE_MIN_READER_VERSION: u32 = 3;

/// Maximum rows per stripe (aligns with BinaryFuse8 granularity & DuckDB/Arrow batch sizing).
pub const DEFAULT_STRIPE_ROWS: usize = 8_192;

/// Sub-stripe mini-block granularity (`256` rows -> 32 mini-blocks per 8,192-row stripe) for
/// low-transfer (`~20-40 KiB`) and low-CPU bare-`UUIDv8` point fetches.
pub const DEFAULT_MINI_BLOCK_ROWS: usize = 256;

/// Number of 256-row mini-blocks grouped into one 2,048-row PAX super-block (`8 × 256 = 2,048`
/// rows -> 4 super-blocks per 8,192-row stripe) for compressible bulk text & heavy typed columns.
pub const SUPER_BLOCK_FACTOR: usize = 8;

/// Hard upper bound on any single decompressed Zstd column chunk, footer, or packfile header
/// (anti-zip-bomb safety cap = `64 MiB`).
pub const MAX_DECOMPRESSED_CHUNK_BYTES: usize = 64 * 1024 * 1024;

/// Minimum row presence count to auto-shred an `unmapped.*` path into its own typed column.
pub const UNMAPPED_SHRED_MIN_ROWS: usize = 64;
/// Minimum segment-wide row presence ratio (1%) to auto-shred an `unmapped.*` path.
pub const UNMAPPED_SHRED_MIN_RATIO: f64 = 0.01;
/// Hard safety cap on auto-shredded `unmapped.*` columns per segment to prevent column explosion.
pub const MAX_SHREDDED_UNMAPPED_COLS: usize = 512;
/// Hard safety cap on promoted non-`unmapped` scalar/array columns per stripe & segment to prevent
/// dynamic key explosions (e.g. K8s `metadata.labels.*` / `extensions.*`) from bloating `SegmentFooter`
/// past `MAX_DECOMPRESSED_CHUNK_BYTES`. Excess keys spill losslessly into `unmapped_tail`.
pub const MAX_PROMOTED_NON_UNMAPPED_COLS: usize = 512;
/// Hard safety cap on distinct enrichment feed provenance entries retained per segment header.
///
/// Each segment needs at most one latest provenance stamp per `feed_id` (e.g. `ipinfo_lite`,
/// `threatfox`, `tor_exit_nodes`, `prevalence`). Without per-feed collapse, rolling live-snapshot
/// feeds such as `prevalence@live-rN` accumulate tens of thousands of historical revisions across
/// L0->L1->L2 compactions (4+ MiB JSON footers, breaking `.seg` v3 caps and inflating reader RAM).
pub const MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS: usize = 256;

/// Collapse enrichment provenance entries to at most one latest entry per `feed_id` (chosen by
/// max `(enriched_at_ms, revision, snapshot_sha256)`), capped at
/// [`MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS`] distinct feeds.
///
/// Preserves first-seen feed order when the distinct feed count is within the cap, and returns a
/// freshly-sized `Vec` so bloated pre-fix legacy segments immediately release excess capacity.
pub fn compact_enrichment_provenance(
    entries: Vec<crate::types::EnrichmentProvenanceEntry>,
) -> Vec<crate::types::EnrichmentProvenanceEntry> {
    use std::collections::HashMap;
    if entries.len() <= 1 {
        return entries;
    }
    let mut by_feed: HashMap<String, (usize, crate::types::EnrichmentProvenanceEntry)> =
        HashMap::with_capacity(entries.len().min(MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS));
    for (idx, entry) in entries.into_iter().enumerate() {
        match by_feed.get_mut(&entry.feed_id) {
            Some((_, existing)) => {
                let newer = (
                    entry.enriched_at_ms,
                    entry.revision.as_str(),
                    entry.snapshot_sha256.as_str(),
                ) > (
                    existing.enriched_at_ms,
                    existing.revision.as_str(),
                    existing.snapshot_sha256.as_str(),
                );
                if newer {
                    *existing = entry;
                }
            }
            None => {
                by_feed.insert(entry.feed_id.clone(), (idx, entry));
            }
        }
    }
    let mut compacted: Vec<(usize, crate::types::EnrichmentProvenanceEntry)> =
        by_feed.into_values().collect();
    if compacted.len() > MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS {
        static PROVENANCE_TRUNCATION_WARNED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        let total_feeds = compacted.len();
        if !PROVENANCE_TRUNCATION_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::warn!(
                total_feeds,
                cap = MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS,
                dropped_feeds = total_feeds - MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS,
                "compact_enrichment_provenance truncated distinct enrichment feeds at cap (further occurrences logged at debug)"
            );
        } else {
            tracing::debug!(
                total_feeds,
                cap = MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS,
                dropped_feeds = total_feeds - MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS,
                "compact_enrichment_provenance truncated distinct enrichment feeds at cap"
            );
        }
        compacted.sort_by(|a, b| {
            b.1.enriched_at_ms
                .cmp(&a.1.enriched_at_ms)
                .then_with(|| a.1.feed_id.cmp(&b.1.feed_id))
        });
        compacted.truncate(MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS);
    }
    compacted.sort_by_key(|(first_idx, _)| *first_idx);
    let mut out = Vec::with_capacity(compacted.len());
    for (_, entry) in compacted {
        out.push(entry);
    }
    out
}

/// Target uncompressed size per `raw_ocsf` row-reconstruction chunk (64 KiB).
pub const RAW_OCSF_CHUNK_TARGET_BYTES: usize = 64 * 1024;

/// Default Zstd compression level for columns & `raw_ocsf` chunks.
pub const DEFAULT_ZSTD_LEVEL: i32 = 6;

/// Unified error type for `src/storage/`.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Bincode(#[from] bincode::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid magic bytes in {kind}: expected {expected:?}, got {actual:?}")]
    InvalidMagic {
        kind: &'static str,
        expected: [u8; 8],
        actual: [u8; 8],
    },
    #[error("unsupported format version {0}")]
    UnsupportedVersion(u32),
    /// R2 E3-2: a file written by a newer binary. Raised instead of guessing at its layout.
    #[error(
        "{kind} was written in format v{found} and needs a reader of v{min_reader} or newer; \
         this build reads up to v{supported}. Upgrade this binary before opening it"
    )]
    NewerFormat {
        kind: &'static str,
        found: u32,
        min_reader: u32,
        supported: u32,
    },
    #[error("corrupted {kind}: {detail}")]
    Corrupt { kind: &'static str, detail: String },
    #[error("checksum mismatch: expected {expected}, actual {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("cannot write empty segment with 0 records")]
    EmptySegment,
    #[error("stripe index {0} out of bounds (stripe_count = {1})")]
    StripeOutOfBounds(u32, u32),
    #[error("arrow conversion error: {0}")]
    Arrow(String),
    #[error("object not found: {key}")]
    NotFound { key: String },
    #[error("CAS precondition failed for {key}: expected etag {expected:?}, actual {actual:?}")]
    CasConflict {
        key: String,
        expected: Option<String>,
        actual: Option<String>,
    },
    #[error("invalid object key {key:?}: {detail}")]
    InvalidKey { key: String, detail: String },
    #[error("object store error ({backend}): {detail}")]
    ObjectStore {
        backend: &'static str,
        detail: String,
    },
}

pub type Result<T> = std::result::Result<T, StorageError>;

// Re-export primary public types at `crate::storage::*` for ergonomic imports.
pub use adaptive_flush::{
    next_disk_pressure_latch, resolve_hot_tail_max_flush_secs, AdaptiveFlushConfig,
    AdaptiveFlushSnapshot, AdaptiveFlushTier, AdaptiveFlushTuner, HotTailPressureSample,
    ADAPTIVE_BUF_PRESSURE_ENGAGE_PCT, ADAPTIVE_BUF_PRESSURE_RELEASE_PCT, ADAPTIVE_EWMA_ALPHA,
    ADAPTIVE_HIGH_FLUSH_ROWS, ADAPTIVE_HIGH_FLUSH_SECS, ADAPTIVE_HIGH_TO_MEDIUM_DOWN_EPS,
    ADAPTIVE_HOT_TAIL_LOW_FLUSH_SECS_CAP, ADAPTIVE_HOT_TAIL_MAX_FLUSH_SECS,
    ADAPTIVE_HOT_TAIL_PRESSURE_ENGAGE_PCT, ADAPTIVE_HOT_TAIL_PRESSURE_RELEASE_PCT,
    ADAPTIVE_LOW_FLUSH_ROWS, ADAPTIVE_LOW_FLUSH_SECS, ADAPTIVE_LOW_TO_MEDIUM_UP_EPS,
    ADAPTIVE_MEDIUM_FLUSH_ROWS, ADAPTIVE_MEDIUM_FLUSH_SECS, ADAPTIVE_MEDIUM_TO_HIGH_UP_EPS,
    ADAPTIVE_MEDIUM_TO_LOW_DOWN_EPS, ADAPTIVE_PRESSURE_RELEASE_PCT, DEFAULT_FLUSH_ROWS,
};
pub use behavior_definitions::{
    format_custom_subject_namespace, is_valid_slug, parse_custom_subject_namespace,
    resolve_builtin_relation, strip_custom_subject_namespace, BaselineDefinitionsSyncResponse,
    BaselineDefinitionsValidationError, BuiltinRelationOverride, BuiltinRelationOverrideState,
    CompiledBaselineDefinitions, CompiledCustomBaselineDef, CompiledFieldPath,
    CompiledTenantDefinitions, CustomBaselineDefinitionWire, CustomBaselineLimitsWire,
    CustomBaselineMatchWire, CustomBaselineMetricWire, CustomBaselineMode,
    CustomBaselineObjectWire, CustomBaselineSpecWire, CustomBaselineSubjectWire,
    CustomBaselineThresholdsWire, CustomBaselineWhereClauseWire, CustomDefScoringMeta,
    CustomExtractedObservation, NormalizerKind, RejectedBaselineDefinition,
    SpoolBaselineDefinitionsPayload, TenantBaselineDefinitionsPayload,
    MAX_ACTIVE_DEFINITIONS_PER_TENANT,
};
pub use behavior_ledger::{
    build_behavior_delta_from_records, build_behavior_delta_from_records_with_defs,
    decode_behavior_delta_zstd, encode_behavior_delta_chunks_zstd, encode_behavior_delta_zstd,
    next_deviation_uid_seq, persist_local_behavior_delta,
    persist_local_behavior_delta_chunks_with_cap, replay_local_behavior_deltas,
    sync_behavior_ledger_from_store, upload_behavior_ledger_chunked, BehaviorDeltaAccumulator,
    BehaviorEdgeKey, BehaviorEdgeRecord, BehaviorLedgerConfig, BehaviorLedgerDiskIndex,
    BehaviorLedgerDiskManifest, BehaviorLedgerHandle, BehaviorLedgerReducer,
    BehaviorLedgerSyncLoop, BehaviorRelation, BehaviorSpillDir, CustomCardinalityDelta,
    CustomCategoricalDelta, CustomRateDelta, CustomVolumeDelta, DeviationRecord,
    EntityBaselineSummary, HostRoutesBaselineSummary, LearnOnlyResponse, MergedBehaviorEdge,
    SegmentBehaviorDelta, BEHAVIOR_DELTA_MAGIC, BEHAVIOR_LEDGER_FILE_NAME, BEHAVIOR_LEDGER_MAGIC,
    DEVIATION_BASELINE_VERSION, DEVIATION_CLASS_UID, MAX_ENCODED_DELTA_RAW_BYTES,
    QUOTA_SUPPRESSION_OBJECT_PREFIX,
};
pub use dremel::{
    ArrayStructStripe, ColumnData, ColumnDtype, PresenceBitmap, StripeBatch, UNMAPPED_TAIL_COLUMN,
    UNMAPPED_TAIL_SPILLED_ROOT_KEY,
};
pub use filter::{
    extract_raw_tokens, extract_trigrams, hash_token, hash_trigram, hash_value,
    is_legacy_trigram_indexed_path, is_trigram_indexed_path, is_v1_trigram_indexed_path,
    FuseFilter, FuseFilterRef, StripeFilterBuildOptions, StripeFilters, TRIGRAM_INDEX_VERSION_V1,
    TRIGRAM_INDEX_VERSION_V2,
};
pub use id_codec::{decode_fixed16_ids, encode_fixed16_ids, encode_fixed16_ids_adaptive};
pub use object_store::{
    hmac_sha256, normalize_etag, oci_s3_compat_endpoint, parse_azure_uri, parse_gcs_uri,
    validate_object_key, verify_conditional_writes, AzureAuth, AzureBlobConfig,
    AzureBlobObjectStore, CachedObjectSource, ColdTierConfig, ColdTierFormat, ColdTierProbeResult,
    ColdTierProvider, ConditionalWriteSupport, GcsAuth, GcsConfig, GcsObjectStore,
    InMemoryObjectStore, LocalFileSource,
    LocalFsObjectStore, MemorySource, NvmeCacheConfig, NvmeCacheMetrics, NvmeRangeCache,
    ObjectMeta, ObjectStore, ObjectStoreTelemetry, ObjectStoreTelemetrySnapshot, ParsedAzureUri,
    ParsedGcsUri, S3CompatObjectStore, S3Config, S3SseAlgorithm, SegmentByteSource,
    SimulatedS3Store, AZURE_STORAGE_API_VERSION, DEFAULT_AZURE_IMDS_TOKEN_URL,
    DEFAULT_COLD_CACHE_MAX_BYTES, DEFAULT_COLD_TIER_CHECK_SECS, DEFAULT_COLD_TIER_HOT_DAYS,
    DEFAULT_GCS_ENDPOINT, DEFAULT_GCS_METADATA_TOKEN_URL, DEFAULT_GCS_OAUTH_TOKEN_URL,
    DEFAULT_RANGE_CACHE_DISK_HIGH_WATER_PCT, DEFAULT_RANGE_CACHE_DISK_LOW_WATER_PCT,
    NANO_CACHE_DISK_HIGH_WATER_PCT_ENV, NANO_CACHE_DISK_LOW_WATER_PCT_ENV,
};
pub use peer_cache::{
    process_peer_node_id, PeerCacheConfig, PeerCacheMetricsSnapshot, PeerEntry, PeerFetchOutcome,
    PeerOwner, PeerRangeCacheClient, PeerRing, DEFAULT_PEER_CIRCUIT_COOLDOWN,
    DEFAULT_PEER_CIRCUIT_FAILURE_THRESHOLD, DEFAULT_PEER_CONNECT_TIMEOUT,
    DEFAULT_PEER_DNS_REFRESH_INTERVAL, DEFAULT_PEER_REQUEST_TIMEOUT, MAX_PEER_CACHE_RANGE_BYTES,
    NANO_CACHE_STATUS_HEADER, NANO_PEER_HOP_HEADER, NANO_PEER_NODE_ID_HEADER,
    NANO_SEARCH_PEERS_DNS_ENV, NANO_SEARCH_PEERS_ENV, NANO_SEARCH_PEERS_SCHEME_ENV,
    NANO_SEARCH_PEER_CACHE_ENABLED_ENV, NANO_SEARCH_SELF_ADDRS_ENV, NANO_SEARCH_SELF_ADDR_ENV,
    POD_IPS_ENV,
};
pub use packfile::{
    CandidateStripe, PackSegmentEntry, PackStripeEntry, PackfileBuilder, PackfileHeader,
    PackfilePruneQuery, PackfileReader,
};
pub use reader::{
    global_stripe_filter_cache, ByteRangeReader, IoTelemetry, IoTelemetrySnapshot, LocalFileReader,
    MemoryByteReader, SegmentFooter, SegmentReader, SimulatedS3Reader, StripeFilterCache,
};
pub use seg_v3::{
    BlobRef, Seg3Header, SegV3Directory, SEG3_FOOTER_MAGIC, SEG3_MIN_READER_REVISION,
    SEG3_MIN_READER_REVISION_TIME_ELISION, SEG3_READER_REVISION, SEG3_WRITER_REVISION,
};
pub use writer::{
    configured_l2_trigram_version, configured_segment_format_version,
    configured_skip_uid_filter_tokens, decode_prevalence_sidecar_zstd,
    encode_prevalence_sidecar_zstd, legacy_v279_writer_enabled, segment_record_order,
    union_shredded_unmapped_paths, ArrayDirectory, ColumnChunkMeta, ColumnCodec, MiniBlockDir,
    MiniChunkMeta, RawOcsfChunkMeta, SegmentWriter, SourceTypeRange, StreamingSegmentWriter,
    StripeDirectory, StripeWriteOptions, SuperBlockDir, WriterConfig, NANO_SEG_FORMAT_VERSION_ENV,
    NANO_SPOOL_L2_TRIGRAM_VERSION_ENV, NANO_SPOOL_LEGACY_V279_WRITER_ENV,
    NANO_SPOOL_SKIP_UID_FILTER_TOKENS_ENV,
};
pub use catalog::{
    build_object_uri, configured_catalog_max_connections, format_utc_date, generate_ulid,
    rebuild_catalog_from_object_store, rebuild_catalog_from_object_store_with_uri_base,
    resolve_compactor_batch_caps_from_env, resolve_compactor_batch_caps_from_lookup,
    sanitize_key_component, validate_sha256_hex, CachedSegmentFile, CatalogFilter,
    default_nvme_cache_pin_wait, CatalogRebuildReport, CatalogSegmentRecord, CatalogTier,
    ColdCachePinnedFull, CompactorCycleReport, CompactorGcConfig, DistributedCompactorGc,
    EphemeralCacheGuard, InMemorySegmentCatalog, NvmeLruCache, NvmeLruCacheConfig,
    NvmeLruCacheMetrics, PgSegmentCatalog, PinnedSegmentFile, ResolvedCompactorBatchCaps,
    SegmentCatalog, SegmentFormat, DEFAULT_CATALOG_MAX_CONNECTIONS,
    DEFAULT_DISTRIBUTED_COMPACT_MIN_SEGMENTS, DEFAULT_MULTI_VM_GC_GRACE_SECS,
    DEFAULT_NVME_CACHE_PIN_WAIT_MS, NVME_CACHE_PIN_WAIT_ENV,
    DEFAULT_MULTI_VM_ORPHAN_GRACE_SECS, DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY,
    DEFAULT_MULTI_VM_PREVALENCE_UPLOAD_INTERVAL_SECS, DEFAULT_NVME_CACHE_HIGH_WATER_PCT,
    NANO_COMPACTOR_LOCK_KEY, PG_HOT_TAIL_SCHEMA_STATEMENTS, PG_SCHEMA_STATEMENTS,
    ActiveIngestNode,
};
pub use hot_tail::{
    configured_hot_tail_enabled, decode_hot_tail_poll_frame, encode_hot_tail_poll_frame,
    normalize_ingest_base_url, resolve_static_ingest_base_urls_from_env, ActiveNodesFetcher,
    CatalogSyncWakeCallback, HotTailChunk, HotTailChunkMeta, HotTailConfig, HotTailMirror,
    HotTailPollBatch, HotTailPollHeader, HotTailQuerySnapshot, HotTailRing,
    DEFAULT_HOT_TAIL_CHUNK_MAX_ROWS, DEFAULT_HOT_TAIL_CHUNK_MS, DEFAULT_HOT_TAIL_GRACE_SECS,
    DEFAULT_HOT_TAIL_MAX_CHUNKS, DEFAULT_HOT_TAIL_NODE_TTL_SECS, HOT_TAIL_CHUNK_MAX_ROWS_ENV,
    HOT_TAIL_CHUNK_MS_ENV, HOT_TAIL_ENABLED_ENV, HOT_TAIL_FRAME_MAGIC, HOT_TAIL_GRACE_SECS_ENV,
    HOT_TAIL_MAX_BYTES_ENV, HOT_TAIL_MAX_CHUNKS_ENV, HOT_TAIL_NODE_TTL_SECS_ENV,
    HOT_TAIL_SEARCH_MAX_BYTES_ENV, HOT_TAIL_WIRE_CONTENT_TYPE, MAX_HOT_TAIL_CHUNKS_PER_POLL,
    MAX_HOT_TAIL_RESPONSE_BYTES, MAX_HOT_TAIL_WAIT_MS,
};
pub use multivm::{
    build_ingest_object_key, default_node_id, hot_swap_prevalence_builder,
    resolve_next_compactor_cycle_delay, resolve_prevalence_snapshot_object_key,
    run_compactor_daemon, serve_compactor_metrics, CompactorCycleDelay,
    serve_compactor_metrics_with_tls, serve_compactor_metrics_with_token,
    serve_compactor_metrics_with_tokens,
    serve_stateless_search, serve_stateless_search_with_token, serve_stateless_search_with_tls, serve_stateless_search_with_tokens,
    sync_prevalence_snapshot_once, sync_prevalence_to_builder_once, CompactorMetricsServerHandle,
    FlushedSegmentReceipt, IngestBatchOutcome, InternalTokenScope, MultiVmConfig,
    MultiVmFlushReport,
    MultiVmFlusherConfig, MultiVmIngestFlusher, MultiVmIngestHandle, NodeRole, PrevalenceSyncLoop,
    PrevalenceSyncOutcome, PrevalenceSyncState, ScopedInternalTokens, StatelessSearchNode,
    StatelessSearchResult, StatelessSearchServerHandle, DEFAULT_COMPACTOR_INTERVAL_SECS,
    DEFAULT_PREVALENCE_SYNC_INTERVAL_SECS, DEFAULT_UPLOAD_MAX_RETRIES,
    NANO_INTERNAL_ADMIN_TOKEN_ENV, NANO_INTERNAL_CONTROL_TOKEN_ENV, NANO_INTERNAL_QUERY_TOKEN_ENV,
    NANO_INTERNAL_REPLAY_TOKEN_ENV, NANO_INTERNAL_TOKEN_HEADER,
};
pub use otel_store::{
    gc_remote_otel_objects, plan_remote_otel_gc, RemoteOtelGcCandidate, RemoteOtelGcConfig,
    RemoteOtelGcPlan, RemoteOtelGcReport, DEFAULT_REMOTE_OTEL_GC_MAX_DELETES,
};
pub use live_store::*;
pub use prevalence_backfill::{
    run_prevalence_backfill, PrevalenceBackfillConfig, PrevalenceBackfillReport,
    DEFAULT_BACKFILL_WINDOW_DAYS, MAX_BACKFILL_WINDOW_DAYS, MIN_BACKFILL_WINDOW_DAYS,
};
pub use writer::{estimate_json_ast_heap_bytes, estimate_record_heap_bytes};

/// Bounded Zstd bulk decompression (anti-zip-bomb cap at `MAX_DECOMPRESSED_CHUNK_BYTES`).
pub(crate) fn zstd_decompress_bounded(compressed: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if expected_len > MAX_DECOMPRESSED_CHUNK_BYTES {
        return Err(StorageError::Corrupt {
            kind: "Zstd",
            detail: format!(
                "declared uncompressed size {expected_len} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}"
            ),
        });
    }
    Ok(zstd_pool::decompress(compressed, expected_len)?)
}

/// Bounded Zstd bulk decompression using a pre-initialized per-stripe dictionary `Decompressor`.
pub(crate) fn zstd_decompress_with_dict_bounded(
    decompressor: &mut zstd::bulk::Decompressor<'_>,
    compressed: &[u8],
    expected_len: usize,
) -> Result<Vec<u8>> {
    if expected_len > MAX_DECOMPRESSED_CHUNK_BYTES {
        return Err(StorageError::Corrupt {
            kind: "Zstd",
            detail: format!(
                "declared uncompressed size {expected_len} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}"
            ),
        });
    }
    Ok(decompressor.decompress(compressed, expected_len)?)
}

/// Bounded streaming Zstd decompression honoring an explicit caller-supplied ceiling
/// `max_bytes` (NOT clamped to `MAX_DECOMPRESSED_CHUNK_BYTES`), used by behavior-delta
/// (`MAX_DECOMPRESSED_DELTA_BYTES`, 128 MiB) and other callers with explicit higher ceilings.
pub(crate) fn zstd_decode_stream_with_cap(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let decoder = zstd::stream::read::Decoder::new(compressed)?;
    let mut limited = decoder.take((max_bytes as u64).saturating_add(1));
    // Cap upfront pre-allocation at 16 MiB so large decode caps never over-allocate on small frames.
    let init_cap = compressed
        .len()
        .saturating_mul(3)
        .min(max_bytes)
        .min(16 * 1024 * 1024);
    let mut out = Vec::with_capacity(init_cap);
    limited.read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(StorageError::Corrupt {
            kind: "Zstd",
            detail: format!("decompressed stream exceeded safety cap of {max_bytes} bytes"),
        });
    }
    Ok(out)
}

/// Bounded streaming Zstd decompression (for footers & headers without a trusted uncompressed size,
/// strictly capped at `MAX_DECOMPRESSED_CHUNK_BYTES` = 64 MiB).
pub(crate) fn zstd_decode_stream_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let cap = max_bytes.min(MAX_DECOMPRESSED_CHUNK_BYTES);
    zstd_decode_stream_with_cap(compressed, cap)
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher (O(1) RAM — enables chunked `verify_checksum()` without
/// allocating a full-file `Vec<u8>`).
#[derive(Debug, Clone)]
pub struct Sha256Hasher {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    #[inline]
    fn compress_block(h: &mut [u32; 8], chunk: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            Self::compress_block(&mut self.h, &block);
            self.buf_len = 0;
            data = &data[need..];
        }
        let mut chunks = data.chunks_exact(64);
        for chunk in &mut chunks {
            let block: &[u8; 64] = chunk.try_into().unwrap();
            Self::compress_block(&mut self.h, block);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress_block(&mut self.h, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress_block(&mut self.h, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 implementation (zero extra crate dependencies).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

/// Format a 32-byte digest as lowercase hex.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Verify an optional `xxh3_64` integrity checksum against `data` BEFORE decompression/decoding.
///
/// Legacy v1/v2 segments lacking checksum metadata pass `expected = None` and succeed cleanly for
/// 100% backwards compatibility; any mismatch returns a structured [`StorageError::Corrupt`] so
/// corrupt-segment quarantine automatically isolates bitrot.
#[inline]
pub(crate) fn verify_xxh3_checksum(
    kind: &'static str,
    expected: Option<u64>,
    data: &[u8],
) -> Result<()> {
    if let Some(exp) = expected {
        let actual = xxhash_rust::xxh3::xxh3_64(data);
        if actual != exp {
            return Err(StorageError::Corrupt {
                kind,
                detail: format!(
                    "xxh3_64 checksum mismatch: expected {exp:#018x}, actual {actual:#018x} ({} bytes)",
                    data.len()
                ),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::dremel::PRIMITIVE_ELEM_LEAF;
    use crate::types::{
        mint_uuidv8, EnrichmentProvenanceEntry, OcsfRecord, OcsfVersion, PrevalenceEntityKind,
        RbacScope, SegmentMeta,
    };
    use serde_json::{json, Value};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn make_record(
        event_time_ms: i64,
        ingest_time_ms: i64,
        class_uid: u32,
        ocsf_version: OcsfVersion,
        source_type_id: u16,
        source_type: &str,
        rand62: u64,
        payload: Value,
    ) -> OcsfRecord {
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        OcsfRecord {
            id: mint_uuidv8(event_time_ms, class_uid, 1, rand62),
            event_time_ms,
            ingest_time_ms,
            class_uid,
            ocsf_version,
            source_type_id,
            source_type: source_type.to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    #[test]
    fn test_sha256_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn test_lossless_nested_arrays_correlation_and_2level_nesting() {
        let base_ts = 1_760_000_000_000i64;
        let rec0 = make_record(
            base_ts,
            base_ts + 50,
            4002,
            OcsfVersion::V1_9,
            10,
            "proxy_http",
            1,
            json!({
                "class_uid": 4002,
                "device": { "hostname": "proxy-01" },
                "process": {
                    "cmd_line": "curl https://example.com/payload.bin",
                    "file": {
                        "hashes": [
                            { "algorithm": "SHA-256", "algorithm_id": 3, "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
                            { "algorithm": "MD5", "algorithm_id": 1, "value": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
                        ]
                    }
                },
                "enrichments": [
                    { "name": "geo", "value": "RU" },
                    { "name": "ioc", "provider": "misp", "value": "cobalt" }
                ],
                "observables": [
                    { "name": "dst_ip", "type_id": 2, "value": "198.51.100.77" }
                ],
                "attacks": [
                    {
                        "technique": { "uid": "T1059", "name": "Command and Scripting" },
                        "tactics": [
                            { "uid": "TA0002", "name": "Execution" },
                            { "uid": "TA0005", "name": "Defense Evasion" }
                        ]
                    },
                    {
                        "technique": { "uid": "T1071", "name": "Application Layer Protocol" },
                        "tactics": [
                            { "uid": "TA0011", "name": "Command and Control" }
                        ]
                    }
                ],
                "resources": [
                    { "uid": "res-1", "labels": ["prod", "edge"] },
                    { "uid": "res-2", "labels": ["canary"] }
                ]
            }),
        );

        let rec1 = make_record(
            base_ts + 1000,
            base_ts + 1050,
            4002,
            OcsfVersion::V1_9,
            10,
            "proxy_http",
            2,
            json!({
                "class_uid": 4002,
                "device": { "hostname": "proxy-02" },
                "enrichments": [
                    { "name": "ioc", "provider": "otx", "value": "benign" }
                ],
                "resources": [
                    { "uid": "res-3", "labels": ["dev", "internal", "blue"] }
                ]
            }),
        );

        let (bytes, meta) = SegmentWriter::write_to_vec(
            vec![rec0.clone(), rec1.clone()],
            WriterConfig {
                segment_id: "seg-arrays".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(meta.row_count, 2);
        assert_eq!(meta.section_bytes.values().sum::<u64>(), meta.segment_file_bytes);

        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap();
        reader.verify_checksum().unwrap();

        // 1. Verify `enrichments[]` NEVER shifts `"misp"` from element 1 onto element 0!
        let enr = reader.read_array_struct_stripe(0, "enrichments").unwrap();
        assert_eq!(enr.offsets(), &[0, 2, 3]);
        assert_eq!(enr.row_leaf_range(0), 0..2);
        assert_eq!(enr.row_leaf_range(1), 2..3);

        // Element 0 of row 0: name="geo", value="RU", provider="" (absent!)
        assert_eq!(enr.get_str("name", 0), "geo");
        assert_eq!(enr.get_str("value", 0), "RU");
        assert_eq!(enr.get_str("provider", 0), "");
        assert!(!enr.is_present("provider", 0));

        // Element 1 of row 0: name="ioc", provider="misp", value="cobalt"
        assert_eq!(enr.get_str("name", 1), "ioc");
        assert_eq!(enr.get_str("provider", 1), "misp");
        assert!(enr.is_present("provider", 1));
        assert_eq!(enr.get_str("value", 1), "cobalt");

        // Cross-element predicate `(name == "geo" AND provider == "misp")` MUST match 0 rows!
        let cross_matches = (0..enr.row_count)
            .filter(|&r| {
                enr.row_leaf_range(r)
                    .any(|e| enr.get_str("name", e) == "geo" && enr.get_str("provider", e) == "misp")
            })
            .count();
        assert_eq!(cross_matches, 0);

        // Exact JSON reconstruction of `enrichments` for row 0 omits `"provider"` on elem 0!
        assert_eq!(enr.reconstruct_row(0), rec0.payload["enrichments"]);

        // 2. Verify `process.file.hashes[]`
        let hashes = reader
            .read_array_struct_stripe(0, "process.file.hashes[]")
            .unwrap();
        assert_eq!(hashes.offsets(), &[0, 2, 2]);
        assert_eq!(hashes.get_str("algorithm", 0), "SHA-256");
        assert_eq!(hashes.get_str("algorithm", 1), "MD5");
        assert_eq!(hashes.reconstruct_row(0), rec0.payload["process"]["file"]["hashes"]);

        // 3. Verify 2-level nested `resources[].labels[]`
        let labels = reader
            .read_array_struct_stripe(0, "resources[].labels")
            .unwrap();
        assert_eq!(labels.nesting_depth(), 2);
        assert_eq!(labels.level_offsets[0], vec![0, 2, 3]); // row 0 -> 2 resources, row 1 -> 1 resource
        assert_eq!(labels.level_offsets[1], vec![0, 2, 3, 6]); // res0->2 labels, res1->1, res2->3
        assert_eq!(labels.get_str(PRIMITIVE_ELEM_LEAF, 0), "prod");
        assert_eq!(labels.get_str(PRIMITIVE_ELEM_LEAF, 1), "edge");
        assert_eq!(labels.get_str(PRIMITIVE_ELEM_LEAF, 2), "canary");
        assert_eq!(labels.get_str(PRIMITIVE_ELEM_LEAF, 5), "blue");
        assert_eq!(labels.reconstruct_row(0), json!([["prod", "edge"], ["canary"]]));
        assert_eq!(labels.reconstruct_row(1), json!([["dev", "internal", "blue"]]));

        // 4. Verify 2-level nested `attacks[].tactics[]`
        let tactics = reader
            .read_array_struct_stripe(0, "attacks[].tactics")
            .unwrap();
        assert_eq!(tactics.nesting_depth(), 2);
        assert_eq!(tactics.level_offsets[0], vec![0, 2, 2]);
        assert_eq!(tactics.level_offsets[1], vec![0, 2, 3]);
        assert_eq!(tactics.get_str("uid", 0), "TA0002");
        assert_eq!(tactics.get_str("name", 2), "Command and Control");
    }

    #[test]
    fn test_50k_noisy_dynamic_unmapped_keys_zero_column_explosion() {
        let base_ts = 1_760_000_000_000i64;
        let num_rows = 10_000usize;
        let mut records = Vec::with_capacity(num_rows);

        // Spread 50,000 UNIQUE noisy dynamic keys across 10,000 rows (5 unique keys/row -> 0.01% each)
        // PLUS 1 frequent vendor key `unmapped.debugContext.debugData.factor` in 500 rows (>= 64 -> shredded!)
        for i in 0..num_rows {
            let mut unmapped = serde_json::Map::new();
            for j in 0..5 {
                let key_id = i * 5 + j;
                unmapped.insert(
                    format!("pod_hash_{key_id:05}"),
                    Value::String(format!("v{key_id}")),
                );
            }
            if i % 20 == 0 {
                unmapped.insert(
                    "debugContext".into(),
                    json!({ "debugData": { "factor": "OKTA_VERIFY_PUSH" } }),
                );
            }
            let payload = json!({
                "class_uid": 3002,
                "user": { "name": format!("user{}", i % 100) },
                "unmapped": Value::Object(unmapped),
            });
            records.push(make_record(
                base_ts + (i as i64) * 100,
                base_ts + (i as i64) * 100 + 5,
                3002,
                OcsfVersion::V1_9,
                3,
                "okta_auth",
                i as u64,
                payload,
            ));
        }

        let (bytes, meta) = SegmentWriter::write_to_vec(
            records,
            WriterConfig {
                segment_id: "seg-unmapped-50k".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(meta.row_count, num_rows as u64);

        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap();

        // ONLY `unmapped.debugContext.debugData.factor` promoted; NONE of the 50,000 noisy keys!
        assert_eq!(
            reader.shredded_unmapped_paths(),
            &["unmapped.debugContext.debugData.factor".to_string()]
        );
        assert!(
            reader.scalar_columns().len() < 20,
            "expected <20 scalar columns, got {}",
            reader.scalar_columns().len()
        );

        // Verify shredded column values & `unmapped_tail` retention!
        let batch = reader
            .read_stripe_columns(
                0,
                &["unmapped.debugContext.debugData.factor", UNMAPPED_TAIL_COLUMN],
            )
            .unwrap();
        assert_eq!(batch.get_str("unmapped.debugContext.debugData.factor", 0), "OKTA_VERIFY_PUSH");
        assert_eq!(batch.get_str("unmapped.debugContext.debugData.factor", 1), "");
        let tail0: Value = serde_json::from_str(batch.get_str(UNMAPPED_TAIL_COLUMN, 0)).unwrap();
        assert_eq!(tail0["pod_hash_00000"], "v0");
        assert_eq!(tail0["pod_hash_00004"], "v4");
        assert!(tail0.get("debugContext").is_none());

        // Verify raw-token BinaryFuse8 STILL indexes values inside `unmapped_tail` AND shredded!
        let filters = reader.read_stripe_filters(0).unwrap();
        assert!(filters.may_contain_token("v0"));
        assert!(filters.may_contain_token("v40959"));
        assert!(filters.may_contain_token("okta"));
        assert!(filters.may_contain_value("OKTA_VERIFY_PUSH"));
    }

    #[test]
    fn test_dual_binary_fuse8_zero_fn_on_long_sha256_and_trigrams() {
        let base_ts = 1_760_000_000_000i64;
        let mut records = Vec::new();
        let mut inserted_hashes = Vec::new();
        let mut inserted_arns = Vec::new();

        for i in 0..1000usize {
            let sha = format!(
                "{:016x}{:016x}{:016x}{:016x}",
                i as u64 ^ 0xdead_beef_cafe_0000,
                (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15),
                (i as u64).wrapping_mul(0x517c_c1b7_2722_0a95),
                i as u64 + 42
            );
            assert_eq!(sha.len(), 64);
            let arn = format!(
                "arn:aws:iam::123456789012:role/production-service-account-role-number-{i:06}"
            );
            assert!(arn.len() > 40);
            inserted_hashes.push(sha.clone());
            inserted_arns.push(arn.clone());

            let payload = json!({
                "class_uid": 1007,
                "process": {
                    "cmd_line": format!("powershell.exe -EncodedCommand ZWNobyB7e309 -TargetHost host-{i:04}.corp.local"),
                    "file": { "hashes": [{ "algorithm": "SHA-256", "value": sha }] }
                },
                "unmapped": { "aws_arn": arn }
            });
            records.push(make_record(
                base_ts + i as i64 * 10,
                base_ts + i as i64 * 10 + 1,
                1007,
                OcsfVersion::V1_9,
                1,
                "sysmon",
                i as u64,
                payload,
            ));
        }

        let refs: Vec<&OcsfRecord> = records.iter().collect();
        let filters = StripeFilters::build_from_records(&refs);
        let roundtripped = StripeFilters::from_bytes(&filters.to_bytes()).unwrap();

        // 0% FN on all 1,000 64-byte SHA-256 hashes (NEVER dropped at >40B!)
        for sha in &inserted_hashes {
            assert!(roundtripped.may_contain_token(sha), "FN on 64B SHA-256 {sha}");
            assert!(roundtripped.may_contain_value(sha), "FN on exact SHA-256 {sha}");
        }
        // 0% FN on all 1,000 >40B ARNs inside `unmapped`!
        for arn in &inserted_arns {
            assert!(roundtripped.may_contain_value(arn), "FN on ARN {arn}");
        }
        // 0% FN on targeted trigrams on `process.cmd_line` (case-insensitive!)
        assert!(roundtripped.may_contain_trigrams("EncodedCommand"));
        assert!(roundtripped.may_contain_trigrams("encodedcommand"));
        assert!(roundtripped.may_contain_trigrams("host-0512.corp"));
        // Absent rare literal/token prunes cleanly (<1% FP rate across 1,000 absent needles)
        let mut fp = 0usize;
        for i in 0..1000usize {
            let absent = format!("nonexistent_rare_sha256_needle_{i:016x}_ffffffffffffffff");
            if roundtripped.may_contain_token(&absent) {
                fp += 1;
            }
        }
        assert!(fp < 15, "FP rate too high: {fp}/1000");

        // Edge cases: empty & tiny (1..=16 keys) FuseFilter round-trip
        let empty = FuseFilter::build(vec![]);
        assert!(!empty.contains_hash(12345));
        let empty_rt = FuseFilter::from_bytes(&empty.to_bytes()).unwrap();
        assert!(!empty_rt.contains_hash(12345));

        let tiny = FuseFilter::build(vec![11, 22, 33, 22, 11]);
        let tiny_rt = FuseFilter::from_bytes(&tiny.to_bytes()).unwrap();
        assert!(tiny_rt.contains_hash(11));
        assert!(tiny_rt.contains_hash(33));
        assert!(!tiny_rt.contains_hash(44));
    }

    #[test]
    fn test_independent_fsst_cmd_line_zero_raw_data_bytes_and_msg_eq_raw_dedup() {
        let base_ts = 1_760_000_000_000i64;
        let mut records = Vec::new();
        for i in 0..256usize {
            let msg = format!("Process created: C:\\Windows\\System32\\cmd.exe /c whoami /all pid={i}");
            let raw = if i % 2 == 0 {
                msg.clone()
            } else {
                format!("<Event><Data>{msg}</Data><Extra>unique-{i}</Extra></Event>")
            };
            let payload = json!({
                "class_uid": 1007,
                "process": {
                    "cmd_line": format!("C:\\Windows\\System32\\cmd.exe /c powershell -nop -w hidden -enc payload_{i:04}")
                },
                "message": msg,
                "raw_data": raw,
            });
            records.push(make_record(
                base_ts + i as i64 * 10,
                base_ts + i as i64 * 10,
                1007,
                OcsfVersion::V1_9,
                1,
                "sysmon",
                i as u64,
                payload,
            ));
        }

        let (bytes, _) = SegmentWriter::write_to_vec(records.clone(), WriterConfig::default()).unwrap();
        let telemetry = IoTelemetry::new();
        let mem = Arc::new(MemoryByteReader::with_telemetry(bytes, Arc::clone(&telemetry)));
        let reader = SegmentReader::open_header(mem).unwrap();

        // Confirm `process.cmd_line` used `FsstZstd` and `message` used `msg_eq_raw` dedup!
        let s0 = reader.stripe_dir(0).unwrap();
        assert_eq!(s0.columns["process.cmd_line"].codec, ColumnCodec::FsstZstd);
        assert!(s0.columns["message"].has_msg_eq_raw);

        // Reset telemetry and read ONLY `process.cmd_line` (H4 simulation):
        // bytes_read MUST equal EXACTLY `process.cmd_line.len`, ZERO bytes of `raw_data`!
        telemetry.reset();
        let cmd_batch = reader.read_stripe_columns(0, &["process.cmd_line"]).unwrap();
        assert_eq!(telemetry.get_count(), 1);
        assert_eq!(telemetry.bytes_read(), s0.columns["process.cmd_line"].len as u64);
        assert!(cmd_batch
            .get_str("process.cmd_line", 42)
            .contains("payload_0042"));

        // Verify Arrow materialization has non-nullable `""` for missing columns (zero NULL drift)
        let arrow_rb = cmd_batch
            .to_arrow_record_batch(&["process.cmd_line", "missing.optional.field"])
            .unwrap();
        assert_eq!(arrow_rb.num_rows(), 256);
        assert_eq!(arrow_rb.column(1).null_count(), 0);

        // Reading `raw_data` & `message` hydrates `msg_eq_raw` rows losslessly!
        let raw_batch = reader.read_stripe_columns(0, &["raw_data", "message"]).unwrap();
        for i in 0..256 {
            assert_eq!(
                raw_batch.get_str("raw_data", i),
                records[i].payload["raw_data"].as_str().unwrap()
            );
            assert_eq!(
                raw_batch.get_str("message", i),
                records[i].payload["message"].as_str().unwrap()
            );
        }
    }

    #[test]
    fn test_single_get_uuidv8_reconstruction_and_48h_delayed_events() {
        let base_ts = 1_760_000_000_000i64;
        let delay_48h = 48 * 3600 * 1000i64;
        let mut records = Vec::new();
        for i in 0..2_000usize {
            let stid = (i % 4) as u16 + 1; // 4 interleaved source_type_ids!
            let ev_ts = base_ts + (i as i64) * 500;
            let ing_ts = if i % 10 == 0 {
                ev_ts + delay_48h // 48-hour delayed event!
            } else {
                ev_ts + 25
            };
            let msg = format!("Auth event #{i} for host-{}", i % 50);
            let raw = if i % 2 == 0 {
                msg.clone()
            } else {
                format!("RAW::{msg}::ext={i}")
            };
            let payload = json!({
                "class_uid": 3002,
                "user": { "name": format!("user-{}", i % 100) },
                "src_endpoint": { "ip": format!("10.{}.{}.{}", (i / 65536) % 256, (i / 256) % 256, i % 256) },
                "message": msg,
                "raw_data": raw,
                "enrichments": [{ "name": "geo", "value": "US" }]
            });
            records.push(make_record(
                ev_ts,
                ing_ts,
                3002,
                OcsfVersion::V1_9,
                stid,
                &format!("source_{stid}"),
                (i as u64).wrapping_mul(0x1234_5679),
                payload,
            ));
        }

        let tmp = tempfile::NamedTempFile::new().unwrap();
        SegmentWriter::write_to_file(
            tmp.path(),
            records.clone(),
            WriterConfig {
                segment_id: "seg-uuid".into(),
                ..Default::default()
            },
        )
        .unwrap();

        let telemetry = IoTelemetry::new();
        let file_reader =
            Arc::new(LocalFileReader::open_with_telemetry(tmp.path(), Arc::clone(&telemetry)).unwrap());
        let reader = SegmentReader::open_header(file_reader).unwrap();
        // Opening header took EXACTLY 1 single tail-GET!
        assert_eq!(telemetry.get_count(), 1);

        // Fetch 50 random UUIDv8s (including 48h-delayed events) -> EXACTLY 1 range-GET per hit!
        for &idx in &[0usize, 10, 100, 333, 500, 1000, 1500, 1990, 1999] {
            telemetry.reset();
            let rec = &records[idx];
            let got = reader.fetch_raw_event_by_id(&rec.id).unwrap();
            assert_eq!(
                telemetry.get_count(),
                1,
                "UUIDv8 fetch for idx={idx} must take EXACTLY 1 range-GET"
            );
            let (stid, val) = got.expect("UUIDv8 must be found");
            assert_eq!(stid, rec.source_type_id);
            assert_eq!(val, rec.payload);
        }

        // Absent UUIDv8 -> 0 range-GETs!
        telemetry.reset();
        let missing_id = mint_uuidv8(base_ts + 123_456, 3002, 7, 0xDEAD_BEEF_1234);
        assert!(reader.fetch_raw_event_by_id(&missing_id).unwrap().is_none());
        assert_eq!(telemetry.get_count(), 0);
    }

    #[test]
    fn test_realistic_wire_compression_ratio_above_8_5x() {
        // Honest Carbon-vetted mixed corpus with:
        // - True PRNG 62-bit random UUIDv8 tails (incompressible 6.5–7.5B/ev)
        // - >= 74% rows with >40B SHA-256 hashes & Base64 tokens (Zipfian pool of 256 binaries)
        // - Linear-NDV IPs, nested `file.hashes[]`, `enrichments[]`, `resources[].labels[]`
        // - 50% split `message != raw_data`
        // - Noisy dynamic `unmapped.pod_hash_xxxx` keys (unique per row -> stays in `unmapped_tail`)
        let base_ts = 1_760_000_000_000i64;
        let num_rows = 16_384usize; // 2 full 8,192-row stripes

        let mut rng_state = 0x5EED_CAFE_BABE_1234u64;
        let mut next_u64 = || -> u64 {
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            rng_state ^ (rng_state >> 29)
        };

        // 256 realistic distinct binary SHA-256 hashes + Base64 cmd templates
        let mut sha_pool = Vec::with_capacity(256);
        for b in 0..256u64 {
            let a = next_u64();
            let c = next_u64();
            let d = next_u64();
            let e = next_u64();
            sha_pool.push((
                format!("bin_{b:03}.exe"),
                format!("{a:016x}{c:016x}{d:016x}{e:016x}"),
                format!(
                    "powershell.exe -NoProfile -EncodedCommand ZWNobyB7e309{:016x}{:016x} -Target bin_{b:03}",
                    a, c
                ),
            ));
        }

        let mut records = Vec::with_capacity(num_rows);
        for i in 0..num_rows {
            // Zipf-ish binary selection (most common binaries repeat, long tail up to 256)
            let bin_idx = if i % 4 != 0 { i % 24 } else { (next_u64() as usize) % 256 };
            let (pname, sha256_hex, cmd_base) = &sha_pool[bin_idx];
            let host = format!("prod-web-{:03}.us-east-1.corp.local", i % 200);
            let user = format!("svc_worker_{:02}", i % 64);
            let ip_rng = next_u64();
            let src_ip = format!("10.{}.{}.{}", (ip_rng >> 16) & 0xFF, (ip_rng >> 8) & 0xFF, (ip_rng & 0xFE) + 1);
            let dst_ip = format!("172.16.{}.{}", (ip_rng >> 24) & 0xFF, ((ip_rng >> 32) & 0xFE) + 1);
            let cmd = format!("{cmd_base} --req-id={}", i % 2048);
            let msg = format!("Process {pname} executed by {user} on {host} from {src_ip} to {dst_ip}: {cmd}");
            let raw = if i % 2 == 0 {
                msg.clone()
            } else {
                format!("{{\"source\":\"sysmon\",\"host\":\"{host}\",\"user\":\"{user}\",\"src\":\"{src_ip}\",\"dst\":\"{dst_ip}\",\"cmd\":\"{cmd}\",\"sha256\":\"{sha256_hex}\"}}")
            };

            let payload = json!({
                "class_uid": 1007,
                "category_uid": 1,
                "activity_id": 1,
                "status_id": 1,
                "metadata": { "version": "1.9.0", "product": { "name": "Sysmon", "vendor_name": "Microsoft" } },
                "device": { "hostname": host, "ip": src_ip },
                "src_endpoint": { "ip": src_ip, "port": 40000 + (i % 20000) },
                "dst_endpoint": { "ip": dst_ip, "port": 443 },
                "actor": { "user": { "name": user, "domain": "CORP" } },
                "process": {
                    "name": pname,
                    "pid": 1000 + (i % 30000),
                    "cmd_line": cmd,
                    "file": {
                        "path": format!("/usr/bin/{pname}"),
                        "hashes": [
                            { "algorithm": "SHA-256", "algorithm_id": 3, "value": sha256_hex },
                            { "algorithm": "MD5", "algorithm_id": 1, "value": &sha256_hex[..32] }
                        ]
                    }
                },
                "enrichments": [
                    { "name": "geo", "value": "US" },
                    { "name": "asset", "provider": "cmdb", "value": "tier-1" }
                ],
                "resources": [
                    { "uid": format!("host-{:03}", i % 200), "labels": ["prod", "pci"] }
                ],
                "message": msg,
                "raw_data": raw,
                "unmapped": {
                    "rule_group": "standard_exec",
                    format!("pod_hash_{i:05}"): format!("p{}", i % 1000)
                }
            });

            records.push(make_record(
                base_ts + (i as i64) * 5,
                base_ts + (i as i64) * 5 + 10,
                1007,
                OcsfVersion::V1_9,
                1,
                "windows_sysmon",
                next_u64(),
                payload,
            ));
        }

        let t0 = Instant::now();
        let (bytes, meta) = SegmentWriter::write_to_vec(
            records,
            WriterConfig {
                segment_id: "seg-ratio".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let elapsed = t0.elapsed();

        let ratio = meta.raw_wire_bytes as f64 / meta.segment_file_bytes as f64;
        let bytes_per_ev = meta.segment_file_bytes as f64 / meta.row_count as f64;
        let wire_per_ev = meta.raw_wire_bytes as f64 / meta.row_count as f64;

        println!(
            "[storage-ratio] rows={} wire={:.1} B/ev seg={:.1} B/ev ratio={:.2}x elapsed={:?}",
            meta.row_count, wire_per_ev, bytes_per_ev, ratio, elapsed
        );
        for (sec, b) in &meta.section_bytes {
            println!("  section {:18}: {:8} B ({:5.2} B/ev)", sec, b, *b as f64 / meta.row_count as f64);
        }

        assert_eq!(meta.section_bytes.values().sum::<u64>(), meta.segment_file_bytes);
        assert_eq!(bytes.len() as u64, meta.segment_file_bytes);
        assert!(
            ratio >= 8.5,
            "expected all-in wire compression >= 8.5x, got {ratio:.2}x ({bytes_per_ev:.1} B/ev vs {wire_per_ev:.1} B/ev)"
        );
    }

    #[test]
    fn test_12_monthly_packfiles_cold_s3_365d_pruning_and_uuidv8_routing() {
        let year_start_ms = 1_767_225_600_000i64; // 2026-01-01T00:00:00Z
        let day_ms = 86_400_000i64;
        let month_ms = 30 * day_ms;
        let delay_48h = 48 * 3600 * 1000i64;

        let rare_sha256 = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f";
        let rare_cmd_needle = "evil_cobalt_beacon_991";

        let mut packfile_blobs: Vec<Vec<u8>> = Vec::with_capacity(12);
        let mut needle_uuid: [u8; 16] = [0u8; 16];
        let mut needle_seg_id = String::new();

        // Build 12 monthly packfiles (each containing 4 segments = 48 segments across 365 days).
        for m in 0..12usize {
            let mut pb = PackfileBuilder::new(format!("2026-{:02}", m + 1), "tenant-acme");
            for d in 0..4usize {
                let seg_start = year_start_ms + (m as i64) * month_ms + (d as i64) * 7 * day_ms;
                let seg_id = format!("seg-2026-{:02}-w{d}", m + 1);
                let mut recs = Vec::with_capacity(128);
                for r in 0..128usize {
                    let is_needle = m == 8 && d == 2 && r == 77;
                    let ev_ts = seg_start + (r as i64) * 60_000;
                    let ing_ts = if is_needle { ev_ts + delay_48h } else { ev_ts + 50 };
                    let sha = if is_needle {
                        rare_sha256.to_string()
                    } else {
                        format!("{:016x}{:016x}{:016x}{:016x}", m, d, r, 0x1111_2222u64)
                    };
                    let cmd = if is_needle {
                        format!("powershell.exe -enc {rare_cmd_needle}")
                    } else {
                        format!("/usr/bin/app --month={m} --day={d} --row={r}")
                    };
                    let rec = make_record(
                        ev_ts,
                        ing_ts,
                        1007,
                        OcsfVersion::V1_9,
                        1,
                        "sysmon",
                        (m * 10_000 + d * 1000 + r) as u64,
                        json!({
                            "class_uid": 1007,
                            "process": {
                                "cmd_line": cmd,
                                "file": { "hashes": [{ "algorithm": "SHA-256", "value": sha }] }
                            }
                        }),
                    );
                    if is_needle {
                        needle_uuid = rec.id;
                        needle_seg_id = seg_id.clone();
                    }
                    recs.push(rec);
                }

                let (seg_bytes, _) = SegmentWriter::write_to_vec(
                    recs,
                    WriterConfig {
                        segment_id: seg_id.clone(),
                        tenant_id: "tenant-acme".into(),
                        logical_path: Some(format!("s3://lake/{seg_id}.oseg")),
                        ..Default::default()
                    },
                )
                .unwrap();
                let seg_reader =
                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap();
                pb.add_segment_reader(&seg_reader).unwrap();
            }
            packfile_blobs.push(pb.build_bytes().unwrap());
        }

        // Cold stateless pod: open all 12 monthly packfiles IN PARALLEL behind SimulatedS3Reader(45ms RTT)
        // and prune a 365-day rare 64B SHA-256 IOC + trigram needle in < 500 ms wall-clock!
        let shared_tel = IoTelemetry::new();
        let t0 = Instant::now();
        let readers: Vec<PackfileReader> = std::thread::scope(|s| {
            let handles: Vec<_> = packfile_blobs
                .into_iter()
                .map(|blob| {
                    let tel = Arc::clone(&shared_tel);
                    s.spawn(move || {
                        let s3 = Arc::new(SimulatedS3Reader::from_bytes_with_telemetry(
                            blob,
                            Duration::from_millis(45),
                            tel,
                        ));
                        PackfileReader::open(s3).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let query = PackfilePruneQuery {
            min_event_time_ms: None,
            max_event_time_ms: None,
            class_uids: Some(vec![1007]),
            rbac: RbacScope::default(),
            required_tokens: vec![rare_sha256.to_string()],
            required_values: vec![],
            required_trigrams: vec![rare_cmd_needle.to_string()],
        };

        let mut survivors = Vec::new();
        let per_pack_survivors: Vec<Vec<CandidateStripe>> = std::thread::scope(|s| {
            let hs: Vec<_> = readers
                .iter()
                .map(|pr| {
                    let q = &query;
                    s.spawn(move || pr.prune_stripes(q).unwrap())
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for v in per_pack_survivors {
            survivors.extend(v);
        }
        let elapsed = t0.elapsed();

        println!(
            "[packfile-365d] cold boot + 365d rare IOC prune: {:?} | S3 GETs={} | bytes={} | survivors={}",
            elapsed,
            shared_tel.get_count(),
            shared_tel.bytes_read(),
            survivors.len()
        );

        // OCSFPK02: 2 GETs/packfile for metadata-only open (24) + 12 seg_summary_blob GETs (36)
        // + 1 trigram_blob GET on the 1 surviving month (37) -> < 500ms real wall-clock @ 45ms RTT!
        assert!(
            shared_tel.get_count() <= 40,
            "expected <= 40 total S3 GETs across 12 OCSFPK02 packfiles, got {}",
            shared_tel.get_count()
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "365d cold prune took {elapsed:?} (>= 500ms)"
        );
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].segment_id, needle_seg_id);

        // Fail-closed RBAC skips denied `source_type_id = 1` cleanly (0 survivors!)
        let denied_query = PackfilePruneQuery {
            rbac: RbacScope {
                denied_source_type_ids: vec![1],
                ..Default::default()
            },
            ..query
        };
        let denied_survivors: Vec<_> = readers
            .iter()
            .flat_map(|pr| pr.prune_stripes(&denied_query).unwrap())
            .collect();
        assert!(denied_survivors.is_empty());

        // 0-ns `UUIDv8` routing finds exact segment of 48h-delayed event across all 12 packfiles!
        let routed: Vec<&SegmentMeta> = readers
            .iter()
            .flat_map(|pr| pr.route_uuidv8(&needle_uuid))
            .collect();
        assert_eq!(routed.len(), 1);
        assert_eq!(routed[0].segment_id, needle_seg_id);

        // Checksum verification on packfile 0
        readers[0].verify_checksum().unwrap();
    }

    #[test]
    fn test_uid_eq_id_elision_zero_raw_ocsf_and_lossless_single_get_reconstruction() {
        let base_ts = 1_760_000_000_000i64;
        let num_rows = 1_000usize;
        let mut records = Vec::with_capacity(num_rows);

        for i in 0..num_rows {
            let stid = (i % 3) as u16 + 1;
            let ev_ts = base_ts + (i as i64) * 100;
            let id = mint_uuidv8(ev_ts, 1007, 1, (i as u64).wrapping_mul(0x9E37_79B9) + 7);
            let canonical_uid = uuid::Uuid::from_bytes(id).to_string();
            // 95% canonical UUIDv8 in metadata.uid, 5% custom vendor UID
            let meta_uid = if i % 20 == 0 {
                format!("vendor-custom-uid-{i:04}")
            } else {
                canonical_uid.clone()
            };

            let msg = format!("Process exec #{i} host-{:02}", i % 16);
            let raw = if i % 2 == 0 {
                msg.clone()
            } else {
                format!("RAW_JSON::{msg}::seq={i}")
            };

            let mut unmapped = serde_json::Map::new();
            unmapped.insert("vendor_tag".into(), json!("shred_me_frequently"));
            unmapped.insert(format!("ephemeral_key_{i:04}"), json!(format!("val-{i}")));
            if i % 5 == 0 {
                // Dotted literal key inside unmapped must stay verbatim in unmapped_tail
                unmapped.insert("dotted.vendor.key".into(), json!("keep_verbatim"));
            }

            let payload = json!({
                "class_uid": 1007,
                "activity_id": 1,
                "metadata": {
                    "version": "1.9.0",
                    "uid": meta_uid,
                    "product": { "name": "Sysmon" }
                },
                "device": {
                    "hostname": format!("host-{:02}.corp.local", i % 16),
                    "nullable_field": if i % 7 == 0 { Value::Null } else { json!("present") },
                    "empty_obj": if i % 11 == 0 { json!({}) } else { json!({"k": "v"}) },
                    "empty_arr": if i % 13 == 0 { json!([]) } else { json!(["x"]) },
                    "tags": {
                        "kubernetes.io/hostname": format!("node-{:02}", i % 8),
                        "env": "prod"
                    }
                },
                "process": {
                    "cmd_line": format!("C:\\Windows\\System32\\cmd.exe /c echo row_{i:04}"),
                    "file": {
                        "hashes": [
                            { "algorithm": "SHA-256", "algorithm_id": 3, "value": format!("{:064x}", i + 1) },
                            { "algorithm": "MD5", "algorithm_id": 1, "value": format!("{:032x}", i + 1) }
                        ]
                    }
                },
                "enrichments": [
                    { "name": "geo", "value": "US", "extra": if i % 9 == 0 { Value::Null } else { json!("ok") } },
                    { "name": "ioc", "provider": "misp", "value": format!("ind-{i}") }
                ],
                "attacks": [
                    {
                        "technique": { "uid": "T1059", "name": "Scripting" },
                        "tactics": [
                            { "uid": "TA0002", "name": "Execution" },
                            { "uid": "TA0005", "name": "Defense Evasion" }
                        ]
                    }
                ],
                "resources": [
                    { "uid": format!("res-{i}-a"), "labels": if i % 17 == 0 { json!([]) } else { json!(["prod", "edge"]) } },
                    { "uid": format!("res-{i}-b"), "labels": ["canary"] }
                ],
                "message": msg,
                "raw_data": raw,
                "unmapped": Value::Object(unmapped)
            });

            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            records.push(OcsfRecord {
                id,
                event_time_ms: ev_ts,
                ingest_time_ms: ev_ts + 10,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: stid,
                source_type: format!("src_{stid}"),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }

        // Use stripe_rows = 300 so we exercise multi-stripe (4 stripes) + multi-source routing!
        let (bytes, meta) = SegmentWriter::write_to_vec(
            records.clone(),
            WriterConfig {
                segment_id: "seg-zero-raw-ocsf".into(),
                stripe_rows: 300,
                ..Default::default()
            },
        )
        .unwrap();

        // 1. Duplicate `raw_ocsf` section MUST be completely eliminated (`0 B/ev`)!
        assert_eq!(meta.section_bytes.get("raw_ocsf").copied().unwrap_or(0), 0);
        assert_eq!(meta.section_bytes.values().sum::<u64>(), meta.segment_file_bytes);

        let telemetry = IoTelemetry::new();
        let mem = Arc::new(MemoryByteReader::with_telemetry(bytes, Arc::clone(&telemetry)));
        let reader = SegmentReader::open_header(mem).unwrap();
        assert_eq!(telemetry.get_count(), 1);
        assert_eq!(reader.stripe_count(), 4);

        // 2. Verify `uid_eq_id` 1-bit elision activated on `metadata.uid`!
        let s0 = reader.stripe_dir(0).unwrap();
        let uid_meta = s0.columns.get("metadata.uid").expect("metadata.uid column");
        assert!(uid_meta.has_uid_eq_id, "metadata.uid should enable uid_eq_id elision");
        assert!(
            uid_meta.len < 512,
            "metadata.uid with 95% uid_eq_id elision should be tiny, got {} B",
            uid_meta.len
        );

        // 3. Verify H4 column isolation: reading ONLY `process.cmd_line` reads 0 bytes of `raw_data`!
        telemetry.reset();
        let h4_batch = reader.read_stripe_columns(0, &["process.cmd_line"]).unwrap();
        assert_eq!(telemetry.get_count(), 1);
        assert_eq!(telemetry.bytes_read(), s0.columns["process.cmd_line"].len as u64);
        assert_eq!(h4_batch.row_count, 300);

        // 4. Verify transparent `metadata.uid` hydration via `read_stripe_columns` WITHOUT requesting `_id`!
        let uid_batch = reader.read_stripe_columns(0, &["metadata.uid"]).unwrap();
        assert!(
            !uid_batch.columns.contains_key("_id"),
            "_id must not leak into batch when caller did not request it"
        );
        let id_batch = reader.read_stripe_columns(0, &["_id", "metadata.uid"]).unwrap();
        let mut by_id = std::collections::HashMap::with_capacity(records.len());
        for r in &records {
            by_id.insert(r.id, r);
        }
        for row in 0..uid_batch.row_count {
            let rid = match &id_batch.columns.get("_id").unwrap().values {
                crate::storage::dremel::ColumnValues::Fixed16(v) => v[row],
                _ => panic!("_id must be Fixed16"),
            };
            let expected_uid = by_id[&rid].payload["metadata"]["uid"].as_str().unwrap();
            assert_eq!(uid_batch.get_str("metadata.uid", row), expected_uid);
            assert_eq!(id_batch.get_str("metadata.uid", row), expected_uid);
        }

        // 5. Verify 100% lossless columnar `fetch_raw_event_by_id` in EXACTLY 1 range-GET per hit
        //    across all 4 stripes and all 3 interleaved source_type_ids!
        for &idx in &[0usize, 1, 5, 7, 9, 11, 13, 17, 20, 34, 99, 299, 300, 512, 777, 980, 999] {
            telemetry.reset();
            let rec = &records[idx];
            let got = reader.fetch_raw_event_by_id(&rec.id).unwrap();
            assert_eq!(
                telemetry.get_count(),
                1,
                "UUIDv8 columnar reconstruction for idx={idx} must take EXACTLY 1 range-GET"
            );
            let (stid, val) = got.expect("UUIDv8 must be found");
            assert_eq!(stid, rec.source_type_id);
            assert_eq!(val, rec.payload, "100% lossless JSON mismatch at idx={idx}");
        }

        // 6. Absent UUIDv8 -> 0 range-GETs!
        telemetry.reset();
        let missing_id = mint_uuidv8(base_ts + 50_000, 1007, 1, 0xCAFE_BABE_DEAD);
        assert!(reader.fetch_raw_event_by_id(&missing_id).unwrap().is_none());
        assert_eq!(telemetry.get_count(), 0);
    }

    #[test]
    fn test_polymorphic_widening_dollar_value_struct_and_bounds() {
        let base_ts = 1_760_000_000_000i64;
        let big_i64_over_2_53: i64 = 9_007_199_254_740_993; // 2^53 + 1 (loses LSB in f64!)
        let max_u64: u64 = u64::MAX; // 18446744073709551615

        let payloads = vec![
            json!({
                "class_uid": 4001,
                "src_endpoint": { "port": 443 },
                "big_num": -1i64,
                "precise_num": big_i64_over_2_53,
                "homo_port": 80,
                "items": [
                    { "$value": "literal_dollar_value_0", "tag": "alpha" },
                    { "$value": "literal_dollar_value_1", "tag": "beta" }
                ],
                "mixed_arr": ["hello", { "$value": "x" }, 42, null, {}, [1, 2]]
            }),
            json!({
                "class_uid": 4001,
                "src_endpoint": { "port": "unknown" },
                "big_num": max_u64,
                "precise_num": 1.5f64,
                "homo_port": 443,
                "items": [
                    { "$value": "only_dollar_value" }
                ],
                "mixed_arr": [true, 9_007_199_254_740_993i64, "str"]
            }),
            json!({
                "class_uid": 4001,
                "src_endpoint": { "port": true },
                "big_num": 0u64,
                "precise_num": "not_a_number",
                "homo_port": 8080,
                "items": []
            }),
        ];

        let mut records = Vec::new();
        for (i, p) in payloads.into_iter().enumerate() {
            records.push(make_record(
                base_ts + (i as i64) * 100,
                base_ts + (i as i64) * 100 + 1,
                4001,
                OcsfVersion::V1_9,
                1,
                "netflow",
                (i + 1) as u64,
                p,
            ));
        }

        let (bytes, _) = SegmentWriter::write_to_vec(records.clone(), WriterConfig::default()).unwrap();
        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap();
        reader.verify_checksum().unwrap();

        let s0 = reader.stripe_dir(0).unwrap();
        // Polymorphic columns flagged; homogeneous columns pay 0 B tag overhead!
        assert!(s0.columns["src_endpoint.port"].is_polymorphic);
        assert!(s0.columns["big_num"].is_polymorphic);
        assert!(s0.columns["precise_num"].is_polymorphic);
        assert!(!s0.columns["homo_port"].is_polymorphic);

        // 100% JSON-type-exact round-trip on EVERY row (443 != "443", 2^53+1 intact, u64::MAX intact,
        // `{"$value": "x"}` intact, mixed array intact)!
        for (i, rec) in records.iter().enumerate() {
            let (stid, val) = reader
                .fetch_raw_event_by_id(&rec.id)
                .unwrap()
                .expect("record must be found");
            assert_eq!(stid, rec.source_type_id);
            assert_eq!(val, rec.payload, "polymorphic/dollar-value mismatch at row {i}");
        }

        // Verify `ArrayStructStripe::reconstruct_row` also preserves `{"$value": ...}` verbatim!
        let items_arr = reader.read_array_struct_stripe(0, "items").unwrap();
        assert_eq!(items_arr.reconstruct_row(0), records[0].payload["items"]);
        assert_eq!(items_arr.reconstruct_row(1), records[1].payload["items"]);

        let mixed_arr = reader.read_array_struct_stripe(0, "mixed_arr").unwrap();
        assert_eq!(mixed_arr.reconstruct_row(0), records[0].payload["mixed_arr"]);
        assert_eq!(mixed_arr.reconstruct_row(1), records[1].payload["mixed_arr"]);

        // Anti-zip-bomb bounded Zstd cap rejects oversized declarations!
        assert!(zstd_decompress_bounded(&[0u8; 4], MAX_DECOMPRESSED_CHUNK_BYTES + 1).is_err());

        // Streaming Sha256Hasher matches one-shot sha256 across odd chunk boundaries!
        let sample: Vec<u8> = (0..10_000).map(|i| (i * 37 % 251) as u8).collect();
        let mut h = Sha256Hasher::new();
        for chunk in sample.chunks(73) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), sha256(&sample));
    }

    #[test]
    fn test_256_row_miniblocks_full_stripe_low_transfer_and_bandwidth_throttle() {
        let base_ts = 1_760_000_000_000i64;
        let num_rows = 8_192usize; // 1 full 8,192-row stripe = 32 PAX-256 mini-blocks!
        let mut rng_state = 0x1337_C0DE_DEAD_BEEFu64;
        let mut next_u64 = || -> u64 {
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            rng_state ^ (rng_state >> 29)
        };

        let mut records = Vec::with_capacity(num_rows);
        for i in 0..num_rows {
            let stid = (i % 2) as u16 + 1;
            let host = format!("prod-srv-{:03}.corp.local", i % 150);
            let src_ip = format!("10.{}.{}.{}", (i / 4096) % 256, (i / 64) % 256, (i % 63) + 1);
            let sha = format!("{:016x}{:016x}{:016x}{:016x}", next_u64(), next_u64(), next_u64(), next_u64());
            let cmd = format!(
                "C:\\Windows\\System32\\powershell.exe -NoProfile -EncodedCommand ZWNobyB7e309{:016x} --row={i}",
                next_u64()
            );
            let raw = format!(
                "{{\"host\":\"{host}\",\"ip\":\"{src_ip}\",\"cmd\":\"{cmd}\",\"sha\":\"{sha}\",\"nonce\":\"{:016x}{:016x}\"}}",
                next_u64(),
                next_u64()
            );
            let payload = json!({
                "class_uid": 1007,
                "activity_id": 1,
                "device": { "hostname": host },
                "src_endpoint": { "ip": src_ip, "port": 30000 + (i % 30000) },
                "process": {
                    "pid": 100 + i,
                    "cmd_line": cmd,
                    "file": {
                        "hashes": [
                            { "algorithm": "SHA-256", "value": sha }
                        ]
                    }
                },
                "enrichments": [
                    { "name": "geo", "value": "US" },
                    { "name": "ioc", "provider": "misp", "value": format!("tag-{}", i % 256) }
                ],
                "message": format!("Proc exec row {i} on {host}"),
                "raw_data": raw,
                "unmapped": {
                    "tier": "gold",
                    format!("ephem_{i:05}"): format!("v{:08x}", next_u64() as u32)
                }
            });
            records.push(make_record(
                base_ts + (i as i64) * 10,
                base_ts + (i as i64) * 10 + 2,
                1007,
                OcsfVersion::V1_9,
                stid,
                &format!("src_{stid}"),
                next_u64(),
                payload,
            ));
        }

        let (bytes, meta) = SegmentWriter::write_to_vec(records.clone(), WriterConfig::default()).unwrap();
        assert_eq!(meta.section_bytes["raw_ocsf"], 0);
        assert_eq!(meta.section_bytes.values().sum::<u64>(), meta.segment_file_bytes);

        let telemetry = IoTelemetry::new();
        let mem = Arc::new(MemoryByteReader::with_telemetry(bytes, Arc::clone(&telemetry)));
        let reader = SegmentReader::open_header(mem).unwrap();
        let s0 = reader.stripe_dir(0).unwrap();

        assert_eq!(s0.mini_blocks.len(), 32, "8,192-row stripe must have 32 PAX-256 mini-blocks");
        assert!(
            s0.data_len > 300 * 1024,
            "full stripe should be >300 KiB to exercise 256-row mini-block fast path, got {} B",
            s0.data_len
        );

        // 1. H4 isolation on full 8,192-row stripe: 1 single GET, exact `process.cmd_line.len`, 0 B `raw_data`!
        telemetry.reset();
        let h4_batch = reader.read_stripe_columns(0, &["process.cmd_line"]).unwrap();
        assert_eq!(telemetry.get_count(), 1, "H4 on 8,192-row stripe must coalesce to 1 GET");
        assert_eq!(telemetry.bytes_read(), s0.columns["process.cmd_line"].len as u64);
        assert_eq!(h4_batch.row_count, num_rows);

        // 2. 256-row mini-block bare-UUIDv8 fetches across stripe: massive transfer reduction + 100% lossless!
        let mut total_fetch_bytes = 0u64;
        let sample_indices = [0usize, 17, 255, 256, 513, 1024, 2049, 4096, 6144, 8191];
        for &idx in &sample_indices {
            telemetry.reset();
            let rec = &records[idx];
            let (stid, val) = reader
                .fetch_raw_event_by_id(&rec.id)
                .unwrap()
                .expect("must find UUIDv8");
            assert_eq!(stid, rec.source_type_id);
            assert_eq!(val, rec.payload, "100% lossless mini-block reconstruction at idx={idx}");
            let b = telemetry.bytes_read();
            total_fetch_bytes += b;
            assert!(
                b < (s0.data_len as u64) / 5,
                "mini-block fetch read {b} B vs full stripe {} B (expected >5x reduction!)",
                s0.data_len
            );
        }
        let avg_fetch_kib = (total_fetch_bytes as f64 / sample_indices.len() as f64) / 1024.0;
        let full_stripe_kib = s0.data_len as f64 / 1024.0;
        println!(
            "[miniblock-256] full_stripe={full_stripe_kib:.1} KiB | avg_uuid_fetch={avg_fetch_kib:.1} KiB ({:.1}x reduction!)",
            full_stripe_kib / avg_fetch_kib
        );

        // 3. Shared NIC bandwidth throttle on IoTelemetry serializes concurrent transfers!
        let bw_tel = IoTelemetry::with_bandwidth_limit(20 * 1024 * 1024); // 20 MiB/s cap
        let payload_blob = vec![0xABu8; 256 * 1024]; // 256 KiB per read
        let t_bw = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..8 {
                // 8 * 256 KiB = 2 MiB @ 20 MiB/s -> >= 90ms aggregate NIC transfer!
                let tel = Arc::clone(&bw_tel);
                let blob = payload_blob.clone();
                s.spawn(move || {
                    let s3 = SimulatedS3Reader::from_bytes_with_telemetry(
                        blob,
                        Duration::ZERO,
                        tel,
                    );
                    let _ = s3.read_range(0, 256 * 1024).unwrap();
                });
            }
        });
        let bw_elapsed = t_bw.elapsed();
        assert!(
            bw_elapsed >= Duration::from_millis(80),
            "aggregate 20 MiB/s NIC cap for 2 MiB should take >=80ms, took {bw_elapsed:?}"
        );
    }

    #[test]
    fn test_ocsfpk02_zero_trigram_bytes_binaryfuse16_partition_and_fail_closed_rbac() {
        use std::sync::Mutex;

        struct RangeSpy {
            inner: MemoryByteReader,
            ranges: Mutex<Vec<(u64, u64)>>,
        }
        impl RangeSpy {
            fn new(bytes: Vec<u8>) -> Self {
                Self {
                    inner: MemoryByteReader::new(bytes),
                    ranges: Mutex::new(Vec::new()),
                }
            }
            fn overlap_bytes(&self, start: u64, len: u64) -> u64 {
                let end = start + len;
                let guard = self.ranges.lock().unwrap();
                guard
                    .iter()
                    .map(|&(a, b)| {
                        let lo = a.max(start);
                        let hi = b.min(end);
                        hi.saturating_sub(lo)
                    })
                    .sum()
            }
        }
        impl ByteRangeReader for RangeSpy {
            fn len(&self) -> Result<u64> {
                self.inner.len()
            }
            fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
                self.ranges
                    .lock()
                    .unwrap()
                    .push((offset, offset + len as u64));
                self.inner.read_range(offset, len)
            }
        }

        let base_ts = 1_767_225_600_000i64;
        let rare_sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

        let mut pb = PackfileBuilder::for_partition("2026-06-15", "tenant-a", Some(1007));
        let mut needle_id = [0u8; 16];

        // Build 6 multi-stripe segments (2 stripes × 256 rows = 512 rows each).
        for seg_i in 0..6usize {
            let mut recs = Vec::with_capacity(512);
            for r in 0..512usize {
                let is_needle = seg_i == 4 && r == 300;
                let sha = if is_needle {
                    rare_sha.to_string()
                } else {
                    format!("{:016x}{:016x}{:016x}{:016x}", seg_i, r, 0xAAAA_BBBBu64, r * 17)
                };
                let rec = make_record(
                    base_ts + (seg_i as i64) * 3_600_000 + (r as i64) * 1000,
                    base_ts + (seg_i as i64) * 3_600_000 + (r as i64) * 1000 + 10,
                    1007,
                    OcsfVersion::V1_9,
                    1,
                    "sysmon",
                    (seg_i * 1000 + r) as u64,
                    json!({
                        "class_uid": 1007,
                        "process": {
                            "cmd_line": format!("powershell.exe -File script_{seg_i}_{r}.ps1"),
                            "file": { "hashes": [{ "algorithm": "SHA-256", "value": sha }] }
                        }
                    }),
                );
                if is_needle {
                    needle_id = rec.id;
                }
                recs.push(rec);
            }
            let (seg_bytes, _) = SegmentWriter::write_to_vec(
                recs,
                WriterConfig {
                    segment_id: format!("seg-day-{seg_i}"),
                    tenant_id: "tenant-a".into(),
                    stripe_rows: 256,
                    ..Default::default()
                },
            )
            .unwrap();
            let sr = SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap();
            pb.add_segment_reader(&sr).unwrap();
        }

        let pf_bytes = pb.build_bytes().unwrap();
        assert_eq!(&pf_bytes[0..8], b"OCSFPK02");

        let spy = Arc::new(RangeSpy::new(pf_bytes));
        let pf = PackfileReader::open(spy.clone()).unwrap();
        assert!(pf.header().seg_summary_blob_len > 0);
        assert!(pf.header().raw_token_blob_len > 0);
        assert!(pf.header().trigram_blob_len > 0);

        // 1. Token-only rare 64B SHA-256 IOC hunt MUST read EXACTLY 0 B of `trigram_blob`!
        let ioc_query = PackfilePruneQuery {
            required_tokens: vec![rare_sha.to_string()],
            rbac: RbacScope::for_tenant_allowlist("tenant-a", vec![1]),
            ..Default::default()
        };
        let hits = pf.prune_stripes(&ioc_query).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].segment_id, "seg-day-4");
        assert_eq!(hits[0].stripe_idx, 1);
        assert_eq!(
            spy.overlap_bytes(pf.header().trigram_blob_offset, pf.header().trigram_blob_len),
            0,
            "OCSFPK02 token-only IOC hunt MUST read 0 bytes of trigram_blob!"
        );

        // 2. Verify segment-level BinaryFuse16 FP rate across 1,000 absent SHA-256 needles (<= 2 / 6,000 probes!)
        let mut total_fps = 0usize;
        for i in 0..1_000usize {
            let absent_q = PackfilePruneQuery {
                required_tokens: vec![format!("deadbeefcafebabe{i:016x}00112233445566778899aabbccddeeff")],
                ..Default::default()
            };
            total_fps += pf.prune_stripes(&absent_q).unwrap().len();
        }
        assert!(
            total_fps <= 2,
            "BinaryFuse16 segment summaries should yield ~0.0015% FP (<=2/6000), got {total_fps}"
        );
        // STILL 0 bytes of `trigram_blob` read across all 1,001 token-only queries!
        assert_eq!(
            spy.overlap_bytes(pf.header().trigram_blob_offset, pf.header().trigram_blob_len),
            0
        );

        // 3. Partition `class_uid_filter = Some(1007)` skips class 4001 in 0 I/O!
        let wrong_class = PackfilePruneQuery {
            class_uids: Some(vec![4001]),
            required_tokens: vec![rare_sha.to_string()],
            ..Default::default()
        };
        assert!(pf.prune_stripes(&wrong_class).unwrap().is_empty());

        // 4. Fail-closed tenant isolation on BOTH `prune_stripes` and `route_uuidv8_scoped`!
        let wrong_tenant = RbacScope::for_tenant_allowlist("tenant-evil", vec![1]);
        assert!(pf
            .prune_stripes(&PackfilePruneQuery {
                rbac: wrong_tenant.clone(),
                ..ioc_query.clone()
            })
            .unwrap()
            .is_empty());
        assert!(pf.route_uuidv8_scoped(&needle_id, &wrong_tenant).is_empty());
        assert_eq!(
            pf.route_uuidv8_scoped(&needle_id, &RbacScope::for_tenant_allowlist("tenant-a", vec![1]))
                .len(),
            1
        );

        // 5. Fail-closed empty `source_type_ids` when restricted!
        let restricted = RbacScope {
            denied_source_type_ids: vec![99],
            ..Default::default()
        };
        assert!(!restricted.allows_segment("tenant-a", &[]));

        // 6. Streaming SHA-256 packfile checksum passes!
        pf.verify_checksum().unwrap();
    }

    #[test]
    fn test_segment_header_enrichment_provenance_and_source_type_counts_through_packfile() {
        let base_ts = 1_767_225_600_000i64;
        let mut recs = Vec::new();
        for i in 0..120usize {
            let (stid, stname) = if i < 70 {
                (1u16, "windows_sysmon_ocsf")
            } else if i < 105 {
                (7u16, "okta_ocsf")
            } else {
                (10u16, "conduit_proxy_ocsf")
            };
            recs.push(make_record(
                base_ts + (i as i64) * 1000,
                base_ts + (i as i64) * 1000 + 5,
                4001,
                OcsfVersion::V1_9,
                stid,
                stname,
                i as u64 + 1,
                json!({
                    "class_uid": 4001,
                    "src_endpoint": {
                        "ip": format!("198.51.100.{}", (i % 60) + 1),
                        "location": { "country": "US", "continent": "North America" },
                        "autonomous_system": { "number": 15169, "name": "Google LLC", "domain": "google.com" }
                    }
                }),
            ));
        }

        let provenance = vec![
            EnrichmentProvenanceEntry {
                feed_id: "ipinfo_lite".into(),
                snapshot_sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".into(),
                revision: "2026-11-26".into(),
                enriched_at_ms: base_ts,
            },
            EnrichmentProvenanceEntry {
                feed_id: "threatfox_ioc".into(),
                snapshot_sha256: "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa".into(),
                revision: "rev-42".into(),
                enriched_at_ms: base_ts + 10,
            },
        ];

        let (seg_bytes, meta) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "seg-prov-1".into(),
                tenant_id: "tenant-prod".into(),
                enrichment_provenance: provenance.clone(),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(meta.enrichment_provenance, provenance);
        assert_eq!(meta.source_type_counts.get(&1), Some(&70));
        assert_eq!(meta.source_type_counts.get(&7), Some(&35));
        assert_eq!(meta.source_type_counts.get(&10), Some(&15));
        assert_eq!(meta.source_type_counts.values().sum::<u64>(), 120);
        assert_eq!(meta.source_type_names.get(&1).map(String::as_str), Some("windows_sysmon_ocsf"));
        assert_eq!(meta.source_type_names.get(&7).map(String::as_str), Some("okta_ocsf"));
        assert_eq!(meta.source_type_names.get(&10).map(String::as_str), Some("conduit_proxy_ocsf"));

        // Verify persistence through SegmentReader AND PackfileBuilder -> PackfileReader (`OCSFPK02`)!
        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap();
        assert_eq!(reader.enrichment_provenance(), provenance.as_slice());
        assert_eq!(reader.source_type_counts(), &meta.source_type_counts);
        assert_eq!(reader.source_type_names(), &meta.source_type_names);

        let mut pb = PackfileBuilder::for_partition("2026-11", "tenant-prod", Some(4001));
        pb.add_segment_reader(&reader).unwrap();
        let pf_bytes = pb.build_bytes().unwrap();
        let pf = PackfileReader::open(Arc::new(MemoryByteReader::new(pf_bytes))).unwrap();
        assert_eq!(pf.segments().len(), 1);
        let pf_meta = &pf.segments()[0].meta;
        assert_eq!(pf_meta.enrichment_provenance, provenance);
        assert_eq!(pf_meta.source_type_counts, meta.source_type_counts);
        assert_eq!(pf_meta.source_type_names, meta.source_type_names);
    }

    #[test]
    fn test_ipinfo_and_sparse_ioc_enrichment_compression_delta_and_lossless_fetch() {
        let base_ts = 1_767_225_600_000i64;
        let num_rows = 8_192usize;

        let asn_table: &[(u32, &str, &str, &str, &str)] = &[
            (15169, "Google LLC", "google.com", "US", "North America"),
            (13335, "Cloudflare, Inc.", "cloudflare.com", "US", "North America"),
            (16509, "Amazon.com, Inc.", "amazon.com", "US", "North America"),
            (8075, "Microsoft Corporation", "microsoft.com", "US", "North America"),
            (32934, "Meta Platforms, Inc.", "meta.com", "US", "North America"),
            (24940, "Hetzner Online GmbH", "hetzner.com", "DE", "Europe"),
            (16276, "OVH SAS", "ovhcloud.com", "FR", "Europe"),
            (14061, "DigitalOcean, LLC", "digitalocean.com", "NL", "Europe"),
            (45102, "Alibaba (US) Technology Co., Ltd.", "alibabagroup.com", "SG", "Asia"),
            (396982, "Google LLC", "cloud.google.com", "GB", "Europe"),
            (20940, "Akamai International B.V.", "akamai.com", "DE", "Europe"),
            (54113, "Fastly, Inc.", "fastly.com", "US", "North America"),
            (4134, "Chinanet", "chinatelecom.com.cn", "CN", "Asia"),
            (4766, "Korea Telecom", "kt.com", "KR", "Asia"),
            (2516, "KDDI CORPORATION", "kddi.com", "JP", "Asia"),
            (1299, "Arelion Sweden AB", "arelion.com", "SE", "Europe"),
        ];

        let mut rng_state = 0xCAFE_BABE_1234_5678u64;
        let mut next_u64 = || -> u64 {
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            rng_state ^ (rng_state >> 29)
        };

        // 64 distinct realistic global ASNs across 16 countries/4 continents (non-periodic PRNG Zipf!)
        let mut extended_asns: Vec<(u32, String, String, &str, &str)> = Vec::with_capacity(64);
        for &(num, name, dom, cc, cont) in asn_table {
            extended_asns.push((num, name.to_string(), dom.to_string(), cc, cont));
        }
        let extra_countries = [
            ("US", "North America"),
            ("DE", "Europe"),
            ("GB", "Europe"),
            ("FR", "Europe"),
            ("NL", "Europe"),
            ("JP", "Asia"),
            ("SG", "Asia"),
            ("CA", "North America"),
            ("AU", "Oceania"),
            ("BR", "South America"),
            ("IN", "Asia"),
            ("SE", "Europe"),
        ];
        for k in 0..48usize {
            let (cc, cont) = extra_countries[k % extra_countries.len()];
            extended_asns.push((
                20_000 + (k as u32) * 3_137,
                format!("Regional Transit ISP #{k:02} Ltd."),
                format!("isp{k:02}.net"),
                cc,
                cont,
            ));
        }

        let mut base_recs = Vec::with_capacity(num_rows);
        let mut enriched_recs = Vec::with_capacity(num_rows);

        for i in 0..num_rows {
            // Honest non-periodic Zipfian PRNG selection across 64 ASNs for BOTH src & dst public IPs!
            let pick_asn = |r: u64| -> usize {
                let b = (r % 100) as usize;
                if b < 55 {
                    ((r >> 8) as usize) % 6
                } else if b < 85 {
                    6 + (((r >> 8) as usize) % 16)
                } else {
                    22 + (((r >> 8) as usize) % (extended_asns.len() - 22))
                }
            };
            let src_asn_idx = pick_asn(next_u64());
            let dst_asn_idx = pick_asn(next_u64());
            let src_public = (next_u64() % 10) < 4; // 40% public src (edge/auth), 60% RFC1918
            let src_ip = if src_public {
                format!(
                    "198.51.{}.{}",
                    (src_asn_idx % 200) + 1,
                    (next_u64() % 250) + 1
                )
            } else {
                format!(
                    "10.{}.{}.{}",
                    (next_u64() % 8),
                    (next_u64() % 32),
                    (next_u64() % 250) + 1
                )
            };
            let dst_ip = format!(
                "44.{}.{}.{}",
                (dst_asn_idx % 200) + 1,
                (next_u64() % 64),
                (next_u64() % 250) + 1
            );
            let src_port = 30000 + (next_u64() % 30000) as usize;
            let bytes_out = 512 + (next_u64() % 65536) as usize;
            let cmd = format!(
                "curl -fsSL https://api.corp.example/v2/items/{} -o /tmp/item_{}.json",
                next_u64() % 256,
                next_u64() % 64
            );
            let raw = format!(
                "2 123456789012 eni-{:04x} {src_ip} {dst_ip} {src_port} 443 6 12 {bytes_out} {} {} ACCEPT OK",
                next_u64() % 512,
                base_ts / 1000 + (i as i64),
                base_ts / 1000 + (i as i64) + 30
            );

            let base_payload = json!({
                "class_uid": 4001,
                "activity_id": 1,
                "time": base_ts + (i as i64) * 5,
                "device": { "hostname": format!("srv-{:03}.corp.local", next_u64() % 200) },
                "src_endpoint": { "ip": src_ip, "port": src_port },
                "dst_endpoint": { "ip": dst_ip, "port": 443 },
                "process": { "cmd_line": cmd },
                "traffic": { "bytes_out": bytes_out },
                "message": raw,
                "raw_data": raw
            });

            let mut enr_payload = base_payload.clone();
            if src_public {
                let (asn_num, ref asn_name, ref asn_dom, country, continent) =
                    extended_asns[src_asn_idx];
                if let Some(src_obj) = enr_payload["src_endpoint"].as_object_mut() {
                    src_obj.insert(
                        "location".into(),
                        json!({ "country": country, "continent": continent }),
                    );
                    src_obj.insert(
                        "autonomous_system".into(),
                        json!({ "number": asn_num, "name": asn_name, "domain": asn_dom }),
                    );
                }
            }
            let (asn_num, ref asn_name, ref asn_dom, country, continent) =
                extended_asns[dst_asn_idx];
            if let Some(dst_obj) = enr_payload["dst_endpoint"].as_object_mut() {
                dst_obj.insert(
                    "location".into(),
                    json!({ "country": country, "continent": continent }),
                );
                dst_obj.insert(
                    "autonomous_system".into(),
                    json!({ "number": asn_num, "name": asn_name, "domain": asn_dom }),
                );
            }
            // Sparse IOC hits (1% of rows -> lean enrichments[] ONLY on hits!)
            if i % 100 == 17 {
                enr_payload.as_object_mut().unwrap().insert(
                    "enrichments".into(),
                    json!([{
                        "provider": "threatfox",
                        "name": "ioc_ip",
                        "value": dst_ip,
                        "type": "threat_intelligence",
                        "data": {
                            "ioc_type": "ip",
                            "threat_type": "botnet_cc",
                            "confidence": 95,
                            "malware": "CobaltStrike"
                        }
                    }]),
                );
            }

            let id = mint_uuidv8(base_ts + (i as i64) * 5, 4001, 1, (i as u64) * 9973 + 11);
            let b_wb = serde_json::to_vec(&base_payload).unwrap().len();
            let e_wb = serde_json::to_vec(&enr_payload).unwrap().len();
            base_recs.push(OcsfRecord {
                id,
                event_time_ms: base_ts + (i as i64) * 5,
                ingest_time_ms: base_ts + (i as i64) * 5 + 2,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 4,
                source_type: "aws_vpc_flow_ocsf".into(),
                payload: base_payload,
                wire_bytes: b_wb,
                matched_rule_ids: Vec::new(),
            });
            enriched_recs.push(OcsfRecord {
                id,
                event_time_ms: base_ts + (i as i64) * 5,
                ingest_time_ms: base_ts + (i as i64) * 5 + 2,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 4,
                source_type: "aws_vpc_flow_ocsf".into(),
                payload: enr_payload,
                wire_bytes: e_wb,
                matched_rule_ids: Vec::new(),
            });
        }

        let provenance = vec![
            EnrichmentProvenanceEntry {
                feed_id: "ipinfo_lite".into(),
                snapshot_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
                revision: "2026-11-26".into(),
                enriched_at_ms: base_ts,
            },
            EnrichmentProvenanceEntry {
                feed_id: "threatfox".into(),
                snapshot_sha256: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".into(),
                revision: "2026-11-26".into(),
                enriched_at_ms: base_ts,
            },
        ];

        let (_base_bytes, base_meta) =
            SegmentWriter::write_to_vec(base_recs, WriterConfig::default()).unwrap();
        let (enr_bytes, enr_meta) = SegmentWriter::write_to_vec(
            enriched_recs.clone(),
            WriterConfig {
                segment_id: "seg-enriched".into(),
                enrichment_provenance: provenance.clone(),
                ..Default::default()
            },
        )
        .unwrap();

        let base_bev = base_meta.segment_file_bytes as f64 / num_rows as f64;
        let enr_bev = enr_meta.segment_file_bytes as f64 / num_rows as f64;
        let delta_bev = enr_bev - base_bev;
        println!(
            "[ipinfo+ioc-delta] base={base_bev:.2} B/ev -> enriched={enr_bev:.2} B/ev | delta=+{delta_bev:.2} B/ev (provenance={} entries)",
            enr_meta.enrichment_provenance.len()
        );
        assert!(
            delta_bev <= 6.5,
            "IPinfo + sparse IOC enrichment tax should stay <= 6.5 B/ev (target ~2-6 B/ev), got +{delta_bev:.2} B/ev"
        );

        let tel = IoTelemetry::new();
        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::with_telemetry(
            enr_bytes,
            Arc::clone(&tel),
        )))
        .unwrap();
        assert_eq!(reader.enrichment_provenance(), provenance.as_slice());
        assert_eq!(reader.source_type_counts().get(&4), Some(&(num_rows as u64)));
        assert_eq!(reader.stripe_dir(0).unwrap().mini_blocks.len(), 32);

        // Verify H4 cmd_line scan stays 1 GET & 0 B raw_data!
        tel.reset();
        let _ = reader.read_stripe_columns(0, &["process.cmd_line"]).unwrap();
        assert_eq!(tel.get_count(), 1);
        assert_eq!(
            tel.bytes_read(),
            reader.stripe_dir(0).unwrap().columns["process.cmd_line"].len as u64
        );

        // Verify lossless bare-UUIDv8 reconstruction on BOTH benign enriched & IOC-hit rows!
        for idx in [0usize, 17, 217, 4096, 8017, 8191] {
            let rec = &enriched_recs[idx];
            let (stid, val) = reader
                .fetch_raw_event_by_id(&rec.id)
                .unwrap()
                .expect("must find enriched UUIDv8");
            assert_eq!(stid, 4);
            assert_eq!(val, rec.payload, "lossless enriched JSON mismatch at row {idx}");
        }
    }

    #[test]
    fn test_prevalence_sidecar_capture_accuracy_and_compact_zstd_under_3_bev() {
        let base_ts = 1_767_225_600_000i64;
        let num_rows = 8_192usize;

        let common_sha = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let rare_sha = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef99998888";
        let short_non_hash = "abc123"; // <32 chars -> MUST be ignored!
        let bad_hex_hash = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"; // non-hex -> ignored!

        let mut recs = Vec::with_capacity(num_rows);
        for i in 0..num_rows {
            let host = format!("WKS-{:03}.corp.local", i % 64);
            // Common SHA across all 64 hosts; rare SHA strictly on WKS-000, WKS-001, WKS-002!
            let sha = if i < 3 { rare_sha } else { common_sha };
            // Mix public dst_ips (198.51.100.x, 44.x) and private/loopback/link-local/CGNAT IPs (MUST be excluded!)
            let dst_ip = match i % 8 {
                0 => "10.0.1.5".to_string(),         // RFC1918 -> excluded
                1 => "192.168.10.22".to_string(),    // RFC1918 -> excluded
                2 => "127.0.0.1".to_string(),        // loopback -> excluded
                3 => "169.254.169.254".to_string(),  // link-local -> excluded
                4 => "100.64.1.9".to_string(),       // CGNAT -> excluded
                5 => "172.16.0.4".to_string(),       // RFC1918 -> excluded
                6 => format!("198.51.100.{}", ((i / 8) % 12) + 1), // public!
                _ => format!("44.200.1.{}", ((i / 8) % 20) + 1),   // public!
            };
            let query_domain = if i < 2 {
                "RARE-BEACON.EVIL.EXAMPLE."
            } else {
                match i % 5 {
                    0 => "API.GITHUB.COM",
                    1 => "s3.us-east-1.amazonaws.com",
                    2 => "login.microsoftonline.com",
                    3 => "crates.io",
                    _ => "198.51.100.99", // IP literal in domain field -> excluded!
                }
            };
            let payload = json!({
                "class_uid": 1007,
                "time": base_ts + (i as i64) * 10,
                "device": { "hostname": host },
                "process": {
                    "cmd_line": format!("curl https://{query_domain}/v1"),
                    "file": {
                        "hashes": [
                            { "algorithm": "SHA-256", "value": sha },
                            { "algorithm": "SHORT", "value": short_non_hash },
                            { "algorithm": "BAD", "value": bad_hex_hash }
                        ]
                    }
                },
                "file": {
                    "hashes": [
                        { "algorithm": "MD5", "value": format!("0123456789abcdef0123456789abcd{:02x}", i % 16) }
                    ]
                },
                "query": { "hostname": query_domain },
                "http_request": { "url": { "hostname": "CDN.CORP.EXAMPLE" } },
                "dst_endpoint": { "ip": dst_ip, "domain": "Edge.Partner.Example" },
                "raw_data": format!("ev {i} host={host} dst={dst_ip} dom={query_domain}")
            });
            recs.push(make_record(
                base_ts + (i as i64) * 10,
                base_ts + (i as i64) * 10 + 1,
                1007,
                OcsfVersion::V1_9,
                1,
                "windows_sysmon_ocsf",
                (i as u64) + 100,
                payload,
            ));
        }

        let (seg_bytes, meta, sidecar) = SegmentWriter::write_to_vec_with_prevalence_sidecar(
            recs,
            WriterConfig {
                segment_id: "seg-prev-1".into(),
                tenant_id: "tenant-prev".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!seg_bytes.is_empty());
        assert_eq!(sidecar.segment_id, "seg-prev-1");
        assert_eq!(sidecar.tenant_id, "tenant-prev");
        assert_eq!(sidecar.min_event_time_ms, meta.min_event_time_ms);
        assert_eq!(sidecar.max_event_time_ms, meta.max_event_time_ms);

        // Verify exact normalized host counts per entity!
        let hosts_for = |kind: PrevalenceEntityKind, val: &str| -> usize {
            sidecar
                .observations
                .iter()
                .filter(|o| o.kind == kind && o.value == val)
                .count()
        };
        assert_eq!(hosts_for(PrevalenceEntityKind::FileHash, rare_sha), 3);
        assert_eq!(
            hosts_for(PrevalenceEntityKind::FileHash, &common_sha.to_ascii_lowercase()),
            64
        );
        assert_eq!(hosts_for(PrevalenceEntityKind::FileHash, short_non_hash), 0);
        assert_eq!(hosts_for(PrevalenceEntityKind::FileHash, bad_hex_hash), 0);
        assert_eq!(
            hosts_for(PrevalenceEntityKind::Domain, "rare-beacon.evil.example"),
            2
        );
        assert_eq!(hosts_for(PrevalenceEntityKind::Domain, "api.github.com"), 64);
        assert_eq!(hosts_for(PrevalenceEntityKind::Domain, "cdn.corp.example"), 64);
        assert_eq!(hosts_for(PrevalenceEntityKind::Domain, "edge.partner.example"), 64);
        assert_eq!(hosts_for(PrevalenceEntityKind::Domain, "198.51.100.99"), 0);

        // Verify ZERO private/loopback/link-local/CGNAT IPs leaked into DestIp!
        for forbidden_ip in [
            "10.0.1.5",
            "192.168.10.22",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.1.9",
            "172.16.0.4",
        ] {
            assert_eq!(
                hosts_for(PrevalenceEntityKind::DestIp, forbidden_ip),
                0,
                "non-public IP {forbidden_ip} must be excluded from prevalence sidecar"
            );
        }
        assert!(hosts_for(PrevalenceEntityKind::DestIp, "44.200.1.1") > 0);
        assert!(hosts_for(PrevalenceEntityKind::DestIp, "198.51.100.1") > 0);

        // Verify exact host_hash matches `xxh3_64` of normalized lowercase `device.hostname`!
        let wks0_hash = xxhash_rust::xxh3::xxh3_64(b"wks-000.corp.local");
        assert!(sidecar.observations.iter().any(|o| {
            o.kind == PrevalenceEntityKind::FileHash
                && o.value == rare_sha
                && o.host_hash == wks0_hash
                && o.count == 1
        }));

        // Verify compact Zstd encoding `< 3 B/ev` AND 100% lossless round-trip!
        let encoded = encode_prevalence_sidecar_zstd(&sidecar).unwrap();
        let sidecar_bev = encoded.len() as f64 / num_rows as f64;
        println!(
            "[prevalence-sidecar] rows={num_rows} obs={} zstd={} B ({sidecar_bev:.2} B/ev)",
            sidecar.observations.len(),
            encoded.len()
        );
        assert!(
            sidecar_bev < 3.0,
            "Zstd prevalence sidecar must be < 3.0 B/ev, got {sidecar_bev:.2} B/ev"
        );
        let decoded = decode_prevalence_sidecar_zstd(&encoded).unwrap();
        assert_eq!(decoded.segment_id, sidecar.segment_id);
        assert_eq!(decoded.tenant_id, sidecar.tenant_id);
        assert_eq!(decoded.min_event_time_ms, sidecar.min_event_time_ms);
        assert_eq!(decoded.max_event_time_ms, sidecar.max_event_time_ms);
        assert_eq!(decoded.observations, sidecar.observations);

        // Corrupt magic rejected cleanly.
        let bad = zstd::bulk::compress(b"BADMAGIC1234", 3).unwrap();
        assert!(decode_prevalence_sidecar_zstd(&bad).is_err());

        // Round 5 P0 #2 + P1 #3: verify IPv4-mapped IPv6 (`::ffff:`), RFC 3849 doc IPv6 (`2001:db8::1`),
        // NAT64 (`64:ff9b::192.0.2.1`), AND hostless rows behave fail-closed & canonically!
        let r5_recs = vec![
            // Private IPv4-mapped IPv6 -> MUST be rejected (0 observations)!
            make_record(
                base_ts,
                base_ts + 1,
                4001,
                OcsfVersion::V1_9,
                1,
                "net",
                1,
                json!({
                    "class_uid": 4001,
                    "device": { "hostname": "wks-r5-a" },
                    "dst_endpoint": { "ip": "::ffff:10.0.0.1" }
                }),
            ),
            // RFC 3849 documentation IPv6 -> MUST be rejected (0 observations)!
            make_record(
                base_ts + 10,
                base_ts + 11,
                4001,
                OcsfVersion::V1_9,
                1,
                "net",
                2,
                json!({
                    "class_uid": 4001,
                    "device": { "hostname": "wks-r5-a" },
                    "dst_endpoint": { "ip": "2001:db8::1" }
                }),
            ),
            // NAT64 well-known prefix -> MUST be rejected (0 observations)!
            make_record(
                base_ts + 20,
                base_ts + 21,
                4001,
                OcsfVersion::V1_9,
                1,
                "net",
                3,
                json!({
                    "class_uid": 4001,
                    "device": { "hostname": "wks-r5-a" },
                    "dst_endpoint": { "ip": "64:ff9b::192.0.2.1" }
                }),
            ),
            // Public IPv4-mapped IPv6 -> MUST canonicalize to `"198.51.100.66"`!
            make_record(
                base_ts + 30,
                base_ts + 31,
                4001,
                OcsfVersion::V1_9,
                1,
                "net",
                4,
                json!({
                    "class_uid": 4001,
                    "device": { "hostname": "wks-r5-a" },
                    "dst_endpoint": { "ip": "::ffff:198.51.100.66" }
                }),
            ),
        ];
        // Hostless row with public IP, domain, and SHA-256 -> MUST emit 0 observations (no phantom `xxh3_64(b"")`)!
        let r5_hostless_recs = vec![make_record(
            base_ts + 40,
            base_ts + 41,
            1007,
            OcsfVersion::V1_9,
            1,
            "sysmon",
            5,
            json!({
                "class_uid": 1007,
                "dst_endpoint": { "ip": "198.51.100.77", "domain": "hostless.evil.example" },
                "file": { "hashes": [{ "algorithm": "SHA-256", "value": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }] }
            }),
        )];
        let (_, _, r5_sidecar) = SegmentWriter::write_to_vec_with_prevalence_sidecar(
            r5_recs,
            WriterConfig {
                segment_id: "seg-prev-r5".into(),
                tenant_id: "tenant-prev".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let (_, _, r5_hostless_sidecar) = SegmentWriter::write_to_vec_with_prevalence_sidecar(
            r5_hostless_recs,
            WriterConfig {
                segment_id: "seg-prev-r5-hostless".into(),
                tenant_id: "tenant-prev".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            r5_hostless_sidecar.observations.is_empty(),
            "hostless row must emit 0 observations, got {:?}",
            r5_hostless_sidecar.observations
        );
        assert_eq!(
            r5_sidecar.observations.len(),
            1,
            "ONLY ::ffff:198.51.100.66 should emit an observation, got {:?}",
            r5_sidecar.observations
        );
        assert_eq!(r5_sidecar.observations[0].kind, PrevalenceEntityKind::DestIp);
        assert_eq!(r5_sidecar.observations[0].value, "198.51.100.66");
        assert_eq!(
            r5_sidecar.observations[0].host_hash,
            xxhash_rust::xxh3::xxh3_64(b"wks-r5-a")
        );
    }

    #[test]
    fn test_prevalence_sidecar_captures_actor_process_hashes_and_dst_endpoint_hostname() {
        let base_ts = 1_760_900_000_000i64;
        let actor_sha = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
        let short_bad = "deadbeef";

        // Simulate Sysmon EventID 23 (FileDelete, class 1001) carrying `actor.process.file.hashes[].value`
        // AND HTTP proxy events (class 4002) carrying `dst_endpoint.hostname` (plus an IP literal that must be ignored).
        let sysmon_recs = vec![
            make_record(
                base_ts,
                base_ts + 1,
                1001,
                OcsfVersion::V1_9,
                1,
                "windows_sysmon_ocsf",
                1,
                json!({
                    "class_uid": 1001,
                    "device": { "hostname": "WKS-E23-01" },
                    "actor": {
                        "process": {
                            "name": "wiper.exe",
                            "file": {
                                "hashes": [
                                    { "algorithm": "SHA-256", "value": actor_sha.to_uppercase() },
                                    { "algorithm": "BAD", "value": short_bad }
                                ]
                            }
                        }
                    }
                }),
            ),
            make_record(
                base_ts + 100,
                base_ts + 101,
                1001,
                OcsfVersion::V1_9,
                1,
                "windows_sysmon_ocsf",
                2,
                json!({
                    "class_uid": 1001,
                    "device": { "hostname": "wks-e23-02" },
                    "actor": {
                        "process": {
                            "file": {
                                "hashes": [{ "algorithm": "SHA-256", "value": actor_sha }]
                            }
                        }
                    }
                }),
            ),
        ];
        let proxy_recs = vec![
            make_record(
                base_ts + 200,
                base_ts + 201,
                4002,
                OcsfVersion::V1_9,
                2,
                "conduit_proxy_ocsf",
                3,
                json!({
                    "class_uid": 4002,
                    "device": { "hostname": "proxy-edge-01" },
                    "dst_endpoint": {
                        "hostname": "API.PROXY-TARGET.EXAMPLE.",
                        "domain": "api.proxy-target.example"
                    }
                }),
            ),
            make_record(
                base_ts + 300,
                base_ts + 301,
                4002,
                OcsfVersion::V1_9,
                2,
                "conduit_proxy_ocsf",
                4,
                json!({
                    "class_uid": 4002,
                    "device": { "hostname": "proxy-edge-02" },
                    "dst_endpoint": {
                        "hostname": "ONLY-HOSTNAME.PROXY.EXAMPLE"
                    }
                }),
            ),
            make_record(
                base_ts + 400,
                base_ts + 401,
                4002,
                OcsfVersion::V1_9,
                2,
                "conduit_proxy_ocsf",
                5,
                json!({
                    "class_uid": 4002,
                    "device": { "hostname": "proxy-edge-03" },
                    "dst_endpoint": {
                        "hostname": "198.51.100.77"
                    }
                }),
            ),
        ];

        // Mixed-class batches MUST be rejected by `SegmentWriter` (single-class invariant, Fable P2 #5).
        let mixed_err = SegmentWriter::write_to_vec(
            vec![sysmon_recs[0].clone(), proxy_recs[0].clone()],
            WriterConfig {
                segment_id: "seg-prev-mixed-reject".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .expect_err("SegmentWriter must reject mixed class_uid batches");
        assert!(
            mixed_err.to_string().contains("mixed segment class/version"),
            "unexpected error: {mixed_err}"
        );

        let (_, _, mut sidecar) = SegmentWriter::write_to_vec_with_prevalence_sidecar(
            sysmon_recs,
            WriterConfig {
                segment_id: "seg-prev-wave2-1001".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let (_, _, proxy_sidecar) = SegmentWriter::write_to_vec_with_prevalence_sidecar(
            proxy_recs,
            WriterConfig {
                segment_id: "seg-prev-wave2-4002".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        sidecar.observations.extend(proxy_sidecar.observations);

        let hosts_for = |kind: PrevalenceEntityKind, val: &str| -> usize {
            sidecar
                .observations
                .iter()
                .filter(|o| o.kind == kind && o.value == val)
                .count()
        };

        // Sysmon EventID 23 `actor.process.file.hashes[].value` captured across both hosts; short hash ignored!
        assert_eq!(hosts_for(PrevalenceEntityKind::FileHash, actor_sha), 2);
        assert_eq!(hosts_for(PrevalenceEntityKind::FileHash, short_bad), 0);

        // HTTP proxy `dst_endpoint.hostname` captured, normalized, deduplicated with `dst_endpoint.domain`,
        // and IP literals excluded!
        assert_eq!(
            hosts_for(PrevalenceEntityKind::Domain, "api.proxy-target.example"),
            1
        );
        let dedup_obs = sidecar
            .observations
            .iter()
            .find(|o| o.kind == PrevalenceEntityKind::Domain && o.value == "api.proxy-target.example")
            .expect("api.proxy-target.example observation");
        assert_eq!(
            dedup_obs.count, 1,
            "identical dst_endpoint.domain & dst_endpoint.hostname on one event must count once"
        );
        assert_eq!(
            hosts_for(PrevalenceEntityKind::Domain, "only-hostname.proxy.example"),
            1
        );
        assert_eq!(hosts_for(PrevalenceEntityKind::Domain, "198.51.100.77"), 0);

        // End-to-end check: fold into PrevalenceBuilder -> save `prevalence.snap` -> mount in LiveOcsfStore!
        let tmp = tempfile::tempdir().unwrap();
        let mut pb = crate::ingest::PrevalenceBuilder::new(30);
        pb.fold_sidecar(&sidecar);
        let snap = pb.build_snapshot("wave2-prev", base_ts + 500);
        save_prevalence_snapshot(tmp.path(), &snap).unwrap();
        let store = LiveOcsfStore::open(tmp.path()).unwrap();
        let loaded = store.prevalence().expect("prevalence.snap mounted");
        assert_eq!(
            loaded
                .lookup(PrevalenceEntityKind::FileHash, actor_sha)
                .map(|r| r.host_count),
            Some(2)
        );
        assert_eq!(
            loaded
                .lookup(PrevalenceEntityKind::Domain, "only-hostname.proxy.example")
                .map(|r| r.host_count),
            Some(1)
        );
    }

    #[test]
    fn test_non_unmapped_column_cap_512_spills_to_unmapped_tail_losslessly() {
        let base_ts = 1_760_100_000_000i64;
        let mut records = Vec::new();

        // Spread 1,200 distinct dynamic K8s labels + extensions across 40 rows (30 unique keys/row)
        // alongside core OCSF hunt/schema fields. Without the cap, this would create 1,200+ scalar
        // columns in SegmentFooter!
        for i in 0..40usize {
            let mut labels = serde_json::Map::new();
            let mut extensions = serde_json::Map::new();
            for j in 0..15 {
                let k = i * 15 + j;
                labels.insert(format!("pod_label_{k:04}"), Value::String(format!("lblval_{k:04}")));
                extensions.insert(
                    format!("ext_key_{k:04}"),
                    Value::String(format!("extval_{k:04}")),
                );
            }
            let payload = json!({
                "class_uid": 1007,
                "device": { "hostname": format!("node-{i:02}") },
                "src_endpoint": { "ip": "10.0.0.5" },
                "user": { "name": "alice" },
                "process": { "cmd_line": format!("kubectl apply -f manifest-{i}.yaml") },
                "metadata": {
                    "version": "1.9.0",
                    "labels": Value::Object(labels),
                },
                "extensions": Value::Object(extensions),
                "unmapped": { "vendor_flag": "keep_me" },
                "raw_data": format!("k8s-event-{i}"),
                "message": format!("k8s-event-{i}"),
            });
            records.push(make_record(
                base_ts + i as i64 * 100,
                base_ts + i as i64 * 100 + 5,
                1007,
                OcsfVersion::V1_9,
                7,
                "k8s_audit",
                (i + 1) as u64,
                payload,
            ));
        }

        let (bytes, meta) = SegmentWriter::write_to_vec(
            records.clone(),
            WriterConfig {
                segment_id: "seg-col-cap".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(meta.row_count, 40);

        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap();
        reader.verify_checksum().unwrap();

        // Count promoted non-`unmapped` non-system columns in stripe 0: MUST be <= 512!
        let s0 = reader.stripe_dir(0).unwrap();
        let non_unmapped_cols = s0
            .columns
            .keys()
            .filter(|k| {
                !k.starts_with('_')
                    && *k != UNMAPPED_TAIL_COLUMN
                    && !k.starts_with("unmapped.")
            })
            .count()
            + s0
                .arrays
                .keys()
                .filter(|k| !k.starts_with("unmapped."))
                .count();
        assert!(
            non_unmapped_cols <= MAX_PROMOTED_NON_UNMAPPED_COLS,
            "non-unmapped promoted columns {non_unmapped_cols} exceeded cap {MAX_PROMOTED_NON_UNMAPPED_COLS}"
        );

        // Priority OCSF fields MUST remain promoted as first-class columns (never starved by `extensions.*`!).
        assert!(s0.columns.contains_key("process.cmd_line"));
        assert!(s0.columns.contains_key("src_endpoint.ip"));
        assert!(s0.columns.contains_key("user.name"));
        assert!(s0.columns.contains_key("raw_data"));
        assert!(s0.columns.contains_key(UNMAPPED_TAIL_COLUMN));

        // 100% lossless round-trip via BOTH `fetch_raw_event_by_id` AND `read_all_records_from_segment`!
        let last_rec = &records[39];
        let (_stripe, fetched) = reader.fetch_raw_event_by_id(&last_rec.id).unwrap().unwrap();
        assert_eq!(fetched["metadata"]["labels"]["pod_label_0599"], "lblval_0599");
        assert_eq!(fetched["extensions"]["ext_key_0599"], "extval_0599");
        assert_eq!(fetched["unmapped"]["vendor_flag"], "keep_me");
        assert!(
            fetched["unmapped"].get(UNMAPPED_TAIL_SPILLED_ROOT_KEY).is_none(),
            "internal spill key must NEVER leak into reconstructed unmapped"
        );
        assert_eq!(fetched, last_rec.payload);

        let all_recs = read_all_records_from_segment(&reader).unwrap();
        assert_eq!(all_recs.len(), 40);
        let found_last = all_recs.iter().find(|r| r.id == last_rec.id).unwrap();
        assert_eq!(found_last.payload, last_rec.payload);

        // Raw-token & exact-value BinaryFuse8 MUST still index spilled dynamic keys with 0% FN!
        let filters = reader.read_stripe_filters(0).unwrap();
        assert!(filters.may_contain_value("lblval_0599"));
        assert!(filters.may_contain_token("lblval"));
        assert!(filters.may_contain_token("0599"));
        assert!(filters.may_contain_value("extval_0599"));
        assert!(filters.may_contain_token("extval"));
    }

    #[test]
    fn test_single_row_oversize_guard_prevents_unreadable_chunk() {
        let base_ts = 1_760_150_000_000i64;
        // Build a single row with a 1.5 MiB string and configure a 256 KiB single-row cap so the
        // guard deterministically exercises graceful truncation without needing 64 MiB of test RAM.
        let giant_blob = "X".repeat(1_500_000);
        let rec = make_record(
            base_ts,
            base_ts + 5,
            1007,
            OcsfVersion::V1_9,
            1,
            "oversize_src",
            77,
            json!({
                "class_uid": 1007,
                "device": { "hostname": "huge-host" },
                "raw_data": giant_blob,
                "message": "ok",
            }),
        );

        let (bytes, meta) = SegmentWriter::write_to_vec(
            vec![rec.clone()],
            WriterConfig {
                segment_id: "seg-oversize-guard".into(),
                max_single_row_bytes: 256 * 1024,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(meta.row_count, 1);

        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap();
        reader.verify_checksum().unwrap();
        for s in &reader.footer().stripes {
            for c in s.columns.values() {
                assert!((c.uncompressed_len as usize) <= MAX_DECOMPRESSED_CHUNK_BYTES);
            }
        }
        let (_stripe, fetched) = reader.fetch_raw_event_by_id(&rec.id).unwrap().unwrap();
        assert_eq!(fetched["device"]["hostname"], "huge-host");
        assert_eq!(fetched["unmapped"]["_nano_truncated"], json!(true));
        assert!(fetched["raw_data"].as_str().unwrap().len() < 300_000);
        assert!(fetched["raw_data"].as_str().unwrap().contains("[truncated"));
    }

    #[test]
    fn test_packfile_builder_jtype_json_zero_false_negatives() {
        let base_ts = 1_760_160_000_000i64;
        // Row 0 has a plain string in `ext_blob` and `enrichments[].meta`; row 1 has a nested
        // JSON object in those exact fields -> forces polymorphic `JTYPE_JSON` encoding!
        let r0 = make_record(
            base_ts,
            base_ts + 1,
            4001,
            OcsfVersion::V1_9,
            12,
            "firewall",
            1,
            json!({
                "class_uid": 4001,
                "ext_blob": "plain-scalar-string",
                "enrichments": [{ "name": "tag", "meta": "plain-arr-str" }],
            }),
        );
        let r1 = make_record(
            base_ts + 100,
            base_ts + 101,
            4001,
            OcsfVersion::V1_9,
            12,
            "firewall",
            2,
            json!({
                "class_uid": 4001,
                "ext_blob": { "nested_ioc": "cobalt-jtype-json-needle-9911", "c2_ip": "198.51.100.222" },
                "enrichments": [{ "name": "ioc", "meta": { "arr_ioc": "sliver-arr-jtype-json-7788" } }],
            }),
        );

        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            vec![r0, r1],
            WriterConfig {
                segment_id: "seg-jtype-json".into(),
                tenant_id: "t1".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap();

        let mut pf_builder = PackfileBuilder::new("2026-10", "t1");
        pf_builder.add_segment_reader(&seg_reader).unwrap();
        let pf_bytes = pf_builder.build_bytes().unwrap();
        let pf_reader =
            PackfileReader::open(Arc::new(MemoryByteReader::new(pf_bytes))).unwrap();
        pf_reader.verify_checksum().unwrap();

        // Scalar polymorphic JTYPE_JSON token + exact IP value MUST match (0% FN)!
        let q1 = PackfilePruneQuery {
            rbac: RbacScope {
                tenant_id: Some("t1".into()),
                ..Default::default()
            },
            required_tokens: vec!["cobalt".into(), "9911".into()],
            required_values: vec!["198.51.100.222".into()],
            ..Default::default()
        };
        assert_eq!(pf_reader.prune_stripes(&q1).unwrap().len(), 1);

        // Array leaf polymorphic JTYPE_JSON token MUST also match (0% FN)!
        let q2 = PackfilePruneQuery {
            rbac: RbacScope {
                tenant_id: Some("t1".into()),
                ..Default::default()
            },
            required_tokens: vec!["sliver".into(), "7788".into()],
            ..Default::default()
        };
        assert_eq!(pf_reader.prune_stripes(&q2).unwrap().len(), 1);

        // Absent rare token still prunes cleanly!
        let q_absent = PackfilePruneQuery {
            rbac: RbacScope {
                tenant_id: Some("t1".into()),
                ..Default::default()
            },
            required_tokens: vec!["definitely_absent_xyz_987654321".into()],
            ..Default::default()
        };
        assert!(pf_reader.prune_stripes(&q_absent).unwrap().is_empty());
    }

    #[test]
    fn test_segment_footer_v2_json_forward_and_v1_bincode_backward_compat() {
        let base_ts = 1_760_170_000_000i64;
        let recs: Vec<OcsfRecord> = (0..16usize)
            .map(|i| {
                make_record(
                    base_ts + i as i64 * 1_000,
                    base_ts + i as i64 * 1_000 + 10,
                    3002,
                    OcsfVersion::V1_9,
                    5,
                    "okta_auth",
                    (i + 1) as u64,
                    json!({
                        "class_uid": 3002,
                        "user": { "name": format!("user-{i}") },
                        "src_endpoint": { "ip": format!("203.0.113.{}", i + 1) },
                        "unmapped": { "factor": "push" },
                        "raw_data": format!("okta-log-{i}"),
                    }),
                )
            })
            .collect();

        // 1. Backward compatibility: legacy v1 (`bincode`) segment reads identically!
        let (v1_bytes, v1_meta) = SegmentWriter::write_to_vec_v1(
            recs.clone(),
            WriterConfig {
                segment_id: "seg-compat-v1".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let v1_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v1_bytes))).unwrap();
        v1_reader.verify_checksum().unwrap();
        assert_eq!(v1_reader.footer().format_version, SEGMENT_FORMAT_VERSION_V1);
        assert_eq!(v1_reader.meta().row_count, v1_meta.row_count);
        assert_eq!(
            v1_reader.fetch_raw_event_by_id(&recs[7].id).unwrap().unwrap().1,
            recs[7].payload
        );

        // 2. Explicit v2 segment writes self-describing JSON+Zstd footer with format_version == 2!
        let (v2_bytes, v2_meta) = SegmentWriter::write_to_vec(
            recs.clone(),
            WriterConfig {
                segment_id: "seg-compat-v2".into(),
                ..Default::default()
            }
            .with_format_version(SEGMENT_FORMAT_VERSION),
        )
        .unwrap();
        let v2_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v2_bytes.clone()))).unwrap();
        v2_reader.verify_checksum().unwrap();
        assert_eq!(v2_reader.footer().format_version, SEGMENT_FORMAT_VERSION);
        assert_eq!(v2_reader.footer().format_version, 2);
        assert_eq!(v2_reader.meta().row_count, v2_meta.row_count);
        assert_eq!(
            v2_reader.fetch_raw_event_by_id(&recs[7].id).unwrap().unwrap().1,
            recs[7].payload
        );

        // 2b. Default writer writes SEG3 binary footer with format_version == 3!
        let (v3_bytes, v3_meta) = SegmentWriter::write_to_vec(
            recs.clone(),
            WriterConfig {
                segment_id: "seg-compat-v3".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let v3_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v3_bytes))).unwrap();
        v3_reader.verify_checksum().unwrap();
        assert_eq!(v3_reader.footer().format_version, SEGMENT_FORMAT_VERSION_V3);
        assert_eq!(v3_reader.meta().row_count, v3_meta.row_count);
        assert_eq!(
            v3_reader.fetch_raw_event_by_id(&recs[7].id).unwrap().unwrap().1,
            recs[7].payload
        );

        // 3. Forward compatibility (N-1 rolling upgrade): inject an unknown future field into the
        //    v2 JSON footer, re-compress + re-sign trailer SHA-256, and verify clean deserialization!
        let tr = &v2_bytes[v2_bytes.len() - 52..];
        let footer_offset = u64::from_le_bytes(tr[0..8].try_into().unwrap()) as usize;
        let footer_len = u32::from_le_bytes(tr[8..12].try_into().unwrap()) as usize;
        let footer_raw = zstd_decode_stream_bounded(
            &v2_bytes[footer_offset..footer_offset + footer_len],
            MAX_DECOMPRESSED_CHUNK_BYTES,
        )
        .unwrap();
        assert_eq!(footer_raw[0], b'{', "v2 footer must be self-describing JSON");
        let mut footer_json: Value = serde_json::from_slice(&footer_raw).unwrap();
        footer_json
            .as_object_mut()
            .unwrap()
            .insert("future_v3_unknown_field".into(), json!({ "seed": 4242, "tags": ["next"] }));
        // A future writer signs its own footer: drop the old checksum and re-sign (R2 footer
        // checksum), exactly as `SegmentWriter` does.
        footer_json.as_object_mut().unwrap().remove("footer_xxh3");
        let mut patched = v2_bytes[..footer_offset].to_vec();
        let patched_comp = zstd::bulk::compress(
            &crate::storage::writer::append_footer_checksum(
                serde_json::to_vec(&footer_json).unwrap(),
            ),
            DEFAULT_ZSTD_LEVEL,
        )
        .unwrap();
        let patched_len = patched_comp.len() as u32;
        patched.extend_from_slice(&patched_comp);
        patched.extend_from_slice(&(footer_offset as u64).to_le_bytes());
        patched.extend_from_slice(&patched_len.to_le_bytes());
        let digest = sha256(&patched);
        patched.extend_from_slice(&digest);
        patched.extend_from_slice(&SEGMENT_MAGIC);

        let fwd_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(patched))).unwrap();
        fwd_reader.verify_checksum().unwrap();
        assert_eq!(fwd_reader.footer().format_version, 2);
        assert_eq!(
            fwd_reader.fetch_raw_event_by_id(&recs[15].id).unwrap().unwrap().1,
            recs[15].payload
        );
    }

    #[test]
    fn test_a1_5_per_stripe_xxh3_checksum_integrity_and_backward_compat() {
        let base_ts = 1_760_180_000_000i64;
        // Include >256 rows so we exercise BOTH small single-mini-block stripes AND multi-mini-block
        // stripes (`>256` rows) with scalar columns, array columns, and stripe filters!
        let make_recs = |count: usize| -> Vec<OcsfRecord> {
            (0..count)
                .map(|i| {
                    make_record(
                        base_ts + i as i64 * 100,
                        base_ts + i as i64 * 100 + 5,
                        1007,
                        OcsfVersion::V1_9,
                        3,
                        "sysmon",
                        (i + 1) as u64,
                        json!({
                            "class_uid": 1007,
                            "device": { "hostname": format!("host-{:03}", i % 16) },
                            "user": { "name": format!("analyst-{i}") },
                            "process": {
                                "cmd_line": format!("powershell.exe -NoP -Command echo_{i:05}")
                            },
                            "enrichments": [
                                { "name": "ioc", "value": format!("val-{i}") }
                            ],
                            "raw_data": format!("raw-sysmon-event-payload-{i:05}"),
                            "message": format!("msg-sysmon-event-{i:05}"),
                        }),
                    )
                })
                .collect()
        };

        // (a1) Legacy v1 (`bincode`) segment without any xxh3_64 fields opens & reads cleanly!
        let small_recs = make_recs(24);
        let (v1_bytes, _) = SegmentWriter::write_to_vec_v1(
            small_recs.clone(),
            WriterConfig {
                segment_id: "seg-a15-v1".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let v1_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v1_bytes))).unwrap();
        assert!(v1_reader.footer().stripe_checksums_xxh3.is_empty());
        assert_eq!(v1_reader.stripe_dir(0).unwrap().xxh3_64, None);
        assert_eq!(v1_reader.stripe_dir(0).unwrap().filter_xxh3_64, None);
        v1_reader.verify_stripe_checksum(0).unwrap();
        let v1_batch = v1_reader
            .read_stripe_columns(0, &["user.name", "process.cmd_line"])
            .unwrap();
        assert_eq!(v1_batch.row_count, 24);
        assert_eq!(
            v1_reader
                .fetch_raw_event_by_id(&small_recs[5].id)
                .unwrap()
                .unwrap()
                .1,
            small_recs[5].payload
        );

        // (b) Explicit v2 segment carries valid xxh3_64 checksums on footer, stripes, chunks, & filters!
        let (v2_small_bytes, _) = SegmentWriter::write_to_vec(
            small_recs.clone(),
            WriterConfig {
                segment_id: "seg-a15-v2-small".into(),
                ..Default::default()
            }
            .with_format_version(SEGMENT_FORMAT_VERSION),
        )
        .unwrap();
        let v2_small_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v2_small_bytes.clone())))
                .unwrap();
        assert_eq!(v2_small_reader.footer().stripe_checksums_xxh3.len(), 1);
        let s0 = v2_small_reader.stripe_dir(0).unwrap();
        let expected_s0 = xxhash_rust::xxh3::xxh3_64(
            &v2_small_bytes[s0.data_offset as usize..(s0.data_offset + s0.data_len as u64) as usize],
        );
        assert_eq!(s0.xxh3_64, Some(expected_s0));
        assert_eq!(v2_small_reader.footer().stripe_checksums_xxh3[0], expected_s0);
        assert!(s0.filter_xxh3_64.is_some());
        assert!(s0.columns["process.cmd_line"].xxh3_64.is_some());
        v2_small_reader.verify_stripe_checksum(0).unwrap();
        assert_eq!(
            v2_small_reader
                .read_stripe_columns(0, &["process.cmd_line"])
                .unwrap()
                .row_count,
            24
        );
        assert_eq!(
            v2_small_reader
                .read_array_struct_stripe(0, "enrichments")
                .unwrap()
                .row_count,
            24
        );
        assert!(v2_small_reader.read_stripe_filters(0).unwrap().may_contain_token("analyst"));

        // (a2) Legacy v2 JSON segment whose footer lacks all xxh3_64 / stripe_checksums_xxh3 fields
        //      still deserializes and reads cleanly!
        let tr = &v2_small_bytes[v2_small_bytes.len() - 52..];
        let footer_offset = u64::from_le_bytes(tr[0..8].try_into().unwrap()) as usize;
        let footer_len = u32::from_le_bytes(tr[8..12].try_into().unwrap()) as usize;
        let footer_raw = zstd_decode_stream_bounded(
            &v2_small_bytes[footer_offset..footer_offset + footer_len],
            MAX_DECOMPRESSED_CHUNK_BYTES,
        )
        .unwrap();
        let mut footer_json: Value = serde_json::from_slice(&footer_raw).unwrap();
        fn strip_xxh3_fields(v: &mut Value) {
            match v {
                Value::Object(map) => {
                    map.remove("xxh3_64");
                    map.remove("filter_xxh3_64");
                    map.remove("stripe_checksums_xxh3");
                    map.remove("footer_xxh3");
                    for child in map.values_mut() {
                        strip_xxh3_fields(child);
                    }
                }
                Value::Array(arr) => {
                    for item in arr.iter_mut() {
                        strip_xxh3_fields(item);
                    }
                }
                _ => {}
            }
        }
        strip_xxh3_fields(&mut footer_json);
        let mut legacy_v2 = v2_small_bytes[..footer_offset].to_vec();
        let legacy_v2_comp =
            zstd::bulk::compress(&serde_json::to_vec(&footer_json).unwrap(), DEFAULT_ZSTD_LEVEL)
                .unwrap();
        legacy_v2.extend_from_slice(&legacy_v2_comp);
        legacy_v2.extend_from_slice(&(footer_offset as u64).to_le_bytes());
        legacy_v2.extend_from_slice(&(legacy_v2_comp.len() as u32).to_le_bytes());
        let digest = sha256(&legacy_v2);
        legacy_v2.extend_from_slice(&digest);
        legacy_v2.extend_from_slice(&SEGMENT_MAGIC);

        let legacy_v2_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(legacy_v2))).unwrap();
        assert!(legacy_v2_reader.footer().stripe_checksums_xxh3.is_empty());
        assert_eq!(legacy_v2_reader.stripe_dir(0).unwrap().xxh3_64, None);
        assert_eq!(
            legacy_v2_reader
                .read_stripe_columns(0, &["process.cmd_line"])
                .unwrap()
                .row_count,
            24
        );
        assert_eq!(
            legacy_v2_reader
                .fetch_raw_event_by_id(&small_recs[3].id)
                .unwrap()
                .unwrap()
                .1,
            small_recs[3].payload
        );

        // (c) Flip 1 byte inside a stripe on disk (local NVMe file!) -> caught immediately with
        //     StorageError::Corrupt on column read, full-stripe fetch, verify_stripe_checksum, AND
        //     filter read!
        let tmp = tempfile::tempdir().unwrap();
        let seg_path = tmp.path().join("bitrot_small.seg");
        std::fs::write(&seg_path, &v2_small_bytes).unwrap();
        let cmd_meta = s0.columns["process.cmd_line"].clone();
        let flip_pos = (cmd_meta.offset + (cmd_meta.len as u64 / 2)) as usize;
        let mut corrupted = v2_small_bytes.clone();
        corrupted[flip_pos] ^= 0x01;
        std::fs::write(&seg_path, &corrupted).unwrap();

        let disk_reader = SegmentReader::open_local(&seg_path).unwrap();
        let err_col = disk_reader
            .read_stripe_columns(0, &["process.cmd_line"])
            .unwrap_err();
        assert!(
            matches!(err_col, StorageError::Corrupt { .. }),
            "expected StorageError::Corrupt on 1-byte flip in column chunk, got {err_col:?}"
        );
        let err_stripe = disk_reader.verify_stripe_checksum(0).unwrap_err();
        assert!(
            matches!(err_stripe, StorageError::Corrupt { .. }),
            "expected StorageError::Corrupt on verify_stripe_checksum, got {err_stripe:?}"
        );
        let err_fetch = disk_reader.fetch_raw_event_by_id(&small_recs[0].id).unwrap_err();
        assert!(
            matches!(err_fetch, StorageError::Corrupt { .. }),
            "expected StorageError::Corrupt on fetch_raw_event_by_id, got {err_fetch:?}"
        );

        // Also test multi-mini-block stripe (`>256` rows) + filter bitrot via cached remote source!
        let big_recs = make_recs(400);
        let (v2_big_bytes, _) = SegmentWriter::write_to_vec(
            big_recs.clone(),
            WriterConfig {
                segment_id: "seg-a15-v2-big".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let big_ok =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v2_big_bytes.clone())))
                .unwrap();
        let big_s0 = big_ok.stripe_dir(0).unwrap();
        assert!(big_s0.mini_blocks.len() > 1);
        let big_cmd = &big_s0.columns["process.cmd_line"];
        assert!(!big_cmd.mini_chunks.is_empty());
        assert!(big_cmd.mini_chunks.iter().all(|mc| mc.len == 0 || mc.xxh3_64.is_some()));

        // Flip 1 byte in a mini-chunk AND 1 byte in the stripe filter!
        let mut big_corrupt = v2_big_bytes.clone();
        let mc0 = &big_cmd.mini_chunks[0];
        big_corrupt[(mc0.offset + 1) as usize] ^= 0x80;
        big_corrupt[(big_s0.filter_offset + 1) as usize] ^= 0x40;

        let obj_store = Arc::new(InMemoryObjectStore::new());
        obj_store.put("segments/bitrot_big.seg", &big_corrupt).unwrap();
        let cache = Arc::new(NvmeRangeCache::open(tmp.path().join("rcache"), 16 * 1024 * 1024).unwrap());
        let cached_src = Arc::new(
            CachedObjectSource::open(obj_store, Some(cache), "segments/bitrot_big.seg").unwrap(),
        );
        let remote_reader = SegmentReader::open_source(cached_src).unwrap();
        let err_mc = remote_reader
            .read_stripe_columns(0, &["process.cmd_line"])
            .unwrap_err();
        assert!(
            matches!(err_mc, StorageError::Corrupt { .. }),
            "expected StorageError::Corrupt on 1-byte flip in cached remote mini-chunk, got {err_mc:?}"
        );
        let err_flt = remote_reader.read_stripe_filters(0).unwrap_err();
        assert!(
            matches!(err_flt, StorageError::Corrupt { .. }),
            "expected StorageError::Corrupt on 1-byte flip in stripe filters, got {err_flt:?}"
        );
    }

    #[test]
    fn b7_d15_segment_footer_parser_revisions_zero_row_overhead_and_legacy_compat() {
        let base_ts = 1_787_083_500_000i64;
        let recs: Vec<OcsfRecord> = (0..12u64)
            .map(|i| {
                let stid = if i % 2 == 0 { 11u16 } else { 22u16 };
                let src = if stid == 11 {
                    "windows_sysmon"
                } else {
                    "acme_edge"
                };
                let ts = base_ts + i as i64 * 1_000;
                OcsfRecord {
                    id: mint_uuidv8(ts, 1007, 0, i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 50,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: stid,
                    source_type: src.to_string(),
                    payload: serde_json::json!({
                        "class_uid": 1007,
                        "category_uid": 1,
                        "activity_id": 1,
                        "type_uid": 100701,
                        "time": ts,
                        "message": format!("proc-{i}"),
                        "metadata": { "version": "1.10.0", "log_source": src }
                    }),
                    wire_bytes: 120,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();

        // 1. Segment written WITHOUT parser_revisions (legacy v2 style)
        let (v2_plain_bytes, plain_meta) = SegmentWriter::write_to_vec(
            recs.clone(),
            WriterConfig {
                segment_id: "seg-b7-plain".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let plain_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v2_plain_bytes))).unwrap();
        assert!(plain_reader.parser_revisions().is_empty());

        // 2. Segment written WITH parser_revisions (including an extraneous unused ID 999 that
        //    must be filtered out automatically!)
        let mut revs = std::collections::BTreeMap::new();
        revs.insert(11u16, "builtin:deadbeef".to_string());
        revs.insert(22u16, "v3:1234abcd".to_string());
        revs.insert(999u16, "v9:unused00".to_string());

        let (v2_rev_bytes, rev_meta) = SegmentWriter::write_records_with_revisions(
            recs.clone(),
            WriterConfig {
                segment_id: "seg-b7-plain".into(),
                ..Default::default()
            },
            revs,
        )
        .unwrap();
        let rev_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v2_rev_bytes))).unwrap();
        assert_eq!(rev_reader.parser_revisions().len(), 2);
        assert_eq!(
            rev_reader.parser_revisions().get(&11).map(String::as_str),
            Some("builtin:deadbeef")
        );
        assert_eq!(
            rev_reader.parser_revisions().get(&22).map(String::as_str),
            Some("v3:1234abcd")
        );
        assert!(!rev_reader.parser_revisions().contains_key(&999));

        // 0 bytes/row data-column overhead: every non-footer section is byte-for-byte identical!
        for sec in [
            "preamble",
            "id_col",
            "typed_cols",
            "hunt_strings_fsst",
            "bulk_text",
            "array_leaves",
            "filters",
            "raw_ocsf",
        ] {
            assert_eq!(
                plain_meta.section_bytes.get(sec),
                rev_meta.section_bytes.get(sec),
                "section {sec} must have 0 bytes/row overhead when parser_revisions is stamped"
            );
        }

        // 3. Legacy v1 binary `.seg` file without `parser_revisions` opens cleanly!
        let (v1_bytes, _) = SegmentWriter::write_to_vec_v1(
            recs,
            WriterConfig {
                segment_id: "seg-b7-v1".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let v1_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v1_bytes))).unwrap();
        assert_eq!(v1_reader.footer().format_version, SEGMENT_FORMAT_VERSION_V1);
        assert!(v1_reader.parser_revisions().is_empty());
    }
}
