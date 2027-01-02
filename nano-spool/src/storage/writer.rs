// SPDX-License-Identifier: AGPL-3.0-or-later

//! `OCSF-Seg v1` Immutable Segment Writer (Zero Duplicate `raw_ocsf` Storage!):
//! - Sorts records by `(source_type_id, event_time_ms, id)` for contiguous RBAC range skips & tight
//!   delta timestamps.
//! - Encodes stripes of up to `8,192` rows with Dremel-lite nested scalars, `offsets: u32[]`
//!   arrays-of-structs, and thresholded `unmapped` shredding (`>= 1%` or `>= 64` rows).
//! - Independent per-column compression inside each contiguous stripe range `[data_offset..data_offset+data_len]`:
//!   - Hunt string paths: `fsst` + `zstd` level 6 (independent byte ranges for `H4` cmd_line-only scans)
//!   - Bulk text (`message`, `raw_data`, `unmapped_tail`): 2-pass YScope CLP + `zstd` level 9 + `msg_eq_raw` 1-bit dedup
//!   - `metadata.uid`: 1-bit `uid_eq_id` elision whenever `metadata.uid == canonical_uuidv8(id)` (eliminating
//!     ~18 B/ev duplicate random UUID entropy across all 64 VRL parsers!)
//!   - Low/medium-NDV strings (`<= 4,096` distinct): `u8`/`u16` dictionary + `zstd`
//!   - Canonical IPv4 columns: 4-lane byte-transposed 4-byte IPv4 + `zstd`
//!   - Lowercase hex hash columns (MD5/SHA-1/SHA-256): 2x packed binary hex + `zstd`
//!   - Typed scalars (`FOR+BitPack` / auto-delta `i64`/`u64`), `UUIDv8` (delta-48bit-ts + 10-lane transposed),
//!     & array `offsets` (delta+varint): `zstd`
//! - **ZERO duplicate `raw_ocsf` section (`0.00 B/ev`)**: bare `UUIDv8` point fetches locate the exact
//!   stripe via `(id_ranges + id_filter)` in 0 I/O and reconstruct the 100% lossless original JSON from
//!   **1 single contiguous stripe `read_range(data_offset, data_len)`**!

use crate::storage::dremel::{
    compute_promoted_non_unmapped_paths, compute_shredded_unmapped_paths, encode_stripe,
    ColumnData, ColumnDtype, ColumnValues, PresenceBitmap, PromotedNonUnmapped, Xxh3BuildHasher,
    COL_EVENT_TIME_MS, COL_ID, COL_JSON_META, COL_SOURCE_TYPE, COL_SOURCE_TYPE_ID,
    MAX_ARRAY_DIR_COLS, UNMAPPED_TAIL_COLUMN,
};
use crate::storage::filter::{
    is_legacy_trigram_indexed_path, FuseFilter, StripeFilterBuildOptions, StripeFilters,
    MAX_STRIPE_RAW_TOKEN_KEYS, MAX_STRIPE_TRIGRAM_KEYS, TRIGRAM_INDEX_VERSION_V1,
    TRIGRAM_INDEX_VERSION_V2,
};
use crate::storage::{
    zstd_decode_stream_bounded, Result, Sha256Hasher, StorageError, DEFAULT_MINI_BLOCK_ROWS,
    DEFAULT_STRIPE_ROWS, DEFAULT_ZSTD_LEVEL, MAX_DECOMPRESSED_CHUNK_BYTES,
    RAW_OCSF_CHUNK_TARGET_BYTES, SEGMENT_FORMAT_VERSION, SEGMENT_FORMAT_VERSION_V1,
    SEGMENT_FORMAT_VERSION_V3, SEGMENT_MAGIC, SUPER_BLOCK_FACTOR,
};
use crate::types::{
    EnrichmentProvenanceEntry, OcsfRecord, OcsfVersion, PrevalenceEntityKind,
    PrevalenceObservation, SegmentMeta, SegmentPrevalenceSidecar,
};
use fsst::{Compressor as FsstCompressor, Decompressor as FsstDecompressor, Symbol as FsstSymbol};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::str::FromStr;
use xxhash_rust::xxh3::{xxh3_64, xxh3_64_with_seed, Xxh3};

/// Magic bytes inside Zstd-compressed `SegmentPrevalenceSidecar` blobs.
const PREVALENCE_SIDECAR_MAGIC: [u8; 8] = *b"OCSFPRV1";
/// Trailing extension magic inside `OCSFPRV1` blobs carrying v2.6.1 entity kinds (wire tags `3..=7`)
/// after the primary v2.6.0-compatible (`0..=2`) group table so N-1 v2.6.0 compactors cleanly read
/// legacy observations without hitting `unknown entity kind tag`.
const PREVALENCE_SIDECAR_EXT261_MAGIC: [u8; 8] = *b"PRVXT261";

/// Default maximum uncompressed wire bytes per stripe (`32 MiB`) so huge multi-hundred-KiB events
/// split cleanly across multiple stripes instead of inflating a single stripe past decompression caps.
pub const DEFAULT_MAX_STRIPE_UNCOMPRESSED_BYTES: usize = 32 * 1024 * 1024;

/// Optional environment variable overriding default per-stripe uncompressed wire bytes
/// (`NANO_MAX_STRIPE_UNCOMPRESSED_BYTES`, clamped `1 MiB..=32 MiB`, `0` disables).
pub const MAX_STRIPE_UNCOMPRESSED_BYTES_ENV: &str = "NANO_MAX_STRIPE_UNCOMPRESSED_BYTES";

/// Resolve the default per-stripe uncompressed wire-byte cap: honors
/// `NANO_MAX_STRIPE_UNCOMPRESSED_BYTES` when set, otherwise auto-scales to `16 MiB` on
/// `<= 5 GiB` containers and [`DEFAULT_MAX_STRIPE_UNCOMPRESSED_BYTES`] (`32 MiB`) on larger hosts.
pub fn configured_max_stripe_uncompressed_bytes() -> usize {
    if let Ok(raw) = std::env::var(MAX_STRIPE_UNCOMPRESSED_BYTES_ENV) {
        if let Ok(n) = raw.trim().parse::<usize>() {
            if n == 0 {
                return 0;
            }
            return n.clamp(1024 * 1024, DEFAULT_MAX_STRIPE_UNCOMPRESSED_BYTES);
        }
    }
    if crate::sizing::effective_container_memory_mib() <= 5_120 {
        16 * 1024 * 1024
    } else {
        DEFAULT_MAX_STRIPE_UNCOMPRESSED_BYTES
    }
}

/// Maximum safe estimated payload size for a single OCSF record (`32 MiB`) so an individual
/// oversized row can NEVER produce an unreadable `> 64 MiB` (`MAX_DECOMPRESSED_CHUNK_BYTES`) chunk.
const MAX_SINGLE_ROW_ESTIMATED_BYTES: usize = 32 * 1024 * 1024;

/// Ensure any uncompressed chunk or footer fits strictly within `MAX_DECOMPRESSED_CHUNK_BYTES`
/// so `SegmentWriter` can NEVER emit an unreadable segment chunk!
#[inline]
fn ensure_chunk_within_cap(kind: &'static str, uncompressed_len: usize) -> Result<u32> {
    if uncompressed_len > MAX_DECOMPRESSED_CHUNK_BYTES {
        return Err(StorageError::Corrupt {
            kind,
            detail: format!(
                "uncompressed chunk size {uncompressed_len} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}"
            ),
        });
    }
    u32::try_from(uncompressed_len).map_err(|_| StorageError::Corrupt {
        kind,
        detail: format!("uncompressed chunk size {uncompressed_len} overflows u32"),
    })
}

/// Fast zero-allocation JSON byte-size estimator (used for stripe byte-cap planning and
/// single-row oversize guarding without allocating a full JSON buffer per row).
pub(crate) fn estimate_json_bytes(val: &Value) -> usize {
    match val {
        Value::Null => 4,
        Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        Value::Number(_) => 16,
        Value::String(s) => s.len().saturating_add(2),
        Value::Array(items) => {
            let mut sum = 2usize;
            for item in items {
                sum = sum.saturating_add(estimate_json_bytes(item)).saturating_add(1);
            }
            sum
        }
        Value::Object(map) => {
            let mut sum = 2usize;
            for (k, v) in map {
                sum = sum
                    .saturating_add(k.len())
                    .saturating_add(4)
                    .saturating_add(estimate_json_bytes(v));
            }
            sum
        }
    }
}

/// Bytes jemalloc reserves for one allocation of `n` bytes: multiples of 16 up to 128, then four
/// size classes per doubling.
const fn jemalloc_allocated_bytes(n: usize) -> usize {
    if n <= 128 {
        n.next_multiple_of(16)
    } else {
        n.next_multiple_of(n.next_power_of_two() / 8)
    }
}

/// Heap held by the nodes of a `BTreeMap<String, Value>` with `len` entries (`NAN-6178`).
///
/// A map allocates whole nodes of 11 slots, so even one entry costs a full leaf of about 640
/// bytes. Typical OCSF objects hold 2-5 keys, which made naive per-entry estimates come out a
/// third below real heap. In larger maps, splits leave leaves about two thirds full.
const fn btree_nodes_heap_bytes(len: usize) -> usize {
    const SLOTS: usize = 11;
    const LEAF: usize =
        SLOTS * (std::mem::size_of::<String>() + std::mem::size_of::<Value>()) + 16;
    const INTERNAL: usize = LEAF + (SLOTS + 1) * std::mem::size_of::<usize>();
    if len == 0 {
        return 0;
    }
    if len <= SLOTS {
        return jemalloc_allocated_bytes(LEAF);
    }
    let leaves = 1 + (len - SLOTS).div_ceil(7);
    leaves * jemalloc_allocated_bytes(LEAF)
        + leaves.div_ceil(SLOTS + 1) * jemalloc_allocated_bytes(INTERNAL)
}

/// Zero-allocation heap estimate for a parsed `serde_json::Value`: B-tree nodes, array slots and
/// strings, each at the size the allocator reserves (`NAN-6178`, shared across ingest memtable
/// accounting and compactor AST RSS budgeting in `NAN-6247`).
/// `tests/ingest_memory_accounting.rs` checks it against the real heap.
pub fn estimate_json_ast_heap_bytes(val: &Value, depth: usize) -> usize {
    const MAX_AST_DEPTH: usize = 64;
    if depth >= MAX_AST_DEPTH {
        return estimate_json_bytes(val).saturating_mul(2);
    }
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        Value::String(s) => jemalloc_allocated_bytes(s.capacity()),
        Value::Array(items) => items.iter().fold(
            jemalloc_allocated_bytes(items.capacity() * std::mem::size_of::<Value>()),
            |total, item| total.saturating_add(estimate_json_ast_heap_bytes(item, depth + 1)),
        ),
        Value::Object(map) => map.iter().fold(
            btree_nodes_heap_bytes(map.len()),
            |total, (k, v)| {
                total
                    .saturating_add(jemalloc_allocated_bytes(k.capacity()))
                    .saturating_add(estimate_json_ast_heap_bytes(v, depth + 1))
            },
        ),
    }
}

/// Zero-allocation heap estimate for a decoded [`crate::types::OcsfRecord`] including its parsed
/// `serde_json::Value` AST, `source_type`, `matched_rule_ids`, and struct overhead.
#[inline]
pub fn estimate_record_heap_bytes(rec: &crate::types::OcsfRecord) -> usize {
    let ast_bytes = estimate_json_ast_heap_bytes(&rec.payload, 0);
    let extra = rec.source_type.len().saturating_add(
        rec.matched_rule_ids
            .len()
            .saturating_mul(std::mem::size_of::<String>() + 24),
    );
    ast_bytes
        .max(rec.wire_bytes)
        .saturating_add(extra)
        .saturating_add(std::mem::size_of::<crate::types::OcsfRecord>())
        .saturating_add(128)
}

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

fn clamp_json_value(val: &mut Value, max_str_bytes: usize, max_collection_len: usize) -> bool {
    let mut changed = false;
    match val {
        Value::String(s) => {
            if s.len() > max_str_bytes {
                let orig_len = s.len();
                let prefix = truncate_utf8_prefix(s, max_str_bytes).to_string();
                *s = format!("{prefix}... [truncated {orig_len} bytes]");
                changed = true;
            }
        }
        Value::Array(items) => {
            if items.len() > max_collection_len {
                let orig_len = items.len();
                items.truncate(max_collection_len);
                items.push(Value::String(format!(
                    "[truncated array: original {orig_len} items]"
                )));
                changed = true;
            }
            for item in items.iter_mut() {
                if clamp_json_value(item, max_str_bytes, max_collection_len) {
                    changed = true;
                }
            }
        }
        Value::Object(map) => {
            if map.len() > max_collection_len {
                let orig_len = map.len();
                let keep_keys: Vec<String> = map.keys().take(max_collection_len).cloned().collect();
                let mut trimmed = Map::with_capacity(keep_keys.len() + 1);
                for k in keep_keys {
                    if let Some(v) = map.remove(&k) {
                        trimmed.insert(k, v);
                    }
                }
                trimmed.insert(
                    "_nano_truncated_keys".to_string(),
                    Value::from(orig_len as u64),
                );
                *map = trimmed;
                changed = true;
            }
            for v in map.values_mut() {
                if clamp_json_value(v, max_str_bytes, max_collection_len) {
                    changed = true;
                }
            }
        }
        _ => {}
    }
    changed
}

/// Sanitize a single record using the exact `single_row_cap` that [`SegmentWriter`] /
/// [`StreamingSegmentWriter`] will apply, stripping `INTERNAL_TENANT_META_KEY` and clamping
/// oversized payloads (`> single_row_cap`) BEFORE hashing into a `MultisetRecordDigest` (`P2-1`).
pub(crate) fn sanitize_record_for_config(rec: &mut OcsfRecord, cfg: &WriterConfig) {
    rec.strip_internal_tenant_id();
    let _ = sanitize_oversize_record(rec, segment_single_row_cap(cfg));
}

/// Guard a single oversized `OcsfRecord` gracefully before stripe encoding so a giant row
/// (e.g. a 70 MiB `raw_data` or huge array) is safely truncated with explicit provenance markers
/// (`unmapped._nano_truncated = true`) instead of producing an unreadable `> 64 MiB` chunk.
fn sanitize_oversize_record(rec: &mut OcsfRecord, max_bytes: usize) -> usize {
    let orig_est = estimate_json_bytes(&rec.payload);
    if orig_est <= max_bytes {
        return orig_est;
    }
    tracing::warn!(
        class_uid = rec.class_uid,
        source_type = %rec.source_type,
        estimated_bytes = orig_est,
        max_bytes,
        "truncating single oversized OCSF record to keep segment chunks strictly <= 64 MiB"
    );

    // Progressively clamp oversized strings & collections until the payload fits safely.
    const PASSES: &[(usize, usize)] = &[
        (8 * 1024 * 1024, 4_096),
        (1024 * 1024, 1_024),
        (64 * 1024, 256),
        (4 * 1024, 64),
        (512, 16),
    ];
    let mut cur_est = orig_est;
    for &(max_str, max_coll) in PASSES {
        if cur_est <= max_bytes {
            break;
        }
        clamp_json_value(&mut rec.payload, max_str, max_coll);
        cur_est = estimate_json_bytes(&rec.payload);
    }

    if let Value::Object(ref mut root) = rec.payload {
        let unmapped = root
            .entry("unmapped".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !unmapped.is_object() {
            *unmapped = Value::Object(Map::new());
        }
        if let Some(umap) = unmapped.as_object_mut() {
            umap.insert("_nano_truncated".to_string(), Value::Bool(true));
            umap.insert(
                "_nano_original_bytes".to_string(),
                Value::from(orig_est as u64),
            );
        }
    }
    estimate_json_bytes(&rec.payload)
}

/// Seed for `UUIDv8` ID membership filters (0-I/O rejection on absent IDs & exact 1-stripe routing).
pub(crate) const SEED_ID_FILTER: u64 = 0x5555_4944_5638_4944; // "UUIDV8ID"

/// Trailer byte layout: `[footer_offset: u64][footer_len: u32][sha256: 32B][magic: 8B]` = 52 bytes.
pub(crate) const SEGMENT_TRAILER_LEN: usize = 8 + 4 + 32 + 8;

/// Compact JSONB value type tags for `UnmappedTailZstd`.
pub(crate) const JSONB_NULL: u8 = 0;
pub(crate) const JSONB_FALSE: u8 = 1;
pub(crate) const JSONB_TRUE: u8 = 2;
pub(crate) const JSONB_I64: u8 = 3;
pub(crate) const JSONB_U64: u8 = 4;
pub(crate) const JSONB_F64: u8 = 5;
pub(crate) const JSONB_STR_INTERNED: u8 = 6;
pub(crate) const JSONB_STR_INLINE: u8 = 7;
pub(crate) const JSONB_ARRAY: u8 = 8;
pub(crate) const JSONB_OBJECT: u8 = 9;
pub(crate) const JSONB_IPV4: u8 = 10;
pub(crate) const JSONB_HEX_LOWER: u8 = 11;

/// Physical compression codec tag per column chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ColumnCodec {
    /// Typed numeric/bool/Fixed16/offsets binary payload + Zstd.
    ZstdBinary,
    /// FSST symbol-table compression + Zstd (used on hunt string paths like `process.cmd_line`).
    FsstZstd,
    /// Length-prefixed UTF-8 strings + Zstd.
    ZstdStrings,
    /// Dictionary-encoded low/medium-NDV strings (`<= 4,096` distinct values) + Zstd.
    DictZstdStrings,
    /// Canonical 4-byte packed IPv4 addresses + Zstd.
    Ipv4Zstd,
    /// Lowercase binary-packed hex hashes (MD5/SHA-1/SHA-256) + Zstd.
    HexZstd,
    /// Split key/value JSON object stream for `unmapped_tail` + Zstd.
    UnmappedTailZstd,
    /// Self-contained CLP (Compressed Log Processor) template + typed-variable-slot codec + Zstd.
    ClpZstd,
    /// Adaptive 16-byte fixed-width `_id` codec (`ID16`, `NAN-6527`, self-framed).
    Fixed16DeltaZstd,
    /// Byte-exact JSON skeleton + non-JSON template + `COL_REF` codec (`SKR1`, `NAN-6528`, self-framed).
    SkeletonRefZstd,
    /// Binary 16-byte RFC 4122 UUID column codec (`UUDZ`, `NAN-6529`, self-framed).
    UuidZstd,
    /// Intra-stripe exact/derived clone elision (`CLN1`, `NAN-6529`, self-framed).
    CloneElision,
    /// Intra-stripe functional-dependency table elision (`FDE1`, `NAN-6529`, self-framed).
    FdElision,
}

impl ColumnCodec {
    /// Returns `true` for `v2.7.10` codecs that require `min_reader_revision >= 2` (`SEG3`) /
    /// `>= 4` (`v2`) so `v2.7.9` readers fail closed with `NewerFormat`.
    #[inline]
    pub const fn requires_v2710_reader(self) -> bool {
        matches!(
            self,
            Self::Fixed16DeltaZstd
                | Self::SkeletonRefZstd
                | Self::UuidZstd
                | Self::CloneElision
                | Self::FdElision
        )
    }

    /// Returns `true` for codecs whose wire bytes are self-framed (carrying their own magic,
    /// header, bounds, and internal Zstd compression) rather than wrapped in outer raw Zstd.
    #[inline]
    pub const fn is_self_framed(self) -> bool {
        self.requires_v2710_reader()
    }
}

/// Returns `true` iff `m` uses any `v2.7.10` column codec, elision flag, or `ref_columns` metadata.
#[inline]
pub(crate) fn column_uses_v2710_features(m: &ColumnChunkMeta) -> bool {
    m.has_time_eq_event_time
        || m.codec.requires_v2710_reader()
        || !m.ref_columns.is_empty()
        || m.mini_chunks
            .iter()
            .any(|mc| mc.codec.requires_v2710_reader())
}

/// Sub-stripe 256-row mini-chunk descriptor for heavy or hunt columns.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiniChunkMeta {
    pub codec: ColumnCodec,
    pub offset: u64,
    pub len: u32,
    pub uncompressed_len: u32,
    /// Number of rows (scalar column) or elements (array leaf) encoded in this mini-chunk.
    pub row_count: u32,
    /// True if this mini-chunk was Zstd-compressed with the stripe's shared `zstd_dict`
    /// (or the column's own `col_zstd_dict` when non-empty).
    #[serde(default)]
    pub uses_stripe_dict: bool,
    /// Optional `xxh3_64` checksum of the serialized compressed mini-chunk bytes (`None` on legacy
    /// segments or zero-length chunks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xxh3_64: Option<u64>,
}

/// Maximum deduplicated segment-level raw-token hashes accumulated across stripes before
/// degrading the segment-level `BinaryFuse16` safely to `FuseFilter::MatchAll` (caps write RAM
/// to `<= 16 MiB` and serialized filter size to `<= ~4.5 MiB` while guaranteeing 0% FN).
const MAX_SEG_RAW_FILTER_KEYS: usize = 2_000_000;

/// Order-preserving `i64 -> u64` encoding for `.seg` v2 column zone maps:
/// `i64::MIN -> 0`, `-1 -> (1 << 63) - 1`, `0 -> 1 << 63`, `i64::MAX -> u64::MAX`.
#[inline]
pub const fn encode_i64_ordered(v: i64) -> u64 {
    (v as u64) ^ (1u64 << 63)
}

/// Inverse of [`encode_i64_ordered`].
#[inline]
pub const fn decode_i64_ordered(u: u64) -> i64 {
    (u ^ (1u64 << 63)) as i64
}

/// Returns `true` for long-text hunt string paths that should prefer `FSST + Zstd` over
/// `DictZstdStrings` (keeping low-NDV hostname columns eligible for `DictZstdStrings` + `DictLut`).
#[inline]
fn is_fsst_hunt_path(col_path: &str) -> bool {
    is_legacy_trigram_indexed_path(col_path)
        || matches!(col_path, "http_request.url.path" | "http_request.user_agent")
}

/// Precomputed per-stripe column zone-map statistics stored additively in `ColumnChunkMeta`.
#[derive(Debug, Default, Clone, Copy)]
struct ColumnZoneMap {
    min_u64: Option<u64>,
    max_u64: Option<u64>,
    small_int_mask: Option<u64>,
    null_count: Option<u32>,
}

/// Count absent/null rows in a `PresenceBitmap` in O(len / 8) using popcnt.
fn count_absent_rows(bm: &PresenceBitmap) -> u32 {
    let full = (bm.len / 8).min(bm.bytes.len());
    let mut present: usize = 0;
    for &b in &bm.bytes[..full] {
        present += b.count_ones() as usize;
    }
    let rem = bm.len % 8;
    if rem > 0 {
        if let Some(&last) = bm.bytes.get(full) {
            let mask = (1u8 << rem) - 1;
            present += (last & mask).count_ones() as usize;
        }
    }
    bm.len.saturating_sub(present).min(u32::MAX as usize) as u32
}

/// Compute additive zone-map bounds (`min_u64`, `max_u64`, `small_int_mask`, `null_count`) for
/// one stripe scalar column.
///
/// Exact encoding per `(ColumnDtype, ColumnCodec)`:
/// - `ColumnDtype::Int64` (non-polymorphic): `encode_i64_ordered(v)` for `min_u64`/`max_u64`;
///   `small_int_mask` set iff >= 1 non-null value and all non-null values satisfy `0 <= v < 64`.
/// - `ColumnDtype::UInt64` (non-polymorphic): raw `u64` for `min_u64`/`max_u64`; `small_int_mask`
///   set iff >= 1 non-null value and all non-null values satisfy `v < 64`.
/// - `ColumnDtype::Bool` (non-polymorphic): `0`/`1` for `min_u64`/`max_u64`; `small_int_mask`
///   bit 0 = `false`, bit 1 = `true` (when >= 1 non-null value).
/// - `ColumnDtype::String` with `all_ipv4_codec == true` (non-polymorphic `ColumnCodec::Ipv4Zstd`):
///   big-endian `u32::from_be_bytes([a, b, c, d]) as u64` for `min_u64`/`max_u64`, `small_int_mask = None`.
/// - Polymorphic, non-numeric/non-IPv4 strings, `Float64`, `Fixed16`, or all-null chunks: all `None`.
fn compute_column_zone_map_for_path(
    col_path: &str,
    col: &ColumnData,
    all_ipv4_codec: bool,
) -> ColumnZoneMap {
    let mut zm = compute_column_zone_map(col, all_ipv4_codec);
    if (col_path == UNMAPPED_TAIL_COLUMN || col_path == "metadata.log_source")
        && col.json_types.is_none()
        && zm.null_count.is_none()
    {
        zm.null_count = Some(count_absent_rows(&col.presence));
    }
    zm
}

fn compute_column_zone_map(col: &ColumnData, all_ipv4_codec: bool) -> ColumnZoneMap {
    if col.json_types.is_some() {
        return ColumnZoneMap::default();
    }
    let nulls = count_absent_rows(&col.presence);
    match &col.values {
        ColumnValues::Int64(vals) => {
            let n = vals.len().min(col.presence.len);
            let mut any = false;
            let mut min_u = u64::MAX;
            let mut max_u = 0u64;
            let mut small_ok = true;
            let mut mask = 0u64;
            for (i, &v) in vals.iter().take(n).enumerate() {
                if !col.presence.get(i) {
                    continue;
                }
                any = true;
                let enc = encode_i64_ordered(v);
                min_u = min_u.min(enc);
                max_u = max_u.max(enc);
                if (0..64).contains(&v) {
                    mask |= 1u64 << (v as u32);
                } else {
                    small_ok = false;
                }
            }
            if !any {
                return ColumnZoneMap::default();
            }
            ColumnZoneMap {
                min_u64: Some(min_u),
                max_u64: Some(max_u),
                small_int_mask: if small_ok { Some(mask) } else { None },
                null_count: Some(nulls),
            }
        }
        ColumnValues::UInt64(vals) => {
            let n = vals.len().min(col.presence.len);
            let mut any = false;
            let mut min_u = u64::MAX;
            let mut max_u = 0u64;
            let mut small_ok = true;
            let mut mask = 0u64;
            for (i, &v) in vals.iter().take(n).enumerate() {
                if !col.presence.get(i) {
                    continue;
                }
                any = true;
                min_u = min_u.min(v);
                max_u = max_u.max(v);
                if v < 64 {
                    mask |= 1u64 << (v as u32);
                } else {
                    small_ok = false;
                }
            }
            if !any {
                return ColumnZoneMap::default();
            }
            ColumnZoneMap {
                min_u64: Some(min_u),
                max_u64: Some(max_u),
                small_int_mask: if small_ok { Some(mask) } else { None },
                null_count: Some(nulls),
            }
        }
        ColumnValues::Bool(vals) => {
            let n = vals.len().min(col.presence.len);
            let mut any = false;
            let mut min_u = u64::MAX;
            let mut max_u = 0u64;
            let mut mask = 0u64;
            for (i, &b) in vals.iter().take(n).enumerate() {
                if !col.presence.get(i) {
                    continue;
                }
                any = true;
                let u = u64::from(b);
                min_u = min_u.min(u);
                max_u = max_u.max(u);
                mask |= 1u64 << u;
            }
            if !any {
                return ColumnZoneMap::default();
            }
            ColumnZoneMap {
                min_u64: Some(min_u),
                max_u64: Some(max_u),
                small_int_mask: Some(mask),
                null_count: Some(nulls),
            }
        }
        ColumnValues::Ipv4(vals) if all_ipv4_codec => {
            let n = vals.len().min(col.presence.len);
            let mut any = false;
            let mut min_u = u64::MAX;
            let mut max_u = 0u64;
            for (i, &ip) in vals.iter().take(n).enumerate() {
                if !col.presence.get(i) {
                    continue;
                }
                any = true;
                let u = ip as u64;
                min_u = min_u.min(u);
                max_u = max_u.max(u);
            }
            if !any {
                return ColumnZoneMap::default();
            }
            ColumnZoneMap {
                min_u64: Some(min_u),
                max_u64: Some(max_u),
                small_int_mask: None,
                null_count: Some(nulls),
            }
        }
        ColumnValues::String(vals) if all_ipv4_codec => {
            let n = vals.len().min(col.presence.len);
            let mut any = false;
            let mut min_u = u64::MAX;
            let mut max_u = 0u64;
            for (i, s) in vals.iter().take(n).enumerate() {
                if !col.presence.get(i) {
                    continue;
                }
                let Some(octets) = parse_canonical_ipv4(s) else {
                    return ColumnZoneMap::default();
                };
                any = true;
                let u = u32::from_be_bytes(octets) as u64;
                min_u = min_u.min(u);
                max_u = max_u.max(u);
            }
            if !any {
                return ColumnZoneMap::default();
            }
            ColumnZoneMap {
                min_u64: Some(min_u),
                max_u64: Some(max_u),
                small_int_mask: None,
                null_count: Some(nulls),
            }
        }
        ColumnValues::DictStrings { dict, codes } if all_ipv4_codec => {
            let n = codes.len().min(col.presence.len);
            let mut any = false;
            let mut min_u = u64::MAX;
            let mut max_u = 0u64;
            for (i, &c) in codes.iter().take(n).enumerate() {
                if !col.presence.get(i) {
                    continue;
                }
                let Some(s) = dict.get(c as usize) else {
                    return ColumnZoneMap::default();
                };
                let Some(octets) = parse_canonical_ipv4(s) else {
                    return ColumnZoneMap::default();
                };
                any = true;
                let u = u32::from_be_bytes(octets) as u64;
                min_u = min_u.min(u);
                max_u = max_u.max(u);
            }
            if !any {
                return ColumnZoneMap::default();
            }
            ColumnZoneMap {
                min_u64: Some(min_u),
                max_u64: Some(max_u),
                small_int_mask: None,
                null_count: Some(nulls),
            }
        }
        _ => ColumnZoneMap::default(),
    }
}

/// Byte-range metadata for one independently compressed column stream in a stripe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnChunkMeta {
    pub codec: ColumnCodec,
    pub dtype: ColumnDtype,
    pub offset: u64,
    pub len: u32,
    pub uncompressed_len: u32,
    /// True if this `message` column uses 1-bit `msg_eq_raw` dedup referencing `raw_data`.
    pub has_msg_eq_raw: bool,
    /// True if this `metadata.uid` column uses 1-bit `uid_eq_id` elision referencing `_id` (`UUIDv8`).
    pub has_uid_eq_id: bool,
    /// True if this `"time"` (`Int64`) column uses 1-bit `time_eq_event_time` elision referencing
    /// `_event_time_ms` (keeping `_event_time_ms` intact and reconstructing identical `"time"` on read).
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_time_eq_event_time: bool,
    /// True if this column encodes per-cell `JTYPE_*` polymorphic tags (`0 B` when false).
    #[serde(default)]
    pub is_polymorphic: bool,
    /// Optional 256-row sub-stripe mini-chunks (empty for Zone-1 compact or single-block stripes;
    /// contiguous for Zone-0 hunt FSST; PAX-256 interleaved inside `MiniBlockDir` for Zone-2 heavy cols).
    #[serde(default)]
    pub mini_chunks: Vec<MiniChunkMeta>,
    /// Optional stripe-wide shared FSST symbol table for Zone-0 mini-chunked hunt columns
    /// (trained ONCE per 8,192-row stripe instead of repeating 32× -> saves ~10 B/ev!).
    #[serde(default)]
    pub fsst_sym_table: Vec<u8>,
    /// Optional Zstd-compressed column-local dictionary (populated ONLY on multi-mini-block Zone-0
    /// hunt FSST cols so `H4` stays 100% self-contained in 1 GET with `0 B` of Zone-1/raw_data!).
    #[serde(default)]
    pub col_zstd_dict: Vec<u8>,
    /// True if `mini_chunks` aligns with `StripeDirectory::super_blocks` (`2,048` rows each)
    /// rather than `StripeDirectory::mini_blocks` (`256` rows each).
    #[serde(default)]
    pub is_super_chunked: bool,
    /// Optional `xxh3_64` checksum of the single compressed column chunk bytes (when
    /// `mini_chunks.is_empty()`; mini-chunked columns carry per-mini-chunk checksums).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xxh3_64: Option<u64>,
    /// Order-preserving minimum non-null value in this stripe column chunk (`None` on legacy
    /// segments, non-numeric/non-IPv4/non-bool columns, polymorphic columns, or all-null chunks).
    ///
    /// Exact encoding per `(dtype, codec)`:
    /// - `ColumnDtype::Int64`: biased `u64` via [`encode_i64_ordered`] (`(v as u64) ^ (1 << 63)`).
    /// - `ColumnDtype::UInt64`: raw `u64`.
    /// - `ColumnDtype::Bool`: `0` (`false`) or `1` (`true`).
    /// - `ColumnDtype::String` with `ColumnCodec::Ipv4Zstd`: big-endian `u32 as u64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_u64: Option<u64>,
    /// Order-preserving maximum non-null value in this stripe column chunk (same encoding as `min_u64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_u64: Option<u64>,
    /// Exact bitset `1u64 << v` whenever every non-null integer (or bool `0/1`) value in the chunk
    /// satisfies `0 <= v < 64` AND there is at least one non-null value (`None` otherwise or on
    /// legacy segments). Covers OCSF enums (`status_id`, `activity_id`, `disposition_id`,
    /// `severity_id`, `logon_type_id`, `action_id`, `category_uid`) in 0 I/O!
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub small_int_mask: Option<u64>,
    /// Exact number of absent/null rows in this zone-mapped column chunk (`None` on legacy segments
    /// or non-zone-mapped columns). Enables sound `Neq` / `Eq("")` pruning ONLY when `Some(0)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub null_count: Option<u32>,
    /// Referenced same-stripe dependency column paths:
    /// - `CloneElision`: `[source_col]` (len == 1, strictly physical un-elided source).
    /// - `FdElision`: `[key_col]` (len == 1, strictly physical `Int64` key column).
    /// - `SkeletonRefZstd`: union of `ColRefTable::paths` across the chunk(s) for 1-GET prefetch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ref_columns: Vec<String>,
}

/// Directory entry for one nested array-of-structs (or array-of-primitives) in a stripe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArrayDirectory {
    pub array_path: String,
    /// One compressed `offsets: Vec<u32>` chunk per `[]` nesting level.
    pub level_offset_chunks: Vec<ColumnChunkMeta>,
    /// Child leaf column chunks keyed by relative child path (e.g. `"name"`, `"provider"`, `"\x00$prim"`).
    pub columns: BTreeMap<String, ColumnChunkMeta>,
}

/// Contiguous row range for a `source_type_id` within a sorted segment (enables O(1) RBAC skips).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceTypeRange {
    pub source_type_id: u16,
    pub source_type: String,
    pub row_start: u32,
    pub row_end: u32,
}

/// Directory entry for one contiguous 256-row PAX mini-block inside an 8,192-row stripe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiniBlockDir {
    /// Start row index relative to stripe start (`0, 256, 512, ...`).
    pub row_start: u32,
    /// Number of rows in this mini-block (`<= 256`).
    pub row_count: u32,
    /// Contiguous file offset of all Zone-2 heavy column chunks for this 256-row mini-block.
    pub data_offset: u64,
    /// Contiguous byte length of this mini-block (`~12–25 KiB` on full stripes!).
    pub data_len: u32,
    /// Contiguous sorted `(source_type_id, rel_row_start, rel_row_end, min_id, max_id)` runs
    /// within this mini-block (indices relative to `row_start`).
    pub id_ranges: Vec<(u16, u32, u32, [u8; 16], [u8; 16])>,
    /// Optional `BinaryFuse8` ID filter populated ONLY on multi-source multi-block stripes
    /// (prevents reading overlapping `source_type_id` mini-blocks on bare-`UUIDv8` point fetch).
    pub id_filter_bytes: Vec<u8>,
}

/// Directory entry for one contiguous 2,048-row PAX super-block (`8 × 256` mini-blocks) inside
/// an `8,192`-row stripe, holding compressible bulk text (`raw_data`, `message`, `unmapped_tail`)
/// and heavy compressible typed columns for near-full-stripe CLP/Zstd compression ratios!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperBlockDir {
    /// Start row index relative to stripe start (`0, 2048, 4096, 6144`).
    pub row_start: u32,
    /// Number of rows in this super-block (`<= 2,048`).
    pub row_count: u32,
    /// Contiguous file offset of all Zone-3 compressible heavy chunks for this super-block.
    pub data_offset: u64,
    /// Contiguous byte length of this super-block (`0` if all heavy columns stayed in Zone 2).
    pub data_len: u32,
}

/// Per-stripe column, array, mini-block, super-block, UUIDv8 range, and filter directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeDirectory {
    pub stripe_idx: u32,
    pub row_start: u32,
    pub row_count: u32,
    pub min_event_time_ms: i64,
    pub max_event_time_ms: i64,
    pub source_type_ids: Vec<u16>,
    /// Contiguous byte range `[data_offset .. data_offset + data_len]` covering ALL columns & arrays
    /// of this stripe (used for 1-GET fast path on small stripes `<= 48 KiB`).
    pub data_offset: u64,
    pub data_len: u32,
    /// Contiguous byte range `[compact_offset .. compact_offset + compact_len]` of Zone-1 compact
    /// stripe-wide columns + array offsets (`<= ~22 KiB` budgeted).
    #[serde(default)]
    pub compact_offset: u64,
    #[serde(default)]
    pub compact_len: u32,
    /// Optional shared per-stripe Zstd dictionary stored inside Zone 1 (0 when unused).
    #[serde(default)]
    pub zstd_dict_offset: u64,
    #[serde(default)]
    pub zstd_dict_len: u32,
    #[serde(default)]
    pub zstd_dict_uncomp_len: u32,
    /// Sub-stripe 256-row PAX mini-blocks (`<= 32` per 8,192-row stripe) for low-transfer `UUIDv8`
    /// point fetches (`_id`, high-entropy hashes/nonces/random bulk).
    #[serde(default)]
    pub mini_blocks: Vec<MiniBlockDir>,
    /// Sub-stripe 2,048-row PAX super-blocks (`<= 4` per 8,192-row stripe) for compressible bulk
    /// text (`raw_data`, `message`, `unmapped_tail`) and heavy compressible typed columns!
    #[serde(default)]
    pub super_blocks: Vec<SuperBlockDir>,
    /// Contiguous sorted `(source_type_id, row_in_stripe_start, row_in_stripe_end, min_id, max_id)`
    /// runs within this stripe for O(log N) binary search and 0-I/O stripe routing.
    pub id_ranges: Vec<(u16, u32, u32, [u8; 16], [u8; 16])>,
    /// Optional per-stripe `BinaryFuse16` ID filter (populated ONLY on multi-source multi-stripe
    /// segments so even overlapping `source_type_id`s resolve in exact 1 GET with <0.002% FP!).
    pub id_filter_bytes: Vec<u8>,
    pub columns: BTreeMap<String, ColumnChunkMeta>,
    pub arrays: BTreeMap<String, ArrayDirectory>,
    pub filter_offset: u64,
    pub filter_len: u32,
    /// Optional `xxh3_64` checksum of the entire serialized stripe payload
    /// `[data_offset .. data_offset + data_len]` (`None` on legacy v1/v2 segments).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xxh3_64: Option<u64>,
    /// Optional `xxh3_64` checksum of the serialized stripe filter blob
    /// `[filter_offset .. filter_offset + filter_len]` (`None` on legacy v1/v2 segments).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_xxh3_64: Option<u64>,
}

/// Legacy metadata type retained for API compatibility (`raw_ocsf` section is now `0 B/ev`!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawOcsfChunkMeta {
    pub chunk_idx: u32,
    pub min_id: [u8; 16],
    pub max_id: [u8; 16],
    pub file_offset: u64,
    pub compressed_len: u32,
    pub uncompressed_len: u32,
    pub row_count: u32,
}

/// Full segment footer serialized into the tail of `OCSF-Seg` (read in 1 tail-GET).
///
/// - `format_version == 1`: legacy positional `bincode` + Zstd (read-only compatibility).
/// - `format_version == 2`: self-describing JSON + Zstd (`#[serde(default)]` works natively and
///   unknown future fields are ignored cleanly for N-1 rolling-upgrade safety).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentFooter {
    pub format_version: u32,
    pub meta: SegmentMeta,
    pub ocsf_version: OcsfVersion,
    pub class_uid: u32,
    #[serde(default)]
    pub source_type_ranges: Vec<SourceTypeRange>,
    #[serde(default)]
    pub stripes: Vec<StripeDirectory>,
    #[serde(default)]
    pub all_scalar_columns: Vec<String>,
    #[serde(default)]
    pub all_array_paths: Vec<String>,
    #[serde(default)]
    pub shredded_unmapped_paths: Vec<String>,
    /// Retained empty for backward API compatibility (duplicate `raw_ocsf` eliminated!).
    #[serde(default)]
    pub raw_ocsf_chunks: Vec<RawOcsfChunkMeta>,
    /// Segment-level `FuseFilter` of `xxh3_64(id)` for 0-I/O rejection of absent bare `UUIDv8`s.
    #[serde(default)]
    pub id_filter_bytes: Vec<u8>,
    /// Segment-level `BinaryFuse16` (`<0.0015%` FP) raw-token summary stored in the `filters`
    /// section (read by `SegmentReader::segment_raw_filter_may_match` and `PackfileBuilder`!).
    #[serde(default)]
    pub seg_raw_filter_offset: u64,
    #[serde(default)]
    pub seg_raw_filter_len: u32,
    /// Optional `xxh3_64` checksum of the segment-level `BinaryFuse16` raw-token summary bytes
    /// (`None` on legacy segments).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seg_raw_filter_xxh3_64: Option<u64>,
    /// Trigram index schema version for per-stripe `trigram_filter`:
    /// - `0`: legacy segments indexing ONLY the 13 `LEGACY_TRIGRAM_HUNT_PATHS`
    /// - `1`: L2/cold filter-diet segments indexing the 19 extended `TRIGRAM_HUNT_PATHS` (+ compat
    ///   aliases) — N-1 safe on `v2.7.9` readers (`1 < 2` falls back to 13 legacy paths, 0% FN!)
    /// - `2`: hot L0/L1 segments indexing ALL string leaves + `Keyword` trigrams (with `MatchAll` cap)
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub trigram_index_version: u8,
    /// Per-stripe `xxh3_64` payload checksums indexed by `stripe_idx` (mirrors
    /// `StripeDirectory::xxh3_64`; empty on legacy segments lacking checksums).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stripe_checksums_xxh3: Vec<u64>,
    /// Per-segment parser provenance (`source_type_id -> parser_revision`, e.g. `"v3:a1b2c3d4"`
    /// or `"builtin:9f8e7d6c"`) stamped ONCE in the segment footer (`0` bytes/row data overhead;
    /// omitted on legacy v1/v2 segments for 100% backwards compatibility).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub parser_revisions: BTreeMap<u16, String>,
    /// `xxh3_64` of the footer JSON bytes that precede this field (R2: the footer had no
    /// checksum, so one edited number silently changed results or aborted the process).
    /// Written last as `,"footer_xxh3":N}` and checked on raw bytes, so readers never need to
    /// re-serialize fields they do not know. Absent on older segments.
    /// Footer revision of the writer ([`crate::storage::SEGMENT_WRITER_REVISION`]; 0 = older).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub writer_revision: u32,
    /// Oldest reader revision that reads this segment correctly; a reader below it refuses
    /// the file with `StorageError::NewerFormat` (0 = any v2 reader).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub min_reader_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer_xxh3: Option<u64>,
}

impl SegmentFooter {
    /// Returns `true` when segment-wide promoted non-`unmapped` scalar columns + array paths reach
    /// the conservative `MAX_PROMOTED_NON_UNMAPPED_COLS - 32` (`480`) spill detection floor,
    /// meaning any stripe carrying `unmapped_tail` may hold `#513+` non-`unmapped` root fields
    /// inside `unmapped_tail["__spilled_root__"]` even when that individual stripe has `< 480`
    /// local columns.
    #[inline]
    pub fn may_have_spilled_root_columns(&self) -> bool {
        let non_unmapped_scalars = self
            .all_scalar_columns
            .iter()
            .filter(|c| {
                !c.starts_with('_')
                    && c.as_str() != UNMAPPED_TAIL_COLUMN
                    && c.as_str() != "unmapped"
                    && !c.starts_with("unmapped.")
            })
            .count();
        let floor = crate::storage::MAX_PROMOTED_NON_UNMAPPED_COLS.saturating_sub(32);
        non_unmapped_scalars.saturating_add(self.all_array_paths.len()) >= floor
            || self.stripes.iter().any(StripeDirectory::has_arrays_as_json)
    }
}

/// Set as `small_int_mask` of `unmapped_tail` in a stripe that keeps arrays as JSON. That
/// statistic has no meaning for a text column, so older readers ignore it.
const ARRAYS_AS_JSON_MARK: u64 = 1 << 63;

/// Set as `small_int_mask` of `metadata.uid` in a stripe where `has_uid_eq_id == true` AND
/// **100%** of present `metadata.uid` rows match canonical `UUIDv8(_id)` (zero non-elided vendor
/// UID strings). That statistic has no meaning for a `String` column, so older `v2.7.9` readers
/// ignore it cleanly, while `v2.7.10+` readers prune `metadata.uid = "<uuid>"` via `id_filter` /
/// `id_ranges` in 0 I/O without loading `StripeFilters`.
pub(crate) const ALL_UID_EQ_ID_MARK: u64 = 1 << 62;

impl StripeDirectory {
    /// Whether an array of this stripe, or a field of one, was kept as JSON because the stripe had
    /// too many array columns (f065). The array directory does not list such fields.
    pub fn has_arrays_as_json(&self) -> bool {
        self.columns
            .get(UNMAPPED_TAIL_COLUMN)
            .is_some_and(|m| m.small_int_mask == Some(ARRAYS_AS_JSON_MARK))
    }

    /// Whether every present `metadata.uid` row in this stripe was elided via `uid_eq_id`
    /// (zero non-elided vendor UID strings in `metadata.uid`).
    #[inline]
    pub fn all_metadata_uid_eq_id(&self) -> bool {
        self.columns.get("metadata.uid").is_some_and(|m| {
            m.has_uid_eq_id
                && !m.is_polymorphic
                && m.dtype == ColumnDtype::String
                && m.small_int_mask == Some(ALL_UID_EQ_ID_MARK)
        })
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Seed for [`SegmentFooter::footer_xxh3`].
pub(crate) const FOOTER_CHECKSUM_SEED: u64 = 0x6f63_7366_666f_6f74;
const FOOTER_CHECKSUM_KEY: &[u8] = b",\"footer_xxh3\":";

/// Append the footer checksum to a v2 footer JSON object (`...}` -> `...,"footer_xxh3":N}`).
pub(crate) fn append_footer_checksum(mut json: Vec<u8>) -> Vec<u8> {
    debug_assert_eq!(json.last(), Some(&b'}'));
    let h = xxhash_rust::xxh3::xxh3_64_with_seed(&json, FOOTER_CHECKSUM_SEED);
    json.pop();
    json.extend_from_slice(FOOTER_CHECKSUM_KEY);
    json.extend_from_slice(h.to_string().as_bytes());
    json.push(b'}');
    json
}

/// Verify the trailing `footer_xxh3` of a raw v2 footer. `Ok(true)` when it is present as the
/// last field and matches; `Ok(false)` when the footer does not end with it (an older, unsigned
/// segment, including one whose data has a column named `footer_xxh3`); `Err` when it is the
/// last field but does not match, or when the last field looks like the checksum key with a
/// damaged name (R2 review P1-8: a 1-bit flip in the key must not pass as "unsigned").
pub(crate) fn verify_footer_checksum(raw: &[u8]) -> std::result::Result<bool, String> {
    // Split `...,"<key>":<digits>}` off the end, if the footer ends that way.
    let Some((&b'}', body)) = raw.split_last() else {
        return Ok(false);
    };
    let digits_start = body
        .iter()
        .rposition(|b| !b.is_ascii_digit())
        .map(|i| i + 1)
        .unwrap_or(0);
    let digits = &body[digits_start..];
    let before = &body[..digits_start];
    if digits.is_empty() || !before.ends_with(b"\":") {
        return Ok(false);
    }
    let key_end = before.len() - 2; // index of the closing quote of the key
    let Some(key_start) = before[..key_end].iter().rposition(|b| *b == b'"') else {
        return Ok(false);
    };
    if key_start == 0 || before[key_start - 1] != b',' {
        return Ok(false);
    }
    let key = &before[key_start + 1..key_end];
    let expected_key = &FOOTER_CHECKSUM_KEY[2..FOOTER_CHECKSUM_KEY.len() - 2];
    if key != expected_key {
        let close = key.len() == expected_key.len()
            && key.iter().zip(expected_key).filter(|(a, b)| a != b).count() <= 2;
        return if close {
            Err(format!(
                "footer ends with a damaged checksum key {:?}",
                String::from_utf8_lossy(key)
            ))
        } else {
            Ok(false)
        };
    }
    let stated: u64 = std::str::from_utf8(digits)
        .ok()
        .and_then(|d| d.parse().ok())
        .ok_or_else(|| "footer checksum is not a number".to_string())?;
    let mut signed_body = raw[..key_start - 1].to_vec();
    signed_body.push(b'}');
    let actual = xxhash_rust::xxh3::xxh3_64_with_seed(&signed_body, FOOTER_CHECKSUM_SEED);
    if actual != stated {
        return Err(format!(
            "footer checksum mismatch: stated {stated}, computed {actual}"
        ));
    }
    Ok(true)
}

/// Legacy positional `bincode` mirror of `OCSF-Seg v1` footer structs (exact pre-A1.5 layout)
/// preserving 100% binary read compatibility with existing v1 `.seg` files on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyMiniChunkMetaV1 {
    codec: ColumnCodec,
    offset: u64,
    len: u32,
    uncompressed_len: u32,
    row_count: u32,
    uses_stripe_dict: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyColumnChunkMetaV1 {
    codec: ColumnCodec,
    dtype: ColumnDtype,
    offset: u64,
    len: u32,
    uncompressed_len: u32,
    has_msg_eq_raw: bool,
    has_uid_eq_id: bool,
    is_polymorphic: bool,
    mini_chunks: Vec<LegacyMiniChunkMetaV1>,
    fsst_sym_table: Vec<u8>,
    col_zstd_dict: Vec<u8>,
    is_super_chunked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyArrayDirectoryV1 {
    array_path: String,
    level_offset_chunks: Vec<LegacyColumnChunkMetaV1>,
    columns: BTreeMap<String, LegacyColumnChunkMetaV1>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyStripeDirectoryV1 {
    stripe_idx: u32,
    row_start: u32,
    row_count: u32,
    min_event_time_ms: i64,
    max_event_time_ms: i64,
    source_type_ids: Vec<u16>,
    data_offset: u64,
    data_len: u32,
    compact_offset: u64,
    compact_len: u32,
    zstd_dict_offset: u64,
    zstd_dict_len: u32,
    zstd_dict_uncomp_len: u32,
    mini_blocks: Vec<MiniBlockDir>,
    super_blocks: Vec<SuperBlockDir>,
    id_ranges: Vec<(u16, u32, u32, [u8; 16], [u8; 16])>,
    id_filter_bytes: Vec<u8>,
    columns: BTreeMap<String, LegacyColumnChunkMetaV1>,
    arrays: BTreeMap<String, LegacyArrayDirectoryV1>,
    filter_offset: u64,
    filter_len: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LegacySegmentFooterV1 {
    format_version: u32,
    meta: SegmentMeta,
    ocsf_version: OcsfVersion,
    class_uid: u32,
    source_type_ranges: Vec<SourceTypeRange>,
    stripes: Vec<LegacyStripeDirectoryV1>,
    all_scalar_columns: Vec<String>,
    all_array_paths: Vec<String>,
    shredded_unmapped_paths: Vec<String>,
    raw_ocsf_chunks: Vec<RawOcsfChunkMeta>,
    id_filter_bytes: Vec<u8>,
    seg_raw_filter_offset: u64,
    seg_raw_filter_len: u32,
}

impl From<LegacyMiniChunkMetaV1> for MiniChunkMeta {
    fn from(v: LegacyMiniChunkMetaV1) -> Self {
        Self {
            codec: v.codec,
            offset: v.offset,
            len: v.len,
            uncompressed_len: v.uncompressed_len,
            row_count: v.row_count,
            uses_stripe_dict: v.uses_stripe_dict,
            xxh3_64: None,
        }
    }
}

impl From<&MiniChunkMeta> for LegacyMiniChunkMetaV1 {
    fn from(v: &MiniChunkMeta) -> Self {
        Self {
            codec: v.codec,
            offset: v.offset,
            len: v.len,
            uncompressed_len: v.uncompressed_len,
            row_count: v.row_count,
            uses_stripe_dict: v.uses_stripe_dict,
        }
    }
}

impl From<LegacyColumnChunkMetaV1> for ColumnChunkMeta {
    fn from(v: LegacyColumnChunkMetaV1) -> Self {
        Self {
            codec: v.codec,
            dtype: v.dtype,
            offset: v.offset,
            len: v.len,
            uncompressed_len: v.uncompressed_len,
            has_msg_eq_raw: v.has_msg_eq_raw,
            has_uid_eq_id: v.has_uid_eq_id,
            has_time_eq_event_time: false,
            is_polymorphic: v.is_polymorphic,
            mini_chunks: v.mini_chunks.into_iter().map(Into::into).collect(),
            fsst_sym_table: v.fsst_sym_table,
            col_zstd_dict: v.col_zstd_dict,
            is_super_chunked: v.is_super_chunked,
            xxh3_64: None,
            min_u64: None,
            max_u64: None,
            small_int_mask: None,
            null_count: None,
            ref_columns: Vec::new(),
        }
    }
}

impl From<&ColumnChunkMeta> for LegacyColumnChunkMetaV1 {
    fn from(v: &ColumnChunkMeta) -> Self {
        Self {
            codec: v.codec,
            dtype: v.dtype,
            offset: v.offset,
            len: v.len,
            uncompressed_len: v.uncompressed_len,
            has_msg_eq_raw: v.has_msg_eq_raw,
            has_uid_eq_id: v.has_uid_eq_id,
            is_polymorphic: v.is_polymorphic,
            mini_chunks: v.mini_chunks.iter().map(Into::into).collect(),
            fsst_sym_table: v.fsst_sym_table.clone(),
            col_zstd_dict: v.col_zstd_dict.clone(),
            is_super_chunked: v.is_super_chunked,
        }
    }
}

impl From<LegacyArrayDirectoryV1> for ArrayDirectory {
    fn from(v: LegacyArrayDirectoryV1) -> Self {
        Self {
            array_path: v.array_path,
            level_offset_chunks: v.level_offset_chunks.into_iter().map(Into::into).collect(),
            columns: v.columns.into_iter().map(|(k, c)| (k, c.into())).collect(),
        }
    }
}

impl From<&ArrayDirectory> for LegacyArrayDirectoryV1 {
    fn from(v: &ArrayDirectory) -> Self {
        Self {
            array_path: v.array_path.clone(),
            level_offset_chunks: v.level_offset_chunks.iter().map(Into::into).collect(),
            columns: v.columns.iter().map(|(k, c)| (k.clone(), c.into())).collect(),
        }
    }
}

impl From<LegacyStripeDirectoryV1> for StripeDirectory {
    fn from(v: LegacyStripeDirectoryV1) -> Self {
        Self {
            stripe_idx: v.stripe_idx,
            row_start: v.row_start,
            row_count: v.row_count,
            min_event_time_ms: v.min_event_time_ms,
            max_event_time_ms: v.max_event_time_ms,
            source_type_ids: v.source_type_ids,
            data_offset: v.data_offset,
            data_len: v.data_len,
            compact_offset: v.compact_offset,
            compact_len: v.compact_len,
            zstd_dict_offset: v.zstd_dict_offset,
            zstd_dict_len: v.zstd_dict_len,
            zstd_dict_uncomp_len: v.zstd_dict_uncomp_len,
            mini_blocks: v.mini_blocks,
            super_blocks: v.super_blocks,
            id_ranges: v.id_ranges,
            id_filter_bytes: v.id_filter_bytes,
            columns: v.columns.into_iter().map(|(k, c)| (k, c.into())).collect(),
            arrays: v.arrays.into_iter().map(|(k, a)| (k, a.into())).collect(),
            filter_offset: v.filter_offset,
            filter_len: v.filter_len,
            xxh3_64: None,
            filter_xxh3_64: None,
        }
    }
}

impl From<&StripeDirectory> for LegacyStripeDirectoryV1 {
    fn from(v: &StripeDirectory) -> Self {
        Self {
            stripe_idx: v.stripe_idx,
            row_start: v.row_start,
            row_count: v.row_count,
            min_event_time_ms: v.min_event_time_ms,
            max_event_time_ms: v.max_event_time_ms,
            source_type_ids: v.source_type_ids.clone(),
            data_offset: v.data_offset,
            data_len: v.data_len,
            compact_offset: v.compact_offset,
            compact_len: v.compact_len,
            zstd_dict_offset: v.zstd_dict_offset,
            zstd_dict_len: v.zstd_dict_len,
            zstd_dict_uncomp_len: v.zstd_dict_uncomp_len,
            mini_blocks: v.mini_blocks.clone(),
            super_blocks: v.super_blocks.clone(),
            id_ranges: v.id_ranges.clone(),
            id_filter_bytes: v.id_filter_bytes.clone(),
            columns: v.columns.iter().map(|(k, c)| (k.clone(), c.into())).collect(),
            arrays: v.arrays.iter().map(|(k, a)| (k.clone(), a.into())).collect(),
            filter_offset: v.filter_offset,
            filter_len: v.filter_len,
        }
    }
}

impl From<LegacySegmentFooterV1> for SegmentFooter {
    fn from(v: LegacySegmentFooterV1) -> Self {
        Self {
            format_version: v.format_version,
            meta: v.meta,
            ocsf_version: v.ocsf_version,
            class_uid: v.class_uid,
            source_type_ranges: v.source_type_ranges,
            stripes: v.stripes.into_iter().map(Into::into).collect(),
            all_scalar_columns: v.all_scalar_columns,
            all_array_paths: v.all_array_paths,
            shredded_unmapped_paths: v.shredded_unmapped_paths,
            raw_ocsf_chunks: v.raw_ocsf_chunks,
            id_filter_bytes: v.id_filter_bytes,
            seg_raw_filter_offset: v.seg_raw_filter_offset,
            seg_raw_filter_len: v.seg_raw_filter_len,
            seg_raw_filter_xxh3_64: None,
            trigram_index_version: 0,
            stripe_checksums_xxh3: Vec::new(),
            parser_revisions: BTreeMap::new(),
            writer_revision: 0,
            min_reader_revision: 0,
            footer_xxh3: None,
        }
    }
}

impl From<&SegmentFooter> for LegacySegmentFooterV1 {
    fn from(v: &SegmentFooter) -> Self {
        Self {
            format_version: v.format_version,
            meta: v.meta.clone(),
            ocsf_version: v.ocsf_version,
            class_uid: v.class_uid,
            source_type_ranges: v.source_type_ranges.clone(),
            stripes: v.stripes.iter().map(Into::into).collect(),
            all_scalar_columns: v.all_scalar_columns.clone(),
            all_array_paths: v.all_array_paths.clone(),
            shredded_unmapped_paths: v.shredded_unmapped_paths.clone(),
            raw_ocsf_chunks: v.raw_ocsf_chunks.clone(),
            id_filter_bytes: v.id_filter_bytes.clone(),
            seg_raw_filter_offset: v.seg_raw_filter_offset,
            seg_raw_filter_len: v.seg_raw_filter_len,
        }
    }
}

/// Environment variable selecting `.seg` writer format version (`"3"` [default, compact
/// zero-`unsafe` binary footer + out-of-line blob arena, readable by `v2.7.9+` with
/// `SEG3_MIN_READER_REVISION = 1`] or `"2"` [legacy Zstd JSON footer override for testing/rollback]).
pub const NANO_SEG_FORMAT_VERSION_ENV: &str = "NANO_SEG_FORMAT_VERSION";

/// Parse an optional `NANO_SEG_FORMAT_VERSION` value into a supported writer format version
/// (`3` default; `"2"` / `"v2"` selects legacy `.seg` v2 JSON footers).
pub(crate) fn parse_segment_format_version_env(raw: Option<&str>) -> u32 {
    match raw.map(str::trim) {
        Some("3" | "v3" | "V3") | None | Some("") => SEGMENT_FORMAT_VERSION_V3,
        Some("2" | "v2" | "V2") => SEGMENT_FORMAT_VERSION,
        Some(other) => {
            tracing::warn!(
                env = NANO_SEG_FORMAT_VERSION_ENV,
                value = other,
                default = SEGMENT_FORMAT_VERSION_V3,
                "ignoring unrecognized NANO_SEG_FORMAT_VERSION; falling back to v3"
            );
            SEGMENT_FORMAT_VERSION_V3
        }
    }
}

/// Resolve the active `.seg` writer format version from `NANO_SEG_FORMAT_VERSION`.
///
/// Defaults to `3` (`SEGMENT_FORMAT_VERSION_V3`, compact `SEG3` binary footer with
/// `SEG3_MIN_READER_REVISION = 1`, readable by `v2.7.9+`). Set `NANO_SEG_FORMAT_VERSION=2` to
/// emit legacy v2 Zstd-JSON footers for testing or rollback.
pub fn configured_segment_format_version() -> u32 {
    parse_segment_format_version_env(
        std::env::var(NANO_SEG_FORMAT_VERSION_ENV).ok().as_deref(),
    )
}

/// Rolling-upgrade compatibility switch (`NANO_SPOOL_LEGACY_V279_WRITER=1`):
/// when enabled during a rolling upgrade from `v2.7.9`, keeps `uid_eq_id` UUID tokens indexed in
/// `raw_token_filter`, keeps full-JSON `trigram_index_version = 2` on L2/cold segments, and
/// disables `has_time_eq_event_time` elision so every segment written by `v2.7.10` remains 100%
/// readable by `v2.7.9` readers with `min_reader_revision = 1` and 0 missed hits.
pub const NANO_SPOOL_LEGACY_V279_WRITER_ENV: &str = "NANO_SPOOL_LEGACY_V279_WRITER";

/// Environment override for the L2/cold compacted segment trigram index version
/// (`NANO_SPOOL_L2_TRIGRAM_VERSION=1|2`, default `1` = 19 `TRIGRAM_HUNT_PATHS`).
/// Forced to `2` whenever `NANO_SPOOL_LEGACY_V279_WRITER=1`.
pub const NANO_SPOOL_L2_TRIGRAM_VERSION_ENV: &str = "NANO_SPOOL_L2_TRIGRAM_VERSION";

/// Environment override controlling whether `uid_eq_id` UUID tokens are omitted from
/// `raw_token_filter` (`NANO_SPOOL_SKIP_UID_FILTER_TOKENS=0|1`, default `true` on L2/cold and
/// `false` on hot L0/L1). Forced to `false` whenever `NANO_SPOOL_LEGACY_V279_WRITER=1`.
pub const NANO_SPOOL_SKIP_UID_FILTER_TOKENS_ENV: &str = "NANO_SPOOL_SKIP_UID_FILTER_TOKENS";

pub(crate) fn parse_bool_env(raw: Option<&str>, default: bool) -> bool {
    match raw.map(str::trim) {
        Some(v) if v.eq_ignore_ascii_case("1")
            || v.eq_ignore_ascii_case("true")
            || v.eq_ignore_ascii_case("yes")
            || v.eq_ignore_ascii_case("on") =>
        {
            true
        }
        Some(v) if v.eq_ignore_ascii_case("0")
            || v.eq_ignore_ascii_case("false")
            || v.eq_ignore_ascii_case("no")
            || v.eq_ignore_ascii_case("off") =>
        {
            false
        }
        _ => default,
    }
}

/// Returns `true` when `NANO_SPOOL_LEGACY_V279_WRITER=1` is set for rolling upgrades from `v2.7.9`.
pub fn legacy_v279_writer_enabled() -> bool {
    parse_bool_env(
        std::env::var(NANO_SPOOL_LEGACY_V279_WRITER_ENV)
            .ok()
            .as_deref(),
        false,
    )
}

pub(crate) fn parse_l2_trigram_version_env(raw: Option<&str>, legacy_v279: bool) -> u8 {
    if legacy_v279 {
        return TRIGRAM_INDEX_VERSION_V2;
    }
    match raw.map(str::trim) {
        Some("1" | "v1" | "V1") | None | Some("") => TRIGRAM_INDEX_VERSION_V1,
        Some("2" | "v2" | "V2") => TRIGRAM_INDEX_VERSION_V2,
        Some(other) => {
            tracing::warn!(
                env = NANO_SPOOL_L2_TRIGRAM_VERSION_ENV,
                value = other,
                default = TRIGRAM_INDEX_VERSION_V1,
                "ignoring unrecognized NANO_SPOOL_L2_TRIGRAM_VERSION; falling back to v1 (19 hunt paths)"
            );
            TRIGRAM_INDEX_VERSION_V1
        }
    }
}

/// Resolve the active L2/cold `trigram_index_version` from `NANO_SPOOL_L2_TRIGRAM_VERSION`
/// (defaults to `1`, forced to `2` when `NANO_SPOOL_LEGACY_V279_WRITER=1`).
pub fn configured_l2_trigram_version() -> u8 {
    parse_l2_trigram_version_env(
        std::env::var(NANO_SPOOL_L2_TRIGRAM_VERSION_ENV)
            .ok()
            .as_deref(),
        legacy_v279_writer_enabled(),
    )
}

pub(crate) fn parse_skip_uid_filter_tokens_env(
    raw: Option<&str>,
    is_l2_or_cold: bool,
    legacy_v279: bool,
) -> bool {
    if legacy_v279 {
        return false;
    }
    match raw.map(str::trim) {
        None | Some("") => is_l2_or_cold,
        Some(val) => parse_bool_env(Some(val), is_l2_or_cold),
    }
}

/// Resolve whether `uid_eq_id` UUID tokens should be omitted from `raw_token_filter`
/// (`NANO_SPOOL_SKIP_UID_FILTER_TOKENS`, defaulting `true` on L2/cold and `false` on hot L0/L1;
/// forced `false` when `NANO_SPOOL_LEGACY_V279_WRITER=1`).
pub fn configured_skip_uid_filter_tokens(is_l2_or_cold: bool) -> bool {
    parse_skip_uid_filter_tokens_env(
        std::env::var(NANO_SPOOL_SKIP_UID_FILTER_TOKENS_ENV)
            .ok()
            .as_deref(),
        is_l2_or_cold,
        legacy_v279_writer_enabled(),
    )
}

/// Resolved per-stripe filter-diet & column-elision options derived from [`WriterConfig`] and
/// target on-disk `format_version` (NAN-6526 / NAN-6530).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StripeWriteOptions {
    /// Target `SegmentFooter::trigram_index_version` (`0` = 13 legacy paths; `1` = 19 extended
    /// `TRIGRAM_HUNT_PATHS` on L2/cold; `2` = full-JSON v2 on hot L0/L1).
    pub trigram_index_version: u8,
    /// When `true`, skip indexing `uid_eq_id` UUID tokens into `raw_token_filter`.
    pub skip_uid_filter_tokens: bool,
    /// When `true`, elide `"time"` rows equal to `_event_time_ms` via 1-bit `has_time_eq_event_time`.
    pub elide_time_eq_event_time: bool,
    /// When `true`, activate `v2.7.10` P1 codecs (`Fixed16DeltaZstd`, `SkeletonRefZstd`,
    /// `UuidZstd`, `CloneElision`, `FdElision`) on eligible non-polymorphic columns (disabled on
    /// `NANO_SPOOL_LEGACY_V279_WRITER=1` and `v1` format).
    pub enable_v2710_codecs: bool,
    /// Cold-archive-only domain-sort indicator (NEVER set on hot/warm L0/L1/L2!).
    pub cold_domain_sort: bool,
}

#[inline]
fn validate_writer_trigram_version(version: u8) -> Result<u8> {
    if version > TRIGRAM_INDEX_VERSION_V2 {
        return Err(StorageError::Corrupt {
            kind: "WriterConfig",
            detail: format!(
                "invalid trigram_index_version {version}: must be <= {TRIGRAM_INDEX_VERSION_V2} (N-1 v2.7.9 readers treat >= 2 as full-JSON v2)"
            ),
        });
    }
    Ok(version)
}

#[inline]
fn validate_writer_format_version(version: u32) -> Result<u32> {
    match version {
        SEGMENT_FORMAT_VERSION | SEGMENT_FORMAT_VERSION_V3 => Ok(version),
        other => Err(StorageError::UnsupportedVersion(other)),
    }
}

/// Configuration for writing an immutable `OCSF-Seg` segment (`v3` default; `v2` override via
/// `NANO_SEG_FORMAT_VERSION=2` or `with_format_version(2)`).
#[derive(Debug, Clone)]
pub struct WriterConfig {
    pub segment_id: String,
    pub tenant_id: String,
    pub stripe_rows: usize,
    /// Maximum cumulative uncompressed wire bytes per stripe before splitting dynamically
    /// (default `32 MiB`; `0` disables the byte cap). Guaranteed `>= 1` row per stripe even if a
    /// single event exceeds this cap.
    pub max_stripe_uncompressed_bytes: usize,
    /// Hard estimated-byte cap per single record before graceful field truncation prevents an
    /// unreadable `> 64 MiB` (`MAX_DECOMPRESSED_CHUNK_BYTES`) column chunk (default `32 MiB`,
    /// always clamped `<= 32 MiB`).
    pub max_single_row_bytes: usize,
    pub mini_block_rows: usize,
    pub zstd_level: i32,
    /// Ephemeral Multi-VM L1 fast-flush mode (default `false`): honors `zstd_level` directly on
    /// bulk/string columns instead of forcing Zstd-9, skips FSST symbol training and 2-pass CLP /
    /// unmapped-tail Zstd codec races, and skips entropy trial probes. Produces 100% N-1
    /// wire-compatible `.seg` segments with full BinaryFuse8/16 filters and IPv4/Dict codecs while
    /// slashing ingest CPU ~3-5× (L2 compaction & Cold `.seg` keep `fast_l1 = false` for full
    /// Zstd-9 + CLP + FSST compression).
    pub fast_l1: bool,
    pub raw_ocsf_chunk_bytes: usize,
    pub train_raw_ocsf_dict: bool,
    /// On-disk `.seg` format version (`3` = compact zero-`unsafe` binary footer + out-of-line
    /// binary blob arena [default]; `2` = self-describing Zstd JSON footer override). Defaults to
    /// `configured_segment_format_version()` (`NANO_SEG_FORMAT_VERSION`).
    pub format_version: u32,
    /// Optional override for `SegmentMeta.path` when writing to an in-memory buffer.
    pub logical_path: Option<String>,
    /// Segment-level enrichment provenance (`ipinfo_lite`, `threatfox`, `tor_exit_nodes`, ...)
    /// persisted ONCE in `SegmentMeta` inside `SegmentFooter` (~0.001 B/ev, zero per-row SHA bloat!).
    pub enrichment_provenance: Vec<EnrichmentProvenanceEntry>,
    /// Optional per-segment parser revision stamps (`source_type_id -> "v<rev>:<sha8>"` or
    /// `"builtin:<sha8>"`) recorded ONCE in `SegmentFooter` (`0` bytes/row overhead). Only
    /// entries whose `source_type_id` actually appears in the segment are persisted.
    pub parser_revisions: BTreeMap<u16, String>,
    /// Target per-stripe `SegmentFooter::trigram_index_version`:
    /// - `2` (default on hot L0/L1 segments): full-JSON v2 trigrams for fast live bare-substring hunts.
    /// - `1` (default on L2/cold via [`Self::with_l2_cold_filter_diet`]): 19 extended
    ///   `TRIGRAM_HUNT_PATHS`, safe N-1 on `v2.7.9` readers (`1 < 2`).
    /// - `0`: 13 legacy paths only.
    pub trigram_index_version: u8,
    /// Skip indexing `uid_eq_id` UUID tokens into `raw_token_filter` (`false` by default on hot
    /// L0/L1; `true` by default on L2/cold via [`Self::with_l2_cold_filter_diet`]; forced `false`
    /// when `NANO_SPOOL_LEGACY_V279_WRITER=1`). Non-equal vendor `metadata.uid` values are ALWAYS
    /// still indexed.
    pub skip_uid_filter_tokens: bool,
    /// Elide `"time"` (`Int64`) rows equal to `_event_time_ms` via 1-bit `has_time_eq_event_time`
    /// (`_event_time_ms` is NEVER elided). Enabled by default unless `NANO_SPOOL_LEGACY_V279_WRITER=1`.
    pub elide_time_eq_event_time: bool,
    /// Enable `v2.7.10` P1 compression codecs (`Fixed16DeltaZstd`, `SkeletonRefZstd`, `UuidZstd`,
    /// `CloneElision`, `FdElision`). Default `false` on hot L0/L1 writers (keeping hot ingest CPU
    /// & `segment_bytes_pin` bit-identical); enabled on L2/cold via [`Self::with_l2_cold_filter_diet`]
    /// unless `NANO_SPOOL_LEGACY_V279_WRITER=1`.
    pub enable_v2710_codecs: bool,
    /// Strictly cold-archive-only domain-sort flag (set ONLY by `cold_pack.rs` and cold GDPR
    /// rewrites; NEVER enabled on hot/warm L0/L1/L2!). Preserves caller's cold domain-sorted
    /// order (while still enforcing contiguous `source_type_id` runs) and builds per-stripe &
    /// per-mini-block ID filters when multi-stripe/multi-mini-block.
    pub cold_domain_sort: bool,
}

impl WriterConfig {
    /// Builder helper selecting the `.seg` on-disk format version (`2` or `3`).
    pub fn with_format_version(mut self, format_version: u32) -> Self {
        self.format_version = format_version;
        self
    }

    /// Builder helper enabling or disabling fast ephemeral L1 flush mode.
    pub fn with_fast_l1(mut self, fast_l1: bool) -> Self {
        self.fast_l1 = fast_l1;
        if fast_l1 {
            self.train_raw_ocsf_dict = false;
        }
        self
    }

    /// Builder helper selecting `SegmentFooter::trigram_index_version` (`0`, `1`, or `2`).
    pub fn with_trigram_index_version(mut self, trigram_index_version: u8) -> Self {
        self.trigram_index_version = trigram_index_version;
        self
    }

    /// Builder helper enabling or disabling `uid_eq_id` token omission from `raw_token_filter`.
    pub fn with_skip_uid_filter_tokens(mut self, skip: bool) -> Self {
        self.skip_uid_filter_tokens = skip;
        self
    }

    /// Builder helper enabling or disabling `has_time_eq_event_time` elision on `"time"`.
    pub fn with_elide_time_eq_event_time(mut self, elide: bool) -> Self {
        self.elide_time_eq_event_time = elide;
        self
    }

    /// Builder helper enabling or disabling `v2.7.10` P1 codecs (`Fixed16DeltaZstd`,
    /// `SkeletonRefZstd`, `UuidZstd`, `CloneElision`, `FdElision`).
    pub fn with_v2710_codecs(mut self, enable: bool) -> Self {
        self.enable_v2710_codecs = enable && !legacy_v279_writer_enabled();
        self
    }

    /// Crate-internal builder helper for cold-archive-only domain-sorted segments.
    /// NEVER call on hot/warm L0/L1/L2!
    pub(crate) fn with_cold_domain_sort(mut self, enabled: bool) -> Self {
        self.cold_domain_sort = enabled;
        self
    }

    /// Apply the NAN-6526 + NAN-6530 safe N-1 L2/cold filter-diet & P1 codec profile:
    /// - `trigram_index_version = configured_l2_trigram_version()` (default `1` = 19 hunt paths;
    ///   `NANO_SPOOL_L2_TRIGRAM_VERSION=1|2`; forced `2` if `NANO_SPOOL_LEGACY_V279_WRITER=1`).
    /// - `skip_uid_filter_tokens = configured_skip_uid_filter_tokens(true)` (default `true`;
    ///   `NANO_SPOOL_SKIP_UID_FILTER_TOKENS=0|1`; forced `false` if `NANO_SPOOL_LEGACY_V279_WRITER=1`).
    /// - `elide_time_eq_event_time = !legacy_v279_writer_enabled()`.
    /// - `enable_v2710_codecs = !legacy_v279_writer_enabled()`.
    pub fn with_l2_cold_filter_diet(mut self) -> Self {
        let legacy_v279 = legacy_v279_writer_enabled();
        self.trigram_index_version = configured_l2_trigram_version();
        self.skip_uid_filter_tokens = configured_skip_uid_filter_tokens(true);
        self.elide_time_eq_event_time = !legacy_v279;
        self.enable_v2710_codecs = !legacy_v279;
        self
    }

    /// Resolve and validate [`StripeWriteOptions`] for `format_version`.
    pub fn stripe_write_options(&self, format_version: u32) -> Result<StripeWriteOptions> {
        let trigram_ver = validate_writer_trigram_version(self.trigram_index_version)?;
        if format_version == SEGMENT_FORMAT_VERSION_V1 {
            return Ok(StripeWriteOptions {
                trigram_index_version: 0,
                skip_uid_filter_tokens: false,
                elide_time_eq_event_time: false,
                enable_v2710_codecs: false,
                cold_domain_sort: self.cold_domain_sort,
            });
        }
        let legacy_v279 = legacy_v279_writer_enabled();
        Ok(StripeWriteOptions {
            trigram_index_version: trigram_ver,
            skip_uid_filter_tokens: self.skip_uid_filter_tokens && !legacy_v279,
            elide_time_eq_event_time: self.elide_time_eq_event_time && !legacy_v279,
            enable_v2710_codecs: self.enable_v2710_codecs && !legacy_v279,
            cold_domain_sort: self.cold_domain_sort,
        })
    }
}

impl Default for WriterConfig {
    fn default() -> Self {
        let legacy_v279 = legacy_v279_writer_enabled();
        Self {
            segment_id: "seg-0".to_string(),
            tenant_id: "default".to_string(),
            stripe_rows: DEFAULT_STRIPE_ROWS,
            max_stripe_uncompressed_bytes: configured_max_stripe_uncompressed_bytes(),
            max_single_row_bytes: MAX_SINGLE_ROW_ESTIMATED_BYTES,
            mini_block_rows: DEFAULT_MINI_BLOCK_ROWS,
            zstd_level: DEFAULT_ZSTD_LEVEL,
            fast_l1: false,
            raw_ocsf_chunk_bytes: RAW_OCSF_CHUNK_TARGET_BYTES,
            train_raw_ocsf_dict: true,
            format_version: configured_segment_format_version(),
            logical_path: None,
            enrichment_provenance: Vec::new(),
            parser_revisions: BTreeMap::new(),
            trigram_index_version: TRIGRAM_INDEX_VERSION_V2,
            skip_uid_filter_tokens: configured_skip_uid_filter_tokens(false),
            elide_time_eq_event_time: !legacy_v279,
            enable_v2710_codecs: false,
            cold_domain_sort: false,
        }
    }
}

/// Sequential streaming segment sink (`FP-1`): tracks exact byte offset, computes the streaming
/// FIPS 180-4 SHA-256 digest (for BOTH the trailer pre-image and full-file integrity hash), and
/// maintains a per-stripe streaming `Xxh3` hasher so `SegmentWriter` can stream directly into a
/// `BufWriter<File>` with zero monolithic `out: Vec<u8>` buffer in RAM!
struct SegmentWriteSink<W: Write> {
    inner: W,
    bytes_written: u64,
    sha256: Sha256Hasher,
    stripe_xxh3: Option<Xxh3>,
}

impl<W: Write> SegmentWriteSink<W> {
    #[inline]
    fn new(inner: W) -> Self {
        Self {
            inner,
            bytes_written: 0,
            sha256: Sha256Hasher::new(),
            stripe_xxh3: None,
        }
    }

    #[inline]
    fn pos(&self) -> u64 {
        self.bytes_written
    }

    #[inline]
    fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        if !data.is_empty() {
            self.inner.write_all(data)?;
            self.sha256.update(data);
            if let Some(ref mut hasher) = self.stripe_xxh3 {
                hasher.update(data);
            }
            self.bytes_written += data.len() as u64;
        }
        Ok(())
    }

    #[inline]
    fn begin_stripe(&mut self) {
        self.stripe_xxh3 = Some(Xxh3::new());
    }

    #[inline]
    fn finish_stripe_xxh3(&mut self) -> u64 {
        self.stripe_xxh3
            .take()
            .map(|h| h.digest())
            .unwrap_or_else(|| xxh3_64(&[]))
    }

    #[inline]
    fn current_sha256(&self) -> [u8; 32] {
        self.sha256.clone().finalize()
    }

    fn finish(mut self) -> Result<(W, [u8; 32])> {
        self.inner.flush()?;
        let full_sha = self.sha256.finalize();
        Ok((self.inner, full_sha))
    }
}

/// Immutable `OCSF-Seg v1` segment writer.
pub struct SegmentWriter;

impl SegmentWriter {
    /// Stream records directly to an `OCSF-Seg v2` file on disk (`BufWriter<File>`, zero monolithic
    /// `Vec<u8>` output buffer in RAM, draining `OcsfRecord` ASTs stripe-by-stripe!) and return its
    /// exact `SegmentMeta`.
    pub fn write_to_file(
        path: impl AsRef<Path>,
        records: Vec<OcsfRecord>,
        mut cfg: WriterConfig,
    ) -> Result<SegmentMeta> {
        if records.is_empty() {
            return Err(StorageError::EmptySegment);
        }
        let path_ref = path.as_ref();
        if cfg.logical_path.is_none() {
            cfg.logical_path = Some(path_ref.to_string_lossy().to_string());
        }
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let format_version = validate_writer_format_version(cfg.format_version)?;
        let file = File::create(path_ref)?;
        let writer = BufWriter::with_capacity(256 * 1024, file);
        match Self::write_to_sink_with_version(
            writer,
            records,
            cfg,
            false,
            format_version,
        ) {
            Ok((_writer, meta, _, _sha)) => Ok(meta),
            Err(err) => {
                let _ = std::fs::remove_file(path_ref);
                Err(err)
            }
        }
    }

    /// Encode records into an immutable `OCSF-Seg` byte buffer (`v2` default, `v3` when
    /// `cfg.format_version == 3`) and return `(bytes, SegmentMeta)`.
    pub fn write_to_vec(
        records: Vec<OcsfRecord>,
        cfg: WriterConfig,
    ) -> Result<(Vec<u8>, SegmentMeta)> {
        let format_version = validate_writer_format_version(cfg.format_version)?;
        let (bytes, meta, _) =
            Self::write_to_vec_inner_with_version(records, cfg, false, format_version)?;
        Ok((bytes, meta))
    }

    /// Encode records into an immutable `OCSF-Seg` byte buffer with explicit per-segment
    /// `parser_revisions` stamped ONCE in `SegmentFooter` (`0` bytes/row overhead).
    pub fn write_records_with_revisions(
        records: Vec<OcsfRecord>,
        mut cfg: WriterConfig,
        parser_revisions: BTreeMap<u16, String>,
    ) -> Result<(Vec<u8>, SegmentMeta)> {
        cfg.parser_revisions = parser_revisions;
        Self::write_to_vec(records, cfg)
    }

    /// Encode records into a legacy `OCSF-Seg v1` (`bincode` footer) byte buffer for N-1
    /// backward-compatibility testing.
    #[cfg(test)]
    pub(crate) fn write_to_vec_v1(
        records: Vec<OcsfRecord>,
        cfg: WriterConfig,
    ) -> Result<(Vec<u8>, SegmentMeta)> {
        let (bytes, meta, _) =
            Self::write_to_vec_inner_with_version(records, cfg, false, SEGMENT_FORMAT_VERSION_V1)?;
        Ok((bytes, meta))
    }

    /// Encode records into an immutable `OCSF-Seg` byte buffer while capturing BOTH a
    /// `SegmentPrevalenceSidecar` AND a compact `SegmentBehaviorDelta` (`OCSFBHD1`) in ONE SINGLE
    /// PASS over each record's JSON map (zero second JSON tree walk!).
    pub fn write_to_vec_with_sidecars(
        records: Vec<OcsfRecord>,
        cfg: WriterConfig,
        behavior_budget: nano_budget::BehaviorLedgerBudget,
        erasure_generation: u64,
    ) -> Result<(
        Vec<u8>,
        SegmentMeta,
        SegmentPrevalenceSidecar,
        crate::storage::behavior_ledger::SegmentBehaviorDelta,
    )> {
        Self::write_to_vec_with_sidecars_and_defs(
            records,
            cfg,
            behavior_budget,
            erasure_generation,
            None,
        )
    }

    /// Encode records into an immutable `OCSF-Seg` byte buffer while capturing BOTH a
    /// `SegmentPrevalenceSidecar` AND a compact `SegmentBehaviorDelta` (`OCSFBHD1` + `BHD1EXT1`)
    /// honoring compiled dynamic baseline definitions & built-in relation toggles in ONE SINGLE PASS.
    pub fn write_to_vec_with_sidecars_and_defs(
        records: Vec<OcsfRecord>,
        cfg: WriterConfig,
        behavior_budget: nano_budget::BehaviorLedgerBudget,
        erasure_generation: u64,
        baseline_defs: Option<std::sync::Arc<crate::storage::behavior_definitions::CompiledBaselineDefinitions>>,
    ) -> Result<(
        Vec<u8>,
        SegmentMeta,
        SegmentPrevalenceSidecar,
        crate::storage::behavior_ledger::SegmentBehaviorDelta,
    )> {
        if records.is_empty() {
            return Err(StorageError::EmptySegment);
        }
        let format_version = validate_writer_format_version(cfg.format_version)?;
        let out = Vec::with_capacity(estimated_segment_bytes(&records));
        let seg_id = cfg.segment_id.clone();
        let tenant_id = cfg.tenant_id.clone();
        let (bytes, meta, sidecar, behavior_delta, _full_sha) =
            Self::write_to_sink_with_version_and_behavior(
                out,
                records,
                cfg,
                true,
                Some((behavior_budget, erasure_generation, baseline_defs)),
                format_version,
            )?;
        let delta = behavior_delta.unwrap_or_else(|| {
            crate::storage::behavior_ledger::BehaviorDeltaAccumulator::new(
                tenant_id,
                behavior_budget,
                erasure_generation,
            )
            .finish(seg_id)
        });
        Ok((bytes, meta, sidecar.unwrap_or_default(), delta))
    }

    /// Encode records into an immutable `OCSF-Seg` byte buffer while capturing a deduplicated
    /// `SegmentPrevalenceSidecar` (`(kind, normalized_lowercase_value, xxh3_64(device.hostname))`)
    /// for free during segment write (zero ingest hot-path blocking!).
    pub fn write_to_vec_with_prevalence_sidecar(
        records: Vec<OcsfRecord>,
        cfg: WriterConfig,
    ) -> Result<(Vec<u8>, SegmentMeta, SegmentPrevalenceSidecar)> {
        let format_version = validate_writer_format_version(cfg.format_version)?;
        let (bytes, meta, sidecar) =
            Self::write_to_vec_inner_with_version(records, cfg, true, format_version)?;
        Ok((bytes, meta, sidecar.unwrap_or_default()))
    }

    /// Stream an `OCSF-Seg` file directly to disk while capturing its `SegmentPrevalenceSidecar`
    /// and freeing each 8,192-row stripe's `OcsfRecord` ASTs as soon as it is compressed (`FP-1`).
    pub fn write_to_file_with_prevalence_sidecar(
        path: impl AsRef<Path>,
        records: Vec<OcsfRecord>,
        cfg: WriterConfig,
    ) -> Result<(SegmentMeta, SegmentPrevalenceSidecar)> {
        let (meta, sidecar, _full_sha) =
            Self::write_to_file_with_prevalence_and_sha256(path, records, cfg)?;
        Ok((meta, sidecar))
    }

    /// Stream an `OCSF-Seg` file directly to disk (`BufWriter<File>`), returning
    /// `(SegmentMeta, SegmentPrevalenceSidecar, full_file_sha256)` with zero monolithic output
    /// buffer in RAM (`FP-1`).
    pub fn write_to_file_with_prevalence_and_sha256(
        path: impl AsRef<Path>,
        records: Vec<OcsfRecord>,
        mut cfg: WriterConfig,
    ) -> Result<(SegmentMeta, SegmentPrevalenceSidecar, [u8; 32])> {
        if records.is_empty() {
            return Err(StorageError::EmptySegment);
        }
        let format_version = validate_writer_format_version(cfg.format_version)?;
        let path_ref = path.as_ref();
        if cfg.logical_path.is_none() {
            cfg.logical_path = Some(path_ref.to_string_lossy().to_string());
        }
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = File::create(path_ref)?;
        let writer = BufWriter::with_capacity(256 * 1024, file);
        match Self::write_to_sink_with_version(
            writer,
            records,
            cfg,
            true,
            format_version,
        ) {
            Ok((_writer, meta, sidecar, full_sha)) => {
                Ok((meta, sidecar.unwrap_or_default(), full_sha))
            }
            Err(err) => {
                let _ = std::fs::remove_file(path_ref);
                Err(err)
            }
        }
    }

    fn write_to_vec_inner_with_version(
        records: Vec<OcsfRecord>,
        cfg: WriterConfig,
        collect_sidecar: bool,
        format_version: u32,
    ) -> Result<(Vec<u8>, SegmentMeta, Option<SegmentPrevalenceSidecar>)> {
        if records.is_empty() {
            return Err(StorageError::EmptySegment);
        }
        let out = Vec::with_capacity(estimated_segment_bytes(&records));
        let (bytes, meta, sidecar, _full_sha) = Self::write_to_sink_with_version(
            out,
            records,
            cfg,
            collect_sidecar,
            format_version,
        )?;
        Ok((bytes, meta, sidecar))
    }

    fn write_to_sink_with_version<W: Write>(
        writer: W,
        records: Vec<OcsfRecord>,
        cfg: WriterConfig,
        collect_sidecar: bool,
        format_version: u32,
    ) -> Result<(W, SegmentMeta, Option<SegmentPrevalenceSidecar>, [u8; 32])> {
        let (w, meta, sidecar, _beh, sha) = Self::write_to_sink_with_version_and_behavior(
            writer,
            records,
            cfg,
            collect_sidecar,
            None,
            format_version,
        )?;
        Ok((w, meta, sidecar, sha))
    }

    fn write_to_sink_with_version_and_behavior<W: Write>(
        writer: W,
        mut records: Vec<OcsfRecord>,
        cfg: WriterConfig,
        collect_sidecar: bool,
        collect_behavior: Option<BehaviorCollection>,
        format_version: u32,
    ) -> Result<(
        W,
        SegmentMeta,
        Option<SegmentPrevalenceSidecar>,
        Option<crate::storage::behavior_ledger::SegmentBehaviorDelta>,
        [u8; 32],
    )> {
        if records.is_empty() {
            return Err(StorageError::EmptySegment);
        }

        // 0. Guard any single oversized record before stripe planning so a huge row NEVER
        //    produces an unreadable `> 64 MiB` (`MAX_DECOMPRESSED_CHUNK_BYTES`) chunk.
        let single_row_cap = segment_single_row_cap(&cfg);
        for rec in &mut records {
            rec.strip_internal_tenant_id();
            let _ = sanitize_oversize_record(rec, single_row_cap);
        }

        // 1. Sort records by canonical `(source_type_id, event_time_ms, id)` on ALL hot/warm
        //    segments for contiguous RBAC range skips, tight delta timestamps, and sorted `id`
        //    runs inside every stripe. Cold-archive domain-sorted segments (`cold_domain_sort`)
        //    preserve caller's `(class_uid, source_type_id, primary_domain_key, event_time_ms, id)`
        //    order while validating non-decreasing `source_type_id` runs.
        if !cfg.cold_domain_sort {
            records.sort_unstable_by(segment_record_order);
        } else {
            for win in records.windows(2) {
                if win[1].source_type_id < win[0].source_type_id {
                    return Err(StorageError::Corrupt {
                        kind: "SegmentWriter",
                        detail: format!(
                            "cold_domain_sort records out of source_type_id order: {} after {}",
                            win[1].source_type_id, win[0].source_type_id
                        ),
                    });
                }
            }
        }

        let stripe_opts = cfg.stripe_write_options(format_version)?;
        let plan = BatchPlan::new(
            &records.iter().collect::<Vec<_>>(),
            &cfg,
            collect_sidecar,
            collect_behavior,
        )?;
        let mut st = StripeWriteState::begin(writer, format_version, stripe_opts)?;

        // Convert `records` to a `VecDeque` (`O(1)` zero-copy move) so each 8,192-row stripe is
        // drained and its `OcsfRecord` ASTs are freed immediately after compressing to `sink` (`FP-1`).
        let mut records_queue: VecDeque<OcsfRecord> = VecDeque::from(records);
        for (s_idx, &(start, end)) in plan.stripe_ranges.iter().enumerate() {
            let stripe_records: Vec<OcsfRecord> = records_queue.drain(..(end - start)).collect();
            plan.write_stripe(&mut st, &cfg, s_idx, &stripe_records.iter().collect::<Vec<_>>())?;
        }
        plan.finish(st, &cfg, format_version)
    }

    /// Encode records the caller keeps, so a failed or panicking encode loses nothing and the
    /// caller needs no copy of its own (NAN-6178). Returns the segment, its metadata, and the
    /// behavior delta when `collect_behavior` is given.
    ///
    /// The bytes match [`SegmentWriter::write_to_vec_with_sidecars_and_defs`] for the same rows in
    /// the same input order. Only a row that must be changed first (an oversized one, or one still
    /// carrying the internal tenant key) is copied, so the shared rows are never modified. Rows
    /// with equal `(source_type_id, event_time_ms, id)` keep their input order here, while the
    /// owning writer leaves their order unspecified.
    pub fn write_shared_to_vec(
        records: &[OcsfRecord],
        cfg: WriterConfig,
        collect_behavior: Option<BehaviorCollection>,
    ) -> Result<(
        Vec<u8>,
        SegmentMeta,
        Option<crate::storage::behavior_ledger::SegmentBehaviorDelta>,
    )> {
        if records.is_empty() {
            return Err(StorageError::EmptySegment);
        }
        let format_version = validate_writer_format_version(cfg.format_version)?;
        let stripe_opts = cfg.stripe_write_options(format_version)?;
        let single_row_cap = segment_single_row_cap(&cfg);
        let changed: Vec<(usize, OcsfRecord)> = records
            .iter()
            .enumerate()
            .filter(|(_, rec)| {
                rec.has_internal_tenant_id() || estimate_json_bytes(&rec.payload) > single_row_cap
            })
            .map(|(i, rec)| {
                let mut rec = rec.clone();
                rec.strip_internal_tenant_id();
                let _ = sanitize_oversize_record(&mut rec, single_row_cap);
                (i, rec)
            })
            .collect();
        let mut rows: Vec<&OcsfRecord> = records.iter().collect();
        for (i, rec) in &changed {
            rows[*i] = rec;
        }
        if !cfg.cold_domain_sort {
            rows.sort_by(|a, b| segment_record_order(a, b));
        } else {
            for w in rows.windows(2) {
                if w[0].source_type_id > w[1].source_type_id {
                    return Err(StorageError::Corrupt {
                        kind: "ColdDomainSortOrder",
                        detail: format!(
                            "cold_domain_sort records out of source_type_id order: {} after {}",
                            w[1].source_type_id, w[0].source_type_id
                        ),
                    });
                }
            }
        }

        let plan = BatchPlan::new(&rows, &cfg, false, collect_behavior)?;
        let out = Vec::with_capacity(estimated_segment_bytes(records));
        let mut st = StripeWriteState::begin(out, format_version, stripe_opts)?;
        for (s_idx, &(start, end)) in plan.stripe_ranges.iter().enumerate() {
            plan.write_stripe(&mut st, &cfg, s_idx, &rows[start..end])?;
        }
        let (bytes, meta, _sidecar, behavior_delta, _full_sha) =
            plan.finish(st, &cfg, format_version)?;
        Ok((bytes, meta, behavior_delta))
    }
}

/// Behavior ledger budget, erasure generation, and compiled baseline definitions for one segment.
pub type BehaviorCollection = (
    nano_budget::BehaviorLedgerBudget,
    u64,
    Option<std::sync::Arc<crate::storage::behavior_definitions::CompiledBaselineDefinitions>>,
);

/// Starting capacity for an in-memory segment: about a tenth of the wire bytes.
fn estimated_segment_bytes(records: &[OcsfRecord]) -> usize {
    records.iter().map(|r| r.wire_bytes).sum::<usize>().saturating_div(10).max(65_536)
}

/// Everything the batch writer decides from ALL rows before encoding the first stripe. Shared by
/// the owning and the borrowing entry points so both write the same bytes.
struct BatchPlan {
    acc: SegmentAccum,
    class_uid: u32,
    ocsf_version: OcsfVersion,
    shredded_unmapped_set: HashSet<String>,
    promoted_non_unmapped_set: Option<HashSet<String>>,
    stripe_ranges: Vec<(usize, usize)>,
    need_per_stripe_id_filter: bool,
}

impl BatchPlan {
    /// `records` must be non-empty, already sanitized, and in [`segment_record_order`].
    fn new(
        records: &[&OcsfRecord],
        cfg: &WriterConfig,
        collect_sidecar: bool,
        collect_behavior: Option<BehaviorCollection>,
    ) -> Result<Self> {
        let row_count = records.len();
        let class_uid = records[0].class_uid;
        let ocsf_version = records[0].ocsf_version;
        for rec in &records[1..] {
            if rec.class_uid != class_uid || rec.ocsf_version != ocsf_version {
                return Err(StorageError::Corrupt {
                    kind: "SegmentWriter",
                    detail: format!(
                        "mixed segment class/version: expected ({class_uid}, {ocsf_version:?}), got ({}, {:?})",
                        rec.class_uid, rec.ocsf_version
                    ),
                });
            }
        }

        let mut acc = SegmentAccum::new_with_behavior(
            collect_sidecar,
            row_count,
            collect_behavior.map(|(budget, gen, defs)| {
                let b = crate::storage::behavior_ledger::BehaviorDeltaAccumulator::new(
                    cfg.tenant_id.clone(),
                    budget,
                    gen,
                );
                if let Some(d) = defs {
                    b.with_baseline_definitions(d)
                } else {
                    b
                }
            }),
        );
        let mut row_wire_bytes: Vec<usize> = Vec::with_capacity(row_count);
        for rec in records {
            row_wire_bytes.push(acc.observe(rec));
        }

        // 2. Segment-wide thresholded `unmapped` shredding (`>= 1%` or `>= 64` rows) AND
        //    non-`unmapped` promoted column cap (`MAX_PROMOTED_NON_UNMAPPED_COLS = 512`).
        let shredded_unmapped_set = compute_shredded_unmapped_paths(records);
        let promoted_non_unmapped_set = compute_promoted_non_unmapped_paths(records);

        let stripe_size = cfg.stripe_rows.max(1);
        let max_stripe_bytes = segment_max_stripe_bytes(&cfg);

        // Plan dynamic variable-length stripes: split whenever EITHER `stripe_rows` OR cumulative
        // `wire_bytes` reaches `max_stripe_uncompressed_bytes` (guaranteed >= 1 row per stripe even
        // when a single huge event exceeds the byte cap).
        let mut stripe_ranges: Vec<(usize, usize)> =
            Vec::with_capacity(row_count.div_ceil(stripe_size));
        let mut cur_start = 0usize;
        let mut cur_bytes = 0usize;
        for (idx, &wb) in row_wire_bytes.iter().enumerate() {
            let cur_rows = idx - cur_start;
            if stripe_boundary_before(cur_rows, cur_bytes, wb, stripe_size, max_stripe_bytes) {
                stripe_ranges.push((cur_start, idx));
                cur_start = idx;
                cur_bytes = wb;
            } else {
                cur_bytes = cur_bytes.saturating_add(wb);
            }
        }
        if cur_start < row_count {
            stripe_ranges.push((cur_start, row_count));
        }

        let stripe_count = stripe_ranges.len();
        let need_per_stripe_id_filter =
            stripe_count > 1 && (acc.source_type_ranges.len() > 1 || cfg.cold_domain_sort);

        Ok(Self {
            acc,
            class_uid,
            ocsf_version,
            shredded_unmapped_set,
            promoted_non_unmapped_set,
            stripe_ranges,
            need_per_stripe_id_filter,
        })
    }

    /// Encode and compress stripe `s_idx`, whose rows are `stripe_ranges[s_idx]`.
    fn write_stripe<W: Write>(
        &self,
        st: &mut StripeWriteState<W>,
        cfg: &WriterConfig,
        s_idx: usize,
        stripe_records: &[&OcsfRecord],
    ) -> Result<()> {
        let (start, end) = self.stripe_ranges[s_idx];
        let promoted = match self.promoted_non_unmapped_set.as_ref() {
            Some(set) => PromotedNonUnmapped::Subset(set),
            None => PromotedNonUnmapped::All,
        };
        write_one_stripe(
            st,
            cfg,
            s_idx,
            start,
            stripe_records,
            &self.acc.all_id_hashes[start..end],
            self.need_per_stripe_id_filter,
            &self.shredded_unmapped_set,
            promoted,
        )
    }

    #[allow(clippy::type_complexity)]
    fn finish<W: Write>(
        self,
        st: StripeWriteState<W>,
        cfg: &WriterConfig,
        format_version: u32,
    ) -> Result<(
        W,
        SegmentMeta,
        Option<SegmentPrevalenceSidecar>,
        Option<crate::storage::behavior_ledger::SegmentBehaviorDelta>,
        [u8; 32],
    )> {
        finish_segment(
            st,
            self.acc,
            cfg,
            format_version,
            self.class_uid,
            self.ocsf_version,
            &self.shredded_unmapped_set,
            self.need_per_stripe_id_filter,
        )
    }
}

/// `BufWriter` capacity of one [`StreamingSegmentWriter`] (`64 KiB`): compaction may hold several
/// day writers open at once, so each stays small.
pub const STREAMING_WRITER_BUF_BYTES: usize = 64 * 1024;

/// Streaming `OCSF-Seg v2` writer (1B): accepts records one at a time in canonical
/// [`segment_record_order`], encodes and writes each stripe to a `BufWriter<File>` the moment it
/// fills (by `stripe_rows` OR `max_stripe_uncompressed_bytes`), and frees that stripe's
/// `OcsfRecord` ASTs immediately. Only lightweight footer metadata is retained until
/// [`StreamingSegmentWriter::finish`]: `Vec<StripeDirectory>`, `SourceTypeRange`s, and the `8 B/row`
/// `UUIDv8` id hashes (segment-level `BinaryFuse` / per-stripe `BinaryFuse16` point lookup).
///
/// Output is the standard format readable by every existing `SegmentReader` (same stripe
/// encoder, footer, and trailer as [`SegmentWriter`]). Differences from the batch writer are
/// layout-only: the `unmapped.*` shredding set and (optionally, see
/// [`StreamingSegmentWriter::with_promoted_non_unmapped`]) the 512-column non-`unmapped` promotion
/// set are supplied up front from the input footers instead of scanning every row first.
///
/// Dropping an unfinished writer removes its partial file.
enum OwnedPromotedNonUnmapped {
    Compute,
    All,
    Subset(HashSet<String>),
}

impl OwnedPromotedNonUnmapped {
    fn as_borrowed(&self) -> PromotedNonUnmapped<'_> {
        match self {
            Self::Compute => PromotedNonUnmapped::Compute,
            Self::All => PromotedNonUnmapped::All,
            Self::Subset(set) => PromotedNonUnmapped::Subset(set),
        }
    }
}

pub struct StreamingSegmentWriter {
    path: std::path::PathBuf,
    cfg: WriterConfig,
    state: Option<StripeWriteState<BufWriter<File>>>,
    acc: Option<SegmentAccum>,
    shredded_unmapped_set: HashSet<String>,
    /// Segment-wide non-`unmapped` promotion policy (`Compute` by default; `Subset` via
    /// [`Self::with_promoted_non_unmapped`] or `All` via [`Self::with_promoted_non_unmapped_all`]).
    promoted_non_unmapped: OwnedPromotedNonUnmapped,
    pending: Vec<OcsfRecord>,
    pending_bytes: usize,
    pending_start: usize,
    stripe_size: usize,
    max_stripe_bytes: usize,
    single_row_cap: usize,
    class_uid: Option<u32>,
    ocsf_version: Option<OcsfVersion>,
    last_key: Option<(u16, i64, [u8; 16])>,
    lossless_digest: Option<crate::storage::cold_pack::MultisetRecordDigest>,
    finished: bool,
}

impl StreamingSegmentWriter {
    /// Create `path` (parent directories included) and write the segment preamble.
    pub fn create(
        path: impl AsRef<Path>,
        mut cfg: WriterConfig,
        shredded_unmapped_set: HashSet<String>,
        collect_sidecar: bool,
    ) -> Result<Self> {
        let path_ref = path.as_ref();
        if cfg.logical_path.is_none() {
            cfg.logical_path = Some(path_ref.to_string_lossy().to_string());
        }
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let format_version = validate_writer_format_version(cfg.format_version)?;
        let stripe_opts = cfg.stripe_write_options(format_version)?;
        let file = File::create(path_ref)?;
        let state = match StripeWriteState::begin(
            BufWriter::with_capacity(STREAMING_WRITER_BUF_BYTES, file),
            format_version,
            stripe_opts,
        ) {
            Ok(st) => st,
            Err(err) => {
                let _ = std::fs::remove_file(path_ref);
                return Err(err);
            }
        };
        let stripe_size = cfg.stripe_rows.max(1);
        let max_stripe_bytes = segment_max_stripe_bytes(&cfg);
        let single_row_cap = segment_single_row_cap(&cfg);
        Ok(Self {
            path: path_ref.to_path_buf(),
            cfg,
            state: Some(state),
            acc: Some(SegmentAccum::new(collect_sidecar, 0)),
            shredded_unmapped_set,
            promoted_non_unmapped: OwnedPromotedNonUnmapped::Compute,
            pending: Vec::new(),
            pending_bytes: 0,
            pending_start: 0,
            stripe_size,
            max_stripe_bytes,
            single_row_cap,
            class_uid: None,
            ocsf_version: None,
            last_key: None,
            lossless_digest: None,
            finished: false,
        })
    }

    /// Enable mandatory post-sanitize [`MultisetRecordDigest`] tracking on this streaming writer
    /// so [`Self::finish_and_verify_lossless`] verifies the exact post-sanitization record multiset
    /// via full `SegmentReader` read-back before the caller renames or uploads the file (`P2-1`).
    pub(crate) fn with_lossless_digest(mut self, enabled: bool) -> Self {
        self.lossless_digest =
            enabled.then(crate::storage::cold_pack::MultisetRecordDigest::new);
        self
    }

    /// Use one segment-wide non-`unmapped` promotion set for every stripe (see
    /// `union_promoted_non_unmapped_paths`) instead of a per-stripe local cap.
    /// Passing `None` keeps per-stripe local cap computation (`Compute`) so callers that did not
    /// prove `<= MAX_PROMOTED_NON_UNMAPPED_COLS` never bypass priority ranking; use
    /// [`Self::with_promoted_non_unmapped_all`] when the caller proved all records stay within
    /// the column cap.
    pub fn with_promoted_non_unmapped(mut self, promoted: Option<HashSet<String>>) -> Self {
        self.promoted_non_unmapped = match promoted {
            Some(set) => OwnedPromotedNonUnmapped::Subset(set),
            None => OwnedPromotedNonUnmapped::Compute,
        };
        self
    }

    /// Explicitly opt into promoting all non-`unmapped` paths without per-stripe re-scanning when
    /// the caller has already proved the entire stream has `<= MAX_PROMOTED_NON_UNMAPPED_COLS`
    /// distinct non-`unmapped` paths.
    pub fn with_promoted_non_unmapped_all(mut self) -> Self {
        self.promoted_non_unmapped = OwnedPromotedNonUnmapped::All;
        self
    }

    /// Rows pushed so far.
    #[inline]
    pub fn rows(&self) -> u64 {
        self.acc.as_ref().map_or(0, |a| a.row_count as u64)
    }

    /// Bytes already written to disk (excludes the buffered in-progress stripe and the footer).
    #[inline]
    pub fn bytes_written(&self) -> u64 {
        self.state.as_ref().map_or(0, |s| s.sink.pos())
    }

    /// Uncompressed wire bytes currently buffered in the in-progress stripe awaiting flush.
    #[inline]
    pub fn pending_buffered_bytes(&self) -> usize {
        self.pending_bytes
    }

    /// Deferred per-stripe filter bytes retained in RAM until [`Self::finish`] writes the filter
    /// section at the end of the segment.
    #[inline]
    pub fn buffered_stripe_filters_bytes(&self) -> u64 {
        self.state
            .as_ref()
            .map_or(0, |s| s.buffered_stripe_filters_bytes)
    }

    /// Estimated final on-disk size of this segment if finished now, including already-written
    /// stripe payloads, deferred per-stripe filters buffered in RAM, an approximate compressed
    /// size for the in-progress stripe, the deferred segment raw-token `BinaryFuse16`, and footer.
    #[inline]
    pub fn estimated_final_bytes(&self) -> u64 {
        let Some(st) = self.state.as_ref() else {
            return 0;
        };
        let pending_est = (self.pending_bytes as u64) / 2;
        let final_stripes = st.stripes.len() + usize::from(!self.pending.is_empty());
        let seg_raw_filter_est = if final_stripes <= 1 {
            0
        } else if st.seg_raw_keys_overflowed {
            16
        } else {
            ((st.seg_raw_keys.len() as u64).saturating_mul(2)).min(5 * 1024 * 1024)
        };
        let footer_est =
            ((st.stripes.len() as u64).saturating_mul(64 * 1024)).min(16 * 1024 * 1024);
        st.sink
            .pos()
            .saturating_add(st.buffered_stripe_filters_bytes)
            .saturating_add(pending_est)
            .saturating_add(seg_raw_filter_est)
            .saturating_add(footer_est)
    }

    /// Flush the currently buffered in-progress stripe to disk immediately and free its AST memory,
    /// keeping the segment open for subsequent records in canonical sort order.
    pub fn flush_buffered_stripe(&mut self) -> Result<()> {
        self.flush_pending_stripe()
    }

    /// Final path of the segment being written.
    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Last canonical sort key `(source_type_id, event_time_ms, id)` accepted by [`Self::push`].
    #[inline]
    pub fn last_key(&self) -> Option<(u16, i64, [u8; 16])> {
        self.last_key
    }

    /// Merge additional `(source_type_id, parser_revision)` entries into the segment footer
    /// metadata before [`Self::finish`] writes the footer.
    pub fn merge_parser_revisions(
        &mut self,
        revs: impl IntoIterator<Item = (u16, String)>,
    ) {
        self.cfg.parser_revisions.extend(revs);
    }

    /// Current parser revisions recorded for this segment footer.
    #[inline]
    pub fn parser_revisions(&self) -> &BTreeMap<u16, String> {
        &self.cfg.parser_revisions
    }

    /// Append one record. Records MUST arrive in non-decreasing
    /// `(source_type_id, event_time_ms, id)` order and share one `class_uid` / `ocsf_version`.
    pub fn push(&mut self, mut rec: OcsfRecord) -> Result<()> {
        rec.strip_internal_tenant_id();
        let _ = sanitize_oversize_record(&mut rec, self.single_row_cap);
        match (self.class_uid, self.ocsf_version) {
            (None, _) | (_, None) => {
                self.class_uid = Some(rec.class_uid);
                self.ocsf_version = Some(rec.ocsf_version);
            }
            (Some(c), Some(v)) => {
                if c != rec.class_uid || v != rec.ocsf_version {
                    return Err(StorageError::Corrupt {
                        kind: "StreamingSegmentWriter",
                        detail: format!(
                            "mixed segment class/version: expected ({c}, {v:?}), got ({}, {:?})",
                            rec.class_uid, rec.ocsf_version
                        ),
                    });
                }
            }
        }
        let key = (rec.source_type_id, rec.event_time_ms, rec.id);
        if let Some(last) = self.last_key {
            let out_of_order = if self.cfg.cold_domain_sort {
                key.0 < last.0
            } else {
                key < last
            };
            if out_of_order {
                return Err(StorageError::Corrupt {
                    kind: "StreamingSegmentWriter",
                    detail: format!(
                        "records out of {} order: {:?} after {:?}",
                        if self.cfg.cold_domain_sort {
                            "cold source_type_id"
                        } else {
                            "(source_type_id, event_time_ms, id)"
                        },
                        (key.0, key.1),
                        (last.0, last.1)
                    ),
                });
            }
        }
        self.last_key = Some(key);
        if let Some(ref mut digest) = self.lossless_digest {
            digest.observe(&rec);
        }
        let wb = self
            .acc
            .as_mut()
            .expect("StreamingSegmentWriter accumulator present until finish")
            .observe(&rec);
        if stripe_boundary_before(
            self.pending.len(),
            self.pending_bytes,
            wb,
            self.stripe_size,
            self.max_stripe_bytes,
        ) {
            self.flush_pending_stripe()?;
            self.pending_bytes = wb;
        } else {
            self.pending_bytes = self.pending_bytes.saturating_add(wb);
        }
        self.pending.push(rec);
        Ok(())
    }

    fn flush_pending_stripe(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let n = self.pending.len();
        let start = self.pending_start;
        let stripe_records = std::mem::replace(
            &mut self.pending,
            Vec::new(),
        );
        let state = self
            .state
            .as_mut()
            .expect("StreamingSegmentWriter state present until finish");
        let acc = self
            .acc
            .as_ref()
            .expect("StreamingSegmentWriter accumulator present until finish");
        let s_idx = state.stripes.len();
        write_one_stripe(
            state,
            &self.cfg,
            s_idx,
            start,
            &stripe_records.iter().collect::<Vec<_>>(),
            &acc.all_id_hashes[start..start + n],
            // Speculative: kept only if the finished segment has > 1 stripe AND > 1 source type.
            true,
            &self.shredded_unmapped_set,
            self.promoted_non_unmapped.as_borrowed(),
        )?;
        self.pending_start = start + n;
        self.pending_bytes = 0;
        Ok(())
    }

    /// Flush the final stripe, write filters + footer + trailer, then flush and `fsync` the file.
    /// Returns `(SegmentMeta, SegmentPrevalenceSidecar, full_file_sha256)`. The caller owns the
    /// atomic rename + directory sync (see `live_store::StreamingAtomicSegment`).
    pub fn finish(mut self) -> Result<(SegmentMeta, SegmentPrevalenceSidecar, [u8; 32])> {
        if self.rows() == 0 {
            return Err(StorageError::EmptySegment);
        }
        self.flush_pending_stripe()?;
        let state = self.state.take().expect("state present");
        let acc = self.acc.take().expect("accumulator present");
        let need_per_stripe_id_filter = state.stripes.len() > 1
            && (acc.source_type_ranges.len() > 1 || self.cfg.cold_domain_sort);
        let (writer, meta, sidecar, _beh, sha) = finish_segment(
            state,
            acc,
            &self.cfg,
            self.cfg.format_version,
            self.class_uid.expect("class_uid set by first push"),
            self.ocsf_version.expect("ocsf_version set by first push"),
            &self.shredded_unmapped_set,
            need_per_stripe_id_filter,
        )?;
        // `finish_segment` already flushed the `BufWriter`; fsync the file itself so the caller's
        // atomic rename publishes durable bytes.
        let file = writer.into_inner().map_err(|e| StorageError::Io(e.into_error()))?;
        file.sync_all()?;
        self.finished = true;
        Ok((meta, sidecar.unwrap_or_default(), sha))
    }

    /// Like [`Self::finish`], plus mandatory full `SegmentReader` read-back verification against
    /// the post-sanitize [`MultisetRecordDigest`] when [`Self::with_lossless_digest`] was enabled.
    /// Removes the unfinished file on verification failure so callers never publish corrupt bytes.
    pub(crate) fn finish_and_verify_lossless(
        mut self,
    ) -> Result<(SegmentMeta, SegmentPrevalenceSidecar, [u8; 32])> {
        let expected_digest = self.lossless_digest.take();
        let out_path = self.path.clone();
        let finished = self.finish()?;
        if let Some(ref expected) = expected_digest {
            if let Err(err) =
                crate::storage::cold_pack::verify_segment_file_lossless_against_expected(
                    &out_path, expected,
                )
            {
                let _ = std::fs::remove_file(&out_path);
                return Err(err);
            }
        }
        Ok(finished)
    }
}

impl Drop for StreamingSegmentWriter {
    fn drop(&mut self) {
        if !self.finished {
            self.state = None;
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Union the `unmapped.*` shredded paths of several input segment footers into one streaming
/// writer shredding set, keeping the paths shredded by the MOST inputs (ties by name) when the
/// union exceeds `MAX_SHREDDED_UNMAPPED_COLS`. Paths outside the set spill losslessly into
/// `unmapped_tail`, exactly as below-threshold paths do in the batch writer.
pub fn union_shredded_unmapped_paths<'a>(
    per_input: impl IntoIterator<Item = &'a [String]>,
) -> HashSet<String> {
    let mut counts: HashMap<&'a str, usize> = HashMap::new();
    for paths in per_input {
        for p in paths {
            *counts.entry(p.as_str()).or_insert(0) += 1;
        }
    }
    let mut ranked: Vec<(&str, usize)> = counts.into_iter().collect();
    if ranked.len() > crate::storage::MAX_SHREDDED_UNMAPPED_COLS {
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        ranked.truncate(crate::storage::MAX_SHREDDED_UNMAPPED_COLS);
    }
    ranked.into_iter().map(|(p, _)| p.to_string()).collect()
}

/// Canonical in-segment row order `(source_type_id, event_time_ms, id)`: contiguous RBAC
/// `SourceTypeRange`s, tight delta timestamps, and sorted `id` runs inside every stripe.
#[inline]
pub fn segment_record_order(a: &OcsfRecord, b: &OcsfRecord) -> std::cmp::Ordering {
    (a.source_type_id, a.event_time_ms, a.id).cmp(&(b.source_type_id, b.event_time_ms, b.id))
}

#[inline]
fn segment_single_row_cap(cfg: &WriterConfig) -> usize {
    if cfg.max_single_row_bytes > 0 {
        cfg.max_single_row_bytes.min(MAX_SINGLE_ROW_ESTIMATED_BYTES)
    } else {
        MAX_SINGLE_ROW_ESTIMATED_BYTES
    }
}

#[inline]
fn segment_max_stripe_bytes(cfg: &WriterConfig) -> usize {
    if cfg.max_stripe_uncompressed_bytes == 0 {
        usize::MAX
    } else {
        cfg.max_stripe_uncompressed_bytes
    }
}

/// Greedy stripe planner rule shared by the batch and streaming writers: a new stripe starts
/// BEFORE the next row whenever the current stripe is full by rows, or by cumulative wire bytes
/// (never producing an empty stripe).
#[inline]
fn stripe_boundary_before(
    cur_rows: usize,
    cur_bytes: usize,
    next_row_bytes: usize,
    stripe_size: usize,
    max_stripe_bytes: usize,
) -> bool {
    let hits_row_cap = cur_rows >= stripe_size;
    let hits_byte_cap = cur_rows > 0
        && (cur_bytes >= max_stripe_bytes
            || cur_bytes.saturating_add(next_row_bytes) > max_stripe_bytes);
    hits_row_cap || hits_byte_cap
}

/// Segment-wide metadata accumulated row-by-row (in final sorted order) by both the batch
/// `SegmentWriter` and the [`StreamingSegmentWriter`]: time bounds, wire bytes, contiguous
/// `SourceTypeRange`s, per-source counts/names, `UUIDv8` id hashes (`8 B/row`), and the optional
/// prevalence sidecar map.
struct SegmentAccum {
    row_count: usize,
    min_ts: i64,
    max_ts: i64,
    raw_wire_bytes: u64,
    source_type_ranges: Vec<SourceTypeRange>,
    source_type_ids_set: BTreeSet<u16>,
    source_type_counts: BTreeMap<u16, u64>,
    source_type_names: BTreeMap<u16, String>,
    all_id_hashes: Vec<u64>,
    collect_sidecar: bool,
    prevalence_map: HashMap<(PrevalenceEntityKind, String, u64), (i64, u32)>,
    behavior_acc: Option<crate::storage::behavior_ledger::BehaviorDeltaAccumulator>,
}

impl SegmentAccum {
    fn new(collect_sidecar: bool, row_hint: usize) -> Self {
        Self::new_with_behavior(collect_sidecar, row_hint, None)
    }

    fn new_with_behavior(
        collect_sidecar: bool,
        row_hint: usize,
        behavior_acc: Option<crate::storage::behavior_ledger::BehaviorDeltaAccumulator>,
    ) -> Self {
        Self {
            row_count: 0,
            min_ts: i64::MAX,
            max_ts: i64::MIN,
            raw_wire_bytes: 0,
            source_type_ranges: Vec::new(),
            source_type_ids_set: BTreeSet::new(),
            source_type_counts: BTreeMap::new(),
            source_type_names: BTreeMap::new(),
            all_id_hashes: Vec::with_capacity(row_hint),
            collect_sidecar,
            // Lazily sized: a streaming writer passes `row_hint = 0`, so an idle per-day writer
            // costs no upfront map / id-hash allocation (P0: many-day backfill runs).
            prevalence_map: if collect_sidecar && row_hint > 0 {
                HashMap::with_capacity((row_hint / 4).max(64))
            } else {
                HashMap::new()
            },
            behavior_acc,
        }
    }

    /// Observe the next row in final segment order; returns its stripe-splitting byte estimate.
    fn observe(&mut self, rec: &OcsfRecord) -> usize {
        let idx = self.row_count;
        self.row_count += 1;
        self.min_ts = self.min_ts.min(rec.event_time_ms);
        self.max_ts = self.max_ts.max(rec.event_time_ms);
        let wb = if rec.wire_bytes > 0 {
            rec.wire_bytes as u64
        } else {
            serde_json::to_vec(&rec.payload)
                .map(|v| v.len() as u64)
                .unwrap_or(0)
        };
        self.raw_wire_bytes += wb;
        // Always honor the larger of `wire_bytes` and `estimate_json_bytes(&rec.payload)` so
        // under-reported `wire_bytes` (even below 4 MiB) can never inflate a stripe past caps.
        let est = estimate_json_bytes(&rec.payload);
        let split_bytes = est.max(wb as usize);
        self.source_type_ids_set.insert(rec.source_type_id);
        *self.source_type_counts.entry(rec.source_type_id).or_insert(0) += 1;
        match self.source_type_names.entry(rec.source_type_id) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(rec.source_type.clone());
            }
            std::collections::btree_map::Entry::Occupied(mut o) => {
                if o.get().is_empty() && !rec.source_type.is_empty() {
                    *o.get_mut() = rec.source_type.clone();
                }
            }
        }
        self.all_id_hashes
            .push(xxh3_64_with_seed(&rec.id, SEED_ID_FILTER));

        if self.collect_sidecar || self.behavior_acc.is_some() {
            collect_record_prevalence_and_behavior_observations(
                rec,
                self.collect_sidecar.then_some(&mut self.prevalence_map),
                self.behavior_acc.as_mut(),
            );
        }

        match self.source_type_ranges.last_mut() {
            Some(last) if last.source_type_id == rec.source_type_id => {
                last.row_end = (idx + 1) as u32;
            }
            _ => {
                self.source_type_ranges.push(SourceTypeRange {
                    source_type_id: rec.source_type_id,
                    source_type: rec.source_type.clone(),
                    row_start: idx as u32,
                    row_end: (idx + 1) as u32,
                });
            }
        }
        split_bytes
    }
}

/// Streaming sink + lightweight per-stripe footer metadata accumulated across stripes (shared by
/// the batch `SegmentWriter` and [`StreamingSegmentWriter`]).
struct StripeWriteState<W: Write> {
    sink: SegmentWriteSink<W>,
    stripe_opts: StripeWriteOptions,
    sec_id_col: u64,
    sec_typed_cols: u64,
    sec_hunt_fsst: u64,
    sec_bulk_text: u64,
    sec_array_leaves: u64,
    stripes: Vec<StripeDirectory>,
    all_scalar_cols: BTreeSet<String>,
    all_array_paths: BTreeSet<String>,
    /// JSON size of all array directories so far, see [`max_array_dir_cols`].
    array_dir_bytes: usize,
    stripe_filters_bufs: Vec<Vec<u8>>,
    buffered_stripe_filters_bytes: u64,
    seg_raw_keys: Vec<u64>,
    seg_raw_keys_overflowed: bool,
    /// True iff at least one stripe omitted `uid_eq_id` UUID tokens from `raw_token_filter`
    /// (requires `v2.7.10+` `IdFilterPlan` reader routing -> bumps `min_reader_revision`).
    any_uid_tokens_skipped: bool,
}

impl<W: Write> StripeWriteState<W> {
    /// Create the sink and write the 12-byte preamble (`OCSFSEG1` + `format_version`).
    fn begin(writer: W, format_version: u32, stripe_opts: StripeWriteOptions) -> Result<Self> {
        let mut sink = SegmentWriteSink::new(writer);
        sink.write_bytes(&SEGMENT_MAGIC)?;
        sink.write_bytes(&format_version.to_le_bytes())?;
        Ok(Self {
            sink,
            stripe_opts,
            sec_id_col: 0,
            sec_typed_cols: 0,
            sec_hunt_fsst: 0,
            sec_bulk_text: 0,
            sec_array_leaves: 0,
            stripes: Vec::new(),
            all_scalar_cols: BTreeSet::new(),
            all_array_paths: BTreeSet::new(),
            array_dir_bytes: 0,
            stripe_filters_bufs: Vec::new(),
            buffered_stripe_filters_bytes: 0,
            seg_raw_keys: Vec::new(),
            seg_raw_keys_overflowed: false,
            any_uid_tokens_skipped: false,
        })
    }
}

/// Footer bytes the array directories of one segment may use. A segment whose footer is above
/// `MAX_DECOMPRESSED_CHUNK_BYTES` (64 MiB) cannot be opened; the rest is for the scalar columns.
const ARRAY_DIR_BUDGET_BYTES: usize = 40 * 1024 * 1024;

/// Array columns the next stripe may have. Each stripe can use about an eighth of what is left (at
/// 1 KiB per column), so a segment of any length stays inside the budget (f065).
fn max_array_dir_cols(array_dir_bytes: usize) -> usize {
    (ARRAY_DIR_BUDGET_BYTES.saturating_sub(array_dir_bytes) / 8 / 1024).min(MAX_ARRAY_DIR_COLS)
}

/// Size of `value` as JSON, without building it.
fn json_len<T: Serialize>(value: &T) -> usize {
    struct Counter(usize);
    impl Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    match serde_json::to_writer(&mut counter, value) {
        Ok(()) => counter.0,
        Err(_) => usize::MAX,
    }
}

/// Encode and compress ONE stripe (`slice_refs`, already in final segment order, global row
/// offset `start`) using the 3-Zone 256-row mini-block layout, appending its bytes to `st.sink`
/// and its `StripeDirectory` / filter buffer to `st`.
///
/// - Zone 0: Hunt FSST columns (`process.cmd_line`, `file.path`, `url`), contiguous across the
///   stripe (1-GET `H4` with 0 B `raw_data`!) and sub-chunked by 256 rows for 1 KiB `UUIDv8` fetch.
/// - Zone 1: Compact stripe-wide columns (`<= 3 KiB` or dicts `<= 12 KiB`) + array offsets.
/// - Zone 2: PAX-256 mini-blocks (`<= 32` per stripe) holding `_id`, `raw_data`, `message`,
///   `unmapped_tail`, heavy typed cols & heavy array leaves!
#[allow(clippy::too_many_arguments)]
fn write_one_stripe<W: Write>(
    st: &mut StripeWriteState<W>,
    cfg: &WriterConfig,
    s_idx: usize,
    start: usize,
    slice_refs: &[&OcsfRecord],
    stripe_id_hashes: &[u64],
    need_per_stripe_id_filter: bool,
    shredded_unmapped_set: &HashSet<String>,
    promoted_non_unmapped: PromotedNonUnmapped<'_>,
) -> Result<()> {
    let mb_size = cfg.mini_block_rows.max(1);
    let fast_l1 = cfg.fast_l1;
    let bulk_zstd_level = if fast_l1 {
        cfg.zstd_level
    } else {
        cfg.zstd_level.max(9)
    };
    let mut sec_id_col: u64 = 0;
    let mut sec_typed_cols: u64 = 0;
    let mut sec_hunt_fsst: u64 = 0;
    let mut sec_bulk_text: u64 = 0;
    let mut sec_array_leaves: u64 = 0;
    let stripe_opts = st.stripe_opts;
    {
        let StripeWriteState {
            sink,
            stripes,
            all_scalar_cols,
            all_array_paths,
            array_dir_bytes,
            stripe_filters_bufs,
            buffered_stripe_filters_bytes,
            seg_raw_keys,
            seg_raw_keys_overflowed,
            any_uid_tokens_skipped,
            ..
        } = &mut *st;
    let s_rows = slice_refs.len();

    let mut s_min_ts = i64::MAX;
    let mut s_max_ts = i64::MIN;
    let mut s_stids: BTreeSet<u16> = BTreeSet::new();
    let mut id_ranges: Vec<(u16, u32, u32, [u8; 16], [u8; 16])> = Vec::new();

    for (r_in_s, rec) in slice_refs.iter().enumerate() {
        s_min_ts = s_min_ts.min(rec.event_time_ms);
        s_max_ts = s_max_ts.max(rec.event_time_ms);
        s_stids.insert(rec.source_type_id);
        match id_ranges.last_mut() {
            Some(last) if last.0 == rec.source_type_id => {
                last.2 = (r_in_s + 1) as u32;
                if rec.id < last.3 {
                    last.3 = rec.id;
                }
                if rec.id > last.4 {
                    last.4 = rec.id;
                }
            }
            _ => {
                id_ranges.push((
                    rec.source_type_id,
                    r_in_s as u32,
                    (r_in_s + 1) as u32,
                    rec.id,
                    rec.id,
                ));
            }
        }
    }

    let per_stripe_id_filter_bytes = if need_per_stripe_id_filter {
        FuseFilter::build_16(stripe_id_hashes.to_vec()).to_bytes()
    } else {
        Vec::new()
    };

    let mut encoded = encode_stripe(
        slice_refs,
        shredded_unmapped_set,
        promoted_non_unmapped,
        max_array_dir_cols(*array_dir_bytes),
    );

    let use_v2710_codecs = stripe_opts.enable_v2710_codecs && !fast_l1;

    // NAN-6530: Capture original `metadata.uid` strings & run the strict depth-1 `clone_fd`
    // planner BEFORE `compute_and_apply_msg_eq_raw_dedup` and `compute_and_apply_uid_eq_id_elision`
    // clear matching strings in-place (otherwise `actor.session.uid` / Entra `uniqueTokenIdentifier`
    // and `SkeletonRefZstd` would observe cleared empty strings on `metadata.uid`!).
    let orig_metadata_uid: Option<Vec<String>> = if use_v2710_codecs {
        encoded.scalar_columns.get("metadata.uid").and_then(|c| {
            if c.json_types.is_none() {
                if let ColumnValues::String(v) = &c.values {
                    Some(v.clone())
                } else {
                    None
                }
            } else {
                None
            }
        })
    } else {
        None
    };

    let mut elision_plans = if use_v2710_codecs {
        plan_stripe_clone_fd_elisions(&encoded.scalar_columns, bulk_zstd_level)?
    } else {
        HashMap::new()
    };

    // 1-bit `msg_eq_raw` dedup (clears `message[i]` where `message[i] == raw_data[i]`).
    let msg_eq_raw_bitmap = compute_and_apply_msg_eq_raw_dedup(&mut encoded.scalar_columns);

    // 1-bit `uid_eq_id` elision (clears `metadata.uid[i]` where it matches canonical UUIDv8 `id`!).
    let (uid_eq_id_bitmap, all_uid_eq_id) = match compute_and_apply_uid_eq_id_elision(&mut encoded.scalar_columns) {
        Some((bm, all)) => (Some(bm), all),
        None => (None, false),
    };

    // 1-bit `time_eq_event_time` elision (leaves `_event_time_ms` AND `"time"` values intact for
    // exact zone-map computation; `encode_i64_col_with_dedup` omits matching rows on the wire!).
    let time_eq_event_time_bitmap = if stripe_opts.elide_time_eq_event_time {
        compute_time_eq_event_time_bitmap(&encoded.scalar_columns)
    } else {
        None
    };

    let (skel_cfg, skel_max_input_bytes, skel_max_rows) = if use_v2710_codecs {
        crate::storage::skeleton_ref::config_for_memory_mib(
            crate::storage::skeleton_ref::effective_skeleton_ref_mem_mib(),
            bulk_zstd_level,
        )
    } else {
        (crate::storage::skeleton_ref::SkeletonRefConfig::l2_default(), 0, 0)
    };
    let col_ref_lookup = if use_v2710_codecs
        && (encoded.scalar_columns.contains_key("raw_data")
            || (encoded.scalar_columns.contains_key("message") && msg_eq_raw_bitmap.is_none()))
    {
        Some(StripeColRefLookup::build(
            &encoded.scalar_columns,
            orig_metadata_uid.as_deref(),
        ))
    } else {
        None
    };

    let stripe_data_offset = sink.pos();
    sink.begin_stripe();
    let num_mbs = s_rows.div_ceil(mb_size);
    let sb_size = mb_size * SUPER_BLOCK_FACTOR;
    let num_sbs = s_rows.div_ceil(sb_size);
    let mut col_dirs: BTreeMap<String, ColumnChunkMeta> = BTreeMap::new();
    let mut arr_dirs: BTreeMap<String, ArrayDirectory> = BTreeMap::new();
    let compact_offset: u64;
    let compact_len: u32;
    let zstd_dict_offset: u64 = 0;
    let zstd_dict_len: u32 = 0;
    let zstd_dict_uncomp_len: u32 = 0;
    let mut mini_blocks: Vec<MiniBlockDir> = Vec::with_capacity(num_mbs);
    let mut super_blocks: Vec<SuperBlockDir> = Vec::with_capacity(num_sbs);

    if num_mbs <= 1 {
        // Single mini-block stripe (`<= 256` rows): zero mini-chunk overhead, 1 contiguous block!
        compact_offset = stripe_data_offset;
        for (col_path, col_data) in &encoded.scalar_columns {
            all_scalar_cols.insert(col_path.clone());
            let is_bulk = col_path == "message"
                || col_path == "raw_data"
                || col_path == UNMAPPED_TAIL_COLUMN;
            let col_zstd = if is_bulk || col_data.dtype() == ColumnDtype::String {
                bulk_zstd_level
            } else {
                cfg.zstd_level
            };
            let (dedup_bm, has_msg_eq_raw, has_uid_eq_id, has_time_eq_event_time) =
                if col_path == "message" {
                    (msg_eq_raw_bitmap.as_ref(), msg_eq_raw_bitmap.is_some(), false, false)
                } else if col_path == "metadata.uid" {
                    (uid_eq_id_bitmap.as_ref(), false, uid_eq_id_bitmap.is_some(), false)
                } else if col_path == "time" {
                    (
                        time_eq_event_time_bitmap.as_ref(),
                        false,
                        false,
                        time_eq_event_time_bitmap.is_some(),
                    )
                } else {
                    (None, false, false, false)
                };

            // P1-A (small `num_mbs <= 1` stripes): if `raw_data` or non-`msg_eq_raw` `message`
            // exceeds `(skel_max_rows, skel_max_input_bytes)` (e.g. wide rows or a 1 MiB outlier
            // in a <= 256-row stripe), pack it into contiguous greedy chunks (`gap == 0`) without
            // ever shrinking stripe `mb_size`!
            if use_v2710_codecs
                && col_data.json_types.is_none()
                && skel_max_input_bytes > 0
                && skel_max_rows > 0
                && (col_path == "raw_data" || (col_path == "message" && dedup_bm.is_none()))
                && !elision_plans.contains_key(col_path)
            {
                let greedy_ranges = plan_skeleton_greedy_chunks(
                    col_data,
                    s_rows,
                    skel_max_rows,
                    skel_max_input_bytes,
                );
                if greedy_ranges.len() > 1 {
                    let col_start = sink.pos();
                    let mut mchunks = Vec::with_capacity(greedy_ranges.len());
                    let mut max_uncomp = 0u32;
                    let mut ref_columns: Vec<String> = Vec::new();
                    for (r0, r1) in greedy_ranges {
                        let (c_codec, c_comp, c_uncomp) =
                            if let Some((v_codec, v_comp, v_uncomp, v_refs)) =
                                try_encode_v2710_slice(
                                    col_path,
                                    col_data,
                                    r0..r1,
                                    None,
                                    col_zstd,
                                    cfg.zstd_level,
                                    col_ref_lookup.as_ref(),
                                    &skel_cfg,
                                    skel_max_input_bytes,
                                    skel_max_rows,
                                )?
                            {
                                for r in v_refs {
                                    if !ref_columns.contains(&r) {
                                        ref_columns.push(r);
                                    }
                                }
                                (v_codec, v_comp, v_uncomp)
                            } else {
                                let sub = col_data.slice(r0..r1);
                                let (c, raw_body) = encode_column_uncompressed_with_mode(
                                    col_path, &sub, None, col_zstd, fast_l1,
                                )?;
                                let u = ensure_chunk_within_cap("Zone0SkelChunk", raw_body.len())?;
                                let comp = crate::storage::zstd_pool::compress(&raw_body, col_zstd)?;
                                (c, comp, u)
                            };
                        let off = sink.pos();
                        let len = c_comp.len() as u32;
                        let mc_xxh3 = if len > 0 { Some(xxh3_64(&c_comp)) } else { None };
                        sink.write_bytes(&c_comp)?;
                        max_uncomp = max_uncomp.max(c_uncomp);
                        mchunks.push(MiniChunkMeta {
                            codec: c_codec,
                            offset: off,
                            len,
                            uncompressed_len: c_uncomp,
                            row_count: (r1 - r0) as u32,
                            uses_stripe_dict: false,
                            xxh3_64: mc_xxh3,
                        });
                    }
                    let total_len = (sink.pos() - col_start) as u32;
                    sec_bulk_text += total_len as u64;
                    let summary_codec = mchunks
                        .iter()
                        .find(|m| m.codec == ColumnCodec::SkeletonRefZstd)
                        .or_else(|| mchunks.first())
                        .map(|m| m.codec)
                        .unwrap_or(ColumnCodec::ZstdStrings);
                    let zm = compute_column_zone_map_for_path(col_path.as_str(), col_data, false);
                    col_dirs.insert(
                        col_path.clone(),
                        ColumnChunkMeta {
                            codec: summary_codec,
                            dtype: col_data.dtype(),
                            offset: col_start,
                            len: total_len,
                            uncompressed_len: max_uncomp,
                            has_msg_eq_raw: false,
                            has_uid_eq_id: false,
                            has_time_eq_event_time: false,
                            is_polymorphic: false,
                            mini_chunks: mchunks,
                            fsst_sym_table: Vec::new(),
                            col_zstd_dict: Vec::new(),
                            is_super_chunked: false,
                            xxh3_64: None,
                            min_u64: zm.min_u64,
                            max_u64: zm.max_u64,
                            small_int_mask: zm.small_int_mask,
                            null_count: zm.null_count,
                            ref_columns,
                        },
                    );
                    continue;
                }
            }

            let (codec, compressed, uncompressed_len, ref_columns) =
                if let Some(plan) = elision_plans.remove(col_path) {
                    (
                        plan.codec(),
                        plan.compressed,
                        plan.uncompressed_len,
                        vec![plan.ref_col],
                    )
                } else if use_v2710_codecs {
                    if let Some(v2710) = try_encode_v2710_slice(
                        col_path,
                        col_data,
                        0..s_rows,
                        dedup_bm,
                        col_zstd,
                        cfg.zstd_level,
                        col_ref_lookup.as_ref(),
                        &skel_cfg,
                        skel_max_input_bytes,
                        skel_max_rows,
                    )? {
                        v2710
                    } else {
                        let (c, b, u) = compress_column_with_mode(
                            col_path, col_data, dedup_bm, col_zstd, fast_l1,
                        )?;
                        (c, b, u, Vec::new())
                    }
                } else {
                    let (c, b, u) =
                        compress_column_with_mode(col_path, col_data, dedup_bm, col_zstd, fast_l1)?;
                    (c, b, u, Vec::new())
                };
            let offset = sink.pos();
            let len = compressed.len() as u32;
            let chunk_xxh3 = Some(xxh3_64(&compressed));
            sink.write_bytes(&compressed)?;

            if col_path == COL_ID {
                sec_id_col += len as u64;
            } else if codec == ColumnCodec::FsstZstd {
                sec_hunt_fsst += len as u64;
            } else if is_bulk {
                sec_bulk_text += len as u64;
            } else {
                sec_typed_cols += len as u64;
            }

            let mut zm = compute_column_zone_map_for_path(
                col_path.as_str(),
                col_data,
                codec == ColumnCodec::Ipv4Zstd,
            );
            if col_path == "metadata.uid"
                && all_uid_eq_id
                && has_uid_eq_id
                && zm.small_int_mask.is_none()
                && col_data.json_types.is_none()
            {
                zm.small_int_mask = Some(ALL_UID_EQ_ID_MARK);
            }
            col_dirs.insert(
                col_path.clone(),
                ColumnChunkMeta {
                    codec,
                    dtype: col_data.dtype(),
                    offset,
                    len,
                    uncompressed_len,
                    has_msg_eq_raw,
                    has_uid_eq_id,
                    has_time_eq_event_time,
                    is_polymorphic: col_data.json_types.is_some(),
                    mini_chunks: Vec::new(),
                    fsst_sym_table: Vec::new(),
                    col_zstd_dict: Vec::new(),
                    is_super_chunked: false,
                    xxh3_64: chunk_xxh3,
                    min_u64: zm.min_u64,
                    max_u64: zm.max_u64,
                    small_int_mask: zm.small_int_mask,
                    null_count: zm.null_count,
                    ref_columns,
                },
            );
        }

        for (arr_path, arr_stripe) in &encoded.arrays {
            all_array_paths.insert(arr_path.clone());
            let mut level_offset_chunks = Vec::with_capacity(arr_stripe.level_offsets.len());
            for offs in &arr_stripe.level_offsets {
                let (compressed, uncompressed_len) =
                    compress_u32_offsets(offs, cfg.zstd_level)?;
                let offset = sink.pos();
                let len = compressed.len() as u32;
                let chunk_xxh3 = Some(xxh3_64(&compressed));
                sink.write_bytes(&compressed)?;
                sec_typed_cols += len as u64;
                level_offset_chunks.push(ColumnChunkMeta {
                    codec: ColumnCodec::ZstdBinary,
                    dtype: ColumnDtype::UInt64,
                    offset,
                    len,
                    uncompressed_len,
                    has_msg_eq_raw: false,
                    has_uid_eq_id: false,
                    has_time_eq_event_time: false,
                    is_polymorphic: false,
                    mini_chunks: Vec::new(),
                    fsst_sym_table: Vec::new(),
                    col_zstd_dict: Vec::new(),
                    is_super_chunked: false,
                    xxh3_64: chunk_xxh3,
                    min_u64: None,
                    max_u64: None,
                    small_int_mask: None,
                    null_count: None,
                    ref_columns: Vec::new(),
                });
            }
            let mut leaf_dirs = BTreeMap::new();
            for (child_path, leaf_col) in &arr_stripe.columns {
                let full_hint = format!("{arr_path}.{child_path}");
                let (codec, compressed, uncompressed_len) =
                    compress_column_with_mode(&full_hint, leaf_col, None, cfg.zstd_level, fast_l1)?;
                let offset = sink.pos();
                let len = compressed.len() as u32;
                let chunk_xxh3 = Some(xxh3_64(&compressed));
                sink.write_bytes(&compressed)?;
                sec_array_leaves += len as u64;
                leaf_dirs.insert(
                    child_path.clone(),
                    ColumnChunkMeta {
                        codec,
                        dtype: leaf_col.dtype(),
                        offset,
                        len,
                        uncompressed_len,
                        has_msg_eq_raw: false,
                        has_uid_eq_id: false,
                        has_time_eq_event_time: false,
                        is_polymorphic: leaf_col.json_types.is_some(),
                        mini_chunks: Vec::new(),
                        fsst_sym_table: Vec::new(),
                        col_zstd_dict: Vec::new(),
                        is_super_chunked: false,
                        xxh3_64: chunk_xxh3,
                        min_u64: None,
                        max_u64: None,
                        small_int_mask: None,
                        null_count: None,
                        ref_columns: Vec::new(),
                    },
                );
            }
            arr_dirs.insert(
                arr_path.clone(),
                ArrayDirectory {
                    array_path: arr_path.clone(),
                    level_offset_chunks,
                    columns: leaf_dirs,
                },
            );
        }
        compact_len = (sink.pos() - compact_offset) as u32;
        mini_blocks.push(MiniBlockDir {
            row_start: 0,
            row_count: s_rows as u32,
            data_offset: stripe_data_offset,
            data_len: compact_len,
            id_ranges: id_ranges.clone(),
            id_filter_bytes: Vec::new(),
        });
    } else {
        // Adaptive 4-Zone Multi-Mini-Block Stripe (`> 256` rows, e.g. `8,192` rows):
        // - Zone 0: Contiguous Hunt FSST (`process.cmd_line`, etc.) in `2,048`-row (or `256`-row
        //   if high-entropy) chunks + shared stripe `fsst_sym_table` -> H4 stays 1 GET & 0 B `raw_data`!
        // - Zone 1: Greedy budgeted compact stripe-wide columns (`<= 32 KiB` total!) + array offsets.
        // - Zone 2: `32 × 256`-row PAX mini-blocks (`_id`, `HexZstd` hashes/nonces, & high-entropy
        //   `<5x` compressible bulk columns) -> tiny `~12 MiB` S3 transfer on 200 UUIDv8 fetches!
        // - Zone 3: `4 × 2,048`-row PAX super-blocks (compressible `raw_data`, `message`,
        //   `unmapped_tail`, & heavy typed columns) -> full CLP + Zstd-9 compression window + 8× smaller footer!
        const ZONE1_BUDGET_BYTES: usize = 32 * 1024;
        const ZONE1_SINGLE_COL_MAX: usize = 12 * 1024;
        const ZONE1_DICT_COL_MAX: usize = 18 * 1024;
        const ZONE0_SUPER_MAX_COMP_BYTES: usize = 14 * 1024;
        const ZONE2_HIGH_ENTROPY_BPR: usize = 12;

        enum Zone1Candidate {
            Scalar {
                col_path: String,
                codec: ColumnCodec,
                compressed: Vec<u8>,
                uncompressed_len: u32,
                has_msg_eq_raw: bool,
                has_uid_eq_id: bool,
                has_time_eq_event_time: bool,
                is_poly: bool,
            },
            ArrLeaf {
                arr_path: String,
                child_path: String,
                codec: ColumnCodec,
                compressed: Vec<u8>,
                uncompressed_len: u32,
                is_poly: bool,
            },
        }
        impl Zone1Candidate {
            fn comp_len(&self) -> usize {
                match self {
                    Self::Scalar { compressed, .. } | Self::ArrLeaf { compressed, .. } => {
                        compressed.len()
                    }
                }
            }
        }

        let mut zone0_hunt_cols: Vec<String> = Vec::new();
        let mut zone0_skel_cols: Vec<String> = Vec::new();
        let mut zone1_pinned_elisions: Vec<(String, ColumnCodec, Vec<u8>, u32, Vec<String>)> =
            Vec::new();
        let mut zone1_candidates: Vec<Zone1Candidate> = Vec::new();
        let mut zone2_scalars: Vec<String> = Vec::new();
        let mut zone3_scalars: Vec<String> = Vec::new();
        let mut zone2_arr_leaves: Vec<(String, String)> = Vec::new();
        let mut zone3_arr_leaves: Vec<(String, String)> = Vec::new();
        // Precompressed chunk caches eliminating double Zstd compression when a column probed
        // during Zone-1 classification (or evicted on a single-super-block stripe) routes to
        // Zone 0, Zone 2, or Zone 3 with matching codec/level settings.
        let mut zone0_precompressed_sb0: HashMap<String, (ColumnCodec, u32, Vec<u8>)> =
            HashMap::new();
        let mut z2_precompressed_mb0: HashMap<String, (ColumnCodec, u32, Vec<u8>)> =
            HashMap::new();
        let mut z3_precompressed_sb0: HashMap<String, (ColumnCodec, u32, Vec<u8>)> =
            HashMap::new();
        let mut z3_precompressed_arr_sb0: HashMap<(String, String), (ColumnCodec, u32, Vec<u8>)> =
            HashMap::new();

        // Helper to probe whether a heavy bulk column (`raw_data` / `unmapped_tail`) is
        // high-entropy incompressible data (`> 12 B/row` compressed AND `< 5×` ratio -> Zone 2)
        // vs compressible structured telemetry (Zone 3 `2,048`-row super-blocks!).
        let probe_bulk_is_high_entropy =
            |col_path: &str, col_data: &ColumnData| -> Result<bool> {
                let probe_sb = (0..num_sbs)
                    .max_by_key(|&sb| {
                        let r0 = sb * sb_size;
                        let r1 = ((sb + 1) * sb_size).min(s_rows);
                        if let ColumnValues::String(v) = &col_data.values {
                            v[r0..r1].iter().map(|s| s.len()).sum::<usize>()
                        } else {
                            0
                        }
                    })
                    .unwrap_or(0);
                let r0 = probe_sb * sb_size;
                let r1 = ((probe_sb + 1) * sb_size).min(s_rows);
                let sb_rows = (r1 - r0).max(1);
                let raw_str_bytes: usize = if let ColumnValues::String(v) = &col_data.values
                {
                    v[r0..r1].iter().map(|s| s.len()).sum()
                } else {
                    return Ok(false);
                };
                if raw_str_bytes < ZONE2_HIGH_ENTROPY_BPR * sb_rows {
                    return Ok(false);
                }
                let sub = col_data.slice(r0..r1);
                let (_, comp, _) = compress_column(col_path, &sub, None, bulk_zstd_level)?;
                Ok(comp.len() > ZONE2_HIGH_ENTROPY_BPR * sb_rows
                    && comp.len() * 5 > raw_str_bytes)
            };

        for (col_path, col_data) in &encoded.scalar_columns {
            all_scalar_cols.insert(col_path.clone());
            // NAN-6530: Pin stripe-wide `CloneElision` / `FdElision` chunks directly into Zone 1
            // (tiny 16 B..500 B self-contained payloads; never split into mini-blocks or evicted!).
            if let Some(plan) = elision_plans.remove(col_path) {
                zone1_pinned_elisions.push((
                    col_path.clone(),
                    plan.codec(),
                    plan.compressed,
                    plan.uncompressed_len,
                    vec![plan.ref_col],
                ));
                continue;
            }
            let is_bulk = col_path == "message"
                || col_path == "raw_data"
                || col_path == UNMAPPED_TAIL_COLUMN;
            let col_zstd = if is_bulk || col_data.dtype() == ColumnDtype::String {
                bulk_zstd_level
            } else {
                cfg.zstd_level
            };

            // Zone 0: hunt string paths (`process.cmd_line`, `file.path`, `url`, `query.hostname`,
            // `http_request.url.path`, `http_request.user_agent`).
            if is_fsst_hunt_path(col_path)
                && col_data.dtype() == ColumnDtype::String
            {
                let is_primary_cmd = col_path.ends_with(".cmd_line")
                    || col_path.ends_with(".command_line");
                if is_primary_cmd {
                    zone0_hunt_cols.push(col_path.clone());
                    continue;
                }
                if num_sbs > 1 {
                    let raw_str_bytes: usize = match &col_data.values {
                        ColumnValues::String(v) => v.iter().map(|s| s.len()).sum(),
                        _ => 0,
                    };
                    if raw_str_bytes > 32 * 1024 {
                        let sb0_r1 = sb_size.min(s_rows);
                        let sb0_sub = col_data.slice(0..sb0_r1);
                        let (sb0_codec, sb0_comp, sb0_uncomp) = compress_column_with_mode(
                            col_path, &sb0_sub, None, col_zstd, fast_l1,
                        )?;
                        if sb0_comp.len() > 4 * 1024 {
                            zone0_hunt_cols.push(col_path.clone());
                            if fast_l1 {
                                zone0_precompressed_sb0.insert(
                                    col_path.clone(),
                                    (sb0_codec, sb0_uncomp, sb0_comp),
                                );
                            }
                            continue;
                        }
                    }
                }
                let (codec, compressed, uncompressed_len) =
                    compress_column_with_mode(col_path, col_data, None, col_zstd, fast_l1)?;
                if compressed.len() <= 4 * 1024 {
                    zone1_candidates.push(Zone1Candidate::Scalar {
                        col_path: col_path.clone(),
                        codec,
                        compressed,
                        uncompressed_len,
                        has_msg_eq_raw: false,
                        has_uid_eq_id: false,
                        has_time_eq_event_time: false,
                        is_poly: col_data.json_types.is_some(),
                    });
                } else {
                    zone0_hunt_cols.push(col_path.clone());
                }
                continue;
            }

            // `_id` ALWAYS stays in 256-row Zone 2 for fast 256-row binary search.
            if col_path == COL_ID {
                zone2_scalars.push(col_path.clone());
                continue;
            }

            // `raw_data` & `unmapped_tail`:
            // - When `use_v2710_codecs` is active and `SkeletonRefZstd` is enabled for this
            //   container's RAM tier (`skel_max_input_bytes > 0 && skel_max_rows > 0`), route
            //   `raw_data` to contiguous Zone-0 greedy chunking (`zone0_skel_cols`, `gap == 0` ->
            //   1 single Range-GET on full-stripe scan, zero Zone-2 PAX pollution, zero `mb_size`
            //   shattering, and 1-row isolation for `> skel_max_input_bytes` outliers — `P1-A`!).
            // - Legacy / `< 512 MiB` / `unmapped_tail` keep exact adaptive Zone-2 vs Zone-3 routing.
            if col_path == "raw_data" || col_path == UNMAPPED_TAIL_COLUMN {
                if use_v2710_codecs
                    && col_path == "raw_data"
                    && col_data.json_types.is_none()
                    && skel_max_input_bytes > 0
                    && skel_max_rows > 0
                {
                    zone0_skel_cols.push(col_path.clone());
                } else if !fast_l1
                    && !(use_v2710_codecs && col_path == "raw_data")
                    && probe_bulk_is_high_entropy(col_path, col_data)?
                {
                    zone2_scalars.push(col_path.clone());
                } else {
                    zone3_scalars.push(col_path.clone());
                }
                continue;
            }

            // When `use_v2710_codecs` is active and `message` does NOT have `has_msg_eq_raw`,
            // route it to contiguous Zone-0 greedy chunking (`zone0_skel_cols`, `P1-A`) so
            // `SkeletonRefZstd` fires cleanly with `gap == 0` and zero Zone-2 PAX pollution!
            if use_v2710_codecs
                && col_path == "message"
                && msg_eq_raw_bitmap.is_none()
                && col_data.json_types.is_none()
                && skel_max_input_bytes > 0
                && skel_max_rows > 0
            {
                zone0_skel_cols.push(col_path.clone());
                continue;
            }

            let (dedup_bm, has_msg_eq_raw, has_uid_eq_id, has_time_eq_event_time) =
                if col_path == "message" {
                    (msg_eq_raw_bitmap.as_ref(), msg_eq_raw_bitmap.is_some(), false, false)
                } else if col_path == "metadata.uid" {
                    (uid_eq_id_bitmap.as_ref(), false, uid_eq_id_bitmap.is_some(), false)
                } else if col_path == "time" {
                    (
                        time_eq_event_time_bitmap.as_ref(),
                        false,
                        false,
                        time_eq_event_time_bitmap.is_some(),
                    )
                } else {
                    (None, false, false, false)
                };

            // Avoid speculative whole-stripe Zstd compression on large string columns in
            // multi-super-block stripes: probe a single mini-block (for huge blobs > 96 B/row) or
            // super-block first, and reuse those exact compressed bytes in Zone 2 / Zone 3!
            if num_sbs > 1 {
                if let ColumnValues::String(vals) = &col_data.values {
                    let raw_str_bytes: usize = vals.iter().map(|s| s.len()).sum();
                    if raw_str_bytes > 96 * 1024 {
                        let mb0_r1 = mb_size.min(s_rows);
                        let mb0_raw_bytes: usize = vals[..mb0_r1].iter().map(|s| s.len()).sum();
                        if mb0_raw_bytes > 24 * 1024 {
                            let mb0_sub = col_data.slice(0..mb0_r1);
                            let mb0_dedup = dedup_bm.map(|bm| bm.slice(0..mb0_r1));
                            let (mb0_codec, mb0_comp, mb0_uncomp) = compress_column_with_mode(
                                col_path,
                                &mb0_sub,
                                mb0_dedup.as_ref(),
                                col_zstd,
                                fast_l1,
                            )?;
                            if mb0_comp.len() > ZONE1_DICT_COL_MAX {
                                if mb0_codec == ColumnCodec::HexZstd
                                    || (mb0_comp.len() > ZONE2_HIGH_ENTROPY_BPR * mb0_r1
                                        && mb0_comp.len() * 5 > mb0_uncomp as usize)
                                {
                                    zone2_scalars.push(col_path.clone());
                                    if fast_l1 {
                                        z2_precompressed_mb0.insert(
                                            col_path.clone(),
                                            (mb0_codec, mb0_uncomp, mb0_comp),
                                        );
                                    }
                                } else {
                                    zone3_scalars.push(col_path.clone());
                                }
                                continue;
                            }
                        }
                        let sb0_r1 = sb_size.min(s_rows);
                        let sb0_sub = col_data.slice(0..sb0_r1);
                        let sb0_dedup = dedup_bm.map(|bm| bm.slice(0..sb0_r1));
                        let (sb0_codec, sb0_comp, sb0_uncomp) = compress_column_with_mode(
                            col_path,
                            &sb0_sub,
                            sb0_dedup.as_ref(),
                            col_zstd,
                            fast_l1,
                        )?;
                        let sb0_exceeds = sb0_comp.len() > ZONE1_DICT_COL_MAX
                            || (sb0_comp.len() > ZONE1_SINGLE_COL_MAX
                                && matches!(
                                    sb0_codec,
                                    ColumnCodec::HexZstd | ColumnCodec::Ipv4Zstd
                                ));
                        if sb0_exceeds {
                            if sb0_codec == ColumnCodec::HexZstd
                                || (sb0_comp.len() > ZONE2_HIGH_ENTROPY_BPR * sb0_r1
                                    && sb0_comp.len() * 5 > sb0_uncomp as usize)
                            {
                                zone2_scalars.push(col_path.clone());
                            } else {
                                zone3_scalars.push(col_path.clone());
                                if fast_l1 {
                                    z3_precompressed_sb0.insert(
                                        col_path.clone(),
                                        (sb0_codec, sb0_uncomp, sb0_comp),
                                    );
                                }
                            }
                            continue;
                        }
                    }
                }
            }

            let (codec, compressed, uncompressed_len) = if use_v2710_codecs {
                if let Some((c, b, u, _)) = try_encode_v2710_slice(
                    col_path,
                    col_data,
                    0..s_rows,
                    dedup_bm,
                    col_zstd,
                    cfg.zstd_level,
                    None,
                    &skel_cfg,
                    skel_max_input_bytes,
                    skel_max_rows,
                )? {
                    (c, b, u)
                } else {
                    compress_column_with_mode(col_path, col_data, dedup_bm, col_zstd, fast_l1)?
                }
            } else {
                compress_column_with_mode(col_path, col_data, dedup_bm, col_zstd, fast_l1)?
            };
            let fits_zone1 = compressed.len() <= ZONE1_SINGLE_COL_MAX
                || (matches!(codec, ColumnCodec::DictZstdStrings | ColumnCodec::UuidZstd)
                    && compressed.len() <= ZONE1_DICT_COL_MAX);
            if fits_zone1 {
                zone1_candidates.push(Zone1Candidate::Scalar {
                    col_path: col_path.clone(),
                    codec,
                    compressed,
                    uncompressed_len,
                    has_msg_eq_raw,
                    has_uid_eq_id,
                    has_time_eq_event_time,
                    is_poly: col_data.json_types.is_some(),
                });
            } else if codec == ColumnCodec::HexZstd
                || (compressed.len() > ZONE2_HIGH_ENTROPY_BPR * s_rows
                    && compressed.len() * 5 > uncompressed_len as usize)
            {
                zone2_scalars.push(col_path.clone());
            } else {
                if num_sbs == 1 && (fast_l1 || col_data.dtype() != ColumnDtype::String) {
                    z3_precompressed_sb0
                        .insert(col_path.clone(), (codec, uncompressed_len, compressed));
                }
                zone3_scalars.push(col_path.clone());
            }
        }

        // Classify array leaves into Zone 1 candidates vs Zone 2 (`HexZstd`/high-entropy) vs Zone 3.
        for (arr_path, arr_stripe) in &encoded.arrays {
            all_array_paths.insert(arr_path.clone());
            for (child_path, leaf_col) in &arr_stripe.columns {
                let full_hint = format!("{arr_path}.{child_path}");
                if num_sbs > 1 {
                    if let ColumnValues::String(vals) = &leaf_col.values {
                        let raw_str_bytes: usize = vals.iter().map(|s| s.len()).sum();
                        if raw_str_bytes > 96 * 1024 {
                            let sb0_r1 = sb_size.min(s_rows);
                            let (e0, e1) =
                                follow_level_offsets_range(&arr_stripe.level_offsets, 0, sb0_r1);
                            if e1 > e0 {
                                let sb0_sub = leaf_col.slice(e0..e1);
                                let (sb0_codec, sb0_comp, sb0_uncomp) = compress_column_with_mode(
                                    &full_hint,
                                    &sb0_sub,
                                    None,
                                    cfg.zstd_level,
                                    fast_l1,
                                )?;
                                let sb0_exceeds = sb0_comp.len() > ZONE1_DICT_COL_MAX
                                    || (sb0_comp.len() > ZONE1_SINGLE_COL_MAX
                                        && matches!(
                                            sb0_codec,
                                            ColumnCodec::HexZstd | ColumnCodec::Ipv4Zstd
                                        ));
                                if sb0_exceeds {
                                    if sb0_codec == ColumnCodec::HexZstd
                                        || (sb0_comp.len() > ZONE2_HIGH_ENTROPY_BPR * sb0_r1
                                            && sb0_comp.len() * 5 > sb0_uncomp as usize)
                                    {
                                        zone2_arr_leaves
                                            .push((arr_path.clone(), child_path.clone()));
                                    } else {
                                        if fast_l1 {
                                            z3_precompressed_arr_sb0.insert(
                                                (arr_path.clone(), child_path.clone()),
                                                (sb0_codec, sb0_uncomp, sb0_comp),
                                            );
                                        }
                                        zone3_arr_leaves
                                            .push((arr_path.clone(), child_path.clone()));
                                    }
                                    continue;
                                }
                            }
                        }
                    }
                }
                let (codec, compressed, uncompressed_len) =
                    compress_column_with_mode(&full_hint, leaf_col, None, cfg.zstd_level, fast_l1)?;
                let fits_zone1 = compressed.len() <= ZONE1_SINGLE_COL_MAX
                    || (codec == ColumnCodec::DictZstdStrings
                        && compressed.len() <= ZONE1_DICT_COL_MAX);
                if fits_zone1 {
                    zone1_candidates.push(Zone1Candidate::ArrLeaf {
                        arr_path: arr_path.clone(),
                        child_path: child_path.clone(),
                        codec,
                        compressed,
                        uncompressed_len,
                        is_poly: leaf_col.json_types.is_some(),
                    });
                } else if codec == ColumnCodec::HexZstd
                    || (compressed.len() > ZONE2_HIGH_ENTROPY_BPR * s_rows
                        && compressed.len() * 5 > uncompressed_len as usize)
                {
                    zone2_arr_leaves.push((arr_path.clone(), child_path.clone()));
                } else {
                    if num_sbs == 1 && (fast_l1 || leaf_col.dtype() != ColumnDtype::String) {
                        z3_precompressed_arr_sb0.insert(
                            (arr_path.clone(), child_path.clone()),
                            (codec, uncompressed_len, compressed),
                        );
                    }
                    zone3_arr_leaves.push((arr_path.clone(), child_path.clone()));
                }
            }
        }

        // Greedy smallest-first packing into Zone 1 capped at `ZONE1_BUDGET_BYTES` (`32 KiB`)!
        zone1_candidates.sort_by_key(|c| c.comp_len());
        let mut zone1_scalars: Vec<(
            String,
            ColumnCodec,
            Vec<u8>,
            u32,
            bool,
            bool,
            bool,
            bool,
            Vec<String>,
        )> = Vec::new();
        let mut zone1_arr_leaves: BTreeMap<
            String,
            Vec<(String, ColumnCodec, Vec<u8>, u32, bool)>,
        > = BTreeMap::new();
        let mut zone1_used_bytes = 0usize;
        for (col_path, codec, compressed, uncompressed_len, ref_cols) in zone1_pinned_elisions {
            zone1_used_bytes = zone1_used_bytes.saturating_add(compressed.len());
            zone1_scalars.push((
                col_path,
                codec,
                compressed,
                uncompressed_len,
                false,
                false,
                false,
                false,
                ref_cols,
            ));
        }

        for cand in zone1_candidates {
            let clen = cand.comp_len();
            if zone1_used_bytes + clen <= ZONE1_BUDGET_BYTES {
                zone1_used_bytes += clen;
                match cand {
                    Zone1Candidate::Scalar {
                        col_path,
                        codec,
                        compressed,
                        uncompressed_len,
                        has_msg_eq_raw,
                        has_uid_eq_id,
                        has_time_eq_event_time,
                        is_poly,
                    } => zone1_scalars.push((
                        col_path,
                        codec,
                        compressed,
                        uncompressed_len,
                        has_msg_eq_raw,
                        has_uid_eq_id,
                        has_time_eq_event_time,
                        is_poly,
                        Vec::new(),
                    )),
                    Zone1Candidate::ArrLeaf {
                        arr_path,
                        child_path,
                        codec,
                        compressed,
                        uncompressed_len,
                        is_poly,
                    } => zone1_arr_leaves.entry(arr_path).or_default().push((
                        child_path,
                        codec,
                        compressed,
                        uncompressed_len,
                        is_poly,
                    )),
                }
            } else {
                match cand {
                    Zone1Candidate::Scalar {
                        col_path,
                        codec,
                        compressed,
                        uncompressed_len,
                        ..
                    } => {
                        if codec == ColumnCodec::HexZstd {
                            zone2_scalars.push(col_path);
                        } else {
                            if num_sbs == 1
                                && (fast_l1
                                    || encoded.scalar_columns[&col_path].dtype()
                                        != ColumnDtype::String)
                            {
                                z3_precompressed_sb0.insert(
                                    col_path.clone(),
                                    (codec, uncompressed_len, compressed),
                                );
                            }
                            zone3_scalars.push(col_path);
                        }
                    }
                    Zone1Candidate::ArrLeaf {
                        arr_path,
                        child_path,
                        codec,
                        compressed,
                        uncompressed_len,
                        ..
                    } => {
                        if codec == ColumnCodec::HexZstd {
                            zone2_arr_leaves.push((arr_path, child_path));
                        } else {
                            if num_sbs == 1
                                && (fast_l1
                                    || encoded.arrays[&arr_path].columns[&child_path].dtype()
                                        != ColumnDtype::String)
                            {
                                z3_precompressed_arr_sb0.insert(
                                    (arr_path.clone(), child_path.clone()),
                                    (codec, uncompressed_len, compressed),
                                );
                            }
                            zone3_arr_leaves.push((arr_path, child_path));
                        }
                    }
                }
            }
        }

        // --- WRITE ZONE 0: Contiguous Hunt FSST columns (shared FSST table, adaptive 2,048-row
        //     super-chunks if `<= 14 KiB/sb` else 256-row mini-chunks, gap == 0 -> H4 = 1 GET!) ---
        for col_path in &zone0_hunt_cols {
            let col_data = &encoded.scalar_columns[col_path];
            let col_start = sink.pos();
            let mut max_uncomp = 0u32;

            let shared_fsst = if !fast_l1 {
                if let ColumnValues::String(vals) = &col_data.values {
                    let total_bytes: usize = vals.iter().map(|s| s.len()).sum();
                    let non_empty = vals.iter().filter(|s| !s.is_empty()).count();
                    if total_bytes >= 256 && non_empty >= 8 {
                        let sample: Vec<&[u8]> = vals
                            .iter()
                            .filter(|s| !s.is_empty())
                            .map(|s| s.as_bytes())
                            .collect();
                        let comp = FsstCompressor::train(&sample);
                        let tbl = serialize_fsst_table(&comp);
                        Some((comp, tbl))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let fsst_sym_table = shared_fsst
                .as_ref()
                .map(|(_, tbl)| tbl.clone())
                .unwrap_or_default();

            // Probe the first 2,048-row super-chunk: if compressed size <= 14 KiB (normal
            // compressible cmd_lines/URLs), keep 4 × 2,048-row super-chunks for near-full-stripe
            // compression + 8× smaller footer; if > 14 KiB (high-entropy random nonces per row),
            // drop to 32 × 256-row mini-chunks so bare-UUIDv8 point-fetches stay tiny!
            let (sb0_codec, sb0_raw_len, sb0_comp) =
                if let Some((c, u, comp)) = zone0_precompressed_sb0.remove(col_path) {
                    (c, u as usize, comp)
                } else {
                    let sb0_r1 = sb_size.min(s_rows);
                    let sb0_sub = col_data.slice(0..sb0_r1);
                    let (c, sb0_raw) =
                        if let (Some((ref comp, _)), ColumnValues::String(ref sub_vals)) =
                            (&shared_fsst, &sb0_sub.values)
                        {
                            let body = encode_fsst_strings_body(&sb0_sub.presence, sub_vals, comp);
                            (
                                ColumnCodec::FsstZstd,
                                wrap_poly_raw(body, sb0_sub.json_types.as_deref()),
                            )
                        } else {
                            encode_column_uncompressed_with_mode(
                                col_path,
                                &sb0_sub,
                                None,
                                bulk_zstd_level,
                                fast_l1,
                            )?
                        };
                    let comp = crate::storage::zstd_pool::compress(&sb0_raw, bulk_zstd_level)?;
                    (c, sb0_raw.len(), comp)
                };
            let use_super = fast_l1 || sb0_comp.len() <= ZONE0_SUPER_MAX_COMP_BYTES;
            let mut sb0_comp_opt = Some(sb0_comp);

            let (chunk_cnt, chunk_span) = if use_super {
                (num_sbs, sb_size)
            } else {
                (num_mbs, mb_size)
            };

            let mut mchunks = Vec::with_capacity(chunk_cnt);
            let mut any_fsst = false;
            let mut first_codec = ColumnCodec::ZstdStrings;

            for ci in 0..chunk_cnt {
                let r0 = ci * chunk_span;
                let r1 = ((ci + 1) * chunk_span).min(s_rows);
                let (codec, uncomp, compressed) = if use_super && ci == 0 {
                    let u = ensure_chunk_within_cap("Zone0SuperChunk", sb0_raw_len)?;
                    (sb0_codec, u, sb0_comp_opt.take().expect("sb0_comp used once"))
                } else {
                    let sub = col_data.slice(r0..r1);
                    let (c, raw_body) =
                        if let (Some((ref comp, _)), ColumnValues::String(ref sub_vals)) =
                            (&shared_fsst, &sub.values)
                        {
                            let body =
                                encode_fsst_strings_body(&sub.presence, sub_vals, comp);
                            (
                                ColumnCodec::FsstZstd,
                                wrap_poly_raw(body, sub.json_types.as_deref()),
                            )
                        } else {
                            encode_column_uncompressed_with_mode(
                                col_path,
                                &sub,
                                None,
                                bulk_zstd_level,
                                fast_l1,
                            )?
                        };
                    let u = ensure_chunk_within_cap("Zone0Chunk", raw_body.len())?;
                    let comp_bytes = crate::storage::zstd_pool::compress(&raw_body, bulk_zstd_level)?;
                    (c, u, comp_bytes)
                };
                if ci == 0 {
                    first_codec = codec;
                }
                if codec == ColumnCodec::FsstZstd {
                    any_fsst = true;
                }
                let off = sink.pos();
                let len = compressed.len() as u32;
                let mc_xxh3 = if len > 0 { Some(xxh3_64(&compressed)) } else { None };
                sink.write_bytes(&compressed)?;
                max_uncomp = max_uncomp.max(uncomp);
                mchunks.push(MiniChunkMeta {
                    codec,
                    offset: off,
                    len,
                    uncompressed_len: uncomp,
                    row_count: (r1 - r0) as u32,
                    uses_stripe_dict: false,
                    xxh3_64: mc_xxh3,
                });
            }
            let total_len = (sink.pos() - col_start) as u32;
            let summary_codec = if any_fsst {
                ColumnCodec::FsstZstd
            } else {
                first_codec
            };
            if summary_codec == ColumnCodec::FsstZstd {
                sec_hunt_fsst += total_len as u64;
            } else {
                sec_typed_cols += total_len as u64;
            }
            let all_ipv4 = summary_codec == ColumnCodec::Ipv4Zstd
                && mchunks
                    .iter()
                    .all(|m| m.len == 0 || m.codec == ColumnCodec::Ipv4Zstd);
            let zm = compute_column_zone_map_for_path(col_path.as_str(), col_data, all_ipv4);
            col_dirs.insert(
                col_path.clone(),
                ColumnChunkMeta {
                    codec: summary_codec,
                    dtype: col_data.dtype(),
                    offset: col_start,
                    len: total_len,
                    uncompressed_len: max_uncomp,
                    has_msg_eq_raw: false,
                    has_uid_eq_id: false,
                    has_time_eq_event_time: false,
                    is_polymorphic: col_data.json_types.is_some(),
                    mini_chunks: mchunks,
                    fsst_sym_table,
                    col_zstd_dict: Vec::new(),
                    is_super_chunked: use_super,
                    xxh3_64: None,
                    min_u64: zm.min_u64,
                    max_u64: zm.max_u64,
                    small_int_mask: zm.small_int_mask,
                    null_count: zm.null_count,
                    ref_columns: Vec::new(),
                },
            );
        }

        // --- WRITE ZONE 0b: Contiguous Greedy `SkeletonRefZstd`-Eligible `raw_data` &
        //     non-`msg_eq_raw` `message` (`P1-A`: `gap == 0` between adjacent chunks -> 1 GET on
        //     full-stripe scans; independent of stripe `mb_size = 256` / `sb_size = 2,048`!) ---
        for col_path in &zone0_skel_cols {
            let col_data = &encoded.scalar_columns[col_path];
            let col_start = sink.pos();
            let greedy_ranges = plan_skeleton_greedy_chunks(
                col_data,
                s_rows,
                skel_max_rows,
                skel_max_input_bytes,
            );
            if greedy_ranges.len() <= 1 {
                let (codec, compressed, uncompressed_len, ref_columns) =
                    if let Some(v2710) = try_encode_v2710_slice(
                        col_path,
                        col_data,
                        0..s_rows,
                        None,
                        bulk_zstd_level,
                        cfg.zstd_level,
                        col_ref_lookup.as_ref(),
                        &skel_cfg,
                        skel_max_input_bytes,
                        skel_max_rows,
                    )? {
                        v2710
                    } else {
                        let (c, b, u) = compress_column_with_mode(
                            col_path,
                            col_data,
                            None,
                            bulk_zstd_level,
                            fast_l1,
                        )?;
                        (c, b, u, Vec::new())
                    };
                let len = compressed.len() as u32;
                let chunk_xxh3 = if len > 0 { Some(xxh3_64(&compressed)) } else { None };
                sink.write_bytes(&compressed)?;
                sec_bulk_text += len as u64;
                let zm = compute_column_zone_map_for_path(col_path.as_str(), col_data, false);
                col_dirs.insert(
                    col_path.clone(),
                    ColumnChunkMeta {
                        codec,
                        dtype: col_data.dtype(),
                        offset: col_start,
                        len,
                        uncompressed_len,
                        has_msg_eq_raw: false,
                        has_uid_eq_id: false,
                        has_time_eq_event_time: false,
                        is_polymorphic: false,
                        mini_chunks: Vec::new(),
                        fsst_sym_table: Vec::new(),
                        col_zstd_dict: Vec::new(),
                        is_super_chunked: false,
                        xxh3_64: chunk_xxh3,
                        min_u64: zm.min_u64,
                        max_u64: zm.max_u64,
                        small_int_mask: zm.small_int_mask,
                        null_count: zm.null_count,
                        ref_columns,
                    },
                );
            } else {
                let mut mchunks = Vec::with_capacity(greedy_ranges.len());
                let mut max_uncomp = 0u32;
                let mut ref_columns: Vec<String> = Vec::new();
                for (r0, r1) in greedy_ranges {
                    let (c_codec, c_comp, c_uncomp) =
                        if let Some((v_codec, v_comp, v_uncomp, v_refs)) = try_encode_v2710_slice(
                            col_path,
                            col_data,
                            r0..r1,
                            None,
                            bulk_zstd_level,
                            cfg.zstd_level,
                            col_ref_lookup.as_ref(),
                            &skel_cfg,
                            skel_max_input_bytes,
                            skel_max_rows,
                        )? {
                            for r in v_refs {
                                if !ref_columns.contains(&r) {
                                    ref_columns.push(r);
                                }
                            }
                            (v_codec, v_comp, v_uncomp)
                        } else {
                            let sub = col_data.slice(r0..r1);
                            let (c, raw_body) = encode_column_uncompressed_with_mode(
                                col_path,
                                &sub,
                                None,
                                bulk_zstd_level,
                                fast_l1,
                            )?;
                            let u = ensure_chunk_within_cap("Zone0SkelChunk", raw_body.len())?;
                            let comp =
                                crate::storage::zstd_pool::compress(&raw_body, bulk_zstd_level)?;
                            (c, comp, u)
                        };
                    let off = sink.pos();
                    let len = c_comp.len() as u32;
                    let mc_xxh3 = if len > 0 { Some(xxh3_64(&c_comp)) } else { None };
                    sink.write_bytes(&c_comp)?;
                    max_uncomp = max_uncomp.max(c_uncomp);
                    mchunks.push(MiniChunkMeta {
                        codec: c_codec,
                        offset: off,
                        len,
                        uncompressed_len: c_uncomp,
                        row_count: (r1 - r0) as u32,
                        uses_stripe_dict: false,
                        xxh3_64: mc_xxh3,
                    });
                }
                let total_len = (sink.pos() - col_start) as u32;
                sec_bulk_text += total_len as u64;
                let summary_codec = mchunks
                    .iter()
                    .find(|m| m.codec == ColumnCodec::SkeletonRefZstd)
                    .or_else(|| mchunks.first())
                    .map(|m| m.codec)
                    .unwrap_or(ColumnCodec::ZstdStrings);
                let zm = compute_column_zone_map_for_path(col_path.as_str(), col_data, false);
                col_dirs.insert(
                    col_path.clone(),
                    ColumnChunkMeta {
                        codec: summary_codec,
                        dtype: col_data.dtype(),
                        offset: col_start,
                        len: total_len,
                        uncompressed_len: max_uncomp,
                        has_msg_eq_raw: false,
                        has_uid_eq_id: false,
                        has_time_eq_event_time: false,
                        is_polymorphic: false,
                        mini_chunks: mchunks,
                        fsst_sym_table: Vec::new(),
                        col_zstd_dict: Vec::new(),
                        is_super_chunked: false,
                        xxh3_64: None,
                        min_u64: zm.min_u64,
                        max_u64: zm.max_u64,
                        small_int_mask: zm.small_int_mask,
                        null_count: zm.null_count,
                        ref_columns,
                    },
                );
            }
        }

        // --- WRITE ZONE 1: Compact Stripe Columns (`<= 32 KiB`) + Array Offsets + Compact Leaves ---
        compact_offset = sink.pos();
        for (
            col_path,
            codec,
            compressed,
            uncompressed_len,
            has_msg_eq_raw,
            has_uid_eq_id,
            has_time_eq_event_time,
            is_poly,
            ref_columns,
        ) in zone1_scalars
        {
            let col_data = &encoded.scalar_columns[&col_path];
            let is_bulk = col_path == "message"
                || col_path == "raw_data"
                || col_path == UNMAPPED_TAIL_COLUMN;
            let offset = sink.pos();
            let len = compressed.len() as u32;
            let chunk_xxh3 = Some(xxh3_64(&compressed));
            sink.write_bytes(&compressed)?;
            if is_bulk {
                sec_bulk_text += len as u64;
            } else {
                sec_typed_cols += len as u64;
            }
            let mut zm = compute_column_zone_map_for_path(
                col_path.as_str(),
                col_data,
                codec == ColumnCodec::Ipv4Zstd,
            );
            if col_path == "metadata.uid"
                && all_uid_eq_id
                && has_uid_eq_id
                && zm.small_int_mask.is_none()
                && !is_poly
            {
                zm.small_int_mask = Some(ALL_UID_EQ_ID_MARK);
            }
            col_dirs.insert(
                col_path,
                ColumnChunkMeta {
                    codec,
                    dtype: col_data.dtype(),
                    offset,
                    len,
                    uncompressed_len,
                    has_msg_eq_raw,
                    has_uid_eq_id,
                    has_time_eq_event_time,
                    is_polymorphic: is_poly,
                    mini_chunks: Vec::new(),
                    fsst_sym_table: Vec::new(),
                    col_zstd_dict: Vec::new(),
                    is_super_chunked: false,
                    xxh3_64: chunk_xxh3,
                    min_u64: zm.min_u64,
                    max_u64: zm.max_u64,
                    small_int_mask: zm.small_int_mask,
                    null_count: zm.null_count,
                    ref_columns,
                },
            );
        }

        for (arr_path, arr_stripe) in &encoded.arrays {
            let mut level_offset_chunks = Vec::with_capacity(arr_stripe.level_offsets.len());
            for offs in &arr_stripe.level_offsets {
                let (compressed, uncompressed_len) =
                    compress_u32_offsets(offs, cfg.zstd_level)?;
                let offset = sink.pos();
                let len = compressed.len() as u32;
                let chunk_xxh3 = Some(xxh3_64(&compressed));
                sink.write_bytes(&compressed)?;
                sec_typed_cols += len as u64;
                level_offset_chunks.push(ColumnChunkMeta {
                    codec: ColumnCodec::ZstdBinary,
                    dtype: ColumnDtype::UInt64,
                    offset,
                    len,
                    uncompressed_len,
                    has_msg_eq_raw: false,
                    has_uid_eq_id: false,
                    has_time_eq_event_time: false,
                    is_polymorphic: false,
                    mini_chunks: Vec::new(),
                    fsst_sym_table: Vec::new(),
                    col_zstd_dict: Vec::new(),
                    is_super_chunked: false,
                    xxh3_64: chunk_xxh3,
                    min_u64: None,
                    max_u64: None,
                    small_int_mask: None,
                    null_count: None,
                    ref_columns: Vec::new(),
                });
            }
            let mut leaf_dirs = BTreeMap::new();
            if let Some(compact_leaves) = zone1_arr_leaves.remove(arr_path) {
                for (child_path, codec, compressed, uncompressed_len, is_poly) in
                    compact_leaves
                {
                    let leaf_col = &arr_stripe.columns[&child_path];
                    let offset = sink.pos();
                    let len = compressed.len() as u32;
                    let chunk_xxh3 = Some(xxh3_64(&compressed));
                    sink.write_bytes(&compressed)?;
                    sec_array_leaves += len as u64;
                    leaf_dirs.insert(
                        child_path,
                        ColumnChunkMeta {
                            codec,
                            dtype: leaf_col.dtype(),
                            offset,
                            len,
                            uncompressed_len,
                            has_msg_eq_raw: false,
                            has_uid_eq_id: false,
                            has_time_eq_event_time: false,
                            is_polymorphic: is_poly,
                            mini_chunks: Vec::new(),
                            fsst_sym_table: Vec::new(),
                            col_zstd_dict: Vec::new(),
                            is_super_chunked: false,
                            xxh3_64: chunk_xxh3,
                            min_u64: None,
                            max_u64: None,
                            small_int_mask: None,
                            null_count: None,
                            ref_columns: Vec::new(),
                        },
                    );
                }
            }
            arr_dirs.insert(
                arr_path.clone(),
                ArrayDirectory {
                    array_path: arr_path.clone(),
                    level_offset_chunks,
                    columns: leaf_dirs,
                },
            );
        }
        compact_len = (sink.pos() - compact_offset) as u32;

        // --- WRITE ZONE 2: PAX-256 Mini-Blocks (`mb = 0..num_mbs`: `_id` + high-entropy cols) ---
        let z2_scalar_hints: Vec<Option<ColumnCodec>> = zone2_scalars
            .iter()
            .map(|col_path| -> Result<Option<ColumnCodec>> {
                let col_data = &encoded.scalar_columns[col_path];
                if col_data.dtype() != ColumnDtype::String
                    || fast_l1
                    || (use_v2710_codecs
                        && col_data.json_types.is_none()
                        && (col_path == "raw_data"
                            || (col_path == "message" && msg_eq_raw_bitmap.is_none())))
                {
                    return Ok(None);
                }
                let is_bulk = col_path == "message"
                    || col_path == "raw_data"
                    || col_path == UNMAPPED_TAIL_COLUMN;
                let col_zstd = if is_bulk { bulk_zstd_level } else { cfg.zstd_level };
                let r0 = 0usize;
                let r1 = mb_size.min(s_rows);
                let sub = col_data.slice(r0..r1);
                let sub_dedup = if col_path == "message" {
                    msg_eq_raw_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                } else if col_path == "metadata.uid" {
                    uid_eq_id_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                } else if col_path == "time" {
                    time_eq_event_time_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                } else {
                    None
                };
                let (pref, _) = pick_best_miniblock_string_plan(
                    col_path,
                    &sub,
                    sub_dedup.as_ref(),
                    col_zstd,
                    None,
                )?;
                Ok(Some(pref))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut z2_scalar_chunks: Vec<Vec<MiniChunkMeta>> = (0..zone2_scalars.len())
            .map(|_| Vec::with_capacity(num_mbs))
            .collect();
        let mut z2_scalar_ref_cols: Vec<Vec<String>> = (0..zone2_scalars.len())
            .map(|_| Vec::new())
            .collect();
        let mut z2_arr_chunks: Vec<Vec<MiniChunkMeta>> = (0..zone2_arr_leaves.len())
            .map(|_| Vec::with_capacity(num_mbs))
            .collect();
        let need_mb_id_filter =
            num_mbs > 1 && (s_stids.len() > 1 || stripe_opts.cold_domain_sort);

        for mb in 0..num_mbs {
            let r0 = mb * mb_size;
            let r1 = ((mb + 1) * mb_size).min(s_rows);
            let mb_rows = r1 - r0;
            let mb_offset = sink.pos();

            let mut mb_id_ranges: Vec<(u16, u32, u32, [u8; 16], [u8; 16])> = Vec::new();
            for rel_r in 0..mb_rows {
                let rec = slice_refs[r0 + rel_r];
                match mb_id_ranges.last_mut() {
                    Some(last) if last.0 == rec.source_type_id => {
                        last.2 = (rel_r + 1) as u32;
                        if rec.id < last.3 {
                            last.3 = rec.id;
                        }
                        if rec.id > last.4 {
                            last.4 = rec.id;
                        }
                    }
                    _ => {
                        mb_id_ranges.push((
                            rec.source_type_id,
                            rel_r as u32,
                            (rel_r + 1) as u32,
                            rec.id,
                            rec.id,
                        ));
                    }
                }
            }
            let mb_id_filter_bytes = if need_mb_id_filter {
                FuseFilter::build(stripe_id_hashes[r0..r1].to_vec()).to_bytes()
            } else {
                Vec::new()
            };

            for (ci, col_path) in zone2_scalars.iter().enumerate() {
                let col_data = &encoded.scalar_columns[col_path];
                let is_bulk = col_path == "message"
                    || col_path == "raw_data"
                    || col_path == UNMAPPED_TAIL_COLUMN;
                let col_zstd = if is_bulk || col_data.dtype() == ColumnDtype::String {
                    bulk_zstd_level
                } else {
                    cfg.zstd_level
                };
                let (codec, uncomp, compressed) = if let Some(pre) = (mb == 0)
                    .then(|| z2_precompressed_mb0.remove(col_path))
                    .flatten()
                {
                    pre
                } else {
                    let sub_dedup = if col_path == "message" {
                        msg_eq_raw_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                    } else if col_path == "metadata.uid" {
                        uid_eq_id_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                    } else if col_path == "time" {
                        time_eq_event_time_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                    } else {
                        None
                    };
                    if let Some((v_codec, v_comp, v_uncomp, v_refs)) = if use_v2710_codecs {
                        try_encode_v2710_slice(
                            col_path,
                            col_data,
                            r0..r1,
                            sub_dedup.as_ref(),
                            col_zstd,
                            cfg.zstd_level,
                            col_ref_lookup.as_ref(),
                            &skel_cfg,
                            skel_max_input_bytes,
                            skel_max_rows,
                        )?
                    } else {
                        None
                    } {
                        for r in v_refs {
                            if !z2_scalar_ref_cols[ci].contains(&r) {
                                z2_scalar_ref_cols[ci].push(r);
                            }
                        }
                        (v_codec, v_uncomp, v_comp)
                    } else {
                        let sub = col_data.slice(r0..r1);
                        let (codec, raw_body) = if let Some(pref) = z2_scalar_hints[ci] {
                            encode_column_uncompressed_with_hint(
                                col_path,
                                &sub,
                                sub_dedup.as_ref(),
                                pref,
                                col_zstd,
                            )?
                        } else {
                            encode_column_uncompressed_with_mode(
                                col_path,
                                &sub,
                                sub_dedup.as_ref(),
                                col_zstd,
                                fast_l1,
                            )?
                        };
                        let uncomp = ensure_chunk_within_cap("Zone2ScalarChunk", raw_body.len())?;
                        let compressed = crate::storage::zstd_pool::compress(&raw_body, col_zstd)?;
                        (codec, uncomp, compressed)
                    }
                };
                let off = sink.pos();
                let len = compressed.len() as u32;
                let mc_xxh3 = if len > 0 { Some(xxh3_64(&compressed)) } else { None };
                sink.write_bytes(&compressed)?;

                if col_path == COL_ID {
                    sec_id_col += len as u64;
                } else if is_bulk {
                    sec_bulk_text += len as u64;
                } else {
                    sec_typed_cols += len as u64;
                }

                z2_scalar_chunks[ci].push(MiniChunkMeta {
                    codec,
                    offset: off,
                    len,
                    uncompressed_len: uncomp,
                    row_count: mb_rows as u32,
                    uses_stripe_dict: false,
                    xxh3_64: mc_xxh3,
                });
            }

            for (ai, (arr_path, child_path)) in zone2_arr_leaves.iter().enumerate() {
                let arr_stripe = &encoded.arrays[arr_path];
                let leaf_col = &arr_stripe.columns[child_path];
                let (e0, e1) = follow_level_offsets_range(&arr_stripe.level_offsets, r0, r1);
                let (codec, off, len, uncomp, elem_cnt, mc_xxh3) = if e1 > e0 {
                    let full_hint = format!("{arr_path}.{child_path}");
                    let sub = leaf_col.slice(e0..e1);
                    let (codec, raw_body) = encode_column_uncompressed_with_mode(
                        &full_hint,
                        &sub,
                        None,
                        cfg.zstd_level,
                        fast_l1,
                    )?;
                    let uncomp = ensure_chunk_within_cap("Zone2ArrChunk", raw_body.len())?;
                    let compressed = crate::storage::zstd_pool::compress(&raw_body, cfg.zstd_level)?;
                    let off = sink.pos();
                    let len = compressed.len() as u32;
                    let h = if len > 0 { Some(xxh3_64(&compressed)) } else { None };
                    sink.write_bytes(&compressed)?;
                    sec_array_leaves += len as u64;
                    (codec, off, len, uncomp, (e1 - e0) as u32, h)
                } else {
                    (ColumnCodec::ZstdBinary, sink.pos(), 0u32, 0u32, 0u32, None)
                };
                z2_arr_chunks[ai].push(MiniChunkMeta {
                    codec,
                    offset: off,
                    len,
                    uncompressed_len: uncomp,
                    row_count: elem_cnt,
                    uses_stripe_dict: false,
                    xxh3_64: mc_xxh3,
                });
            }

            let mb_len = (sink.pos() - mb_offset) as u32;
            mini_blocks.push(MiniBlockDir {
                row_start: r0 as u32,
                row_count: mb_rows as u32,
                data_offset: mb_offset,
                data_len: mb_len,
                id_ranges: mb_id_ranges,
                id_filter_bytes: mb_id_filter_bytes,
            });
        }

        // --- WRITE ZONE 3: PAX-2048 Super-Blocks (`sb = 0..num_sbs`: compressible bulk + typed) ---
        let z3_scalar_hints: Vec<Option<ColumnCodec>> = zone3_scalars
            .iter()
            .map(|col_path| -> Result<Option<ColumnCodec>> {
                let col_data = &encoded.scalar_columns[col_path];
                if col_data.dtype() != ColumnDtype::String
                    || fast_l1
                    || (use_v2710_codecs
                        && col_data.json_types.is_none()
                        && (col_path == "raw_data"
                            || (col_path == "message" && msg_eq_raw_bitmap.is_none())))
                {
                    return Ok(None);
                }
                let probe_sb = (0..num_sbs)
                    .max_by_key(|&sb| {
                        let r0 = sb * sb_size;
                        let r1 = ((sb + 1) * sb_size).min(s_rows);
                        if let ColumnValues::String(v) = &col_data.values {
                            v[r0..r1].iter().map(|s| s.len()).sum::<usize>()
                        } else {
                            0
                        }
                    })
                    .unwrap_or(0);
                let r0 = probe_sb * sb_size;
                let r1 = ((probe_sb + 1) * sb_size).min(s_rows);
                let sub = col_data.slice(r0..r1);
                let sub_dedup = if col_path == "message" {
                    msg_eq_raw_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                } else if col_path == "metadata.uid" {
                    uid_eq_id_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                } else if col_path == "time" {
                    time_eq_event_time_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                } else {
                    None
                };
                let (pref, _) = pick_best_miniblock_string_plan(
                    col_path,
                    &sub,
                    sub_dedup.as_ref(),
                    bulk_zstd_level,
                    None,
                )?;
                Ok(Some(pref))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut z3_scalar_chunks: Vec<Vec<MiniChunkMeta>> = (0..zone3_scalars.len())
            .map(|_| Vec::with_capacity(num_sbs))
            .collect();
        let mut z3_scalar_ref_cols: Vec<Vec<String>> = (0..zone3_scalars.len())
            .map(|_| Vec::new())
            .collect();
        let mut z3_arr_chunks: Vec<Vec<MiniChunkMeta>> = (0..zone3_arr_leaves.len())
            .map(|_| Vec::with_capacity(num_sbs))
            .collect();

        for sb in 0..num_sbs {
            let r0 = sb * sb_size;
            let r1 = ((sb + 1) * sb_size).min(s_rows);
            let sb_rows = r1 - r0;
            let sb_offset = sink.pos();

            for (ci, col_path) in zone3_scalars.iter().enumerate() {
                let col_data = &encoded.scalar_columns[col_path];
                let is_bulk = col_path == "message"
                    || col_path == "raw_data"
                    || col_path == UNMAPPED_TAIL_COLUMN;
                let col_zstd = if is_bulk || col_data.dtype() == ColumnDtype::String {
                    bulk_zstd_level
                } else {
                    cfg.zstd_level
                };
                let (codec, uncomp, compressed) = if let Some(pre) = (sb == 0)
                    .then(|| z3_precompressed_sb0.remove(col_path))
                    .flatten()
                {
                    pre
                } else {
                    let sub_dedup = if col_path == "message" {
                        msg_eq_raw_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                    } else if col_path == "metadata.uid" {
                        uid_eq_id_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                    } else if col_path == "time" {
                        time_eq_event_time_bitmap.as_ref().map(|bm| bm.slice(r0..r1))
                    } else {
                        None
                    };
                    if let Some((v_codec, v_comp, v_uncomp, v_refs)) = if use_v2710_codecs {
                        try_encode_v2710_slice(
                            col_path,
                            col_data,
                            r0..r1,
                            sub_dedup.as_ref(),
                            col_zstd,
                            cfg.zstd_level,
                            col_ref_lookup.as_ref(),
                            &skel_cfg,
                            skel_max_input_bytes,
                            skel_max_rows,
                        )?
                    } else {
                        None
                    } {
                        for r in v_refs {
                            if !z3_scalar_ref_cols[ci].contains(&r) {
                                z3_scalar_ref_cols[ci].push(r);
                            }
                        }
                        (v_codec, v_uncomp, v_comp)
                    } else {
                        let sub = col_data.slice(r0..r1);
                        let (codec, raw_body) = if let Some(pref) = z3_scalar_hints[ci] {
                            encode_column_uncompressed_with_hint(
                                col_path,
                                &sub,
                                sub_dedup.as_ref(),
                                pref,
                                col_zstd,
                            )?
                        } else {
                            encode_column_uncompressed_with_mode(
                                col_path,
                                &sub,
                                sub_dedup.as_ref(),
                                col_zstd,
                                fast_l1,
                            )?
                        };
                        let uncomp = ensure_chunk_within_cap("Zone2ScalarChunk", raw_body.len())?;
                        let compressed = crate::storage::zstd_pool::compress(&raw_body, col_zstd)?;
                        (codec, uncomp, compressed)
                    }
                };
                let off = sink.pos();
                let len = compressed.len() as u32;
                let mc_xxh3 = if len > 0 { Some(xxh3_64(&compressed)) } else { None };
                sink.write_bytes(&compressed)?;

                if is_bulk {
                    sec_bulk_text += len as u64;
                } else {
                    sec_typed_cols += len as u64;
                }

                z3_scalar_chunks[ci].push(MiniChunkMeta {
                    codec,
                    offset: off,
                    len,
                    uncompressed_len: uncomp,
                    row_count: sb_rows as u32,
                    uses_stripe_dict: false,
                    xxh3_64: mc_xxh3,
                });
            }

            for (ai, (arr_path, child_path)) in zone3_arr_leaves.iter().enumerate() {
                let arr_stripe = &encoded.arrays[arr_path];
                let leaf_col = &arr_stripe.columns[child_path];
                let (e0, e1) = follow_level_offsets_range(&arr_stripe.level_offsets, r0, r1);
                let (codec, off, len, uncomp, elem_cnt, mc_xxh3) = if e1 > e0 {
                    let (codec, uncomp, compressed) = if let Some(pre) = (sb == 0)
                        .then(|| {
                            z3_precompressed_arr_sb0
                                .remove(&(arr_path.clone(), child_path.clone()))
                        })
                        .flatten()
                    {
                        pre
                    } else {
                        let full_hint = format!("{arr_path}.{child_path}");
                        let sub = leaf_col.slice(e0..e1);
                        let col_zstd = if leaf_col.dtype() == ColumnDtype::String {
                            bulk_zstd_level
                        } else {
                            cfg.zstd_level
                        };
                        let (codec, raw_body) = encode_column_uncompressed_with_mode(
                            &full_hint,
                            &sub,
                            None,
                            col_zstd,
                            fast_l1,
                        )?;
                        let uncomp = ensure_chunk_within_cap("Zone3ArrChunk", raw_body.len())?;
                        let compressed = crate::storage::zstd_pool::compress(&raw_body, col_zstd)?;
                        (codec, uncomp, compressed)
                    };
                    let off = sink.pos();
                    let len = compressed.len() as u32;
                    let h = if len > 0 { Some(xxh3_64(&compressed)) } else { None };
                    sink.write_bytes(&compressed)?;
                    sec_array_leaves += len as u64;
                    (codec, off, len, uncomp, (e1 - e0) as u32, h)
                } else {
                    (ColumnCodec::ZstdBinary, sink.pos(), 0u32, 0u32, 0u32, None)
                };
                z3_arr_chunks[ai].push(MiniChunkMeta {
                    codec,
                    offset: off,
                    len,
                    uncompressed_len: uncomp,
                    row_count: elem_cnt,
                    uses_stripe_dict: false,
                    xxh3_64: mc_xxh3,
                });
            }

            let sb_len = (sink.pos() - sb_offset) as u32;
            super_blocks.push(SuperBlockDir {
                row_start: r0 as u32,
                row_count: sb_rows as u32,
                data_offset: sb_offset,
                data_len: sb_len,
            });
        }

        // Finalize `ColumnChunkMeta` entries for Zone 2 (mini-block) & Zone 3 (super-block) cols.
        for (is_super, scalars, chunks_vec, refs_vec) in [
            (false, zone2_scalars, z2_scalar_chunks, z2_scalar_ref_cols),
            (true, zone3_scalars, z3_scalar_chunks, z3_scalar_ref_cols),
        ] {
            for ((col_path, mchunks), ref_columns) in
                scalars.into_iter().zip(chunks_vec.into_iter()).zip(refs_vec.into_iter())
            {
                let col_data = &encoded.scalar_columns[&col_path];
                let total_len: u32 = mchunks.iter().map(|m| m.len).sum();
                let max_uncomp: u32 =
                    mchunks.iter().map(|m| m.uncompressed_len).max().unwrap_or(0);
                let first_off = mchunks.first().map(|m| m.offset).unwrap_or(0);
                let first_codec = mchunks
                    .iter()
                    .find(|m| m.codec == ColumnCodec::SkeletonRefZstd)
                    .or_else(|| mchunks.first())
                    .map(|m| m.codec)
                    .unwrap_or(ColumnCodec::ZstdStrings);
                let has_msg_eq_raw = col_path == "message" && msg_eq_raw_bitmap.is_some();
                let has_uid_eq_id = col_path == "metadata.uid" && uid_eq_id_bitmap.is_some();
                let has_time_eq_event_time =
                    col_path == "time" && time_eq_event_time_bitmap.is_some();
                let all_ipv4 = first_codec == ColumnCodec::Ipv4Zstd
                    && mchunks
                        .iter()
                        .all(|m| m.len == 0 || m.codec == ColumnCodec::Ipv4Zstd);
                let mut zm = compute_column_zone_map_for_path(col_path.as_str(), col_data, all_ipv4);
                if col_path == "metadata.uid"
                    && all_uid_eq_id
                    && has_uid_eq_id
                    && zm.small_int_mask.is_none()
                    && col_data.json_types.is_none()
                {
                    zm.small_int_mask = Some(ALL_UID_EQ_ID_MARK);
                }
                col_dirs.insert(
                    col_path,
                    ColumnChunkMeta {
                        codec: first_codec,
                        dtype: col_data.dtype(),
                        offset: first_off,
                        len: total_len,
                        uncompressed_len: max_uncomp,
                        has_msg_eq_raw,
                        has_uid_eq_id,
                        has_time_eq_event_time,
                        is_polymorphic: col_data.json_types.is_some(),
                        mini_chunks: mchunks,
                        fsst_sym_table: Vec::new(),
                        col_zstd_dict: Vec::new(),
                        is_super_chunked: is_super,
                        xxh3_64: None,
                        min_u64: zm.min_u64,
                        max_u64: zm.max_u64,
                        small_int_mask: zm.small_int_mask,
                        null_count: zm.null_count,
                        ref_columns,
                    },
                );
            }
        }

        for (is_super, leaves, chunks_vec) in [
            (false, zone2_arr_leaves, z2_arr_chunks),
            (true, zone3_arr_leaves, z3_arr_chunks),
        ] {
            for ((arr_path, child_path), mchunks) in
                leaves.into_iter().zip(chunks_vec.into_iter())
            {
                let leaf_col = &encoded.arrays[&arr_path].columns[&child_path];
                let total_len: u32 = mchunks.iter().map(|m| m.len).sum();
                let max_uncomp: u32 =
                    mchunks.iter().map(|m| m.uncompressed_len).max().unwrap_or(0);
                let first_off = mchunks.first().map(|m| m.offset).unwrap_or(0);
                let first_codec = mchunks
                    .iter()
                    .find(|m| m.len > 0)
                    .map(|m| m.codec)
                    .unwrap_or(ColumnCodec::ZstdBinary);
                arr_dirs.get_mut(&arr_path).unwrap().columns.insert(
                    child_path,
                    ColumnChunkMeta {
                        codec: first_codec,
                        dtype: leaf_col.dtype(),
                        offset: first_off,
                        len: total_len,
                        uncompressed_len: max_uncomp,
                        has_msg_eq_raw: false,
                        has_uid_eq_id: false,
                        has_time_eq_event_time: false,
                        is_polymorphic: leaf_col.json_types.is_some(),
                        mini_chunks: mchunks,
                        fsst_sym_table: Vec::new(),
                        col_zstd_dict: Vec::new(),
                        is_super_chunked: is_super,
                        xxh3_64: None,
                        min_u64: None,
                        max_u64: None,
                        small_int_mask: None,
                        null_count: None,
                        ref_columns: Vec::new(),
                    },
                );
            }
        }
    }

    let stripe_data_len = (sink.pos() - stripe_data_offset) as u32;
    let stripe_xxh3 = sink.finish_stripe_xxh3();

    // Build per-stripe dual `BinaryFuse8` filter AND collect deduplicated raw-token hashes for the
    // segment-level `BinaryFuse16` (`<0.0015%` FP) summary written in `finish_segment` (T1.4).
    // Skip returning stripe raw keys once `seg_raw_keys` has already overflowed, and if any stripe
    // raw-token filter overflows to `MatchAll`, propagate overflow to `seg_raw_filter` (0% FN).
    let want_raw_keys = !*seg_raw_keys_overflowed;
    let (filters, stripe_raw_keys, stripe_skipped_uid_tokens) =
        StripeFilters::build_from_records_with_options_tracking(
            slice_refs,
            StripeFilterBuildOptions {
                trigram_index_version: stripe_opts.trigram_index_version,
                skip_uid_eq_id_tokens: stripe_opts.skip_uid_filter_tokens,
                max_raw_token_keys: MAX_STRIPE_RAW_TOKEN_KEYS,
                max_trigram_keys: MAX_STRIPE_TRIGRAM_KEYS,
            },
            want_raw_keys,
        );
    *any_uid_tokens_skipped |= stripe_skipped_uid_tokens;
    let filter_bytes = filters.to_bytes();
    *buffered_stripe_filters_bytes =
        buffered_stripe_filters_bytes.saturating_add(filter_bytes.len() as u64);
    stripe_filters_bufs.push(filter_bytes);
    if want_raw_keys {
        if matches!(filters.raw_token_filter, FuseFilter::MatchAll) {
            seg_raw_keys.clear();
            seg_raw_keys.shrink_to_fit();
            *seg_raw_keys_overflowed = true;
        } else {
            seg_raw_keys.extend_from_slice(&stripe_raw_keys);
            if seg_raw_keys.len() > 262_144 {
                seg_raw_keys.sort_unstable();
                seg_raw_keys.dedup();
                if seg_raw_keys.len() > MAX_SEG_RAW_FILTER_KEYS {
                    seg_raw_keys.clear();
                    seg_raw_keys.shrink_to_fit();
                    *seg_raw_keys_overflowed = true;
                }
            }
        }
    }

    *array_dir_bytes = array_dir_bytes.saturating_add(json_len(&arr_dirs));
    if encoded.arrays_as_json {
        if let Some(tail) = col_dirs.get_mut(UNMAPPED_TAIL_COLUMN) {
            tail.small_int_mask = Some(ARRAYS_AS_JSON_MARK);
        }
        all_array_paths.append(&mut encoded.json_array_paths);
    }
    stripes.push(StripeDirectory {
        stripe_idx: s_idx as u32,
        row_start: start as u32,
        row_count: s_rows as u32,
        min_event_time_ms: s_min_ts,
        max_event_time_ms: s_max_ts,
        source_type_ids: s_stids.into_iter().collect(),
        data_offset: stripe_data_offset,
        data_len: stripe_data_len,
        compact_offset,
        compact_len,
        zstd_dict_offset,
        zstd_dict_len,
        zstd_dict_uncomp_len,
        mini_blocks,
        super_blocks,
        id_ranges,
        id_filter_bytes: per_stripe_id_filter_bytes,
        columns: col_dirs,
        arrays: arr_dirs,
        filter_offset: 0,
        filter_len: 0,
        xxh3_64: Some(stripe_xxh3),
        filter_xxh3_64: None,
    });
    // `encoded` drops here before the next stripe begins!
    }
    st.sec_id_col += sec_id_col;
    st.sec_typed_cols += sec_typed_cols;
    st.sec_hunt_fsst += sec_hunt_fsst;
    st.sec_bulk_text += sec_bulk_text;
    st.sec_array_leaves += sec_array_leaves;
    Ok(())
}

/// Write the per-stripe filter section, segment `UUIDv8` filter, footer, and 52-byte trailer, and
/// build the optional `SegmentPrevalenceSidecar` (shared by both writers).
#[allow(clippy::too_many_arguments)]
fn finish_segment<W: Write>(
    st: StripeWriteState<W>,
    acc: SegmentAccum,
    cfg: &WriterConfig,
    format_version: u32,
    class_uid: u32,
    ocsf_version: OcsfVersion,
    shredded_unmapped_set: &HashSet<String>,
    need_per_stripe_id_filter: bool,
) -> Result<(
    W,
    SegmentMeta,
    Option<SegmentPrevalenceSidecar>,
    Option<crate::storage::behavior_ledger::SegmentBehaviorDelta>,
    [u8; 32],
)> {
    let StripeWriteState {
        mut sink,
        stripe_opts,
        sec_id_col,
        sec_typed_cols,
        sec_hunt_fsst,
        sec_bulk_text,
        sec_array_leaves,
        mut stripes,
        all_scalar_cols,
        all_array_paths,
        array_dir_bytes: _,
        stripe_filters_bufs,
        buffered_stripe_filters_bytes: _,
        mut seg_raw_keys,
        seg_raw_keys_overflowed,
        any_uid_tokens_skipped,
    } = st;
    let SegmentAccum {
        row_count,
        min_ts,
        max_ts,
        raw_wire_bytes,
        source_type_ranges,
        source_type_ids_set,
        source_type_counts,
        source_type_names,
        all_id_hashes,
        collect_sidecar,
        prevalence_map,
        behavior_acc,
    } = acc;
    let stripe_count = stripes.len();
    let mut sec_filters: u64 = 0;
    // Advertise ONLY the shredded `unmapped.*` paths this segment actually wrote (a scalar column
    // or array path at / under the path): a streaming output's set is the union over its input
    // segments, and a split / GDPR-filtered / single-source output must never expose another
    // source type's vendor field names in its footer.
    let wrote_path = |p: &str| {
        let prefix = format!("{p}.");
        all_scalar_cols.contains(p)
            || all_scalar_cols
                .range::<str, _>((std::ops::Bound::Excluded(p), std::ops::Bound::Unbounded))
                .take_while(|c| c.starts_with(p))
                .any(|c| c.starts_with(&prefix))
            || all_array_paths.iter().any(|a| {
                let a = a.trim_end_matches("[]");
                a == p || a.starts_with(&prefix)
            })
    };
    let mut shredded_unmapped_paths: Vec<String> = shredded_unmapped_set
        .iter()
        .filter(|p| wrote_path(p))
        .cloned()
        .collect();
    shredded_unmapped_paths.sort();
    if !need_per_stripe_id_filter {
        // Streaming writers build per-stripe `BinaryFuse16` id filters speculatively; a
        // single-stripe or single-source segment keeps ONLY the segment-level filter (byte-identical
        // to the batch writer).
        for s_dir in &mut stripes {
            s_dir.id_filter_bytes = Vec::new();
        }
    }

    // 5. Write contiguous section of per-stripe dual `BinaryFuse8` filters + segment-level
    //    `BinaryFuse16` raw-token summary (`T1.4`: skips 99.99% of non-matching segments in 1 probe!).
    for (s_dir, f_bytes) in stripes.iter_mut().zip(stripe_filters_bufs.into_iter()) {
        s_dir.filter_offset = sink.pos();
        s_dir.filter_len = f_bytes.len() as u32;
        s_dir.filter_xxh3_64 = Some(xxh3_64(&f_bytes));
        sink.write_bytes(&f_bytes)?;
        sec_filters += f_bytes.len() as u64;
    }
    let (seg_raw_filter_offset, seg_raw_filter_len, seg_raw_filter_xxh3_64) =
        if stripes.len() <= 1 {
            // NAN-6525 P0.2: Single-stripe segments already store `stripes[0].raw_token_filter`
            // immediately before the footer (covering 100% of rows). Elide the redundant
            // segment-level `BinaryFuse16` (`offset = 0, len = 0, xxh3 = None`); readers fall
            // through to `stripes[0].raw_token_filter` piggybacked in the initial tail read.
            (0u64, 0u32, None)
        } else {
            let seg_raw_filter = if seg_raw_keys_overflowed {
                FuseFilter::MatchAll
            } else {
                seg_raw_keys.sort_unstable();
                seg_raw_keys.dedup();
                if seg_raw_keys.len() > MAX_SEG_RAW_FILTER_KEYS {
                    FuseFilter::MatchAll
                } else {
                    FuseFilter::build_16(seg_raw_keys)
                }
            };
            let seg_raw_filter_bytes = seg_raw_filter.to_bytes();
            let offset = sink.pos();
            let len = ensure_chunk_within_cap("SegmentRawFilter", seg_raw_filter_bytes.len())?;
            let hash = Some(xxh3_64(&seg_raw_filter_bytes));
            sink.write_bytes(&seg_raw_filter_bytes)?;
            sec_filters += seg_raw_filter_bytes.len() as u64;
            (offset, len, hash)
        };

    // 6. Segment-level `FuseFilter` of `xxh3_64(id)` (0-I/O miss rejection; ZERO `raw_ocsf`!).
    let id_filter_bytes = if need_per_stripe_id_filter {
        // Per-stripe BinaryFuse16 already covers every stripe -> no need to duplicate segment filter!
        Vec::new()
    } else {
        FuseFilter::build(all_id_hashes).to_bytes()
    };

    // 7. Assemble `SegmentMeta` & `SegmentFooter` (`raw_ocsf` == `0 B`!).
    let footer_offset = sink.pos();
    let mut section_bytes = BTreeMap::new();
    section_bytes.insert("preamble".to_string(), 12);
    section_bytes.insert("id_col".to_string(), sec_id_col);
    section_bytes.insert("typed_cols".to_string(), sec_typed_cols);
    section_bytes.insert("hunt_strings_fsst".to_string(), sec_hunt_fsst);
    section_bytes.insert("bulk_text".to_string(), sec_bulk_text);
    section_bytes.insert("array_leaves".to_string(), sec_array_leaves);
    section_bytes.insert("filters".to_string(), sec_filters);
    section_bytes.insert("raw_ocsf".to_string(), 0);
    section_bytes.insert("footer_trailer".to_string(), 0);

    let parser_revisions: BTreeMap<u16, String> = cfg
        .parser_revisions
        .iter()
        .filter(|(stid, rev)| source_type_ids_set.contains(stid) && !rev.trim().is_empty())
        .map(|(&stid, rev)| (stid, rev.trim().to_string()))
        .collect();

    let mut meta = SegmentMeta {
        segment_id: cfg.segment_id.clone(),
        path: cfg.logical_path.clone().unwrap_or_default(),
        tenant_id: cfg.tenant_id.clone(),
        class_uid,
        ocsf_version,
        min_event_time_ms: min_ts,
        max_event_time_ms: max_ts,
        row_count: row_count as u64,
        stripe_count: stripe_count as u32,
        raw_wire_bytes,
        segment_file_bytes: 0,
        source_type_ids: source_type_ids_set.into_iter().collect(),
        section_bytes,
        enrichment_provenance: crate::storage::compact_enrichment_provenance(
            cfg.enrichment_provenance.clone(),
        ),
        source_type_counts,
        source_type_names,
    };

    let stripe_checksums_xxh3: Vec<u64> =
        stripes.iter().map(|s| s.xxh3_64.unwrap_or(0)).collect();

    let any_v2710_col_feature = stripes.iter().any(|s| {
        s.columns.values().any(column_uses_v2710_features)
            || s.arrays.values().any(|a| {
                a.level_offset_chunks
                    .iter()
                    .any(column_uses_v2710_features)
                    || a.columns.values().any(column_uses_v2710_features)
            })
    });
    // Bump `min_reader_revision` whenever ANY `v2.7.10` codec/elision (`Fixed16DeltaZstd`,
    // `SkeletonRefZstd`, `UuidZstd`, `CloneElision`, `FdElision`, `has_time_eq_event_time`,
    // `ref_columns`) OR `uid_eq_id` token skipping was actually emitted: `v2.7.9` readers MUST
    // fail closed with `NewerFormat` instead of misreading chunks or missing `metadata.uid` hits.
    let requires_v2710_reader = any_v2710_col_feature || any_uid_tokens_skipped;
    let mut footer = SegmentFooter {
        format_version,
        meta: meta.clone(),
        ocsf_version,
        class_uid,
        source_type_ranges,
        stripes,
        all_scalar_columns: all_scalar_cols.into_iter().collect(),
        all_array_paths: all_array_paths.into_iter().collect(),
        shredded_unmapped_paths,
        raw_ocsf_chunks: Vec::new(),
        id_filter_bytes,
        seg_raw_filter_offset,
        seg_raw_filter_len,
        seg_raw_filter_xxh3_64,
        trigram_index_version: if format_version == SEGMENT_FORMAT_VERSION_V1 {
            0
        } else {
            stripe_opts.trigram_index_version
        },
        stripe_checksums_xxh3,
        parser_revisions,
        writer_revision: match format_version {
            SEGMENT_FORMAT_VERSION_V1 => 0,
            SEGMENT_FORMAT_VERSION_V3 => crate::storage::seg_v3::SEG3_WRITER_REVISION,
            _ => crate::storage::SEGMENT_WRITER_REVISION,
        },
        min_reader_revision: match format_version {
            SEGMENT_FORMAT_VERSION_V1 => 0,
            SEGMENT_FORMAT_VERSION_V3 => {
                if requires_v2710_reader {
                    crate::storage::seg_v3::SEG3_MIN_READER_REVISION_TIME_ELISION
                } else {
                    crate::storage::seg_v3::SEG3_MIN_READER_REVISION
                }
            }
            _ => {
                if requires_v2710_reader {
                    crate::storage::SEGMENT_MIN_READER_REVISION_TIME_ELISION
                } else {
                    crate::storage::SEGMENT_MIN_READER_REVISION
                }
            }
        },
        footer_xxh3: None,
    };

    let serialize_footer_payload = |f: &SegmentFooter| -> Result<Vec<u8>> {
        if format_version == SEGMENT_FORMAT_VERSION_V3 {
            let env = crate::storage::seg_v3::encode_v3_footer(f, cfg.zstd_level)?;
            let _ = ensure_chunk_within_cap("SegmentFooterV3Envelope", env.len())?;
            return Ok(env);
        }
        let raw = if format_version == SEGMENT_FORMAT_VERSION_V1 {
            let legacy = LegacySegmentFooterV1::from(f);
            bincode::serialize(&legacy)?
        } else {
            append_footer_checksum(serde_json::to_vec(f)?)
        };
        let _ = ensure_chunk_within_cap("SegmentFooter", raw.len())?;
        let comp = crate::storage::zstd_pool::compress(&raw, cfg.zstd_level)?;
        let _ = ensure_chunk_within_cap("SegmentFooterCompressed", comp.len())?;
        Ok(comp)
    };

    // Two-pass footer write so `meta.segment_file_bytes` & `footer_trailer` are exact.
    let footer_compressed = {
        let est_comp = serialize_footer_payload(&footer)?;
        let est_ft = est_comp.len() as u64 + SEGMENT_TRAILER_LEN as u64;
        footer
            .meta
            .section_bytes
            .insert("footer_trailer".to_string(), est_ft);
        footer.meta.segment_file_bytes = footer_offset + est_ft;

        let final_comp = serialize_footer_payload(&footer)?;
        let actual_ft = final_comp.len() as u64 + SEGMENT_TRAILER_LEN as u64;
        meta = footer.meta.clone();
        meta.section_bytes
            .insert("footer_trailer".to_string(), actual_ft);
        meta.segment_file_bytes = footer_offset + actual_ft;
        final_comp
    };

    let footer_len = footer_compressed.len() as u32;
    sink.write_bytes(&footer_compressed)?;

    // 8. Append 52-byte trailer: `[footer_offset: u64][footer_len: u32][sha256: 32B][OCSFSEG1]`.
    sink.write_bytes(&footer_offset.to_le_bytes())?;
    sink.write_bytes(&footer_len.to_le_bytes())?;
    let digest = sink.current_sha256();
    sink.write_bytes(&digest)?;
    sink.write_bytes(&SEGMENT_MAGIC)?;

    debug_assert_eq!(sink.pos(), meta.segment_file_bytes);
    debug_assert_eq!(
        meta.section_bytes.values().sum::<u64>(),
        meta.segment_file_bytes
    );

    let sidecar = if collect_sidecar {
        let mut observations: Vec<PrevalenceObservation> = prevalence_map
            .into_iter()
            .map(|((kind, value, host_hash), (event_time_ms, count))| {
                PrevalenceObservation {
                    kind,
                    value,
                    host_hash,
                    event_time_ms,
                    count,
                }
            })
            .collect();
        observations.sort_unstable_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| a.value.cmp(&b.value))
                .then_with(|| a.host_hash.cmp(&b.host_hash))
        });
        Some(SegmentPrevalenceSidecar {
            segment_id: cfg.segment_id.clone(),
            tenant_id: cfg.tenant_id.clone(),
            min_event_time_ms: min_ts,
            max_event_time_ms: max_ts,
            observations,
        })
    } else {
        None
    };

    let behavior_delta = behavior_acc.map(|b| b.finish(cfg.segment_id.clone()));
    let (writer, full_file_sha256) = sink.finish()?;
    Ok((writer, meta, sidecar, behavior_delta, full_file_sha256))
}

/// OCSF `class_uid` of Detection Finding records, which never feed prevalence or behavior baselines.
pub const PREVALENCE_EXCLUDED_FINDING_CLASS_UID: u32 = 2004;

/// OCSF `class_uid` of materialized Behavioral Deviation records (`dataset="deviations"`), which
/// never feed prevalence or behavior baselines (prevents self-reinforcing baseline feedback!).
pub const PREVALENCE_EXCLUDED_DEVIATION_CLASS_UID: u32 =
    crate::storage::behavior_ledger::DEVIATION_CLASS_UID;

/// True when records of `class_uid` must never contribute prevalence or behavioral observations.
#[inline]
pub fn is_prevalence_excluded_class(class_uid: u32) -> bool {
    class_uid == PREVALENCE_EXCLUDED_FINDING_CLASS_UID
        || class_uid == PREVALENCE_EXCLUDED_DEVIATION_CLASS_UID
}

const SRC_IP_OBSERVER_PATHS: [&[&str]; 7] = [
    &["device", "hostname"],
    &["device", "uid"],
    &["dst_endpoint", "hostname"],
    &["http_request", "url", "hostname"],
    &["dst_endpoint", "ip"],
    &["cloud", "account", "uid"],
    &["cloud", "account", "name"],
];

/// Resolve the endpoint-side observer host hash (`device.hostname` -> `device.uid` ->
/// `src_endpoint.hostname` -> private/internal `src_endpoint.ip`).
///
/// Public `src_endpoint.ip` values are intentionally excluded so external internet clients in
/// hostless cloud/WAF telemetry are never treated as internal endpoint observers.
fn resolve_endpoint_observer_hash(root: &Map<String, Value>) -> Option<u64> {
    for path in [
        &["device", "hostname"][..],
        &["device", "uid"][..],
        &["src_endpoint", "hostname"][..],
    ] {
        let Some(raw) = get_nested_str(root, path) else {
            continue;
        };
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty() || crate::types::is_gdpr_redacted_placeholder(&norm) {
            continue;
        }
        return Some(xxh3_64(norm.as_bytes()));
    }
    if let Some(ip_s) = get_nested_str(root, &["src_endpoint", "ip"]) {
        if let Ok(parsed) = ip_s.trim().parse::<std::net::IpAddr>() {
            let canon = crate::types::canonicalize_ip(parsed);
            if !crate::types::is_public_ip(canon) {
                return Some(xxh3_64(canon.to_string().as_bytes()));
            }
        }
    }
    None
}

const SRC_IP_USER_OBSERVER_PATHS: [&[&str]; 4] = [
    &["actor", "user", "uid"],
    &["actor", "user", "name"],
    &["user", "uid"],
    &["user", "name"],
];

/// Resolve an independent observer hash for `SrcIp` and `WebSrcIp` observations.
///
/// MUST NEVER fall back to `src_endpoint.ip` or `src_endpoint.hostname`, and MUST NEVER equal
/// `observed_ip` (self-observation guard) — otherwise external IPs in hostless cloud/WAF logs
/// count against themselves and permanently fabricate `host_count = 1`.
///
/// For non-web `SrcIp` (e.g. Okta / Entra ID / Google Workspace sign-ins lacking `device.*`,
/// `dst_endpoint.*`, and `cloud.account.*`), falls back to `actor.user.uid` -> `actor.user.name`
/// -> `user.uid` -> `user.name` hashed with a `"user:"` domain prefix so it never collides with
/// hostnames while still rejecting empty or self-IP values.
fn resolve_src_ip_observer_hash(
    root: &Map<String, Value>,
    observed_ip: &str,
    allow_user_fallback: bool,
) -> Option<u64> {
    let normalize_non_self = |raw: &str| -> Option<String> {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty() || crate::types::is_gdpr_redacted_placeholder(&norm) {
            return None;
        }
        let canonical = match norm.parse::<std::net::IpAddr>() {
            Ok(ip) => crate::types::canonicalize_ip(ip).to_string(),
            Err(_) => norm,
        };
        if canonical == observed_ip {
            return None;
        }
        Some(canonical)
    };

    for path in SRC_IP_OBSERVER_PATHS {
        let Some(raw) = get_nested_str(root, path) else {
            continue;
        };
        if let Some(canonical) = normalize_non_self(raw) {
            return Some(xxh3_64(canonical.as_bytes()));
        }
    }
    if allow_user_fallback {
        for path in SRC_IP_USER_OBSERVER_PATHS {
            let Some(raw) = get_nested_str(root, path) else {
                continue;
            };
            if let Some(canonical) = normalize_non_self(raw) {
                if matches!(canonical.as_str(), "unknown" | "-" | "none" | "null" | "n/a") {
                    continue;
                }
                let mut prefixed = String::with_capacity(5 + canonical.len());
                prefixed.push_str("user:");
                prefixed.push_str(&canonical);
                return Some(xxh3_64(prefixed.as_bytes()));
            }
        }
    }
    None
}

/// Dotted columns [`prevalence_observer_hash`] reads.
pub const PREVALENCE_OBSERVER_COLUMNS: &[&str] = &[
    "device.hostname",
    "device.uid",
    "src_endpoint.hostname",
    "src_endpoint.ip",
    "dst_endpoint.hostname",
    "dst_endpoint.ip",
    "http_request.url.hostname",
    "cloud.account.uid",
    "cloud.account.name",
    "actor.user.uid",
    "actor.user.name",
    "user.uid",
    "user.name",
];

/// The observer ("host") that saw `value` in this event, by the same rule the prevalence sidecar
/// uses. Lets a reader recompute host counts over a subset of events (an RBAC-restricted
/// caller's) that agree with the fleet-wide ones.
pub fn prevalence_observer_hash(
    kind: PrevalenceEntityKind,
    root: &Map<String, Value>,
    value: &str,
) -> Option<u64> {
    match kind {
        PrevalenceEntityKind::SrcIp => resolve_src_ip_observer_hash(root, value, true),
        PrevalenceEntityKind::WebSrcIp => resolve_src_ip_observer_hash(root, value, false),
        _ => resolve_endpoint_observer_hash(root),
    }
}

/// Extract deduplicated prevalence observations AND (optionally) segment-local behavioral delta
/// observations (`OCSFBHD1`) in ONE SINGLE PASS over `rec.payload.as_object()` (zero second JSON
/// tree walk!).
pub(crate) fn collect_record_prevalence_observations(
    rec: &OcsfRecord,
    out: &mut HashMap<(PrevalenceEntityKind, String, u64), (i64, u32)>,
) {
    collect_record_prevalence_and_behavior_observations(rec, Some(out), None);
}

/// Unified single-pass extractor feeding both `SegmentPrevalenceSidecar` and
/// `SegmentBehaviorDelta` (`OCSFBHD1`) from one `rec.payload.as_object()` lookup.
/// Both pipelines unconditionally exclude `class_uid = 2004` (Detection Findings) and
/// `class_uid = 2099` (Behavioral Deviations).
pub(crate) fn collect_record_prevalence_and_behavior_observations(
    rec: &OcsfRecord,
    prevalence_out: Option<&mut HashMap<(PrevalenceEntityKind, String, u64), (i64, u32)>>,
    behavior_out: Option<&mut crate::storage::behavior_ledger::BehaviorDeltaAccumulator>,
) {
    // Detection Findings (`class_uid=2004`) and Behavioral Deviations (`class_uid=2099`) echo
    // matched entities; folding them would self-poison prevalence & baseline ledgers.
    if is_prevalence_excluded_class(rec.class_uid) {
        return;
    }
    let Some(root) = rec.payload.as_object() else {
        return;
    };

    if let Some(beh) = behavior_out {
        beh.observe_record_root(rec, root);
    }

    let Some(out) = prevalence_out else {
        return;
    };

    // Endpoint-side observer (for FileHash/Domain/RegisteredDomain/DestIp/ProcessName/ParentChildProcess)
    // and independent observer (for SrcIp/WebSrcIp). Only bail early when NEITHER exists so hostless
    // cloud/WAF events (e.g. Cloudflare HTTP with `dst_endpoint.hostname` or CloudTrail with
    // `cloud.account.uid`) still record truthful `WebSrcIp`/`SrcIp` observations without self-observing.
    let endpoint_host_hash = resolve_endpoint_observer_hash(root);
    let src_ip_obs: Option<(PrevalenceEntityKind, String, u64)> =
        if crate::types::is_web_prevalence_event(rec.class_uid, root) {
            crate::types::extract_web_src_ip(root).and_then(|ip| {
                let observer_hash = resolve_src_ip_observer_hash(root, &ip, false)?;
                Some((PrevalenceEntityKind::WebSrcIp, ip, observer_hash))
            })
        } else {
            get_nested_str(root, &["src_endpoint", "ip"])
                .and_then(crate::types::canonical_public_ip)
                .and_then(|(_, pub_ip)| {
                    let observer_hash = resolve_src_ip_observer_hash(root, &pub_ip, true)?;
                    Some((PrevalenceEntityKind::SrcIp, pub_ip, observer_hash))
                })
        };
    if endpoint_host_hash.is_none() && src_ip_obs.is_none() {
        return;
    }

    let ev_ts = rec.event_time_ms;
    let mut record_obs = |kind: PrevalenceEntityKind, val: String, observer_hash: u64| {
        let entry = out.entry((kind, val, observer_hash)).or_insert((ev_ts, 0));
        if ev_ts > entry.0 {
            entry.0 = ev_ts;
        }
        entry.1 = entry.1.saturating_add(1);
    };

    if let Some(host_hash) = endpoint_host_hash {
        // 1. FileHash: `file.hashes[].value`, `process.file.hashes[].value`,
        //    `actor.process.file.hashes[].value` (OCSF Fingerprint array), plus flattened object
        //    form `*.hashes.{sha256,sha1,md5,value}` (len >= 32 hex; covers Sysmon EventID 23).
        for hashes_path in [
            &["file", "hashes"][..],
            &["process", "file", "hashes"][..],
            &["actor", "process", "file", "hashes"][..],
        ] {
            visit_nested_file_hashes(root, hashes_path, |h| {
                if let Some(norm) = crate::types::normalize_prevalence_hex_hash(h) {
                    record_obs(PrevalenceEntityKind::FileHash, norm, host_hash);
                }
            });
        }

        // 2. Domain & 3. RegisteredDomain: `query.hostname`, `http_request.url.hostname`,
        //    `dst_endpoint.domain`, `dst_endpoint.hostname` (covers HTTP proxy / network domains;
        //    IP literals excluded). Both `Domain` and folded PSL eTLD+1 `RegisteredDomain` are
        //    deduplicated per event.
        let mut seen_domains: [Option<String>; 4] = [None, None, None, None];
        let mut seen_dom_len = 0usize;
        for dom_opt in [
            get_nested_str(root, &["query", "hostname"]),
            get_nested_str(root, &["http_request", "url", "hostname"]),
            get_nested_str(root, &["dst_endpoint", "domain"]),
            get_nested_str(root, &["dst_endpoint", "hostname"]),
        ] {
            if let Some(d) = dom_opt.and_then(crate::types::normalize_prevalence_domain) {
                if !seen_domains[..seen_dom_len]
                    .iter()
                    .any(|prev| prev.as_deref() == Some(d.as_str()))
                {
                    seen_domains[seen_dom_len] = Some(d);
                    seen_dom_len += 1;
                }
            }
        }
        let mut seen_reg_domains: [Option<String>; 4] = [None, None, None, None];
        let mut seen_reg_len = 0usize;
        for d in seen_domains[..seen_dom_len].iter_mut().filter_map(Option::take) {
            if let Some(reg) = crate::types::extract_registered_domain(&d) {
                if !seen_reg_domains[..seen_reg_len]
                    .iter()
                    .any(|prev| prev.as_deref() == Some(reg.as_str()))
                {
                    seen_reg_domains[seen_reg_len] = Some(reg);
                    seen_reg_len += 1;
                }
            }
            record_obs(PrevalenceEntityKind::Domain, d, host_hash);
        }
        for reg in seen_reg_domains[..seen_reg_len]
            .iter_mut()
            .filter_map(Option::take)
        {
            record_obs(PrevalenceEntityKind::RegisteredDomain, reg, host_hash);
        }

        // 4. DestIp: canonical public IP only (unwraps `::ffff:` IPv4-mapped IPv6 and rejects
        //    RFC1918/loopback/link-local/CGNAT/ULA/RFC3849 `2001:db8::/32`/NAT64 `64:ff9b::/96`).
        if let Some(ip_s) = get_nested_str(root, &["dst_endpoint", "ip"]) {
            if let Some((_, pub_ip)) = crate::types::canonical_public_ip(ip_s) {
                record_obs(PrevalenceEntityKind::DestIp, pub_ip, host_hash);
            }
        }

        // 6. ProcessName & 7. ParentChildProcess: normalize executable basename from `process.name`
        //    -> `process.file.name` -> `process.file.path`, and parent from `process.parent_process.*`
        //    -> `actor.process.*`. Explicitly excludes `process.cmd_line` and `http_request.url.path`.
        let child_proc: Option<(&str, String)> = [
            &["process", "name"][..],
            &["process", "file", "name"][..],
            &["process", "file", "path"][..],
        ]
        .into_iter()
        .find_map(|path| {
            let raw = get_nested_str(root, path)?;
            let norm = crate::types::normalize_process_basename(raw)?;
            Some((raw, norm))
        });
        if let Some((child_raw, proc_name)) = child_proc {
            record_obs(PrevalenceEntityKind::ProcessName, proc_name, host_hash);

            let parent_child = [
                &["process", "parent_process", "name"][..],
                &["process", "parent_process", "file", "name"][..],
                &["process", "parent_process", "file", "path"][..],
                &["actor", "process", "name"][..],
                &["actor", "process", "file", "name"][..],
                &["actor", "process", "file", "path"][..],
            ]
            .into_iter()
            .find_map(|path| {
                let parent_raw = get_nested_str(root, path)?;
                crate::types::format_parent_child_process(parent_raw, child_raw)
            });
            if let Some(pair) = parent_child {
                record_obs(PrevalenceEntityKind::ParentChildProcess, pair, host_hash);
            }
        }
    }

    // 5. WebSrcIp vs SrcIp: HTTP/Web/Proxy/WAF events (`class_uid == 4002 | 4006` or `http_request`
    //    object present) prefer direct public `src_endpoint.ip`; ONLY inspect `x_forwarded_for`
    //    (selecting the rightmost public hop) when `src_endpoint.ip` is private/loopback/missing
    //    (anti-spoofing, P2). Non-web events extract public `src_endpoint.ip` into `SrcIp`.
    //    Always attributed to an independent observer (never `src_endpoint.ip` / `src_endpoint.hostname`
    //    and never equal to the observed IP itself).
    if let Some((kind, ip, observer_hash)) = src_ip_obs {
        record_obs(kind, ip, observer_hash);
    }
}

fn get_nested_str<'a>(root: &'a Map<String, Value>, path: &[&str]) -> Option<&'a str> {
    let mut cur: Option<&Value> = root.get(path[0]);
    for &seg in &path[1..] {
        cur = cur.and_then(|v| v.as_object()).and_then(|m| m.get(seg));
    }
    cur.and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty())
}

fn get_nested_value<'a>(root: &'a Map<String, Value>, path: &[&str]) -> Option<&'a Value> {
    let mut cur: Option<&Value> = root.get(path[0]);
    for &seg in &path[1..] {
        cur = cur.and_then(|v| v.as_object()).and_then(|m| m.get(seg));
    }
    cur
}

fn visit_nested_file_hashes(root: &Map<String, Value>, path: &[&str], mut visit: impl FnMut(&str)) {
    match get_nested_value(root, path) {
        Some(Value::Array(arr)) => {
            for item in arr {
                match item {
                    Value::Object(m) => {
                        if let Some(h) = m.get("value").and_then(Value::as_str) {
                            visit(h);
                        }
                    }
                    Value::String(s) => visit(s.as_str()),
                    _ => {}
                }
            }
        }
        Some(Value::Object(map)) => {
            for key in ["sha256", "sha1", "md5", "value"] {
                if let Some(h) = map.get(key).and_then(Value::as_str) {
                    visit(h);
                }
            }
        }
        _ => {}
    }
}

/// Encode a `SegmentPrevalenceSidecar` into a compact grouped binary + Zstd-6 blob
/// (groups hosts per unique `(kind, value)` so repeated SHA-256/domain strings are stored ONCE!).
///
/// N-1 wire compatibility (v2.6.0 <-> v2.6.1): legacy kinds (`0..=2`: `FileHash`, `Domain`,
/// `DestIp`) are written in the primary `num_groups` table in the exact v2.6.0 layout; v2.6.1
/// kinds (`3..=7`) are appended in a trailing `PRVXT261` extension section that v2.6.0 readers
/// safely ignore after reading `num_groups`.
pub fn encode_prevalence_sidecar_zstd(sidecar: &SegmentPrevalenceSidecar) -> Result<Vec<u8>> {
    let mut grouped: BTreeMap<(PrevalenceEntityKind, &str), Vec<(u64, i64, u32)>> = BTreeMap::new();
    for obs in &sidecar.observations {
        grouped
            .entry((obs.kind, obs.value.as_str()))
            .or_default()
            .push((obs.host_hash, obs.event_time_ms, obs.count));
    }

    let mut legacy_groups: Vec<((PrevalenceEntityKind, &str), Vec<(u64, i64, u32)>)> = Vec::new();
    let mut ext_groups: Vec<((PrevalenceEntityKind, &str), Vec<(u64, i64, u32)>)> = Vec::new();
    for (key, hosts) in grouped {
        if key.0.is_legacy_v260() {
            legacy_groups.push((key, hosts));
        } else {
            ext_groups.push((key, hosts));
        }
    }

    let mut raw = Vec::with_capacity(64 + sidecar.observations.len() * 20);
    raw.extend_from_slice(&PREVALENCE_SIDECAR_MAGIC);
    write_varint_u32(sidecar.segment_id.len() as u32, &mut raw);
    raw.extend_from_slice(sidecar.segment_id.as_bytes());
    write_varint_u32(sidecar.tenant_id.len() as u32, &mut raw);
    raw.extend_from_slice(sidecar.tenant_id.as_bytes());
    raw.extend_from_slice(&sidecar.min_event_time_ms.to_le_bytes());
    raw.extend_from_slice(&sidecar.max_event_time_ms.to_le_bytes());

    let write_groups = |groups: Vec<((PrevalenceEntityKind, &str), Vec<(u64, i64, u32)>)>,
                        buf: &mut Vec<u8>| {
        write_varint_u32(groups.len() as u32, buf);
        for ((kind, val), hosts) in groups {
            buf.push(kind.wire_tag());
            write_varint_u32(val.len() as u32, buf);
            buf.extend_from_slice(val.as_bytes());
            write_varint_u32(hosts.len() as u32, buf);
            for (host_hash, ev_ts, count) in hosts {
                buf.extend_from_slice(&host_hash.to_le_bytes());
                let delta = ev_ts.wrapping_sub(sidecar.min_event_time_ms);
                write_varint_u64(zigzag_encode(delta), buf);
                write_varint_u32(count, buf);
            }
        }
    };

    write_groups(legacy_groups, &mut raw);
    if !ext_groups.is_empty() {
        raw.extend_from_slice(&PREVALENCE_SIDECAR_EXT261_MAGIC);
        write_groups(ext_groups, &mut raw);
    }

    Ok(crate::storage::zstd_pool::compress(&raw, DEFAULT_ZSTD_LEVEL)?)
}

/// Decode a Zstd-compressed `SegmentPrevalenceSidecar` using the bounded anti-zip-bomb Zstd decoder.
pub fn decode_prevalence_sidecar_zstd(compressed: &[u8]) -> Result<SegmentPrevalenceSidecar> {
    let raw = zstd_decode_stream_bounded(compressed, MAX_DECOMPRESSED_CHUNK_BYTES)?;
    if raw.len() < 8 {
        return Err(StorageError::Corrupt {
            kind: "PrevalenceSidecar",
            detail: "truncated magic".into(),
        });
    }
    let magic: [u8; 8] = raw[0..8].try_into().unwrap();
    if magic != PREVALENCE_SIDECAR_MAGIC {
        return Err(StorageError::InvalidMagic {
            kind: "PrevalenceSidecar",
            expected: PREVALENCE_SIDECAR_MAGIC,
            actual: magic,
        });
    }
    let mut pos = 8usize;

    let read_str = |buf: &[u8], pos: &mut usize| -> Result<String> {
        let len = read_varint_u32(buf, pos)? as usize;
        if *pos + len > buf.len() {
            return Err(StorageError::Corrupt {
                kind: "PrevalenceSidecar",
                detail: "truncated string".into(),
            });
        }
        let s = std::str::from_utf8(&buf[*pos..*pos + len])
            .map_err(|e| StorageError::Corrupt {
                kind: "PrevalenceSidecar",
                detail: format!("invalid UTF-8: {e}"),
            })?
            .to_string();
        *pos += len;
        Ok(s)
    };

    let segment_id = read_str(&raw, &mut pos)?;
    let tenant_id = read_str(&raw, &mut pos)?;
    if pos + 16 > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "PrevalenceSidecar",
            detail: "truncated timestamps".into(),
        });
    }
    let min_event_time_ms = i64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
    let max_event_time_ms = i64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap());
    pos += 16;

    let mut observations = Vec::new();

    let decode_groups = |raw: &[u8],
                         pos: &mut usize,
                         observations: &mut Vec<PrevalenceObservation>|
     -> Result<()> {
        let num_groups = read_varint_u32(raw, pos)? as usize;
        if num_groups > raw.len().saturating_sub(*pos) {
            return Err(StorageError::Corrupt {
                kind: "PrevalenceSidecar",
                detail: format!("num_groups {num_groups} exceeds remaining bytes"),
            });
        }
        observations.reserve(num_groups.min(65_536));

        for _ in 0..num_groups {
            if *pos >= raw.len() {
                return Err(StorageError::Corrupt {
                    kind: "PrevalenceSidecar",
                    detail: "truncated entity kind".into(),
                });
            }
            let tag = raw[*pos];
            let kind = PrevalenceEntityKind::from_wire_tag(tag).ok_or_else(|| {
                StorageError::Corrupt {
                    kind: "PrevalenceSidecar",
                    detail: format!("unknown entity kind tag {tag}"),
                }
            })?;
            *pos += 1;
            let value = read_str(raw, pos)?;
            let num_hosts = read_varint_u32(raw, pos)? as usize;
            // Each host entry requires at least 8 bytes (host_hash) + 2 varint bytes = 10 bytes.
            if num_hosts > raw.len().saturating_sub(*pos) / 10 {
                return Err(StorageError::Corrupt {
                    kind: "PrevalenceSidecar",
                    detail: format!("num_hosts {num_hosts} exceeds remaining bytes"),
                });
            }
            for _ in 0..num_hosts {
                if pos.checked_add(8).is_none_or(|end| end > raw.len()) {
                    return Err(StorageError::Corrupt {
                        kind: "PrevalenceSidecar",
                        detail: "truncated host_hash".into(),
                    });
                }
                let host_hash = u64::from_le_bytes(raw[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                let delta = zigzag_decode(read_varint_u64(raw, pos)?);
                let event_time_ms = min_event_time_ms.wrapping_add(delta);
                let count = read_varint_u32(raw, pos)?;
                observations.push(PrevalenceObservation {
                    kind,
                    value: value.clone(),
                    host_hash,
                    event_time_ms,
                    count,
                });
            }
        }
        Ok(())
    };

    decode_groups(&raw, &mut pos, &mut observations)?;
    if pos < raw.len() && raw[pos..].starts_with(&PREVALENCE_SIDECAR_EXT261_MAGIC) {
        pos += PREVALENCE_SIDECAR_EXT261_MAGIC.len();
        decode_groups(&raw, &mut pos, &mut observations)?;
    }

    Ok(SegmentPrevalenceSidecar {
        segment_id,
        tenant_id,
        min_event_time_ms,
        max_event_time_ms,
        observations,
    })
}

/// Optional comma-separated list of trusted `source_type` names allowed to emit high-priority
/// DHCP (`class_uid == 4004`) / AD Auth (`class_uid == 3002`) entity-directory bindings.
pub const ENTITY_DIR_TRUSTED_SOURCES_ENV: &str = "NANO_ENTITY_DIR_TRUSTED_SOURCES";

fn parse_trusted_sources_csv(raw: &str) -> Option<HashSet<String>> {
    let set: HashSet<String> = raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    (!set.is_empty()).then_some(set)
}

fn configured_entity_dir_trusted_sources() -> Option<HashSet<String>> {
    std::env::var(ENTITY_DIR_TRUSTED_SOURCES_ENV)
        .ok()
        .and_then(|v| parse_trusted_sources_csv(&v))
}

#[inline]
fn extract_activity_id(root: &serde_json::Map<String, Value>) -> Option<u32> {
    match root.get("activity_id") {
        Some(Value::Number(n)) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        Some(Value::String(s)) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

#[inline]
fn identity_priority_for_record(
    class_uid: u32,
    activity_id: Option<u32>,
    source_type: &str,
    trusted_sources: Option<&HashSet<String>>,
) -> u8 {
    use crate::storage::entity_directory::{
        ENTITY_DIR_PRIORITY_AUTH, ENTITY_DIR_PRIORITY_DHCP, ENTITY_DIR_PRIORITY_EDR_DEVICE,
        ENTITY_DIR_PRIORITY_NETWORK,
    };
    let base = match class_uid {
        // Real OCSF 1.10.0 DHCP Activity (`class_uid == 4004`) enum:
        // 1=Discover, 2=Offer, 3=Request, 4=Decline, 5=Ack, 6=Nak, 7=Release, 8=Inform, 9=Expire.
        // ONLY `5 = Ack` is an authoritative lease grant (`ENTITY_DIR_PRIORITY_DHCP`);
        // `3 = Request` and `8 = Inform` are unconfirmed/non-lease queries (`ENTITY_DIR_PRIORITY_NETWORK`).
        4004 => {
            if matches!(activity_id, Some(5)) {
                ENTITY_DIR_PRIORITY_DHCP
            } else {
                ENTITY_DIR_PRIORITY_NETWORK
            }
        }
        1007 | 5001 | 5002 | 5003 => ENTITY_DIR_PRIORITY_EDR_DEVICE,
        3002 => ENTITY_DIR_PRIORITY_AUTH,
        _ => ENTITY_DIR_PRIORITY_NETWORK,
    };
    if let Some(allowlist) = trusted_sources {
        if matches!(base, ENTITY_DIR_PRIORITY_DHCP | ENTITY_DIR_PRIORITY_AUTH) {
            let src_lc = source_type.trim().to_ascii_lowercase();
            if src_lc.is_empty() || !allowlist.contains(&src_lc) {
                return ENTITY_DIR_PRIORITY_NETWORK;
            }
        }
    }
    base
}

#[inline]
fn same_machine_host_lc(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if !a.contains('.') && b.len() > a.len() && b.starts_with(a) && b.as_bytes()[a.len()] == b'.' {
        return true;
    }
    if !b.contains('.') && a.len() > b.len() && a.starts_with(b) && a.as_bytes()[b.len()] == b'.' {
        return true;
    }
    false
}

#[inline]
fn is_windows_sid_value(raw: &str) -> bool {
    let t = raw.trim();
    t.len() >= 4 && t.as_bytes()[..4].eq_ignore_ascii_case(b"S-1-")
}

#[inline]
fn canonical_identity_ip(raw: &str) -> Option<std::net::IpAddr> {
    let parsed: std::net::IpAddr = raw.trim().parse().ok()?;
    let canon = crate::types::canonicalize_ip(parsed);
    let usable = match canon {
        std::net::IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified(),
        std::net::IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified(),
    };
    usable.then_some(canon)
}

/// Extract a pre-coalesced per-segment [`SegmentIdentitySidecar`] (`OCSFIDL1`) from raw OCSF
/// records, skipping Detection Findings (`class_uid == 2004`) and any fields stamped by Phase 4
/// ingest enrichment (`unmapped._nano_ed_stamped`).
///
/// Pre-coalesces within the segment:
/// - `(canonical_uppercase_sid, source_type_id)` -> latest SID->user binding
/// - `(canonical_lowercase_sensor_id, source_type_id)` -> latest sensor->host binding
/// - Chronologically sorted per-IP observations with gap <= 1 hour and ZERO intervening
///   different-host observations
pub fn build_identity_sidecar_for_records(
    segment_id: &str,
    tenant_id: &str,
    records: &[OcsfRecord],
) -> crate::storage::entity_directory::SegmentIdentitySidecar {
    let trusted_sources = configured_entity_dir_trusted_sources();
    build_identity_sidecar_for_records_with_trusted(
        segment_id,
        tenant_id,
        records,
        trusted_sources.as_ref(),
    )
}

pub(crate) fn build_identity_sidecar_for_records_with_trusted(
    segment_id: &str,
    tenant_id: &str,
    records: &[OcsfRecord],
    trusted_sources: Option<&HashSet<String>>,
) -> crate::storage::entity_directory::SegmentIdentitySidecar {
    use crate::storage::entity_directory::{
        IdentityIpIntervalObservation, IdentitySensorObservation, IdentitySidObservation,
        SegmentIdentitySidecar, ENTITY_DIR_COALESCE_GAP_MS,
    };

    struct RawIpObs {
        ts: i64,
        host_lower: Option<String>,
        user_lower: Option<String>,
        host_display: Option<String>,
        user_display: Option<String>,
        priority: u8,
        source_type_id: u16,
        is_termination: bool,
    }

    struct OpenIpInterval {
        host_lower: Option<String>,
        user_lower: Option<String>,
        host_display: Option<String>,
        user_display: Option<String>,
        priority: u8,
        source_type_id: u16,
        valid_from_ms: i64,
        valid_to_ms: i64,
    }

    let mut min_ts = i64::MAX;
    let mut max_ts = i64::MIN;
    let mut any_ts = false;

    let mut source_type_names: BTreeMap<u16, String> = BTreeMap::new();
    let mut sid_map: HashMap<(String, u16), IdentitySidObservation> = HashMap::new();
    let mut sensor_map: HashMap<(String, u16), IdentitySensorObservation> = HashMap::new();
    let mut raw_ip_obs: HashMap<std::net::IpAddr, Vec<RawIpObs>> = HashMap::new();

    for rec in records {
        if is_prevalence_excluded_class(rec.class_uid) {
            continue;
        }
        let Some(root) = rec.payload.as_object() else {
            continue;
        };

        let ts = rec.event_time_ms;
        if ts < min_ts {
            min_ts = ts;
        }
        if ts > max_ts {
            max_ts = ts;
        }
        any_ts = true;

        let src_id = rec.source_type_id;
        let src_name = rec.source_type.trim();
        if !src_name.is_empty() {
            source_type_names
                .entry(src_id)
                .or_insert_with(|| src_name.to_string());
        }

        // P0-2: Detect fields stamped by Phase 4 ingest enrichment so we NEVER harvest them back
        // into self-renewing `OCSFIDL1` observations (while preserving vendor-supplied fields!).
        let mut user_name_stamped = false;
        let mut actor_user_name_stamped = false;
        let mut device_hostname_stamped = false;
        let mut src_endpoint_hostname_stamped = false;
        if let Some(arr) = root
            .get("unmapped")
            .and_then(Value::as_object)
            .and_then(|u| u.get("_nano_ed_stamped"))
            .and_then(Value::as_array)
        {
            for item in arr {
                if let Some(field) = item.as_str() {
                    match field {
                        "user.name" => user_name_stamped = true,
                        "actor.user.name" => actor_user_name_stamped = true,
                        "device.hostname" => device_hostname_stamped = true,
                        "src_endpoint.hostname" => src_endpoint_hostname_stamped = true,
                        _ => {}
                    }
                }
            }
        }

        // 1. SID -> user (`user` and `actor.user`), skipping stamped user names
        for (user_obj_opt, is_stamped) in [
            (
                root.get("user").and_then(Value::as_object),
                user_name_stamped,
            ),
            (
                root.get("actor")
                    .and_then(Value::as_object)
                    .and_then(|a| a.get("user"))
                    .and_then(Value::as_object),
                actor_user_name_stamped,
            ),
        ] {
            if is_stamped {
                continue;
            }
            let Some(user_obj) = user_obj_opt else {
                continue;
            };
            let Some(uid) = user_obj
                .get("uid")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| is_windows_sid_value(s))
            else {
                continue;
            };
            let Some(name) = user_obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(uid))
            else {
                continue;
            };
            let upn = user_obj
                .get("upn")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let email = user_obj
                .get("email_addr")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            let canon_sid = uid.to_ascii_uppercase();
            match sid_map.get_mut(&(canon_sid.clone(), src_id)) {
                Some(existing) => {
                    if ts > existing.observed_at_ms {
                        let same_user = existing.username.eq_ignore_ascii_case(name);
                        existing.username = name.to_string();
                        if upn.is_some() || !same_user {
                            existing.upn = upn;
                        }
                        if email.is_some() || !same_user {
                            existing.email = email;
                        }
                        existing.observed_at_ms = ts;
                    } else if ts == existing.observed_at_ms {
                        if existing.upn.is_none() && upn.is_some() {
                            existing.upn = upn;
                        }
                        if existing.email.is_none() && email.is_some() {
                            existing.email = email;
                        }
                    }
                }
                None => {
                    sid_map.insert(
                        (canon_sid.clone(), src_id),
                        IdentitySidObservation {
                            sid: canon_sid,
                            username: name.to_string(),
                            upn,
                            email,
                            source_type_id: src_id,
                            observed_at_ms: ts,
                        },
                    );
                }
            }
        }

        // 2. sensor_id -> hostname (`device.uid` fallback `metadata.product.feature.uid`),
        // skipping when `device.hostname` was stamped by Phase 4
        if !device_hostname_stamped {
            if let Some(hostname_raw) = get_nested_str(root, &["device", "hostname"]) {
                if let Some(sensor_raw) = get_nested_str(root, &["device", "uid"])
                    .or_else(|| get_nested_str(root, &["metadata", "product", "feature", "uid"]))
                {
                    let canon_sensor = sensor_raw.trim().to_ascii_lowercase();
                    let hostname = hostname_raw.trim();
                    let fqdn = if hostname.contains('.') {
                        Some(hostname.to_string())
                    } else {
                        get_nested_str(root, &["device", "fqdn"]).map(|s| s.trim().to_string())
                    };
                    let os_name = get_nested_str(root, &["device", "os", "name"])
                        .map(|s| s.trim().to_string());

                    match sensor_map.get_mut(&(canon_sensor.clone(), src_id)) {
                        Some(existing) => {
                            if ts > existing.observed_at_ms {
                                let same_host = existing.hostname.eq_ignore_ascii_case(hostname);
                                existing.hostname = hostname.to_string();
                                if fqdn.is_some() || !same_host {
                                    existing.fqdn = fqdn;
                                }
                                if os_name.is_some() || !same_host {
                                    existing.os_name = os_name;
                                }
                                existing.observed_at_ms = ts;
                            } else if ts == existing.observed_at_ms {
                                if existing.fqdn.is_none() && fqdn.is_some() {
                                    existing.fqdn = fqdn;
                                }
                                if existing.os_name.is_none() && os_name.is_some() {
                                    existing.os_name = os_name;
                                }
                            }
                        }
                        None => {
                            sensor_map.insert(
                                (canon_sensor.clone(), src_id),
                                IdentitySensorObservation {
                                    sensor_id: canon_sensor,
                                    hostname: hostname.to_string(),
                                    fqdn,
                                    os_name,
                                    source_type_id: src_id,
                                    observed_at_ms: ts,
                                },
                            );
                        }
                    }
                }
            }
        }

        // 3. IP -> (hostname, user) observations
        let activity_id = extract_activity_id(root);
        // Real OCSF 1.10.0 DHCP Activity (`class_uid == 4004`) enum:
        // - 1=Discover, 2=Offer, 4=Decline, 6=Nak: no lease granted -> SKIP completely!
        // - 7=Release, 9=Expire: lease termination -> NEVER emit an active lease grant; record a
        //   chronological termination marker to close any preceding open interval for `(ip, host)`.
        // - 5=Ack: authoritative lease grant (`ENTITY_DIR_PRIORITY_DHCP`).
        // - 3=Request, 8=Inform: non-authoritative low priority (`ENTITY_DIR_PRIORITY_NETWORK`).
        if rec.class_uid == 4004 {
            match activity_id {
                Some(1 | 2 | 4 | 6) => continue,
                Some(7 | 9) => {
                    let mut push_ip_term = |ip_raw: Option<&str>, host_raw: Option<&str>| {
                        let Some(canon_ip) = ip_raw.and_then(canonical_identity_ip) else {
                            return;
                        };
                        let host_lc = host_raw
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_ascii_lowercase());
                        raw_ip_obs.entry(canon_ip).or_default().push(RawIpObs {
                            ts,
                            host_lower: host_lc,
                            user_lower: None,
                            host_display: None,
                            user_display: None,
                            priority: crate::storage::entity_directory::ENTITY_DIR_PRIORITY_DHCP,
                            source_type_id: src_id,
                            is_termination: true,
                        });
                    };
                    let dev_host = if device_hostname_stamped {
                        None
                    } else {
                        get_nested_str(root, &["device", "hostname"])
                    };
                    let src_host = if src_endpoint_hostname_stamped {
                        None
                    } else {
                        get_nested_str(root, &["src_endpoint", "hostname"])
                    };
                    let dst_host = get_nested_str(root, &["dst_endpoint", "hostname"]);
                    let lease_host = get_nested_str(root, &["lease", "hostname"])
                        .or_else(|| get_nested_str(root, &["lease", "host"]));
                    let lease_ip = get_nested_str(root, &["lease", "ip"])
                        .or_else(|| get_nested_str(root, &["lease", "ip_addr"]))
                        .or_else(|| get_nested_str(root, &["lease", "assigned_ip"]));
                    push_ip_term(get_nested_str(root, &["device", "ip"]), dev_host);
                    push_ip_term(get_nested_str(root, &["src_endpoint", "ip"]), src_host);
                    push_ip_term(
                        get_nested_str(root, &["dst_endpoint", "ip"]),
                        dst_host.or(lease_host),
                    );
                    if lease_ip.is_some() {
                        push_ip_term(lease_ip, lease_host.or(dst_host));
                    }
                    continue;
                }
                _ => {}
            }
        }
        let priority =
            identity_priority_for_record(rec.class_uid, activity_id, src_name, trusted_sources);

        let user_name_raw = if user_name_stamped {
            None
        } else {
            get_nested_str(root, &["user", "name"])
        };
        let actor_user_name_raw = if actor_user_name_stamped {
            None
        } else {
            get_nested_str(root, &["actor", "user", "name"])
        };
        let event_user: Option<String> = if matches!(rec.class_uid, 3002 | 3003) {
            user_name_raw.or(actor_user_name_raw)
        } else {
            actor_user_name_raw.or(user_name_raw)
        }
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_windows_sid_value(s))
        .map(str::to_string);

        let mut push_ip_obs =
            |ip_raw: Option<&str>, host_raw: Option<&str>, user_opt: Option<&str>| {
                let Some(canon_ip) = ip_raw.and_then(canonical_identity_ip) else {
                    return;
                };
                let host = host_raw.map(str::trim).filter(|s| !s.is_empty());
                let user = user_opt.map(str::trim).filter(|s| !s.is_empty());
                if host.is_none() && user.is_none() {
                    return;
                }
                raw_ip_obs.entry(canon_ip).or_default().push(RawIpObs {
                    ts,
                    host_lower: host.map(|s| s.to_ascii_lowercase()),
                    user_lower: user.map(|s| s.to_ascii_lowercase()),
                    host_display: host.map(str::to_string),
                    user_display: user.map(str::to_string),
                    priority,
                    source_type_id: src_id,
                    is_termination: false,
                });
            };

        // 3a. `device.{ip, hostname}` (skip stamped `device.hostname`)
        let device_host_raw = if device_hostname_stamped {
            None
        } else {
            get_nested_str(root, &["device", "hostname"])
        };
        push_ip_obs(
            get_nested_str(root, &["device", "ip"]),
            device_host_raw,
            event_user.as_deref(),
        );

        // 3b. `src_endpoint.{ip, hostname}` (skip stamped `src_endpoint.hostname`)
        let src_host_raw = if src_endpoint_hostname_stamped {
            None
        } else {
            get_nested_str(root, &["src_endpoint", "hostname"])
        };
        push_ip_obs(
            get_nested_str(root, &["src_endpoint", "ip"]),
            src_host_raw,
            event_user.as_deref(),
        );

        // 3c. DHCP (`class_uid == 4004`): also check `dst_endpoint.{ip, hostname}` and `lease.*`
        if rec.class_uid == 4004 {
            let dst_ip = get_nested_str(root, &["dst_endpoint", "ip"]);
            let dst_host = get_nested_str(root, &["dst_endpoint", "hostname"]);
            let lease_host = get_nested_str(root, &["lease", "hostname"])
                .or_else(|| get_nested_str(root, &["lease", "host"]));
            let lease_ip = get_nested_str(root, &["lease", "ip"])
                .or_else(|| get_nested_str(root, &["lease", "ip_addr"]))
                .or_else(|| get_nested_str(root, &["lease", "assigned_ip"]));
            let lease_user = get_nested_str(root, &["lease", "user"])
                .or_else(|| get_nested_str(root, &["lease", "username"]));

            push_ip_obs(
                dst_ip,
                dst_host.or(lease_host),
                lease_user.or(event_user.as_deref()),
            );
            if lease_ip.is_some() {
                push_ip_obs(
                    lease_ip,
                    lease_host.or(dst_host),
                    lease_user.or(event_user.as_deref()),
                );
            }
        }
    }

    let mut sid_bindings: Vec<IdentitySidObservation> = sid_map.into_values().collect();
    sid_bindings.sort_unstable_by(|a, b| {
        a.sid
            .cmp(&b.sid)
            .then_with(|| a.source_type_id.cmp(&b.source_type_id))
    });

    let mut sensor_bindings: Vec<IdentitySensorObservation> = sensor_map.into_values().collect();
    sensor_bindings.sort_unstable_by(|a, b| {
        a.sensor_id
            .cmp(&b.sensor_id)
            .then_with(|| a.source_type_id.cmp(&b.source_type_id))
    });

    // Chronological per-IP pre-coalescing: sort observations by timestamp and ONLY coalesce
    // adjacent same-key `(hostname, user, priority, source_type_id)` intervals with gap <= 1 hour
    // and ZERO intervening observations for a different host!
    let mut ip_intervals: Vec<IdentityIpIntervalObservation> = Vec::new();
    for (ip, mut obs_list) in raw_ip_obs {
        obs_list.sort_unstable_by(|a, b| {
            a.ts.cmp(&b.ts)
                .then_with(|| b.is_termination.cmp(&a.is_termination))
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| a.source_type_id.cmp(&b.source_type_id))
                .then_with(|| a.host_lower.cmp(&b.host_lower))
                .then_with(|| a.user_lower.cmp(&b.user_lower))
        });

        let mut open: Vec<OpenIpInterval> = Vec::new();
        for obs in obs_list {
            // OCSF DHCP Release (7) / Expire (9): terminate any preceding open interval for
            // `(ip, host)` (or all open intervals on `ip` if no hostname was provided) WITHOUT
            // emitting an active lease grant!
            if obs.is_termination {
                let mut i = 0;
                while i < open.len() {
                    let matches_host = match obs.host_lower.as_deref() {
                        Some(term_host) => open[i]
                            .host_lower
                            .as_deref()
                            .is_none_or(|oh| same_machine_host_lc(oh, term_host)),
                        None => true,
                    };
                    if matches_host {
                        let finished = open.swap_remove(i);
                        ip_intervals.push(IdentityIpIntervalObservation {
                            ip,
                            hostname: finished.host_display,
                            user: finished.user_display,
                            priority: finished.priority,
                            source_type_id: finished.source_type_id,
                            valid_from_ms: finished.valid_from_ms,
                            valid_to_ms: finished.valid_to_ms,
                        });
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            // If this observation names a host, flush & close any open interval belonging to a
            // DIFFERENT machine so later observations for the old host can never bridge across it.
            if let Some(ref obs_host_lc) = obs.host_lower {
                let mut i = 0;
                while i < open.len() {
                    let conflicts = open[i]
                        .host_lower
                        .as_deref()
                        .is_some_and(|h| !same_machine_host_lc(h, obs_host_lc));
                    if conflicts {
                        let finished = open.swap_remove(i);
                        ip_intervals.push(IdentityIpIntervalObservation {
                            ip,
                            hostname: finished.host_display,
                            user: finished.user_display,
                            priority: finished.priority,
                            source_type_id: finished.source_type_id,
                            valid_from_ms: finished.valid_from_ms,
                            valid_to_ms: finished.valid_to_ms,
                        });
                    } else {
                        i += 1;
                    }
                }
            }

            if let Some(pos) = open.iter().position(|iv| {
                iv.host_lower == obs.host_lower
                    && iv.user_lower == obs.user_lower
                    && iv.priority == obs.priority
                    && iv.source_type_id == obs.source_type_id
            }) {
                let gap = obs.ts.saturating_sub(open[pos].valid_to_ms);
                if gap <= ENTITY_DIR_COALESCE_GAP_MS {
                    if obs.ts > open[pos].valid_to_ms {
                        open[pos].valid_to_ms = obs.ts;
                    }
                } else {
                    let finished = open.swap_remove(pos);
                    ip_intervals.push(IdentityIpIntervalObservation {
                        ip,
                        hostname: finished.host_display,
                        user: finished.user_display,
                        priority: finished.priority,
                        source_type_id: finished.source_type_id,
                        valid_from_ms: finished.valid_from_ms,
                        valid_to_ms: finished.valid_to_ms,
                    });
                    open.push(OpenIpInterval {
                        host_lower: obs.host_lower,
                        user_lower: obs.user_lower,
                        host_display: obs.host_display,
                        user_display: obs.user_display,
                        priority: obs.priority,
                        source_type_id: obs.source_type_id,
                        valid_from_ms: obs.ts,
                        valid_to_ms: obs.ts,
                    });
                }
            } else {
                open.push(OpenIpInterval {
                    host_lower: obs.host_lower,
                    user_lower: obs.user_lower,
                    host_display: obs.host_display,
                    user_display: obs.user_display,
                    priority: obs.priority,
                    source_type_id: obs.source_type_id,
                    valid_from_ms: obs.ts,
                    valid_to_ms: obs.ts,
                });
            }
        }

        for finished in open {
            ip_intervals.push(IdentityIpIntervalObservation {
                ip,
                hostname: finished.host_display,
                user: finished.user_display,
                priority: finished.priority,
                source_type_id: finished.source_type_id,
                valid_from_ms: finished.valid_from_ms,
                valid_to_ms: finished.valid_to_ms,
            });
        }
    }

    ip_intervals.sort_unstable_by(|a, b| {
        a.ip.cmp(&b.ip)
            .then_with(|| a.valid_from_ms.cmp(&b.valid_from_ms))
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.source_type_id.cmp(&b.source_type_id))
            .then_with(|| a.hostname.cmp(&b.hostname))
            .then_with(|| a.user.cmp(&b.user))
    });

    SegmentIdentitySidecar {
        segment_id: segment_id.to_string(),
        tenant_id: tenant_id.to_string(),
        min_event_time_ms: if any_ts { min_ts } else { 0 },
        max_event_time_ms: if any_ts { max_ts } else { 0 },
        source_type_names,
        sid_bindings,
        sensor_bindings,
        ip_intervals,
    }
}

/// Traverse multi-level array offsets from top-level row range `[r0..r1)` to leaf element range.
pub(crate) fn follow_level_offsets_range(
    level_offsets: &[Vec<u32>],
    r0: usize,
    r1: usize,
) -> (usize, usize) {
    if level_offsets.is_empty() {
        return (0, 0);
    }
    let mut s = level_offsets[0].get(r0).copied().unwrap_or(0) as usize;
    let mut e = level_offsets[0].get(r1).copied().unwrap_or(s as u32) as usize;
    for lvl in &level_offsets[1..] {
        s = lvl.get(s).copied().unwrap_or(0) as usize;
        e = lvl.get(e).copied().unwrap_or(s as u32) as usize;
    }
    (s, e)
}

/// If both `message` and `raw_data` exist as homogeneous String columns, compute 1-bit `msg_eq_raw` dedup:
/// clear `message[i]` wherever `message[i] == raw_data[i]` (and both present) so ALL `raw_data`
/// payloads stay 100% homogeneous & contiguous in `raw_data`.
fn compute_and_apply_msg_eq_raw_dedup(
    scalar_columns: &mut BTreeMap<String, ColumnData>,
) -> Option<PresenceBitmap> {
    let has_both = matches!(
        (scalar_columns.get("message"), scalar_columns.get("raw_data")),
        (
            Some(ColumnData {
                values: ColumnValues::String(_),
                json_types: None,
                ..
            }),
            Some(ColumnData {
                values: ColumnValues::String(_),
                json_types: None,
                ..
            })
        )
    );
    if !has_both {
        return None;
    }

    let (raw_pres, raw_vals) = match scalar_columns.get("raw_data").unwrap() {
        ColumnData {
            presence,
            values: ColumnValues::String(v),
            ..
        } => (presence.clone(), v.clone()),
        _ => unreachable!(),
    };

    let msg_col = scalar_columns.get_mut("message").unwrap();
    let len = msg_col.len();
    let mut eq_bm = PresenceBitmap::new_all_false(len);
    let mut dedup_count = 0usize;

    if let ColumnValues::String(msg_vals) = &mut msg_col.values {
        for i in 0..len {
            if msg_col.presence.get(i) && raw_pres.get(i) && msg_vals[i] == raw_vals[i] {
                eq_bm.set(i, true);
                msg_vals[i].clear();
                dedup_count += 1;
            }
        }
    }

    if dedup_count > 0 {
        Some(eq_bm)
    } else {
        None
    }
}

/// Elide `metadata.uid` strings whenever `metadata.uid[i] == uuid::Uuid::from_bytes(_id[i]).to_string()`,
/// storing ONLY a 1-bit `uid_eq_id` bitmap (eliminates ~18 B/ev duplicate UUID entropy on real VRL logs!).
///
/// Returns `Some((eq_bitmap, all_present_elided))` when at least one row was elided, where
/// `all_present_elided == true` proves ZERO non-elided vendor `metadata.uid` strings remain in
/// this stripe (unlocking 0-I/O `id_filter` pruning on `metadata.uid = "<uuid>"`).
fn compute_and_apply_uid_eq_id_elision(
    scalar_columns: &mut BTreeMap<String, ColumnData>,
) -> Option<(PresenceBitmap, bool)> {
    let ids = match scalar_columns.get(COL_ID) {
        Some(ColumnData {
            values: ColumnValues::Fixed16(v),
            ..
        }) => v.clone(),
        _ => return None,
    };

    let uid_col = match scalar_columns.get_mut("metadata.uid") {
        Some(c) if matches!(c.values, ColumnValues::String(_)) && c.json_types.is_none() => c,
        _ => return None,
    };

    let uid_len = uid_col.len();
    let len = uid_len.min(ids.len());
    let mut eq_bm = PresenceBitmap::new_all_false(uid_len);
    let mut elided = 0usize;
    let mut non_elided_present = 0usize;
    let mut buf = [0u8; uuid::fmt::Hyphenated::LENGTH];

    if let ColumnValues::String(uid_vals) = &mut uid_col.values {
        for i in 0..uid_len {
            if !uid_col.presence.get(i) {
                continue;
            }
            if i < len && uid_vals[i].len() == uuid::fmt::Hyphenated::LENGTH {
                let canon = uuid::Uuid::from_bytes(ids[i])
                    .hyphenated()
                    .encode_lower(&mut buf);
                if uid_vals[i].as_str() == canon {
                    eq_bm.set(i, true);
                    uid_vals[i].clear();
                    elided += 1;
                    continue;
                }
            }
            non_elided_present += 1;
        }
    }

    if elided > 0 {
        Some((eq_bm, non_elided_present == 0))
    } else {
        None
    }
}

/// Compute a 1-bit `time_eq_event_time` bitmap whenever payload `"time"` (`Int64`, non-polymorphic)
/// equals `_event_time_ms` (`Int64`, non-polymorphic) so duplicate `"time"` integers are elided on
/// the wire while `_event_time_ms` remains untouched and `"time"` zone maps stay exact!
fn compute_time_eq_event_time_bitmap(
    scalar_columns: &BTreeMap<String, ColumnData>,
) -> Option<PresenceBitmap> {
    let (ev_pres, ev_vals) = match scalar_columns.get(COL_EVENT_TIME_MS) {
        Some(ColumnData {
            presence,
            values: ColumnValues::Int64(v),
            json_types: None,
        }) => (presence, v),
        _ => return None,
    };

    let (t_pres, t_vals) = match scalar_columns.get("time") {
        Some(ColumnData {
            presence,
            values: ColumnValues::Int64(v),
            json_types: None,
        }) => (presence, v),
        _ => return None,
    };

    let n = t_pres.len.min(t_vals.len());
    let limit = n.min(ev_pres.len).min(ev_vals.len());
    let mut eq_bm = PresenceBitmap::new_all_false(n);
    let mut elided = 0usize;
    for i in 0..limit {
        if t_pres.get(i) && ev_pres.get(i) && t_vals[i] == ev_vals[i] {
            eq_bm.set(i, true);
            elided += 1;
        }
    }

    if elided > 0 {
        Some(eq_bm)
    } else {
        None
    }
}

/// Planned intra-stripe `CloneElision` or `FdElision` payload for one elided target column.
struct StripeElisionPlan {
    is_fd: bool,
    ref_col: String,
    compressed: Vec<u8>,
    uncompressed_len: u32,
}

impl StripeElisionPlan {
    #[inline]
    fn codec(&self) -> ColumnCodec {
        if self.is_fd {
            ColumnCodec::FdElision
        } else {
            ColumnCodec::CloneElision
        }
    }
}

#[inline]
fn is_protected_elision_target(col_name: &str) -> bool {
    matches!(
        col_name,
        COL_ID
            | COL_EVENT_TIME_MS
            | COL_SOURCE_TYPE_ID
            | COL_SOURCE_TYPE
            | COL_JSON_META
            | UNMAPPED_TAIL_COLUMN
            | "raw_data"
            | "message"
            | "time"
            | "metadata.uid"
    )
}

#[inline]
fn is_disallowed_elision_source(col_name: &str) -> bool {
    matches!(
        col_name,
        COL_JSON_META | UNMAPPED_TAIL_COLUMN | "raw_data" | "message" | "time"
    )
}

fn estimate_str_col_uncomp_len(col: &ColumnData) -> u32 {
    if let ColumnValues::String(vals) = &col.values {
        let n = col.presence.len.min(vals.len());
        let bytes: usize = (0..n)
            .filter(|&i| col.presence.get(i))
            .map(|i| vals[i].len())
            .sum();
        bytes
            .saturating_add(n.saturating_mul(2))
            .saturating_add(n.div_ceil(8))
            .saturating_add(16)
            .min(u32::MAX as usize) as u32
    } else {
        0
    }
}

fn estimate_i64_col_uncomp_len(col: &ColumnData) -> u32 {
    let n = col.presence.len;
    n.saturating_mul(8)
        .saturating_add(n.div_ceil(8))
        .saturating_add(16)
        .min(u32::MAX as usize) as u32
}

/// Plan intra-stripe `CloneElision` (exact clones + Entra Base64 derived transforms) and
/// `FdElision` (`OCSF_FD_PAIRS`) enforcing the strict **Depth-1 Planner Invariant**:
/// a column whose source is itself elided is NEVER elided, and a pinned source is NEVER elided.
///
/// MUST run BEFORE `compute_and_apply_msg_eq_raw_dedup` and `compute_and_apply_uid_eq_id_elision`
/// clear matching strings in-place so `metadata.uid` exposes its true original values!
fn plan_stripe_clone_fd_elisions(
    scalar_columns: &BTreeMap<String, ColumnData>,
    zstd_level: i32,
) -> Result<HashMap<String, StripeElisionPlan>> {
    use crate::storage::clone_fd::{
        encode_fd_column, encode_i64_clone_column, encode_str_clone_column, CloneValueKind,
        OCSF_CLONE_PAIRS, OCSF_DERIVED_PAIRS, OCSF_FD_PAIRS,
    };

    let mut plans: HashMap<String, StripeElisionPlan> = HashMap::new();
    let mut elided_targets: HashSet<&str> = HashSet::new();
    let mut pinned_sources: HashSet<&str> = HashSet::new();

    // 1. Exact intra-stripe clone pairs (`String` & `Int64`).
    for spec in OCSF_CLONE_PAIRS {
        if is_protected_elision_target(spec.target_col)
            || is_disallowed_elision_source(spec.source_col)
            || spec.target_col == spec.source_col
            || elided_targets.contains(spec.target_col)
            || pinned_sources.contains(spec.target_col)
            || elided_targets.contains(spec.source_col)
        {
            continue;
        }
        let (Some(tgt_col), Some(src_col)) = (
            scalar_columns.get(spec.target_col),
            scalar_columns.get(spec.source_col),
        ) else {
            continue;
        };
        if tgt_col.json_types.is_some()
            || src_col.json_types.is_some()
            || tgt_col.presence.len != src_col.presence.len
        {
            continue;
        }
        let n = tgt_col.presence.len;
        if n == 0 {
            continue;
        }

        match (spec.kind, &src_col.values, &tgt_col.values) {
            (
                CloneValueKind::String,
                ColumnValues::String(src_vals),
                ColumnValues::String(tgt_vals),
            ) if src_vals.len() == n && tgt_vals.len() == n => {
                let src_opt: Vec<Option<&str>> = (0..n)
                    .map(|i| src_col.presence.get(i).then_some(src_vals[i].as_str()))
                    .collect();
                let tgt_opt: Vec<Option<&str>> = (0..n)
                    .map(|i| tgt_col.presence.get(i).then_some(tgt_vals[i].as_str()))
                    .collect();
                if let Some(chunk) = encode_str_clone_column(&src_opt, &tgt_opt, zstd_level)? {
                    let wire = chunk.to_wire_bytes()?;
                    let _ = ensure_chunk_within_cap("CloneElisionStr", wire.len())?;
                    elided_targets.insert(spec.target_col);
                    pinned_sources.insert(spec.source_col);
                    plans.insert(
                        spec.target_col.to_string(),
                        StripeElisionPlan {
                            is_fd: false,
                            ref_col: spec.source_col.to_string(),
                            compressed: wire,
                            uncompressed_len: estimate_str_col_uncomp_len(tgt_col),
                        },
                    );
                }
            }
            (
                CloneValueKind::Int64,
                ColumnValues::Int64(src_vals),
                ColumnValues::Int64(tgt_vals),
            ) if src_vals.len() == n && tgt_vals.len() == n => {
                let src_opt: Vec<Option<i64>> = (0..n)
                    .map(|i| src_col.presence.get(i).then_some(src_vals[i]))
                    .collect();
                let tgt_opt: Vec<Option<i64>> = (0..n)
                    .map(|i| tgt_col.presence.get(i).then_some(tgt_vals[i]))
                    .collect();
                if let Some(chunk) = encode_i64_clone_column(&src_opt, &tgt_opt, zstd_level)? {
                    let wire = chunk.to_wire_bytes()?;
                    let _ = ensure_chunk_within_cap("CloneElisionI64", wire.len())?;
                    elided_targets.insert(spec.target_col);
                    pinned_sources.insert(spec.source_col);
                    plans.insert(
                        spec.target_col.to_string(),
                        StripeElisionPlan {
                            is_fd: false,
                            ref_col: spec.source_col.to_string(),
                            compressed: wire,
                            uncompressed_len: estimate_i64_col_uncomp_len(tgt_col),
                        },
                    );
                }
            }
            _ => {}
        }
    }

    // 2. Reversible derived-transform pairs (e.g. Entra `uniqueTokenIdentifier == base64(id)`).
    //    Ordered with physical `metadata.uid` BEFORE `actor.session.uid` so depth-1 holds cleanly.
    for &(target_col, source_col) in OCSF_DERIVED_PAIRS {
        if is_protected_elision_target(target_col)
            || is_disallowed_elision_source(source_col)
            || target_col == source_col
            || elided_targets.contains(target_col)
            || pinned_sources.contains(target_col)
            || elided_targets.contains(source_col)
        {
            continue;
        }
        let (Some(tgt_col), Some(src_col)) = (
            scalar_columns.get(target_col),
            scalar_columns.get(source_col),
        ) else {
            continue;
        };
        if tgt_col.json_types.is_some()
            || src_col.json_types.is_some()
            || tgt_col.presence.len != src_col.presence.len
        {
            continue;
        }
        let n = tgt_col.presence.len;
        if n == 0 {
            continue;
        }
        if let (ColumnValues::String(src_vals), ColumnValues::String(tgt_vals)) =
            (&src_col.values, &tgt_col.values)
        {
            if src_vals.len() != n || tgt_vals.len() != n {
                continue;
            }
            let src_opt: Vec<Option<&str>> = (0..n)
                .map(|i| src_col.presence.get(i).then_some(src_vals[i].as_str()))
                .collect();
            let tgt_opt: Vec<Option<&str>> = (0..n)
                .map(|i| tgt_col.presence.get(i).then_some(tgt_vals[i].as_str()))
                .collect();
            if let Some(chunk) = encode_str_clone_column(&src_opt, &tgt_opt, zstd_level)? {
                let wire = chunk.to_wire_bytes()?;
                let _ = ensure_chunk_within_cap("CloneElisionDerived", wire.len())?;
                elided_targets.insert(target_col);
                pinned_sources.insert(source_col);
                plans.insert(
                    target_col.to_string(),
                    StripeElisionPlan {
                        is_fd: false,
                        ref_col: source_col.to_string(),
                        compressed: wire,
                        uncompressed_len: estimate_str_col_uncomp_len(tgt_col),
                    },
                );
            }
        }
    }

    // 3. Functional-dependency lookup-table pairs (`key_col: Int64 -> value_col: String`).
    for &(key_col_name, val_col_name) in OCSF_FD_PAIRS {
        if is_protected_elision_target(val_col_name)
            || is_disallowed_elision_source(key_col_name)
            || key_col_name == val_col_name
            || elided_targets.contains(val_col_name)
            || pinned_sources.contains(val_col_name)
            || elided_targets.contains(key_col_name)
        {
            continue;
        }
        let (Some(key_col), Some(val_col)) = (
            scalar_columns.get(key_col_name),
            scalar_columns.get(val_col_name),
        ) else {
            continue;
        };
        if key_col.json_types.is_some()
            || val_col.json_types.is_some()
            || key_col.presence.len != val_col.presence.len
        {
            continue;
        }
        let n = val_col.presence.len;
        if n == 0 {
            continue;
        }
        if let (ColumnValues::Int64(key_vals), ColumnValues::String(val_strs)) =
            (&key_col.values, &val_col.values)
        {
            if key_vals.len() != n || val_strs.len() != n {
                continue;
            }
            let keys_opt: Vec<Option<i64>> = (0..n)
                .map(|i| key_col.presence.get(i).then_some(key_vals[i]))
                .collect();
            let vals_opt: Vec<Option<&str>> = (0..n)
                .map(|i| val_col.presence.get(i).then_some(val_strs[i].as_str()))
                .collect();
            if let Some(wire) = encode_fd_column(&keys_opt, &vals_opt, zstd_level)? {
                let _ = ensure_chunk_within_cap("FdElision", wire.len())?;
                elided_targets.insert(val_col_name);
                pinned_sources.insert(key_col_name);
                plans.insert(
                    val_col_name.to_string(),
                    StripeElisionPlan {
                        is_fd: true,
                        ref_col: key_col_name.to_string(),
                        compressed: wire,
                        uncompressed_len: estimate_str_col_uncomp_len(val_col),
                    },
                );
            }
        }
    }

    Ok(plans)
}

/// Zero-copy stripe-level [`crate::storage::skeleton_ref::ColRefLookup`] over eligible
/// non-polymorphic promoted OCSF `String` columns (capped at `MAX_V3_REF_COLUMNS_PER_COL = 256`
/// so the union across all super-blocks in a stripe can never exceed footer CF4 caps).
struct StripeColRefLookup<'a> {
    columns: Vec<(&'a str, &'a PresenceBitmap, &'a [String])>,
}

impl<'a> StripeColRefLookup<'a> {
    fn build(
        scalar_columns: &'a BTreeMap<String, ColumnData>,
        orig_metadata_uid: Option<&'a [String]>,
    ) -> Self {
        let mut cands: Vec<(&'a str, &'a PresenceBitmap, &'a [String], usize)> = Vec::new();
        for (path, col) in scalar_columns {
            if matches!(
                path.as_str(),
                "raw_data" | "message" | UNMAPPED_TAIL_COLUMN | COL_JSON_META
            ) || col.json_types.is_some()
            {
                continue;
            }
            if let ColumnValues::String(vals) = &col.values {
                let slice: &'a [String] = if path == "metadata.uid" {
                    orig_metadata_uid.unwrap_or(vals.as_slice())
                } else {
                    vals.as_slice()
                };
                let n = col.presence.len.min(slice.len());
                let total_bytes: usize = (0..n)
                    .filter(|&i| col.presence.get(i))
                    .map(|i| slice[i].len())
                    .sum();
                if total_bytes > 0 {
                    cands.push((path.as_str(), &col.presence, slice, total_bytes));
                }
            }
        }
        cands.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.cmp(b.0)));
        cands.truncate(crate::storage::seg_v3::MAX_V3_REF_COLUMNS_PER_COL);
        Self {
            columns: cands.into_iter().map(|(p, pr, s, _)| (p, pr, s)).collect(),
        }
    }

    #[inline]
    fn slice(&self, row_offset: usize, row_len: usize) -> SliceColRefLookup<'_, 'a> {
        SliceColRefLookup {
            parent: self,
            row_offset,
            row_len,
        }
    }
}

struct SliceColRefLookup<'b, 'a> {
    parent: &'b StripeColRefLookup<'a>,
    row_offset: usize,
    row_len: usize,
}

impl crate::storage::skeleton_ref::ColRefLookup for SliceColRefLookup<'_, '_> {
    #[inline]
    fn column_count(&self) -> usize {
        self.parent.columns.len()
    }

    #[inline]
    fn column_path(&self, col_idx: usize) -> Option<&str> {
        self.parent.columns.get(col_idx).map(|(p, _, _)| *p)
    }

    #[inline]
    fn get_col_value(&self, col_idx: usize, row_idx: usize) -> Option<&str> {
        if row_idx >= self.row_len {
            return None;
        }
        let (_, presence, vals) = self.parent.columns.get(col_idx)?;
        let abs = self.row_offset + row_idx;
        if abs < presence.len && abs < vals.len() && presence.get(abs) {
            Some(vals[abs].as_str())
        } else {
            None
        }
    }
}

/// Attempt to encode `col_data[row_range]` with a `v2.7.10` P1 codec (`Fixed16DeltaZstd`,
/// `SkeletonRefZstd`, or `UuidZstd`), returning self-framed compressed bytes ready to write
/// directly to the segment sink (NO additional outer Zstd pass!).
///
/// On `SkeletonRefZstd` `EncodeOutcome::FallbackPlain`, returns the already-compressed plain
/// `ColumnCodec::ZstdStrings` bytes directly without re-compressing.
#[allow(clippy::too_many_arguments)]
/// Partition `0..s_rows` into contiguous greedy chunks for a `v2.7.10` `SkeletonRefZstd`-eligible
/// string column (`raw_data` or non-`msg_eq_raw` `message`), completely independent of stripe
/// `mb_size` / `sb_size` (`P1-A` / `P1-B`):
/// - Packs consecutive rows into the largest contiguous range `[r0..r1)` satisfying
///   `(r1 - r0) <= skel_max_rows && sum_bytes(r0..r1) <= skel_max_input_bytes`.
/// - Isolates any single outlier row exceeding `skel_max_input_bytes` as its own 1-row chunk
///   (encoded as `ZstdStrings`) and immediately resumes greedy `SkeletonRefZstd` packing on the
///   next row with zero collateral damage to neighbors or `mb_size`.
/// - Enforces `ranges.len() <= MAX_V3_MINI_CHUNKS_PER_COL` (`4,096`) by coalescing the tail on
///   adversarial inputs.
fn plan_skeleton_greedy_chunks(
    col_data: &ColumnData,
    s_rows: usize,
    skel_max_rows: usize,
    skel_max_input_bytes: usize,
) -> Vec<(usize, usize)> {
    if s_rows == 0 {
        return Vec::new();
    }
    let ColumnValues::String(vals) = &col_data.values else {
        return vec![(0, s_rows)];
    };
    if skel_max_rows == 0 || skel_max_input_bytes == 0 || vals.len() < s_rows {
        return vec![(0, s_rows)];
    }
    let max_chunks = crate::storage::seg_v3::MAX_V3_MINI_CHUNKS_PER_COL;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut r0 = 0usize;
    while r0 < s_rows {
        if ranges.len() + 1 >= max_chunks {
            ranges.push((r0, s_rows));
            break;
        }
        let first_bytes = if col_data.presence.get(r0) {
            vals[r0].len()
        } else {
            0
        };
        if first_bytes > skel_max_input_bytes {
            ranges.push((r0, r0 + 1));
            r0 += 1;
            continue;
        }
        let mut r1 = r0 + 1;
        let mut bytes = first_bytes;
        let row_limit = (r0 + skel_max_rows).min(s_rows);
        while r1 < row_limit {
            let next_bytes = if col_data.presence.get(r1) {
                vals[r1].len()
            } else {
                0
            };
            if bytes.saturating_add(next_bytes) > skel_max_input_bytes {
                break;
            }
            bytes += next_bytes;
            r1 += 1;
        }
        ranges.push((r0, r1));
        r0 = r1;
    }
    ranges
}

fn try_encode_v2710_slice(
    col_path: &str,
    col_data: &ColumnData,
    row_range: std::ops::Range<usize>,
    dedup_bm: Option<&PresenceBitmap>,
    col_zstd: i32,
    cfg_zstd: i32,
    col_ref_lookup: Option<&StripeColRefLookup<'_>>,
    skel_cfg: &crate::storage::skeleton_ref::SkeletonRefConfig,
    skel_max_input_bytes: usize,
    skel_max_rows: usize,
) -> Result<Option<(ColumnCodec, Vec<u8>, u32, Vec<String>)>> {
    if col_data.json_types.is_some() {
        return Ok(None);
    }
    let r0 = row_range.start;
    let r1 = row_range.end;
    let n = r1.saturating_sub(r0);
    if n == 0 {
        return Ok(None);
    }

    // 1. `_id`: `Fixed16DeltaZstd` (`NAN-6527`).
    if col_path == COL_ID {
        if let ColumnValues::Fixed16(vals) = &col_data.values {
            if r1 <= vals.len()
                && r1 <= col_data.presence.len
                && (r0..r1).all(|i| col_data.presence.get(i))
            {
                let (bytes, _used_delta) =
                    crate::storage::id_codec::encode_fixed16_ids_adaptive(&vals[r0..r1], cfg_zstd)?;
                let uncomp = ensure_chunk_within_cap("Fixed16DeltaZstd", n.saturating_mul(16))?;
                return Ok(Some((ColumnCodec::Fixed16DeltaZstd, bytes, uncomp, Vec::new())));
            }
        }
        return Ok(None);
    }

    // 2. `raw_data` & non-`msg_eq_raw` `message`: `SkeletonRefZstd` (`NAN-6528`).
    if (col_path == "raw_data" || col_path == "message") && dedup_bm.is_none() {
        if let ColumnValues::String(vals) = &col_data.values {
            if r1 <= vals.len() && r1 <= col_data.presence.len && n <= skel_max_rows {
                let raw_bytes: usize = (r0..r1)
                    .filter(|&i| col_data.presence.get(i))
                    .map(|i| vals[i].len())
                    .sum();
                if raw_bytes > 0 && raw_bytes <= skel_max_input_bytes {
                    let rows: Vec<Option<&str>> = (r0..r1)
                        .map(|i| col_data.presence.get(i).then_some(vals[i].as_str()))
                        .collect();
                    let outcome = match col_ref_lookup {
                        Some(l) => {
                            let view = l.slice(r0, n);
                            crate::storage::skeleton_ref::encode_stripe(&rows, &view, skel_cfg)?
                        }
                        None => crate::storage::skeleton_ref::encode_stripe(
                            &rows,
                            &crate::storage::skeleton_ref::EmptyColRefLookup,
                            skel_cfg,
                        )?,
                    };
                    return match outcome {
                        crate::storage::skeleton_ref::EncodeOutcome::SkeletonRef(enc) => {
                            let _ = ensure_chunk_within_cap("SkeletonRefZstd", enc.bytes.len())?;
                            Ok(Some((
                                ColumnCodec::SkeletonRefZstd,
                                enc.bytes,
                                enc.uncompressed_len,
                                enc.col_ref_table.paths,
                            )))
                        }
                        crate::storage::skeleton_ref::EncodeOutcome::FallbackPlain {
                            plain_zstd_bytes,
                            plain_uncompressed_len,
                            ..
                        } => Ok(Some((
                            ColumnCodec::ZstdStrings,
                            plain_zstd_bytes,
                            plain_uncompressed_len,
                            Vec::new(),
                        ))),
                    };
                }
            }
        }
        return Ok(None);
    }

    // 3. UUID-dominated String columns: `UuidZstd` (`NAN-6529`).
    if dedup_bm.is_none()
        && col_path != UNMAPPED_TAIL_COLUMN
        && col_path != COL_JSON_META
    {
        if let ColumnValues::String(vals) = &col_data.values {
            if r1 <= vals.len() && r1 <= col_data.presence.len {
                let rows: Vec<Option<&str>> = (r0..r1)
                    .map(|i| col_data.presence.get(i).then_some(vals[i].as_str()))
                    .collect();
                if crate::storage::uuid_codec::should_try_uuid_codec(&rows) {
                    if let Some(uid_bytes) =
                        crate::storage::uuid_codec::encode_uuid_column(&rows, col_zstd)?
                    {
                        let _ = ensure_chunk_within_cap("UuidZstd", uid_bytes.len())?;
                        let raw_str_bytes: usize =
                            rows.iter().filter_map(|r| *r).map(str::len).sum();
                        let uncomp_est = raw_str_bytes
                            .saturating_add(n.saturating_mul(2))
                            .saturating_add(n.div_ceil(8))
                            .saturating_add(16)
                            .min(u32::MAX as usize) as u32;
                        return Ok(Some((
                            ColumnCodec::UuidZstd,
                            uid_bytes,
                            uncomp_est,
                            Vec::new(),
                        )));
                    }
                }
            }
        }
    }

    Ok(None)
}

fn encode_jsonb_value(val: &Value, str_map: &HashMap<String, u32>, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.push(JSONB_NULL),
        Value::Bool(false) => out.push(JSONB_FALSE),
        Value::Bool(true) => out.push(JSONB_TRUE),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push(JSONB_I64);
                write_varint_u64(zigzag_encode(i), out);
            } else if let Some(u) = n.as_u64() {
                out.push(JSONB_U64);
                write_varint_u64(u, out);
            } else {
                out.push(JSONB_F64);
                out.extend_from_slice(&n.as_f64().unwrap_or(0.0).to_le_bytes());
            }
        }
        Value::String(s) => {
            if let Some(&idx) = str_map.get(s.as_str()) {
                out.push(JSONB_STR_INTERNED);
                write_varint_u32(idx, out);
            } else if let Some(octets) = parse_canonical_ipv4(s) {
                out.push(JSONB_IPV4);
                out.extend_from_slice(&octets);
            } else if let Some(hex_bytes) = try_pack_lower_hex(s) {
                out.push(JSONB_HEX_LOWER);
                write_varint_u32(hex_bytes.len() as u32, out);
                out.extend_from_slice(&hex_bytes);
            } else {
                out.push(JSONB_STR_INLINE);
                write_varint_u32(s.len() as u32, out);
                out.extend_from_slice(s.as_bytes());
            }
        }
        Value::Array(arr) => {
            out.push(JSONB_ARRAY);
            write_varint_u32(arr.len() as u32, out);
            for item in arr {
                encode_jsonb_value(item, str_map, out);
            }
        }
        Value::Object(map) => {
            out.push(JSONB_OBJECT);
            write_varint_u32(map.len() as u32, out);
            for (k, v) in map {
                if let Some(&idx) = str_map.get(k.as_str()) {
                    write_varint_u32((idx << 1) | 1, out);
                } else {
                    write_varint_u32((k.len() as u32) << 1, out);
                    out.extend_from_slice(k.as_bytes());
                }
                encode_jsonb_value(v, str_map, out);
            }
        }
    }
}

// ============================================================================
// Per-Column Codecs (Encode & Decode shared with `reader.rs`)
// ============================================================================

/// Compress one column stream independently using the tightest codec for its path & distribution.
/// When `col.json_types` is `Some(jt)` (polymorphic column), wraps `[u32 inner_len][inner][jt]`
/// before Zstd (`0 B` overhead when `json_types` is `None`!).
fn compress_column(
    col_path: &str,
    col: &ColumnData,
    dedup_bm: Option<&PresenceBitmap>,
    zstd_level: i32,
) -> Result<(ColumnCodec, Vec<u8>, u32)> {
    compress_column_with_mode(col_path, col, dedup_bm, zstd_level, false)
}

fn compress_column_with_mode(
    col_path: &str,
    col: &ColumnData,
    dedup_bm: Option<&PresenceBitmap>,
    zstd_level: i32,
    fast_l1: bool,
) -> Result<(ColumnCodec, Vec<u8>, u32)> {
    let wrap_and_compress = |raw: Vec<u8>| -> Result<(Vec<u8>, u32)> {
        if let Some(ref jt) = col.json_types {
            let mut wrapped = Vec::with_capacity(4 + raw.len() + jt.len());
            wrapped.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            wrapped.extend_from_slice(&raw);
            wrapped.extend_from_slice(jt);
            let uncomp = ensure_chunk_within_cap("ColumnChunk", wrapped.len())?;
            let compressed = crate::storage::zstd_pool::compress(&wrapped, zstd_level)?;
            Ok((compressed, uncomp))
        } else {
            let uncomp = ensure_chunk_within_cap("ColumnChunk", raw.len())?;
            let compressed = crate::storage::zstd_pool::compress(&raw, zstd_level)?;
            Ok((compressed, uncomp))
        }
    };

    match &col.values {
        ColumnValues::String(vals) => {
            // 1. Hunt string paths -> `FSST + Zstd` (independent byte range for H4 regex scans!).
            // Skipped in `fast_l1` mode to eliminate FSST symbol-table training CPU on ephemeral L1s.
            if !fast_l1 && dedup_bm.is_none() && is_fsst_hunt_path(col_path) {
                let total_bytes: usize = vals.iter().map(|s| s.len()).sum();
                let non_empty = vals.iter().filter(|s| !s.is_empty()).count();
                if total_bytes >= 256 && non_empty >= 8 {
                    let raw = encode_fsst_strings(&col.presence, vals);
                    let (compressed, uncomp) = wrap_and_compress(raw)?;
                    return Ok((ColumnCodec::FsstZstd, compressed, uncomp));
                }
            }

            // 2. Canonical IPv4 columns -> 4-lane byte-transposed 4-byte IPv4 + Zstd.
            if dedup_bm.is_none() && col.json_types.is_none() {
                if let Some(ipv4_raw) = try_encode_ipv4_strings(&col.presence, vals) {
                    let (compressed, uncomp) = wrap_and_compress(ipv4_raw)?;
                    return Ok((ColumnCodec::Ipv4Zstd, compressed, uncomp));
                }
            }

            // 3. Low/medium-NDV string columns (`<= 4,096` distinct values & `>= 64` rows) -> Dict + Zstd.
            if dedup_bm.is_none() && vals.len() >= 64 {
                if let Some(dict_raw) = try_encode_dict_strings(&col.presence, vals) {
                    let (compressed, uncomp) = wrap_and_compress(dict_raw)?;
                    return Ok((ColumnCodec::DictZstdStrings, compressed, uncomp));
                }
            }

            // 4. High-NDV lowercase hex hash columns (MD5/SHA-1/SHA-256) -> 2x packed binary hex + Zstd.
            if !fast_l1 && dedup_bm.is_none() && col.json_types.is_none() {
                if let Some(hex_raw) = try_encode_hex_strings(&col.presence, vals) {
                    let (compressed, uncomp) = wrap_and_compress(hex_raw)?;
                    return Ok((ColumnCodec::HexZstd, compressed, uncomp));
                }
            }

            // 5. `unmapped_tail` -> pick tightest of Plain, Split-KV, and 2-pass CLP!
            // Skipped in `fast_l1` mode (direct plain `ZstdStrings` avoids 3× trial compressions).
            if !fast_l1
                && col_path == UNMAPPED_TAIL_COLUMN
                && dedup_bm.is_none()
                && col.json_types.is_none()
            {
                let mut best_codec = ColumnCodec::ZstdStrings;
                let plain_raw = encode_plain_strings(&col.presence, vals, None);
                let (mut best_comp, mut best_uncomp) = wrap_and_compress(plain_raw)?;

                if let Some(split_raw) = try_encode_unmapped_tail_split(&col.presence, vals) {
                    let (split_comp, split_uncomp) = wrap_and_compress(split_raw)?;
                    if split_comp.len() < best_comp.len() {
                        best_codec = ColumnCodec::UnmappedTailZstd;
                        best_comp = split_comp;
                        best_uncomp = split_uncomp;
                    }
                }
                if let Some(clp_raw) = try_encode_clp_strings(&col.presence, vals, None) {
                    let (clp_comp, clp_uncomp) = wrap_and_compress(clp_raw)?;
                    if clp_comp.len() < best_comp.len() {
                        best_codec = ColumnCodec::ClpZstd;
                        best_comp = clp_comp;
                        best_uncomp = clp_uncomp;
                    }
                }
                return Ok((best_codec, best_comp, best_uncomp));
            }

            // 6. Self-contained 2-pass CLP for log/structured strings (`raw_data`, `message`, URLs, UIDs).
            if !fast_l1 {
                if let Some(clp_raw) = try_encode_clp_strings(&col.presence, vals, dedup_bm) {
                    let (compressed, clp_uncomp) = wrap_and_compress(clp_raw)?;
                    let plain_raw = encode_plain_strings(&col.presence, vals, dedup_bm);
                    let (plain_comp, plain_uncomp) = wrap_and_compress(plain_raw)?;
                    if compressed.len() < plain_comp.len() {
                        return Ok((ColumnCodec::ClpZstd, compressed, clp_uncomp));
                    } else {
                        return Ok((ColumnCodec::ZstdStrings, plain_comp, plain_uncomp));
                    }
                }
            }

            // 7. Bulk text / general strings (incl. fully-elided `metadata.uid` -> ~25 bytes!) -> Zstd.
            let raw = encode_plain_strings(&col.presence, vals, dedup_bm);
            let (compressed, uncomp) = wrap_and_compress(raw)?;
            Ok((ColumnCodec::ZstdStrings, compressed, uncomp))
        }
        ColumnValues::DictStrings { dict, codes } => {
            let plain: Vec<String> = codes
                .iter()
                .map(|&c| dict.get(c as usize).cloned().unwrap_or_default())
                .collect();
            let materialized = ColumnData {
                presence: col.presence.clone(),
                values: ColumnValues::String(plain),
                json_types: col.json_types.clone(),
            };
            compress_column_with_mode(col_path, &materialized, dedup_bm, zstd_level, fast_l1)
        }
        ColumnValues::Ipv4(vals) => {
            let mut ip_buf = [0u8; 15];
            let plain: Vec<String> = vals
                .iter()
                .enumerate()
                .map(|(i, &ip)| {
                    if col.presence.get(i) {
                        crate::storage::dremel::format_ipv4_buf(ip, &mut ip_buf).to_owned()
                    } else {
                        String::new()
                    }
                })
                .collect();
            let materialized = ColumnData {
                presence: col.presence.clone(),
                values: ColumnValues::String(plain),
                json_types: col.json_types.clone(),
            };
            compress_column_with_mode(col_path, &materialized, dedup_bm, zstd_level, fast_l1)
        }
        ColumnValues::Int64(vals) => {
            let raw = encode_i64_col_with_dedup(&col.presence, vals, dedup_bm);
            let (compressed, uncomp) = wrap_and_compress(raw)?;
            Ok((ColumnCodec::ZstdBinary, compressed, uncomp))
        }
        ColumnValues::UInt64(vals) => {
            let raw = encode_u64_col(&col.presence, vals);
            let (compressed, uncomp) = wrap_and_compress(raw)?;
            Ok((ColumnCodec::ZstdBinary, compressed, uncomp))
        }
        ColumnValues::Float64(vals) => {
            let raw = encode_f64_col(&col.presence, vals);
            let (compressed, uncomp) = wrap_and_compress(raw)?;
            Ok((ColumnCodec::ZstdBinary, compressed, uncomp))
        }
        ColumnValues::Bool(vals) => {
            let raw = encode_bool_col(&col.presence, vals);
            let (compressed, uncomp) = wrap_and_compress(raw)?;
            Ok((ColumnCodec::ZstdBinary, compressed, uncomp))
        }
        ColumnValues::Fixed16(vals) => {
            let raw = encode_fixed16_col(&col.presence, vals);
            let (compressed, uncomp) = wrap_and_compress(raw)?;
            Ok((ColumnCodec::ZstdBinary, compressed, uncomp))
        }
    }
}

fn write_presence(bm: &PresenceBitmap, out: &mut Vec<u8>) {
    out.extend_from_slice(&(bm.len as u32).to_le_bytes());
    if bm.all_true() {
        out.push(1);
    } else if !bm.any_true() {
        out.push(2);
    } else {
        out.push(0);
        out.extend_from_slice(&bm.bytes);
    }
}

/// Upper bound on row/element count accepted by any single decoded column chunk or presence bitmap.
/// Prevents corrupt/adversarial 5-byte `PresenceBitmap` headers (`len = u32::MAX`) from triggering
/// multi-GiB `Vec::with_capacity` OOM aborts before downstream length validation runs.
///
/// v2.7.6 could write a 32 MiB stripe with up to 16 Mi array elements that it then refused to read
/// (f065). The encoder stops at 4,000,000 elements; reading allows what may already be on disk.
pub(crate) const MAX_COLUMN_DECODE_ROWS: usize = 16 << 20;

pub(crate) fn read_presence(buf: &[u8], pos: &mut usize) -> Result<PresenceBitmap> {
    if pos.checked_add(5).is_none_or(|end| end > buf.len()) {
        return Err(StorageError::Corrupt {
            kind: "PresenceBitmap",
            detail: "truncated presence header".into(),
        });
    }
    let len = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().unwrap()) as usize;
    if len > MAX_COLUMN_DECODE_ROWS {
        return Err(StorageError::Corrupt {
            kind: "PresenceBitmap",
            detail: format!("presence len {len} exceeds maximum {MAX_COLUMN_DECODE_ROWS}"),
        });
    }
    let mode = buf[*pos + 4];
    *pos += 5;
    match mode {
        1 => Ok(PresenceBitmap::new_all_true(len)),
        2 => Ok(PresenceBitmap::new_all_false(len)),
        0 => {
            let nbytes = len.div_ceil(8);
            if pos.checked_add(nbytes).is_none_or(|end| end > buf.len()) {
                return Err(StorageError::Corrupt {
                    kind: "PresenceBitmap",
                    detail: "truncated bitmap bytes".into(),
                });
            }
            let bytes = buf[*pos..*pos + nbytes].to_vec();
            *pos += nbytes;
            Ok(PresenceBitmap { len, bytes })
        }
        other => Err(StorageError::Corrupt {
            kind: "PresenceBitmap",
            detail: format!("unknown mode {other}"),
        }),
    }
}

fn wrap_poly_raw(raw: Vec<u8>, json_types: Option<&[u8]>) -> Vec<u8> {
    if let Some(jt) = json_types {
        let mut wrapped = Vec::with_capacity(4 + raw.len() + jt.len());
        wrapped.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        wrapped.extend_from_slice(&raw);
        wrapped.extend_from_slice(jt);
        wrapped
    } else {
        raw
    }
}

/// Race candidate codecs on one representative mini-block / super-block,
/// returning `(winning_codec, should_use_stripe_dict)`.
fn pick_best_miniblock_string_plan(
    col_path: &str,
    sub: &ColumnData,
    dedup_bm: Option<&PresenceBitmap>,
    zstd_level: i32,
    mut dict_comp: Option<&mut zstd::bulk::Compressor<'static>>,
) -> Result<(ColumnCodec, bool)> {
    let ColumnValues::String(vals) = &sub.values else {
        return Ok((ColumnCodec::ZstdBinary, false));
    };
    if dedup_bm.is_none() && sub.json_types.is_none() {
        if try_encode_ipv4_strings(&sub.presence, vals).is_some() {
            return Ok((ColumnCodec::Ipv4Zstd, false));
        }
        if try_encode_hex_strings(&sub.presence, vals).is_some() {
            return Ok((ColumnCodec::HexZstd, false));
        }
    }

    let mut best_codec = ColumnCodec::ZstdStrings;
    let mut best_dict = false;
    let plain_w = wrap_poly_raw(
        encode_plain_strings(&sub.presence, vals, dedup_bm),
        sub.json_types.as_deref(),
    );
    let mut best_len = crate::storage::zstd_pool::compress(&plain_w, zstd_level)?.len();

    if let Some(ref mut comp) = dict_comp {
        if plain_w.len() >= 128 {
            let l = comp.compress(&plain_w)?.len();
            if l < best_len {
                best_len = l;
                best_codec = ColumnCodec::ZstdStrings;
                best_dict = true;
            }
        }
    }

    if dedup_bm.is_none() && vals.len() >= 64 {
        if let Some(dict_raw) = try_encode_dict_strings(&sub.presence, vals) {
            let w = wrap_poly_raw(dict_raw, sub.json_types.as_deref());
            let l_plain = crate::storage::zstd_pool::compress(&w, zstd_level)?.len();
            if l_plain < best_len {
                best_len = l_plain;
                best_codec = ColumnCodec::DictZstdStrings;
                best_dict = false;
            }
            if let Some(ref mut comp) = dict_comp {
                if w.len() >= 128 {
                    let l_d = comp.compress(&w)?.len();
                    if l_d < best_len {
                        best_len = l_d;
                        best_codec = ColumnCodec::DictZstdStrings;
                        best_dict = true;
                    }
                }
            }
        }
    }

    if col_path == UNMAPPED_TAIL_COLUMN && dedup_bm.is_none() && sub.json_types.is_none() {
        if let Some(split_raw) = try_encode_unmapped_tail_split(&sub.presence, vals) {
            let l_plain = crate::storage::zstd_pool::compress(&split_raw, zstd_level)?.len();
            if l_plain < best_len {
                best_len = l_plain;
                best_codec = ColumnCodec::UnmappedTailZstd;
                best_dict = false;
            }
            if let Some(ref mut comp) = dict_comp {
                if split_raw.len() >= 128 {
                    let l_d = comp.compress(&split_raw)?.len();
                    if l_d < best_len {
                        best_len = l_d;
                        best_codec = ColumnCodec::UnmappedTailZstd;
                        best_dict = true;
                    }
                }
            }
        }
    }

    if let Some(clp_raw) = try_encode_clp_strings(&sub.presence, vals, dedup_bm) {
        let w = wrap_poly_raw(clp_raw, sub.json_types.as_deref());
        let l_plain = crate::storage::zstd_pool::compress(&w, zstd_level)?.len();
        if l_plain < best_len {
            best_len = l_plain;
            best_codec = ColumnCodec::ClpZstd;
            best_dict = false;
        }
        if let Some(ref mut comp) = dict_comp {
            if w.len() >= 128 {
                let l_d = comp.compress(&w)?.len();
                if l_d < best_len {
                    best_codec = ColumnCodec::ClpZstd;
                    best_dict = true;
                }
            }
        }
    }

    Ok((best_codec, best_dict))
}

/// Encode one column stream into its tightest uncompressed binary representation (selecting
/// among FSST/IPv4/Dict/Hex/UnmappedTail/CLP/Plain via Zstd race when applicable).
fn encode_column_uncompressed(
    col_path: &str,
    col: &ColumnData,
    dedup_bm: Option<&PresenceBitmap>,
    zstd_level: i32,
) -> Result<(ColumnCodec, Vec<u8>)> {
    encode_column_uncompressed_with_mode(col_path, col, dedup_bm, zstd_level, false)
}

fn encode_column_uncompressed_with_mode(
    col_path: &str,
    col: &ColumnData,
    dedup_bm: Option<&PresenceBitmap>,
    zstd_level: i32,
    fast_l1: bool,
) -> Result<(ColumnCodec, Vec<u8>)> {
    match &col.values {
        ColumnValues::String(vals) => {
            if !fast_l1 && dedup_bm.is_none() && is_fsst_hunt_path(col_path) {
                let total_bytes: usize = vals.iter().map(|s| s.len()).sum();
                let non_empty = vals.iter().filter(|s| !s.is_empty()).count();
                if total_bytes >= 256 && non_empty >= 8 {
                    let raw = encode_fsst_strings(&col.presence, vals);
                    return Ok((
                        ColumnCodec::FsstZstd,
                        wrap_poly_raw(raw, col.json_types.as_deref()),
                    ));
                }
            }
            if dedup_bm.is_none() && col.json_types.is_none() {
                if let Some(ipv4_raw) = try_encode_ipv4_strings(&col.presence, vals) {
                    return Ok((ColumnCodec::Ipv4Zstd, ipv4_raw));
                }
            }
            if dedup_bm.is_none() && vals.len() >= 64 {
                if let Some(dict_raw) = try_encode_dict_strings(&col.presence, vals) {
                    return Ok((
                        ColumnCodec::DictZstdStrings,
                        wrap_poly_raw(dict_raw, col.json_types.as_deref()),
                    ));
                }
            }
            if !fast_l1 && dedup_bm.is_none() && col.json_types.is_none() {
                if let Some(hex_raw) = try_encode_hex_strings(&col.presence, vals) {
                    return Ok((ColumnCodec::HexZstd, hex_raw));
                }
            }
            if !fast_l1
                && col_path == UNMAPPED_TAIL_COLUMN
                && dedup_bm.is_none()
                && col.json_types.is_none()
            {
                let mut best_codec = ColumnCodec::ZstdStrings;
                let mut best_raw = encode_plain_strings(&col.presence, vals, None);
                let mut best_len = crate::storage::zstd_pool::compress(&best_raw, zstd_level)?.len();

                if let Some(split_raw) = try_encode_unmapped_tail_split(&col.presence, vals) {
                    let l = crate::storage::zstd_pool::compress(&split_raw, zstd_level)?.len();
                    if l < best_len {
                        best_codec = ColumnCodec::UnmappedTailZstd;
                        best_raw = split_raw;
                        best_len = l;
                    }
                }
                if let Some(clp_raw) = try_encode_clp_strings(&col.presence, vals, None) {
                    let l = crate::storage::zstd_pool::compress(&clp_raw, zstd_level)?.len();
                    if l < best_len {
                        best_codec = ColumnCodec::ClpZstd;
                        best_raw = clp_raw;
                    }
                }
                return Ok((best_codec, best_raw));
            }
            if !fast_l1 {
                if let Some(clp_raw) = try_encode_clp_strings(&col.presence, vals, dedup_bm) {
                    let clp_w = wrap_poly_raw(clp_raw, col.json_types.as_deref());
                    let plain_w = wrap_poly_raw(
                        encode_plain_strings(&col.presence, vals, dedup_bm),
                        col.json_types.as_deref(),
                    );
                    if crate::storage::zstd_pool::compress(&clp_w, zstd_level)?.len()
                        < crate::storage::zstd_pool::compress(&plain_w, zstd_level)?.len()
                    {
                        return Ok((ColumnCodec::ClpZstd, clp_w));
                    } else {
                        return Ok((ColumnCodec::ZstdStrings, plain_w));
                    }
                }
            }
            let raw = encode_plain_strings(&col.presence, vals, dedup_bm);
            Ok((
                ColumnCodec::ZstdStrings,
                wrap_poly_raw(raw, col.json_types.as_deref()),
            ))
        }
        ColumnValues::DictStrings { dict, codes } => {
            let plain: Vec<String> = codes
                .iter()
                .map(|&c| dict.get(c as usize).cloned().unwrap_or_default())
                .collect();
            let materialized = ColumnData {
                presence: col.presence.clone(),
                values: ColumnValues::String(plain),
                json_types: col.json_types.clone(),
            };
            encode_column_uncompressed_with_mode(
                col_path,
                &materialized,
                dedup_bm,
                zstd_level,
                fast_l1,
            )
        }
        ColumnValues::Ipv4(vals) => {
            let mut ip_buf = [0u8; 15];
            let plain: Vec<String> = vals
                .iter()
                .enumerate()
                .map(|(i, &ip)| {
                    if col.presence.get(i) {
                        crate::storage::dremel::format_ipv4_buf(ip, &mut ip_buf).to_owned()
                    } else {
                        String::new()
                    }
                })
                .collect();
            let materialized = ColumnData {
                presence: col.presence.clone(),
                values: ColumnValues::String(plain),
                json_types: col.json_types.clone(),
            };
            encode_column_uncompressed_with_mode(
                col_path,
                &materialized,
                dedup_bm,
                zstd_level,
                fast_l1,
            )
        }
        ColumnValues::Int64(vals) => Ok((
            ColumnCodec::ZstdBinary,
            wrap_poly_raw(
                encode_i64_col_with_dedup(&col.presence, vals, dedup_bm),
                col.json_types.as_deref(),
            ),
        )),
        ColumnValues::UInt64(vals) => Ok((
            ColumnCodec::ZstdBinary,
            wrap_poly_raw(encode_u64_col(&col.presence, vals), col.json_types.as_deref()),
        )),
        ColumnValues::Float64(vals) => Ok((
            ColumnCodec::ZstdBinary,
            wrap_poly_raw(encode_f64_col(&col.presence, vals), col.json_types.as_deref()),
        )),
        ColumnValues::Bool(vals) => Ok((
            ColumnCodec::ZstdBinary,
            wrap_poly_raw(encode_bool_col(&col.presence, vals), col.json_types.as_deref()),
        )),
        ColumnValues::Fixed16(vals) => Ok((
            ColumnCodec::ZstdBinary,
            wrap_poly_raw(
                encode_fixed16_col(&col.presence, vals),
                col.json_types.as_deref(),
            ),
        )),
    }
}

/// Fast-path mini-block encoder honoring a column's already-chosen codec family (`preferred`),
/// avoiding 31× redundant CLP-vs-Plain race compressions per stripe!
fn encode_column_uncompressed_with_hint(
    col_path: &str,
    col: &ColumnData,
    dedup_bm: Option<&PresenceBitmap>,
    preferred: ColumnCodec,
    zstd_level: i32,
) -> Result<(ColumnCodec, Vec<u8>)> {
    if let ColumnValues::String(vals) = &col.values {
        match preferred {
            ColumnCodec::Ipv4Zstd if dedup_bm.is_none() && col.json_types.is_none() => {
                if let Some(raw) = try_encode_ipv4_strings(&col.presence, vals) {
                    return Ok((ColumnCodec::Ipv4Zstd, raw));
                }
            }
            ColumnCodec::HexZstd if dedup_bm.is_none() && col.json_types.is_none() => {
                if let Some(raw) = try_encode_hex_strings(&col.presence, vals) {
                    return Ok((ColumnCodec::HexZstd, raw));
                }
            }
            ColumnCodec::DictZstdStrings if dedup_bm.is_none() && vals.len() >= 64 => {
                if let Some(raw) = try_encode_dict_strings(&col.presence, vals) {
                    return Ok((
                        ColumnCodec::DictZstdStrings,
                        wrap_poly_raw(raw, col.json_types.as_deref()),
                    ));
                }
            }
            ColumnCodec::UnmappedTailZstd
                if col_path == UNMAPPED_TAIL_COLUMN
                    && dedup_bm.is_none()
                    && col.json_types.is_none() =>
            {
                if let Some(raw) = try_encode_unmapped_tail_split(&col.presence, vals) {
                    return Ok((ColumnCodec::UnmappedTailZstd, raw));
                }
            }
            ColumnCodec::ClpZstd => {
                if let Some(raw) = try_encode_clp_strings(&col.presence, vals, dedup_bm) {
                    return Ok((
                        ColumnCodec::ClpZstd,
                        wrap_poly_raw(raw, col.json_types.as_deref()),
                    ));
                }
            }
            ColumnCodec::ZstdStrings => {
                let raw = encode_plain_strings(&col.presence, vals, dedup_bm);
                return Ok((
                    ColumnCodec::ZstdStrings,
                    wrap_poly_raw(raw, col.json_types.as_deref()),
                ));
            }
            _ => {}
        }
    }
    encode_column_uncompressed(col_path, col, dedup_bm, zstd_level)
}

fn serialize_fsst_table(compressor: &FsstCompressor) -> Vec<u8> {
    let syms = compressor.symbol_table();
    let sym_lens = compressor.symbol_lengths();
    let mut out = Vec::with_capacity(1 + syms.len() * 9);
    out.push(syms.len() as u8);
    out.extend_from_slice(sym_lens);
    for &sym in syms {
        out.extend_from_slice(&sym.to_u64().to_le_bytes());
    }
    out
}

fn parse_fsst_table<'a>(buf: &'a [u8], pos: &mut usize) -> Result<(Vec<FsstSymbol>, &'a [u8])> {
    if *pos >= buf.len() {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: "missing symbol table count".into(),
        });
    }
    let n_syms = buf[*pos] as usize;
    *pos += 1;
    // `n_syms <= 255` (code `255` is reserved for FSST escape byte `0xFF`).
    if n_syms > 255 {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: format!("invalid symbol count {n_syms}"),
        });
    }
    let need = n_syms.saturating_mul(9);
    if pos.checked_add(need).is_none_or(|end| end > buf.len()) {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: "truncated symbol table".into(),
        });
    }
    let sym_lens = &buf[*pos..*pos + n_syms];
    // `fsst-rs` relies on every symbol length being in `1..=8` inside unsafe pointer arithmetic;
    // any out-of-range length (0 or >8) triggers UB / heap overflow during `decompress`.
    if let Some((idx, &bad_len)) = sym_lens.iter().enumerate().find(|(_, &l)| l == 0 || l > 8) {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: format!("invalid symbol length {bad_len} at index {idx} (must be 1..=8)"),
        });
    }
    *pos += n_syms;
    let mut syms = Vec::with_capacity(n_syms);
    for _ in 0..n_syms {
        let bytes8: [u8; 8] = buf[*pos..*pos + 8].try_into().unwrap();
        syms.push(FsstSymbol::from_slice(&bytes8));
        *pos += 8;
    }
    Ok((syms, sym_lens))
}

/// Hard safety cap on total FSST-decompressed bytes for a single column chunk (`256 MiB`, well
/// below `u32::MAX`) so adversarial FSST payloads cannot OOM or overflow `ByteViewColumn` offsets.
const MAX_FSST_DECODED_BYTES: usize = MAX_DECOMPRESSED_CHUNK_BYTES * 4;

/// Contiguous UTF-8 string column stored in **2 heap allocations** (`offsets` + `data`) instead
/// of `N + 1` per-row `String` allocations (`T2.2`).
///
/// Row `i` (`0 <= i < len()`) occupies `&data[offsets[i] as usize .. offsets[i + 1] as usize]`.
/// `offsets` always has length `len() + 1` with `offsets[0] == 0` and monotonically non-decreasing
/// valid UTF-8 byte boundaries up to `data.len()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteViewColumn {
    pub offsets: Vec<u32>,
    pub data: Vec<u8>,
}

impl Default for ByteViewColumn {
    fn default() -> Self {
        Self::new()
    }
}

impl ByteViewColumn {
    pub fn new() -> Self {
        Self {
            offsets: vec![0u32],
            data: Vec::new(),
        }
    }

    pub fn with_capacity(rows: usize, data_bytes: usize) -> Self {
        let mut offsets = Vec::with_capacity(rows.saturating_add(1));
        offsets.push(0u32);
        Self {
            offsets,
            data: Vec::with_capacity(data_bytes),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrow row `idx` as `&str` (returns `""` if out-of-bounds or invalid UTF-8).
    #[inline]
    pub fn get(&self, idx: usize) -> &str {
        let (Some(&start), Some(&end)) = (self.offsets.get(idx), self.offsets.get(idx + 1)) else {
            return "";
        };
        let (s, e) = (start as usize, end as usize);
        if s > e || e > self.data.len() {
            return "";
        }
        std::str::from_utf8(&self.data[s..e]).unwrap_or("")
    }

    /// Borrow row `idx` as `Option<&str>` (`None` if `idx >= self.len()`).
    #[inline]
    pub fn get_opt(&self, idx: usize) -> Option<&str> {
        if idx >= self.len() {
            return None;
        }
        Some(self.get(idx))
    }

    /// Iterate over all rows as `&str` slices without allocating.
    #[inline]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &str> + '_ {
        (0..self.len()).map(|i| self.get(i))
    }

    /// Exact heap bytes owned by this `ByteViewColumn` (`offsets` + `data` buffers).
    #[inline]
    pub fn estimated_heap_bytes(&self) -> usize {
        self.offsets
            .capacity()
            .saturating_mul(std::mem::size_of::<u32>())
            .saturating_add(self.data.capacity())
    }

    /// Append `count` empty rows without modifying `data`.
    pub fn push_empties(&mut self, count: usize) {
        if self.offsets.is_empty() {
            self.offsets.push(0u32);
        }
        let end = *self.offsets.last().unwrap_or(&0);
        self.offsets.resize(self.offsets.len().saturating_add(count), end);
    }

    /// Materialize owned `Vec<String>` with exact per-row capacities (no 8x FSST over-allocation).
    pub fn to_strings(&self) -> Vec<String> {
        self.iter().map(|s| s.to_owned()).collect()
    }
}

/// Validate an FSST compressed code slice AND compute its exact decompressed byte length before
/// passing it to `fsst::Decompressor::decompress_into`, which performs unchecked indexing into
/// `symbols`/`lengths` and unchecked escape-byte reads.
fn validate_fsst_codes_and_len(codes: &[u8], sym_lens: &[u8]) -> Result<usize> {
    let n_syms = sym_lens.len();
    let mut i = 0usize;
    let mut decoded_len = 0usize;
    while i < codes.len() {
        let c = codes[i];
        if c == 255 {
            if i + 1 >= codes.len() {
                return Err(StorageError::Corrupt {
                    kind: "FsstZstd",
                    detail: "truncated trailing FSST escape byte (0xFF)".into(),
                });
            }
            decoded_len = decoded_len.checked_add(1).ok_or_else(|| StorageError::Corrupt {
                kind: "FsstZstd",
                detail: "FSST decoded length overflow".into(),
            })?;
            i += 2;
        } else {
            let idx = c as usize;
            if idx >= n_syms {
                return Err(StorageError::Corrupt {
                    kind: "FsstZstd",
                    detail: format!("FSST code {c} out of range (n_syms={n_syms})"),
                });
            }
            decoded_len = decoded_len
                .checked_add(sym_lens[idx] as usize)
                .ok_or_else(|| StorageError::Corrupt {
                    kind: "FsstZstd",
                    detail: "FSST decoded length overflow".into(),
                })?;
            i += 1;
        }
    }
    Ok(decoded_len)
}

fn encode_fsst_strings_body(
    presence: &PresenceBitmap,
    vals: &[String],
    compressor: &FsstCompressor,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + vals.len() * 12);
    write_presence(presence, &mut out);
    let mut code_buf = Vec::new();
    let mut lengths = Vec::with_capacity(vals.len());
    for s in vals {
        if s.is_empty() {
            lengths.push(0u32);
        } else {
            let c = compressor.compress(s.as_bytes());
            lengths.push(c.len() as u32);
            code_buf.extend_from_slice(&c);
        }
    }
    for l in lengths {
        write_varint_u32(l, &mut out);
    }
    out.extend_from_slice(&code_buf);
    out
}

/// Encode hunt strings with `fsst-rs` inline symbol table + codes.
fn encode_fsst_strings(presence: &PresenceBitmap, vals: &[String]) -> Vec<u8> {
    let sample: Vec<&[u8]> = vals
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes())
        .collect();
    let compressor = FsstCompressor::train(&sample);
    let tbl = serialize_fsst_table(&compressor);

    let mut out = Vec::with_capacity(64 + tbl.len() + vals.len() * 16);
    write_presence(presence, &mut out);
    out.extend_from_slice(&tbl);

    let mut code_buf = Vec::new();
    let mut lengths = Vec::with_capacity(vals.len());
    for s in vals {
        if s.is_empty() {
            lengths.push(0u32);
        } else {
            let c = compressor.compress(s.as_bytes());
            lengths.push(c.len() as u32);
            code_buf.extend_from_slice(&c);
        }
    }
    for l in lengths {
        write_varint_u32(l, &mut out);
    }
    out.extend_from_slice(&code_buf);
    out
}

/// Decode an FSST-compressed column chunk directly into a contiguous 2-allocation
/// [`ByteViewColumn`] (`offsets` + `data`), preserving every CF4 corrupt-input, code-range,
/// escape-byte, decoded-size-cap, and per-row UTF-8 guard.
pub fn decode_fsst_byte_view(
    raw: &[u8],
    ext_sym_table: &[u8],
) -> Result<(PresenceBitmap, ByteViewColumn)> {
    let mut bv = ByteViewColumn::new();
    let presence = decode_fsst_byte_view_append(raw, ext_sym_table, &mut bv)?;
    Ok((presence, bv))
}

/// Append one FSST chunk's decoded strings directly into an existing contiguous [`ByteViewColumn`],
/// returning the chunk's `PresenceBitmap`. Used by `decode_fsst_byte_view` and multi-mini-chunk
/// `SegmentReader::read_stripe_byte_view` so an entire 8,192-row stripe stays in 2 buffers!
pub(crate) fn decode_fsst_byte_view_append(
    raw: &[u8],
    ext_sym_table: &[u8],
    bv_out: &mut ByteViewColumn,
) -> Result<PresenceBitmap> {
    let mut pos = 0usize;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    let (syms, sym_lens) = if !ext_sym_table.is_empty() {
        let mut tpos = 0usize;
        parse_fsst_table(ext_sym_table, &mut tpos)?
    } else {
        parse_fsst_table(raw, &mut pos)?
    };

    if n > raw.len().saturating_sub(pos) {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: format!("row count {n} exceeds remaining length bytes"),
        });
    }

    if bv_out.offsets.is_empty() {
        bv_out.offsets.push(0u32);
    }
    let offsets_base = bv_out.offsets.len();
    let data_base = bv_out.data.len();
    bv_out.offsets.reserve(n);
    for _ in 0..n {
        let l = read_varint_u32(raw, &mut pos)?;
        bv_out.offsets.push(l);
    }

    let code_start = pos;
    let mut cursor = code_start;
    let mut chunk_decoded: usize = 0;
    for i in 0..n {
        let l = bv_out.offsets[offsets_base + i] as usize;
        if l == 0 {
            continue;
        }
        let Some(end) = cursor.checked_add(l) else {
            bv_out.offsets.truncate(offsets_base);
            return Err(StorageError::Corrupt {
                kind: "FsstZstd",
                detail: "FSST code length overflow".into(),
            });
        };
        if end > raw.len() {
            bv_out.offsets.truncate(offsets_base);
            return Err(StorageError::Corrupt {
                kind: "FsstZstd",
                detail: "truncated FSST code stream".into(),
            });
        }
        let row_decoded = match validate_fsst_codes_and_len(&raw[cursor..end], sym_lens) {
            Ok(d) => d,
            Err(e) => {
                bv_out.offsets.truncate(offsets_base);
                return Err(e);
            }
        };
        let Some(next_chunk) = chunk_decoded.checked_add(row_decoded) else {
            bv_out.offsets.truncate(offsets_base);
            return Err(StorageError::Corrupt {
                kind: "FsstZstd",
                detail: "FSST chunk decoded size overflow".into(),
            });
        };
        let Some(total_data) = data_base.checked_add(next_chunk) else {
            bv_out.offsets.truncate(offsets_base);
            return Err(StorageError::Corrupt {
                kind: "FsstZstd",
                detail: "FSST total decoded size overflow".into(),
            });
        };
        if total_data > MAX_FSST_DECODED_BYTES || total_data > u32::MAX as usize {
            bv_out.offsets.truncate(offsets_base);
            return Err(StorageError::Corrupt {
                kind: "FsstZstd",
                detail: format!(
                    "FSST decoded size {total_data} exceeds cap {MAX_FSST_DECODED_BYTES}"
                ),
            });
        }
        chunk_decoded = next_chunk;
        cursor = end;
    }

    // Reserve exact decoded bytes + 64B slack for `fsst::Decompressor::decompress_into`'s 8-byte
    // SWAR writes: guarantees zero reallocations and satisfies every `decompress_into` bound.
    bv_out.data.reserve(chunk_decoded.saturating_add(64));
    let expected_data_end = data_base + chunk_decoded;
    let decompressor = FsstDecompressor::new(&syms, sym_lens);

    cursor = code_start;
    for i in 0..n {
        let l = bv_out.offsets[offsets_base + i] as usize;
        if l == 0 {
            bv_out.offsets[offsets_base + i] = bv_out.data.len() as u32;
            continue;
        }
        let slice = &raw[cursor..cursor + l];
        let old_len = bv_out.data.len();
        let spare = bv_out.data.spare_capacity_mut();
        let spare_len = spare.len();
        let written = decompressor.decompress_into(slice, spare);
        if written > spare_len || old_len.saturating_add(written) > expected_data_end {
            bv_out.data.truncate(data_base);
            bv_out.offsets.truncate(offsets_base);
            return Err(StorageError::Corrupt {
                kind: "FsstZstd",
                detail: "FSST decompressed bytes exceeded validated length".into(),
            });
        }
        // SAFETY: `decompress_into` initialized `written` bytes into `spare_capacity_mut()`
        // and we verified `written <= spare_len`.
        unsafe {
            bv_out.data.set_len(old_len + written);
        }
        if let Err(e) = std::str::from_utf8(&bv_out.data[old_len..old_len + written]) {
            bv_out.data.truncate(data_base);
            bv_out.offsets.truncate(offsets_base);
            return Err(StorageError::Corrupt {
                kind: "FsstZstd",
                detail: format!("invalid UTF-8: {e}"),
            });
        }
        bv_out.offsets[offsets_base + i] = bv_out.data.len() as u32;
        cursor += l;
    }

    Ok(presence)
}

pub(crate) fn decode_fsst_strings(raw: &[u8], ext_sym_table: &[u8]) -> Result<ColumnData> {
    let (presence, bv) = decode_fsst_byte_view(raw, ext_sym_table)?;
    Ok(ColumnData {
        presence,
        values: ColumnValues::String(bv.to_strings()),
        json_types: None,
    })
}

/// Selective FSST decoder for a sorted, deduplicated list of local row indices (`selected_rows`).
///
/// Validates all row lengths/offsets against `raw.len()` (CF4 truncation guard), but decompresses
/// and allocates `String`s ONLY for the requested `selected_rows` (leaving unselected rows empty
/// with `presence = false` and 0 heap allocations).
pub(crate) fn decode_fsst_selected_rows(
    raw: &[u8],
    ext_sym_table: &[u8],
    selected_rows: &[u32],
) -> Result<ColumnData> {
    let mut pos = 0usize;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    let (syms, sym_lens) = if !ext_sym_table.is_empty() {
        let mut tpos = 0usize;
        parse_fsst_table(ext_sym_table, &mut tpos)?
    } else {
        parse_fsst_table(raw, &mut pos)?
    };

    if n > raw.len().saturating_sub(pos) {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: format!("row count {n} exceeds remaining length bytes"),
        });
    }

    let mut lengths = Vec::with_capacity(n);
    let mut total_comp: usize = 0;
    for _ in 0..n {
        let l = read_varint_u32(raw, &mut pos)? as usize;
        total_comp = total_comp.checked_add(l).ok_or_else(|| StorageError::Corrupt {
            kind: "FsstZstd",
            detail: "FSST code length overflow".into(),
        })?;
        lengths.push(l);
    }
    let code_start = pos;
    let Some(code_end) = code_start.checked_add(total_comp) else {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: "FSST code stream offset overflow".into(),
        });
    };
    if code_end > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: "truncated FSST code stream".into(),
        });
    }

    let mut out_presence = PresenceBitmap::new_all_false(n);
    let mut vals = vec![String::new(); n];
    if selected_rows.is_empty() {
        return Ok(ColumnData {
            presence: out_presence,
            values: ColumnValues::String(vals),
            json_types: None,
        });
    }

    let decompressor = FsstDecompressor::new(&syms, sym_lens);
    let mut scratch: Vec<u8> = Vec::new();
    let mut sel_idx = 0usize;
    let mut cursor = code_start;

    for (row_idx, &l) in lengths.iter().enumerate() {
        while sel_idx < selected_rows.len() && (selected_rows[sel_idx] as usize) < row_idx {
            sel_idx += 1;
        }
        if sel_idx >= selected_rows.len() {
            break;
        }
        if selected_rows[sel_idx] as usize == row_idx {
            if presence.get(row_idx) {
                out_presence.set(row_idx, true);
                if l > 0 {
                    let slice = &raw[cursor..cursor + l];
                    let dec_len = validate_fsst_codes_and_len(slice, sym_lens)?;
                    if dec_len > MAX_FSST_DECODED_BYTES {
                        return Err(StorageError::Corrupt {
                            kind: "FsstZstd",
                            detail: format!(
                                "FSST selected row decoded size {dec_len} exceeds cap {MAX_FSST_DECODED_BYTES}"
                            ),
                        });
                    }
                    scratch.clear();
                    scratch.reserve(dec_len.saturating_add(64));
                    let spare = scratch.spare_capacity_mut();
                    let spare_len = spare.len();
                    let written = decompressor.decompress_into(slice, spare);
                    if written > spare_len || written > dec_len {
                        return Err(StorageError::Corrupt {
                            kind: "FsstZstd",
                            detail: "FSST decompressed bytes exceeded validated length".into(),
                        });
                    }
                    // SAFETY: `decompress_into` initialized `written` bytes in `spare`.
                    unsafe {
                        scratch.set_len(written);
                    }
                    let s = std::str::from_utf8(&scratch).map_err(|e| StorageError::Corrupt {
                        kind: "FsstZstd",
                        detail: format!("invalid UTF-8: {e}"),
                    })?;
                    vals[row_idx] = s.to_owned();
                }
            }
            sel_idx += 1;
        }
        cursor += l;
    }

    Ok(ColumnData {
        presence: out_presence,
        values: ColumnValues::String(vals),
        json_types: None,
    })
}

/// Fast single-row FSST decode (avoids decoding other rows during bare-UUIDv8 point fetch!).
pub(crate) fn decode_fsst_single_row(
    raw: &[u8],
    row_idx: usize,
    ext_sym_table: &[u8],
) -> Result<Option<String>> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    if !presence.get(row_idx) {
        return Ok(None);
    }
    let n = presence.len;
    let (syms, sym_lens) = if !ext_sym_table.is_empty() {
        let mut tpos = 0;
        parse_fsst_table(ext_sym_table, &mut tpos)?
    } else {
        parse_fsst_table(raw, &mut pos)?
    };

    if n > raw.len().saturating_sub(pos) {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: format!("row count {n} exceeds remaining length bytes"),
        });
    }
    let mut rel_off = 0usize;
    let mut target_len = 0usize;
    for i in 0..n {
        let l = read_varint_u32(raw, &mut pos)? as usize;
        if i < row_idx {
            rel_off = rel_off.checked_add(l).ok_or_else(|| StorageError::Corrupt {
                kind: "FsstZstd",
                detail: "FSST offset overflow".into(),
            })?;
        } else if i == row_idx {
            target_len = l;
        }
    }
    if target_len == 0 {
        return Ok(Some(String::new()));
    }
    let Some(start) = pos.checked_add(rel_off) else {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: "FSST row start overflow".into(),
        });
    };
    let Some(end) = start.checked_add(target_len) else {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: "FSST row end overflow".into(),
        });
    };
    if end > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: "truncated FSST single row".into(),
        });
    }
    let slice = &raw[start..end];
    let dec_len = validate_fsst_codes_and_len(slice, sym_lens)?;
    if dec_len > MAX_FSST_DECODED_BYTES {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: format!(
                "FSST single row decoded size {dec_len} exceeds cap {MAX_FSST_DECODED_BYTES}"
            ),
        });
    }
    let decompressor = FsstDecompressor::new(&syms, sym_lens);
    let mut buf = Vec::with_capacity(dec_len.saturating_add(64));
    let spare = buf.spare_capacity_mut();
    let spare_len = spare.len();
    let written = decompressor.decompress_into(slice, spare);
    if written > spare_len || written > dec_len {
        return Err(StorageError::Corrupt {
            kind: "FsstZstd",
            detail: "FSST decompressed bytes exceeded validated length".into(),
        });
    }
    // SAFETY: `decompress_into` initialized `written` bytes in `spare`.
    unsafe {
        buf.set_len(written);
    }
    let s = String::from_utf8(buf).map_err(|e| StorageError::Corrupt {
        kind: "FsstZstd",
        detail: format!("invalid UTF-8: {e}"),
    })?;
    Ok(Some(s))
}

fn try_encode_ipv4_strings(presence: &PresenceBitmap, vals: &[String]) -> Option<Vec<u8>> {
    let mut present_count = 0usize;
    let mut packed = Vec::with_capacity(vals.len() * 4);
    for (i, s) in vals.iter().enumerate() {
        if !presence.get(i) {
            packed.extend_from_slice(&[0u8; 4]);
            continue;
        }
        // Present empty string `""` cannot be represented in 4-octet Ipv4Zstd without
        // corrupting it to `"0.0.0.0"` on decode; fall back to a lossless string codec.
        if s.is_empty() {
            return None;
        }
        let octets = parse_canonical_ipv4(s)?;
        present_count += 1;
        packed.extend_from_slice(&octets);
    }
    if present_count < 8 {
        return None;
    }

    let mut out = Vec::with_capacity(16 + packed.len());
    write_presence(presence, &mut out);
    let n = vals.len();
    for lane in 0..4 {
        for i in 0..n {
            out.push(packed[i * 4 + lane]);
        }
    }
    Some(out)
}

pub(crate) fn decode_ipv4_strings(raw: &[u8]) -> Result<ColumnData> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    if n.checked_mul(4)
        .and_then(|bytes| pos.checked_add(bytes))
        .is_none_or(|end| end > raw.len())
    {
        return Err(StorageError::Corrupt {
            kind: "Ipv4Zstd",
            detail: "truncated IPv4 lanes".into(),
        });
    }
    let lane0 = &raw[pos..pos + n];
    let lane1 = &raw[pos + n..pos + 2 * n];
    let lane2 = &raw[pos + 2 * n..pos + 3 * n];
    let lane3 = &raw[pos + 3 * n..pos + 4 * n];
    // Decode directly into native big-endian `ColumnValues::Ipv4(Vec<u32>)` with ZERO heap
    // `String` allocations (`CP-4`)! Absent rows store `0u32` with `presence.get(i) == false`.
    let mut vals = Vec::with_capacity(n);
    for i in 0..n {
        if !presence.get(i) {
            vals.push(0u32);
        } else {
            vals.push(u32::from_be_bytes([lane0[i], lane1[i], lane2[i], lane3[i]]));
        }
    }
    Ok(ColumnData {
        presence,
        values: ColumnValues::Ipv4(vals),
        json_types: None,
    })
}

pub(crate) fn decode_ipv4_single_row(raw: &[u8], row_idx: usize) -> Result<Option<String>> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    if !presence.get(row_idx) {
        return Ok(None);
    }
    let n = presence.len;
    if row_idx >= n
        || n.checked_mul(4)
            .and_then(|bytes| pos.checked_add(bytes))
            .is_none_or(|end| end > raw.len())
    {
        return Err(StorageError::Corrupt {
            kind: "Ipv4Zstd",
            detail: "truncated IPv4 lanes".into(),
        });
    }
    let addr = Ipv4Addr::new(
        raw[pos + row_idx],
        raw[pos + n + row_idx],
        raw[pos + 2 * n + row_idx],
        raw[pos + 3 * n + row_idx],
    );
    Ok(Some(addr.to_string()))
}

/// Dictionary encoder supporting up to `4,096` distinct values (`u8` when `<= 256`, `u16` byte-split
/// when `257..=4096`).
fn try_encode_dict_strings(presence: &PresenceBitmap, vals: &[String]) -> Option<Vec<u8>> {
    const MAX_DICT: usize = 4_096;
    let max_allowed = (vals.len() / 2).min(MAX_DICT);
    if max_allowed == 0 {
        return None;
    }

    let mut dict: Vec<&str> = Vec::new();
    let mut map: HashMap<&str, u16, Xxh3BuildHasher> =
        HashMap::with_hasher(Xxh3BuildHasher::new());
    let mut codes: Vec<u16> = Vec::with_capacity(vals.len());

    for s in vals {
        let code = if let Some(&c) = map.get(s.as_str()) {
            c
        } else {
            if dict.len() >= max_allowed {
                return None;
            }
            let c = dict.len() as u16;
            dict.push(s.as_str());
            map.insert(s.as_str(), c);
            c
        };
        codes.push(code);
    }

    let wide = dict.len() > 256;
    let mut out = Vec::with_capacity(16 + vals.len() * if wide { 2 } else { 1 } + dict.len() * 16);
    write_presence(presence, &mut out);
    out.push(if wide { 2 } else { 1 });
    out.extend_from_slice(&(dict.len() as u16).to_le_bytes());
    for s in &dict {
        write_varint_u32(s.len() as u32, &mut out);
        out.extend_from_slice(s.as_bytes());
    }
    if wide {
        for &c in &codes {
            out.push((c & 0xFF) as u8);
        }
        for &c in &codes {
            out.push((c >> 8) as u8);
        }
    } else {
        for &c in &codes {
            out.push(c as u8);
        }
    }
    Some(out)
}

pub(crate) fn decode_dict_strings(raw: &[u8]) -> Result<ColumnData> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    if pos + 3 > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "DictZstdStrings",
            detail: "truncated dict header".into(),
        });
    }
    let width = raw[pos];
    pos += 1;
    let dict_len = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    let mut dict = Vec::with_capacity(dict_len);
    for _ in 0..dict_len {
        let slen = read_varint_u32(raw, &mut pos)? as usize;
        if pos + slen > raw.len() {
            return Err(StorageError::Corrupt {
                kind: "DictZstdStrings",
                detail: "truncated dict entry".into(),
            });
        }
        let s = std::str::from_utf8(&raw[pos..pos + slen])
            .map_err(|e| StorageError::Corrupt {
                kind: "DictZstdStrings",
                detail: format!("invalid UTF-8: {e}"),
            })?
            .to_string();
        pos += slen;
        dict.push(s);
    }

    let mut codes = Vec::with_capacity(n);
    match width {
        1 => {
            if pos + n > raw.len() {
                return Err(StorageError::Corrupt {
                    kind: "DictZstdStrings",
                    detail: "truncated u8 code array".into(),
                });
            }
            for &c in &raw[pos..pos + n] {
                if (c as usize) >= dict.len() {
                    return Err(StorageError::Corrupt {
                        kind: "DictZstdStrings",
                        detail: format!("code {c} out of range {}", dict.len()),
                    });
                }
                codes.push(c as u16);
            }
        }
        2 => {
            if pos + n * 2 > raw.len() {
                return Err(StorageError::Corrupt {
                    kind: "DictZstdStrings",
                    detail: "truncated u16 code lanes".into(),
                });
            }
            let lo = &raw[pos..pos + n];
            let hi = &raw[pos + n..pos + 2 * n];
            for i in 0..n {
                let c = (lo[i] as u16) | ((hi[i] as u16) << 8);
                if (c as usize) >= dict.len() {
                    return Err(StorageError::Corrupt {
                        kind: "DictZstdStrings",
                        detail: format!("u16 code {c} out of range {}", dict.len()),
                    });
                }
                codes.push(c);
            }
        }
        other => {
            return Err(StorageError::Corrupt {
                kind: "DictZstdStrings",
                detail: format!("unknown code width {other}"),
            });
        }
    }

    Ok(ColumnData {
        presence,
        values: ColumnValues::DictStrings { dict, codes },
        json_types: None,
    })
}

pub(crate) fn decode_dict_single_row(raw: &[u8], row_idx: usize) -> Result<Option<String>> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    if !presence.get(row_idx) {
        return Ok(None);
    }
    let n = presence.len;
    if pos + 3 > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "DictZstdStrings",
            detail: "truncated dict header".into(),
        });
    }
    let width = raw[pos];
    pos += 1;
    let dict_len = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    let mut dict: Vec<&str> = Vec::with_capacity(dict_len);
    for _ in 0..dict_len {
        let slen = read_varint_u32(raw, &mut pos)? as usize;
        if pos + slen > raw.len() {
            return Err(StorageError::Corrupt {
                kind: "DictZstdStrings",
                detail: "truncated dict entry".into(),
            });
        }
        let s = std::str::from_utf8(&raw[pos..pos + slen]).map_err(|e| StorageError::Corrupt {
            kind: "DictZstdStrings",
            detail: format!("invalid UTF-8: {e}"),
        })?;
        pos += slen;
        dict.push(s);
    }
    let code = match width {
        1 => {
            if pos + n > raw.len() {
                return Err(StorageError::Corrupt {
                    kind: "DictZstdStrings",
                    detail: "truncated u8 codes".into(),
                });
            }
            raw[pos + row_idx] as usize
        }
        2 => {
            if pos + n * 2 > raw.len() {
                return Err(StorageError::Corrupt {
                    kind: "DictZstdStrings",
                    detail: "truncated u16 codes".into(),
                });
            }
            (raw[pos + row_idx] as usize) | ((raw[pos + n + row_idx] as usize) << 8)
        }
        other => {
            return Err(StorageError::Corrupt {
                kind: "DictZstdStrings",
                detail: format!("unknown code width {other}"),
            });
        }
    };
    let s = dict.get(code).ok_or_else(|| StorageError::Corrupt {
        kind: "DictZstdStrings",
        detail: format!("code {code} out of range"),
    })?;
    Ok(Some((*s).to_string()))
}

fn try_encode_hex_strings(presence: &PresenceBitmap, vals: &[String]) -> Option<Vec<u8>> {
    let mut present = 0usize;
    let mut lens = Vec::with_capacity(vals.len());
    let mut packed = Vec::new();
    for (i, s) in vals.iter().enumerate() {
        if !presence.get(i) || s.is_empty() {
            lens.push(0u8);
            continue;
        }
        let h = try_pack_lower_hex(s)?;
        present += 1;
        lens.push(h.len() as u8);
        packed.extend_from_slice(&h);
    }
    if present < 8 {
        return None;
    }
    let mut out = Vec::with_capacity(16 + lens.len() + packed.len());
    write_presence(presence, &mut out);
    out.extend_from_slice(&lens);
    out.extend_from_slice(&packed);
    Some(out)
}

pub(crate) fn decode_hex_strings(raw: &[u8]) -> Result<ColumnData> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    if pos + n > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "HexZstd",
            detail: "truncated hex length table".into(),
        });
    }
    let lens = &raw[pos..pos + n];
    pos += n;
    let mut vals = Vec::with_capacity(n);
    for &l in lens {
        let len = l as usize;
        if len == 0 {
            vals.push(String::new());
        } else {
            if pos + len > raw.len() {
                return Err(StorageError::Corrupt {
                    kind: "HexZstd",
                    detail: "truncated hex payload".into(),
                });
            }
            vals.push(crate::storage::hex_encode(&raw[pos..pos + len]));
            pos += len;
        }
    }
    Ok(ColumnData {
        presence,
        values: ColumnValues::String(vals),
        json_types: None,
    })
}

pub(crate) fn decode_hex_single_row(raw: &[u8], row_idx: usize) -> Result<Option<String>> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    if !presence.get(row_idx) {
        return Ok(None);
    }
    let n = presence.len;
    if pos + n > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "HexZstd",
            detail: "truncated hex length table".into(),
        });
    }
    let lens = &raw[pos..pos + n];
    pos += n;
    let mut off = 0usize;
    for &l in &lens[..row_idx] {
        off += l as usize;
    }
    let len = lens[row_idx] as usize;
    if len == 0 {
        return Ok(Some(String::new()));
    }
    if pos + off + len > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "HexZstd",
            detail: "truncated hex single row".into(),
        });
    }
    Ok(Some(crate::storage::hex_encode(&raw[pos + off..pos + off + len])))
}

fn encode_plain_strings(
    presence: &PresenceBitmap,
    vals: &[String],
    dedup_bm: Option<&PresenceBitmap>,
) -> Vec<u8> {
    let total_bytes: usize = vals.iter().map(|s| s.len()).sum();
    let mut out = Vec::with_capacity(32 + vals.len() * 2 + total_bytes);
    write_presence(presence, &mut out);
    match dedup_bm {
        Some(bm) => {
            out.push(1);
            write_presence(bm, &mut out);
        }
        None => out.push(0),
    }
    for s in vals {
        write_varint_u32(s.len() as u32, &mut out);
    }
    for s in vals {
        out.extend_from_slice(s.as_bytes());
    }
    out
}

pub(crate) fn decode_plain_strings(raw: &[u8]) -> Result<(ColumnData, Option<PresenceBitmap>)> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    if pos >= raw.len() {
        return Err(StorageError::Corrupt {
            kind: "ZstdStrings",
            detail: "missing dedup flag".into(),
        });
    }
    let has_dedup = raw[pos] != 0;
    pos += 1;
    let dedup_bm = if has_dedup {
        Some(read_presence(raw, &mut pos)?)
    } else {
        None
    };
    if n > raw.len().saturating_sub(pos) {
        return Err(StorageError::Corrupt {
            kind: "ZstdStrings",
            detail: format!("row count {n} exceeds remaining length bytes"),
        });
    }
    let mut lengths = Vec::with_capacity(n);
    for _ in 0..n {
        lengths.push(read_varint_u32(raw, &mut pos)? as usize);
    }
    let mut vals = Vec::with_capacity(n);
    for l in lengths {
        if pos.checked_add(l).is_none_or(|end| end > raw.len()) {
            return Err(StorageError::Corrupt {
                kind: "ZstdStrings",
                detail: "truncated string payload".into(),
            });
        }
        let s = std::str::from_utf8(&raw[pos..pos + l])
            .map_err(|e| StorageError::Corrupt {
                kind: "ZstdStrings",
                detail: format!("invalid UTF-8: {e}"),
            })?
            .to_string();
        pos += l;
        vals.push(s);
    }
    Ok((
        ColumnData {
            presence,
            values: ColumnValues::String(vals),
            json_types: None,
        },
        dedup_bm,
    ))
}

/// Fast single-row plain string decode returning `(Option<String>, dedup_bit_set)`.
pub(crate) fn decode_plain_single_row(raw: &[u8], row_idx: usize) -> Result<(Option<String>, bool)> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    if pos >= raw.len() {
        return Err(StorageError::Corrupt {
            kind: "ZstdStrings",
            detail: "missing dedup flag".into(),
        });
    }
    let has_dedup = raw[pos] != 0;
    pos += 1;
    let dedup_bit = if has_dedup {
        let bm = read_presence(raw, &mut pos)?;
        bm.get(row_idx)
    } else {
        false
    };
    if !presence.get(row_idx) {
        return Ok((None, false));
    }
    if dedup_bit {
        return Ok((Some(String::new()), true));
    }
    let mut rel_off = 0usize;
    let mut target_len = 0usize;
    for i in 0..n {
        let l = read_varint_u32(raw, &mut pos)? as usize;
        if i < row_idx {
            rel_off += l;
        } else if i == row_idx {
            target_len = l;
        }
    }
    let start = pos + rel_off;
    let end = start + target_len;
    if end > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "ZstdStrings",
            detail: "truncated plain string single row".into(),
        });
    }
    let s = std::str::from_utf8(&raw[start..end])
        .map_err(|e| StorageError::Corrupt {
            kind: "ZstdStrings",
            detail: format!("invalid UTF-8: {e}"),
        })?
        .to_string();
    Ok((Some(s), false))
}

/// Self-contained 2-pass CLP (Compressed Log Processor) template + typed-slot codec for log &
/// semi-structured text columns (`raw_data`, `message`, `unmapped_tail`, URLs, UIDs).
pub(super) const CLP_VAR_MARKER: u8 = 0x01;
pub(super) const CLP_ESC_MARKER: u8 = 0x02;

pub(super) const CLP_SLOT_I64: u8 = 1;
pub(super) const CLP_SLOT_IPV4: u8 = 2;
pub(super) const CLP_SLOT_DICT: u8 = 3;
pub(super) const CLP_SLOT_HEX: u8 = 4;
pub(super) const CLP_SLOT_PLAIN: u8 = 5;
pub(super) const CLP_SLOT_HEX_INT: u8 = 6;

#[inline]
fn is_clp_tok_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+')
}

fn clp_tokenize_line<'a>(
    s: &'a str,
    aggressive_words: bool,
    tpl_out: &mut Vec<u8>,
    vars_out: &mut Vec<&'a str>,
) {
    tpl_out.clear();
    vars_out.clear();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_clp_tok_byte(bytes[i]) {
            let start = i;
            let mut has_digit = false;
            let mut has_dot = false;
            while i < bytes.len() && is_clp_tok_byte(bytes[i]) {
                if bytes[i].is_ascii_digit() {
                    has_digit = true;
                } else if bytes[i] == b'.' {
                    has_dot = true;
                }
                i += 1;
            }
            let tok = &bytes[start..i];
            let is_json_key = start > 0
                && bytes[start - 1] == b'"'
                && i + 1 < bytes.len()
                && bytes[i] == b'"'
                && bytes[i + 1] == b':';
            let is_var = if aggressive_words {
                !is_json_key && tok.len() >= 2
            } else {
                tok.len() >= 2 && (has_digit || has_dot || tok.len() >= 14)
            };
            if is_var {
                tpl_out.push(CLP_VAR_MARKER);
                vars_out.push(&s[start..i]);
            } else {
                for &b in tok {
                    if b == CLP_VAR_MARKER || b == CLP_ESC_MARKER {
                        tpl_out.push(CLP_ESC_MARKER);
                    }
                    tpl_out.push(b);
                }
            }
        } else {
            let b = bytes[i];
            if b == CLP_VAR_MARKER || b == CLP_ESC_MARKER {
                tpl_out.push(CLP_ESC_MARKER);
            }
            tpl_out.push(b);
            i += 1;
        }
    }
}

fn try_encode_clp_strings(
    presence: &PresenceBitmap,
    vals: &[String],
    dedup_bm: Option<&PresenceBitmap>,
) -> Option<Vec<u8>> {
    let p1 = try_encode_clp_strings_pass(presence, vals, dedup_bm, false);
    match p1 {
        Some((n_tpls, buf)) if n_tpls <= 24 => Some(buf),
        other => {
            let p2 = try_encode_clp_strings_pass(presence, vals, dedup_bm, true);
            match (other, p2) {
                (Some((_, b1)), Some((_, b2))) => {
                    if b2.len() < b1.len() {
                        Some(b2)
                    } else {
                        Some(b1)
                    }
                }
                (Some((_, b1)), None) => Some(b1),
                (None, Some((_, b2))) => Some(b2),
                (None, None) => None,
            }
        }
    }
}

pub(super) fn try_encode_clp_strings_pass(
    presence: &PresenceBitmap,
    vals: &[String],
    dedup_bm: Option<&PresenceBitmap>,
    aggressive_words: bool,
) -> Option<(usize, Vec<u8>)> {
    if vals.len() < 32 {
        return None;
    }

    let mut tpl_dict: Vec<Vec<u8>> = Vec::new();
    let mut tpl_map: HashMap<Vec<u8>, u16> = HashMap::new();
    let mut tpl_slot_counts: Vec<usize> = Vec::new();
    let mut tpl_slots: Vec<Vec<Vec<&str>>> = Vec::new();
    let mut row_tids: Vec<u16> = Vec::with_capacity(vals.len());

    let mut tpl_buf = Vec::with_capacity(128);
    let mut vars_buf: Vec<&str> = Vec::with_capacity(16);
    let mut active_rows = 0usize;

    for (i, s) in vals.iter().enumerate() {
        let is_skipped =
            !presence.get(i) || s.is_empty() || dedup_bm.map(|bm| bm.get(i)).unwrap_or(false);
        if is_skipped {
            row_tids.push(u16::MAX);
            continue;
        }
        active_rows += 1;
        clp_tokenize_line(s, aggressive_words, &mut tpl_buf, &mut vars_buf);
        let tid = if let Some(&id) = tpl_map.get(&tpl_buf) {
            id
        } else {
            if tpl_dict.len() >= 512 {
                return None;
            }
            let id = tpl_dict.len() as u16;
            let owned = tpl_buf.clone();
            tpl_map.insert(owned.clone(), id);
            tpl_dict.push(owned);
            tpl_slot_counts.push(vars_buf.len());
            tpl_slots.push((0..vars_buf.len()).map(|_| Vec::new()).collect());
            id
        };
        row_tids.push(tid);
        let slots = &mut tpl_slots[tid as usize];
        for (slot_idx, &v) in vars_buf.iter().enumerate() {
            slots[slot_idx].push(v);
        }
    }

    if active_rows < 16 || tpl_dict.is_empty() || tpl_dict.len() * 3 >= active_rows {
        return None;
    }
    if tpl_slot_counts.iter().all(|&c| c == 0) {
        return None;
    }

    let mut out = Vec::with_capacity(64 + active_rows * 16);
    write_presence(presence, &mut out);
    match dedup_bm {
        Some(bm) => {
            out.push(1);
            write_presence(bm, &mut out);
        }
        None => out.push(0),
    }

    write_varint_u32(tpl_dict.len() as u32, &mut out);
    for (tpl, &sc) in tpl_dict.iter().zip(tpl_slot_counts.iter()) {
        write_varint_u32(tpl.len() as u32, &mut out);
        out.extend_from_slice(tpl);
        write_varint_u32(sc as u32, &mut out);
    }

    let wide_tid = tpl_dict.len() > 255;
    out.push(if wide_tid { 2 } else { 1 });
    if wide_tid {
        for &tid in &row_tids {
            out.extend_from_slice(&tid.to_le_bytes());
        }
    } else {
        for &tid in &row_tids {
            out.push(if tid == u16::MAX { u8::MAX } else { tid as u8 });
        }
    }

    for slots in &tpl_slots {
        for col in slots {
            encode_clp_slot(col, &mut out);
        }
    }

    Some((tpl_dict.len(), out))
}

fn try_mini_dict_u16<'a>(strs: &[&'a str]) -> Option<(Vec<&'a str>, Vec<u16>)> {
    if strs.len() < 8 {
        return None;
    }
    let max_dict = (strs.len() * 3 / 4).min(2_048);
    let mut dict: Vec<&'a str> = Vec::new();
    let mut map: HashMap<&'a str, u16> = HashMap::new();
    let mut codes = Vec::with_capacity(strs.len());
    for &s in strs {
        let code = if let Some(&c) = map.get(s) {
            c
        } else {
            if dict.len() >= max_dict {
                return None;
            }
            let c = dict.len() as u16;
            dict.push(s);
            map.insert(s, c);
            c
        };
        codes.push(code);
    }
    Some((dict, codes))
}

fn encode_clp_slot(vals: &[&str], out: &mut Vec<u8>) {
    write_varint_u32(vals.len() as u32, out);
    if vals.is_empty() {
        out.push(CLP_SLOT_PLAIN);
        return;
    }

    // 1. Canonical integer -> FOR+BitPack / Delta
    let mut ints = Vec::with_capacity(vals.len());
    let mut all_i64 = true;
    for &s in vals {
        if let Ok(v) = s.parse::<i64>() {
            if v.to_string() == s {
                ints.push(v);
                continue;
            }
        }
        all_i64 = false;
        break;
    }
    if all_i64 {
        out.push(CLP_SLOT_I64);
        write_auto_delta_i64(&ints, out);
        return;
    }

    // 2. Fixed-width lowercase hex counter (4..=15 chars) -> FOR+BitPack / Delta
    let w0 = vals[0].len();
    if (4..=15).contains(&w0) {
        let mut hex_ints = Vec::with_capacity(vals.len());
        let mut all_hex_int = true;
        for &s in vals {
            if s.len() != w0 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                all_hex_int = false;
                break;
            }
            if let Ok(v) = u64::from_str_radix(s, 16) {
                hex_ints.push(v as i64);
            } else {
                all_hex_int = false;
                break;
            }
        }
        if all_hex_int {
            out.push(CLP_SLOT_HEX_INT);
            out.push(w0 as u8);
            write_auto_delta_i64(&hex_ints, out);
            return;
        }
    }

    // 3. Canonical IPv4 -> 4-lane byte-transposed 4 bytes
    let mut ipv4s = Vec::with_capacity(vals.len());
    let mut all_ipv4 = true;
    for &s in vals {
        if let Some(oct) = parse_canonical_ipv4(s) {
            ipv4s.push(oct);
        } else {
            all_ipv4 = false;
            break;
        }
    }
    if all_ipv4 {
        out.push(CLP_SLOT_IPV4);
        for lane in 0..4 {
            for oct in &ipv4s {
                out.push(oct[lane]);
            }
        }
        return;
    }

    // 4. Dictionary (`<= 2,048` distinct strings) -> `u8`/`u16` lo+hi lanes
    if let Some((dict, codes)) = try_mini_dict_u16(vals) {
        out.push(CLP_SLOT_DICT);
        let wide = dict.len() > 256;
        out.push(if wide { 2 } else { 1 });
        write_varint_u32(dict.len() as u32, out);
        for s in dict {
            write_varint_u32(s.len() as u32, out);
            out.extend_from_slice(s.as_bytes());
        }
        if wide {
            for &c in &codes {
                out.push((c & 0xFF) as u8);
            }
            for &c in &codes {
                out.push((c >> 8) as u8);
            }
        } else {
            for &c in &codes {
                out.push(c as u8);
            }
        }
        return;
    }

    // 5. Lowercase hex (32/40/64 chars) -> 2x packed binary hex
    let mut hex_lens = Vec::with_capacity(vals.len());
    let mut hex_bytes = Vec::new();
    let mut all_hex = true;
    for &s in vals {
        if let Some(hb) = try_pack_lower_hex(s) {
            hex_lens.push(hb.len() as u8);
            hex_bytes.extend_from_slice(&hb);
        } else {
            all_hex = false;
            break;
        }
    }
    if all_hex {
        out.push(CLP_SLOT_HEX);
        out.extend_from_slice(&hex_lens);
        out.extend_from_slice(&hex_bytes);
        return;
    }

    // 6. Contiguous plain strings
    out.push(CLP_SLOT_PLAIN);
    for &s in vals {
        write_varint_u32(s.len() as u32, out);
    }
    for &s in vals {
        out.extend_from_slice(s.as_bytes());
    }
}

/// Encode `unmapped_tail` JSON object strings by separating keys & values into contiguous streams.
fn try_encode_unmapped_tail_split(presence: &PresenceBitmap, vals: &[String]) -> Option<Vec<u8>> {
    let mut parsed_rows: Vec<Option<Map<String, Value>>> = Vec::with_capacity(vals.len());
    let mut any_non_empty = false;
    for (i, s) in vals.iter().enumerate() {
        if !presence.get(i) || s.is_empty() {
            parsed_rows.push(None);
            continue;
        }
        let Value::Object(map) = serde_json::from_str::<Value>(s).ok()? else {
            return None;
        };
        if serde_json::to_string(&Value::Object(map.clone())).ok()? != *s {
            return None;
        }
        any_non_empty = true;
        parsed_rows.push(Some(map));
    }
    if !any_non_empty {
        return None;
    }

    let empty_map: HashMap<String, u32> = HashMap::new();
    let mut counts = Vec::with_capacity(vals.len());
    let mut k_lens = Vec::new();
    let mut k_bytes = Vec::new();
    let mut v_lens = Vec::new();
    let mut v_bytes = Vec::new();
    let mut scratch = Vec::new();

    for opt in parsed_rows {
        match opt {
            None => counts.push(0u32),
            Some(map) => {
                counts.push(map.len() as u32);
                for (k, v) in map {
                    k_lens.push(k.len() as u32);
                    k_bytes.extend_from_slice(k.as_bytes());
                    scratch.clear();
                    encode_jsonb_value(&v, &empty_map, &mut scratch);
                    v_lens.push(scratch.len() as u32);
                    v_bytes.extend_from_slice(&scratch);
                }
            }
        }
    }

    let mut out = Vec::with_capacity(32 + counts.len() + k_bytes.len() + v_bytes.len());
    write_presence(presence, &mut out);
    for c in counts {
        write_varint_u32(c, &mut out);
    }
    for l in k_lens {
        write_varint_u32(l, &mut out);
    }
    out.extend_from_slice(&k_bytes);
    for l in v_lens {
        write_varint_u32(l, &mut out);
    }
    out.extend_from_slice(&v_bytes);
    Some(out)
}

/// Automatically choose the tightest lossless integer encoding among raw varint, delta varint,
/// and Frame-of-Reference (FOR) exact bit-packing.
pub(crate) fn write_auto_delta_i64(vals: &[i64], out: &mut Vec<u8>) {
    if vals.is_empty() {
        out.push(0);
        return;
    }

    let mut raw_buf = Vec::with_capacity(vals.len() * 2);
    for &v in vals {
        write_varint_u64(zigzag_encode(v), &mut raw_buf);
    }

    let mut delta_buf = Vec::with_capacity(vals.len() * 2);
    let mut prev = 0i64;
    for &v in vals {
        let d = v.wrapping_sub(prev);
        prev = v;
        write_varint_u64(zigzag_encode(d), &mut delta_buf);
    }

    let mut min_v = i64::MAX;
    let mut max_v = i64::MIN;
    for &v in vals {
        if v < min_v {
            min_v = v;
        }
        if v > max_v {
            max_v = v;
        }
    }
    let span = (max_v as i128 - min_v as i128) as u128;
    let for_opt = if span <= u64::MAX as u128 {
        let span64 = span as u64;
        let bw: u8 = if span64 == 0 {
            0
        } else {
            (64 - span64.leading_zeros()) as u8
        };
        let packed_len = 8 + 1 + (vals.len() * bw as usize).div_ceil(8);
        Some((bw, packed_len))
    } else {
        None
    };

    let best_varint = raw_buf.len().min(delta_buf.len());
    let best_baseline = for_opt
        .map(|(_, packed_len)| packed_len.min(best_varint))
        .unwrap_or(best_varint);

    // Mode 3: Byte-aligned Dictionary encoding for low/medium-NDV high-range integers
    // (e.g., `autonomous_system.number`, `dst_endpoint.port`, `http_response.code`, `type_uid`):
    // byte-aligned `u8`/`u16` codes beat unaligned multi-byte FOR bitpacking in Zstd by 3–4×!
    let for_bw = for_opt.map(|(bw, _)| bw).unwrap_or(64);
    if vals.len() >= 64 && for_bw >= 8 {
        let max_dict = if for_bw >= 16 { 1024usize } else { 256usize };
        let mut dict: Vec<i64> = Vec::new();
        let mut map: HashMap<i64, u16> = HashMap::new();
        let mut codes: Vec<u16> = Vec::with_capacity(vals.len());
        let mut ok = true;
        for &v in vals {
            if let Some(&c) = map.get(&v) {
                codes.push(c);
            } else {
                if dict.len() >= max_dict {
                    ok = false;
                    break;
                }
                let c = dict.len() as u16;
                dict.push(v);
                map.insert(v, c);
                codes.push(c);
            }
        }
        if ok && !dict.is_empty() {
            let wide = dict.len() > 256;
            let mut dict_varints = Vec::with_capacity(dict.len() * 3);
            for &dv in &dict {
                write_varint_u64(zigzag_encode(dv), &mut dict_varints);
            }
            let dict_total = 3 + dict_varints.len() + vals.len() * if wide { 2 } else { 1 };
            // Allow small margin (`+64 B`) for `u8` codes over `bw==8` FOR because byte-aligned
            // `u8` codes compress dramatically tighter under Zstd when NDV is small.
            let threshold = if !wide {
                best_baseline.saturating_add(64)
            } else {
                best_baseline
            };
            if dict_total <= threshold {
                out.push(3);
                out.push(if wide { 2 } else { 1 });
                out.extend_from_slice(&(dict.len() as u16).to_le_bytes());
                out.extend_from_slice(&dict_varints);
                if wide {
                    for &c in &codes {
                        out.push((c & 0xFF) as u8);
                    }
                    for &c in &codes {
                        out.push((c >> 8) as u8);
                    }
                } else {
                    for &c in &codes {
                        out.push(c as u8);
                    }
                }
                return;
            }
        }
    }

    if let Some((bw, packed_len)) = for_opt {
        if packed_len <= best_varint {
            out.push(2);
            out.extend_from_slice(&min_v.to_le_bytes());
            out.push(bw);
            if bw > 0 {
                let nbytes = (vals.len() * bw as usize).div_ceil(8);
                let mut packed = vec![0u8; nbytes];
                let mut bit_pos = 0usize;
                for &v in vals {
                    let off = (v as i128 - min_v as i128) as u64;
                    let mut rem = bw as usize;
                    let mut cur = off;
                    while rem > 0 {
                        let byte_idx = bit_pos >> 3;
                        let bit_off = bit_pos & 7;
                        let take = rem.min(8 - bit_off);
                        let mask = ((1u16 << take) - 1) as u8;
                        packed[byte_idx] |= ((cur as u8) & mask) << bit_off;
                        cur >>= take;
                        bit_pos += take;
                        rem -= take;
                    }
                }
                out.extend_from_slice(&packed);
            }
            return;
        }
    }

    if delta_buf.len() < raw_buf.len() {
        out.push(1);
        out.extend_from_slice(&delta_buf);
    } else {
        out.push(0);
        out.extend_from_slice(&raw_buf);
    }
}

pub(crate) fn read_auto_delta_i64(buf: &[u8], pos: &mut usize, count: usize) -> Result<Vec<i64>> {
    if *pos >= buf.len() {
        return Err(StorageError::Corrupt {
            kind: "Int64",
            detail: "missing encoding mode".into(),
        });
    }
    let mode = buf[*pos];
    *pos += 1;
    match mode {
        0 | 1 => {
            let delta = mode == 1;
            let mut vals = Vec::with_capacity(count);
            let mut prev = 0i64;
            for _ in 0..count {
                let zz = read_varint_u64(buf, pos)?;
                let v = zigzag_decode(zz);
                if delta {
                    prev = prev.wrapping_add(v);
                    vals.push(prev);
                } else {
                    vals.push(v);
                }
            }
            Ok(vals)
        }
        2 => {
            if *pos + 9 > buf.len() {
                return Err(StorageError::Corrupt {
                    kind: "Int64",
                    detail: "truncated FOR header".into(),
                });
            }
            let min_v = i64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
            let bw = buf[*pos + 8] as usize;
            *pos += 9;
            if bw > 64 {
                return Err(StorageError::Corrupt {
                    kind: "Int64",
                    detail: format!("invalid bit_width {bw}"),
                });
            }
            if bw == 0 {
                return Ok(vec![min_v; count]);
            }
            let nbytes = (count * bw).div_ceil(8);
            if *pos + nbytes > buf.len() {
                return Err(StorageError::Corrupt {
                    kind: "Int64",
                    detail: "truncated FOR packed bits".into(),
                });
            }
            let packed = &buf[*pos..*pos + nbytes];
            *pos += nbytes;
            let mut vals = Vec::with_capacity(count);
            let mut bit_pos = 0usize;
            for _ in 0..count {
                let mut acc = 0u64;
                let mut shift = 0usize;
                let mut rem = bw;
                while rem > 0 {
                    let byte_idx = bit_pos >> 3;
                    let bit_off = bit_pos & 7;
                    let take = rem.min(8 - bit_off);
                    let mask = ((1u16 << take) - 1) as u8;
                    let bits = ((packed[byte_idx] >> bit_off) & mask) as u64;
                    acc |= bits << shift;
                    shift += take;
                    bit_pos += take;
                    rem -= take;
                }
                vals.push((min_v as i128 + acc as i128) as i64);
            }
            Ok(vals)
        }
        3 => {
            if *pos + 3 > buf.len() {
                return Err(StorageError::Corrupt {
                    kind: "Int64",
                    detail: "truncated dict i64 header".into(),
                });
            }
            let width = buf[*pos];
            let dict_len = u16::from_le_bytes(buf[*pos + 1..*pos + 3].try_into().unwrap()) as usize;
            *pos += 3;
            let mut dict = Vec::with_capacity(dict_len);
            for _ in 0..dict_len {
                let zz = read_varint_u64(buf, pos)?;
                dict.push(zigzag_decode(zz));
            }
            let mut vals = Vec::with_capacity(count);
            match width {
                1 => {
                    if *pos + count > buf.len() {
                        return Err(StorageError::Corrupt {
                            kind: "Int64",
                            detail: "truncated dict u8 i64 codes".into(),
                        });
                    }
                    for &c in &buf[*pos..*pos + count] {
                        let &v = dict.get(c as usize).ok_or_else(|| StorageError::Corrupt {
                            kind: "Int64",
                            detail: format!("dict code {c} out of range {dict_len}"),
                        })?;
                        vals.push(v);
                    }
                    *pos += count;
                }
                2 => {
                    if *pos + count * 2 > buf.len() {
                        return Err(StorageError::Corrupt {
                            kind: "Int64",
                            detail: "truncated dict u16 i64 codes".into(),
                        });
                    }
                    let lo = &buf[*pos..*pos + count];
                    let hi = &buf[*pos + count..*pos + count * 2];
                    for i in 0..count {
                        let c = (lo[i] as usize) | ((hi[i] as usize) << 8);
                        let &v = dict.get(c).ok_or_else(|| StorageError::Corrupt {
                            kind: "Int64",
                            detail: format!("dict u16 code {c} out of range {dict_len}"),
                        })?;
                        vals.push(v);
                    }
                    *pos += count * 2;
                }
                other => {
                    return Err(StorageError::Corrupt {
                        kind: "Int64",
                        detail: format!("unknown dict i64 width {other}"),
                    });
                }
            }
            Ok(vals)
        }
        other => Err(StorageError::Corrupt {
            kind: "Int64",
            detail: format!("unknown int64 mode {other}"),
        }),
    }
}

fn encode_i64_col(presence: &PresenceBitmap, vals: &[i64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + vals.len() * 4);
    write_presence(presence, &mut out);
    write_auto_delta_i64(vals, &mut out);
    out
}

/// Encode an `Int64` column with optional 1-bit `time_eq_event_time` elision (`NAN-6526`):
/// when `dedup_bm` is `Some`, writes `[presence][dedup_bm][auto_delta_i64(residual_vals)]` storing
/// ONLY rows where `presence[i] && !dedup_bm[i]` (shrinking 100%-elided 8,192-row `"time"` columns
/// to 11 uncompressed bytes!). When `dedup_bm` is `None`, emits the exact legacy `encode_i64_col`.
fn encode_i64_col_with_dedup(
    presence: &PresenceBitmap,
    vals: &[i64],
    dedup_bm: Option<&PresenceBitmap>,
) -> Vec<u8> {
    let Some(eq_bm) = dedup_bm else {
        return encode_i64_col(presence, vals);
    };
    let n = presence.len.min(vals.len()).min(eq_bm.len);
    let mut residual = Vec::new();
    for (i, &v) in vals.iter().take(n).enumerate() {
        if presence.get(i) && !eq_bm.get(i) {
            residual.push(v);
        }
    }
    let mut out = Vec::with_capacity(24 + residual.len() * 4);
    write_presence(presence, &mut out);
    write_presence(eq_bm, &mut out);
    write_auto_delta_i64(&residual, &mut out);
    out
}

pub(crate) fn decode_i64_col(raw: &[u8]) -> Result<ColumnData> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    let vals = read_auto_delta_i64(raw, &mut pos, presence.len)?;
    Ok(ColumnData {
        presence,
        values: ColumnValues::Int64(vals),
        json_types: None,
    })
}

/// Decode an `Int64` column, handling 1-bit `has_time_eq_event_time` elision when `has_dedup_bm`
/// is `true`. Strict validation ensures truncated bitmaps, mismatched lengths, dedup bits on
/// absent rows, truncated residual streams, or trailing bytes fail loudly with `StorageError::Corrupt`.
pub(crate) fn decode_i64_col_with_dedup(
    raw: &[u8],
    has_dedup_bm: bool,
) -> Result<(ColumnData, Option<PresenceBitmap>)> {
    if !has_dedup_bm {
        return Ok((decode_i64_col(raw)?, None));
    }
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    let dedup_bm = read_presence(raw, &mut pos)?;
    if dedup_bm.len != presence.len {
        return Err(StorageError::Corrupt {
            kind: "Int64Dedup",
            detail: format!(
                "dedup bitmap len {} does not match presence len {}",
                dedup_bm.len, presence.len
            ),
        });
    }
    let n = presence.len;
    let mut residual_count = 0usize;
    for i in 0..n {
        let p = presence.get(i);
        let d = dedup_bm.get(i);
        if d && !p {
            return Err(StorageError::Corrupt {
                kind: "Int64Dedup",
                detail: format!("dedup bit set on absent row {i}"),
            });
        }
        if p && !d {
            residual_count += 1;
        }
    }
    let residual = read_auto_delta_i64(raw, &mut pos, residual_count)?;
    if pos != raw.len() {
        return Err(StorageError::Corrupt {
            kind: "Int64Dedup",
            detail: format!(
                "trailing {} bytes after Int64Dedup payload",
                raw.len() - pos
            ),
        });
    }
    let mut vals = vec![0i64; n];
    let mut r_idx = 0usize;
    for (i, slot) in vals.iter_mut().enumerate() {
        if presence.get(i) && !dedup_bm.get(i) {
            *slot = residual[r_idx];
            r_idx += 1;
        }
    }
    debug_assert_eq!(r_idx, residual.len());
    Ok((
        ColumnData {
            presence,
            values: ColumnValues::Int64(vals),
            json_types: None,
        },
        Some(dedup_bm),
    ))
}

pub(crate) fn write_auto_delta_u64(vals: &[u64], out: &mut Vec<u8>) {
    if vals.is_empty() {
        out.push(0);
        return;
    }
    let mut min_v = u64::MAX;
    let mut max_v = 0u64;
    for &v in vals {
        min_v = min_v.min(v);
        max_v = max_v.max(v);
    }
    let span = max_v - min_v;
    let bw: u8 = if span == 0 {
        0
    } else {
        (64 - span.leading_zeros()) as u8
    };
    let packed_len = 8 + 1 + (vals.len() * bw as usize).div_ceil(8);
    let mut raw_buf = Vec::with_capacity(vals.len() * 2);
    for &v in vals {
        write_varint_u64(v, &mut raw_buf);
    }
    let best_baseline = packed_len.min(raw_buf.len());

    // Mode 2: Byte-aligned Dictionary encoding for low/medium-NDV high-range `u64` (ASNs, ports, UIDs).
    if vals.len() >= 64 && bw >= 8 {
        let max_dict = if bw >= 16 { 1024usize } else { 256usize };
        let mut dict: Vec<u64> = Vec::new();
        let mut map: HashMap<u64, u16> = HashMap::new();
        let mut codes: Vec<u16> = Vec::with_capacity(vals.len());
        let mut ok = true;
        for &v in vals {
            if let Some(&c) = map.get(&v) {
                codes.push(c);
            } else {
                if dict.len() >= max_dict {
                    ok = false;
                    break;
                }
                let c = dict.len() as u16;
                dict.push(v);
                map.insert(v, c);
                codes.push(c);
            }
        }
        if ok && !dict.is_empty() {
            let wide = dict.len() > 256;
            let mut dict_varints = Vec::with_capacity(dict.len() * 3);
            for &dv in &dict {
                write_varint_u64(dv, &mut dict_varints);
            }
            let dict_total = 3 + dict_varints.len() + vals.len() * if wide { 2 } else { 1 };
            let threshold = if !wide {
                best_baseline.saturating_add(64)
            } else {
                best_baseline
            };
            if dict_total <= threshold {
                out.push(2);
                out.push(if wide { 2 } else { 1 });
                out.extend_from_slice(&(dict.len() as u16).to_le_bytes());
                out.extend_from_slice(&dict_varints);
                if wide {
                    for &c in &codes {
                        out.push((c & 0xFF) as u8);
                    }
                    for &c in &codes {
                        out.push((c >> 8) as u8);
                    }
                } else {
                    for &c in &codes {
                        out.push(c as u8);
                    }
                }
                return;
            }
        }
    }

    if packed_len <= raw_buf.len() {
        out.push(1);
        out.extend_from_slice(&min_v.to_le_bytes());
        out.push(bw);
        if bw > 0 {
            let nbytes = (vals.len() * bw as usize).div_ceil(8);
            let mut packed = vec![0u8; nbytes];
            let mut bit_pos = 0usize;
            for &v in vals {
                let mut cur = v - min_v;
                let mut rem = bw as usize;
                while rem > 0 {
                    let byte_idx = bit_pos >> 3;
                    let bit_off = bit_pos & 7;
                    let take = rem.min(8 - bit_off);
                    let mask = ((1u16 << take) - 1) as u8;
                    packed[byte_idx] |= ((cur as u8) & mask) << bit_off;
                    cur >>= take;
                    bit_pos += take;
                    rem -= take;
                }
            }
            out.extend_from_slice(&packed);
        }
    } else {
        out.push(0);
        out.extend_from_slice(&raw_buf);
    }
}

pub(crate) fn read_auto_delta_u64(buf: &[u8], pos: &mut usize, count: usize) -> Result<Vec<u64>> {
    if *pos >= buf.len() {
        return Err(StorageError::Corrupt {
            kind: "UInt64",
            detail: "missing u64 mode".into(),
        });
    }
    let mode = buf[*pos];
    *pos += 1;
    match mode {
        0 => {
            let mut vals = Vec::with_capacity(count);
            for _ in 0..count {
                vals.push(read_varint_u64(buf, pos)?);
            }
            Ok(vals)
        }
        1 => {
            if *pos + 9 > buf.len() {
                return Err(StorageError::Corrupt {
                    kind: "UInt64",
                    detail: "truncated FOR u64 header".into(),
                });
            }
            let min_v = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
            let bw = buf[*pos + 8] as usize;
            *pos += 9;
            if bw > 64 {
                return Err(StorageError::Corrupt {
                    kind: "UInt64",
                    detail: format!("invalid u64 bit_width {bw}"),
                });
            }
            if bw == 0 {
                return Ok(vec![min_v; count]);
            }
            let nbytes = (count * bw).div_ceil(8);
            if *pos + nbytes > buf.len() {
                return Err(StorageError::Corrupt {
                    kind: "UInt64",
                    detail: "truncated FOR u64 packed bits".into(),
                });
            }
            let packed = &buf[*pos..*pos + nbytes];
            *pos += nbytes;
            let mut vals = Vec::with_capacity(count);
            let mut bit_pos = 0usize;
            for _ in 0..count {
                let mut acc = 0u64;
                let mut shift = 0usize;
                let mut rem = bw;
                while rem > 0 {
                    let byte_idx = bit_pos >> 3;
                    let bit_off = bit_pos & 7;
                    let take = rem.min(8 - bit_off);
                    let mask = ((1u16 << take) - 1) as u8;
                    let bits = ((packed[byte_idx] >> bit_off) & mask) as u64;
                    acc |= bits << shift;
                    shift += take;
                    bit_pos += take;
                    rem -= take;
                }
                vals.push(min_v.wrapping_add(acc));
            }
            Ok(vals)
        }
        2 => {
            if *pos + 3 > buf.len() {
                return Err(StorageError::Corrupt {
                    kind: "UInt64",
                    detail: "truncated dict u64 header".into(),
                });
            }
            let width = buf[*pos];
            let dict_len = u16::from_le_bytes(buf[*pos + 1..*pos + 3].try_into().unwrap()) as usize;
            *pos += 3;
            let mut dict = Vec::with_capacity(dict_len);
            for _ in 0..dict_len {
                dict.push(read_varint_u64(buf, pos)?);
            }
            let mut vals = Vec::with_capacity(count);
            match width {
                1 => {
                    if *pos + count > buf.len() {
                        return Err(StorageError::Corrupt {
                            kind: "UInt64",
                            detail: "truncated dict u8 u64 codes".into(),
                        });
                    }
                    for &c in &buf[*pos..*pos + count] {
                        let &v = dict.get(c as usize).ok_or_else(|| StorageError::Corrupt {
                            kind: "UInt64",
                            detail: format!("dict u64 code {c} out of range {dict_len}"),
                        })?;
                        vals.push(v);
                    }
                    *pos += count;
                }
                2 => {
                    if *pos + count * 2 > buf.len() {
                        return Err(StorageError::Corrupt {
                            kind: "UInt64",
                            detail: "truncated dict u16 u64 codes".into(),
                        });
                    }
                    let lo = &buf[*pos..*pos + count];
                    let hi = &buf[*pos + count..*pos + count * 2];
                    for i in 0..count {
                        let c = (lo[i] as usize) | ((hi[i] as usize) << 8);
                        let &v = dict.get(c).ok_or_else(|| StorageError::Corrupt {
                            kind: "UInt64",
                            detail: format!("dict u16 u64 code {c} out of range {dict_len}"),
                        })?;
                        vals.push(v);
                    }
                    *pos += count * 2;
                }
                other => {
                    return Err(StorageError::Corrupt {
                        kind: "UInt64",
                        detail: format!("unknown dict u64 width {other}"),
                    });
                }
            }
            Ok(vals)
        }
        other => Err(StorageError::Corrupt {
            kind: "UInt64",
            detail: format!("unknown u64 mode {other}"),
        }),
    }
}

fn encode_u64_col(presence: &PresenceBitmap, vals: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + vals.len() * 4);
    write_presence(presence, &mut out);
    write_auto_delta_u64(vals, &mut out);
    out
}

pub(crate) fn decode_u64_col(raw: &[u8]) -> Result<ColumnData> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    let vals = read_auto_delta_u64(raw, &mut pos, presence.len)?;
    Ok(ColumnData {
        presence,
        values: ColumnValues::UInt64(vals),
        json_types: None,
    })
}

fn encode_f64_col(presence: &PresenceBitmap, vals: &[f64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + vals.len() * 8);
    write_presence(presence, &mut out);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

pub(crate) fn decode_f64_col(raw: &[u8]) -> Result<ColumnData> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    if pos + n * 8 > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "Float64",
            detail: "truncated f64 array".into(),
        });
    }
    let mut vals = Vec::with_capacity(n);
    for _ in 0..n {
        vals.push(f64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap()));
        pos += 8;
    }
    Ok(ColumnData {
        presence,
        values: ColumnValues::Float64(vals),
        json_types: None,
    })
}

fn encode_bool_col(presence: &PresenceBitmap, vals: &[bool]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + vals.len().div_ceil(8));
    write_presence(presence, &mut out);
    let mut packed = vec![0u8; vals.len().div_ceil(8)];
    for (i, &b) in vals.iter().enumerate() {
        if b {
            packed[i / 8] |= 1u8 << (i % 8);
        }
    }
    out.extend_from_slice(&packed);
    out
}

pub(crate) fn decode_bool_col(raw: &[u8]) -> Result<ColumnData> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    let nbytes = n.div_ceil(8);
    if pos + nbytes > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "Bool",
            detail: "truncated packed bools".into(),
        });
    }
    let packed = &raw[pos..pos + nbytes];
    let mut vals = Vec::with_capacity(n);
    for i in 0..n {
        vals.push((packed[i / 8] & (1u8 << (i % 8))) != 0);
    }
    Ok(ColumnData {
        presence,
        values: ColumnValues::Bool(vals),
        json_types: None,
    })
}

#[inline]
pub(crate) fn uuidv8_prefix48(id: &[u8; 16]) -> u64 {
    ((id[0] as u64) << 40)
        | ((id[1] as u64) << 32)
        | ((id[2] as u64) << 24)
        | ((id[3] as u64) << 16)
        | ((id[4] as u64) << 8)
        | (id[5] as u64)
}

#[inline]
pub(crate) fn write_uuidv8_prefix48(ts: u64, dst: &mut [u8; 16]) {
    dst[0] = ((ts >> 40) & 0xFF) as u8;
    dst[1] = ((ts >> 32) & 0xFF) as u8;
    dst[2] = ((ts >> 24) & 0xFF) as u8;
    dst[3] = ((ts >> 16) & 0xFF) as u8;
    dst[4] = ((ts >> 8) & 0xFF) as u8;
    dst[5] = (ts & 0xFF) as u8;
}

/// Delta-48bit-timestamp + 10-lane byte-transposed encoding for `UUIDv8` (`[u8; 16]`).
fn encode_fixed16_col(presence: &PresenceBitmap, vals: &[[u8; 16]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + vals.len() * 12);
    write_presence(presence, &mut out);
    let mut prev: i64 = 0;
    for item in vals {
        let ts = uuidv8_prefix48(item) as i64;
        let d = ts.wrapping_sub(prev);
        prev = ts;
        write_varint_u64(zigzag_encode(d), &mut out);
    }
    for lane in 6..16 {
        for item in vals {
            out.push(item[lane]);
        }
    }
    out
}

pub(crate) fn decode_fixed16_col(raw: &[u8]) -> Result<ColumnData> {
    let mut pos = 0;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    let mut vals = vec![[0u8; 16]; n];
    let mut prev: i64 = 0;
    for item in &mut vals {
        let d = zigzag_decode(read_varint_u64(raw, &mut pos)?);
        prev = prev.wrapping_add(d);
        write_uuidv8_prefix48(prev as u64, item);
    }
    if pos + n * 10 > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "Fixed16",
            detail: "truncated Fixed16 tail lanes".into(),
        });
    }
    for (lane_idx, lane) in (6..16).enumerate() {
        let base = pos + lane_idx * n;
        for i in 0..n {
            vals[i][lane] = raw[base + i];
        }
    }
    Ok(ColumnData {
        presence,
        values: ColumnValues::Fixed16(vals),
        json_types: None,
    })
}

/// Delta + varint encoding for monotonic `offsets: Vec<u32>` arrays + Zstd.
fn compress_u32_offsets(offsets: &[u32], zstd_level: i32) -> Result<(Vec<u8>, u32)> {
    let mut raw = Vec::with_capacity(4 + offsets.len() * 2);
    raw.extend_from_slice(&(offsets.len() as u32).to_le_bytes());
    let mut prev = 0u32;
    for &o in offsets {
        let d = o.wrapping_sub(prev);
        prev = o;
        write_varint_u32(d, &mut raw);
    }
    let uncomp = ensure_chunk_within_cap("Offsets", raw.len())?;
    let compressed = crate::storage::zstd_pool::compress(&raw, zstd_level)?;
    Ok((compressed, uncomp))
}

pub(crate) fn decode_u32_offsets(raw: &[u8]) -> Result<Vec<u32>> {
    if raw.len() < 4 {
        return Err(StorageError::Corrupt {
            kind: "Offsets",
            detail: "truncated offset length".into(),
        });
    }
    let n = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    let mut pos = 4;
    if n > raw.len().saturating_sub(pos) {
        return Err(StorageError::Corrupt {
            kind: "Offsets",
            detail: format!("offset count {n} exceeds remaining bytes {}", raw.len() - pos),
        });
    }
    if n > MAX_COLUMN_DECODE_ROWS.saturating_add(1) {
        return Err(StorageError::Corrupt {
            kind: "Offsets",
            detail: format!(
                "offset count {n} exceeds maximum {}",
                MAX_COLUMN_DECODE_ROWS + 1
            ),
        });
    }
    let mut out = Vec::with_capacity(n);
    let mut acc = 0u32;
    for i in 0..n {
        let d = read_varint_u32(raw, &mut pos)?;
        if i == 0 && d != 0 {
            return Err(StorageError::Corrupt {
                kind: "Offsets",
                detail: format!("first offset must be 0, got {d}"),
            });
        }
        acc = acc.checked_add(d).ok_or_else(|| StorageError::Corrupt {
            kind: "Offsets",
            detail: format!("offset delta overflow at index {i}"),
        })?;
        if acc as usize > MAX_COLUMN_DECODE_ROWS {
            return Err(StorageError::Corrupt {
                kind: "Offsets",
                detail: format!(
                    "offset value {acc} exceeds maximum {MAX_COLUMN_DECODE_ROWS}"
                ),
            });
        }
        out.push(acc);
    }
    Ok(out)
}

#[inline]
fn parse_canonical_ipv4(s: &str) -> Option<[u8; 4]> {
    if s.len() < 7 || s.len() > 15 || !s.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    let addr = Ipv4Addr::from_str(s).ok()?;
    if addr.to_string() == s {
        Some(addr.octets())
    } else {
        None
    }
}

#[inline]
fn try_pack_lower_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !matches!(b.len(), 32 | 40 | 64) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks_exact(2) {
        let hi = hex_nibble_lower(pair[0])?;
        let lo = hex_nibble_lower(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[inline]
fn hex_nibble_lower(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

#[inline]
pub(crate) fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
pub(crate) fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

#[inline]
pub(crate) fn write_varint_u32(mut v: u32, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
pub(crate) fn read_varint_u32(buf: &[u8], pos: &mut usize) -> Result<u32> {
    let mut res = 0u32;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift > 28 {
            return Err(StorageError::Corrupt {
                kind: "varint_u32",
                detail: "truncated or overflowing varint".into(),
            });
        }
        let b = buf[*pos];
        *pos += 1;
        res |= ((b & 0x7F) as u32) << shift;
        if b < 0x80 {
            return Ok(res);
        }
        shift += 7;
    }
}

#[inline]
pub(crate) fn write_varint_u64(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
pub(crate) fn read_varint_u64(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut res = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift > 63 {
            return Err(StorageError::Corrupt {
                kind: "varint_u64",
                detail: "truncated or overflowing varint".into(),
            });
        }
        let b = buf[*pos];
        *pos += 1;
        res |= ((b & 0x7F) as u64) << shift;
        if b < 0x80 {
            return Ok(res);
        }
        shift += 7;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn r2_review_footer_checksum_edges() {
        let signed = append_footer_checksum(br#"{"a":1,"b":"x"}"#.to_vec());
        assert_eq!(verify_footer_checksum(&signed), Ok(true));
        // Legacy unsigned footer with a data column named footer_xxh3 in the middle: unsigned.
        let legacy = br#"{"columns":{"footer_xxh3":{"codec":"x"}},"seg_raw_filter_len":12}"#;
        assert_eq!(verify_footer_checksum(legacy), Ok(false));
        // Plain legacy footer ending in another numeric field.
        assert_eq!(verify_footer_checksum(br#"{"a":1,"seg_raw_filter_len":40}"#), Ok(false));
        // Edited body: mismatch.
        let mut edited = signed.clone();
        edited[5] = b'2';
        assert!(verify_footer_checksum(&edited).is_err());
        // One flipped bit in the key name must not pass as unsigned.
        let pos = signed.windows(11).rposition(|w| w == b"footer_xxh3").unwrap();
        let mut flipped = signed.clone();
        flipped[pos + 3] ^= 0x01;
        assert!(verify_footer_checksum(&flipped).is_err(), "{}", String::from_utf8_lossy(&flipped));
    }

    use super::*;
    use crate::query::QueryEngine;
    use crate::storage::{MemoryByteReader, SegmentReader};
    use crate::types::{mint_uuidv8, RbacScope};
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn wave3_byte_capped_stripes_split_200_events_and_roundtrip_reader_gear1_uuidv8() {
        let base_ts = 1_787_000_000_000i64;
        let pad_200k = "A".repeat(200 * 1024);
        let mut records = Vec::with_capacity(200);

        // 200 events of ~200 KiB each (~40 MiB total) across 2 source_type_ids -> must split into
        // >= 2 stripes under default `max_stripe_uncompressed_bytes = 32 MiB` despite 200 << 8,192!
        for i in 0..200usize {
            let stid = if i < 100 { 1u16 } else { 2u16 };
            let st_name = if stid == 1 { "edr_alpha" } else { "edr_beta" };
            let ev_ts = base_ts + (i as i64) * 1_000;
            let needle = format!("NEEDLEBYTECAP{i:04}");
            let raw_data = format!("{needle} {pad_200k}");
            let payload = json!({
                "class_uid": 1007,
                "category_uid": 1,
                "activity_id": 1,
                "time": ev_ts,
                "device": { "hostname": format!("host-{:03}", i % 10) },
                "process": {
                    "name": "powershell.exe",
                    "cmd_line": format!("powershell.exe -enc {needle}")
                },
                "enrichments": [
                    { "name": "tag", "value": format!("tier-{}", i % 3) }
                ],
                "message": format!("Process launch {needle}"),
                "raw_data": raw_data,
                "unmapped": { "batch_row": i as u64 },
                "metadata": { "version": "1.9.0", "log_source": st_name }
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            records.push(OcsfRecord {
                id: mint_uuidv8(ev_ts, 1007, 1, (i + 1) as u64),
                event_time_ms: ev_ts,
                ingest_time_ms: ev_ts + 50,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: stid,
                source_type: st_name.to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }

        let cfg = WriterConfig {
            segment_id: "seg-byte-capped-40mib".to_string(),
            tenant_id: "tenant-dirty".to_string(),
            ..WriterConfig::default()
        };
        assert_eq!(DEFAULT_MAX_STRIPE_UNCOMPRESSED_BYTES, 32 * 1024 * 1024);
        assert_eq!(
            cfg.max_stripe_uncompressed_bytes,
            configured_max_stripe_uncompressed_bytes()
        );

        let (bytes, meta) = SegmentWriter::write_to_vec(records.clone(), cfg).unwrap();
        assert_eq!(meta.row_count, 200);
        assert!(
            meta.stripe_count >= 2,
            "200 x ~200 KiB (~40 MiB) must split into >= 2 stripes, got {}",
            meta.stripe_count
        );
        assert_eq!(
            meta.section_bytes.values().sum::<u64>(),
            meta.segment_file_bytes
        );

        let reader = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap(),
        );
        reader.verify_checksum().unwrap();
        assert_eq!(reader.stripe_count(), meta.stripe_count);

        // Verify contiguous variable-length stripe `row_start` / `row_count`, `id_ranges`,
        // `source_type_ranges`, and per-stripe `BinaryFuse8` filters!
        let mut expected_row_start = 0u32;
        for (s_idx, s_dir) in reader.footer().stripes.iter().enumerate() {
            assert_eq!(s_dir.stripe_idx, s_idx as u32);
            assert_eq!(s_dir.row_start, expected_row_start);
            assert!(s_dir.row_count >= 1);
            expected_row_start += s_dir.row_count;
            let range_rows: u32 = s_dir.id_ranges.iter().map(|r| r.2 - r.1).sum();
            assert_eq!(range_rows, s_dir.row_count);
        }
        assert_eq!(expected_row_start, 200);
        assert_eq!(reader.source_type_ranges().len(), 2);
        assert_eq!(reader.source_type_ranges()[0].row_start, 0);
        assert_eq!(reader.source_type_ranges()[0].row_end, 100);
        assert_eq!(reader.source_type_ranges()[1].row_start, 100);
        assert_eq!(reader.source_type_ranges()[1].row_end, 200);

        let s0_rows = reader.footer().stripes[0].row_count as usize;
        assert!(s0_rows > 0 && s0_rows < 200);
        let f0 = reader.read_stripe_filters(0).unwrap();
        assert!(f0.may_contain_token("NEEDLEBYTECAP0000"));
        let f1 = reader.read_stripe_filters(1).unwrap();
        assert!(f1.may_contain_token(&format!("NEEDLEBYTECAP{s0_rows:04}")));
        let f_last = reader
            .read_stripe_filters(reader.stripe_count() - 1)
            .unwrap();
        assert!(f_last.may_contain_token("NEEDLEBYTECAP0199"));

        // Verify Gear-1 queries (total count, cross-stripe needle search, & fail-closed RBAC!).
        let engine = QueryEngine::default();
        let admin = RbacScope::unrestricted();
        let (cnt_res, _) = engine
            .execute_npl("class_uid=1007 | stats count", &[Arc::clone(&reader)], &admin)
            .unwrap();
        assert_eq!(cnt_res.rows[0]["count"], json!(200));

        // Search needle in stripe 0 and needle in stripe 1+.
        for idx in [0usize, s0_rows - 1, s0_rows, 199usize] {
            let needle = format!("NEEDLEBYTECAP{idx:04}");
            let (hit_res, _) = engine
                .execute_npl(
                    &format!("class_uid=1007 {needle} | table process.cmd_line, device.hostname"),
                    &[Arc::clone(&reader)],
                    &admin,
                )
                .unwrap();
            assert_eq!(hit_res.rows.len(), 1, "expected 1 hit for {needle}");
            assert!(hit_res.rows[0]["process.cmd_line"]
                .as_str()
                .unwrap()
                .contains(&needle));
        }

        // Fail-closed RBAC scoped strictly to source_type_id=2 (spans stripe 0 tail + stripe 1!).
        let scoped = RbacScope::for_tenant_allowlist("tenant-dirty", vec![2]);
        let (rbac_res, _) = engine
            .execute_npl(
                "class_uid=1007 | stats count",
                &[Arc::clone(&reader)],
                &scoped,
            )
            .unwrap();
        assert_eq!(rbac_res.rows[0]["count"], json!(100));

        // Verify lossless `fetch_raw_event_by_id` across every stripe boundary!
        for idx in [0usize, 50, 99, 100, s0_rows - 1, s0_rows, 199] {
            let rec = &records[idx];
            let (got_stid, got_val) = reader
                .fetch_raw_event_by_id(&rec.id)
                .unwrap()
                .unwrap_or_else(|| panic!("row {idx} missing from fetch_raw_event_by_id"));
            assert_eq!(got_stid, rec.source_type_id);
            assert_eq!(got_val["process"]["cmd_line"], rec.payload["process"]["cmd_line"]);
            assert_eq!(got_val["raw_data"], rec.payload["raw_data"]);
            assert_eq!(got_val["message"], rec.payload["message"]);
            assert_eq!(got_val["enrichments"], rec.payload["enrichments"]);
            assert_eq!(got_val["unmapped"]["batch_row"], rec.payload["unmapped"]["batch_row"]);
        }

        // Absent UUIDv8 returns Ok(None) cleanly.
        let absent_id = mint_uuidv8(base_ts + 5_000, 1007, 9, 999_999);
        assert!(reader.fetch_raw_event_by_id(&absent_id).unwrap().is_none());
    }

    #[test]
    fn wave3_byte_capped_stripes_multi_miniblock_and_huge_single_row_invariants() {
        let base_ts = 1_787_100_000_000i64;

        // 1. Multi-mini-block variable stripe: 300 rows x ~1 KiB with 280 KiB cap ->
        //    stripe 0 has >256 rows (2 PAX-256 mini-blocks!), stripe 1 has remainder!
        let mut records = Vec::with_capacity(300);
        for i in 0..300usize {
            let stid = (i % 2) as u16 + 1;
            let ev_ts = base_ts + (i as i64) * 100;
            let blob = format!("mb-row-{i:04}-{}", "q".repeat(800));
            let payload = json!({
                "class_uid": 1007,
                "time": ev_ts,
                "process": { "cmd_line": format!("cmd.exe /c echo row_{i:04}") },
                "raw_data": blob,
                "metadata": { "version": "1.9.0", "log_source": format!("src_{stid}") }
            });
            records.push(OcsfRecord {
                id: mint_uuidv8(ev_ts, 1007, 1, (i + 1) as u64),
                event_time_ms: ev_ts,
                ingest_time_ms: ev_ts + 10,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: stid,
                source_type: format!("src_{stid}"),
                payload,
                wire_bytes: 1_024,
                matched_rule_ids: Vec::new(),
            });
        }
        let (bytes, meta) = SegmentWriter::write_to_vec(
            records.clone(),
            WriterConfig {
                segment_id: "seg-mb-bytecap".into(),
                max_stripe_uncompressed_bytes: 270 * 1024,
                ..WriterConfig::default()
            },
        )
        .unwrap();
        assert_eq!(meta.stripe_count, 2);
        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap();
        reader.verify_checksum().unwrap();
        assert_eq!(reader.footer().stripes[0].row_count, 270);
        assert_eq!(reader.footer().stripes[0].mini_blocks.len(), 2);
        assert_eq!(reader.footer().stripes[1].row_count, 30);
        assert_eq!(reader.footer().stripes[1].mini_blocks.len(), 1);
        for rec in [
            &records[0],
            &records[128],
            &records[260],
            &records[269],
            &records[270],
            &records[299],
        ] {
            let (stid, val) = reader.fetch_raw_event_by_id(&rec.id).unwrap().unwrap();
            assert_eq!(stid, rec.source_type_id);
            assert_eq!(val["raw_data"], rec.payload["raw_data"]);
        }

        // 2. Single huge row exceeding `max_stripe_uncompressed_bytes` STILL guarantees >= 1 row
        //    per stripe with zero infinite loops or empty stripes!
        let mut huge_recs = Vec::new();
        for i in 0..3usize {
            let ev_ts = base_ts + (i as i64) * 500;
            let raw = if i == 1 {
                "H".repeat(256 * 1024)
            } else {
                format!("small-{i}")
            };
            let payload = json!({
                "class_uid": 1007,
                "time": ev_ts,
                "raw_data": raw,
                "metadata": { "version": "1.9.0", "log_source": "edr" }
            });
            let wb = serde_json::to_vec(&payload).unwrap().len();
            huge_recs.push(OcsfRecord {
                id: mint_uuidv8(ev_ts, 1007, 1, (i + 1) as u64),
                event_time_ms: ev_ts,
                ingest_time_ms: ev_ts,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 1,
                source_type: "edr".into(),
                payload,
                wire_bytes: wb,
                matched_rule_ids: Vec::new(),
            });
        }
        let (hbytes, hmeta) = SegmentWriter::write_to_vec(
            huge_recs.clone(),
            WriterConfig {
                segment_id: "seg-huge-single".into(),
                max_stripe_uncompressed_bytes: 32 * 1024,
                ..WriterConfig::default()
            },
        )
        .unwrap();
        assert_eq!(hmeta.row_count, 3);
        assert_eq!(hmeta.stripe_count, 3);
        let hreader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(hbytes))).unwrap();
        hreader.verify_checksum().unwrap();
        for rec in &huge_recs {
            let (_, val) = hreader.fetch_raw_event_by_id(&rec.id).unwrap().unwrap();
            assert_eq!(val["raw_data"], rec.payload["raw_data"]);
        }
    }

    #[test]
    fn wave2_fp1_streaming_file_writer_matches_vec_byte_for_byte() {
        let base_ts = 1_787_200_000_000i64;
        let mut records = Vec::with_capacity(200);
        for i in 0..200usize {
            let ev_ts = base_ts + (i as i64) * 50;
            let payload = json!({
                "class_uid": 4001,
                "time": ev_ts,
                "severity_id": (i % 5) as i64,
                "device": { "hostname": format!("host-{:02}", i % 8) },
                "src_endpoint": { "ip": format!("10.0.{}.{}", i / 64, (i % 64) + 1) },
                "dst_endpoint": { "ip": format!("203.0.113.{}", (i % 30) + 1), "port": 443 },
                "raw_data": format!("stream-parity row={i} host=host-{:02}", i % 8),
                "metadata": { "version": "1.10.0", "log_source": "zeek_conn" }
            });
            let wb = serde_json::to_vec(&payload).unwrap().len();
            records.push(OcsfRecord {
                id: mint_uuidv8(ev_ts, 4001, 1, (i + 1) as u64),
                event_time_ms: ev_ts,
                ingest_time_ms: ev_ts + 4,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 2,
                source_type: "zeek_conn".into(),
                payload,
                wire_bytes: wb,
                matched_rule_ids: Vec::new(),
            });
        }

        let cfg = WriterConfig {
            segment_id: "seg-fp1-stream-parity".into(),
            tenant_id: "default".into(),
            logical_path: Some("streamed.seg".into()),
            stripe_rows: 64, // 4 stripes!
            ..WriterConfig::default()
        };
        let (vec_bytes, vec_meta, vec_sidecar) =
            SegmentWriter::write_to_vec_with_prevalence_sidecar(records.clone(), cfg.clone())
                .unwrap();
        let expected_sha = crate::storage::sha256(&vec_bytes);

        let tmp = tempfile::tempdir().unwrap();
        let out_path = tmp.path().join("streamed.seg");
        let (file_meta, file_sidecar, file_sha) =
            SegmentWriter::write_to_file_with_prevalence_and_sha256(&out_path, records, cfg)
                .unwrap();
        let file_bytes = std::fs::read(&out_path).unwrap();

        assert_eq!(file_bytes, vec_bytes, "streaming file writer must emit byte-for-byte identical .seg");
        assert_eq!(file_sha, expected_sha, "incremental SHA-256 must match full-file SHA-256");
        assert_eq!(file_meta.row_count, vec_meta.row_count);
        assert_eq!(file_meta.stripe_count, 4);
        assert_eq!(file_meta.stripe_count, vec_meta.stripe_count);
        assert_eq!(file_meta.segment_file_bytes, vec_meta.segment_file_bytes);
        assert_eq!(file_meta.raw_wire_bytes, vec_meta.raw_wire_bytes);
        assert_eq!(file_sidecar.observations.len(), vec_sidecar.observations.len());

        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(file_bytes))).unwrap();
        reader.verify_checksum().unwrap();
    }

    #[test]
    fn rc12_detection_findings_2004_never_feed_prevalence_sidecar() {
        let mk = |i: u8, class_uid: u32| {
            let mut id = [0u8; 16];
            id[15] = i;
            OcsfRecord {
                id,
                event_time_ms: 1_780_000_000_000 + i64::from(i),
                ingest_time_ms: 1_780_000_000_000 + i64::from(i),
                class_uid,
                source_type_id: 7,
                source_type: "sysmon".into(),
                ocsf_version: OcsfVersion::V1_10,
                payload: serde_json::json!({
                    "class_uid": class_uid,
                    "device": {"hostname": "ws-01"},
                    "query": {"hostname": "c2-rare.example.net"},
                    "dst_endpoint": {"ip": "203.0.113.7", "hostname": "c2-rare.example.net"},
                    "process": {"file": {"hashes": [{"value": "aa11bb22cc33dd44ee55ff6600112233"}]}},
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            }
        };
        assert!(is_prevalence_excluded_class(2004));
        assert!(is_prevalence_excluded_class(PREVALENCE_EXCLUDED_DEVIATION_CLASS_UID));
        assert!(!is_prevalence_excluded_class(4003));

        // Behavioral deviations (`class_uid=2099`) must produce 0 prevalence AND 0 behavior delta observations!
        let dev_recs: Vec<OcsfRecord> = (0..4)
            .map(|i| mk(i, PREVALENCE_EXCLUDED_DEVIATION_CLASS_UID))
            .collect();
        let (_, _, dev_prev, dev_beh) = SegmentWriter::write_to_vec_with_sidecars(
            dev_recs,
            WriterConfig {
                segment_id: "seg-2099-excluded".into(),
                ..WriterConfig::default()
            },
            crate::sizing::resolved_behavior_ledger_budget(),
            0,
        )
        .unwrap();
        assert!(
            dev_prev.observations.is_empty(),
            "class_uid=2099 deviations must produce 0 prevalence observations"
        );
        assert!(
            dev_beh.is_empty(),
            "class_uid=2099 deviations must produce 0 behavior delta observations"
        );

        let findings: Vec<OcsfRecord> = (0..8).map(|i| mk(i, 2004)).collect();
        let (_, _, sidecar) = SegmentWriter::write_to_vec_with_prevalence_sidecar(
            findings,
            WriterConfig {
                segment_id: "seg-rc12-2004".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        assert!(
            sidecar.observations.is_empty(),
            "class_uid=2004 findings must produce 0 prevalence observations, got {:?}",
            sidecar.observations
        );

        let telemetry: Vec<OcsfRecord> = (0..8).map(|i| mk(i, 4003)).collect();
        let (_, _, sidecar) = SegmentWriter::write_to_vec_with_prevalence_sidecar(
            telemetry,
            WriterConfig {
                segment_id: "seg-rc12-4003".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        assert!(
            !sidecar.observations.is_empty(),
            "raw telemetry must still feed prevalence observations"
        );
    }

    fn rc12_stream_rec(i: u64, stid: u16, ts: i64) -> OcsfRecord {
        OcsfRecord {
            id: mint_uuidv8(ts, 4001, stid, i),
            event_time_ms: ts,
            ingest_time_ms: ts,
            class_uid: 4001,
            source_type_id: stid,
            source_type: format!("src{stid}"),
            ocsf_version: OcsfVersion::V1_10,
            payload: json!({
                "class_uid": 4001,
                "src_endpoint": {"ip": format!("10.0.{}.{}", (i / 250) % 250, i % 250)},
                "dst_endpoint": {"ip": "203.0.113.9", "port": 443 + (i % 7)},
                "device": {"hostname": format!("host-{}", i % 13)},
                "message": format!("conn {i} from src{stid}"),
                "unmapped": {"vendor_seq": i, "rare_flag": if i % 1000 == 0 { "x" } else { "" }},
            }),
            wire_bytes: 220,
            matched_rule_ids: Vec::new(),
        }
    }

    #[test]
    fn rc12_streaming_segment_writer_roundtrips_like_batch_writer_and_point_lookups() {
        let base = 1_781_500_000_000i64;
        let mut records: Vec<OcsfRecord> = Vec::new();
        for i in 0..20_000u64 {
            let stid = (i % 3) as u16 + 1;
            records.push(rc12_stream_rec(i, stid, base + (i as i64) * 37));
        }
        let mut sorted = records.clone();
        sorted.sort_by(segment_record_order);

        let cfg = WriterConfig {
            segment_id: "seg-rc12-stream".into(),
            stripe_rows: 4_096,
            ..WriterConfig::default()
        };
        let (batch_bytes, batch_meta, batch_sidecar) =
            SegmentWriter::write_to_vec_with_prevalence_sidecar(records, cfg.clone()).unwrap();
        let batch_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(batch_bytes))).unwrap();
        let shredded: HashSet<String> =
            union_shredded_unmapped_paths([batch_reader.shredded_unmapped_paths()]);

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("stream.seg");
        let mut w =
            StreamingSegmentWriter::create(&path, cfg.clone(), shredded, true).unwrap();
        for rec in sorted.iter().cloned() {
            w.push(rec).unwrap();
        }
        assert_eq!(w.rows(), 20_000);
        let (meta, sidecar, sha) = w.finish().unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(crate::storage::sha256(&bytes), sha);
        assert_eq!(meta.row_count, batch_meta.row_count);
        assert_eq!(meta.min_event_time_ms, batch_meta.min_event_time_ms);
        assert_eq!(meta.max_event_time_ms, batch_meta.max_event_time_ms);
        assert_eq!(meta.source_type_ids, batch_meta.source_type_ids);
        assert_eq!(meta.source_type_counts, batch_meta.source_type_counts);
        assert_eq!(meta.stripe_count, batch_meta.stripe_count);
        assert_eq!(meta.segment_file_bytes, bytes.len() as u64);
        assert_eq!(sidecar.observations.len(), batch_sidecar.observations.len());

        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap();
        reader.verify_checksum().unwrap();
        assert_eq!(reader.footer().source_type_ranges.len(), 3);
        let got = crate::storage::live_store::read_all_records_from_segment(&reader).unwrap();
        let want =
            crate::storage::live_store::read_all_records_from_segment(&batch_reader).unwrap();
        assert_eq!(got.len(), want.len());
        for (g, w) in got.iter().zip(want.iter()) {
            assert_eq!(g.id, w.id);
            assert_eq!(g.source_type_id, w.source_type_id);
            assert_eq!(g.event_time_ms, w.event_time_ms);
            assert_eq!(g.payload, w.payload, "payload parity for {:?}", g.id);
        }
        // `UUIDv8` point lookup (per-stripe `BinaryFuse16` on multi-stripe multi-source segments).
        for probe in [0usize, 4_095, 4_096, 12_345, 19_999] {
            let rec = &sorted[probe];
            assert!(reader.may_contain_id(&rec.id));
            let (stid, payload) = reader.fetch_raw_event_by_id(&rec.id).unwrap().unwrap();
            assert_eq!(stid, rec.source_type_id);
            assert_eq!(payload["message"], rec.payload["message"]);
        }
        let absent = mint_uuidv8(base - 1, 4001, 1, 999_999);
        assert!(reader.fetch_raw_event_by_id(&absent).unwrap().is_none());
    }

    #[test]
    fn rc12_streaming_segment_writer_rejects_out_of_order_and_cleans_up() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("bad.seg");
        {
            let mut w = StreamingSegmentWriter::create(
                &path,
                WriterConfig::default(),
                HashSet::new(),
                false,
            )
            .unwrap();
            w.push(rc12_stream_rec(1, 2, 1_781_500_000_000)).unwrap();
            assert!(w.push(rc12_stream_rec(2, 1, 1_781_500_000_000)).is_err());
            assert!(path.exists());
        }
        assert!(!path.exists(), "dropped unfinished writer must remove its partial file");
        let empty = StreamingSegmentWriter::create(
            &path,
            WriterConfig::default(),
            HashSet::new(),
            false,
        )
        .unwrap();
        assert!(matches!(empty.finish(), Err(StorageError::EmptySegment)));
        assert!(!path.exists());

        // Single-source multi-stripe: speculative per-stripe id filters are dropped at finish.
        let mut w = StreamingSegmentWriter::create(
            &path,
            WriterConfig {
                stripe_rows: 100,
                ..WriterConfig::default()
            },
            HashSet::new(),
            false,
        )
        .unwrap();
        for i in 0..350u64 {
            w.push(rc12_stream_rec(i, 1, 1_781_500_000_000 + i as i64)).unwrap();
        }
        w.finish().unwrap();
        let reader = SegmentReader::open_local(&path).unwrap();
        assert_eq!(reader.stripe_count(), 4);
        assert!((0..reader.stripe_count() as usize).all(|i| !reader.has_stripe_id_filter(i)));
        assert!(reader.has_id_filter());
        // Raw `id_filter_bytes` must be freed immediately after parsing into `FuseFilter`.
        assert!(reader.footer().id_filter_bytes.is_empty());
        assert!(reader.footer().stripes.iter().all(|s| s.id_filter_bytes.is_empty()));
    }

    #[test]
    fn rc12_streaming_output_footer_advertises_only_its_own_unmapped_paths() {
        let mk = |i: u64, stid: u16| {
            let mut r = rc12_stream_rec(i, stid, 1_781_500_000_000 + i as i64);
            r.payload["unmapped"] = if stid == 1 {
                json!({"alpha_src1": i})
            } else {
                json!({"beta_src2": i})
            };
            r
        };
        let mixed: Vec<OcsfRecord> = (0..400u64).map(|i| mk(i, (i % 2) as u16 + 1)).collect();
        let (bytes, _) = SegmentWriter::write_to_vec(mixed, WriterConfig::default()).unwrap();
        let mixed_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap();
        let union = union_shredded_unmapped_paths([mixed_reader.shredded_unmapped_paths()]);
        assert!(union.iter().any(|p| p.contains("alpha_src1")));
        assert!(union.iter().any(|p| p.contains("beta_src2")));

        // A split output holding ONLY source 1 rows (the k-way merge hands every output the
        // run-wide union) must not advertise source 2's vendor field names.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("src1_only.seg");
        let mut w =
            StreamingSegmentWriter::create(&path, WriterConfig::default(), union, false).unwrap();
        let mut src1: Vec<OcsfRecord> = (0..200u64).map(|i| mk(i * 2, 1)).collect();
        src1.sort_by(segment_record_order);
        for r in src1 {
            w.push(r).unwrap();
        }
        w.finish().unwrap();
        let reader = SegmentReader::open_local(&path).unwrap();
        let advertised = reader.shredded_unmapped_paths();
        assert!(advertised.iter().any(|p| p.contains("alpha_src1")), "{advertised:?}");
        assert!(
            !advertised.iter().any(|p| p.contains("beta_src2")),
            "source-2 path leaked into a source-1 footer: {advertised:?}"
        );
    }

    #[test]
    fn cf4_decode_u32_offsets_rejects_nonzero_first_overflow_and_over_limit() {
        // Valid monotonic offsets starting at 0 round-trip cleanly.
        let (comp, uncomp) = compress_u32_offsets(&[0, 2, 5, 5, 9], 1).unwrap();
        let raw_valid = zstd::bulk::decompress(&comp, uncomp as usize).unwrap();
        assert_eq!(decode_u32_offsets(&raw_valid).unwrap(), vec![0, 2, 5, 5, 9]);

        // Helper to pack raw `(count: u32, varint deltas...)` directly for `decode_u32_offsets`.
        let pack_raw = |deltas: &[u32]| -> Vec<u8> {
            let mut raw = Vec::with_capacity(4 + deltas.len() * 5);
            raw.extend_from_slice(&(deltas.len() as u32).to_le_bytes());
            for &d in deltas {
                write_varint_u32(d, &mut raw);
            }
            raw
        };

        // Case 1: first offset != 0 must fail closed.
        let nonzero_first = pack_raw(&[7, 1, 2]);
        assert!(
            matches!(
                decode_u32_offsets(&nonzero_first),
                Err(StorageError::Corrupt { .. })
            ),
            "non-zero initial offset must be rejected"
        );

        // Case 2: delta overflow (`u32::MAX` + `1`) must fail closed instead of wrapping.
        let overflow = pack_raw(&[0, u32::MAX, 1]);
        assert!(
            matches!(
                decode_u32_offsets(&overflow),
                Err(StorageError::Corrupt { .. })
            ),
            "offset u32 overflow must be rejected"
        );

        // Case 3: cumulative offset exceeding MAX_COLUMN_DECODE_ROWS must fail closed.
        let over_limit = pack_raw(&[0, (MAX_COLUMN_DECODE_ROWS as u32) + 1]);
        assert!(
            matches!(
                decode_u32_offsets(&over_limit),
                Err(StorageError::Corrupt { .. })
            ),
            "cumulative offset exceeding MAX_COLUMN_DECODE_ROWS must be rejected"
        );
    }

    #[test]
    fn rc17_zone_map_i64_order_preserving_and_small_int_mask_edges() {
        // Order-preserving biased i64 encoding across full i64 domain.
        let ordered = [i64::MIN, -100_000, -1, 0, 1, 63, 64, 100_000, i64::MAX];
        for w in ordered.windows(2) {
            assert!(
                encode_i64_ordered(w[0]) < encode_i64_ordered(w[1]),
                "encode_i64_ordered must preserve strict order: {} vs {}",
                w[0],
                w[1]
            );
        }
        for &v in &ordered {
            assert_eq!(decode_i64_ordered(encode_i64_ordered(v)), v);
        }

        // Int64 with values {1, 5} and 1 null -> small_int_mask = (1<<1)|(1<<5), null_count = Some(1).
        let mut pres = PresenceBitmap::new_all_false(3);
        pres.set(0, true);
        pres.set(2, true);
        let col = ColumnData {
            presence: pres,
            values: ColumnValues::Int64(vec![1, 999, 5]), // row 1 absent -> must be ignored!
            json_types: None,
        };
        let zm = compute_column_zone_map(&col, false);
        assert_eq!(zm.min_u64, Some(encode_i64_ordered(1)));
        assert_eq!(zm.max_u64, Some(encode_i64_ordered(5)));
        assert_eq!(zm.small_int_mask, Some((1u64 << 1) | (1u64 << 5)));
        assert_eq!(zm.null_count, Some(1));

        // Int64 containing negative or >= 64 -> small_int_mask MUST be None, min/max still populated.
        let neg_col = ColumnData {
            presence: PresenceBitmap::new_all_true(2),
            values: ColumnValues::Int64(vec![-5, 2]),
            json_types: None,
        };
        let neg_zm = compute_column_zone_map(&neg_col, false);
        assert_eq!(neg_zm.min_u64, Some(encode_i64_ordered(-5)));
        assert_eq!(neg_zm.max_u64, Some(encode_i64_ordered(2)));
        assert_eq!(neg_zm.small_int_mask, None);
        assert_eq!(neg_zm.null_count, Some(0));

        let high_col = ColumnData {
            presence: PresenceBitmap::new_all_true(2),
            values: ColumnValues::UInt64(vec![1, 64]),
            json_types: None,
        };
        let high_zm = compute_column_zone_map(&high_col, false);
        assert_eq!(high_zm.min_u64, Some(1));
        assert_eq!(high_zm.max_u64, Some(64));
        assert_eq!(high_zm.small_int_mask, None);

        // All-null column -> all None.
        let null_col = ColumnData {
            presence: PresenceBitmap::new_all_false(4),
            values: ColumnValues::Int64(vec![1, 2, 3, 4]),
            json_types: None,
        };
        let null_zm = compute_column_zone_map(&null_col, false);
        assert_eq!(null_zm.min_u64, None);
        assert_eq!(null_zm.max_u64, None);
        assert_eq!(null_zm.small_int_mask, None);

        // Polymorphic column -> all None (never misinterpret mixed-type chunks).
        let poly_col = ColumnData {
            presence: PresenceBitmap::new_all_true(2),
            values: ColumnValues::Int64(vec![1, 2]),
            json_types: Some(vec![2, 1]),
        };
        let poly_zm = compute_column_zone_map(&poly_col, false);
        assert_eq!(poly_zm.min_u64, None);
        assert_eq!(poly_zm.small_int_mask, None);
    }

    #[test]
    fn rc17_t2_2_fsst_byte_view_and_selected_rows_parity_and_corrupt_guards() {
        let mut presence = PresenceBitmap::new_all_false(128);
        let mut vals = Vec::with_capacity(128);
        for i in 0..128usize {
            if i % 7 == 0 {
                vals.push(String::new());
            } else {
                presence.set(i, true);
                vals.push(format!(
                    "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Invoke-WebRequest https://corp-{i}.internal/api/v{}/check?id=café_{i}\"",
                    i % 5
                ));
            }
        }
        let encoded = encode_fsst_strings(&presence, &vals);

        // 1. `decode_fsst_byte_view` matches `decode_fsst_strings` 1:1 with 2 contiguous buffers.
        let (bv_pres, bv) = decode_fsst_byte_view(&encoded, &[]).unwrap();
        let col = decode_fsst_strings(&encoded, &[]).unwrap();
        assert_eq!(bv_pres, presence);
        assert_eq!(bv.len(), 128);
        assert!(!bv.is_empty());
        assert_eq!(bv.offsets.len(), 129);
        assert!(bv.estimated_heap_bytes() >= bv.offsets.len() * 4 + bv.data.len());
        assert_eq!(bv.get(999), "");
        assert_eq!(bv.get_opt(999), None);
        for (i, expected) in vals.iter().enumerate() {
            assert_eq!(bv.get(i), expected.as_str());
            assert_eq!(bv.get_opt(i), Some(expected.as_str()));
            assert_eq!(col.as_str(i).unwrap_or(""), expected.as_str());
        }
        let iter_collected: Vec<&str> = bv.iter().collect();
        let expected_refs: Vec<&str> = vals.iter().map(String::as_str).collect();
        assert_eq!(iter_collected, expected_refs);

        // 2. `decode_fsst_selected_rows` matches full decode on requested rows & leaves others empty.
        let selected = [0u32, 1, 7, 15, 63, 127];
        let sel_col = decode_fsst_selected_rows(&encoded, &[], &selected).unwrap();
        assert_eq!(sel_col.len(), 128);
        for &r in &selected {
            let idx = r as usize;
            assert_eq!(sel_col.presence.get(idx), presence.get(idx));
            assert_eq!(sel_col.as_str(idx).unwrap_or(""), vals[idx].as_str());
        }
        assert!(!sel_col.presence.get(2));
        assert_eq!(sel_col.as_str(2).unwrap_or(""), "");

        // 3. CF4 corrupt-input rejection on BOTH `decode_fsst_byte_view` and `decode_fsst_selected_rows`:
        // 3a. Invalid symbol length 0.
        let mut bad_sym_len = Vec::new();
        write_presence(&PresenceBitmap::new_all_true(1), &mut bad_sym_len);
        bad_sym_len.push(1); // 1 symbol
        bad_sym_len.push(0); // invalid len 0
        bad_sym_len.extend_from_slice(&[0u8; 8]);
        bad_sym_len.push(1);
        bad_sym_len.push(0);
        assert!(matches!(
            decode_fsst_byte_view(&bad_sym_len, &[]),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            decode_fsst_selected_rows(&bad_sym_len, &[], &[0]),
            Err(StorageError::Corrupt { .. })
        ));

        // 3b. Out-of-range FSST code (>= n_syms).
        let mut bad_code = Vec::new();
        write_presence(&PresenceBitmap::new_all_true(1), &mut bad_code);
        bad_code.push(1); // 1 symbol (code 0 only)
        bad_code.push(1); // len 1
        bad_code.extend_from_slice(&[b'a', 0, 0, 0, 0, 0, 0, 0]);
        bad_code.push(1); // row 0 code len = 1
        bad_code.push(42); // code 42 out of range!
        assert!(matches!(
            decode_fsst_byte_view(&bad_code, &[]),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            decode_fsst_selected_rows(&bad_code, &[], &[0]),
            Err(StorageError::Corrupt { .. })
        ));

        // 3c. Trailing escape byte 0xFF.
        let mut bad_esc = Vec::new();
        write_presence(&PresenceBitmap::new_all_true(1), &mut bad_esc);
        bad_esc.push(0); // 0 symbols
        bad_esc.push(1); // row 0 code len = 1
        bad_esc.push(255); // truncated escape
        assert!(matches!(
            decode_fsst_byte_view(&bad_esc, &[]),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            decode_fsst_selected_rows(&bad_esc, &[], &[0]),
            Err(StorageError::Corrupt { .. })
        ));

        // 3d. Invalid UTF-8 bytes split across two rows (must NOT pass even if concatenation were valid).
        let mut bad_utf8 = Vec::new();
        write_presence(&PresenceBitmap::new_all_true(2), &mut bad_utf8);
        bad_utf8.push(0); // 0 symbols (all escaped raw bytes)
        bad_utf8.push(2); // row 0 len = 2 (0xFF, 0xC3)
        bad_utf8.push(2); // row 1 len = 2 (0xFF, 0xA9)
        bad_utf8.extend_from_slice(&[255, 0xC3, 255, 0xA9]);
        assert!(matches!(
            decode_fsst_byte_view(&bad_utf8, &[]),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            decode_fsst_selected_rows(&bad_utf8, &[], &[0]),
            Err(StorageError::Corrupt { .. })
        ));
    }

    #[test]
    fn t3_1_writer_config_default_v3_and_v2_override_and_streaming_parity() {
        // 1. Default `WriterConfig::default()` MUST emit format_version == 3 (`SEG3` binary footer,
        //    `SEG3_MIN_READER_REVISION = 1`), while `NANO_SEG_FORMAT_VERSION=2` overrides back to v2!
        assert_eq!(parse_segment_format_version_env(None), 3);
        assert_eq!(parse_segment_format_version_env(Some("")), 3);
        assert_eq!(parse_segment_format_version_env(Some("2")), 2);
        assert_eq!(parse_segment_format_version_env(Some("v2")), 2);
        assert_eq!(parse_segment_format_version_env(Some("V2")), 2);
        assert_eq!(parse_segment_format_version_env(Some("  2  ")), 2);
        assert_eq!(parse_segment_format_version_env(Some("3")), 3);
        assert_eq!(parse_segment_format_version_env(Some("v3")), 3);
        assert_eq!(parse_segment_format_version_env(Some("V3")), 3);
        assert_eq!(parse_segment_format_version_env(Some("  3  ")), 3);
        assert_eq!(parse_segment_format_version_env(Some("99")), 3);
        assert_eq!(parse_segment_format_version_env(Some("bogus")), 3);

        let default_cfg = WriterConfig::default();
        assert_eq!(
            default_cfg.format_version,
            SEGMENT_FORMAT_VERSION_V3,
            "default WriterConfig must emit v3 (SEG3 binary footer)"
        );
        let v2_cfg = WriterConfig::default().with_format_version(SEGMENT_FORMAT_VERSION);
        assert_eq!(v2_cfg.format_version, 2);

        // Build multi-stripe, multi-source test records.
        let base = 1_785_000_000_000i64;
        let mut records: Vec<OcsfRecord> = (0..1_200u64)
            .map(|i| rc12_stream_rec(i, (i % 2) as u16 + 1, base + (i as i64) * 50))
            .collect();

        // 2. Default writer emits v3 (`SEG3` binary footer); explicit `with_format_version(2)` emits v2!
        let (default_bytes, default_meta) =
            SegmentWriter::write_to_vec(records.clone(), WriterConfig::default()).unwrap();
        assert_eq!(u32::from_le_bytes(default_bytes[8..12].try_into().unwrap()), 3);
        let default_tr = &default_bytes[default_bytes.len() - SEGMENT_TRAILER_LEN..];
        let default_footer_off = u64::from_le_bytes(default_tr[0..8].try_into().unwrap()) as usize;
        assert_eq!(
            &default_bytes[default_footer_off..default_footer_off + 4],
            &crate::storage::seg_v3::SEG3_FOOTER_MAGIC
        );
        let default_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(default_bytes))).unwrap();
        default_reader.verify_checksum().unwrap();
        assert_eq!(default_reader.footer().format_version, 3);
        assert_eq!(default_reader.footer().min_reader_revision, 1);
        assert_eq!(default_meta.row_count, 1_200);

        let (v2_bytes, v2_meta) = SegmentWriter::write_to_vec(
            records.clone(),
            WriterConfig::default().with_format_version(SEGMENT_FORMAT_VERSION),
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(v2_bytes[8..12].try_into().unwrap()), 2);
        let v2_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v2_bytes))).unwrap();
        v2_reader.verify_checksum().unwrap();
        assert_eq!(v2_reader.footer().format_version, 2);
        assert_eq!(v2_meta.row_count, 1_200);

        // 3. Invalid format versions fail cleanly with UnsupportedVersion.
        for bad_ver in [0u32, 1, 4, 99] {
            let err = SegmentWriter::write_to_vec(
                records.clone(),
                WriterConfig::default().with_format_version(bad_ver),
            )
            .unwrap_err();
            assert!(
                matches!(err, StorageError::UnsupportedVersion(v) if v == bad_ver),
                "expected UnsupportedVersion({bad_ver}), got {err:?}"
            );
        }

        // 4. `with_format_version(3)` writes `.seg` v3 across vec, file, sidecar, AND streaming writers!
        let cfg_v3 = WriterConfig {
            segment_id: "seg-t31-v3-optin".into(),
            stripe_rows: 512,
            ..WriterConfig::default()
        }
        .with_format_version(3);
        let (v3_bytes, v3_meta, v3_sidecar) =
            SegmentWriter::write_to_vec_with_prevalence_sidecar(records.clone(), cfg_v3.clone())
                .unwrap();
        assert_eq!(u32::from_le_bytes(v3_bytes[8..12].try_into().unwrap()), 3);
        assert_eq!(v3_meta.row_count, 1_200);
        assert_eq!(v3_meta.segment_file_bytes, v3_bytes.len() as u64);
        assert_eq!(
            v3_meta.section_bytes.values().sum::<u64>(),
            v3_meta.segment_file_bytes
        );
        // Verify footer bytes at `footer_offset` start with `SEG3` magic!
        let tr = &v3_bytes[v3_bytes.len() - SEGMENT_TRAILER_LEN..];
        let v3_footer_off = u64::from_le_bytes(tr[0..8].try_into().unwrap()) as usize;
        assert_eq!(
            &v3_bytes[v3_footer_off..v3_footer_off + 4],
            &crate::storage::seg_v3::SEG3_FOOTER_MAGIC
        );

        let v3_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v3_bytes.clone()))).unwrap();
        v3_reader.verify_checksum().unwrap();
        assert_eq!(v3_reader.footer().format_version, 3);
        assert_eq!(v3_reader.trigram_index_version(), 2);

        // `write_to_file_with_prevalence_and_sha256` with v3 matches `write_to_vec` byte-for-byte!
        let tmp = tempfile::tempdir().unwrap();
        let file_path = tmp.path().join("batch_v3.seg");
        let mut cfg_file = cfg_v3.clone();
        cfg_file.logical_path = Some(file_path.to_string_lossy().to_string());
        let (vec_with_path, _, _) =
            SegmentWriter::write_to_vec_with_prevalence_sidecar(records.clone(), cfg_file.clone())
                .unwrap();
        let (file_meta, file_sidecar, file_sha) =
            SegmentWriter::write_to_file_with_prevalence_and_sha256(&file_path, records.clone(), cfg_file)
                .unwrap();
        let disk_bytes = std::fs::read(&file_path).unwrap();
        assert_eq!(disk_bytes, vec_with_path);
        assert_eq!(file_sha, crate::storage::sha256(&disk_bytes));
        assert_eq!(file_meta.row_count, v3_meta.row_count);
        assert_eq!(file_sidecar.observations.len(), v3_sidecar.observations.len());

        // `StreamingSegmentWriter` with `with_format_version(3)` matches batch v3 1:1!
        records.sort_by(segment_record_order);
        let stream_path = tmp.path().join("stream_v3.seg");
        let shredded: HashSet<String> =
            union_shredded_unmapped_paths([v3_reader.shredded_unmapped_paths()]);
        let mut sw =
            StreamingSegmentWriter::create(&stream_path, cfg_v3, shredded, true).unwrap();
        for rec in &records {
            sw.push(rec.clone()).unwrap();
        }
        let (s_meta, s_sidecar, s_sha) = sw.finish().unwrap();
        let s_bytes = std::fs::read(&stream_path).unwrap();
        assert_eq!(u32::from_le_bytes(s_bytes[8..12].try_into().unwrap()), 3);
        assert_eq!(crate::storage::sha256(&s_bytes), s_sha);
        assert_eq!(s_meta.row_count, v3_meta.row_count);
        assert_eq!(s_sidecar.observations.len(), v3_sidecar.observations.len());

        let s_reader = SegmentReader::open_local(&stream_path).unwrap();
        s_reader.verify_checksum().unwrap();
        assert_eq!(s_reader.footer().format_version, 3);
        let got = crate::storage::live_store::read_all_records_from_segment(&s_reader).unwrap();
        let want = crate::storage::live_store::read_all_records_from_segment(&v3_reader).unwrap();
        assert_eq!(got.len(), want.len());
        for (g, w) in got.iter().zip(want.iter()) {
            assert_eq!(g.id, w.id);
            assert_eq!(g.payload, w.payload);
        }
    }

    #[test]
    fn test_fast_l1_mode_roundtrip_and_skips_heavy_codecs() {
        let base_ts = 1_760_000_000_000i64;
        let mut records = Vec::with_capacity(600);
        for i in 0..600u64 {
            let payload = serde_json::json!({
                "class_uid": 1007,
                "activity_id": 1,
                "time": base_ts + (i as i64) * 100,
                "src_endpoint": { "ip": format!("10.20.{}.{}", (i / 250) % 250, i % 250) },
                "device": { "hostname": format!("host-{:02}", i % 8) },
                "process": {
                    "name": "powershell.exe",
                    "cmd_line": format!("C:\\Windows\\System32\\powershell.exe -NoP -Enc item-{i:05}-payload-segment")
                },
                "message": format!("User admin launched process item-{i:05} from 10.20.0.1 with status OK"),
                "raw_data": format!("2026-12-10T10:00:00Z host=host-{:02} proc=powershell.exe seq={i} detail=alpha-beta-gamma", i % 8),
                "unmapped": { "vendor_code": format!("VC-{:03}", i % 16), "trace": format!("tr-{i:08x}") }
            });
            let ts = base_ts + (i as i64) * 100;
            let rec = OcsfRecord {
                id: mint_uuidv8(ts, 1007, 1, i),
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 1007,
                source_type_id: 1,
                source_type: "win_sysmon".to_string(),
                ocsf_version: OcsfVersion::V1_10,
                payload,
                wire_bytes: 512,
                matched_rule_ids: Vec::new(),
            };
            records.push(rec);
        }

        let cfg_fast = WriterConfig {
            segment_id: "fast-l1-test".into(),
            tenant_id: "default".into(),
            zstd_level: 1,
            ..Default::default()
        }
        .with_fast_l1(true);
        assert!(cfg_fast.fast_l1);
        assert!(!cfg_fast.train_raw_ocsf_dict);

        let (fast_bytes, fast_meta) =
            SegmentWriter::write_to_vec(records.clone(), cfg_fast).unwrap();
        let fast_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(fast_bytes))).unwrap();
        fast_reader.verify_checksum().unwrap();
        assert_eq!(fast_meta.row_count, 600);

        // Verify `fast_l1` skipped FSST and CLP while preserving IPv4Zstd / DictZstdStrings!
        let mut saw_ipv4 = false;
        let mut saw_dict = false;
        for stripe in &fast_reader.footer().stripes {
            for (path, col) in &stripe.columns {
                assert_ne!(
                    col.codec,
                    ColumnCodec::FsstZstd,
                    "fast_l1 must skip FSST training on {path}"
                );
                assert_ne!(
                    col.codec,
                    ColumnCodec::ClpZstd,
                    "fast_l1 must skip 2-pass CLP on {path}"
                );
                assert!(
                    col.fsst_sym_table.is_empty(),
                    "fast_l1 must not serialize FSST symbol tables on {path}"
                );
                if path == "src_endpoint.ip" && col.codec == ColumnCodec::Ipv4Zstd {
                    saw_ipv4 = true;
                }
                if path == "device.hostname" && col.codec == ColumnCodec::DictZstdStrings {
                    saw_dict = true;
                }
            }
        }
        assert!(saw_ipv4, "fast_l1 must preserve fast Ipv4Zstd encoding + zone maps");
        assert!(
            saw_dict,
            "fast_l1 must preserve fast DictZstdStrings encoding on low-cardinality fields"
        );

        // Verify lossless JSON round-trip matches full default L2 encoding 1:1!
        let cfg_full = WriterConfig {
            segment_id: "full-l2-test".into(),
            tenant_id: "default".into(),
            ..Default::default()
        };
        let (full_bytes, _) = SegmentWriter::write_to_vec(records, cfg_full).unwrap();
        let full_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(full_bytes))).unwrap();
        let got_fast = crate::storage::live_store::read_all_records_from_segment(&fast_reader).unwrap();
        let got_full = crate::storage::live_store::read_all_records_from_segment(&full_reader).unwrap();
        assert_eq!(got_fast.len(), got_full.len());
        for (a, b) in got_fast.iter().zip(got_full.iter()) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.payload, b.payload);
        }
    }

    #[test]
    fn v261_collect_prevalence_extracts_all_8_kinds_and_excludes_high_cardinality_fields() {
        let base_ts = 1_786_000_000_000i64;
        let mk_rec = |seq: u64, class_uid: u32, payload: Value| OcsfRecord {
            id: mint_uuidv8(base_ts + seq as i64, class_uid, 1, seq),
            event_time_ms: base_ts + seq as i64,
            ingest_time_ms: base_ts + seq as i64,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "telemetry".into(),
            payload,
            wire_bytes: 256,
            matched_rule_ids: Vec::new(),
        };

        let sha256_upper = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        let sha256_lower = sha256_upper.to_ascii_lowercase();
        let ws01_hash = xxh3_64(b"ws-01");
        let ws02_hash = xxh3_64(b"ws-02");
        let web01_hash = xxh3_64(b"web-01");
        let web02_hash = xxh3_64(b"web-02");
        let api01_hash = xxh3_64(b"api-01");
        let bastion_hash = xxh3_64(b"bastion-01");

        let mut obs: HashMap<(PrevalenceEntityKind, String, u64), (i64, u32)> = HashMap::new();

        // 1. Process creation (1007): Windows path + parent + SHA-256; cmd_line MUST NOT emit.
        collect_record_prevalence_observations(
            &mk_rec(
                1,
                1007,
                json!({
                    "class_uid": 1007,
                    "device": {"hostname": "WS-01"},
                    "process": {
                        "name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "cmd_line": "powershell.exe -NoP -Enc SQBFAFgA-unique-cmdline",
                        "file": {
                            "hashes": [{"algorithm": "SHA-256", "value": sha256_upper}]
                        },
                        "parent_process": {"name": "WINWORD.EXE"}
                    }
                }),
            ),
            &mut obs,
        );

        // 2. Process fallback paths: `process.file.path` + `actor.process.file.path`.
        collect_record_prevalence_observations(
            &mk_rec(
                2,
                1007,
                json!({
                    "class_uid": 1007,
                    "device": {"hostname": "ws-02"},
                    "process": {
                        "name": "4321",
                        "file": {"path": "/usr/bin/curl"}
                    },
                    "actor": {
                        "process": {"file": {"path": "/bin/bash"}}
                    }
                }),
            ),
            &mut obs,
        );

        // 3. DNS (4003): `sub.c2.example.co.uk` -> Domain + PSL RegisteredDomain `example.co.uk`,
        //    per-event dedup across repeated domains & subdomains, private IPs rejected.
        collect_record_prevalence_observations(
            &mk_rec(
                3,
                4003,
                json!({
                    "class_uid": 4003,
                    "device": {"hostname": "ws-01"},
                    "query": {"hostname": "Sub.C2.Example.Co.Uk."},
                    "dst_endpoint": {
                        "domain": "sub.c2.example.co.uk",
                        "hostname": "api.c2.example.co.uk",
                        "ip": "192.168.1.53"
                    },
                    "src_endpoint": {"ip": "10.0.0.15"}
                }),
            ),
            &mut obs,
        );

        // 4. HTTP (4002): direct public `src_endpoint.ip` wins over spoofable `x_forwarded_for`
        //    into `WebSrcIp` (NOT `SrcIp`); `http_request.url.path` MUST NOT emit.
        collect_record_prevalence_observations(
            &mk_rec(
                4,
                4002,
                json!({
                    "class_uid": 4002,
                    "device": {"hostname": "web-01"},
                    "src_endpoint": {"ip": "198.51.100.20"},
                    "dst_endpoint": {"ip": "172.16.4.10"},
                    "http_request": {
                        "x_forwarded_for": "203.0.113.9, 10.0.0.1",
                        "url": {
                            "hostname": "portal.corp.example.com",
                            "path": "/api/v1/secret/token-99999"
                        }
                    }
                }),
            ),
            &mut obs,
        );

        // 5. HTTP (4002) with private-only XFF falls back to `src_endpoint.ip` (IPv4-mapped IPv6
        //    unwrapped) and still emits `WebSrcIp`, NOT `SrcIp`.
        collect_record_prevalence_observations(
            &mk_rec(
                5,
                4002,
                json!({
                    "class_uid": 4002,
                    "device": {"hostname": "web-02"},
                    "src_endpoint": {"ip": "::ffff:198.51.100.55"},
                    "http_request": {
                        "x_forwarded_for": "10.0.0.2, 172.16.0.5"
                    }
                }),
            ),
            &mut obs,
        );

        // 6. Non-4002 event with `http_request` object is classified as web (`WebSrcIp`, NOT `SrcIp`).
        collect_record_prevalence_observations(
            &mk_rec(
                6,
                6003,
                json!({
                    "class_uid": 6003,
                    "device": {"hostname": "api-01"},
                    "src_endpoint": {"ip": "10.1.2.3"},
                    "http_request": {
                        "x_forwarded_for": ["10.0.0.1", "198.51.100.77"]
                    }
                }),
            ),
            &mut obs,
        );

        // 7. Network / SSH (4001): public `src_endpoint.ip` + public `dst_endpoint.ip` -> `SrcIp` + `DestIp`.
        collect_record_prevalence_observations(
            &mk_rec(
                7,
                4001,
                json!({
                    "class_uid": 4001,
                    "device": {"hostname": "bastion-01"},
                    "src_endpoint": {"ip": "198.51.100.14"},
                    "dst_endpoint": {"ip": "203.0.113.88"}
                }),
            ),
            &mut obs,
        );

        // 8. Hostless event MUST be skipped completely.
        collect_record_prevalence_observations(
            &mk_rec(
                8,
                1007,
                json!({
                    "class_uid": 1007,
                    "process": {"name": "orphan.exe", "parent_process": {"name": "init.exe"}},
                    "dst_endpoint": {"ip": "203.0.113.250"}
                }),
            ),
            &mut obs,
        );

        // Verify ProcessName, ParentChildProcess, and FileHash from event 1 & 2.
        assert_eq!(
            obs.get(&(PrevalenceEntityKind::FileHash, sha256_lower, ws01_hash)),
            Some(&(base_ts + 1, 1))
        );
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::ProcessName,
                "powershell.exe".into(),
                ws01_hash,
            )),
            Some(&(base_ts + 1, 1))
        );
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::ParentChildProcess,
                "winword.exe->powershell.exe".into(),
                ws01_hash,
            )),
            Some(&(base_ts + 1, 1))
        );
        assert_eq!(
            obs.get(&(PrevalenceEntityKind::ProcessName, "curl".into(), ws02_hash)),
            Some(&(base_ts + 2, 1))
        );
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::ParentChildProcess,
                "bash->curl".into(),
                ws02_hash,
            )),
            Some(&(base_ts + 2, 1))
        );

        // Verify Domain + RegisteredDomain (including per-event dedup on `example.co.uk`).
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::Domain,
                "sub.c2.example.co.uk".into(),
                ws01_hash,
            )),
            Some(&(base_ts + 3, 1))
        );
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::Domain,
                "api.c2.example.co.uk".into(),
                ws01_hash,
            )),
            Some(&(base_ts + 3, 1))
        );
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::RegisteredDomain,
                "example.co.uk".into(),
                ws01_hash,
            )),
            Some(&(base_ts + 3, 1))
        );

        // Verify WebSrcIp vs SrcIp routing, anti-spoofing peer preference, & private IP rejection.
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::WebSrcIp,
                "198.51.100.20".into(),
                web01_hash,
            )),
            Some(&(base_ts + 4, 1)),
            "direct public src_endpoint.ip must beat spoofable X-Forwarded-For"
        );
        assert!(!obs.contains_key(&(
            PrevalenceEntityKind::WebSrcIp,
            "203.0.113.9".into(),
            web01_hash,
        )));
        assert!(!obs.contains_key(&(
            PrevalenceEntityKind::SrcIp,
            "203.0.113.9".into(),
            web01_hash,
        )));
        assert!(!obs.contains_key(&(
            PrevalenceEntityKind::SrcIp,
            "198.51.100.20".into(),
            web01_hash,
        )));
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::Domain,
                "portal.corp.example.com".into(),
                web01_hash,
            )),
            Some(&(base_ts + 4, 1))
        );
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::RegisteredDomain,
                "example.com".into(),
                web01_hash,
            )),
            Some(&(base_ts + 4, 1))
        );
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::WebSrcIp,
                "198.51.100.55".into(),
                web02_hash,
            )),
            Some(&(base_ts + 5, 1))
        );
        assert!(!obs.contains_key(&(
            PrevalenceEntityKind::SrcIp,
            "198.51.100.55".into(),
            web02_hash,
        )));
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::WebSrcIp,
                "198.51.100.77".into(),
                api01_hash,
            )),
            Some(&(base_ts + 6, 1))
        );
        assert!(!obs.contains_key(&(
            PrevalenceEntityKind::SrcIp,
            "198.51.100.77".into(),
            api01_hash,
        )));

        // Verify Network 4001 -> SrcIp + DestIp (and NOT WebSrcIp).
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::SrcIp,
                "198.51.100.14".into(),
                bastion_hash,
            )),
            Some(&(base_ts + 7, 1))
        );
        assert_eq!(
            obs.get(&(
                PrevalenceEntityKind::DestIp,
                "203.0.113.88".into(),
                bastion_hash,
            )),
            Some(&(base_ts + 7, 1))
        );
        assert!(!obs.contains_key(&(
            PrevalenceEntityKind::WebSrcIp,
            "198.51.100.14".into(),
            bastion_hash,
        )));

        // Verify private IPs, hostless records, cmd_line, and URL paths were NEVER emitted.
        for ((kind, val, _), _) in &obs {
            assert!(
                !val.contains("10.0.0.")
                    && !val.contains("10.1.2.")
                    && !val.contains("172.16.")
                    && !val.contains("192.168."),
                "private IP leaked into {kind:?}: {val}"
            );
            assert!(
                !val.contains("-nop")
                    && !val.contains("sqbfafga")
                    && !val.contains("unique-cmdline"),
                "process.cmd_line leaked into {kind:?}: {val}"
            );
            assert!(
                !val.contains("/api/v1/secret") && !val.contains("token-99999"),
                "http_request.url.path leaked into {kind:?}: {val}"
            );
            assert!(
                val != "orphan.exe" && val != "203.0.113.250",
                "hostless record leaked into {kind:?}: {val}"
            );
        }

        // Confirm ALL 8 `PrevalenceEntityKind` variants were exercised!
        let seen_kinds: BTreeSet<PrevalenceEntityKind> = obs.keys().map(|(k, _, _)| *k).collect();
        for kind in PrevalenceEntityKind::ALL {
            assert!(
                seen_kinds.contains(&kind),
                "expected entity kind {kind:?} to be extracted"
            );
        }
    }

    #[test]
    fn phase0_src_ip_and_web_src_ip_use_independent_observers_and_never_self_observe() {
        let base_ts = 1_786_050_000_000i64;
        let mk_rec = |seq: u64, class_uid: u32, payload: Value| OcsfRecord {
            id: mint_uuidv8(base_ts + seq as i64, class_uid, 1, seq),
            event_time_ms: base_ts + seq as i64,
            ingest_time_ms: base_ts + seq as i64,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "telemetry".into(),
            payload,
            wire_bytes: 256,
            matched_rule_ids: Vec::new(),
        };

        let client_ip = "203.0.113.88";
        let self_hash = xxh3_64(client_ip.as_bytes());

        // 1. Hostless Cloudflare HTTP events from "203.0.113.88" hitting "shop.example.com" and
        //    "api.example.com" MUST produce 2 distinct observer hashes, NEVER xxh3_64("203.0.113.88").
        let mut cf_obs = HashMap::new();
        collect_record_prevalence_observations(
            &mk_rec(
                1,
                4002,
                json!({
                    "class_uid": 4002,
                    "src_endpoint": {"ip": client_ip},
                    "dst_endpoint": {"hostname": "SHOP.Example.Com", "ip": "192.0.2.55"},
                    "http_request": {"url": {"hostname": "shop.example.com"}}
                }),
            ),
            &mut cf_obs,
        );
        collect_record_prevalence_observations(
            &mk_rec(
                2,
                4002,
                json!({
                    "class_uid": 4002,
                    "src_endpoint": {"ip": client_ip},
                    "dst_endpoint": {"hostname": "api.example.com", "ip": "192.0.2.56"},
                    "http_request": {"url": {"hostname": "api.example.com"}}
                }),
            ),
            &mut cf_obs,
        );
        let shop_hash = xxh3_64(b"shop.example.com");
        let api_hash = xxh3_64(b"api.example.com");
        assert_eq!(
            cf_obs.get(&(PrevalenceEntityKind::WebSrcIp, client_ip.into(), shop_hash)),
            Some(&(base_ts + 1, 1)),
            "Cloudflare HTTP must observe WebSrcIp against dst_endpoint.hostname (shop.example.com)"
        );
        assert_eq!(
            cf_obs.get(&(PrevalenceEntityKind::WebSrcIp, client_ip.into(), api_hash)),
            Some(&(base_ts + 2, 1)),
            "Cloudflare HTTP must observe WebSrcIp against dst_endpoint.hostname (api.example.com)"
        );
        assert!(
            !cf_obs
                .keys()
                .any(|(_, _, h)| *h == self_hash),
            "WebSrcIp must NEVER self-observe against src_endpoint.ip hash, got {cf_obs:?}"
        );
        assert_eq!(
            cf_obs.len(),
            2,
            "hostless Cloudflare HTTP with public src_endpoint.ip must NOT emit endpoint-side kinds attributed to public client IP, got {cf_obs:?}"
        );

        // 2. Hostless CloudTrail API Activity (6003) from "203.0.113.88" in two cloud.account.uids
        //    MUST produce 2 distinct observer hashes, NEVER self-observed.
        let mut ct_obs = HashMap::new();
        collect_record_prevalence_observations(
            &mk_rec(
                3,
                6003,
                json!({
                    "class_uid": 6003,
                    "src_endpoint": {"ip": client_ip},
                    "cloud": {"account": {"uid": "111122223333", "name": "prod-us"}}
                }),
            ),
            &mut ct_obs,
        );
        collect_record_prevalence_observations(
            &mk_rec(
                4,
                6003,
                json!({
                    "class_uid": 6003,
                    "src_endpoint": {"ip": client_ip},
                    "cloud": {"account": {"uid": "444455556666", "name": "prod-eu"}}
                }),
            ),
            &mut ct_obs,
        );
        let acct1_hash = xxh3_64(b"111122223333");
        let acct2_hash = xxh3_64(b"444455556666");
        assert_eq!(
            ct_obs.get(&(PrevalenceEntityKind::SrcIp, client_ip.into(), acct1_hash)),
            Some(&(base_ts + 3, 1))
        );
        assert_eq!(
            ct_obs.get(&(PrevalenceEntityKind::SrcIp, client_ip.into(), acct2_hash)),
            Some(&(base_ts + 4, 1))
        );
        assert!(!ct_obs.keys().any(|(_, _, h)| *h == self_hash));

        // 3. Hostless event with ONLY src_endpoint.ip (or src_endpoint.hostname) and no independent
        //    observer MUST emit ZERO SrcIp / WebSrcIp observations.
        let mut bare_obs = HashMap::new();
        collect_record_prevalence_observations(
            &mk_rec(
                5,
                4001,
                json!({
                    "class_uid": 4001,
                    "src_endpoint": {"ip": client_ip}
                }),
            ),
            &mut bare_obs,
        );
        collect_record_prevalence_observations(
            &mk_rec(
                6,
                4002,
                json!({
                    "class_uid": 4002,
                    "src_endpoint": {"ip": client_ip, "hostname": "attacker.example.net"},
                    "http_request": {"http_method": "GET"}
                }),
            ),
            &mut bare_obs,
        );
        assert!(
            !bare_obs
                .keys()
                .any(|(k, _, _)| matches!(k, PrevalenceEntityKind::SrcIp | PrevalenceEntityKind::WebSrcIp)),
            "events without an independent observer must emit 0 SrcIp/WebSrcIp observations, got {bare_obs:?}"
        );

        // 4. Self-IP guard: dst_endpoint.ip == src_endpoint.ip (including IPv4-mapped IPv6 form)
        //    with no other observer MUST emit ZERO SrcIp / WebSrcIp observations.
        let mut self_ip_obs = HashMap::new();
        collect_record_prevalence_observations(
            &mk_rec(
                7,
                4001,
                json!({
                    "class_uid": 4001,
                    "src_endpoint": {"ip": client_ip},
                    "dst_endpoint": {"ip": client_ip}
                }),
            ),
            &mut self_ip_obs,
        );
        collect_record_prevalence_observations(
            &mk_rec(
                8,
                4002,
                json!({
                    "class_uid": 4002,
                    "src_endpoint": {"ip": client_ip},
                    "dst_endpoint": {"ip": format!("::ffff:{client_ip}")},
                    "http_request": {"http_method": "GET"}
                }),
            ),
            &mut self_ip_obs,
        );
        assert!(
            self_ip_obs.is_empty(),
            "self-IP observer (dst_endpoint.ip == src_endpoint.ip) must emit 0 observations, got {self_ip_obs:?}"
        );

        // 5. Internal/private src_endpoint.ip still works as endpoint-side observer for DestIp/Domain.
        let mut priv_obs = HashMap::new();
        collect_record_prevalence_observations(
            &mk_rec(
                9,
                4001,
                json!({
                    "class_uid": 4001,
                    "src_endpoint": {"ip": "10.0.4.22"},
                    "dst_endpoint": {"ip": "198.51.100.77"}
                }),
            ),
            &mut priv_obs,
        );
        assert_eq!(
            priv_obs.get(&(
                PrevalenceEntityKind::DestIp,
                "198.51.100.77".into(),
                xxh3_64(b"10.0.4.22")
            )),
            Some(&(base_ts + 9, 1)),
            "private/internal src_endpoint.ip must remain a valid endpoint-side observer"
        );

        // 6. Hostless SaaS/IdP auth events (Okta / Entra ID) lacking device.*, dst_endpoint.*,
        //    and cloud.account.* fall back for non-web SrcIp to actor.user.uid/name -> user.uid/name
        //    with a `"user:"` domain prefix (so corporate VPN IPs hitting N users get host_count = N
        //    and never collide with hostnames or self-observe!).
        let mut idp_obs = HashMap::new();
        collect_record_prevalence_observations(
            &mk_rec(
                10,
                3002,
                json!({
                    "class_uid": 3002,
                    "src_endpoint": {"ip": client_ip},
                    "actor": {"user": {"uid": "00uAlice", "name": "alice@example.com"}}
                }),
            ),
            &mut idp_obs,
        );
        collect_record_prevalence_observations(
            &mk_rec(
                11,
                3002,
                json!({
                    "class_uid": 3002,
                    "src_endpoint": {"ip": client_ip},
                    "user": {"uid": "entra-bob-uid", "name": "bob@example.com"}
                }),
            ),
            &mut idp_obs,
        );
        // Self-IP guard STILL rejects user fields equal to observed_ip!
        collect_record_prevalence_observations(
            &mk_rec(
                12,
                3002,
                json!({
                    "class_uid": 3002,
                    "src_endpoint": {"ip": client_ip},
                    "actor": {"user": {"name": client_ip}}
                }),
            ),
            &mut idp_obs,
        );
        // Placeholder user names ("unknown" from Entra fallback) MUST NOT fabricate phantom observers!
        collect_record_prevalence_observations(
            &mk_rec(
                14,
                3002,
                json!({
                    "class_uid": 3002,
                    "src_endpoint": {"ip": client_ip},
                    "user": {"name": "Unknown"}
                }),
            ),
            &mut idp_obs,
        );
        // WebSrcIp MUST NOT use the user fallback when device/dst/url/cloud are all absent.
        collect_record_prevalence_observations(
            &mk_rec(
                13,
                4002,
                json!({
                    "class_uid": 4002,
                    "src_endpoint": {"ip": client_ip},
                    "actor": {"user": {"uid": "00uWebOnly"}},
                    "http_request": {"http_method": "GET"}
                }),
            ),
            &mut idp_obs,
        );
        assert_eq!(
            idp_obs.get(&(
                PrevalenceEntityKind::SrcIp,
                client_ip.into(),
                xxh3_64(b"user:00ualice")
            )),
            Some(&(base_ts + 10, 1)),
            "Okta-style actor.user.uid must hash with user: prefix"
        );
        assert_eq!(
            idp_obs.get(&(
                PrevalenceEntityKind::SrcIp,
                client_ip.into(),
                xxh3_64(b"user:entra-bob-uid")
            )),
            Some(&(base_ts + 11, 1)),
            "Entra-style user.uid must hash with user: prefix"
        );
        assert_eq!(
            idp_obs.len(),
            2,
            "self-IP user name and web event without host/dst/cloud must emit 0 extra observations, got {idp_obs:?}"
        );
        assert_ne!(
            xxh3_64(b"user:ws-01"),
            xxh3_64(b"ws-01"),
            "user: prefix must domain-separate user observers from hostnames"
        );
    }

    #[test]
    fn v261_prevalence_sidecar_zstd_roundtrips_all_8_kinds_and_rejects_unknown_tag() {
        let min_ts = 1_786_100_000_000i64;
        let max_ts = min_ts + 60_000;
        let observations = vec![
            PrevalenceObservation {
                kind: PrevalenceEntityKind::FileHash,
                value: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
                host_hash: xxh3_64(b"host-a"),
                event_time_ms: min_ts + 100,
                count: 3,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::Domain,
                value: "sub.c2.example.co.uk".into(),
                host_hash: xxh3_64(b"host-a"),
                event_time_ms: min_ts + 200,
                count: 2,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::Domain,
                value: "sub.c2.example.co.uk".into(),
                host_hash: xxh3_64(b"host-b"),
                event_time_ms: min_ts + 250,
                count: 1,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::DestIp,
                value: "203.0.113.88".into(),
                host_hash: xxh3_64(b"host-a"),
                event_time_ms: min_ts + 300,
                count: 5,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::RegisteredDomain,
                value: "example.co.uk".into(),
                host_hash: xxh3_64(b"host-a"),
                event_time_ms: min_ts + 400,
                count: 2,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::SrcIp,
                value: "198.51.100.14".into(),
                host_hash: xxh3_64(b"bastion-01"),
                event_time_ms: min_ts + 500,
                count: 11,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::WebSrcIp,
                value: "203.0.113.9".into(),
                host_hash: xxh3_64(b"web-01"),
                event_time_ms: min_ts + 600,
                count: 42,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::ProcessName,
                value: "powershell.exe".into(),
                host_hash: xxh3_64(b"ws-01"),
                event_time_ms: min_ts + 700,
                count: 7,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::ParentChildProcess,
                value: "winword.exe->powershell.exe".into(),
                host_hash: xxh3_64(b"ws-01"),
                event_time_ms: max_ts,
                count: 1,
            },
        ];

        let sidecar = SegmentPrevalenceSidecar {
            segment_id: "seg-v261-8kinds".into(),
            tenant_id: "tenant-alpha".into(),
            min_event_time_ms: min_ts,
            max_event_time_ms: max_ts,
            observations: observations.clone(),
        };

        let encoded = encode_prevalence_sidecar_zstd(&sidecar).expect("encode 8-kind sidecar");
        let decoded = decode_prevalence_sidecar_zstd(&encoded).expect("decode 8-kind sidecar");

        assert_eq!(decoded.segment_id, sidecar.segment_id);
        assert_eq!(decoded.tenant_id, sidecar.tenant_id);
        assert_eq!(decoded.min_event_time_ms, sidecar.min_event_time_ms);
        assert_eq!(decoded.max_event_time_ms, sidecar.max_event_time_ms);
        assert_eq!(decoded.observations, observations);

        let decoded_kinds: BTreeSet<PrevalenceEntityKind> =
            decoded.observations.iter().map(|o| o.kind).collect();
        for kind in PrevalenceEntityKind::ALL {
            assert!(
                decoded_kinds.contains(&kind),
                "round-tripped sidecar missing kind {kind:?}"
            );
        }

        // Unknown wire tag `8` MUST fail closed with `StorageError::Corrupt`.
        let mut raw = Vec::new();
        raw.extend_from_slice(&PREVALENCE_SIDECAR_MAGIC);
        write_varint_u32(3, &mut raw);
        raw.extend_from_slice(b"seg");
        write_varint_u32(7, &mut raw);
        raw.extend_from_slice(b"default");
        raw.extend_from_slice(&min_ts.to_le_bytes());
        raw.extend_from_slice(&max_ts.to_le_bytes());
        write_varint_u32(1, &mut raw); // num_groups
        raw.push(8); // invalid tag (valid tags are 0..=7)
        write_varint_u32(3, &mut raw);
        raw.extend_from_slice(b"bad");
        write_varint_u32(1, &mut raw); // num_hosts
        raw.extend_from_slice(&42u64.to_le_bytes());
        write_varint_u64(zigzag_encode(0), &mut raw);
        write_varint_u32(1, &mut raw);
        let bad_blob = zstd::bulk::compress(&raw, DEFAULT_ZSTD_LEVEL).unwrap();
        let err = decode_prevalence_sidecar_zstd(&bad_blob).unwrap_err();
        assert!(
            matches!(
                err,
                StorageError::Corrupt {
                    kind: "PrevalenceSidecar",
                    ref detail
                } if detail.contains("unknown entity kind tag 8")
            ),
            "expected Corrupt for unknown wire tag 8, got {err:?}"
        );
    }

    #[test]
    fn v261_detection_finding_2004_emits_zero_observations_with_all_8_fields_populated() {
        let ts = 1_786_200_000_000i64;
        let mk_full_payload = |class_uid: u32, with_http: bool| {
            let mut obj = json!({
                "class_uid": class_uid,
                "device": {"hostname": "ws-finding-01"},
                "query": {"hostname": "c2.rare.example.co.uk"},
                "src_endpoint": {"ip": "198.51.100.14"},
                "dst_endpoint": {"ip": "203.0.113.88", "domain": "c2.rare.example.co.uk"},
                "process": {
                    "name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "cmd_line": "powershell.exe -NoP -W Hidden",
                    "file": {
                        "hashes": [{"value": "aa11bb22cc33dd44ee55ff6600112233aa11bb22cc33dd44ee55ff6600112233"}]
                    },
                    "parent_process": {"name": "WINWORD.EXE"}
                }
            });
            if with_http {
                obj["http_request"] = json!({
                    "x_forwarded_for": "203.0.113.9, 10.0.0.1",
                    "url": {
                        "hostname": "dropper.example.co.uk",
                        "path": "/payload/stage2.bin"
                    }
                });
            }
            obj
        };
        let mk_rec = |seq: u64, class_uid: u32, with_http: bool| OcsfRecord {
            id: mint_uuidv8(ts + seq as i64, class_uid, 7, seq),
            event_time_ms: ts + seq as i64,
            ingest_time_ms: ts + seq as i64,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 7,
            source_type: "detection".into(),
            payload: mk_full_payload(class_uid, with_http),
            wire_bytes: 512,
            matched_rule_ids: Vec::new(),
        };

        // Direct extraction on class_uid == 2004 (both web-shaped and non-web-shaped) emits 0 observations.
        let finding_web = mk_rec(1, 2004, true);
        let finding_net = mk_rec(2, 2004, false);
        let mut out = HashMap::new();
        collect_record_prevalence_observations(&finding_web, &mut out);
        collect_record_prevalence_observations(&finding_net, &mut out);
        assert!(
            out.is_empty(),
            "class_uid=2004 findings must emit 0 observations even with all 8 fields populated, got {out:?}"
        );

        // End-to-end SegmentWriter sidecar also emits 0 observations for class_uid == 2004.
        let (_, _, sidecar) = SegmentWriter::write_to_vec_with_prevalence_sidecar(
            vec![finding_web, finding_net],
            WriterConfig {
                segment_id: "seg-v261-2004-all8".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        assert!(
            sidecar.observations.is_empty(),
            "SegmentWriter sidecar must emit 0 observations for class_uid=2004, got {:?}",
            sidecar.observations
        );

        // Control: identical payloads with non-2004 class_uids extract all 8 entity kinds.
        let mut control = HashMap::new();
        collect_record_prevalence_observations(&mk_rec(3, 4002, true), &mut control);
        collect_record_prevalence_observations(&mk_rec(4, 4001, false), &mut control);
        let control_kinds: BTreeSet<PrevalenceEntityKind> =
            control.keys().map(|(k, _, _)| *k).collect();
        assert_eq!(control_kinds.len(), PrevalenceEntityKind::COUNT);
    }

    #[test]
    fn n_minus_1_v260_decoder_reads_v261_8kind_ocsfprv1_sidecar_cleanly() {
        let min_ts = 1_786_500_000_000i64;
        let max_ts = min_ts + 30_000;
        let observations = vec![
            PrevalenceObservation {
                kind: PrevalenceEntityKind::FileHash,
                value: "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff".into(),
                host_hash: xxh3_64(b"h1"),
                event_time_ms: min_ts + 10,
                count: 2,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::Domain,
                value: "api.example.com".into(),
                host_hash: xxh3_64(b"h1"),
                event_time_ms: min_ts + 20,
                count: 4,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::DestIp,
                value: "198.51.100.50".into(),
                host_hash: xxh3_64(b"h2"),
                event_time_ms: min_ts + 30,
                count: 1,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::RegisteredDomain,
                value: "example.com".into(),
                host_hash: xxh3_64(b"h1"),
                event_time_ms: min_ts + 40,
                count: 4,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::SrcIp,
                value: "203.0.113.10".into(),
                host_hash: xxh3_64(b"h3"),
                event_time_ms: min_ts + 50,
                count: 7,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::WebSrcIp,
                value: "192.0.2.88".into(),
                host_hash: xxh3_64(b"waf1"),
                event_time_ms: min_ts + 60,
                count: 9,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::ProcessName,
                value: "powershell.exe".into(),
                host_hash: xxh3_64(b"h1"),
                event_time_ms: min_ts + 70,
                count: 3,
            },
            PrevalenceObservation {
                kind: PrevalenceEntityKind::ParentChildProcess,
                value: "winword.exe->powershell.exe".into(),
                host_hash: xxh3_64(b"h1"),
                event_time_ms: max_ts,
                count: 1,
            },
        ];

        let sidecar = SegmentPrevalenceSidecar {
            segment_id: "seg-n1-compat".into(),
            tenant_id: "tenant-n1".into(),
            min_event_time_ms: min_ts,
            max_event_time_ms: max_ts,
            observations: observations.clone(),
        };
        let encoded = encode_prevalence_sidecar_zstd(&sidecar).expect("encode 8-kind sidecar");

        // Simulate strict v2.6.0 compactor decoder: rejects any tag > 2 and stops after primary `num_groups`.
        let raw = zstd_decode_stream_bounded(&encoded, MAX_DECOMPRESSED_CHUNK_BYTES).unwrap();
        assert_eq!(&raw[0..8], &PREVALENCE_SIDECAR_MAGIC);
        let mut pos = 8usize;
        let read_s = |buf: &[u8], p: &mut usize| -> String {
            let len = read_varint_u32(buf, p).unwrap() as usize;
            let s = std::str::from_utf8(&buf[*p..*p + len]).unwrap().to_string();
            *p += len;
            s
        };
        assert_eq!(read_s(&raw, &mut pos), "seg-n1-compat");
        assert_eq!(read_s(&raw, &mut pos), "tenant-n1");
        let dec_min = i64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
        let dec_max = i64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap());
        pos += 16;
        assert_eq!(dec_min, min_ts);
        assert_eq!(dec_max, max_ts);

        let num_groups = read_varint_u32(&raw, &mut pos).unwrap() as usize;
        assert_eq!(num_groups, 3, "primary section must contain only legacy tags 0..=2");
        let mut v260_obs = Vec::new();
        for _ in 0..num_groups {
            let tag = raw[pos];
            assert!(
                tag <= 2,
                "v2.6.0 decoder must never encounter tag > 2 in primary section, saw {tag}"
            );
            pos += 1;
            let val = read_s(&raw, &mut pos);
            let num_hosts = read_varint_u32(&raw, &mut pos).unwrap() as usize;
            for _ in 0..num_hosts {
                let host_hash = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
                pos += 8;
                let delta = zigzag_decode(read_varint_u64(&raw, &mut pos).unwrap());
                let count = read_varint_u32(&raw, &mut pos).unwrap();
                v260_obs.push((tag, val.clone(), host_hash, dec_min.wrapping_add(delta), count));
            }
        }
        assert_eq!(v260_obs.len(), 3);
        assert_eq!(v260_obs[0].0, 0);
        assert_eq!(v260_obs[1].0, 1);
        assert_eq!(v260_obs[2].0, 2);
        // Trailing bytes start with `PRVXT261`, which v2.6.0 stops before reading.
        assert!(raw[pos..].starts_with(&PREVALENCE_SIDECAR_EXT261_MAGIC));

        // v2.6.1 decoder recovers ALL 8 kinds losslessly!
        let v261_decoded = decode_prevalence_sidecar_zstd(&encoded).unwrap();
        assert_eq!(v261_decoded.observations, observations);

        // Legacy-only sidecar (0..=2) emits zero trailing `PRVXT261` bytes.
        let legacy_only = SegmentPrevalenceSidecar {
            observations: observations[0..3].to_vec(),
            ..sidecar
        };
        let legacy_encoded = encode_prevalence_sidecar_zstd(&legacy_only).unwrap();
        let legacy_raw =
            zstd_decode_stream_bounded(&legacy_encoded, MAX_DECOMPRESSED_CHUNK_BYTES).unwrap();
        assert!(
            !legacy_raw
                .windows(PREVALENCE_SIDECAR_EXT261_MAGIC.len())
                .any(|w| w == PREVALENCE_SIDECAR_EXT261_MAGIC),
            "legacy-only sidecar must omit PRVXT261 trailer"
        );
        assert_eq!(
            decode_prevalence_sidecar_zstd(&legacy_encoded)
                .unwrap()
                .observations,
            observations[0..3]
        );
    }

    #[test]
    fn build_identity_sidecar_skips_2004_extracts_sids_sensors_and_coalesced_ips_and_roundtrips() {
        use crate::storage::entity_directory::{
            decode_identity_sidecar_zstd, encode_identity_sidecar_zstd,
            ENTITY_DIR_PRIORITY_AUTH, ENTITY_DIR_PRIORITY_DHCP, ENTITY_DIR_PRIORITY_EDR_DEVICE,
            ENTITY_DIR_PRIORITY_NETWORK,
        };
        use serde_json::json;
        use std::net::{IpAddr, Ipv4Addr};

        let base = 1_760_000_000_000i64;
        let mk = |ts: i64, class_uid: u32, src_id: u16, src_name: &str, payload: Value| OcsfRecord {
            id: crate::types::mint_uuidv8(ts, class_uid, 0, ts as u64),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: src_id,
            source_type: src_name.to_string(),
            payload,
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };

        let records = vec![
            // 1. Detection Finding (2004) MUST be completely skipped!
            mk(
                base,
                2004,
                99,
                "nano_detection",
                json!({
                    "class_uid": 2004,
                    "user": { "uid": "S-1-5-21-999-999", "name": "ghost_finding_user" },
                    "device": { "uid": "sensor-finding", "hostname": "finding-host", "ip": "10.99.99.99" }
                }),
            ),
            // 2 & 3. DHCP (4004, activity_id=5 Ack, prio 4): two events for same lease -> pre-coalesced to [base+1000, base+60000]
            mk(
                base + 1_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "dst_endpoint": { "ip": "::ffff:10.10.0.42", "hostname": "wkstn-42" }
                }),
            ),
            mk(
                base + 60_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "lease": { "ip": "10.10.0.42", "hostname": "WKSTN-42" }
                }),
            ),
            // 4. EDR Process (1007, prio 3): actor.user SID + device sensor_id + device IP/host + OS + FQDN
            mk(
                base + 5_000,
                1007,
                20,
                "crowdstrike_edr",
                json!({
                    "class_uid": 1007,
                    "actor": {
                        "user": {
                            "uid": "s-1-5-21-100-200-300-1001",
                            "name": "jdoe",
                            "email_addr": "jdoe@corp.test"
                        }
                    },
                    "device": {
                        "uid": "AID-ABCDEF",
                        "hostname": "wkstn-42.corp.test",
                        "ip": "10.10.0.42",
                        "os": { "name": "Windows 11" }
                    }
                }),
            ),
            // 5. Auth (3002, prio 2): user SID + src_endpoint IP + fallback metadata.product.feature.uid sensor
            mk(
                base + 10_000,
                3002,
                30,
                "windows_security",
                json!({
                    "class_uid": 3002,
                    "user": { "uid": "S-1-5-21-100-200-300-1002", "name": "alice" },
                    "src_endpoint": { "ip": "10.10.0.55", "hostname": "laptop-alice" },
                    "device": { "hostname": "dc-01" },
                    "metadata": { "product": { "feature": { "uid": "agent-dc-01" } } }
                }),
            ),
            // 6. Unresolved SID (name == uid) + loopback/unspecified IPs -> ignored cleanly!
            mk(
                base + 15_000,
                4001,
                40,
                "firewall",
                json!({
                    "class_uid": 4001,
                    "user": { "uid": "S-1-5-21-100-200-300-9999", "name": "S-1-5-21-100-200-300-9999" },
                    "src_endpoint": { "ip": "127.0.0.1", "hostname": "localhost" },
                    "device": { "ip": "0.0.0.0", "hostname": "unspec" }
                }),
            ),
            // 7. Network (4001, prio 1): valid non-loopback IP
            mk(
                base + 20_000,
                4001,
                40,
                "firewall",
                json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.10.0.77", "hostname": "net-host" }
                }),
            ),
        ];

        let sidecar = build_identity_sidecar_for_records("seg-id-1", "tenant-a", &records);
        assert_eq!(sidecar.segment_id, "seg-id-1");
        assert_eq!(sidecar.tenant_id, "tenant-a");
        assert_eq!(sidecar.min_event_time_ms, base + 1_000);
        assert_eq!(sidecar.max_event_time_ms, base + 60_000);
        assert!(!sidecar.source_type_names.contains_key(&99));
        assert_eq!(
            sidecar.source_type_names.get(&10).map(String::as_str),
            Some("windows_dhcp")
        );

        // SID bindings: only jdoe and alice (2004 ghost and unresolved name==uid excluded)
        assert_eq!(sidecar.sid_bindings.len(), 2);
        assert_eq!(sidecar.sid_bindings[0].sid, "S-1-5-21-100-200-300-1001");
        assert_eq!(sidecar.sid_bindings[0].username, "jdoe");
        assert_eq!(sidecar.sid_bindings[0].email.as_deref(), Some("jdoe@corp.test"));
        assert_eq!(sidecar.sid_bindings[1].sid, "S-1-5-21-100-200-300-1002");
        assert_eq!(sidecar.sid_bindings[1].username, "alice");

        // Sensor bindings: aid-abcdef (with OS & FQDN) + agent-dc-01 fallback (2004 excluded)
        assert_eq!(sidecar.sensor_bindings.len(), 2);
        let aid = sidecar
            .sensor_bindings
            .iter()
            .find(|s| s.sensor_id == "aid-abcdef")
            .expect("aid-abcdef sensor");
        assert_eq!(aid.hostname, "wkstn-42.corp.test");
        assert_eq!(aid.fqdn.as_deref(), Some("wkstn-42.corp.test"));
        assert_eq!(aid.os_name.as_deref(), Some("Windows 11"));
        assert!(sidecar
            .sensor_bindings
            .iter()
            .any(|s| s.sensor_id == "agent-dc-01" && s.hostname == "dc-01"));

        // IP intervals: loopback & unspecified & 2004 excluded; DHCP coalesced across 2 events!
        assert!(!sidecar
            .ip_intervals
            .iter()
            .any(|iv| iv.ip == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
                || iv.ip == IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))
                || iv.ip == IpAddr::V4(Ipv4Addr::new(10, 99, 99, 99))));

        let dhcp_iv = sidecar
            .ip_intervals
            .iter()
            .find(|iv| iv.priority == ENTITY_DIR_PRIORITY_DHCP)
            .expect("coalesced DHCP interval");
        assert_eq!(dhcp_iv.ip, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 42)));
        assert_eq!(dhcp_iv.valid_from_ms, base + 1_000);
        assert_eq!(dhcp_iv.valid_to_ms, base + 60_000);

        assert!(sidecar.ip_intervals.iter().any(|iv| {
            iv.priority == ENTITY_DIR_PRIORITY_EDR_DEVICE
                && iv.ip == IpAddr::V4(Ipv4Addr::new(10, 10, 0, 42))
                && iv.user.as_deref() == Some("jdoe")
        }));
        assert!(sidecar.ip_intervals.iter().any(|iv| {
            iv.priority == ENTITY_DIR_PRIORITY_AUTH
                && iv.ip == IpAddr::V4(Ipv4Addr::new(10, 10, 0, 55))
                && iv.hostname.as_deref() == Some("laptop-alice")
                && iv.user.as_deref() == Some("alice")
        }));
        assert!(sidecar.ip_intervals.iter().any(|iv| {
            iv.priority == ENTITY_DIR_PRIORITY_NETWORK
                && iv.ip == IpAddr::V4(Ipv4Addr::new(10, 10, 0, 77))
                && iv.hostname.as_deref() == Some("net-host")
        }));

        // Full OCSFIDL1 Zstd-6 roundtrip!
        let encoded = encode_identity_sidecar_zstd(&sidecar).expect("encode sidecar");
        let decoded = decode_identity_sidecar_zstd(&encoded).expect("decode sidecar");
        assert_eq!(decoded, sidecar);
    }

    #[test]
    fn fable_p1_p2_writer_precoalesce_conflict_gap_dhcp_release_and_trusted_sources() {
        use crate::storage::entity_directory::{
            ENTITY_DIR_COALESCE_GAP_MS, ENTITY_DIR_PRIORITY_AUTH, ENTITY_DIR_PRIORITY_DHCP,
            ENTITY_DIR_PRIORITY_NETWORK,
        };
        use std::net::{IpAddr, Ipv4Addr};

        let base = 1_760_100_000_000i64;
        let mk = |ts: i64, class_uid: u32, src_id: u16, src_name: &str, payload: Value| OcsfRecord {
            id: mint_uuidv8(ts, class_uid, src_id, ts as u64),
            event_time_ms: ts,
            ingest_time_ms: ts + 10,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: src_id,
            source_type: src_name.to_string(),
            wire_bytes: 200,
            payload,
            matched_rule_ids: Vec::new(),
        };

        // 1. Chronological pre-coalescing: NEVER bridge across intervening different host or >1h gap!
        //    Use real OCSF 1.10.0 DHCP `activity_id == 5` (Ack) for authoritative lease grants.
        let ip_conflict = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 1));
        let ip_gap = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 2));
        let ip_rel_split = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 3));
        let ip_exp_split = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 4));
        let records = vec![
            // Out-of-order timestamps to verify chronological sort before coalescing:
            mk(
                base + 120_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "dst_endpoint": { "ip": "10.44.0.1", "hostname": "host-a" }
                }),
            ),
            mk(
                base + 60_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "dst_endpoint": { "ip": "10.44.0.1", "hostname": "host-b" }
                }),
            ),
            mk(
                base,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "dst_endpoint": { "ip": "10.44.0.1", "hostname": "host-a" }
                }),
            ),
            // Gap > 1 hour on `10.44.0.2`:
            mk(
                base,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "dst_endpoint": { "ip": "10.44.0.2", "hostname": "gap-host" }
                }),
            ),
            mk(
                base + ENTITY_DIR_COALESCE_GAP_MS + 1,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "dst_endpoint": { "ip": "10.44.0.2", "hostname": "gap-host" }
                }),
            ),
            // 2. Real OCSF 1.10.0 DHCP non-lease / rejected activities:
            //    1=Discover, 2=Offer, 4=Decline, 6=Nak MUST emit ZERO observations!
            mk(
                base + 5_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 1,
                    "src_endpoint": { "ip": "10.44.0.91", "hostname": "discover-host" }
                }),
            ),
            mk(
                base + 10_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 2,
                    "dst_endpoint": { "ip": "10.44.0.92", "hostname": "offer-host" }
                }),
            ),
            mk(
                base + 20_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 4,
                    "dst_endpoint": { "ip": "10.44.0.94", "hostname": "declined-host" }
                }),
            ),
            mk(
                base + 25_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 6,
                    "dst_endpoint": { "ip": "10.44.0.96", "hostname": "nak-host" }
                }),
            ),
            // 3. Standalone 7=Release & 9=Expire MUST NEVER emit active lease grants!
            mk(
                base + 30_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 7,
                    "src_endpoint": { "ip": "10.44.0.97", "hostname": "standalone-released" }
                }),
            ),
            mk(
                base + 35_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 9,
                    "src_endpoint": { "ip": "10.44.0.99", "hostname": "standalone-expired" }
                }),
            ),
            // 4. 7=Release and 9=Expire TERMINATE preceding open lease intervals so a later 5=Ack
            //    (even 10s later, well inside 1h coalesce gap) starts a fresh interval!
            mk(
                base,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "src_endpoint": { "ip": "10.44.0.3", "hostname": "rel-host" }
                }),
            ),
            mk(
                base + 10_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 7,
                    "src_endpoint": { "ip": "10.44.0.3", "hostname": "rel-host" }
                }),
            ),
            mk(
                base + 20_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "src_endpoint": { "ip": "10.44.0.3", "hostname": "rel-host" }
                }),
            ),
            mk(
                base,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "src_endpoint": { "ip": "10.44.0.4", "hostname": "exp-host" }
                }),
            ),
            mk(
                base + 15_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 9,
                    "src_endpoint": { "ip": "10.44.0.4", "hostname": "exp-host" }
                }),
            ),
            mk(
                base + 25_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "src_endpoint": { "ip": "10.44.0.4", "hostname": "exp-host" }
                }),
            ),
            // 5. 3=Request, 8=Inform, and missing activity_id get non-authoritative NETWORK priority!
            mk(
                base + 40_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 3,
                    "src_endpoint": { "ip": "10.44.0.51", "hostname": "request-host" }
                }),
            ),
            mk(
                base + 42_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 8,
                    "src_endpoint": { "ip": "10.44.0.52", "hostname": "inform-host" }
                }),
            ),
            mk(
                base + 44_000,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "dst_endpoint": { "ip": "10.44.0.50", "hostname": "no-activity-host" }
                }),
            ),
        ];

        let sc = build_identity_sidecar_for_records_with_trusted("seg-pc", "t1", &records, None);
        let conflict_ivs: Vec<_> = sc.ip_intervals.iter().filter(|iv| iv.ip == ip_conflict).collect();
        assert_eq!(
            conflict_ivs.len(),
            3,
            "host-a -> host-b -> host-a must emit 3 separate intervals, got {conflict_ivs:?}"
        );
        assert_eq!(conflict_ivs[0].hostname.as_deref(), Some("host-a"));
        assert_eq!(conflict_ivs[0].priority, ENTITY_DIR_PRIORITY_DHCP);
        assert_eq!(conflict_ivs[0].valid_from_ms, base);
        assert_eq!(conflict_ivs[0].valid_to_ms, base);
        assert_eq!(conflict_ivs[1].hostname.as_deref(), Some("host-b"));
        assert_eq!(conflict_ivs[1].priority, ENTITY_DIR_PRIORITY_DHCP);
        assert_eq!(conflict_ivs[2].hostname.as_deref(), Some("host-a"));
        assert_eq!(conflict_ivs[2].valid_from_ms, base + 120_000);

        let gap_ivs: Vec<_> = sc.ip_intervals.iter().filter(|iv| iv.ip == ip_gap).collect();
        assert_eq!(gap_ivs.len(), 2, "gap > 1 hour must not coalesce");

        let rel_ivs: Vec<_> = sc.ip_intervals.iter().filter(|iv| iv.ip == ip_rel_split).collect();
        assert_eq!(
            rel_ivs.len(),
            2,
            "7=Release MUST terminate open lease interval without emitting an active grant: {rel_ivs:?}"
        );
        assert_eq!(rel_ivs[0].valid_from_ms, base);
        assert_eq!(rel_ivs[0].valid_to_ms, base);
        assert_eq!(rel_ivs[1].valid_from_ms, base + 20_000);
        assert_eq!(rel_ivs[1].valid_to_ms, base + 20_000);

        let exp_ivs: Vec<_> = sc.ip_intervals.iter().filter(|iv| iv.ip == ip_exp_split).collect();
        assert_eq!(
            exp_ivs.len(),
            2,
            "9=Expire MUST terminate open lease interval without emitting an active grant: {exp_ivs:?}"
        );
        assert_eq!(exp_ivs[0].valid_from_ms, base);
        assert_eq!(exp_ivs[0].valid_to_ms, base);
        assert_eq!(exp_ivs[1].valid_from_ms, base + 25_000);
        assert_eq!(exp_ivs[1].valid_to_ms, base + 25_000);

        assert!(
            !sc.ip_intervals.iter().any(|iv| matches!(
                iv.hostname.as_deref(),
                Some(
                    "discover-host"
                        | "offer-host"
                        | "declined-host"
                        | "nak-host"
                        | "standalone-released"
                        | "standalone-expired"
                )
            )),
            "OCSF 1.10.0 DHCP Discover(1)/Offer(2)/Decline(4)/Nak(6)/Release(7)/Expire(9) must NEVER emit active IP intervals"
        );
        for low_host in ["request-host", "inform-host", "no-activity-host"] {
            let iv = sc
                .ip_intervals
                .iter()
                .find(|iv| iv.hostname.as_deref() == Some(low_host))
                .unwrap_or_else(|| panic!("expected {low_host}"));
            assert_eq!(
                iv.priority, ENTITY_DIR_PRIORITY_NETWORK,
                "{low_host} (activity_id != 5 Ack) must be capped at NETWORK priority"
            );
        }

        // 6. Source-trust hardening with explicit `trusted_sources` allowlist (5=Ack):
        let trusted = HashSet::from(["windows_dhcp".to_string(), "ad_dc".to_string()]);
        let trust_recs = vec![
            mk(
                base,
                4004,
                10,
                "windows_dhcp",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "dst_endpoint": { "ip": "10.55.0.1", "hostname": "trusted-dhcp" }
                }),
            ),
            mk(
                base,
                4004,
                99,
                "rogue_syslog",
                json!({
                    "class_uid": 4004,
                    "activity_id": 5,
                    "dst_endpoint": { "ip": "10.55.0.2", "hostname": "spoofed-dhcp" }
                }),
            ),
            mk(
                base,
                3002,
                20,
                "ad_dc",
                json!({
                    "class_uid": 3002,
                    "src_endpoint": { "ip": "10.55.0.3", "hostname": "trusted-ad" }
                }),
            ),
            mk(
                base,
                3002,
                99,
                "rogue_syslog",
                json!({
                    "class_uid": 3002,
                    "src_endpoint": { "ip": "10.55.0.4", "hostname": "spoofed-ad" }
                }),
            ),
        ];
        let sc_trust = build_identity_sidecar_for_records_with_trusted(
            "seg-trust",
            "t1",
            &trust_recs,
            Some(&trusted),
        );
        let prio_of = |h: &str| {
            sc_trust
                .ip_intervals
                .iter()
                .find(|iv| iv.hostname.as_deref() == Some(h))
                .expect(h)
                .priority
        };
        assert_eq!(prio_of("trusted-dhcp"), ENTITY_DIR_PRIORITY_DHCP);
        assert_eq!(prio_of("spoofed-dhcp"), ENTITY_DIR_PRIORITY_NETWORK);
        assert_eq!(prio_of("trusted-ad"), ENTITY_DIR_PRIORITY_AUTH);
        assert_eq!(prio_of("spoofed-ad"), ENTITY_DIR_PRIORITY_NETWORK);
    }

    #[test]
    fn nan6233_streaming_writer_with_promoted_none_computes_priority_cap_and_all_is_explicit() {
        // Build rows with 520 `aaa_*` dynamic keys + priority OCSF paths (`raw_data`, `user.name`,
        // `src_endpoint.ip`) that sort lexicographically AFTER `aaa_*`.
        let mk_wide_row = |seq: u64| -> OcsfRecord {
            let mut root = Map::new();
            for k in 0..520usize {
                root.insert(format!("aaa_dyn_{k:03}"), serde_json::json!(k));
            }
            root.insert("class_uid".into(), serde_json::json!(3002));
            root.insert("raw_data".into(), serde_json::json!("priority-raw"));
            root.insert("user".into(), serde_json::json!({ "name": "alice" }));
            root.insert(
                "src_endpoint".into(),
                serde_json::json!({ "ip": "10.1.2.3" }),
            );
            OcsfRecord {
                id: crate::types::mint_uuidv8(1_766_000_000_000 + seq as i64, 3002, 1, seq),
                event_time_ms: 1_766_000_000_000 + seq as i64,
                ingest_time_ms: 1_766_000_000_000 + seq as i64,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "okta".into(),
                wire_bytes: 4096,
                payload: Value::Object(root),
                matched_rule_ids: Vec::new(),
            }
        };

        let dir = tempfile::tempdir().unwrap();
        let seg_path = dir.path().join("streaming_none_compute.seg");
        let mut sw = StreamingSegmentWriter::create(
            &seg_path,
            WriterConfig {
                segment_id: "seg-stream-none".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
            HashSet::new(),
            false,
        )
        .unwrap()
        .with_promoted_non_unmapped(None);
        for seq in 0..4u64 {
            sw.push(mk_wide_row(seq)).unwrap();
        }
        sw.finish().unwrap();

        let reader = crate::storage::reader::SegmentReader::open_local(&seg_path).unwrap();
        let cols: HashSet<&str> = reader
            .footer()
            .all_scalar_columns
            .iter()
            .map(String::as_str)
            .collect();
        assert!(
            cols.contains("raw_data"),
            "with_promoted_non_unmapped(None) must still compute priority ranking and preserve `raw_data`"
        );
        assert!(
            cols.contains("user.name"),
            "with_promoted_non_unmapped(None) must preserve priority `user.name`"
        );
        assert!(
            cols.contains("src_endpoint.ip"),
            "with_promoted_non_unmapped(None) must preserve priority `src_endpoint.ip`"
        );

        // Explicit `with_promoted_non_unmapped_all()` works cleanly on small-schema segments.
        let small_path = dir.path().join("streaming_all.seg");
        let mut sw_all = StreamingSegmentWriter::create(
            &small_path,
            WriterConfig {
                segment_id: "seg-stream-all".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
            HashSet::new(),
            false,
        )
        .unwrap()
        .with_promoted_non_unmapped_all();
        let small_rec = OcsfRecord {
            id: crate::types::mint_uuidv8(1_766_000_000_000, 3002, 1, 1),
            event_time_ms: 1_766_000_000_000,
            ingest_time_ms: 1_766_000_000_000,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "okta".into(),
            wire_bytes: 128,
            payload: serde_json::json!({
                "class_uid": 3002,
                "user": { "name": "bob" },
                "_custom": "user-underscore"
            }),
            matched_rule_ids: Vec::new(),
        };
        sw_all.push(small_rec.clone()).unwrap();
        sw_all.finish().unwrap();
        let r_all = crate::storage::reader::SegmentReader::open_local(&small_path).unwrap();
        let (_, fetched) = r_all.fetch_raw_event_by_id(&small_rec.id).unwrap().unwrap();
        assert_eq!(fetched, small_rec.payload);
    }

    #[test]
    fn nan6233_multi_superblock_segment_round_trip_with_zone_probes_and_reuse() {
        // 4,096 rows (2 super-blocks of 2,048 rows) containing:
        // - high-entropy >96 KiB scalar (`sha256` -> Zone 2 via sb0 probe)
        // - huge >96 B/row blob (`message` -> Zone 2 via mb0 probe + reuse)
        // - compressible >96 KiB scalar (`unmapped.blob` -> Zone 3 via sb0 probe + reuse)
        // - low-NDV >96 KiB scalar (`http_request.user_agent` -> still Zone 1 Dict!)
        // - non-primary hunt path >32 KiB (`http_request.url.path` -> Zone 0 via sb0 probe + reuse)
        // - array leaf >96 KiB (`observables[].value`)
        let rows = 4_096usize;
        let hex: &[u8] = b"0123456789abcdef";
        let mut recs = Vec::with_capacity(rows);
        for i in 0..rows {
            let mut h = (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut sha = String::with_capacity(64);
            for _ in 0..64 {
                h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9).rotate_left(13) ^ 0xA5A5;
                sha.push(hex[(h & 0xF) as usize] as char);
            }
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(1_766_000_000_000u64 + i as u64).to_be_bytes());
            id[8..].copy_from_slice(&(i as u64).to_be_bytes());
            recs.push(OcsfRecord {
                id,
                event_time_ms: 1_766_000_000_000 + i as i64,
                ingest_time_ms: 1_766_000_000_100 + i as i64,
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "web_proxy".to_string(),
                wire_bytes: 512,
                payload: serde_json::json!({
                    "class_uid": 4002,
                    "http_request": {
                        "url": { "path": format!("/api/v1/resource/{sha}") },
                        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
                    },
                    "process": { "file": { "hashes": { "sha256": sha } } },
                    "message": format!("req={i} payload={}{}", sha, sha),
                    "observables": [{ "value": format!("obs-{sha}") }],
                    "unmapped": {
                        "blob": format!("steady-prefix-repeated-segment-text-{:06}-suffix-padding", i % 64)
                    }
                }),
                matched_rule_ids: Vec::new(),
            });
        }

        for (fast_l1, zstd_level) in [(true, 1), (false, 3)] {
            let cfg = WriterConfig {
                segment_id: format!("seg-nan6233-{fast_l1}"),
                tenant_id: "default".into(),
                stripe_rows: 8_192,
                zstd_level,
                ..Default::default()
            }
            .with_fast_l1(fast_l1);
            let (bytes, meta) = SegmentWriter::write_to_vec(recs.clone(), cfg).unwrap();
            assert_eq!(meta.row_count, rows as u64);
            let reader = crate::storage::reader::SegmentReader::open_header(
                std::sync::Arc::new(crate::storage::reader::MemoryByteReader::new(bytes)),
            )
            .unwrap();
            reader.verify_checksum().unwrap();
            // Spot-check rows across both super-blocks (including mb0=0, mb1=256, sb0=2047, sb1=2048, last).
            for idx in [0usize, 1, 255, 256, 2_047, 2_048, rows - 1] {
                let (_, got) = reader
                    .fetch_raw_event_by_id(&recs[idx].id)
                    .unwrap()
                    .expect("row present by UUIDv8");
                assert_eq!(
                    got, recs[idx].payload,
                    "fast_l1={fast_l1} idx={idx}: lossless round-trip mismatch"
                );
            }
        }
    }

    /// f065: whatever the array shapes are, a long segment keeps its footer readable.
    #[test]
    fn f065_array_directories_stay_inside_the_footer_budget() {
        let mut used = 0usize;
        for _ in 0..10_000 {
            // The worst entry: 1 KiB names and 32 mini-chunks.
            used += max_array_dir_cols(used) * 6 * 1024;
        }
        assert!(used < ARRAY_DIR_BUDGET_BYTES + 8 * 1024 * 1024, "{used}");
        // 128 full stripes with 60 array columns of 1 KiB each stay unlimited.
        assert!(max_array_dir_cols(128 * 60 * 1024) > 3_000);
        assert_eq!(json_len(&serde_json::json!({"a": [1, "b"]})), r#"{"a":[1,"b"]}"#.len());
    }

    /// NAN-6526: N-1 writer guards (`trigram_index_version >= 3` rejected loudly), env parsers
    /// (`NANO_SPOOL_L2_TRIGRAM_VERSION`, `NANO_SPOOL_SKIP_UID_FILTER_TOKENS`,
    /// `NANO_SPOOL_LEGACY_V279_WRITER`), and clean round-trip of `trigram_index_version` `0`, `1`,
    /// and `2` through BOTH v2 JSON and v3 `SEG3` binary footers!
    #[test]
    fn nan_6526_trigram_version_roundtrip_v3_guard_and_env_parsers() {
        use crate::storage::reader::{MemoryByteReader, SegmentReader};

        // 1. Pure env parsers match rolling-upgrade spec.
        assert_eq!(parse_l2_trigram_version_env(None, false), TRIGRAM_INDEX_VERSION_V1);
        assert_eq!(parse_l2_trigram_version_env(Some("1"), false), TRIGRAM_INDEX_VERSION_V1);
        assert_eq!(parse_l2_trigram_version_env(Some("2"), false), TRIGRAM_INDEX_VERSION_V2);
        // Invalid or dangerous "3" MUST fall back safely to v1 (NEVER 3!).
        assert_eq!(parse_l2_trigram_version_env(Some("3"), false), TRIGRAM_INDEX_VERSION_V1);
        // Legacy v2.7.9 kill-switch forces v2 trigrams and keeps uid_eq_id tokens indexed.
        assert_eq!(parse_l2_trigram_version_env(Some("1"), true), TRIGRAM_INDEX_VERSION_V2);
        assert!(parse_skip_uid_filter_tokens_env(None, true, false));
        assert!(!parse_skip_uid_filter_tokens_env(None, false, false));
        assert!(!parse_skip_uid_filter_tokens_env(Some("0"), true, false));
        assert!(parse_skip_uid_filter_tokens_env(Some("1"), false, false));
        assert!(!parse_skip_uid_filter_tokens_env(Some("1"), true, true));

        let rec = OcsfRecord {
            id: [7u8; 16],
            event_time_ms: 1_775_100_000_000,
            ingest_time_ms: 1_775_100_000_500,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "sysmon".into(),
            wire_bytes: 128,
            payload: json!({
                "class_uid": 1007,
                "process": { "cmd_line": "powershell.exe -enc AAAA" },
                "device": { "hostname": "wkstn-01" }
            }),
            matched_rule_ids: Vec::new(),
        };

        // 2. Writer MUST reject `trigram_index_version >= 3` on both v2 and v3 formats (N-1 safety!).
        for fmt in [SEGMENT_FORMAT_VERSION, SEGMENT_FORMAT_VERSION_V3] {
            let bad_cfg = WriterConfig {
                segment_id: format!("seg-bad-tri-v{fmt}"),
                tenant_id: "t1".into(),
                ..Default::default()
            }
            .with_format_version(fmt)
            .with_trigram_index_version(3);
            let err = SegmentWriter::write_to_vec(vec![rec.clone()], bad_cfg).unwrap_err();
            assert!(
                matches!(err, StorageError::Corrupt { kind: "WriterConfig", .. }),
                "expected Corrupt WriterConfig error for trigram_index_version=3 on v{fmt}, got {err:?}"
            );
        }

        // 3. `trigram_index_version` 0, 1, and 2 round-trip cleanly through BOTH v2 and v3 footers.
        for fmt in [SEGMENT_FORMAT_VERSION, SEGMENT_FORMAT_VERSION_V3] {
            for tri_ver in [0u8, TRIGRAM_INDEX_VERSION_V1, TRIGRAM_INDEX_VERSION_V2] {
                let cfg = WriterConfig {
                    segment_id: format!("seg-tri{tri_ver}-v{fmt}"),
                    tenant_id: "t1".into(),
                    ..Default::default()
                }
                .with_format_version(fmt)
                .with_trigram_index_version(tri_ver);
                let (bytes, _) = SegmentWriter::write_to_vec(vec![rec.clone()], cfg).unwrap();
                let reader =
                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap();
                assert_eq!(
                    reader.trigram_index_version(),
                    tri_ver,
                    "fmt=v{fmt} trigram_index_version={tri_ver} failed to round-trip"
                );
            }
        }
    }

    /// NAN-6526: `has_time_eq_event_time` duplicate `"time"` column elision (keeping `_event_time_ms`
    /// intact!), mixed equal/non-equal/absent fallback, `min_reader_revision` gating, AND strict
    /// fail-loud corrupt/truncated payload validation (zero silent dropped/zeroed rows!).
    #[test]
    fn nan_6526_has_time_eq_event_time_elision_revisions_and_corrupt_payloads() {
        use crate::storage::reader::{MemoryByteReader, SegmentReader};

        let make_records = |n: usize, mode: &str| -> Vec<OcsfRecord> {
            (0..n)
                .map(|i| {
                    let mut id = [0u8; 16];
                    id[..8].copy_from_slice(&(1_775_200_000_000u64 + i as u64).to_be_bytes());
                    id[8..].copy_from_slice(&(i as u64 + 1).to_be_bytes());
                    let ev_ms = 1_775_200_000_000i64 + (i as i64) * 1_337;
                    let uid_str = uuid::Uuid::from_bytes(id).to_string();
                    let mut payload = json!({
                        "class_uid": 1007,
                        "metadata": { "uid": uid_str },
                        "device": { "hostname": format!("host-{i:04}") },
                    });
                    match mode {
                        "all_equal" => {
                            payload["time"] = json!(ev_ms);
                        }
                        "mixed" => {
                            if i % 3 == 0 {
                                payload["time"] = json!(ev_ms);
                            } else if i % 3 == 1 {
                                // Distinct payload `"time"` != `_event_time_ms`!
                                payload["time"] = json!(ev_ms - 60_000 - (i as i64));
                            }
                            // i % 3 == 2: `"time"` intentionally absent!
                        }
                        "all_different" => {
                            payload["time"] = json!(ev_ms + 999_999);
                        }
                        _ => unreachable!(),
                    }
                    OcsfRecord {
                        id,
                        event_time_ms: ev_ms,
                        ingest_time_ms: ev_ms + 500,
                        class_uid: 1007,
                        ocsf_version: OcsfVersion::V1_10,
                        source_type_id: 1,
                        source_type: "sysmon".into(),
                        wire_bytes: 160,
                        payload,
                        matched_rule_ids: Vec::new(),
                    }
                })
                .collect()
        };

        // Test BOTH v2 JSON footer and v3 SEG3 binary footer, AND both single-mini-block (64 rows)
        // and multi-mini-block (600 rows > 256) stripes!
        for fmt in [SEGMENT_FORMAT_VERSION, SEGMENT_FORMAT_VERSION_V3] {
            let expected_elided_min_rev = if fmt == SEGMENT_FORMAT_VERSION_V3 {
                crate::storage::seg_v3::SEG3_MIN_READER_REVISION_TIME_ELISION
            } else {
                crate::storage::SEGMENT_MIN_READER_REVISION_TIME_ELISION
            };

            for rows_n in [64usize, 600usize] {
                // (a) All-equal: `"time"` elided, `_event_time_ms` intact, smaller compressed bytes,
                //     `min_reader_revision` bumped, 100% lossless round-trip across ALL read paths!
                let recs_eq = make_records(rows_n, "all_equal");
                let (bytes_elided, _) = SegmentWriter::write_to_vec(
                    recs_eq.clone(),
                    WriterConfig {
                        segment_id: format!("t-eq-elide-{fmt}-{rows_n}"),
                        tenant_id: "t1".into(),
                        ..Default::default()
                    }
                    .with_format_version(fmt)
                    .with_elide_time_eq_event_time(true),
                )
                .unwrap();
                let (bytes_unelided, _) = SegmentWriter::write_to_vec(
                    recs_eq.clone(),
                    WriterConfig {
                        segment_id: format!("t-eq-raw-{fmt}-{rows_n}"),
                        tenant_id: "t1".into(),
                        ..Default::default()
                    }
                    .with_format_version(fmt)
                    .with_elide_time_eq_event_time(false),
                )
                .unwrap();

                let r_elided =
                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes_elided)))
                        .unwrap();
                let r_unelided =
                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes_unelided)))
                        .unwrap();

                assert_eq!(r_elided.footer().min_reader_revision, expected_elided_min_rev);
                assert_eq!(
                    r_unelided.footer().min_reader_revision,
                    1,
                    "disabling elide_time_eq_event_time must keep min_reader_revision=1 for v2.7.9 compat"
                );
                let s_elided = &r_elided.footer().stripes[0];
                let s_unelided = &r_unelided.footer().stripes[0];
                assert!(
                    s_elided.columns.contains_key(COL_EVENT_TIME_MS),
                    "_event_time_ms MUST NEVER be elided!"
                );
                let t_meta_elided = &s_elided.columns["time"];
                let t_meta_unelided = &s_unelided.columns["time"];
                assert!(t_meta_elided.has_time_eq_event_time);
                assert!(!t_meta_unelided.has_time_eq_event_time);
                // Zone maps on `"time"` MUST stay identical to unelided!
                assert_eq!(t_meta_elided.min_u64, t_meta_unelided.min_u64);
                assert_eq!(t_meta_elided.max_u64, t_meta_unelided.max_u64);
                assert_eq!(t_meta_elided.null_count, t_meta_unelided.null_count);
                assert!(
                    t_meta_elided.len < t_meta_unelided.len,
                    "elided time chunk ({}B) should be smaller than unelided ({}B)",
                    t_meta_elided.len,
                    t_meta_unelided.len
                );

                // Full column read requesting ONLY `"time"` (hidden `_event_time_ms` auto-prefetch!)
                let col_batch = r_elided.read_stripe_columns(0, &["time"]).unwrap();
                let time_col = col_batch.column("time").unwrap();
                for (i, rec) in recs_eq.iter().enumerate() {
                    assert!(time_col.is_present(i));
                    assert_eq!(col_batch.get_i64("time", i), Some(rec.event_time_ms));
                }
                // Partial row read requesting ONLY `"time"`
                let sel = [0u32, 17, (rows_n - 1) as u32];
                let sub_batch = r_elided
                    .read_stripe_columns_for_rows(0, &["time"], &sel)
                    .unwrap();
                for &idx in &sel {
                    assert_eq!(
                        sub_batch.get_i64("time", idx as usize),
                        Some(recs_eq[idx as usize].event_time_ms)
                    );
                }
                // Full `fetch_raw_event_by_id` reconstruction
                for idx in [0usize, 13, rows_n / 2, rows_n - 1] {
                    let (_, got_payload) = r_elided
                        .fetch_raw_event_by_id(&recs_eq[idx].id)
                        .unwrap()
                        .unwrap();
                    assert_eq!(got_payload, recs_eq[idx].payload);
                }

                // (b) Mixed equal / non-equal / absent `"time"` rows: exact lossless parity!
                let recs_mixed = make_records(rows_n, "mixed");
                let (bytes_mixed, _) = SegmentWriter::write_to_vec(
                    recs_mixed.clone(),
                    WriterConfig {
                        segment_id: format!("t-mix-{fmt}-{rows_n}"),
                        tenant_id: "t1".into(),
                        ..Default::default()
                    }
                    .with_format_version(fmt)
                    .with_elide_time_eq_event_time(true),
                )
                .unwrap();
                let r_mixed =
                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes_mixed)))
                        .unwrap();
                assert!(r_mixed.footer().stripes[0].columns["time"].has_time_eq_event_time);
                let batch_mixed = r_mixed
                    .read_stripe_columns(0, &["time", COL_EVENT_TIME_MS])
                    .unwrap();
                for (i, rec) in recs_mixed.iter().enumerate() {
                    assert_eq!(
                        batch_mixed.get_i64(COL_EVENT_TIME_MS, i),
                        Some(rec.event_time_ms)
                    );
                    match rec.payload.get("time").and_then(|v| v.as_i64()) {
                        Some(want_t) => {
                            assert!(batch_mixed.column("time").unwrap().is_present(i));
                            assert_eq!(batch_mixed.get_i64("time", i), Some(want_t));
                        }
                        None => {
                            assert!(
                                !batch_mixed.column("time").unwrap().is_present(i),
                                "absent time at row {i} must stay absent"
                            );
                        }
                    }
                }
                for idx in [0usize, 1, 2, rows_n - 3, rows_n - 2, rows_n - 1] {
                    let (_, got_payload) = r_mixed
                        .fetch_raw_event_by_id(&recs_mixed[idx].id)
                        .unwrap()
                        .unwrap();
                    assert_eq!(got_payload, recs_mixed[idx].payload);
                }

                // (c) All-different: `has_time_eq_event_time == false`, `min_reader_revision == 1`!
                let recs_diff = make_records(rows_n, "all_different");
                let (bytes_diff, _) = SegmentWriter::write_to_vec(
                    recs_diff.clone(),
                    WriterConfig {
                        segment_id: format!("t-diff-{fmt}-{rows_n}"),
                        tenant_id: "t1".into(),
                        ..Default::default()
                    }
                    .with_format_version(fmt)
                    .with_elide_time_eq_event_time(true),
                )
                .unwrap();
                let r_diff =
                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes_diff)))
                        .unwrap();
                assert!(!r_diff.footer().stripes[0].columns["time"].has_time_eq_event_time);
                assert_eq!(r_diff.footer().min_reader_revision, 1);
                let batch_diff = r_diff.read_stripe_columns(0, &["time"]).unwrap();
                for (i, rec) in recs_diff.iter().enumerate() {
                    assert_eq!(
                        batch_diff.get_i64("time", i),
                        rec.payload["time"].as_i64()
                    );
                }
            }
        }

        // 2. Unit-level corrupt/truncated `decode_i64_col_with_dedup` tests -> MUST error cleanly!
        let mut pres = PresenceBitmap::new_all_false(4);
        pres.set(0, true);
        pres.set(1, true);
        pres.set(3, true);
        let mut dedup = PresenceBitmap::new_all_false(4);
        dedup.set(0, true);
        dedup.set(3, true);
        let vals = vec![100i64, 200, 0, 400];
        let valid_wire = encode_i64_col_with_dedup(&pres, &vals, Some(&dedup));

        // Sanity round-trip
        let (dec_col, dec_bm) = decode_i64_col_with_dedup(&valid_wire, true).unwrap();
        assert_eq!(dec_bm.unwrap().bytes, dedup.bytes);
        assert_eq!(dec_col.presence.bytes, pres.bytes);
        if let ColumnValues::Int64(v) = dec_col.values {
            assert_eq!(v[1], 200);
        } else {
            panic!("expected Int64");
        }

        // Truncated at every prefix length -> MUST return Err(Corrupt)
        for cut in 0..valid_wire.len() {
            assert!(
                matches!(
                    decode_i64_col_with_dedup(&valid_wire[..cut], true),
                    Err(StorageError::Corrupt { .. })
                ),
                "truncated wire len={cut} must fail cleanly with Corrupt"
            );
        }
        // Trailing garbage byte -> Corrupt
        let mut with_trailing = valid_wire.clone();
        with_trailing.push(0xAA);
        assert!(matches!(
            decode_i64_col_with_dedup(&with_trailing, true),
            Err(StorageError::Corrupt { .. })
        ));
        // Mismatched dedup bitmap length -> Corrupt
        let mut bad_len_wire = Vec::new();
        write_presence(&pres, &mut bad_len_wire);
        write_presence(&PresenceBitmap::new_all_false(3), &mut bad_len_wire);
        assert!(matches!(
            decode_i64_col_with_dedup(&bad_len_wire, true),
            Err(StorageError::Corrupt { .. })
        ));
        // Dedup bit set on an ABSENT row (`!pres[2] && bad_dedup[2]`) -> Corrupt
        let mut bad_dedup = dedup.clone();
        bad_dedup.set(2, true);
        let mut bad_absent_wire = Vec::new();
        write_presence(&pres, &mut bad_absent_wire);
        write_presence(&bad_dedup, &mut bad_absent_wire);
        assert!(matches!(
            decode_i64_col_with_dedup(&bad_absent_wire, true),
            Err(StorageError::Corrupt { .. })
        ));

        // 3. Segment-level corrupt `"time"` / `"metadata.uid"` chunk payloads -> fail cleanly!
        let recs_corrupt = make_records(32, "all_equal");
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            recs_corrupt.clone(),
            WriterConfig {
                segment_id: "t-corrupt-v3".into(),
                tenant_id: "t1".into(),
                ..Default::default()
            }
            .with_format_version(SEGMENT_FORMAT_VERSION_V3)
            .with_elide_time_eq_event_time(true),
        )
        .unwrap();
        let reader_ok =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes.clone()))).unwrap();
        let s0 = &reader_ok.footer().stripes[0];
        // Corrupt bytes inside the `"time"` chunk (which has `has_time_eq_event_time == true`)
        let t_chunk = &s0.columns["time"];
        assert!(t_chunk.has_time_eq_event_time);
        let mut bad_time_seg = seg_bytes.clone();
        let t_off = t_chunk.offset as usize;
        let t_end = t_off + t_chunk.len as usize;
        for b in &mut bad_time_seg[t_off..t_end] {
            *b ^= 0xFF;
        }
        let r_bad_time =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bad_time_seg))).unwrap();
        assert!(
            matches!(
                r_bad_time.read_stripe_columns(0, &["time"]),
                Err(StorageError::Corrupt { .. })
            ),
            "corrupted has_time_eq_event_time chunk must return Corrupt error, not drop/zero rows"
        );
        assert!(
            matches!(
                r_bad_time.fetch_raw_event_by_id(&recs_corrupt[0].id),
                Err(StorageError::Corrupt { .. })
            ),
            "fetch_raw_event_by_id on corrupted has_time_eq_event_time chunk must return Corrupt"
        );

        // Corrupt bytes inside `"metadata.uid"` chunk (which has `has_uid_eq_id == true`)
        let u_chunk = &s0.columns["metadata.uid"];
        assert!(u_chunk.has_uid_eq_id);
        let mut bad_uid_seg = seg_bytes;
        let u_off = u_chunk.offset as usize;
        let u_end = u_off + u_chunk.len as usize;
        for b in &mut bad_uid_seg[u_off..u_end] {
            *b ^= 0xFF;
        }
        let r_bad_uid =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bad_uid_seg))).unwrap();
        assert!(
            matches!(
                r_bad_uid.read_stripe_columns(0, &["metadata.uid"]),
                Err(StorageError::Corrupt { .. })
            ),
            "corrupted has_uid_eq_id chunk must return Corrupt error, not drop/empty rows"
        );
    }

    /// NAN-6526 Fable P0-1: Skipping `uid_eq_id` tokens from `raw_token_filter` MUST bump
    /// `min_reader_revision` (`4` on v2 / `2` on v3) EVEN when `any_time_eq_event_time == false`
    /// (including polymorphic `metadata.uid` stripes where `has_uid_eq_id == false`!), AND
    /// `SegV3Directory::from_footer` MUST preserve the bumped floor when converting v2 -> v3,
    /// while `NANO_SPOOL_LEGACY_V279_WRITER=1` settings keep `min_reader_revision == 1`!
    #[test]
    fn nan_6526_fable_p0_1_skip_uid_tokens_bumps_min_reader_revision_without_time_elision() {
        use crate::storage::reader::{MemoryByteReader, SegmentReader};
        use crate::storage::seg_v3::{
            SegV3Directory, SEG3_MIN_READER_REVISION_TIME_ELISION,
        };
        use crate::storage::SEGMENT_MIN_READER_REVISION_TIME_ELISION;

        let make_id = |n: u64| -> [u8; 16] {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(1_775_700_000_000u64 + n).to_be_bytes());
            id[8..].copy_from_slice(&n.to_be_bytes());
            id
        };

        // 1. Plain `uid_eq_id` records with NO `"time"` field at all (`any_time_eq_event_time == false`).
        let no_time_recs: Vec<OcsfRecord> = (1..=8u64)
            .map(|n| {
                let id = make_id(n);
                let uid_str = uuid::Uuid::from_bytes(id).to_string();
                OcsfRecord {
                    id,
                    event_time_ms: 1_775_700_000_000 + (n as i64) * 1000,
                    ingest_time_ms: 1_775_700_000_500 + (n as i64) * 1000,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "sysmon".into(),
                    wire_bytes: 128,
                    payload: json!({
                        "class_uid": 1007,
                        "metadata": { "uid": uid_str },
                        "device": { "hostname": format!("p0-host-{n}") }
                    }),
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();

        // 2. Polymorphic `metadata.uid` stripe (row 0 has `metadata.uid == canonical(id)`, row 1
        //    has numeric `metadata.uid: 42` so `has_uid_eq_id == false`, yet row 0's UUID tokens
        //    WERE skipped from `raw_token_filter`!).
        let poly_recs = vec![
            no_time_recs[0].clone(),
            OcsfRecord {
                id: make_id(99),
                event_time_ms: 1_775_700_099_000,
                ingest_time_ms: 1_775_700_099_500,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "sysmon".into(),
                wire_bytes: 128,
                payload: json!({
                    "class_uid": 1007,
                    "metadata": { "uid": 42 },
                    "device": { "hostname": "p0-poly-host" }
                }),
                matched_rule_ids: Vec::new(),
            },
        ];

        // 3. Non-equal vendor `metadata.uid` only (0 `uid_eq_id` tokens skipped, no `"time"`).
        let vendor_only_recs = vec![OcsfRecord {
            id: make_id(200),
            event_time_ms: 1_775_700_200_000,
            ingest_time_ms: 1_775_700_200_500,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "okta".into(),
            wire_bytes: 128,
            payload: json!({
                "class_uid": 1007,
                "metadata": { "uid": "vendor-only-uid-200" },
                "device": { "hostname": "p0-vendor-host" }
            }),
            matched_rule_ids: Vec::new(),
        }];

        for fmt in [SEGMENT_FORMAT_VERSION, SEGMENT_FORMAT_VERSION_V3] {
            let expected_bumped = if fmt == SEGMENT_FORMAT_VERSION_V3 {
                SEG3_MIN_READER_REVISION_TIME_ELISION
            } else {
                SEGMENT_MIN_READER_REVISION_TIME_ELISION
            };

            // (a) `skip_uid_filter_tokens = true`, `elide_time_eq_event_time = false` -> bumped!
            let (b_skip, _) = SegmentWriter::write_to_vec(
                no_time_recs.clone(),
                WriterConfig {
                    segment_id: format!("p0-skip-v{fmt}"),
                    tenant_id: "t1".into(),
                    ..Default::default()
                }
                .with_format_version(fmt)
                .with_skip_uid_filter_tokens(true)
                .with_elide_time_eq_event_time(false),
            )
            .unwrap();
            let r_skip = SegmentReader::open_header(Arc::new(MemoryByteReader::new(b_skip))).unwrap();
            assert!(!r_skip.footer().stripes[0]
                .columns
                .values()
                .any(|m| m.has_time_eq_event_time));
            assert_eq!(
                r_skip.footer().min_reader_revision,
                expected_bumped,
                "fmt=v{fmt}: skip_uid_filter_tokens=true without time elision MUST bump min_reader_revision"
            );

            // Converting v2 footer (`min_reader_revision == 4`, `any_time_eq_event_time == false`)
            // into v3 `SegV3Directory` MUST preserve `min_reader_revision == 2`!
            if fmt == SEGMENT_FORMAT_VERSION {
                let v3_dir = SegV3Directory::from_footer(r_skip.footer()).unwrap();
                assert_eq!(
                    v3_dir.min_reader_revision,
                    SEG3_MIN_READER_REVISION_TIME_ELISION,
                    "SegV3Directory::from_footer must preserve bumped v2 min_reader_revision"
                );
            }

            // (b) Polymorphic `metadata.uid` where `has_uid_eq_id == false` STILL skips row 0's
            //     UUID token -> MUST bump `min_reader_revision`!
            let (b_poly, _) = SegmentWriter::write_to_vec(
                poly_recs.clone(),
                WriterConfig {
                    segment_id: format!("p0-poly-v{fmt}"),
                    tenant_id: "t1".into(),
                    ..Default::default()
                }
                .with_format_version(fmt)
                .with_skip_uid_filter_tokens(true)
                .with_elide_time_eq_event_time(false),
            )
            .unwrap();
            let r_poly = SegmentReader::open_header(Arc::new(MemoryByteReader::new(b_poly))).unwrap();
            assert!(
                !r_poly.footer().stripes[0].columns["metadata.uid"].has_uid_eq_id,
                "polymorphic metadata.uid stripe should not set has_uid_eq_id"
            );
            assert_eq!(
                r_poly.footer().min_reader_revision,
                expected_bumped,
                "fmt=v{fmt}: polymorphic stripe that skipped a uid_eq_id token MUST still bump min_reader_revision"
            );

            // (c) `NANO_SPOOL_LEGACY_V279_WRITER=1` profile (`v2` trigrams, `skip_uid=false`,
            //     `elide_time=false`) keeps `min_reader_revision == 1`!
            let (b_legacy, _) = SegmentWriter::write_to_vec(
                no_time_recs.clone(),
                WriterConfig {
                    segment_id: format!("p0-legacy-v{fmt}"),
                    tenant_id: "t1".into(),
                    ..Default::default()
                }
                .with_format_version(fmt)
                .with_trigram_index_version(TRIGRAM_INDEX_VERSION_V2)
                .with_skip_uid_filter_tokens(false)
                .with_elide_time_eq_event_time(false),
            )
            .unwrap();
            let r_legacy =
                SegmentReader::open_header(Arc::new(MemoryByteReader::new(b_legacy))).unwrap();
            assert_eq!(r_legacy.footer().min_reader_revision, 1);

            // (d) Vendor-only segment with `skip_uid_filter_tokens = true` skips 0 tokens -> stays `1`!
            let (b_vendor, _) = SegmentWriter::write_to_vec(
                vendor_only_recs.clone(),
                WriterConfig {
                    segment_id: format!("p0-vendor-v{fmt}"),
                    tenant_id: "t1".into(),
                    ..Default::default()
                }
                .with_format_version(fmt)
                .with_skip_uid_filter_tokens(true)
                .with_elide_time_eq_event_time(false),
            )
            .unwrap();
            let r_vendor =
                SegmentReader::open_header(Arc::new(MemoryByteReader::new(b_vendor))).unwrap();
            assert_eq!(r_vendor.footer().min_reader_revision, 1);
        }
    }
}
